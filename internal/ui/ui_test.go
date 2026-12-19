package ui

import (
	"bufio"
	"bytes"
	"errors"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func line(in string) (*LinePrompter, *bytes.Buffer) {
	var out bytes.Buffer
	return &LinePrompter{In: bufio.NewReader(strings.NewReader(in)), Out: &out}, &out
}

func TestLineSelect(t *testing.T) {
	p, out := line("9\nabc\n2\n")
	i, err := p.Select("Pick", []MenuItem{{Title: "One"}, {Title: "Two"}})
	if err != nil || i != 1 {
		t.Fatalf("i=%d err=%v", i, err)
	}
	if !strings.Contains(out.String(), "1) One") || !strings.Contains(out.String(), "between 0 and 2") {
		t.Fatalf("output %q", out.String())
	}
	p, _ = line("0\n")
	if _, err := p.Select("Pick", []MenuItem{{Title: "One"}}); !errors.Is(err, ErrBack) {
		t.Fatalf("expected ErrBack, got %v", err)
	}
	p, _ = line("")
	if _, err := p.Select("Pick", []MenuItem{{Title: "One"}}); !errors.Is(err, ErrBack) {
		t.Fatalf("EOF should go back, got %v", err)
	}
}

func TestLineConfirm(t *testing.T) {
	for in, want := range map[string]bool{"y\n": true, "YES\n": true, "n\n": false, "\n": false, "whatever\n": false, "": false} {
		p, _ := line(in)
		if got, _ := p.Confirm("Sure?", false); got != want {
			t.Errorf("%q -> %v", in, got)
		}
	}
	p, _ := line("\n")
	if got, _ := p.Confirm("Sure?", true); !got {
		t.Error("default true not honoured")
	}
}

func TestLineInput(t *testing.T) {
	p, out := line("bad\ngood\n")
	v, err := p.Input("Value", "", func(s string) error {
		if s != "good" {
			return errors.New("must be good")
		}
		return nil
	})
	if err != nil || v != "good" || !strings.Contains(out.String(), "must be good") {
		t.Fatalf("v=%q err=%v out=%q", v, err, out.String())
	}
	p, _ = line("\n")
	if v, _ := p.Input("Port", "22", nil); v != "22" {
		t.Fatalf("default not used: %q", v)
	}
}

func key(s string) tea.KeyMsg {
	switch s {
	case "up":
		return tea.KeyMsg{Type: tea.KeyUp}
	case "down":
		return tea.KeyMsg{Type: tea.KeyDown}
	case "enter":
		return tea.KeyMsg{Type: tea.KeyEnter}
	case "esc":
		return tea.KeyMsg{Type: tea.KeyEsc}
	}
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)}
}

func TestMenuModelKeys(t *testing.T) {
	items := []MenuItem{{Title: "A"}, {Title: "B"}, {Title: "C"}}
	var m tea.Model = menuModel{items: items, choice: -1}
	m, _ = m.Update(key("down"))
	m, _ = m.Update(key("down"))
	m, _ = m.Update(key("down")) // wraps to 0
	m, _ = m.Update(key("up"))   // wraps to 2
	m, cmd := m.Update(key("enter"))
	if mm := m.(menuModel); mm.choice != 2 || cmd == nil {
		t.Fatalf("choice %d", mm.choice)
	}
	m = menuModel{items: items, choice: -1}
	m, _ = m.Update(key("2"))
	if mm := m.(menuModel); mm.choice != 1 || !mm.done {
		t.Fatalf("digit choice %d", mm.choice)
	}
	m = menuModel{items: items, choice: -1}
	m, _ = m.Update(key("9")) // out of range: ignored
	if mm := m.(menuModel); mm.done {
		t.Fatal("out-of-range digit must be ignored")
	}
	m, _ = m.Update(key("esc"))
	if mm := m.(menuModel); mm.choice != -1 || !mm.done {
		t.Fatal("esc should go back")
	}
	view := menuModel{title: "T", items: items}.View()
	if !strings.Contains(view, "1)  A") || !strings.Contains(view, "3)  C") {
		t.Fatalf("view %q", view)
	}
}

func TestBarAndBytes(t *testing.T) {
	if got := Bytes(1536); got != "1.5 KiB" {
		t.Fatalf("%q", got)
	}
	if got := Bytes(3 * 1024 * 1024 * 1024); got != "3.0 GiB" {
		t.Fatalf("%q", got)
	}
	if got := Bytes(12); got != "12 B" {
		t.Fatalf("%q", got)
	}
	if n := strings.Count(Bar(50, 10), "█"); n != 5 {
		t.Fatalf("bar filled %d", n)
	}
	if n := strings.Count(Bar(150, 10), "█"); n != 10 {
		t.Fatalf("bar clamp %d", n)
	}
}

func TestTableRenders(t *testing.T) {
	out := Table([]string{"A", "B"}, [][]string{{"1", "2"}})
	if !strings.Contains(out, "A") || !strings.Contains(out, "2") {
		t.Fatalf("%q", out)
	}
}

func TestSpinnerDisabled(t *testing.T) {
	var buf bytes.Buffer
	s := StartSpinner(&buf, "x", false)
	s.Stop()
	if buf.Len() != 0 {
		t.Fatal("disabled spinner wrote output")
	}
	s = StartSpinner(&buf, "x", true)
	s.Stop()
	s.Stop() // idempotent
}
