package ui

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/huh"
)

// ErrBack is returned when the user leaves a menu (q / esc / 0).
var ErrBack = errors.New("back")

// MenuItem is one numbered entry.
type MenuItem struct {
	Title       string
	Description string
}

// Prompter abstracts interactive input so commands can be tested.
type Prompter interface {
	// Select shows a numbered menu and returns the chosen index or ErrBack.
	Select(title string, items []MenuItem) (int, error)
	// Confirm asks a yes/no question.
	Confirm(question string, def bool) (bool, error)
	// Input asks for a line of text.
	Input(label, def string, validate func(string) error) (string, error)
}

// NewPrompter returns a TUI prompter on terminals and a line-based one otherwise.
func NewPrompter() Prompter {
	if Interactive() {
		return TUIPrompter{}
	}
	return &LinePrompter{In: bufio.NewReader(os.Stdin), Out: os.Stdout}
}

// TUIPrompter uses Bubble Tea for menus and huh for confirmations/inputs.
type TUIPrompter struct{}

// Select implements Prompter.
func (TUIPrompter) Select(title string, items []MenuItem) (int, error) {
	m := menuModel{title: title, items: items, choice: -1}
	res, err := tea.NewProgram(m).Run()
	if err != nil {
		return -1, err
	}
	fm := res.(menuModel)
	if fm.choice < 0 {
		return -1, ErrBack
	}
	return fm.choice, nil
}

// Confirm implements Prompter.
func (TUIPrompter) Confirm(question string, def bool) (bool, error) {
	v := def
	err := huh.NewConfirm().Title(question).Affirmative("Yes").Negative("No").Value(&v).Run()
	if errors.Is(err, huh.ErrUserAborted) {
		return false, nil
	}
	return v, err
}

// Input implements Prompter.
func (TUIPrompter) Input(label, def string, validate func(string) error) (string, error) {
	v := def
	in := huh.NewInput().Title(label).Value(&v)
	if validate != nil {
		in = in.Validate(func(s string) error {
			if s == "" {
				return nil
			}
			return validate(s)
		})
	}
	if err := in.Run(); err != nil {
		if errors.Is(err, huh.ErrUserAborted) {
			return "", ErrBack
		}
		return "", err
	}
	return strings.TrimSpace(v), nil
}

// menuModel is a numbered, arrow-key navigable list.
type menuModel struct {
	title  string
	items  []MenuItem
	cursor int
	choice int
	done   bool
}

func (m menuModel) Init() tea.Cmd { return nil }

func (m menuModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	key, ok := msg.(tea.KeyMsg)
	if !ok {
		return m, nil
	}
	switch s := key.String(); s {
	case "up", "k", "shift+tab":
		m.cursor = (m.cursor - 1 + len(m.items)) % len(m.items)
	case "down", "j", "tab":
		m.cursor = (m.cursor + 1) % len(m.items)
	case "home", "g":
		m.cursor = 0
	case "end", "G":
		m.cursor = len(m.items) - 1
	case "enter", " ":
		m.choice, m.done = m.cursor, true
		return m, tea.Quit
	case "q", "esc", "ctrl+c", "0", "backspace":
		m.choice, m.done = -1, true
		return m, tea.Quit
	default:
		if n, err := strconv.Atoi(s); err == nil && n >= 1 && n <= len(m.items) {
			m.cursor, m.choice, m.done = n-1, n-1, true
			return m, tea.Quit
		}
	}
	return m, nil
}

func (m menuModel) View() string {
	if m.done {
		return ""
	}
	var b strings.Builder
	b.WriteString(Title.Render(m.title) + "\n\n")
	for i, it := range m.items {
		num := fmt.Sprintf("%d)", i+1)
		line := fmt.Sprintf("%-4s%s", num, it.Title)
		if i == m.cursor {
			b.WriteString(Key.Render("› " + line))
		} else {
			b.WriteString("  " + line)
		}
		if it.Description != "" {
			b.WriteString(Muted.Render("  — " + it.Description))
		}
		b.WriteByte('\n')
	}
	b.WriteString("\n" + Muted.Render("↑/↓ or 1-9 to choose • enter to select • q/esc/0 to go back") + "\n")
	return b.String()
}

// LinePrompter reads answers line by line (pipes, CI, dumb terminals).
type LinePrompter struct {
	In  *bufio.Reader
	Out io.Writer
}

func (p *LinePrompter) readLine() (string, error) {
	s, err := p.In.ReadString('\n')
	if err != nil && (err != io.EOF || s == "") {
		return "", err
	}
	return strings.TrimSpace(s), nil
}

// Select implements Prompter.
func (p *LinePrompter) Select(title string, items []MenuItem) (int, error) {
	fmt.Fprintln(p.Out, Title.Render(title))
	for i, it := range items {
		line := fmt.Sprintf("  %d) %s", i+1, it.Title)
		if it.Description != "" {
			line += Muted.Render("  — " + it.Description)
		}
		fmt.Fprintln(p.Out, line)
	}
	fmt.Fprintln(p.Out, "  0) Back")
	for {
		fmt.Fprint(p.Out, "Select: ")
		s, err := p.readLine()
		if err != nil {
			return -1, ErrBack
		}
		if s == "0" || s == "q" {
			return -1, ErrBack
		}
		if n, err := strconv.Atoi(s); err == nil && n >= 1 && n <= len(items) {
			return n - 1, nil
		}
		fmt.Fprintf(p.Out, "Please enter a number between 0 and %d.\n", len(items))
	}
}

// Confirm implements Prompter.
func (p *LinePrompter) Confirm(question string, def bool) (bool, error) {
	hint := "[y/N]"
	if def {
		hint = "[Y/n]"
	}
	fmt.Fprintf(p.Out, "%s %s ", question, hint)
	s, err := p.readLine()
	if err != nil {
		return false, nil
	}
	switch strings.ToLower(s) {
	case "":
		return def, nil
	case "y", "yes":
		return true, nil
	}
	return false, nil
}

// Input implements Prompter.
func (p *LinePrompter) Input(label, def string, validate func(string) error) (string, error) {
	for {
		if def != "" {
			fmt.Fprintf(p.Out, "%s [%s]: ", label, def)
		} else {
			fmt.Fprintf(p.Out, "%s: ", label)
		}
		s, err := p.readLine()
		if err != nil {
			return "", ErrBack
		}
		if s == "" {
			s = def
		}
		if s != "" && validate != nil {
			if err := validate(s); err != nil {
				fmt.Fprintln(p.Out, Err.Render(err.Error()))
				continue
			}
		}
		return s, nil
	}
}
