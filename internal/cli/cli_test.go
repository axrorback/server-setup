package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/axrorback/server-setup/internal/exec"
	"github.com/axrorback/server-setup/internal/ui"
)

// fakePrompter answers prompts from fixed values.
type fakePrompter struct {
	confirm   bool
	confirmed []string
}

func (f *fakePrompter) Select(string, []ui.MenuItem) (int, error) { return -1, ui.ErrBack }
func (f *fakePrompter) Confirm(q string, _ bool) (bool, error) {
	f.confirmed = append(f.confirmed, q)
	return f.confirm, nil
}
func (f *fakePrompter) Input(_, def string, _ func(string) error) (string, error) { return def, nil }

var testOS = exec.OSInfo{ID: "ubuntu", IDLike: "debian", VersionCodename: "noble", Arch: "amd64"}

func run(t *testing.T, m *exec.MockRunner, p *fakePrompter, args ...string) (string, string, error) {
	t.Helper()
	var out, errb bytes.Buffer
	if p == nil {
		p = &fakePrompter{}
	}
	app := &App{Out: &out, Err: &errb, Runner: m, Prompt: p, OS: testOS}
	root := NewRootCmd(app)
	root.SetArgs(args)
	err := root.ExecuteContext(context.Background())
	return out.String(), errb.String(), err
}

func TestHelpListsCommands(t *testing.T) {
	out, _, err := run(t, exec.NewMockRunner(), nil, "--help")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"network", "hashing", "db", "server", "version", "--dry-run", "--json", "--verbose"} {
		if !strings.Contains(out, want) {
			t.Errorf("help missing %q", want)
		}
	}
}

func TestVersionJSON(t *testing.T) {
	out, _, err := run(t, exec.NewMockRunner(), nil, "version", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var v versionInfo
	if err := json.Unmarshal([]byte(out), &v); err != nil || v.Version == "" {
		t.Fatalf("%q %v", out, err)
	}
}

func TestMenuCommandsPrintHelpWhenNotInteractive(t *testing.T) {
	for _, c := range []string{"network", "hashing", "db"} {
		out, _, err := run(t, exec.NewMockRunner(), nil, c)
		if err != nil || !strings.Contains(out, "Commands") {
			t.Fatalf("%s: err=%v out=%q", c, err, out)
		}
	}
}

func TestHashingCommands(t *testing.T) {
	out, _, err := run(t, exec.NewMockRunner(), nil, "hashing", "text", "hello", "--algo", "md5")
	if err != nil || strings.TrimSpace(out) != "5d41402abc4b2a76b9719d911017c592" {
		t.Fatalf("out=%q err=%v", out, err)
	}
	dir := t.TempDir()
	f := filepath.Join(dir, "x")
	os.WriteFile(f, []byte("hello"), 0o600)
	out, _, err = run(t, exec.NewMockRunner(), nil, "hashing", "file", f, "--json")
	if err != nil || !strings.Contains(out, "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824") {
		t.Fatalf("out=%q err=%v", out, err)
	}
	if _, _, err := run(t, exec.NewMockRunner(), nil, "hashing", "verify", "5d41402abc4b2a76b9719d911017c592", "hello"); err != nil {
		t.Fatalf("verify match: %v", err)
	}
	if _, _, err := run(t, exec.NewMockRunner(), nil, "hashing", "verify", "5d41402abc4b2a76b9719d911017c592", "nope"); !errors.Is(err, ErrMismatch) {
		t.Fatalf("verify mismatch: %v", err)
	}
	out, _, err = run(t, exec.NewMockRunner(), nil, "hashing", "genpass", "--length", "16", "--count", "3")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Fields(out)
	if len(lines) != 3 || len(lines[0]) != 16 {
		t.Fatalf("genpass %q", out)
	}
	if _, _, err := run(t, exec.NewMockRunner(), nil, "hashing", "text", "x", "--algo", "crc"); err == nil {
		t.Fatal("expected unknown algorithm error")
	}
}

func TestUFWAllowConfirmAndRun(t *testing.T) {
	m := exec.NewMockRunner()
	m.Binaries["ufw"] = true
	m.Responses["ufw status verbose"] = exec.Result{Stdout: "Status: active\n"}
	p := &fakePrompter{confirm: true}
	out, _, err := run(t, m, p, "network", "ufw", "allow", "443", "--proto", "tcp", "--from", "10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	if got := m.RanLines(); len(got) != 1 || got[0] != "ufw allow proto tcp from 10.0.0.0/8 to any port 443" {
		t.Fatalf("ran %v", got)
	}
	if len(p.confirmed) != 1 || !strings.Contains(out, "rule applied") {
		t.Fatalf("confirmed=%v out=%q", p.confirmed, out)
	}

	// declined confirmation changes nothing
	m2 := exec.NewMockRunner()
	m2.Binaries["ufw"] = true
	if _, _, err := run(t, m2, &fakePrompter{confirm: false}, "network", "ufw", "deny", "23"); err != nil {
		t.Fatal(err)
	}
	if len(m2.Ran) != 0 {
		t.Fatalf("ran despite decline: %v", m2.RanLines())
	}
}

func TestSSHLockdownDryRunAndSafety(t *testing.T) {
	t.Setenv("SSH_CONNECTION", "198.51.100.4 1234 10.0.0.1 22")
	m := exec.NewMockRunner()
	m.Dry = true
	_, _, err := run(t, m, nil, "network", "ssh-lockdown", "--allow-ip", "203.0.113.7")
	if err == nil || !strings.Contains(err.Error(), "lockout risk") {
		t.Fatalf("expected lockout risk, got %v", err)
	}
	if _, _, err := run(t, m, nil, "--dry-run", "network", "ssh-lockdown", "--allow-ip", "203.0.113.7,198.51.100.4", "--port", "2222"); err != nil {
		t.Fatal(err)
	}
	if len(m.Ran) != 0 || len(m.Printed) == 0 || m.PrintedLines()[1] != "ufw allow proto tcp from 198.51.100.4 to any port 2222" {
		t.Fatalf("printed %v ran %v", m.PrintedLines(), m.RanLines())
	}
}

func TestSetupListAndDryRun(t *testing.T) {
	out, _, err := run(t, exec.NewMockRunner(), nil, "server", "setup", "--list", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var items []map[string]any
	if err := json.Unmarshal([]byte(out), &items); err != nil || len(items) != 13 {
		t.Fatalf("items=%d err=%v", len(items), err)
	}
	m := exec.NewMockRunner()
	m.Dry = true
	p := &fakePrompter{}
	if _, _, err := run(t, m, p, "-n", "server", "setup", "security/ufw", "--param", "ssh_port=2200"); err != nil {
		t.Fatal(err)
	}
	if len(m.Ran) != 0 || len(p.confirmed) != 0 {
		t.Fatalf("dry-run ran=%v confirmed=%v", m.RanLines(), p.confirmed)
	}
	if !strings.Contains(strings.Join(m.PrintedLines(), "\n"), "ufw allow 2200/tcp") {
		t.Fatalf("printed %v", m.PrintedLines())
	}
	if _, _, err := run(t, m, p, "server", "setup", "nope/nope"); err == nil {
		t.Fatal("expected unknown action error")
	}
}

func TestSetupYesSkipsPrompt(t *testing.T) {
	m := exec.NewMockRunner()
	p := &fakePrompter{}
	if _, _, err := run(t, m, p, "--yes", "server", "setup", "dev/base"); err != nil {
		t.Fatal(err)
	}
	if len(p.confirmed) != 0 || len(m.Ran) != 2 {
		t.Fatalf("confirmed=%v ran=%v", p.confirmed, m.RanLines())
	}
}

func TestDBInstallDryRunRedactsPassword(t *testing.T) {
	m := exec.NewMockRunner()
	m.Dry = true
	out, _, err := run(t, m, nil, "-n", "db", "install", "mysql", "--method", "docker")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "MARIADB_ROOT_PASSWORD=********") || len(m.Ran) != 0 {
		t.Fatalf("out=%q ran=%v", out, m.RanLines())
	}
}

func TestDBInstallSkipsWhenInstalled(t *testing.T) {
	m := exec.NewMockRunner()
	m.Binaries["redis-server"] = true
	out, _, err := run(t, m, &fakePrompter{confirm: true}, "db", "install", "redis")
	if err != nil || !strings.Contains(out, "already installed") || len(m.Ran) != 0 {
		t.Fatalf("out=%q err=%v ran=%v", out, err, m.RanLines())
	}
}
