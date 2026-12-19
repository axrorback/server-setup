package exec

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

func TestQuote(t *testing.T) {
	cases := map[string]string{
		"":            "''",
		"simple":      "simple",
		"22/tcp":      "22/tcp",
		"a b":         "'a b'",
		"it's":        `'it'"'"'s'`,
		"$(rm -rf /)": "'$(rm -rf /)'",
	}
	for in, want := range cases {
		if got := Quote(in); got != want {
			t.Errorf("Quote(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCommandStringSudo(t *testing.T) {
	c := Sudo("ufw", "allow", "22/tcp")
	if got := c.String(); got != "sudo ufw allow 22/tcp" {
		t.Fatalf("got %q", got)
	}
	if got := strings.Join(c.Argv(true), " "); got != "ufw allow 22/tcp" {
		t.Fatalf("root argv %q", got)
	}
	if got := Cmd("echo", "hi there").String(); got != "echo 'hi there'" {
		t.Fatalf("got %q", got)
	}
}

func TestCommandStringStdin(t *testing.T) {
	c := Sudo("tee", "/etc/x.conf").WithStdin("a=1\n")
	want := "sudo tee /etc/x.conf <<'EOF'\na=1\nEOF"
	if got := c.String(); got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestShellRunnerDryRunDoesNotExecute(t *testing.T) {
	var buf bytes.Buffer
	root := true
	r := &ShellRunner{Dry: true, Out: &buf, AsRoot: &root}
	res, err := r.Run(context.Background(), Sudo("definitely-not-a-real-binary-xyz", "--destroy"))
	if err != nil {
		t.Fatalf("dry-run returned error: %v", err)
	}
	if !res.DryRun {
		t.Fatal("expected DryRun result")
	}
	if got := buf.String(); got != "[dry-run] definitely-not-a-real-binary-xyz --destroy\n" {
		t.Fatalf("unexpected output %q", got)
	}
}

func TestShellRunnerQueryRunsInDryRun(t *testing.T) {
	r := &ShellRunner{Dry: true, Out: &bytes.Buffer{}}
	if _, err := r.LookPath("sh"); err != nil {
		t.Skip("sh not available")
	}
	res, err := r.Query(context.Background(), Cmd("sh", "-c", "echo hello"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(res.Stdout) != "hello" {
		t.Fatalf("stdout %q", res.Stdout)
	}
}

func TestShellRunnerExitError(t *testing.T) {
	root := true
	r := &ShellRunner{Out: &bytes.Buffer{}, AsRoot: &root}
	if _, err := r.LookPath("sh"); err != nil {
		t.Skip("sh not available")
	}
	_, err := r.Query(context.Background(), Cmd("sh", "-c", "echo boom >&2; exit 3"))
	var ee *ExitError
	if !errors.As(err, &ee) {
		t.Fatalf("expected ExitError, got %v", err)
	}
	if ee.Result.ExitCode != 3 || !strings.Contains(ee.Error(), "boom") {
		t.Fatalf("unexpected error %v", ee)
	}
}

func TestRunAllStopsOnFailure(t *testing.T) {
	m := NewMockRunner()
	m.Errors["false"] = errors.New("failed")
	cmds := []Command{Cmd("true"), Cmd("false").Optional(), Cmd("false"), Cmd("never")}
	if err := RunAll(context.Background(), m, cmds); err == nil {
		t.Fatal("expected error")
	}
	if got := strings.Join(m.RanLines(), ","); got != "true,false,false" {
		t.Fatalf("ran %q", got)
	}
}

func TestMockDryRun(t *testing.T) {
	m := NewMockRunner()
	m.Dry = true
	_ = RunAll(context.Background(), m, []Command{Sudo("apt-get", "install", "-y", "nginx")})
	if len(m.Ran) != 0 || len(m.Printed) != 1 {
		t.Fatalf("ran=%v printed=%v", m.Ran, m.Printed)
	}
}

func TestParseOSRelease(t *testing.T) {
	in := `PRETTY_NAME="Ubuntu 24.04.1 LTS"
NAME="Ubuntu"
VERSION_ID="24.04"
VERSION_CODENAME=noble
ID=ubuntu
ID_LIKE=debian
`
	o := ParseOSRelease(strings.NewReader(in))
	if o.ID != "ubuntu" || o.VersionCodename != "noble" || o.VersionID != "24.04" || !o.IsDebianFamily() || o.AptDistro() != "ubuntu" {
		t.Fatalf("unexpected %+v", o)
	}
	mint := ParseOSRelease(strings.NewReader("ID=linuxmint\nID_LIKE=\"ubuntu debian\"\n"))
	if !mint.IsDebianFamily() || mint.AptDistro() != "ubuntu" {
		t.Fatalf("mint %+v", mint)
	}
	fedora := ParseOSRelease(strings.NewReader("ID=fedora\n"))
	if fedora.IsDebianFamily() {
		t.Fatal("fedora is not debian family")
	}
}
