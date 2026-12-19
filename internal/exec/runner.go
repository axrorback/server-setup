// Package exec provides a small, mockable abstraction over shell command
// execution. Every command that changes the system goes through a Runner, so
// the whole tool can honour --dry-run and be unit-tested without touching the
// host.
package exec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	osexec "os/exec"
	"strings"
)

// Command describes a single process invocation.
type Command struct {
	// Name is the executable (looked up in $PATH).
	Name string
	// Args are passed verbatim; no shell expansion happens unless Name is a shell.
	Args []string
	// Stdin, when non-empty, is written to the process' standard input.
	Stdin string
	// Privileged commands are prefixed with sudo when not running as root.
	Privileged bool
	// IgnoreError makes a non-zero exit status non-fatal for plans.
	IgnoreError bool
	// Description is an optional human readable explanation shown in plans.
	Description string
}

// Cmd is a convenience constructor for an unprivileged command.
func Cmd(name string, args ...string) Command { return Command{Name: name, Args: args} }

// Sudo is a convenience constructor for a privileged command.
func Sudo(name string, args ...string) Command {
	return Command{Name: name, Args: args, Privileged: true}
}

// Shell builds a privileged `sh -c <script>` command. Use it only for steps
// that genuinely need pipes or redirection.
func Shell(script string) Command {
	return Command{Name: "sh", Args: []string{"-c", script}, Privileged: true}
}

// WithStdin returns a copy of c that feeds s to stdin.
func (c Command) WithStdin(s string) Command { c.Stdin = s; return c }

// Optional returns a copy of c whose failure does not abort a plan.
func (c Command) Optional() Command { c.IgnoreError = true; return c }

// Describe returns a copy of c with a description.
func (c Command) Describe(d string) Command { c.Description = d; return c }

// Argv returns the full argument vector, including a sudo prefix when needed.
func (c Command) Argv(asRoot bool) []string {
	argv := make([]string, 0, len(c.Args)+2)
	if c.Privileged && !asRoot {
		argv = append(argv, "sudo")
	}
	argv = append(argv, c.Name)
	return append(argv, c.Args...)
}

// String renders the command as a copy-pasteable shell line (sudo included).
func (c Command) String() string { return c.render(false) }

func (c Command) render(asRoot bool) string {
	parts := c.Argv(asRoot)
	for i, p := range parts {
		parts[i] = Quote(p)
	}
	s := strings.Join(parts, " ")
	if c.Stdin != "" {
		s += " <<'EOF'\n" + strings.TrimRight(c.Stdin, "\n") + "\nEOF"
	}
	return s
}

// Quote returns s quoted for a POSIX shell when necessary.
func Quote(s string) string {
	if s == "" {
		return "''"
	}
	safe := true
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			strings.ContainsRune("-_./=:,+@%", r)) {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

// Result is the outcome of a command.
type Result struct {
	Stdout   string
	Stderr   string
	ExitCode int
	// DryRun is true when the command was only printed.
	DryRun bool
}

// ExitError is returned when a command exits with a non-zero status.
type ExitError struct {
	Cmd    Command
	Result Result
}

func (e *ExitError) Error() string {
	msg := strings.TrimSpace(e.Result.Stderr)
	if msg == "" {
		msg = strings.TrimSpace(e.Result.Stdout)
	}
	if msg != "" {
		return fmt.Sprintf("%s: exit status %d: %s", e.Cmd.String(), e.Result.ExitCode, msg)
	}
	return fmt.Sprintf("%s: exit status %d", e.Cmd.String(), e.Result.ExitCode)
}

// ErrNotFound is returned by LookPath when a binary is missing.
var ErrNotFound = errors.New("executable not found")

// Runner executes commands.
type Runner interface {
	// Run executes a command that may change the system. In dry-run mode it
	// only prints the command and returns an empty successful Result.
	Run(ctx context.Context, c Command) (Result, error)
	// Query executes a read-only command. It runs even in dry-run mode, so
	// status commands keep working while planning changes.
	Query(ctx context.Context, c Command) (Result, error)
	// LookPath reports the absolute path of an executable.
	LookPath(name string) (string, error)
	// DryRun reports whether system changes are suppressed.
	DryRun() bool
}

// ShellRunner is the real Runner backed by os/exec.
type ShellRunner struct {
	Dry bool
	// Verbose echoes every command before running it.
	Verbose bool
	// Out receives dry-run and verbose output (defaults to os.Stdout).
	Out io.Writer
	// Stream, when true, connects command stdout/stderr to Out/os.Stderr
	// for Run (useful for long apt installs).
	Stream bool
	// AsRoot overrides root detection (nil = detect with os.Geteuid).
	AsRoot *bool
}

// NewShellRunner returns a ShellRunner writing to stdout.
func NewShellRunner(dry, verbose bool) *ShellRunner {
	return &ShellRunner{Dry: dry, Verbose: verbose, Out: os.Stdout, Stream: true}
}

func (r *ShellRunner) out() io.Writer {
	if r.Out == nil {
		return os.Stdout
	}
	return r.Out
}

func (r *ShellRunner) root() bool {
	if r.AsRoot != nil {
		return *r.AsRoot
	}
	return IsRoot()
}

// DryRun implements Runner.
func (r *ShellRunner) DryRun() bool { return r.Dry }

// LookPath implements Runner.
func (r *ShellRunner) LookPath(name string) (string, error) {
	p, err := osexec.LookPath(name)
	if err != nil {
		return "", fmt.Errorf("%s: %w", name, ErrNotFound)
	}
	return p, nil
}

// Run implements Runner.
func (r *ShellRunner) Run(ctx context.Context, c Command) (Result, error) {
	if r.Dry {
		fmt.Fprintf(r.out(), "[dry-run] %s\n", c.render(r.root()))
		return Result{DryRun: true}, nil
	}
	return r.exec(ctx, c, r.Stream)
}

// Query implements Runner.
func (r *ShellRunner) Query(ctx context.Context, c Command) (Result, error) {
	return r.exec(ctx, c, false)
}

func (r *ShellRunner) exec(ctx context.Context, c Command, stream bool) (Result, error) {
	asRoot := r.root()
	if c.Privileged && !asRoot {
		if _, err := osexec.LookPath("sudo"); err != nil {
			return Result{ExitCode: -1}, fmt.Errorf("%q needs root privileges and sudo is not installed; re-run as root", c.Name)
		}
	}
	if r.Verbose {
		fmt.Fprintf(r.out(), "+ %s\n", c.render(asRoot))
	}
	argv := c.Argv(asRoot)
	cmd := osexec.CommandContext(ctx, argv[0], argv[1:]...)
	var stdout, stderr bytes.Buffer
	if stream {
		cmd.Stdout = io.MultiWriter(&stdout, r.out())
		cmd.Stderr = io.MultiWriter(&stderr, os.Stderr)
	} else {
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
	}
	if c.Stdin != "" {
		cmd.Stdin = strings.NewReader(c.Stdin)
	} else if stream && c.Privileged && !asRoot {
		// let sudo ask for a password interactively
		cmd.Stdin = os.Stdin
	}
	err := cmd.Run()
	res := Result{Stdout: stdout.String(), Stderr: stderr.String()}
	if err != nil {
		var ee *osexec.ExitError
		if errors.As(err, &ee) {
			res.ExitCode = ee.ExitCode()
			return res, &ExitError{Cmd: c, Result: res}
		}
		res.ExitCode = -1
		return res, fmt.Errorf("%s: %w", c.Name, err)
	}
	return res, nil
}

// RunAll executes commands in order and stops at the first failure that is
// not marked IgnoreError.
func RunAll(ctx context.Context, r Runner, cmds []Command) error {
	for _, c := range cmds {
		if _, err := r.Run(ctx, c); err != nil && !c.IgnoreError {
			return err
		}
	}
	return nil
}

// IsRoot reports whether the current process runs with euid 0.
func IsRoot() bool { return os.Geteuid() == 0 }
