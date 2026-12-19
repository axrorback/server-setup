package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/axrorback/server-setup/internal/exec"
)

// Param is a value an action asks the operator for before planning.
type Param struct {
	Key      string
	Label    string
	Default  string
	Optional bool
	// Validate is optional; it returns an error for invalid input.
	Validate func(string) error
}

// Env is passed to Action.Check and Action.Plan.
type Env struct {
	R      exec.Runner
	OS     exec.OSInfo
	Params map[string]string
}

// Installed reports whether every binary is in $PATH.
func (e Env) Installed(bins ...string) bool {
	for _, b := range bins {
		if _, err := e.R.LookPath(b); err != nil {
			return false
		}
	}
	return true
}

// Action is one provisioning item of the setup menu.
type Action struct {
	ID          string
	Name        string
	Description string
	Params      []Param
	// Check returns true when the action's result is already present.
	Check func(ctx context.Context, env Env) (bool, error)
	// Plan returns the commands that perform the action.
	Plan func(ctx context.Context, env Env) ([]exec.Command, error)
}

// Category groups actions in the setup menu.
type Category struct {
	ID      string
	Title   string
	Actions []Action
}

// Registry is the ordered set of categories.
type Registry struct{ Categories []Category }

// Find returns an action by ID ("category/action" or just "action").
func (r Registry) Find(id string) (Action, bool) {
	for _, c := range r.Categories {
		for _, a := range c.Actions {
			if a.ID == id || c.ID+"/"+a.ID == id {
				return a, true
			}
		}
	}
	return Action{}, false
}

// Validate checks the registry for duplicate IDs and missing functions.
func (r Registry) Validate() error {
	seen := map[string]bool{}
	for _, c := range r.Categories {
		if len(c.Actions) == 0 {
			return fmt.Errorf("category %q has no actions", c.ID)
		}
		for _, a := range c.Actions {
			if seen[a.ID] {
				return fmt.Errorf("duplicate action id %q", a.ID)
			}
			seen[a.ID] = true
			if a.Check == nil || a.Plan == nil {
				return fmt.Errorf("action %q must define Check and Plan", a.ID)
			}
		}
	}
	return nil
}

// Outcome describes what Engine.Execute did.
type Outcome int

// Possible outcomes.
const (
	OutcomeApplied Outcome = iota
	OutcomeAlreadyInstalled
	OutcomeCancelled
	OutcomeDryRun
)

func (o Outcome) String() string {
	return [...]string{"applied", "already installed", "cancelled", "dry-run"}[o]
}

// ErrUnsupportedOS is returned when provisioning is attempted outside Debian/Ubuntu.
var ErrUnsupportedOS = errors.New("server setup supports Debian/Ubuntu only")

// Engine executes setup actions idempotently with confirmation.
type Engine struct {
	R  exec.Runner
	OS exec.OSInfo
	// Confirm asks the operator; it is not called in dry-run mode.
	Confirm func(prompt string) (bool, error)
	// Out receives the plan preview.
	Out io.Writer
	// Force re-runs actions even when Check reports them installed.
	Force bool
}

// Execute checks, plans, confirms and runs an action.
func (e *Engine) Execute(ctx context.Context, a Action, params map[string]string) (Outcome, error) {
	if !e.OS.IsDebianFamily() && !e.R.DryRun() {
		return OutcomeCancelled, fmt.Errorf("%w (detected %q); use --dry-run to preview the commands", ErrUnsupportedOS, e.OS.ID)
	}
	env := Env{R: e.R, OS: e.OS, Params: params}
	if env.Params == nil {
		env.Params = map[string]string{}
	}
	for _, p := range a.Params {
		v, ok := env.Params[p.Key]
		if !ok || v == "" {
			env.Params[p.Key] = p.Default
			v = p.Default
		}
		if v == "" && !p.Optional {
			return OutcomeCancelled, fmt.Errorf("%s: missing required value %q", a.Name, p.Label)
		}
		if v != "" && p.Validate != nil {
			if err := p.Validate(v); err != nil {
				return OutcomeCancelled, fmt.Errorf("%s: %w", p.Label, err)
			}
		}
	}
	if !e.Force {
		done, err := a.Check(ctx, env)
		if err != nil {
			return OutcomeCancelled, fmt.Errorf("%s: check failed: %w", a.Name, err)
		}
		if done {
			fmt.Fprintf(e.out(), "✓ %s is already installed/configured — skipping (use --force to re-run).\n", a.Name)
			return OutcomeAlreadyInstalled, nil
		}
	}
	cmds, err := a.Plan(ctx, env)
	if err != nil {
		return OutcomeCancelled, fmt.Errorf("%s: %w", a.Name, err)
	}
	if e.R.DryRun() {
		// The runner prints each command instead of executing it.
		fmt.Fprintf(e.out(), "\n%s would run:\n", a.Name)
		if err := exec.RunAll(ctx, e.R, cmds); err != nil {
			return OutcomeDryRun, err
		}
		return OutcomeDryRun, nil
	}
	fmt.Fprintf(e.out(), "\n%s will run:\n", a.Name)
	for i, c := range cmds {
		fmt.Fprintf(e.out(), "  %2d. %s\n", i+1, indent(c.String()))
	}
	fmt.Fprintln(e.out())
	if e.Confirm == nil {
		return OutcomeCancelled, errors.New("no confirmation handler configured")
	}
	ok, err := e.Confirm(fmt.Sprintf("Apply %s (%d commands)?", a.Name, len(cmds)))
	if err != nil {
		return OutcomeCancelled, err
	}
	if !ok {
		fmt.Fprintln(e.out(), "Cancelled — nothing was changed.")
		return OutcomeCancelled, nil
	}
	if err := exec.RunAll(ctx, e.R, cmds); err != nil {
		return OutcomeCancelled, err
	}
	return OutcomeApplied, nil
}

func (e *Engine) out() io.Writer {
	if e.Out == nil {
		return io.Discard
	}
	return e.Out
}

func indent(s string) string { return strings.ReplaceAll(s, "\n", "\n      ") }
