package exec

import (
	"context"
	"fmt"
	"strings"
	"sync"
)

// MockRunner is an in-memory Runner for tests. It records every command and
// returns canned results matched by command-line prefix.
type MockRunner struct {
	mu sync.Mutex
	// Dry mirrors ShellRunner.Dry.
	Dry bool
	// Binaries maps executable names that LookPath should find.
	Binaries map[string]bool
	// Responses maps a command-line prefix (without sudo) to a result.
	Responses map[string]Result
	// Errors maps a command-line prefix to an error returned by Run/Query.
	Errors map[string]error
	// Ran holds the commands passed to Run (not executed in dry-run).
	Ran []Command
	// Queried holds the commands passed to Query.
	Queried []Command
	// Printed holds commands that Run only printed because Dry was set.
	Printed []Command
}

// NewMockRunner returns an empty MockRunner.
func NewMockRunner() *MockRunner {
	return &MockRunner{Binaries: map[string]bool{}, Responses: map[string]Result{}, Errors: map[string]error{}}
}

// DryRun implements Runner.
func (m *MockRunner) DryRun() bool { return m.Dry }

// LookPath implements Runner.
func (m *MockRunner) LookPath(name string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Binaries[name] {
		return "/usr/bin/" + name, nil
	}
	return "", fmt.Errorf("%s: %w", name, ErrNotFound)
}

// Run implements Runner.
func (m *MockRunner) Run(_ context.Context, c Command) (Result, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Dry {
		m.Printed = append(m.Printed, c)
		return Result{DryRun: true}, nil
	}
	m.Ran = append(m.Ran, c)
	return m.lookup(c)
}

// Query implements Runner.
func (m *MockRunner) Query(_ context.Context, c Command) (Result, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Queried = append(m.Queried, c)
	return m.lookup(c)
}

func (m *MockRunner) lookup(c Command) (Result, error) {
	line := strings.Join(append([]string{c.Name}, c.Args...), " ")
	best := ""
	for k := range m.Errors {
		if strings.HasPrefix(line, k) && len(k) > len(best) {
			best = k
		}
	}
	if best != "" {
		return Result{ExitCode: 1}, m.Errors[best]
	}
	for k := range m.Responses {
		if strings.HasPrefix(line, k) && len(k) > len(best) {
			best = k
		}
	}
	if best != "" {
		return m.Responses[best], nil
	}
	return Result{}, nil
}

// RanLines returns the executed commands rendered without sudo.
func (m *MockRunner) RanLines() []string { return lines(m.Ran) }

// PrintedLines returns the dry-run commands rendered without sudo.
func (m *MockRunner) PrintedLines() []string { return lines(m.Printed) }

func lines(cs []Command) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = strings.Join(append([]string{c.Name}, c.Args...), " ")
	}
	return out
}
