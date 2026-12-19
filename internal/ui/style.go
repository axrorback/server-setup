// Package ui holds reusable Lip Gloss styles, tables, progress bars, a
// spinner and interactive prompts.
package ui

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/lipgloss/table"
	"golang.org/x/term"
)

// Palette.
var (
	ColorAccent = lipgloss.AdaptiveColor{Light: "#5A4FCF", Dark: "#9D8CFF"}
	ColorOK     = lipgloss.AdaptiveColor{Light: "#1A7F37", Dark: "#3FB950"}
	ColorWarn   = lipgloss.AdaptiveColor{Light: "#9A6700", Dark: "#D29922"}
	ColorErr    = lipgloss.AdaptiveColor{Light: "#CF222E", Dark: "#F85149"}
	ColorMuted  = lipgloss.AdaptiveColor{Light: "#6E7781", Dark: "#8B949E"}
)

// Styles.
var (
	Title   = lipgloss.NewStyle().Bold(true).Foreground(ColorAccent)
	Heading = lipgloss.NewStyle().Bold(true).Underline(true)
	Muted   = lipgloss.NewStyle().Foreground(ColorMuted)
	OK      = lipgloss.NewStyle().Foreground(ColorOK)
	Warn    = lipgloss.NewStyle().Foreground(ColorWarn)
	Err     = lipgloss.NewStyle().Foreground(ColorErr).Bold(true)
	Key     = lipgloss.NewStyle().Foreground(ColorAccent).Bold(true)
	Box     = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(ColorAccent).Padding(0, 1)
)

// IsTerminal reports whether f is an interactive terminal.
func IsTerminal(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }

// Interactive reports whether both stdin and stdout are terminals.
func Interactive() bool { return IsTerminal(os.Stdin) && IsTerminal(os.Stdout) }

// State colours a service/health state string.
func State(s string) string {
	switch strings.ToLower(s) {
	case "active", "running", "healthy", "open", "yes", "ok":
		return OK.Render(s)
	case "inactive", "unknown", "activating", "reloading", "not installed":
		return Warn.Render(s)
	case "failed", "dead", "unhealthy", "no":
		return Err.Render(s)
	}
	return s
}

// Table renders rows with a header using a rounded border.
func Table(headers []string, rows [][]string) string {
	t := table.New().
		Border(lipgloss.RoundedBorder()).
		BorderStyle(lipgloss.NewStyle().Foreground(ColorMuted)).
		Headers(headers...).
		Rows(rows...).
		StyleFunc(func(row, _ int) lipgloss.Style {
			s := lipgloss.NewStyle().Padding(0, 1)
			if row == table.HeaderRow {
				return s.Bold(true).Foreground(ColorAccent)
			}
			return s
		})
	return t.String()
}

// Bar renders a percentage as a coloured progress bar.
func Bar(pct float64, width int) string {
	if width < 4 {
		width = 4
	}
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	filled := int(pct/100*float64(width) + 0.5)
	style := OK
	switch {
	case pct >= 90:
		style = Err
	case pct >= 75:
		style = Warn
	}
	return style.Render(strings.Repeat("█", filled)) + Muted.Render(strings.Repeat("░", width-filled))
}

// Bytes formats a byte count with binary units.
func Bytes(b uint64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}

// KV renders aligned "key  value" lines.
func KV(pairs [][2]string) string {
	w := 0
	for _, p := range pairs {
		if len(p[0]) > w {
			w = len(p[0])
		}
	}
	var b strings.Builder
	for _, p := range pairs {
		b.WriteString(Muted.Render(fmt.Sprintf("%-*s", w, p[0])))
		b.WriteString("  ")
		b.WriteString(p[1])
		b.WriteByte('\n')
	}
	return b.String()
}

// Section prints a styled heading.
func Section(w io.Writer, title string) { fmt.Fprintln(w, "\n"+Title.Render("▸ "+title)) }

// Success / Warning / Failure print a status line.
func Success(w io.Writer, format string, a ...any) {
	fmt.Fprintln(w, OK.Render("✓ ")+fmt.Sprintf(format, a...))
}

// Warning prints a warning line.
func Warning(w io.Writer, format string, a ...any) {
	fmt.Fprintln(w, Warn.Render("! ")+fmt.Sprintf(format, a...))
}

// Failure prints an error line.
func Failure(w io.Writer, format string, a ...any) {
	fmt.Fprintln(w, Err.Render("✗ ")+fmt.Sprintf(format, a...))
}

// IsTerminalErr reports whether stderr is a terminal (used for spinners).
func IsTerminalErr() bool { return IsTerminal(os.Stderr) }
