// Package cli defines the axror Cobra command tree.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/axrorback/server-setup/internal/exec"
	"github.com/axrorback/server-setup/internal/ui"
)

// Build information, set with -ldflags "-X .../internal/cli.Version=...".
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// App carries global state shared by all commands.
type App struct {
	DryRun  bool
	JSON    bool
	Verbose bool
	Yes     bool

	Out    io.Writer
	Err    io.Writer
	Runner exec.Runner
	Prompt ui.Prompter
	OS     exec.OSInfo

	cmdCtx context.Context
}

func (a *App) ctx() context.Context {
	if a.cmdCtx != nil {
		return a.cmdCtx
	}
	return context.Background()
}

// PrintJSON writes v as indented JSON.
func (a *App) PrintJSON(v any) error {
	enc := json.NewEncoder(a.Out)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// Confirm asks unless --yes was given.
func (a *App) Confirm(q string) (bool, error) {
	if a.Yes {
		return true, nil
	}
	return a.Prompt.Confirm(q, false)
}

// Interactive reports whether menus may be shown.
func (a *App) Interactive() bool { return !a.JSON && ui.Interactive() }

// NewRootCmd builds the command tree. Runner and Prompt may be pre-set for
// tests; otherwise they are created from the global flags.
func NewRootCmd(app *App) *cobra.Command {
	if app.Out == nil {
		app.Out = os.Stdout
	}
	if app.Err == nil {
		app.Err = os.Stderr
	}
	root := &cobra.Command{
		Use:   "axror",
		Short: "Linux server administration & developer toolkit",
		Long: "axror manages Linux servers from one place: firewall and SSH hardening,\n" +
			"port scanning, hashing utilities, database checks and one-command\n" +
			"provisioning for Ubuntu/Debian.",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			app.cmdCtx = cmd.Context()
			if app.Runner == nil {
				r := exec.NewShellRunner(app.DryRun, app.Verbose)
				r.Out = app.Out
				r.Stream = !app.JSON
				app.Runner = r
			}
			if app.Prompt == nil {
				app.Prompt = ui.NewPrompter()
			}
			if app.OS.ID == "" {
				app.OS = exec.DetectOS()
			}
			if app.DryRun && !app.JSON {
				fmt.Fprintln(app.Err, ui.Warn.Render("dry-run: no changes will be made; commands are printed instead"))
			}
			return nil
		},
	}
	pf := root.PersistentFlags()
	pf.BoolVarP(&app.DryRun, "dry-run", "n", false, "print the commands that would change the system without running them")
	pf.BoolVar(&app.JSON, "json", false, "machine-readable JSON output where supported")
	pf.BoolVarP(&app.Verbose, "verbose", "v", false, "echo every executed command")
	pf.BoolVarP(&app.Yes, "yes", "y", false, "assume yes for confirmation prompts")

	root.AddCommand(
		newVersionCmd(app),
		newNetworkCmd(app),
		newHashingCmd(app),
		newDBCmd(app),
		newServerCmd(app),
	)
	root.SetHelpFunc(styledHelp)
	root.SetOut(app.Out)
	root.SetErr(app.Err)
	return root
}

// exitError carries an exit status without an extra error message (the
// command already reported the problem).
type exitError struct{ msg string }

func (e exitError) Error() string { return e.msg }

// Execute runs the CLI and returns the process exit code.
func Execute(ctx context.Context) int {
	app := &App{}
	root := NewRootCmd(app)
	if err := root.ExecuteContext(ctx); err != nil {
		if errors.Is(err, ui.ErrBack) || errors.Is(err, context.Canceled) {
			return 130
		}
		var ee exitError
		if errors.As(err, &ee) {
			return 1
		}
		ui.Failure(os.Stderr, "%v", err)
		return 1
	}
	return 0
}

type versionInfo struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
	Date    string `json:"date"`
	Go      string `json:"go"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
}

func newVersionCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			v := versionInfo{Version, Commit, Date, runtime.Version(), runtime.GOOS, runtime.GOARCH}
			if app.JSON {
				return app.PrintJSON(v)
			}
			fmt.Fprintf(app.Out, "%s %s (commit %s, built %s, %s %s/%s)\n",
				ui.Title.Render("axror"), v.Version, v.Commit, v.Date, v.Go, v.OS, v.Arch)
			return nil
		},
	}
}

// styledHelp renders help with Lip Gloss styling.
func styledHelp(cmd *cobra.Command, _ []string) {
	w := cmd.OutOrStdout()
	desc := cmd.Long
	if desc == "" {
		desc = cmd.Short
	}
	fmt.Fprintln(w, ui.Box.Render(ui.Title.Render(cmd.CommandPath())+"  "+ui.Muted.Render(Version)+"\n"+desc))

	fmt.Fprintln(w, "\n"+ui.Heading.Render("Usage"))
	if cmd.Runnable() {
		fmt.Fprintln(w, "  "+cmd.UseLine())
	}
	if cmd.HasAvailableSubCommands() {
		fmt.Fprintln(w, "  "+cmd.CommandPath()+" [command]")
	}
	if len(cmd.Aliases) > 0 {
		fmt.Fprintln(w, "\n"+ui.Heading.Render("Aliases"))
		fmt.Fprintln(w, "  "+strings.Join(append([]string{cmd.Name()}, cmd.Aliases...), ", "))
	}
	if cmd.Example != "" {
		fmt.Fprintln(w, "\n"+ui.Heading.Render("Examples"))
		fmt.Fprintln(w, cmd.Example)
	}
	if cmd.HasAvailableSubCommands() {
		fmt.Fprintln(w, "\n"+ui.Heading.Render("Commands"))
		pad := 0
		for _, c := range cmd.Commands() {
			if c.IsAvailableCommand() && len(c.Name()) > pad {
				pad = len(c.Name())
			}
		}
		for _, c := range cmd.Commands() {
			if !c.IsAvailableCommand() {
				continue
			}
			fmt.Fprintf(w, "  %s  %s\n", ui.Key.Render(fmt.Sprintf("%-*s", pad, c.Name())), c.Short)
		}
	}
	if cmd.HasAvailableLocalFlags() {
		fmt.Fprintln(w, "\n"+ui.Heading.Render("Flags"))
		fmt.Fprint(w, flagUsages(cmd.LocalFlags()))
	}
	if cmd.HasAvailableInheritedFlags() {
		fmt.Fprintln(w, "\n"+ui.Heading.Render("Global Flags"))
		fmt.Fprint(w, flagUsages(cmd.InheritedFlags()))
	}
	if cmd.HasAvailableSubCommands() {
		fmt.Fprintln(w, "\n"+ui.Muted.Render(fmt.Sprintf("Use \"%s [command] --help\" for more information about a command.", cmd.CommandPath())))
	}
}

// flagUsages renders flags as aligned "  -n, --name type   usage (default x)" lines.
func flagUsages(fs *pflag.FlagSet) string {
	type row struct{ left, usage string }
	var rows []row
	width := 0
	fs.VisitAll(func(f *pflag.Flag) {
		if f.Hidden {
			return
		}
		left := "    "
		if f.Shorthand != "" {
			left = "-" + f.Shorthand + ", "
		}
		left += "--" + f.Name
		typ := f.Value.Type()
		if typ != "bool" {
			left += " " + strings.TrimSuffix(typ, "Slice")
		}
		usage := f.Usage
		if typ != "bool" && f.DefValue != "" && f.DefValue != "0" && f.DefValue != "[]" {
			usage += ui.Muted.Render(" (default " + f.DefValue + ")")
		}
		if len(left) > width {
			width = len(left)
		}
		rows = append(rows, row{left, usage})
	})
	var b strings.Builder
	for _, r := range rows {
		fmt.Fprintf(&b, "  %s  %s\n", ui.Key.Render(fmt.Sprintf("%-*s", width, r.left)), r.usage)
	}
	return b.String()
}

// runMenu shows a numbered menu of subcommands and runs the chosen one until
// the user goes back. Non-interactive invocations print help instead.
func runMenu(app *App, cmd *cobra.Command, title string) error {
	if !app.Interactive() {
		return cmd.Help()
	}
	var subs []*cobra.Command
	for _, c := range cmd.Commands() {
		if c.IsAvailableCommand() && c.Annotations["menu"] != "skip" {
			subs = append(subs, c)
		}
	}
	items := make([]ui.MenuItem, len(subs))
	for i, c := range subs {
		items[i] = ui.MenuItem{Title: c.Name(), Description: c.Short}
	}
	for {
		i, err := app.Prompt.Select(title, items)
		if errors.Is(err, ui.ErrBack) {
			return nil
		}
		if err != nil {
			return err
		}
		c := subs[i]
		if err := runInteractive(app, c); err != nil && !errors.Is(err, ui.ErrBack) {
			ui.Failure(app.Err, "%v", err)
		}
		fmt.Fprintln(app.Out)
	}
}

// runInteractive runs c, asking for its required positional arguments.
func runInteractive(app *App, c *cobra.Command) error {
	var args []string
	if spec := c.Annotations["prompt"]; spec != "" {
		for _, label := range strings.Split(spec, "|") {
			v, err := app.Prompt.Input(label, "", nil)
			if err != nil {
				return err
			}
			if v == "" {
				return ui.ErrBack
			}
			args = append(args, v)
		}
	}
	if c.RunE != nil {
		if c.Args != nil {
			if err := c.Args(c, args); err != nil {
				return err
			}
		}
		return c.RunE(c, args)
	}
	if c.HasAvailableSubCommands() {
		return runMenu(app, c, c.CommandPath())
	}
	return nil
}
