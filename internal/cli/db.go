package cli

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/axrorback/server-setup/internal/db"
	"github.com/axrorback/server-setup/internal/exec"
	"github.com/axrorback/server-setup/internal/hashing"
	"github.com/axrorback/server-setup/internal/ui"
)

func newDBCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "db",
		Aliases: []string{"database"},
		Short:   "Database status, health checks and installers",
		Example: "  axror db status\n" +
			"  axror db health postgres --host 127.0.0.1\n" +
			"  axror db install redis --method docker --dry-run",
		RunE: func(cmd *cobra.Command, _ []string) error { return runMenu(app, cmd, "Databases") },
	}
	cmd.AddCommand(newDBStatusCmd(app), newDBInstallCmd(app), newDBHealthCmd(app))
	return cmd
}

func newDBStatusCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show installed databases, service state, version, port and memory",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c := db.Checker{R: app.Runner, Memory: db.ProcessMemory}
			st := c.StatusAll(cmd.Context())
			if app.JSON {
				return app.PrintJSON(st)
			}
			rows := make([][]string, len(st))
			for i, s := range st {
				installed, version, mem, listening := "no", "-", "-", "no"
				if s.Installed {
					installed = "yes"
				}
				if s.Version != "" {
					version = s.Version
				}
				if s.MemoryMB > 0 {
					mem = fmt.Sprintf("%.1f MiB", s.MemoryMB)
				}
				if s.Listening {
					listening = "yes"
				}
				rows[i] = []string{s.Name, ui.State(installed), ui.State(s.State), version, strconv.Itoa(s.Port), ui.State(listening), mem}
			}
			fmt.Fprintln(app.Out, ui.Table([]string{"DATABASE", "INSTALLED", "SERVICE", "VERSION", "PORT", "LISTENING", "MEMORY"}, rows))
			return nil
		},
	}
}

func newDBHealthCmd(app *App) *cobra.Command {
	var (
		host    string
		port    int
		timeout time.Duration
	)
	cmd := &cobra.Command{
		Use:         "health <postgres|redis|mysql|mongodb>",
		Short:       "Protocol-level connectivity check (no credentials needed)",
		Args:        cobra.ExactArgs(1),
		Annotations: map[string]string{"prompt": "Database (postgres, redis, mysql, mongodb)"},
		RunE: func(cmd *cobra.Command, args []string) error {
			e, err := db.Lookup(args[0])
			if err != nil {
				return err
			}
			r := db.Health(cmd.Context(), e, host, port, timeout)
			if app.JSON {
				if err := app.PrintJSON(r); err != nil {
					return err
				}
			} else if r.Healthy {
				ui.Success(app.Out, "%s at %s is healthy: %s (%s)", e.Name, r.Address, r.Detail, r.Latency.Round(time.Microsecond*100))
			} else {
				ui.Failure(app.Out, "%s at %s is unhealthy: %s", e.Name, r.Address, r.Detail)
			}
			if !r.Healthy {
				return exitError{"health check failed"}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&host, "host", "127.0.0.1", "database host")
	cmd.Flags().IntVar(&port, "port", 0, "database port (default: engine default)")
	cmd.Flags().DurationVar(&timeout, "timeout", 3*time.Second, "connect/read timeout")
	return cmd
}

func newDBInstallCmd(app *App) *cobra.Command {
	var (
		method string
		public bool
	)
	cmd := &cobra.Command{
		Use:   "install [postgres|redis|mysql|mongodb]",
		Short: "Install and enable a database via apt or Docker",
		Long: "Install a database. Without arguments an interactive menu is shown.\n" +
			"Docker installs bind to 127.0.0.1 unless --public is given, and a strong\n" +
			"admin password is generated and printed once.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var e db.Engine
			if len(args) == 1 {
				var err error
				if e, err = db.Lookup(args[0]); err != nil {
					return err
				}
			} else {
				if !app.Interactive() {
					return errors.New("specify a database: postgres, redis, mysql or mongodb")
				}
				engines := db.Engines()
				items := make([]ui.MenuItem, len(engines))
				for i, en := range engines {
					items[i] = ui.MenuItem{Title: en.Name, Description: en.DockerImage}
				}
				i, err := app.Prompt.Select("Install which database?", items)
				if err != nil {
					return err
				}
				e = engines[i]
				if !cmd.Flags().Changed("method") {
					mi, err := app.Prompt.Select("Install method", []ui.MenuItem{
						{Title: "apt", Description: "distribution / official packages, systemd service"},
						{Title: "docker", Description: "container " + e.DockerImage + " with a named volume"},
					})
					if err != nil {
						return err
					}
					method = []string{db.MethodApt, db.MethodDocker}[mi]
				}
			}
			method = strings.ToLower(method)
			return installDB(app, cmd, e, method, public)
		},
	}
	cmd.Flags().StringVarP(&method, "method", "m", db.MethodApt, "install method: apt or docker")
	cmd.Flags().BoolVar(&public, "public", false, "docker: publish the port on all interfaces (default 127.0.0.1 only)")
	return cmd
}

func installDB(app *App, cmd *cobra.Command, e db.Engine, method string, public bool) error {
	ctx := cmd.Context()
	checker := db.Checker{R: app.Runner}
	if method == db.MethodApt {
		if st := checker.Status(ctx, e); st.Installed {
			ui.Success(app.Out, "%s is already installed (%s, service %s) — nothing to do.", e.Name, st.Version, st.State)
			return nil
		}
		if !app.OS.IsDebianFamily() && !app.DryRun {
			return fmt.Errorf("apt install requires Debian/Ubuntu (detected %q)", app.OS.ID)
		}
	}
	if method == db.MethodDocker {
		if _, err := app.Runner.LookPath("docker"); err != nil && !app.DryRun {
			return errors.New("docker is not installed (run `axror server setup` → Containers → Docker)")
		}
		if _, err := app.Runner.Query(ctx, exec.Sudo("docker", "inspect", "--type", "container", db.ContainerName(e))); err == nil && !app.DryRun {
			ui.Success(app.Out, "container %s already exists — nothing to do.", db.ContainerName(e))
			return nil
		}
	}
	opts := db.InstallOptions{Method: method, OS: app.OS, Public: public}
	if method == db.MethodDocker && e.DockerEnv != nil {
		pw, err := hashing.GeneratePassword(24, false)
		if err != nil {
			return err
		}
		opts.Password = pw
	}
	plan, err := db.InstallPlan(e, opts)
	if err != nil {
		return err
	}
	fmt.Fprintln(app.Out, ui.Heading.Render(fmt.Sprintf("Install %s via %s", e.Name, method)))
	for i, c := range plan {
		line := c.String()
		if opts.Password != "" {
			line = strings.ReplaceAll(line, opts.Password, "********")
		}
		fmt.Fprintf(app.Out, "  %2d. %s\n", i+1, line)
	}
	if app.DryRun {
		fmt.Fprintln(app.Out, ui.Muted.Render("(dry-run: password redacted above; a new one is generated on a real run)"))
		return nil
	}
	ok, err := app.Confirm(fmt.Sprintf("Install %s now?", e.Name))
	if err != nil || !ok {
		fmt.Fprintln(app.Out, "Cancelled — nothing was changed.")
		return err
	}
	if err := exec.RunAll(ctx, app.Runner, plan); err != nil {
		return err
	}
	ui.Success(app.Out, "%s installed.", e.Name)
	if opts.Password != "" {
		ui.Warning(app.Out, "Admin password (shown once, store it safely): %s", opts.Password)
	}
	return nil
}
