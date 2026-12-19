package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/axrorback/server-setup/internal/server"
	"github.com/axrorback/server-setup/internal/ui"
)

func newSetupCmd(app *App) *cobra.Command {
	var (
		force  bool
		params []string
		list   bool
	)
	cmd := &cobra.Command{
		Use:   "setup [category/action]",
		Short: "Interactive provisioning menu for Ubuntu/Debian",
		Long: "Provision common server software. Every action checks whether it is\n" +
			"already installed, shows the exact commands, asks for confirmation and\n" +
			"honours --dry-run. Pass an action ID (see --list) to skip the menu.",
		Example: "  axror server setup\n" +
			"  axror server setup --list\n" +
			"  axror server setup web/nginx --dry-run\n" +
			"  axror server setup security/ufw --param ssh_port=2222 --yes",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			reg := server.DefaultRegistry()
			if err := reg.Validate(); err != nil {
				return err
			}
			if list {
				return listActions(app, reg)
			}
			preset := map[string]string{}
			for _, p := range params {
				k, v, ok := strings.Cut(p, "=")
				if !ok {
					return fmt.Errorf("invalid --param %q (want key=value)", p)
				}
				preset[k] = v
			}
			eng := &server.Engine{R: app.Runner, OS: app.OS, Out: app.Out, Force: force, Confirm: app.Confirm}
			if len(args) == 1 {
				a, ok := reg.Find(args[0])
				if !ok {
					return fmt.Errorf("unknown action %q (see --list)", args[0])
				}
				return runAction(app, eng, a, preset, false)
			}
			if !app.Interactive() {
				return errors.New("no terminal for the interactive menu; pass an action ID (see --list)")
			}
			if !app.OS.IsDebianFamily() {
				ui.Warning(app.Out, "detected %q: provisioning supports Debian/Ubuntu only (dry-run still works)", app.OS.ID)
			}
			return setupMenu(app, eng, reg)
		},
	}
	cmd.Flags().BoolVar(&force, "force", false, "re-run actions even if already installed")
	cmd.Flags().StringArrayVar(&params, "param", nil, "action parameter key=value (repeatable)")
	cmd.Flags().BoolVar(&list, "list", false, "list available actions")
	return cmd
}

func listActions(app *App, reg server.Registry) error {
	type item struct {
		ID          string   `json:"id"`
		Category    string   `json:"category"`
		Name        string   `json:"name"`
		Description string   `json:"description"`
		Params      []string `json:"params,omitempty"`
	}
	var items []item
	var rows [][]string
	for ci, c := range reg.Categories {
		for ai, a := range c.Actions {
			var ps []string
			for _, p := range a.Params {
				ps = append(ps, p.Key)
			}
			items = append(items, item{c.ID + "/" + a.ID, c.Title, a.Name, a.Description, ps})
			rows = append(rows, []string{fmt.Sprintf("%d.%d", ci+1, ai+1), c.ID + "/" + a.ID, a.Name, a.Description, strings.Join(ps, ", ")})
		}
	}
	if app.JSON {
		return app.PrintJSON(items)
	}
	fmt.Fprintln(app.Out, ui.Table([]string{"#", "ID", "NAME", "DESCRIPTION", "PARAMS"}, rows))
	return nil
}

func setupMenu(app *App, eng *server.Engine, reg server.Registry) error {
	cats := make([]ui.MenuItem, len(reg.Categories))
	for i, c := range reg.Categories {
		names := make([]string, len(c.Actions))
		for j, a := range c.Actions {
			names[j] = a.Name
		}
		cats[i] = ui.MenuItem{Title: c.Title, Description: strings.Join(names, ", ")}
	}
	for {
		ci, err := app.Prompt.Select("Server setup", cats)
		if errors.Is(err, ui.ErrBack) {
			return nil
		}
		if err != nil {
			return err
		}
		c := reg.Categories[ci]
		items := make([]ui.MenuItem, len(c.Actions))
		for i, a := range c.Actions {
			items[i] = ui.MenuItem{Title: a.Name, Description: a.Description}
		}
		for {
			ai, err := app.Prompt.Select("Server setup › "+c.Title, items)
			if errors.Is(err, ui.ErrBack) {
				break
			}
			if err != nil {
				return err
			}
			if err := runAction(app, eng, c.Actions[ai], map[string]string{}, true); err != nil {
				ui.Failure(app.Err, "%v", err)
			}
			fmt.Fprintln(app.Out)
		}
	}
}

func runAction(app *App, eng *server.Engine, a server.Action, params map[string]string, ask bool) error {
	for _, p := range a.Params {
		if _, ok := params[p.Key]; ok || !ask {
			continue
		}
		v, err := app.Prompt.Input(p.Label, p.Default, p.Validate)
		if err != nil {
			return err
		}
		params[p.Key] = v
	}
	oc, err := eng.Execute(app.ctx(), a, params)
	if err != nil {
		return err
	}
	switch oc {
	case server.OutcomeApplied:
		ui.Success(app.Out, "%s done.", a.Name)
	case server.OutcomeDryRun:
		ui.Success(app.Out, "%s: dry-run complete, nothing changed.", a.Name)
	}
	return nil
}
