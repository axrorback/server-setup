package cli

import (
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/axrorback/server-setup/internal/server"
	"github.com/axrorback/server-setup/internal/ui"
)

func newServerCmd(app *App) *cobra.Command {
	var noPublic bool
	status := func(cmd *cobra.Command, _ []string) error {
		sp := ui.StartSpinner(app.Err, "Collecting system information…", !app.JSON && ui.IsTerminalErr())
		st, err := server.Collect(cmd.Context(), app.Runner, server.CollectOptions{PublicIP: !noPublic})
		sp.Stop()
		if err != nil {
			return err
		}
		if app.JSON {
			return app.PrintJSON(st)
		}
		renderDashboard(app, st)
		return nil
	}
	cmd := &cobra.Command{
		Use:     "server",
		Aliases: []string{"srv"},
		Short:   "Server dashboard and interactive provisioning",
		Example: "  axror server            # dashboard\n" +
			"  axror server --json | jq .memory\n" +
			"  axror server setup      # provisioning menu\n" +
			"  axror server setup --dry-run",
		Args: cobra.NoArgs,
		RunE: status,
	}
	statusCmd := &cobra.Command{
		Use:   "status",
		Short: "Show the server dashboard (CPU, memory, disks, services)",
		Args:  cobra.NoArgs,
		RunE:  status,
	}
	for _, c := range []*cobra.Command{cmd, statusCmd} {
		c.Flags().BoolVar(&noPublic, "no-public-ip", false, "skip the public IP lookup (no outbound request)")
	}
	cmd.AddCommand(statusCmd, newSetupCmd(app))
	return cmd
}

func renderDashboard(app *App, st *server.Status) {
	w := app.Out
	fmt.Fprintln(w, ui.Box.Render(ui.Title.Render(st.Hostname)+"  "+ui.Muted.Render(st.OS)))

	ui.Section(w, "System")
	public := st.PublicIP
	if public == "" {
		public = ui.Muted.Render("unavailable")
	}
	fmt.Fprint(w, ui.KV([][2]string{
		{"Kernel", st.Kernel + " (" + st.Arch + ")"},
		{"Uptime", humanDuration(st.Uptime)},
		{"Local IPs", strings.Join(st.LocalIPs, ", ")},
		{"Public IP", public},
	}))

	ui.Section(w, "CPU")
	fmt.Fprint(w, ui.KV([][2]string{
		{"Model", st.CPU.Model},
		{"Cores", fmt.Sprintf("%d physical / %d logical", st.CPU.Cores, st.CPU.Threads)},
		{"Usage", fmt.Sprintf("%s %5.1f%%", ui.Bar(st.CPU.UsagePercent, 30), st.CPU.UsagePercent)},
		{"Load avg", fmt.Sprintf("%.2f  %.2f  %.2f  (1m 5m 15m)", st.CPU.Load1, st.CPU.Load5, st.CPU.Load15)},
	}))

	ui.Section(w, "Memory")
	mem := [][2]string{{"RAM", usageLine(st.Memory)}}
	if st.Swap.Total > 0 {
		mem = append(mem, [2]string{"Swap", usageLine(st.Swap)})
	} else {
		mem = append(mem, [2]string{"Swap", ui.Muted.Render("none")})
	}
	fmt.Fprint(w, ui.KV(mem))

	ui.Section(w, "Disks")
	rows := make([][]string, 0, len(st.Disks))
	for _, d := range st.Disks {
		rows = append(rows, []string{d.Mount, d.FSType, ui.Bytes(d.Used) + " / " + ui.Bytes(d.Total),
			ui.Bar(d.UsedPercent, 20) + fmt.Sprintf(" %5.1f%%", d.UsedPercent)})
	}
	fmt.Fprintln(w, ui.Table([]string{"MOUNT", "FS", "USED / TOTAL", "USAGE"}, rows))

	ui.Section(w, "Services")
	srows := make([][]string, 0, len(st.Services))
	for _, s := range st.Services {
		srows = append(srows, []string{s.Name, ui.State(s.State), s.Unit})
	}
	fmt.Fprintln(w, ui.Table([]string{"SERVICE", "STATE", "UNIT"}, srows))
}

func usageLine(u server.UsageStat) string {
	return fmt.Sprintf("%s %5.1f%%  %s / %s", ui.Bar(u.UsedPercent, 30), u.UsedPercent, ui.Bytes(u.Used), ui.Bytes(u.Total))
}

func humanDuration(d time.Duration) string {
	days := int(d.Hours()) / 24
	h := int(d.Hours()) % 24
	m := int(d.Minutes()) % 60
	if days > 0 {
		return fmt.Sprintf("%dd %dh %dm", days, h, m)
	}
	return fmt.Sprintf("%dh %dm", h, m)
}
