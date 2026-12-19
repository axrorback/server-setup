package cli

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/axrorback/server-setup/internal/exec"
	"github.com/axrorback/server-setup/internal/network"
	"github.com/axrorback/server-setup/internal/ui"
)

func newNetworkCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "network",
		Aliases: []string{"net"},
		Short:   "Ports, port scanning, UFW firewall and SSH lockdown",
		Example: "  axror network                      # interactive menu\n" +
			"  axror network ports\n" +
			"  axror network scan 10.0.0.5 --ports 1-1024\n" +
			"  axror network ufw allow 443 --proto tcp\n" +
			"  axror network ssh-lockdown --allow-ip 203.0.113.7",
		RunE: func(cmd *cobra.Command, _ []string) error { return runMenu(app, cmd, "Network") },
	}
	cmd.AddCommand(newPortsCmd(app), newScanCmd(app), newUFWCmd(app), newSSHLockdownCmd(app))
	return cmd
}

func newPortsCmd(app *App) *cobra.Command {
	return &cobra.Command{
		Use:   "ports",
		Short: "List listening TCP/UDP ports with PID and process",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ports, err := network.ListListening(cmd.Context())
			if err != nil {
				return err
			}
			if app.JSON {
				return app.PrintJSON(ports)
			}
			rows := make([][]string, 0, len(ports))
			for _, p := range ports {
				pid, proc := "-", p.Process
				if p.PID > 0 {
					pid = strconv.Itoa(int(p.PID))
				}
				if proc == "" {
					proc = ui.Muted.Render("?")
				}
				rows = append(rows, []string{p.Proto, p.Address, strconv.Itoa(int(p.Port)), pid, proc, network.ServiceName(int(p.Port))})
			}
			fmt.Fprintln(app.Out, ui.Table([]string{"PROTO", "ADDRESS", "PORT", "PID", "PROCESS", "SERVICE"}, rows))
			if !exec.IsRoot() {
				fmt.Fprintln(app.Out, ui.Muted.Render("Tip: run with sudo to see processes owned by other users."))
			}
			return nil
		},
	}
}

func newScanCmd(app *App) *cobra.Command {
	var (
		portSpec string
		timeout  time.Duration
		workers  int
	)
	cmd := &cobra.Command{
		Use:         "scan <host>",
		Short:       "Concurrent TCP connect port scanner",
		Args:        cobra.ExactArgs(1),
		Annotations: map[string]string{"prompt": "Host to scan"},
		Example:     "  axror network scan 192.168.1.10 --ports 22,80,443,8000-8100 --timeout 300ms",
		RunE: func(cmd *cobra.Command, args []string) error {
			ports, err := network.ParsePorts(portSpec)
			if err != nil {
				return err
			}
			host := args[0]
			sp := ui.StartSpinner(app.Err, fmt.Sprintf("Scanning %d ports on %s…", len(ports), host), !app.JSON && ui.IsTerminalErr())
			start := time.Now()
			res, err := network.Scan(cmd.Context(), host, ports, network.ScanOptions{Timeout: timeout, Workers: workers})
			sp.Stop()
			if err != nil {
				return err
			}
			if app.JSON {
				return app.PrintJSON(map[string]any{"host": host, "scanned": len(ports), "open": res})
			}
			rows := make([][]string, 0, len(res))
			for _, r := range res {
				rows = append(rows, []string{strconv.Itoa(r.Port), ui.State("open"), r.Service, r.Latency.Round(time.Microsecond * 100).String()})
			}
			if len(rows) > 0 {
				fmt.Fprintln(app.Out, ui.Table([]string{"PORT", "STATE", "SERVICE", "LATENCY"}, rows))
			}
			fmt.Fprintf(app.Out, "%s: %d open of %d scanned in %s\n", host, len(res), len(ports), time.Since(start).Round(time.Millisecond))
			return nil
		},
	}
	cmd.Flags().StringVarP(&portSpec, "ports", "p", "1-1024", "ports to scan, e.g. 22,80,443,8000-8100")
	cmd.Flags().DurationVarP(&timeout, "timeout", "t", 500*time.Millisecond, "per-port connect timeout")
	cmd.Flags().IntVarP(&workers, "workers", "w", 200, "concurrent connections")
	return cmd
}

func newUFWCmd(app *App) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ufw",
		Short: "Manage the UFW firewall",
		RunE:  func(cmd *cobra.Command, _ []string) error { return runMenu(app, cmd, "UFW firewall") },
	}
	status := &cobra.Command{
		Use:   "status",
		Short: "Show UFW status and active rules",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out, err := network.UFW{R: app.Runner}.Status(cmd.Context())
			if err != nil {
				return err
			}
			st := network.ParseStatus(out)
			if app.JSON {
				return app.PrintJSON(st)
			}
			state := ui.State("inactive")
			if st.Active {
				state = ui.State("active")
			}
			pairs := [][2]string{{"Status", state}}
			for _, k := range []string{"Logging", "Default", "New profiles"} {
				if v, ok := st.Settings[k]; ok {
					pairs = append(pairs, [2]string{k, v})
				}
			}
			fmt.Fprint(app.Out, ui.KV(pairs))
			if len(st.Rules) == 0 {
				fmt.Fprintln(app.Out, ui.Muted.Render("No rules."))
				return nil
			}
			rows := make([][]string, len(st.Rules))
			for i, r := range st.Rules {
				action := r.Action
				if strings.HasPrefix(action, "ALLOW") {
					action = ui.OK.Render(action)
				} else {
					action = ui.Err.Render(action)
				}
				rows[i] = []string{strconv.Itoa(i + 1), r.To, action, r.From}
			}
			fmt.Fprintln(app.Out, ui.Table([]string{"#", "TO", "ACTION", "FROM"}, rows))
			return nil
		},
	}
	cmd.AddCommand(status, ufwRuleCmd(app, "allow"), ufwRuleCmd(app, "deny"))
	return cmd
}

func ufwRuleCmd(app *App, action string) *cobra.Command {
	var proto, from string
	verb := map[string]string{"allow": "Open", "deny": "Block"}[action]
	cmd := &cobra.Command{
		Use:         action + " <port>",
		Short:       verb + " a port (optionally for one source IP/CIDR)",
		Args:        cobra.ExactArgs(1),
		Annotations: map[string]string{"prompt": "Port"},
		Example:     fmt.Sprintf("  axror network ufw %s 5432 --proto tcp --from 10.0.0.0/24", action),
		RunE: func(cmd *cobra.Command, args []string) error {
			port, err := network.ParsePort(args[0])
			if err != nil {
				return err
			}
			rule := network.Rule{Port: port, Proto: strings.ToLower(proto), From: from}
			u := network.UFW{R: app.Runner}
			var c exec.Command
			if action == "allow" {
				c, err = network.AllowCommand(rule)
			} else {
				c, err = network.DenyCommand(rule)
			}
			if err != nil {
				return err
			}
			if !app.DryRun {
				ok, err := app.Confirm("Run `" + c.String() + "`?")
				if err != nil || !ok {
					fmt.Fprintln(app.Out, "Cancelled.")
					return err
				}
			}
			if action == "allow" {
				err = u.Allow(cmd.Context(), rule)
			} else {
				err = u.Deny(cmd.Context(), rule)
			}
			if err != nil {
				return err
			}
			if !app.DryRun {
				ui.Success(app.Out, "rule applied: %s", strings.TrimPrefix(c.String(), "sudo "))
				if active, _ := u.Active(cmd.Context()); !active {
					ui.Warning(app.Out, "UFW is inactive; rules take effect once enabled (sudo ufw enable).")
				}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&proto, "proto", "", "protocol: tcp or udp (default both)")
	cmd.Flags().StringVar(&from, "from", "", "restrict to source IP or CIDR")
	return cmd
}

func newSSHLockdownCmd(app *App) *cobra.Command {
	var (
		ips   []string
		port  int
		force bool
	)
	cmd := &cobra.Command{
		Use:   "ssh-lockdown",
		Short: "Allow SSH only from specific IPs (with lockout protection)",
		Long: "Restrict inbound SSH to the given IPs/CIDRs using UFW.\n\n" +
			"Safety: allow rules for the trusted IPs are added before the open rules are\n" +
			"removed, and the command refuses to run if your current SSH session's IP is\n" +
			"not in --allow-ip (override with --force). A confirmation is always required\n" +
			"unless --yes is given.",
		Example: "  axror network ssh-lockdown --allow-ip 203.0.113.7\n" +
			"  axror network ssh-lockdown --allow-ip 203.0.113.7,10.0.0.0/8 --port 2222 --dry-run",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if len(ips) == 0 && app.Interactive() {
				ip, err := app.Prompt.Input("Allow SSH only from IP/CIDR", network.CurrentSSHClientIP(), network.ValidateSource)
				if err != nil {
					return err
				}
				if ip != "" {
					ips = []string{ip}
				}
			}
			client := network.CurrentSSHClientIP()
			plan, err := network.SSHLockdownPlan(network.LockdownOptions{Port: port, AllowedIPs: ips, Force: force, ClientIP: client})
			if err != nil {
				return err
			}
			u := network.UFW{R: app.Runner}
			if !u.Installed() && !app.DryRun {
				return network.ErrUFWMissing
			}
			if client != "" {
				ui.Success(app.Out, "your current SSH session (%s) stays allowed", client)
			} else {
				ui.Warning(app.Out, "not connected over SSH; make sure the allowed IPs are correct")
			}
			if !app.DryRun {
				fmt.Fprintln(app.Out, ui.Heading.Render("Plan"))
				for i, c := range plan {
					fmt.Fprintf(app.Out, "  %2d. %s  %s\n", i+1, c.String(), ui.Muted.Render(c.Description))
				}
				ok, err := app.Confirm(fmt.Sprintf("Restrict SSH port %d to %s?", port, strings.Join(ips, ", ")))
				if err != nil {
					return err
				}
				if !ok {
					fmt.Fprintln(app.Out, "Cancelled — firewall unchanged.")
					return nil
				}
			}
			if err := exec.RunAll(cmd.Context(), app.Runner, plan); err != nil {
				return err
			}
			if !app.DryRun {
				ui.Success(app.Out, "SSH (port %d) is now restricted to %s", port, strings.Join(ips, ", "))
			}
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&ips, "allow-ip", nil, "IP or CIDR allowed to reach SSH (repeatable or comma-separated)")
	cmd.Flags().IntVar(&port, "port", 22, "SSH port")
	cmd.Flags().BoolVar(&force, "force", false, "skip the current-session lockout check")
	return cmd
}
