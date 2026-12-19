// Package server collects system status and drives interactive provisioning.
package server

import (
	"context"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"

	"github.com/axrorback/server-setup/internal/exec"
)

// Status is a point-in-time snapshot of the host.
type Status struct {
	Hostname    string          `json:"hostname"`
	OS          string          `json:"os"`
	Kernel      string          `json:"kernel"`
	Arch        string          `json:"arch"`
	Uptime      time.Duration   `json:"uptime_ns"`
	LocalIPs    []string        `json:"local_ips"`
	PublicIP    string          `json:"public_ip,omitempty"`
	CPU         CPUStatus       `json:"cpu"`
	Memory      UsageStat       `json:"memory"`
	Swap        UsageStat       `json:"swap"`
	Disks       []DiskStat      `json:"disks"`
	Services    []ServiceStatus `json:"services"`
	CollectedAt time.Time       `json:"collected_at"`
}

// CPUStatus describes processor information and load.
type CPUStatus struct {
	Model        string  `json:"model"`
	Cores        int     `json:"cores"`
	Threads      int     `json:"threads"`
	UsagePercent float64 `json:"usage_percent"`
	Load1        float64 `json:"load1"`
	Load5        float64 `json:"load5"`
	Load15       float64 `json:"load15"`
}

// UsageStat is a used/total pair in bytes.
type UsageStat struct {
	Total       uint64  `json:"total"`
	Used        uint64  `json:"used"`
	UsedPercent float64 `json:"used_percent"`
}

// DiskStat is usage for one mount point.
type DiskStat struct {
	Mount  string `json:"mount"`
	Device string `json:"device"`
	FSType string `json:"fstype"`
	UsageStat
}

// ServiceStatus is the systemd state of a key service.
type ServiceStatus struct {
	Name  string `json:"name"`
	Unit  string `json:"unit,omitempty"`
	State string `json:"state"`
}

// KeyService is a service shown on the dashboard, with candidate unit names.
type KeyService struct {
	Name  string
	Units []string
}

// KeyServices are checked by Collect.
var KeyServices = []KeyService{
	{"Docker", []string{"docker"}},
	{"Nginx", []string{"nginx"}},
	{"Caddy", []string{"caddy"}},
	{"UFW", []string{"ufw"}},
	{"SSH", []string{"ssh", "sshd"}},
	{"PostgreSQL", []string{"postgresql"}},
	{"Redis", []string{"redis-server", "redis"}},
}

// CollectOptions configures Collect.
type CollectOptions struct {
	// PublicIP enables the public IP lookup (HTTPS request to PublicIPURL).
	PublicIP    bool
	PublicIPURL string
	// CPUSample is the CPU usage sampling window.
	CPUSample time.Duration
}

// Collect gathers a Status. Individual probe failures are tolerated so a
// partially-readable system still renders.
func Collect(ctx context.Context, r exec.Runner, o CollectOptions) (*Status, error) {
	st := &Status{CollectedAt: time.Now()}
	if hi, err := host.InfoWithContext(ctx); err == nil {
		st.Hostname = hi.Hostname
		st.OS = strings.TrimSpace(hi.Platform + " " + hi.PlatformVersion)
		st.Kernel = hi.KernelVersion
		st.Arch = hi.KernelArch
		st.Uptime = time.Duration(hi.Uptime) * time.Second
	}
	if pretty := exec.DetectOS().PrettyName; pretty != "" {
		st.OS = pretty
	}
	if infos, err := cpu.InfoWithContext(ctx); err == nil && len(infos) > 0 {
		st.CPU.Model = strings.TrimSpace(infos[0].ModelName)
	}
	st.CPU.Cores, _ = cpu.CountsWithContext(ctx, false)
	st.CPU.Threads, _ = cpu.CountsWithContext(ctx, true)
	sample := o.CPUSample
	if sample <= 0 {
		sample = 500 * time.Millisecond
	}
	if pct, err := cpu.PercentWithContext(ctx, sample, false); err == nil && len(pct) > 0 {
		st.CPU.UsagePercent = pct[0]
	}
	if l, err := load.AvgWithContext(ctx); err == nil {
		st.CPU.Load1, st.CPU.Load5, st.CPU.Load15 = l.Load1, l.Load5, l.Load15
	}
	if vm, err := mem.VirtualMemoryWithContext(ctx); err == nil {
		st.Memory = UsageStat{Total: vm.Total, Used: vm.Used, UsedPercent: vm.UsedPercent}
	}
	if sw, err := mem.SwapMemoryWithContext(ctx); err == nil {
		st.Swap = UsageStat{Total: sw.Total, Used: sw.Used, UsedPercent: sw.UsedPercent}
	}
	st.Disks = collectDisks(ctx)
	st.LocalIPs = LocalIPs()
	if o.PublicIP {
		st.PublicIP = PublicIP(ctx, o.PublicIPURL)
	}
	st.Services = ServiceStates(ctx, r, KeyServices)
	return st, nil
}

var pseudoFS = map[string]bool{
	"tmpfs": true, "devtmpfs": true, "squashfs": true, "overlay": true, "proc": true,
	"sysfs": true, "cgroup": true, "cgroup2": true, "devpts": true, "nsfs": true,
	"tracefs": true, "debugfs": true, "securityfs": true, "fuse.lxcfs": true,
	"efivarfs": true, "autofs": true, "mqueue": true, "hugetlbfs": true, "ramfs": true,
}

func collectDisks(ctx context.Context) []DiskStat {
	parts, err := disk.PartitionsWithContext(ctx, false)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []DiskStat
	for _, p := range parts {
		if pseudoFS[p.Fstype] || seen[p.Mountpoint] || strings.HasPrefix(p.Mountpoint, "/snap/") ||
			strings.HasPrefix(p.Mountpoint, "/boot/efi") {
			continue
		}
		u, err := disk.UsageWithContext(ctx, p.Mountpoint)
		if err != nil || u.Total == 0 {
			continue
		}
		seen[p.Mountpoint] = true
		out = append(out, DiskStat{Mount: p.Mountpoint, Device: p.Device, FSType: p.Fstype,
			UsageStat: UsageStat{Total: u.Total, Used: u.Used, UsedPercent: u.UsedPercent}})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Mount < out[j].Mount })
	return out
}

// LocalIPs returns non-loopback unicast addresses of interfaces that are up.
func LocalIPs() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.IsLinkLocalUnicast() || ipn.IP.IsLoopback() {
				continue
			}
			out = append(out, ipn.IP.String())
		}
	}
	return out
}

// DefaultPublicIPURL returns the caller's public IP as plain text.
const DefaultPublicIPURL = "https://api.ipify.org"

// PublicIP queries url (plain-text IP response) with a short timeout and
// returns "" on any failure.
func PublicIP(ctx context.Context, url string) string {
	if url == "" {
		url = DefaultPublicIPURL
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return ""
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
	ip := strings.TrimSpace(string(b))
	if net.ParseIP(ip) == nil {
		return ""
	}
	return ip
}

// ServiceStates queries `systemctl is-active` for each service.
func ServiceStates(ctx context.Context, r exec.Runner, svcs []KeyService) []ServiceStatus {
	out := make([]ServiceStatus, 0, len(svcs))
	hasSystemctl := true
	if _, err := r.LookPath("systemctl"); err != nil {
		hasSystemctl = false
	}
	for _, s := range svcs {
		ss := ServiceStatus{Name: s.Name, State: "not installed"}
		if !hasSystemctl {
			ss.State = "unknown"
			out = append(out, ss)
			continue
		}
		for _, u := range s.Units {
			res, _ := r.Query(ctx, exec.Cmd("systemctl", "is-active", u))
			state := strings.TrimSpace(res.Stdout)
			if state == "" || state == "unknown" {
				continue
			}
			// "inactive" is also reported for units that don't exist; check.
			if state == "inactive" {
				lf, _ := r.Query(ctx, exec.Cmd("systemctl", "list-unit-files", u+".service", "--no-legend"))
				if strings.TrimSpace(lf.Stdout) == "" {
					continue
				}
			}
			ss.Unit, ss.State = u, state
			if state == "active" {
				break
			}
		}
		out = append(out, ss)
	}
	return out
}
