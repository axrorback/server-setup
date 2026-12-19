package network

import (
	"context"
	"sort"

	psnet "github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"
)

// ListeningPort describes a socket bound on the local host.
type ListeningPort struct {
	Proto   string `json:"proto"`
	Address string `json:"address"`
	Port    uint32 `json:"port"`
	PID     int32  `json:"pid"`
	Process string `json:"process"`
}

// ListListening returns TCP sockets in LISTEN state and bound UDP sockets.
// Process names for sockets owned by other users require root.
func ListListening(ctx context.Context) ([]ListeningPort, error) {
	conns, err := psnet.ConnectionsWithContext(ctx, "inet")
	if err != nil {
		return nil, err
	}
	names := map[int32]string{}
	seen := map[ListeningPort]bool{}
	var out []ListeningPort
	for _, c := range conns {
		var proto string
		switch {
		case c.Type == 1 && c.Status == "LISTEN": // SOCK_STREAM
			proto = "tcp"
		case c.Type == 2 && c.Raddr.Port == 0: // SOCK_DGRAM, unconnected
			proto = "udp"
		default:
			continue
		}
		if c.Family == 10 { // AF_INET6
			proto += "6"
		}
		lp := ListeningPort{Proto: proto, Address: c.Laddr.IP, Port: c.Laddr.Port, PID: c.Pid}
		if c.Pid > 0 {
			name, ok := names[c.Pid]
			if !ok {
				if p, err := process.NewProcessWithContext(ctx, c.Pid); err == nil {
					name, _ = p.NameWithContext(ctx)
				}
				names[c.Pid] = name
			}
			lp.Process = name
		}
		if seen[lp] {
			continue
		}
		seen[lp] = true
		out = append(out, lp)
	}
	SortPorts(out)
	return out, nil
}

// SortPorts orders by protocol, port, then address.
func SortPorts(ps []ListeningPort) {
	sort.Slice(ps, func(i, j int) bool {
		if ps[i].Proto != ps[j].Proto {
			return ps[i].Proto < ps[j].Proto
		}
		if ps[i].Port != ps[j].Port {
			return ps[i].Port < ps[j].Port
		}
		return ps[i].Address < ps[j].Address
	})
}
