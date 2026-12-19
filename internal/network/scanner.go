// Package network contains port listing, a concurrent TCP scanner, and
// UFW / SSH hardening command builders.
package network

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// MaxPortsPerScan bounds a single scan to keep accidental huge scans in check.
const MaxPortsPerScan = 65535

// ParsePorts parses specs like "22,80,443,8000-8100" into a sorted, unique list.
func ParsePorts(spec string) ([]int, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, errors.New("empty port specification")
	}
	set := map[int]struct{}{}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lo, hi := part, part
		if a, b, ok := strings.Cut(part, "-"); ok {
			lo, hi = strings.TrimSpace(a), strings.TrimSpace(b)
		}
		l, err := ParsePort(lo)
		if err != nil {
			return nil, err
		}
		h, err := ParsePort(hi)
		if err != nil {
			return nil, err
		}
		if l > h {
			return nil, fmt.Errorf("invalid port range %q", part)
		}
		for p := l; p <= h; p++ {
			set[p] = struct{}{}
		}
	}
	if len(set) == 0 {
		return nil, errors.New("no ports specified")
	}
	out := make([]int, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Ints(out)
	return out, nil
}

// ParsePort parses and validates a single TCP/UDP port number.
func ParsePort(s string) (int, error) {
	p, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("invalid port %q (must be 1-65535)", s)
	}
	return p, nil
}

// ScanOptions configures Scan.
type ScanOptions struct {
	Timeout time.Duration
	Workers int
	// Dial can be overridden in tests.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// ScanResult describes one open port.
type ScanResult struct {
	Port    int           `json:"port"`
	Open    bool          `json:"open"`
	Service string        `json:"service,omitempty"`
	Latency time.Duration `json:"latency_ns"`
}

// Scan concurrently probes host on ports with TCP connect and returns the
// open ports sorted ascending.
func Scan(ctx context.Context, host string, ports []int, opt ScanOptions) ([]ScanResult, error) {
	if host == "" {
		return nil, errors.New("host is required")
	}
	if len(ports) > MaxPortsPerScan {
		return nil, fmt.Errorf("too many ports (%d)", len(ports))
	}
	if opt.Timeout <= 0 {
		opt.Timeout = 500 * time.Millisecond
	}
	if opt.Workers <= 0 {
		opt.Workers = 200
	}
	if opt.Workers > len(ports) {
		opt.Workers = len(ports)
	}
	dial := opt.Dial
	if dial == nil {
		d := &net.Dialer{Timeout: opt.Timeout}
		dial = d.DialContext
	}

	jobs := make(chan int)
	results := make(chan ScanResult)
	var wg sync.WaitGroup
	for w := 0; w < opt.Workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range jobs {
				start := time.Now()
				cctx, cancel := context.WithTimeout(ctx, opt.Timeout)
				conn, err := dial(cctx, "tcp", net.JoinHostPort(host, strconv.Itoa(p)))
				cancel()
				if err == nil {
					_ = conn.Close()
					results <- ScanResult{Port: p, Open: true, Service: ServiceName(p), Latency: time.Since(start)}
				}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, p := range ports {
			select {
			case jobs <- p:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() { wg.Wait(); close(results) }()

	var open []ScanResult
	for r := range results {
		open = append(open, r)
	}
	sort.Slice(open, func(i, j int) bool { return open[i].Port < open[j].Port })
	return open, ctx.Err()
}

var wellKnown = map[int]string{
	20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
	80: "http", 110: "pop3", 111: "rpcbind", 123: "ntp", 143: "imap", 443: "https",
	465: "smtps", 587: "submission", 993: "imaps", 995: "pop3s", 1433: "mssql",
	1521: "oracle", 2375: "docker", 2376: "docker-tls", 3000: "dev-http", 3306: "mysql",
	3389: "rdp", 5432: "postgresql", 5672: "amqp", 6379: "redis", 8000: "http-alt",
	8080: "http-proxy", 8443: "https-alt", 9000: "portainer-legacy", 9090: "prometheus",
	9200: "elasticsearch", 9443: "portainer", 11211: "memcached", 27017: "mongodb",
}

// ServiceName returns a conventional service name for well-known ports.
func ServiceName(port int) string { return wellKnown[port] }
