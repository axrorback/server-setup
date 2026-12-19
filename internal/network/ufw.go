package network

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/axrorback/server-setup/internal/exec"
)

// Rule describes a UFW allow/deny rule.
type Rule struct {
	Port  int
	Proto string // "", "tcp" or "udp"
	From  string // optional source IP or CIDR
}

// Validate checks port, protocol and source address.
func (r Rule) Validate() error {
	if r.Port < 1 || r.Port > 65535 {
		return fmt.Errorf("invalid port %d (must be 1-65535)", r.Port)
	}
	switch r.Proto {
	case "", "tcp", "udp":
	default:
		return fmt.Errorf("invalid protocol %q (tcp or udp)", r.Proto)
	}
	if r.From != "" {
		if err := ValidateSource(r.From); err != nil {
			return err
		}
	}
	return nil
}

// ValidateSource accepts an IPv4/IPv6 address or CIDR.
func ValidateSource(s string) error {
	if net.ParseIP(s) != nil {
		return nil
	}
	if _, _, err := net.ParseCIDR(s); err == nil {
		return nil
	}
	return fmt.Errorf("invalid IP address or CIDR %q", s)
}

func (r Rule) args(action string) []string {
	if r.From == "" {
		spec := strconv.Itoa(r.Port)
		if r.Proto != "" {
			spec += "/" + r.Proto
		}
		return []string{action, spec}
	}
	args := []string{action}
	if r.Proto != "" {
		args = append(args, "proto", r.Proto)
	}
	return append(args, "from", r.From, "to", "any", "port", strconv.Itoa(r.Port))
}

// AllowCommand builds `ufw allow ...` for r.
func AllowCommand(r Rule) (exec.Command, error) {
	if err := r.Validate(); err != nil {
		return exec.Command{}, err
	}
	return exec.Sudo("ufw", r.args("allow")...), nil
}

// DenyCommand builds `ufw deny ...` for r.
func DenyCommand(r Rule) (exec.Command, error) {
	if err := r.Validate(); err != nil {
		return exec.Command{}, err
	}
	return exec.Sudo("ufw", r.args("deny")...), nil
}

// UFW wraps the ufw binary.
type UFW struct{ R exec.Runner }

// ErrUFWMissing is returned when ufw is not installed.
var ErrUFWMissing = errors.New("ufw is not installed (install it with `axror server setup` → Security → UFW)")

// Installed reports whether ufw exists in $PATH.
func (u UFW) Installed() bool {
	_, err := u.R.LookPath("ufw")
	return err == nil
}

func (u UFW) ensure() error {
	if !u.Installed() {
		if u.R.DryRun() {
			return nil
		}
		return ErrUFWMissing
	}
	return nil
}

// Status returns the raw `ufw status verbose` output.
func (u UFW) Status(ctx context.Context) (string, error) {
	if !u.Installed() {
		return "", ErrUFWMissing
	}
	res, err := u.R.Query(ctx, exec.Sudo("ufw", "status", "verbose"))
	if err != nil {
		return "", err
	}
	return res.Stdout, nil
}

// Active reports whether ufw is enabled.
func (u UFW) Active(ctx context.Context) (bool, error) {
	out, err := u.Status(ctx)
	if err != nil {
		return false, err
	}
	return strings.Contains(out, "Status: active"), nil
}

// Allow opens a port.
func (u UFW) Allow(ctx context.Context, r Rule) error {
	c, err := AllowCommand(r)
	if err != nil {
		return err
	}
	if err := u.ensure(); err != nil {
		return err
	}
	_, err = u.R.Run(ctx, c)
	return err
}

// Deny blocks a port.
func (u UFW) Deny(ctx context.Context, r Rule) error {
	c, err := DenyCommand(r)
	if err != nil {
		return err
	}
	if err := u.ensure(); err != nil {
		return err
	}
	_, err = u.R.Run(ctx, c)
	return err
}

// UFWRule is one parsed line of `ufw status` output.
type UFWRule struct {
	To     string `json:"to"`
	Action string `json:"action"`
	From   string `json:"from"`
}

// UFWStatus is the parsed form of `ufw status verbose`.
type UFWStatus struct {
	Active   bool              `json:"active"`
	Settings map[string]string `json:"settings"`
	Rules    []UFWRule         `json:"rules"`
}

// ParseStatus parses `ufw status [verbose]` output.
func ParseStatus(out string) UFWStatus {
	st := UFWStatus{Settings: map[string]string{}}
	inRules := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, " \r")
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "--") {
			inRules = true
			continue
		}
		if !inRules {
			if k, v, ok := strings.Cut(line, ":"); ok {
				k, v = strings.TrimSpace(k), strings.TrimSpace(v)
				if k == "Status" {
					st.Active = v == "active"
				} else if k != "To" {
					st.Settings[k] = v
				}
			}
			continue
		}
		fields := splitColumns(line)
		if len(fields) >= 3 {
			st.Rules = append(st.Rules, UFWRule{To: fields[0], Action: fields[1], From: strings.Join(fields[2:], " ")})
		}
	}
	return st
}

// splitColumns splits on runs of two or more spaces (ufw's column separator).
func splitColumns(line string) []string {
	var out []string
	for _, f := range strings.Split(line, "  ") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}
