package network

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/axrorback/server-setup/internal/exec"
)

// LockdownOptions configures SSHLockdownPlan.
type LockdownOptions struct {
	Port       int
	AllowedIPs []string
	// Force skips the "current SSH client not allowed" safety check.
	Force bool
	// ClientIP is the address of the current SSH session ("" if not over SSH).
	ClientIP string
}

// CurrentSSHClientIP extracts the client IP of the current SSH session from
// $SSH_CONNECTION or $SSH_CLIENT.
func CurrentSSHClientIP() string {
	for _, k := range []string{"SSH_CONNECTION", "SSH_CLIENT"} {
		if f := strings.Fields(os.Getenv(k)); len(f) > 0 {
			return f[0]
		}
	}
	return ""
}

// ipAllowed reports whether ip is covered by one of allowed (IPs or CIDRs).
func ipAllowed(ip string, allowed []string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, a := range allowed {
		if a == ip {
			return true
		}
		if other := net.ParseIP(a); other != nil && other.Equal(parsed) {
			return true
		}
		if _, n, err := net.ParseCIDR(a); err == nil && n.Contains(parsed) {
			return true
		}
	}
	return false
}

// ErrLockoutRisk is returned when the plan would cut off the current session.
var ErrLockoutRisk = errors.New("lockout risk")

// SafetyCheck validates options and refuses plans that would lock out the
// operator's current SSH session.
func (o LockdownOptions) SafetyCheck() error {
	if o.Port < 1 || o.Port > 65535 {
		return fmt.Errorf("invalid SSH port %d", o.Port)
	}
	if len(o.AllowedIPs) == 0 {
		return errors.New("at least one --allow-ip is required")
	}
	for _, ip := range o.AllowedIPs {
		if err := ValidateSource(ip); err != nil {
			return err
		}
		if ip == "0.0.0.0/0" || ip == "::/0" {
			return fmt.Errorf("%s allows everyone; that is not a lockdown", ip)
		}
	}
	if o.ClientIP != "" && !o.Force && !ipAllowed(o.ClientIP, o.AllowedIPs) {
		return fmt.Errorf("%w: your current SSH session comes from %s, which is not in --allow-ip; add it or pass --force",
			ErrLockoutRisk, o.ClientIP)
	}
	return nil
}

// SSHLockdownPlan returns the ufw commands that restrict SSH to AllowedIPs.
// Allow rules for the trusted IPs are added first, and only then are the
// broad rules removed, so there is never a window with no SSH access.
func SSHLockdownPlan(o LockdownOptions) ([]exec.Command, error) {
	if err := o.SafetyCheck(); err != nil {
		return nil, err
	}
	port := strconv.Itoa(o.Port)
	var cmds []exec.Command
	for _, ip := range o.AllowedIPs {
		cmds = append(cmds, exec.Sudo("ufw", "allow", "proto", "tcp", "from", ip, "to", "any", "port", port).
			Describe("allow SSH from "+ip))
	}
	broad := []string{port + "/tcp", port}
	if o.Port == 22 {
		broad = append(broad, "OpenSSH", "ssh")
	}
	for _, b := range broad {
		cmds = append(cmds, exec.Sudo("ufw", "delete", "allow", b).Optional().
			Describe("remove open-to-world rule "+b))
	}
	cmds = append(cmds,
		exec.Sudo("ufw", "default", "deny", "incoming").Describe("deny all other inbound traffic"),
		exec.Sudo("ufw", "default", "allow", "outgoing"),
		exec.Sudo("ufw", "--force", "enable").Describe("enable firewall"),
	)
	return cmds, nil
}

// SSHHardenOptions configures SSHHardenPlan.
type SSHHardenOptions struct {
	// DisablePasswordAuth turns off password logins for every user.
	DisablePasswordAuth bool
	// Now is used for the backup file name (defaults to time.Now).
	Now time.Time
}

// SSHDropInPath is where axror writes its sshd configuration.
const SSHDropInPath = "/etc/ssh/sshd_config.d/99-axror-hardening.conf"

// SSHHardenConfig returns the sshd drop-in content.
func SSHHardenConfig(o SSHHardenOptions) string {
	var b strings.Builder
	b.WriteString("# Managed by axror — remove this file to revert.\n")
	b.WriteString("PermitRootLogin prohibit-password\n")
	b.WriteString("PermitEmptyPasswords no\n")
	b.WriteString("MaxAuthTries 4\n")
	b.WriteString("X11Forwarding no\n")
	if o.DisablePasswordAuth {
		b.WriteString("PasswordAuthentication no\n")
		b.WriteString("KbdInteractiveAuthentication no\n")
	}
	return b.String()
}

// SSHHardenPlan backs up sshd_config, writes a hardening drop-in, validates
// the configuration with `sshd -t`, and reloads the daemon. If validation
// fails the drop-in is removed before the plan aborts.
func SSHHardenPlan(o SSHHardenOptions) []exec.Command {
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	backup := "/etc/ssh/sshd_config.bak." + o.Now.Format("20060102-150405")
	return []exec.Command{
		exec.Sudo("cp", "-a", "/etc/ssh/sshd_config", backup).Describe("back up sshd_config"),
		exec.Sudo("install", "-d", "-m", "0755", "/etc/ssh/sshd_config.d"),
		exec.Sudo("tee", SSHDropInPath).WithStdin(SSHHardenConfig(o)).Describe("write hardening drop-in"),
		exec.Shell("sshd -t || { rm -f " + SSHDropInPath + "; echo 'sshd -t failed, change reverted' >&2; exit 1; }").
			Describe("validate sshd configuration"),
		exec.Shell("systemctl reload ssh 2>/dev/null || systemctl reload sshd").Describe("reload SSH daemon"),
	}
}
