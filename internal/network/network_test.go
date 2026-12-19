package network

import (
	"bytes"
	"context"
	"errors"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/axrorback/server-setup/internal/exec"
)

func TestParsePorts(t *testing.T) {
	got, err := ParsePorts("443, 22,80-82,22")
	if err != nil {
		t.Fatal(err)
	}
	if want := []int{22, 80, 81, 82, 443}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	all, err := ParsePorts("1-65535")
	if err != nil || len(all) != 65535 {
		t.Fatalf("full range: %d %v", len(all), err)
	}
	for _, bad := range []string{"", "0", "65536", "10-5", "a-b", "80-", ","} {
		if _, err := ParsePorts(bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

func TestScanFindsOpenPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	open := ln.Addr().(*net.TCPAddr).Port

	// find a closed port by binding and releasing
	tmp, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := tmp.Addr().(*net.TCPAddr).Port
	tmp.Close()

	res, err := Scan(context.Background(), "127.0.0.1", []int{closed, open}, ScanOptions{Timeout: time.Second, Workers: 4})
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 || res[0].Port != open || !res[0].Open {
		t.Fatalf("unexpected results %+v", res)
	}
}

func TestScanConcurrentAndSorted(t *testing.T) {
	var ports []int
	for i := 0; i < 5; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		ports = append(ports, ln.Addr().(*net.TCPAddr).Port)
	}
	res, err := Scan(context.Background(), "127.0.0.1", ports, ScanOptions{Timeout: time.Second, Workers: 50})
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 5 {
		t.Fatalf("expected 5 open, got %d", len(res))
	}
	for i := 1; i < len(res); i++ {
		if res[i-1].Port >= res[i].Port {
			t.Fatal("results not sorted")
		}
	}
}

func TestScanUsesCustomDialAndTimeout(t *testing.T) {
	calls := 0
	dial := func(ctx context.Context, _, addr string) (net.Conn, error) {
		calls++
		if strings.HasSuffix(addr, ":22") {
			c1, c2 := net.Pipe()
			c2.Close()
			return c1, nil
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	start := time.Now()
	res, err := Scan(context.Background(), "example.invalid", []int{21, 22, 23}, ScanOptions{Timeout: 50 * time.Millisecond, Workers: 1, Dial: dial})
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 || res[0].Port != 22 || res[0].Service != "ssh" || calls != 3 {
		t.Fatalf("res=%+v calls=%d", res, calls)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("timeout not respected")
	}
}

func TestScanCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Scan(ctx, "127.0.0.1", []int{1, 2, 3}, ScanOptions{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if _, err := Scan(context.Background(), "", []int{1}, ScanOptions{}); err == nil {
		t.Fatal("expected error for empty host")
	}
}

func TestUFWCommandGeneration(t *testing.T) {
	cases := []struct {
		rule  Rule
		allow string
		deny  string
	}{
		{Rule{Port: 80}, "sudo ufw allow 80", "sudo ufw deny 80"},
		{Rule{Port: 443, Proto: "tcp"}, "sudo ufw allow 443/tcp", "sudo ufw deny 443/tcp"},
		{Rule{Port: 5432, Proto: "tcp", From: "10.0.0.5"}, "sudo ufw allow proto tcp from 10.0.0.5 to any port 5432", "sudo ufw deny proto tcp from 10.0.0.5 to any port 5432"},
		{Rule{Port: 53, From: "192.168.0.0/24"}, "sudo ufw allow from 192.168.0.0/24 to any port 53", "sudo ufw deny from 192.168.0.0/24 to any port 53"},
	}
	for _, c := range cases {
		a, err := AllowCommand(c.rule)
		if err != nil {
			t.Fatal(err)
		}
		if a.String() != c.allow {
			t.Errorf("allow %+v = %q want %q", c.rule, a.String(), c.allow)
		}
		d, _ := DenyCommand(c.rule)
		if d.String() != c.deny {
			t.Errorf("deny %+v = %q want %q", c.rule, d.String(), c.deny)
		}
	}
}

func TestUFWValidation(t *testing.T) {
	for _, r := range []Rule{{Port: 0}, {Port: 70000}, {Port: 22, Proto: "icmp"}, {Port: 22, From: "not-an-ip"}, {Port: 22, From: "1.2.3.4; rm -rf /"}} {
		if _, err := AllowCommand(r); err == nil {
			t.Errorf("expected validation error for %+v", r)
		}
	}
}

func TestUFWAllowDryRun(t *testing.T) {
	var buf bytes.Buffer
	root := false
	r := &exec.ShellRunner{Dry: true, Out: &buf, AsRoot: &root}
	u := UFW{R: r}
	// ufw may not be installed on the test host; dry-run must still print.
	if err := u.Allow(context.Background(), Rule{Port: 8080, Proto: "tcp", From: "1.2.3.4"}); err != nil {
		t.Fatal(err)
	}
	if got := buf.String(); got != "[dry-run] sudo ufw allow proto tcp from 1.2.3.4 to any port 8080\n" {
		t.Fatalf("got %q", got)
	}
}

func TestUFWMissingWithoutDryRun(t *testing.T) {
	m := exec.NewMockRunner()
	if err := (UFW{R: m}).Deny(context.Background(), Rule{Port: 22}); !errors.Is(err, ErrUFWMissing) {
		t.Fatalf("expected ErrUFWMissing, got %v", err)
	}
	m.Binaries["ufw"] = true
	if err := (UFW{R: m}).Deny(context.Background(), Rule{Port: 23, Proto: "tcp"}); err != nil {
		t.Fatal(err)
	}
	if got := m.RanLines(); len(got) != 1 || got[0] != "ufw deny 23/tcp" {
		t.Fatalf("ran %v", got)
	}
}

const sampleStatus = `Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    203.0.113.7
80/tcp                     ALLOW IN    Anywhere
443                        DENY IN     Anywhere
80/tcp (v6)                ALLOW IN    Anywhere (v6)
`

func TestParseStatus(t *testing.T) {
	st := ParseStatus(sampleStatus)
	if !st.Active {
		t.Fatal("expected active")
	}
	if st.Settings["Default"] != "deny (incoming), allow (outgoing), disabled (routed)" {
		t.Fatalf("settings %v", st.Settings)
	}
	if len(st.Rules) != 4 {
		t.Fatalf("rules %+v", st.Rules)
	}
	if st.Rules[0] != (UFWRule{To: "22/tcp", Action: "ALLOW IN", From: "203.0.113.7"}) {
		t.Fatalf("rule0 %+v", st.Rules[0])
	}
	if st.Rules[3].To != "80/tcp (v6)" || st.Rules[3].From != "Anywhere (v6)" {
		t.Fatalf("rule3 %+v", st.Rules[3])
	}
	if ParseStatus("Status: inactive\n").Active {
		t.Fatal("expected inactive")
	}
}

func TestUFWStatusQuery(t *testing.T) {
	m := exec.NewMockRunner()
	m.Binaries["ufw"] = true
	m.Responses["ufw status verbose"] = exec.Result{Stdout: sampleStatus}
	m.Dry = true // status must still run in dry-run
	active, err := (UFW{R: m}).Active(context.Background())
	if err != nil || !active {
		t.Fatalf("active=%v err=%v", active, err)
	}
	if len(m.Queried) != 1 || !m.Queried[0].Privileged {
		t.Fatalf("queried %+v", m.Queried)
	}
}

func TestSSHLockdownPlanOrder(t *testing.T) {
	cmds, err := SSHLockdownPlan(LockdownOptions{Port: 22, AllowedIPs: []string{"203.0.113.7", "10.0.0.0/8"}, ClientIP: "10.1.2.3"})
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, c := range cmds {
		lines = append(lines, c.String())
	}
	want := []string{
		"sudo ufw allow proto tcp from 203.0.113.7 to any port 22",
		"sudo ufw allow proto tcp from 10.0.0.0/8 to any port 22",
		"sudo ufw delete allow 22/tcp",
		"sudo ufw delete allow 22",
		"sudo ufw delete allow OpenSSH",
		"sudo ufw delete allow ssh",
		"sudo ufw default deny incoming",
		"sudo ufw default allow outgoing",
		"sudo ufw --force enable",
	}
	if !reflect.DeepEqual(lines, want) {
		t.Fatalf("plan:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	for _, c := range cmds[2:6] {
		if !c.IgnoreError {
			t.Errorf("%s should be optional", c)
		}
	}
	if cmds[0].IgnoreError {
		t.Error("allow rules must not be optional")
	}
}

func TestSSHLockdownCustomPort(t *testing.T) {
	cmds, err := SSHLockdownPlan(LockdownOptions{Port: 2222, AllowedIPs: []string{"203.0.113.7"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cmds {
		if strings.Contains(c.String(), "OpenSSH") {
			t.Fatal("OpenSSH profile should not be touched for a custom port")
		}
	}
	if cmds[0].String() != "sudo ufw allow proto tcp from 203.0.113.7 to any port 2222" {
		t.Fatalf("first %q", cmds[0])
	}
}

func TestSSHLockdownSafety(t *testing.T) {
	_, err := SSHLockdownPlan(LockdownOptions{Port: 22, AllowedIPs: []string{"203.0.113.7"}, ClientIP: "198.51.100.1"})
	if !errors.Is(err, ErrLockoutRisk) {
		t.Fatalf("expected lockout risk, got %v", err)
	}
	if _, err := SSHLockdownPlan(LockdownOptions{Port: 22, AllowedIPs: []string{"203.0.113.7"}, ClientIP: "198.51.100.1", Force: true}); err != nil {
		t.Fatalf("force should bypass: %v", err)
	}
	for _, o := range []LockdownOptions{
		{Port: 22},
		{Port: 0, AllowedIPs: []string{"1.2.3.4"}},
		{Port: 22, AllowedIPs: []string{"bogus"}},
		{Port: 22, AllowedIPs: []string{"0.0.0.0/0"}},
	} {
		if _, err := SSHLockdownPlan(o); err == nil {
			t.Errorf("expected error for %+v", o)
		}
	}
}

func TestCurrentSSHClientIP(t *testing.T) {
	t.Setenv("SSH_CONNECTION", "203.0.113.9 51234 10.0.0.2 22")
	t.Setenv("SSH_CLIENT", "")
	if got := CurrentSSHClientIP(); got != "203.0.113.9" {
		t.Fatalf("got %q", got)
	}
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_CLIENT", "2001:db8::1 5000 22")
	if got := CurrentSSHClientIP(); got != "2001:db8::1" {
		t.Fatalf("got %q", got)
	}
}

func TestSSHHardenPlan(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	cmds := SSHHardenPlan(SSHHardenOptions{DisablePasswordAuth: true, Now: now})
	if cmds[0].String() != "sudo cp -a /etc/ssh/sshd_config /etc/ssh/sshd_config.bak.20260102-030405" {
		t.Fatalf("backup %q", cmds[0])
	}
	var tee exec.Command
	for _, c := range cmds {
		if c.Name == "tee" {
			tee = c
		}
	}
	if !strings.Contains(tee.Stdin, "PermitRootLogin prohibit-password") || !strings.Contains(tee.Stdin, "PasswordAuthentication no") {
		t.Fatalf("config %q", tee.Stdin)
	}
	if strings.Contains(SSHHardenConfig(SSHHardenOptions{}), "PasswordAuthentication") {
		t.Fatal("password auth must stay untouched unless requested")
	}
	if !strings.Contains(cmds[3].Args[1], "sshd -t") {
		t.Fatal("config must be validated before reload")
	}
	m := exec.NewMockRunner()
	m.Dry = true
	if err := exec.RunAll(context.Background(), m, cmds); err != nil || len(m.Ran) != 0 || len(m.Printed) != len(cmds) {
		t.Fatalf("dry-run executed commands: %v %v", m.Ran, err)
	}
}

func TestServiceName(t *testing.T) {
	if ServiceName(5432) != "postgresql" || ServiceName(1) != "" {
		t.Fatal("unexpected service names")
	}
}
