package server

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/axrorback/server-setup/internal/exec"
)

var ubuntu = exec.OSInfo{ID: "ubuntu", IDLike: "debian", VersionCodename: "noble", Arch: "amd64"}

func TestRegistryShape(t *testing.T) {
	r := DefaultRegistry()
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"web":        {"nginx", "caddy"},
		"containers": {"docker", "portainer"},
		"security":   {"ufw", "fail2ban", "ssh-hardening"},
		"databases":  {"postgres", "redis", "mysql"},
		"dev":        {"base", "go", "uv"},
	}
	if len(r.Categories) != len(want) {
		t.Fatalf("categories %d", len(r.Categories))
	}
	for _, c := range r.Categories {
		var ids []string
		for _, a := range c.Actions {
			ids = append(ids, a.ID)
		}
		if strings.Join(ids, ",") != strings.Join(want[c.ID], ",") {
			t.Errorf("%s: %v want %v", c.ID, ids, want[c.ID])
		}
	}
	if _, ok := r.Find("security/ufw"); !ok {
		t.Fatal("Find by path failed")
	}
	if _, ok := r.Find("caddy"); !ok {
		t.Fatal("Find by id failed")
	}
	if _, ok := r.Find("nope"); ok {
		t.Fatal("unexpected find")
	}
}

func TestRegistryValidateCatchesDuplicates(t *testing.T) {
	a := Action{ID: "x", Check: binCheck("x"), Plan: static()}
	if err := (Registry{Categories: []Category{{ID: "c", Actions: []Action{a, a}}}}).Validate(); err == nil {
		t.Fatal("expected duplicate error")
	}
	if err := (Registry{Categories: []Category{{ID: "c", Actions: []Action{{ID: "y"}}}}}).Validate(); err == nil {
		t.Fatal("expected missing func error")
	}
}

// Every action must produce a plan in dry-run mode on a clean Ubuntu host.
func TestEveryActionPlansInDryRun(t *testing.T) {
	r := DefaultRegistry()
	for _, c := range r.Categories {
		for _, a := range c.Actions {
			m := exec.NewMockRunner()
			m.Dry = true
			var out bytes.Buffer
			e := &Engine{R: m, OS: ubuntu, Out: &out, Confirm: func(string) (bool, error) {
				t.Fatalf("%s: confirm must not be called in dry-run", a.ID)
				return false, nil
			}}
			oc, err := e.Execute(context.Background(), a, nil)
			if err != nil {
				t.Fatalf("%s: %v", a.ID, err)
			}
			if oc != OutcomeDryRun {
				t.Fatalf("%s: outcome %v", a.ID, oc)
			}
			if len(m.Ran) != 0 {
				t.Fatalf("%s executed commands in dry-run: %v", a.ID, m.RanLines())
			}
			if len(m.Printed) == 0 {
				t.Fatalf("%s printed no commands", a.ID)
			}
		}
	}
}

func TestIdempotentSkip(t *testing.T) {
	m := exec.NewMockRunner()
	m.Binaries["nginx"] = true
	a, _ := DefaultRegistry().Find("nginx")
	e := &Engine{R: m, OS: ubuntu, Confirm: func(string) (bool, error) { t.Fatal("must not confirm"); return false, nil }}
	oc, err := e.Execute(context.Background(), a, nil)
	if err != nil || oc != OutcomeAlreadyInstalled || len(m.Ran) != 0 {
		t.Fatalf("oc=%v err=%v ran=%v", oc, err, m.RanLines())
	}
	// --force re-runs
	e.Force = true
	e.Confirm = func(string) (bool, error) { return true, nil }
	if oc, err := e.Execute(context.Background(), a, nil); err != nil || oc != OutcomeApplied || len(m.Ran) == 0 {
		t.Fatalf("force: oc=%v err=%v", oc, err)
	}
}

func TestBasePackPartialInstallIsNotSkipped(t *testing.T) {
	m := exec.NewMockRunner()
	for _, b := range BasePackages[:3] {
		m.Binaries[b] = true
	}
	a, _ := DefaultRegistry().Find("base")
	e := &Engine{R: m, OS: ubuntu, Confirm: func(string) (bool, error) { return true, nil }}
	oc, err := e.Execute(context.Background(), a, nil)
	if err != nil || oc != OutcomeApplied {
		t.Fatalf("oc=%v err=%v", oc, err)
	}
	if got := m.RanLines()[1]; got != "env DEBIAN_FRONTEND=noninteractive apt-get install -y curl git htop tmux jq unzip" {
		t.Fatalf("got %q", got)
	}
}

func TestConfirmationDeclined(t *testing.T) {
	m := exec.NewMockRunner()
	a, _ := DefaultRegistry().Find("fail2ban")
	prompted := ""
	e := &Engine{R: m, OS: ubuntu, Confirm: func(p string) (bool, error) { prompted = p; return false, nil }}
	oc, err := e.Execute(context.Background(), a, nil)
	if err != nil || oc != OutcomeCancelled || len(m.Ran) != 0 {
		t.Fatalf("oc=%v err=%v ran=%v", oc, err, m.RanLines())
	}
	if !strings.Contains(prompted, "Fail2ban") {
		t.Fatalf("prompt %q", prompted)
	}
}

func TestExecuteStopsOnFailure(t *testing.T) {
	m := exec.NewMockRunner()
	m.Errors["env DEBIAN_FRONTEND=noninteractive apt-get install"] = errors.New("apt failed")
	a, _ := DefaultRegistry().Find("nginx")
	e := &Engine{R: m, OS: ubuntu, Confirm: func(string) (bool, error) { return true, nil }}
	if _, err := e.Execute(context.Background(), a, nil); err == nil {
		t.Fatal("expected error")
	}
	if len(m.Ran) != 2 {
		t.Fatalf("expected to stop after failing install, ran %v", m.RanLines())
	}
}

func TestUnsupportedOS(t *testing.T) {
	m := exec.NewMockRunner()
	a, _ := DefaultRegistry().Find("nginx")
	e := &Engine{R: m, OS: exec.OSInfo{ID: "fedora"}, Confirm: func(string) (bool, error) { return true, nil }}
	if _, err := e.Execute(context.Background(), a, nil); !errors.Is(err, ErrUnsupportedOS) {
		t.Fatalf("expected ErrUnsupportedOS, got %v", err)
	}
	m.Dry = true
	if _, err := e.Execute(context.Background(), a, nil); err != nil {
		t.Fatalf("dry-run should be allowed on any OS: %v", err)
	}
}

func TestParamValidation(t *testing.T) {
	m := exec.NewMockRunner()
	m.Dry = true
	a, _ := DefaultRegistry().Find("ufw")
	e := &Engine{R: m, OS: ubuntu}
	if _, err := e.Execute(context.Background(), a, map[string]string{"ssh_port": "99999"}); err == nil {
		t.Fatal("expected invalid port error")
	}
	if _, err := e.Execute(context.Background(), a, map[string]string{"ssh_port": "2222"}); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, l := range m.PrintedLines() {
		if l == "ufw allow 2222/tcp" {
			found = true
		}
	}
	if !found {
		t.Fatalf("custom SSH port not used: %v", m.PrintedLines())
	}
}

func TestSSHHardeningWithIPAndLockoutProtection(t *testing.T) {
	t.Setenv("SSH_CONNECTION", "198.51.100.7 5555 10.0.0.1 22")
	m := exec.NewMockRunner()
	m.Dry = true
	a, _ := DefaultRegistry().Find("ssh-hardening")
	e := &Engine{R: m, OS: ubuntu}
	if _, err := e.Execute(context.Background(), a, map[string]string{"allow_ip": "203.0.113.1"}); err == nil {
		t.Fatal("expected lockout protection error")
	}
	if _, err := e.Execute(context.Background(), a, map[string]string{"allow_ip": "198.51.100.7"}); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(m.PrintedLines(), "\n")
	for _, want := range []string{"cp -a /etc/ssh/sshd_config", "ufw allow proto tcp from 198.51.100.7 to any port 22", "ufw --force enable"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in\n%s", want, joined)
		}
	}
}

func TestPortainerRequiresDocker(t *testing.T) {
	m := exec.NewMockRunner()
	a, _ := DefaultRegistry().Find("portainer")
	e := &Engine{R: m, OS: ubuntu, Confirm: func(string) (bool, error) { return true, nil }}
	if _, err := e.Execute(context.Background(), a, nil); err == nil || !strings.Contains(err.Error(), "Docker is required") {
		t.Fatalf("got %v", err)
	}
	m.Binaries["docker"] = true
	m.Errors["docker inspect"] = errors.New("no such container")
	if oc, err := e.Execute(context.Background(), a, nil); err != nil || oc != OutcomeApplied {
		t.Fatalf("oc=%v err=%v", oc, err)
	}
}

func TestDockerPlanUsesDistro(t *testing.T) {
	cmds, err := dockerPlan(context.Background(), Env{OS: exec.OSInfo{ID: "debian", VersionCodename: "bookworm", Arch: "arm64"}})
	if err != nil {
		t.Fatal(err)
	}
	var repo string
	for _, c := range cmds {
		if c.Name == "tee" {
			repo = c.Stdin
		}
	}
	if repo != "deb [arch=arm64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian bookworm stable\n" {
		t.Fatalf("repo %q", repo)
	}
}

func TestServiceStates(t *testing.T) {
	m := exec.NewMockRunner()
	m.Binaries["systemctl"] = true
	m.Responses["systemctl is-active docker"] = exec.Result{Stdout: "active\n"}
	m.Responses["systemctl is-active nginx"] = exec.Result{Stdout: "inactive\n"}
	m.Responses["systemctl list-unit-files nginx.service"] = exec.Result{Stdout: "nginx.service enabled enabled\n"}
	m.Responses["systemctl is-active caddy"] = exec.Result{Stdout: "inactive\n"} // unit file missing
	m.Responses["systemctl is-active sshd"] = exec.Result{Stdout: "active\n"}
	got := ServiceStates(context.Background(), m, KeyServices)
	states := map[string]string{}
	for _, s := range got {
		states[s.Name] = s.State
	}
	if states["Docker"] != "active" || states["Nginx"] != "inactive" || states["Caddy"] != "not installed" || states["SSH"] != "active" {
		t.Fatalf("%v", states)
	}
}

func TestPublicIP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("203.0.113.5\n")) }))
	defer srv.Close()
	if ip := PublicIP(context.Background(), srv.URL); ip != "203.0.113.5" {
		t.Fatalf("ip %q", ip)
	}
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("<html>")) }))
	defer bad.Close()
	if ip := PublicIP(context.Background(), bad.URL); ip != "" {
		t.Fatalf("expected empty, got %q", ip)
	}
}

func TestCollectSmoke(t *testing.T) {
	m := exec.NewMockRunner()
	st, err := Collect(context.Background(), m, CollectOptions{CPUSample: 10_000_000})
	if err != nil {
		t.Fatal(err)
	}
	if st.CPU.Threads <= 0 || len(st.Services) != len(KeyServices) {
		t.Fatalf("%+v", st)
	}
	for _, ip := range st.LocalIPs {
		if net.ParseIP(ip) == nil {
			t.Fatalf("bad ip %q", ip)
		}
	}
}
