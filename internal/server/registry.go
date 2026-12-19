package server

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/axrorback/server-setup/internal/db"
	"github.com/axrorback/server-setup/internal/exec"
	"github.com/axrorback/server-setup/internal/network"
)

func binCheck(bins ...string) func(context.Context, Env) (bool, error) {
	return func(_ context.Context, env Env) (bool, error) { return env.Installed(bins...), nil }
}

func static(cmds ...exec.Command) func(context.Context, Env) ([]exec.Command, error) {
	return func(context.Context, Env) ([]exec.Command, error) { return cmds, nil }
}

// BasePackages are installed by the "Base pack" action.
var BasePackages = []string{"curl", "git", "htop", "tmux", "jq", "unzip"}

// DefaultRegistry returns the setup menu.
func DefaultRegistry() Registry {
	return Registry{Categories: []Category{
		{ID: "web", Title: "Web Servers", Actions: []Action{
			{
				ID: "nginx", Name: "Nginx", Description: "install, enable and verify Nginx",
				Check: binCheck("nginx"),
				Plan: static(
					db.AptUpdate(), db.AptInstall("nginx"),
					exec.Sudo("systemctl", "enable", "--now", "nginx"),
					exec.Sudo("nginx", "-t").Describe("verify configuration"),
					exec.Cmd("systemctl", "is-active", "nginx").Describe("verify service"),
				),
			},
			{
				ID: "caddy", Name: "Caddy", Description: "official Caddy apt repository, install and enable",
				Check: binCheck("caddy"),
				Plan: static(
					db.AptInstall("debian-keyring", "debian-archive-keyring", "apt-transport-https", "curl", "gnupg"),
					exec.Shell("curl -1sLf https://dl.cloudsmith.io/public/caddy/stable/gpg.key | gpg --dearmor --yes -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg"),
					exec.Shell("curl -1sLf https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt | tee /etc/apt/sources.list.d/caddy-stable.list"),
					exec.Sudo("chmod", "o+r", "/usr/share/keyrings/caddy-stable-archive-keyring.gpg", "/etc/apt/sources.list.d/caddy-stable.list"),
					db.AptUpdate(), db.AptInstall("caddy"),
					exec.Sudo("systemctl", "enable", "--now", "caddy"),
					exec.Cmd("systemctl", "is-active", "caddy").Describe("verify service"),
				),
			},
		}},
		{ID: "containers", Title: "Containers & Orchestration", Actions: []Action{
			{
				ID: "docker", Name: "Docker Engine + Compose", Description: "official Docker apt repository with the Compose plugin",
				Check: func(ctx context.Context, env Env) (bool, error) {
					if !env.Installed("docker") {
						return false, nil
					}
					_, err := env.R.Query(ctx, exec.Cmd("docker", "compose", "version"))
					return err == nil, nil
				},
				Plan: dockerPlan,
			},
			{
				ID: "portainer", Name: "Portainer CE", Description: "Portainer container on https://<server>:9443",
				Check: func(ctx context.Context, env Env) (bool, error) {
					if !env.Installed("docker") {
						return false, nil
					}
					_, err := env.R.Query(ctx, exec.Sudo("docker", "inspect", "--type", "container", "portainer"))
					return err == nil, nil
				},
				Plan: func(_ context.Context, env Env) ([]exec.Command, error) {
					if !env.Installed("docker") && !env.R.DryRun() {
						return nil, errors.New("Docker is required first (Containers → Docker Engine)")
					}
					return []exec.Command{
						exec.Sudo("docker", "volume", "create", "portainer_data"),
						exec.Sudo("docker", "run", "-d", "-p", "8000:8000", "-p", "9443:9443", "--name", "portainer",
							"--restart=always", "-v", "/var/run/docker.sock:/var/run/docker.sock",
							"-v", "portainer_data:/data", "portainer/portainer-ce:lts"),
					}, nil
				},
			},
		}},
		{ID: "security", Title: "Security & Hardening", Actions: []Action{
			{
				ID: "ufw", Name: "UFW Firewall", Description: "deny incoming, allow outgoing, allow SSH",
				Params: []Param{{Key: "ssh_port", Label: "SSH port to keep open", Default: "22", Validate: validatePort}},
				Check: func(ctx context.Context, env Env) (bool, error) {
					if !env.Installed("ufw") {
						return false, nil
					}
					res, err := env.R.Query(ctx, exec.Sudo("ufw", "status"))
					return err == nil && strings.Contains(res.Stdout, "Status: active"), nil
				},
				Plan: func(_ context.Context, env Env) ([]exec.Command, error) {
					port := env.Params["ssh_port"]
					return []exec.Command{
						db.AptInstall("ufw"),
						exec.Sudo("ufw", "default", "deny", "incoming"),
						exec.Sudo("ufw", "default", "allow", "outgoing"),
						exec.Sudo("ufw", "allow", port+"/tcp").Describe("keep SSH reachable"),
						exec.Sudo("ufw", "--force", "enable"),
						exec.Sudo("ufw", "status", "verbose"),
					}, nil
				},
			},
			{
				ID: "fail2ban", Name: "Fail2ban", Description: "install with a basic sshd jail",
				Check: func(_ context.Context, env Env) (bool, error) {
					return env.Installed("fail2ban-client"), nil
				},
				Plan: static(
					db.AptInstall("fail2ban"),
					exec.Sudo("tee", Fail2banJailPath).WithStdin(Fail2banJail),
					exec.Sudo("systemctl", "enable", "fail2ban"),
					exec.Sudo("systemctl", "restart", "fail2ban"),
					exec.Sudo("fail2ban-client", "status", "sshd").Describe("verify jail"),
				),
			},
			{
				ID: "ssh-hardening", Name: "SSH Hardening", Description: "back up sshd_config, disable root password login, optionally restrict SSH to an IP",
				Params: []Param{
					{Key: "allow_ip", Label: "Restrict SSH to IP/CIDR (empty = no firewall restriction)", Optional: true, Validate: network.ValidateSource},
					{Key: "ssh_port", Label: "SSH port", Default: "22", Validate: validatePort},
					{Key: "disable_password", Label: "Disable password authentication for all users? (yes/no)", Default: "no", Validate: validateYesNo},
				},
				Check: func(_ context.Context, env Env) (bool, error) {
					// Re-running is safe (drop-in is overwritten), and the IP
					// restriction may change, so never report as done.
					return false, nil
				},
				Plan: func(_ context.Context, env Env) ([]exec.Command, error) {
					cmds := network.SSHHardenPlan(network.SSHHardenOptions{DisablePasswordAuth: isYes(env.Params["disable_password"])})
					if ip := env.Params["allow_ip"]; ip != "" {
						port, _ := strconv.Atoi(env.Params["ssh_port"])
						lock, err := network.SSHLockdownPlan(network.LockdownOptions{
							Port: port, AllowedIPs: []string{ip}, ClientIP: network.CurrentSSHClientIP(),
						})
						if err != nil {
							return nil, err
						}
						if !env.Installed("ufw") {
							cmds = append(cmds, db.AptInstall("ufw"))
						}
						cmds = append(cmds, lock...)
					}
					return cmds, nil
				},
			},
		}},
		{ID: "databases", Title: "Databases", Actions: []Action{
			dbAction("postgres", "PostgreSQL"),
			dbAction("redis", "Redis"),
			dbAction("mysql", "MySQL / MariaDB"),
		}},
		{ID: "dev", Title: "Dev & Ops Essentials", Actions: []Action{
			{
				ID: "base", Name: "Base pack", Description: strings.Join(BasePackages, ", "),
				Check: binCheck(BasePackages...),
				Plan:  static(db.AptUpdate(), db.AptInstall(BasePackages...)),
			},
			{
				ID: "go", Name: "Go", Description: "latest stable Go into /usr/local/go",
				Check: func(_ context.Context, env Env) (bool, error) {
					return env.Installed("go") || env.Installed("/usr/local/go/bin/go"), nil
				},
				Plan: func(_ context.Context, env Env) ([]exec.Command, error) {
					arch := goArch(env.OS.Arch)
					if arch == "" {
						return nil, fmt.Errorf("unsupported architecture %q", env.OS.Arch)
					}
					return []exec.Command{
						exec.Shell(`set -e; V=$(curl -fsSL "https://go.dev/VERSION?m=text" | head -n1); ` +
							`curl -fsSL "https://go.dev/dl/${V}.linux-` + arch + `.tar.gz" -o /tmp/go.tgz; ` +
							`rm -rf /usr/local/go; tar -C /usr/local -xzf /tmp/go.tgz; rm -f /tmp/go.tgz`),
						exec.Sudo("tee", "/etc/profile.d/go.sh").WithStdin("export PATH=$PATH:/usr/local/go/bin\n"),
						exec.Cmd("/usr/local/go/bin/go", "version").Describe("verify"),
					}, nil
				},
			},
			{
				ID: "uv", Name: "uv (Python)", Description: "Astral uv installer for the current user",
				Check: func(_ context.Context, env Env) (bool, error) { return env.Installed("uv"), nil },
				Plan: static(
					exec.Cmd("sh", "-c", "curl -LsSf https://astral.sh/uv/install.sh | sh").Describe("install uv into ~/.local/bin"),
				),
			},
		}},
	}}
}

// Fail2banJailPath is the jail file written by the Fail2ban action.
const Fail2banJailPath = "/etc/fail2ban/jail.d/axror-sshd.local"

// Fail2banJail is a conservative sshd jail.
const Fail2banJail = `# Managed by axror
[sshd]
enabled  = true
port     = ssh
backend  = systemd
maxretry = 5
findtime = 10m
bantime  = 1h
`

func dbAction(id, name string) Action {
	e, err := db.Lookup(id)
	if err != nil {
		panic(err)
	}
	return Action{
		ID: id, Name: name, Description: "install from apt and enable the service",
		Check: func(_ context.Context, env Env) (bool, error) {
			for _, b := range e.Binaries {
				if env.Installed(b) {
					return true, nil
				}
			}
			return false, nil
		},
		Plan: func(_ context.Context, env Env) ([]exec.Command, error) {
			return db.InstallPlan(e, db.InstallOptions{Method: db.MethodApt, OS: env.OS})
		},
	}
}

func dockerPlan(_ context.Context, env Env) ([]exec.Command, error) {
	distro := env.OS.AptDistro()
	codename := env.OS.VersionCodename
	if codename == "" {
		return nil, errors.New("could not detect distribution codename")
	}
	arch := map[string]string{"amd64": "amd64", "arm64": "arm64", "arm": "armhf"}[env.OS.Arch]
	if arch == "" {
		arch = env.OS.Arch
	}
	repo := fmt.Sprintf("deb [arch=%s signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/%s %s stable\n",
		arch, distro, codename)
	return []exec.Command{
		db.AptUpdate(),
		db.AptInstall("ca-certificates", "curl"),
		exec.Sudo("install", "-m", "0755", "-d", "/etc/apt/keyrings"),
		exec.Sudo("curl", "-fsSL", "https://download.docker.com/linux/"+distro+"/gpg", "-o", "/etc/apt/keyrings/docker.asc"),
		exec.Sudo("chmod", "a+r", "/etc/apt/keyrings/docker.asc"),
		exec.Sudo("tee", "/etc/apt/sources.list.d/docker.list").WithStdin(repo),
		db.AptUpdate(),
		db.AptInstall("docker-ce", "docker-ce-cli", "containerd.io", "docker-buildx-plugin", "docker-compose-plugin"),
		exec.Sudo("systemctl", "enable", "--now", "docker"),
		exec.Sudo("docker", "compose", "version").Describe("verify Compose plugin"),
	}, nil
}

func goArch(a string) string {
	switch a {
	case "amd64", "arm64", "386", "ppc64le", "s390x", "riscv64":
		return a
	case "arm":
		return "armv6l"
	}
	return ""
}

func validatePort(s string) error { _, err := network.ParsePort(s); return err }

func validateYesNo(s string) error {
	switch strings.ToLower(s) {
	case "y", "yes", "n", "no":
		return nil
	}
	return errors.New("answer yes or no")
}

func isYes(s string) bool { s = strings.ToLower(s); return s == "y" || s == "yes" }
