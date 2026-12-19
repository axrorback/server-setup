# axror

`axror` is a Linux server administration and developer CLI written in Go. One binary covers
the day-to-day jobs on a fresh VPS: a system dashboard, firewall and SSH lockdown, a fast
port scanner, hashing tools, database checks, and guided provisioning for Ubuntu/Debian.

- **Safe by default.** Every system change shows the exact commands and asks before it runs.
  `--dry-run` prints the commands and changes nothing.
- **Idempotent.** Setup actions check whether software is already installed and skip it.
- **Scriptable.** `--json` gives machine-readable output, and `--yes` skips the prompts.
- **Interactive when you want it.** Run a group command with no subcommand to get a numbered
  menu (arrow keys or 1–9).

## Installation

Requires Go 1.26+ to build. The resulting binary is static and has no runtime dependencies.

```bash
# from source
git clone https://github.com/axrorback/server-setup.git
cd server-setup
make build              # ./axror
sudo make install       # /usr/local/bin/axror

# or with go install
go install github.com/axrorback/server-setup/cmd/axror@latest

# cross-compile for servers
make release            # dist/axror-linux-amd64, dist/axror-linux-arm64
```

Commands that change the system call `sudo` automatically when you are not root.

## Command tree

```
axror
├── version                                   build info (--json)
├── server                                    dashboard (same as `server status`)
│   ├── status [--no-public-ip]               host, CPU, load, RAM/swap, disks, services
│   └── setup [category/action]               interactive provisioning menu
│         [--list] [--force] [--param k=v]
├── network                                   interactive menu
│   ├── ports                                 listening TCP/UDP ports with PID & process
│   ├── scan <host> [--ports 1-1024]          concurrent TCP connect scanner
│   │     [--timeout 500ms] [--workers 200]
│   ├── ufw                                   interactive menu
│   │   ├── status                            parsed UFW status and rules
│   │   ├── allow <port> [--proto] [--from]   open a port (optionally for one IP/CIDR)
│   │   └── deny  <port> [--proto] [--from]   block a port
│   └── ssh-lockdown --allow-ip <ip>[,ip]     allow SSH only from given IPs
│         [--port 22] [--force]
├── hashing                                   interactive menu
│   ├── text <string|-> --algo <md5|sha1|sha256|sha512|bcrypt|argon2>
│   ├── file <path>     --algo <md5|sha1|sha256|sha512>
│   ├── verify <hash> <input>                 bcrypt / argon2id / hex checksum
│   └── genpass [--length 24] [--symbols] [--count N] [--token BYTES]
└── db                                        interactive menu
    ├── status                                installed, service, version, port, memory
    ├── install [engine] [--method apt|docker] [--public]
    └── health <postgres|redis|mysql|mongodb> [--host] [--port] [--timeout]

Global flags:  -n/--dry-run   --json   -v/--verbose   -y/--yes
```

## Usage examples

### Server dashboard

```bash
axror server
axror server --json | jq '.memory.used_percent'
axror server status --no-public-ip     # no outbound request
```

### Network

```bash
sudo axror network ports
axror network scan 10.0.0.5 --ports 22,80,443,5432,8000-8100 --timeout 300ms
axror network ufw status
axror network ufw allow 443 --proto tcp
axror network ufw allow 5432 --proto tcp --from 10.0.0.0/24
axror network ufw deny 23

# Restrict SSH to your office IP and a VPN range (previews first, then asks)
axror network ssh-lockdown --allow-ip 203.0.113.7,10.8.0.0/24
axror network ssh-lockdown --allow-ip 203.0.113.7 --port 2222 --dry-run
```

`ssh-lockdown` has three safeguards:

1. It refuses to run if the IP of your current SSH session (`$SSH_CONNECTION`) is not covered
   by `--allow-ip`. Pass `--force` only if you know you have another way in.
2. It adds the allow rules for your trusted IPs **before** it removes the open `22/tcp` / `OpenSSH`
   rules, so SSH is never left unreachable.
3. It always asks for confirmation unless you pass `--yes`.

### Hashing

```bash
axror hashing text 'hello' --algo sha256
axror hashing text 'S3cret!' --algo argon2        # $argon2id$v=19$m=65536,t=3,p=2$...
echo -n 'S3cret!' | axror hashing text - --algo bcrypt   # keeps it out of shell history
axror hashing file ./backup.tar.gz --algo sha512  # sha512sum-compatible output
axror hashing verify '$2a$12$...' 'S3cret!'        # exit code 1 on mismatch
axror hashing verify e3b0c442...b855 ./file.iso    # checksum of a file
axror hashing genpass --length 32 --symbols --count 5
axror hashing genpass --token 32                  # 64 hex chars
```

### Databases

```bash
axror db status
axror db health postgres                # driver-free protocol handshake, no credentials
axror db health redis --host 10.0.0.7 --port 6380
axror db install                        # menu: engine + apt/docker
axror db install postgres               # apt
axror db install redis --method docker  # container bound to 127.0.0.1:6379
```

Docker installs bind to `127.0.0.1` unless you pass `--public`. Where an engine needs an admin
password, `axror` generates a strong one and prints it once.

### Server setup (Ubuntu/Debian)

```bash
axror server setup                       # nested numbered menu
axror server setup --list                # all action IDs and their parameters
axror server setup web/nginx --dry-run   # print exact commands only
axror server setup security/ufw --param ssh_port=2222 --yes
```

| # | Category | Actions |
|---|----------|---------|
| 1 | Web Servers | Nginx · Caddy (official repo) |
| 2 | Containers & Orchestration | Docker Engine + Compose plugin (official repo) · Portainer CE |
| 3 | Security & Hardening | UFW (deny in / allow out / allow SSH) · Fail2ban (sshd jail) · SSH hardening |
| 4 | Databases | PostgreSQL · Redis · MySQL/MariaDB |
| 5 | Dev & Ops Essentials | Base pack (curl, git, htop, tmux, jq, unzip) · Go · uv (Python) |

SSH hardening backs up `/etc/ssh/sshd_config`. It then writes a drop-in file
`/etc/ssh/sshd_config.d/99-axror-hardening.conf` that sets `PermitRootLogin prohibit-password`,
and optionally disables password logins. It checks the result with `sshd -t` and reverts the
drop-in if the check fails. It only reloads the daemon after the check passes. It can also
restrict SSH to one IP with the same lockout protection as `ssh-lockdown`.

## Architecture

```
cmd/axror/main.go        entrypoint (signal-aware context)
internal/cli/            Cobra commands: root, network, hashing, db, server, setup
internal/exec/           Runner interface, ShellRunner (dry-run, sudo), MockRunner, OS detection
internal/network/        port listing (gopsutil), concurrent scanner, UFW + SSH plan builders
internal/hashing/        digests, bcrypt, argon2id (PHC), verification, password generation
internal/db/             engine catalogue, status checker, protocol health probes, install plans
internal/server/         status collector, setup registry and idempotent execution engine
internal/ui/             Lip Gloss styles, tables, bars, spinner, Bubble Tea menu, huh prompts
```

Design choices:

- **All side effects go through `exec.Runner`.** `Run` changes the system: it is printed
  instead of executed under `--dry-run`. `Query` is read-only and always runs, so status checks
  still work during a dry run. Tests use `exec.MockRunner`, which records commands and returns
  canned output, so the whole suite runs on macOS or Linux without touching the host.
- **Plans are data.** UFW, SSH, database and setup actions return `[]exec.Command`. That makes
  them easy to preview, test exactly, and print with `--dry-run`.
- **Setup is a registry.** Adding software means adding an `Action` with `Check` (idempotency)
  and `Plan` (commands) to `internal/server/registry.go`. The menu, `--list`, dry-run and
  confirmation all work for it automatically.
- **Prompts are behind `ui.Prompter`.** On a TTY you get a Bubble Tea menu and huh prompts. On
  pipes and in CI you get a line-based fallback, and tests use a fake prompter.

## Development

```bash
make test     # go test -race ./...
make lint     # gofmt check + go vet (+ golangci-lint if installed)
make cover    # coverage summary
make build
```

CI (`.github/workflows/ci.yml`) runs gofmt, vet, tests with the race detector, and the build on
Ubuntu and macOS, followed by a cross-compile for linux/amd64 and linux/arm64.
