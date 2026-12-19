// Package db detects, health-checks and installs common databases
// (PostgreSQL, MySQL/MariaDB, Redis, MongoDB).
package db

import (
	"context"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/axrorback/server-setup/internal/exec"
)

// Engine describes a database server.
type Engine struct {
	// ID is the short name used on the command line.
	ID   string
	Name string
	// Services are candidate systemd unit names, in preference order.
	Services []string
	// Binaries are candidate executables, in preference order.
	Binaries []string
	// VersionArgs is passed to the first binary found.
	VersionArgs []string
	// Processes are process names used to sum memory usage.
	Processes []string
	Port      int
	// AptPackages installs the engine from the distribution repositories.
	AptPackages []string
	// DockerImage is used for the Docker install method.
	DockerImage string
	// DockerDataDir is the data directory inside the container.
	DockerDataDir string
	// DockerEnv returns container environment for a generated password.
	DockerEnv func(password string) []string
}

// Engines returns the supported engines in display order.
func Engines() []Engine {
	return []Engine{
		{
			ID: "postgres", Name: "PostgreSQL",
			Services: []string{"postgresql"}, Binaries: []string{"postgres", "psql"},
			VersionArgs: []string{"--version"}, Processes: []string{"postgres"}, Port: 5432,
			AptPackages: []string{"postgresql", "postgresql-contrib"},
			DockerImage: "postgres:17", DockerDataDir: "/var/lib/postgresql/data",
			DockerEnv: func(pw string) []string { return []string{"POSTGRES_PASSWORD=" + pw} },
		},
		{
			ID: "mysql", Name: "MySQL / MariaDB",
			Services: []string{"mysql", "mariadb"}, Binaries: []string{"mysqld", "mariadbd", "mysql", "mariadb"},
			VersionArgs: []string{"--version"}, Processes: []string{"mysqld", "mariadbd"}, Port: 3306,
			AptPackages: []string{"mariadb-server"},
			DockerImage: "mariadb:11", DockerDataDir: "/var/lib/mysql",
			DockerEnv: func(pw string) []string { return []string{"MARIADB_ROOT_PASSWORD=" + pw} },
		},
		{
			ID: "redis", Name: "Redis",
			Services: []string{"redis-server", "redis"}, Binaries: []string{"redis-server", "redis-cli"},
			VersionArgs: []string{"--version"}, Processes: []string{"redis-server"}, Port: 6379,
			AptPackages: []string{"redis-server"},
			DockerImage: "redis:7", DockerDataDir: "/data",
		},
		{
			ID: "mongodb", Name: "MongoDB",
			Services: []string{"mongod", "mongodb"}, Binaries: []string{"mongod"},
			VersionArgs: []string{"--version"}, Processes: []string{"mongod"}, Port: 27017,
			DockerImage: "mongo:8", DockerDataDir: "/data/db",
			DockerEnv: func(pw string) []string {
				return []string{"MONGO_INITDB_ROOT_USERNAME=admin", "MONGO_INITDB_ROOT_PASSWORD=" + pw}
			},
		},
	}
}

// Lookup finds an engine by ID or common alias.
func Lookup(id string) (Engine, error) {
	aliases := map[string]string{
		"postgresql": "postgres", "pg": "postgres", "psql": "postgres",
		"mariadb": "mysql", "mongo": "mongodb",
	}
	id = strings.ToLower(strings.TrimSpace(id))
	if a, ok := aliases[id]; ok {
		id = a
	}
	for _, e := range Engines() {
		if e.ID == id {
			return e, nil
		}
	}
	return Engine{}, fmt.Errorf("unknown database %q (postgres, mysql, redis, mongodb)", id)
}

// EngineStatus is the observed state of one engine.
type EngineStatus struct {
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	Installed bool    `json:"installed"`
	Service   string  `json:"service,omitempty"`
	State     string  `json:"state"`
	Version   string  `json:"version,omitempty"`
	Port      int     `json:"port"`
	Listening bool    `json:"listening"`
	MemoryMB  float64 `json:"memory_mb"`
}

// MemoryFunc returns the summed RSS (bytes) of processes with the given names.
type MemoryFunc func(ctx context.Context, names []string) uint64

// Checker collects EngineStatus values.
type Checker struct {
	R exec.Runner
	// Memory may be nil (memory is then reported as 0).
	Memory MemoryFunc
	// DialTimeout for the listening probe.
	DialTimeout time.Duration
	// Host for the listening probe (default 127.0.0.1).
	Host string
}

var versionRe = regexp.MustCompile(`\d+\.\d+(\.\d+)?`)

// Status inspects a single engine.
func (c Checker) Status(ctx context.Context, e Engine) EngineStatus {
	st := EngineStatus{ID: e.ID, Name: e.Name, Port: e.Port, State: "not installed"}
	for _, b := range e.Binaries {
		if _, err := c.R.LookPath(b); err == nil {
			st.Installed = true
			if res, err := c.R.Query(ctx, exec.Cmd(b, e.VersionArgs...)); err == nil {
				st.Version = ParseVersion(res.Stdout + res.Stderr)
			}
			break
		}
	}
	for _, svc := range e.Services {
		res, _ := c.R.Query(ctx, exec.Cmd("systemctl", "is-active", svc))
		state := strings.TrimSpace(res.Stdout)
		if state == "" || state == "unknown" {
			continue
		}
		st.Service, st.State = svc, state
		if state == "active" {
			break
		}
	}
	if st.Service == "" && st.Installed {
		st.State = "unknown"
	}
	host := c.Host
	if host == "" {
		host = "127.0.0.1"
	}
	timeout := c.DialTimeout
	if timeout <= 0 {
		timeout = 300 * time.Millisecond
	}
	if conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(e.Port))); err == nil {
		conn.Close()
		st.Listening = true
		if !st.Installed {
			// e.g. running in Docker: reachable but no local binary
			st.State = "listening (container?)"
		}
	}
	if c.Memory != nil {
		st.MemoryMB = float64(c.Memory(ctx, e.Processes)) / (1024 * 1024)
	}
	return st
}

// StatusAll inspects every engine.
func (c Checker) StatusAll(ctx context.Context) []EngineStatus {
	var out []EngineStatus
	for _, e := range Engines() {
		out = append(out, c.Status(ctx, e))
	}
	return out
}

// ParseVersion extracts the first dotted version number from s.
func ParseVersion(s string) string {
	// MariaDB prints "mysqld  Ver 10.11.6-MariaDB..."; prefer the token after "Ver"/"version".
	lower := strings.ToLower(s)
	for _, marker := range []string{" ver ", "version v", "version "} {
		if i := strings.Index(lower, marker); i >= 0 {
			if v := versionRe.FindString(s[i:]); v != "" {
				return v
			}
		}
	}
	return versionRe.FindString(s)
}
