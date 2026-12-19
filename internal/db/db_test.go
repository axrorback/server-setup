package db

import (
	"context"
	"encoding/binary"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/axrorback/server-setup/internal/exec"
)

func fakeServer(t *testing.T, handle func(net.Conn)) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); handle(c) }()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func mustEngine(t *testing.T, id string) Engine {
	t.Helper()
	e, err := Lookup(id)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestLookup(t *testing.T) {
	for in, want := range map[string]string{"postgresql": "postgres", "PG": "postgres", "mariadb": "mysql", "redis": "redis", "mongo": "mongodb"} {
		if e := mustEngine(t, in); e.ID != want {
			t.Errorf("%s -> %s", in, e.ID)
		}
	}
	if _, err := Lookup("oracle"); err == nil {
		t.Fatal("expected error")
	}
}

func TestHealthRedis(t *testing.T) {
	port := fakeServer(t, func(c net.Conn) {
		buf := make([]byte, 64)
		n, _ := c.Read(buf)
		if strings.HasPrefix(string(buf[:n]), "PING") {
			c.Write([]byte("+PONG\r\n"))
		}
	})
	r := Health(context.Background(), mustEngine(t, "redis"), "127.0.0.1", port, time.Second)
	if !r.Healthy || r.Detail != "PONG" {
		t.Fatalf("%+v", r)
	}
	auth := fakeServer(t, func(c net.Conn) {
		c.Read(make([]byte, 64))
		c.Write([]byte("-NOAUTH Authentication required.\r\n"))
	})
	if r := Health(context.Background(), mustEngine(t, "redis"), "127.0.0.1", auth, time.Second); !r.Healthy {
		t.Fatalf("auth-required redis should be healthy: %+v", r)
	}
}

func TestHealthPostgres(t *testing.T) {
	port := fakeServer(t, func(c net.Conn) {
		msg := make([]byte, 8)
		if _, err := c.Read(msg); err != nil {
			return
		}
		if binary.BigEndian.Uint32(msg[4:]) == 80877103 {
			c.Write([]byte{'N'})
		}
	})
	r := Health(context.Background(), mustEngine(t, "postgres"), "127.0.0.1", port, time.Second)
	if !r.Healthy || !strings.Contains(r.Detail, "SSL not enabled") {
		t.Fatalf("%+v", r)
	}
}

func TestHealthMySQL(t *testing.T) {
	port := fakeServer(t, func(c net.Conn) {
		body := append([]byte{0x0a}, []byte("10.11.6-MariaDB\x00rest-of-handshake")...)
		hdr := []byte{byte(len(body)), byte(len(body) >> 8), byte(len(body) >> 16), 0}
		c.Write(append(hdr, body...))
	})
	r := Health(context.Background(), mustEngine(t, "mysql"), "127.0.0.1", port, time.Second)
	if !r.Healthy || !strings.Contains(r.Detail, "10.11.6-MariaDB") {
		t.Fatalf("%+v", r)
	}
	denied := fakeServer(t, func(c net.Conn) {
		body := append([]byte{0xff, 0x6a, 0x04}, []byte("Host is not allowed")...)
		c.Write(append([]byte{byte(len(body)), 0, 0, 0}, body...))
	})
	if r := Health(context.Background(), mustEngine(t, "mysql"), "127.0.0.1", denied, time.Second); r.Healthy || !strings.Contains(r.Detail, "not allowed") {
		t.Fatalf("%+v", r)
	}
}

func TestHealthUnreachableAndGarbage(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	if r := Health(context.Background(), mustEngine(t, "redis"), "127.0.0.1", closed, 500*time.Millisecond); r.Healthy {
		t.Fatal("closed port reported healthy")
	}
	garbage := fakeServer(t, func(c net.Conn) { c.Read(make([]byte, 64)); c.Write([]byte("HTTP/1.1 400 Bad Request\r\n")) })
	if r := Health(context.Background(), mustEngine(t, "redis"), "127.0.0.1", garbage, time.Second); r.Healthy {
		t.Fatalf("non-redis server reported healthy: %+v", r)
	}
	silent := fakeServer(t, func(c net.Conn) { time.Sleep(2 * time.Second) })
	if r := Health(context.Background(), mustEngine(t, "postgres"), "127.0.0.1", silent, 200*time.Millisecond); r.Healthy {
		t.Fatal("silent server reported healthy")
	}
}

func TestParseVersion(t *testing.T) {
	cases := map[string]string{
		"psql (PostgreSQL) 16.4 (Ubuntu 16.4-0ubuntu0.24.04.2)":                       "16.4",
		"mysqld  Ver 10.11.6-MariaDB-0+deb12u1 for debian-linux-gnu on x86_64":        "10.11.6",
		"Redis server v=7.0.15 sha=00000000:0 malloc=jemalloc-5.3.0 bits=64 build=..": "7.0.15",
		"db version v8.0.3\nBuild Info: {":                                            "8.0.3",
		"nothing here":                                                                "",
	}
	for in, want := range cases {
		if got := ParseVersion(in); got != want {
			t.Errorf("ParseVersion(%q)=%q want %q", in, got, want)
		}
	}
}

func TestCheckerStatus(t *testing.T) {
	port := fakeServer(t, func(net.Conn) {})
	m := exec.NewMockRunner()
	m.Binaries["redis-server"] = true
	m.Responses["redis-server --version"] = exec.Result{Stdout: "Redis server v=7.2.4 sha=0"}
	m.Responses["systemctl is-active redis-server"] = exec.Result{Stdout: "active\n"}
	e := mustEngine(t, "redis")
	e.Port = port
	c := Checker{R: m, Memory: func(_ context.Context, names []string) uint64 {
		if names[0] != "redis-server" {
			return 0
		}
		return 8 * 1024 * 1024
	}}
	st := c.Status(context.Background(), e)
	if !st.Installed || st.Version != "7.2.4" || st.State != "active" || st.Service != "redis-server" || !st.Listening || st.MemoryMB != 8 {
		t.Fatalf("%+v", st)
	}

	missing := c.Status(context.Background(), mustEngine(t, "mongodb"))
	if missing.Installed || missing.State == "active" {
		t.Fatalf("%+v", missing)
	}
}

func TestInstallPlanApt(t *testing.T) {
	cmds, err := InstallPlan(mustEngine(t, "postgres"), InstallOptions{Method: MethodApt})
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, c := range cmds {
		lines = append(lines, c.String())
	}
	got := strings.Join(lines, "\n")
	want := "sudo apt-get update\nsudo env DEBIAN_FRONTEND=noninteractive apt-get install -y postgresql postgresql-contrib\nsudo systemctl enable --now postgresql\nsystemctl is-active postgresql"
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
	my, _ := InstallPlan(mustEngine(t, "mysql"), InstallOptions{Method: MethodApt})
	if my[2].String() != "sudo systemctl enable --now mariadb" {
		t.Fatalf("mysql enable %q", my[2])
	}
}

func TestInstallPlanMongoApt(t *testing.T) {
	cmds, err := InstallPlan(mustEngine(t, "mongodb"), InstallOptions{Method: MethodApt, OS: exec.OSInfo{ID: "ubuntu", VersionCodename: "noble"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cmds[2].Stdin, "https://repo.mongodb.org/apt/ubuntu noble/mongodb-org/8.0 multiverse") {
		t.Fatalf("repo %q", cmds[2].Stdin)
	}
	if _, err := InstallPlan(mustEngine(t, "mongodb"), InstallOptions{Method: MethodApt}); err == nil {
		t.Fatal("expected error without codename")
	}
}

func TestInstallPlanDocker(t *testing.T) {
	cmds, err := InstallPlan(mustEngine(t, "postgres"), InstallOptions{Method: MethodDocker, Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	run := cmds[1].String()
	for _, part := range []string{"docker run -d --name axror-postgres", "-p 127.0.0.1:5432:5432", "-e POSTGRES_PASSWORD=pw", "postgres:17", "axror-postgres-data:/var/lib/postgresql/data"} {
		if !strings.Contains(run, part) {
			t.Errorf("%q missing %q", run, part)
		}
	}
	if _, err := InstallPlan(mustEngine(t, "mysql"), InstallOptions{Method: MethodDocker}); err == nil {
		t.Fatal("expected password error")
	}
	redis, _ := InstallPlan(mustEngine(t, "redis"), InstallOptions{Method: MethodDocker, Public: true})
	if !strings.Contains(redis[1].String(), "-p "+strconv.Itoa(6379)+":6379") {
		t.Fatalf("public bind %q", redis[1])
	}
	if _, err := InstallPlan(mustEngine(t, "redis"), InstallOptions{Method: "snap"}); err == nil {
		t.Fatal("expected unknown method error")
	}
}
