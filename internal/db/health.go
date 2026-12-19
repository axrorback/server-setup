package db

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// HealthResult describes a protocol-level connectivity check.
type HealthResult struct {
	Engine  string        `json:"engine"`
	Address string        `json:"address"`
	Healthy bool          `json:"healthy"`
	Detail  string        `json:"detail"`
	Latency time.Duration `json:"latency_ns"`
}

// Health performs a lightweight, driver-free protocol handshake against the
// engine at host:port (port 0 = engine default). It never authenticates.
func Health(ctx context.Context, e Engine, host string, port int, timeout time.Duration) HealthResult {
	if host == "" {
		host = "127.0.0.1"
	}
	if port == 0 {
		port = e.Port
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	res := HealthResult{Engine: e.ID, Address: addr}
	start := time.Now()
	conn, err := (&net.Dialer{Timeout: timeout}).DialContext(ctx, "tcp", addr)
	if err != nil {
		res.Detail = "connection failed: " + err.Error()
		return res
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	var detail string
	switch e.ID {
	case "postgres":
		detail, err = probePostgres(conn)
	case "redis":
		detail, err = probeRedis(conn)
	case "mysql":
		detail, err = probeMySQL(conn)
	default:
		detail = "TCP port is accepting connections"
	}
	res.Latency = time.Since(start)
	if err != nil {
		res.Detail = err.Error()
		return res
	}
	res.Healthy, res.Detail = true, detail
	return res
}

// probePostgres sends an SSLRequest; any server answers with a single 'S' or 'N'.
func probePostgres(conn net.Conn) (string, error) {
	msg := make([]byte, 8)
	binary.BigEndian.PutUint32(msg[0:4], 8)
	binary.BigEndian.PutUint32(msg[4:8], 80877103)
	if _, err := conn.Write(msg); err != nil {
		return "", fmt.Errorf("write: %w", err)
	}
	b := make([]byte, 1)
	if _, err := io.ReadFull(conn, b); err != nil {
		return "", fmt.Errorf("no response to SSLRequest: %w", err)
	}
	switch b[0] {
	case 'S':
		return "PostgreSQL protocol OK (SSL supported)", nil
	case 'N':
		return "PostgreSQL protocol OK (SSL not enabled)", nil
	case 'E':
		return "", errors.New("server returned an error to SSLRequest")
	}
	return "", fmt.Errorf("unexpected response byte %q", b[0])
}

// probeRedis sends PING and accepts +PONG or an auth error (server alive).
func probeRedis(conn net.Conn) (string, error) {
	if _, err := conn.Write([]byte("PING\r\n")); err != nil {
		return "", fmt.Errorf("write: %w", err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return "", fmt.Errorf("no reply to PING: %w", err)
	}
	line = strings.TrimSpace(line)
	switch {
	case line == "+PONG":
		return "PONG", nil
	case strings.HasPrefix(line, "-NOAUTH"), strings.HasPrefix(line, "-WRONGPASS"):
		return "server alive (authentication required)", nil
	}
	return "", fmt.Errorf("unexpected reply %q", line)
}

// probeMySQL reads the initial handshake packet and extracts the version.
func probeMySQL(conn net.Conn) (string, error) {
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return "", fmt.Errorf("no handshake: %w", err)
	}
	n := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
	if n <= 1 || n > 1<<16 {
		return "", fmt.Errorf("invalid handshake length %d", n)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(conn, body); err != nil {
		return "", fmt.Errorf("short handshake: %w", err)
	}
	switch body[0] {
	case 0x0a:
		ver := body[1:]
		if i := bytes.IndexByte(ver, 0); i >= 0 {
			ver = ver[:i]
		}
		return "handshake OK, server " + string(ver), nil
	case 0xff:
		msg := ""
		if len(body) > 3 {
			msg = string(body[3:])
		}
		return "", fmt.Errorf("server refused connection: %s", strings.TrimLeft(msg, "#0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"))
	}
	return "", fmt.Errorf("unsupported protocol version %d", body[0])
}
