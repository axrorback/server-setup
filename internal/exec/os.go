package exec

import (
	"bufio"
	"io"
	"os"
	"runtime"
	"strings"
)

// OSInfo describes the running Linux distribution (from /etc/os-release).
type OSInfo struct {
	ID              string `json:"id"`
	IDLike          string `json:"id_like,omitempty"`
	VersionID       string `json:"version_id,omitempty"`
	VersionCodename string `json:"version_codename,omitempty"`
	PrettyName      string `json:"pretty_name,omitempty"`
	GOOS            string `json:"goos"`
	Arch            string `json:"arch"`
}

// IsDebianFamily reports whether apt-based provisioning is supported.
func (o OSInfo) IsDebianFamily() bool {
	if o.ID == "debian" || o.ID == "ubuntu" {
		return true
	}
	for _, f := range strings.Fields(o.IDLike) {
		if f == "debian" || f == "ubuntu" {
			return true
		}
	}
	return false
}

// AptDistro returns the distribution name used by third-party apt repos
// ("ubuntu" or "debian").
func (o OSInfo) AptDistro() string {
	if o.ID == "ubuntu" || strings.Contains(o.IDLike, "ubuntu") {
		return "ubuntu"
	}
	return "debian"
}

// DetectOS reads /etc/os-release (or /usr/lib/os-release).
func DetectOS() OSInfo {
	for _, p := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		info := ParseOSRelease(f)
		f.Close()
		return info
	}
	return OSInfo{ID: runtime.GOOS, GOOS: runtime.GOOS, Arch: runtime.GOARCH}
}

// ParseOSRelease parses the os-release key=value format.
func ParseOSRelease(r io.Reader) OSInfo {
	info := OSInfo{GOOS: runtime.GOOS, Arch: runtime.GOARCH}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !ok || strings.HasPrefix(k, "#") {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			info.ID = strings.ToLower(v)
		case "ID_LIKE":
			info.IDLike = strings.ToLower(v)
		case "VERSION_ID":
			info.VersionID = v
		case "VERSION_CODENAME":
			info.VersionCodename = v
		case "PRETTY_NAME":
			info.PrettyName = v
		case "UBUNTU_CODENAME":
			if info.VersionCodename == "" {
				info.VersionCodename = v
			}
		}
	}
	return info
}
