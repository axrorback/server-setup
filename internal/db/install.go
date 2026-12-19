package db

import (
	"errors"
	"fmt"
	"strconv"

	"github.com/axrorback/server-setup/internal/exec"
)

// Install methods.
const (
	MethodApt    = "apt"
	MethodDocker = "docker"
)

// AptInstall returns an `apt-get install` command run non-interactively.
func AptInstall(pkgs ...string) exec.Command {
	args := append([]string{"DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y"}, pkgs...)
	return exec.Sudo("env", args...)
}

// AptUpdate returns `apt-get update`.
func AptUpdate() exec.Command { return exec.Sudo("apt-get", "update") }

// InstallOptions configures InstallPlan.
type InstallOptions struct {
	Method string
	OS     exec.OSInfo
	// Password is used for Docker images that need an admin password.
	Password string
	// Public binds the Docker port on all interfaces instead of 127.0.0.1.
	Public bool
}

// ContainerName is the Docker container name used for an engine.
func ContainerName(e Engine) string { return "axror-" + e.ID }

// InstallPlan returns the commands that install and enable e.
func InstallPlan(e Engine, o InstallOptions) ([]exec.Command, error) {
	switch o.Method {
	case MethodDocker:
		return dockerPlan(e, o)
	case MethodApt, "":
		return aptPlan(e, o)
	}
	return nil, fmt.Errorf("unknown install method %q (apt or docker)", o.Method)
}

func aptPlan(e Engine, o InstallOptions) ([]exec.Command, error) {
	if e.ID == "mongodb" {
		return mongoAptPlan(o)
	}
	if len(e.AptPackages) == 0 {
		return nil, fmt.Errorf("%s has no apt packages", e.Name)
	}
	cmds := []exec.Command{AptUpdate(), AptInstall(e.AptPackages...)}
	cmds = append(cmds, exec.Sudo("systemctl", "enable", "--now", e.Services[0]))
	if e.ID == "mysql" {
		// The mariadb-server package registers the "mariadb" unit.
		cmds[len(cmds)-1] = exec.Sudo("systemctl", "enable", "--now", "mariadb")
	}
	cmds = append(cmds, exec.Cmd("systemctl", "is-active", cmds[len(cmds)-1].Args[2]).Describe("verify service is running"))
	return cmds, nil
}

// MongoDBVersion is the MongoDB release series installed from the official repo.
const MongoDBVersion = "8.0"

func mongoAptPlan(o InstallOptions) ([]exec.Command, error) {
	codename := o.OS.VersionCodename
	if codename == "" {
		return nil, errors.New("could not detect distribution codename for the MongoDB repository")
	}
	distro := o.OS.AptDistro()
	component := "multiverse"
	if distro == "debian" {
		component = "main"
	}
	key := "/usr/share/keyrings/mongodb-server-" + MongoDBVersion + ".gpg"
	repo := fmt.Sprintf("deb [ signed-by=%s ] https://repo.mongodb.org/apt/%s %s/mongodb-org/%s %s",
		key, distro, codename, MongoDBVersion, component)
	return []exec.Command{
		AptInstall("gnupg", "curl", "ca-certificates"),
		exec.Shell("curl -fsSL https://www.mongodb.org/static/pgp/server-" + MongoDBVersion + ".asc | gpg -o " + key + " --dearmor --yes"),
		exec.Sudo("tee", "/etc/apt/sources.list.d/mongodb-org-"+MongoDBVersion+".list").WithStdin(repo + "\n"),
		AptUpdate(),
		AptInstall("mongodb-org"),
		exec.Sudo("systemctl", "enable", "--now", "mongod"),
		exec.Cmd("systemctl", "is-active", "mongod").Describe("verify service is running"),
	}, nil
}

func dockerPlan(e Engine, o InstallOptions) ([]exec.Command, error) {
	if e.DockerImage == "" {
		return nil, fmt.Errorf("%s has no Docker image", e.Name)
	}
	bind := "127.0.0.1:"
	if o.Public {
		bind = ""
	}
	port := strconv.Itoa(e.Port)
	name := ContainerName(e)
	args := []string{"run", "-d", "--name", name, "--restart", "unless-stopped",
		"-p", bind + port + ":" + port,
		"-v", name + "-data:" + e.DockerDataDir}
	if e.DockerEnv != nil {
		if o.Password == "" {
			return nil, errors.New("a password is required for " + e.Name)
		}
		for _, env := range e.DockerEnv(o.Password) {
			args = append(args, "-e", env)
		}
	}
	args = append(args, e.DockerImage)
	return []exec.Command{
		exec.Sudo("docker", "pull", e.DockerImage),
		exec.Sudo("docker", args...),
		exec.Sudo("docker", "ps", "--filter", "name=^"+name+"$", "--format", "{{.Names}} {{.Status}}").Describe("verify container is running"),
	}, nil
}
