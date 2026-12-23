//go:build linux

package agent

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

const systemStateDir = "/var/lib/mach"

func systemdUnitInstalled() bool {
	for _, p := range []string{
		"/etc/systemd/system/machd.service",
		"/usr/lib/systemd/system/machd.service",
		"/lib/systemd/system/machd.service",
	} {
		if fileExists(p) {
			return true
		}
	}
	return false
}

func openrcServiceInstalled() bool { return fileExists("/etc/init.d/machd") }

func platformInstalledCandidates() []string {
	var out []string
	if d := brewStateDir(); d != "" {
		out = append(out, d)
	}
	return append(out, systemStateDir)
}

func platformInstalledByService(dir string) bool {
	return filepath.Clean(dir) == systemStateDir && (systemdUnitInstalled() || openrcServiceInstalled())
}

func platformInstalledBinaryCandidates() []string {
	return []string{"/usr/bin/mach", "/bin/mach", "/usr/local/bin/mach", "/home/linuxbrew/.linuxbrew/bin/mach"}
}

func layoutForPath(dir string) InstallLayout {
	if d := brewStateDir(); d != "" && filepath.Clean(dir) == filepath.Clean(d) {
		return LayoutBrew
	}
	if filepath.Clean(dir) == systemStateDir {
		if systemdUnitInstalled() {
			return LayoutSystemd
		}
		if openrcServiceInstalled() {
			return LayoutOpenRC
		}
	}
	return LayoutNone
}

// prepareInstalledState hands root-created key/config files to the service
// account so the packaged daemon (User=mach) can read them.
func prepareInstalledState(stateDir string, layout InstallLayout) error {
	if layout != LayoutSystemd && layout != LayoutOpenRC {
		return nil
	}
	if os.Geteuid() != 0 {
		return nil
	}
	u, err := user.Lookup("mach")
	if err != nil {
		return nil // no service account (unusual); leave ownership as-is
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return nil
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return nil
	}
	for _, name := range []string{"agent.key", "e2e.key", "config.json"} {
		p := filepath.Join(stateDir, name)
		if _, err := os.Lstat(p); err != nil {
			continue
		}
		if err := os.Chown(p, uid, gid); err != nil {
			return fmt.Errorf("chown %s to mach: %w", p, err)
		}
	}
	return nil
}

func startInstalledService(layout InstallLayout) error {
	switch layout {
	case LayoutSystemd:
		if out, err := exec.Command("systemctl", "enable", "--now", "machd.service").CombinedOutput(); err != nil {
			return fmt.Errorf("start machd.service: %v: %s", err, strings.TrimSpace(string(out)))
		}
	case LayoutOpenRC:
		_ = exec.Command("rc-update", "add", "machd", "default").Run()
		if out, err := exec.Command("rc-service", "machd", "start").CombinedOutput(); err != nil {
			return fmt.Errorf("start machd: %v: %s", err, strings.TrimSpace(string(out)))
		}
	case LayoutBrew:
		return startBrewService()
	}
	return nil
}
