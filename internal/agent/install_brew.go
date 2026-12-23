//go:build linux || darwin

package agent

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func brewStateDir() string {
	if p := brewPrefix(); p != "" {
		return filepath.Join(p, "var", "mach")
	}
	return ""
}

func startBrewService() error {
	p := brewPrefix()
	if p == "" {
		return fmt.Errorf("Homebrew prefix not found for this mach binary")
	}
	brew := filepath.Join(p, "bin", "brew")
	cmd := exec.Command(brew, "services", "restart", "mach")
	cmd.Env = append(os.Environ(), "HOMEBREW_NO_AUTO_UPDATE=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("start the brew service: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
