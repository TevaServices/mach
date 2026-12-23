//go:build windows

package agent

import (
	"os"
	"path/filepath"
	"strings"
)

func windowsSystemProfileStateDir() string {
	windir := os.Getenv("SystemRoot")
	if windir == "" {
		windir = `C:\Windows`
	}
	return filepath.Join(windir, "System32", "config", "systemprofile", ".mach")
}

func platformInstalledCandidates() []string {
	return []string{windowsSystemProfileStateDir()}
}

func windowsProgramFilesMachDir() string {
	pf := os.Getenv("ProgramFiles")
	if pf == "" {
		pf = `C:\Program Files`
	}
	return filepath.Join(pf, "mach")
}

func platformInstalledByService(dir string) bool {
	if !strings.EqualFold(filepath.Clean(dir), filepath.Clean(windowsSystemProfileStateDir())) {
		return false
	}
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	installDir := windowsProgramFilesMachDir()
	return strings.HasPrefix(strings.ToLower(filepath.Clean(exe)), strings.ToLower(installDir)+string(os.PathSeparator))
}

func platformInstalledBinaryCandidates() []string {
	return []string{filepath.Join(windowsProgramFilesMachDir(), "mach.exe")}
}

func layoutForPath(dir string) InstallLayout {
	if strings.EqualFold(filepath.Clean(dir), filepath.Clean(windowsSystemProfileStateDir())) {
		return LayoutWindows
	}
	return LayoutNone
}

func prepareInstalledState(string, InstallLayout) error { return nil }

// The MSI starts the machd service immediately; it is already running and
// polls for the enrollment this command just wrote.
func startInstalledService(InstallLayout) error { return nil }
