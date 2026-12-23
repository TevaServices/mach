package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// installMarkerName is the file the distribution installers place in the
// agent's state directory. Its presence distinguishes an installed client —
// one whose OS service/package owns the permanent agent — from a standalone
// binary a person downloaded and ran directly.
//
// Only an installed client may enroll permanently or run the permanent
// daemon. The standalone binary's bare `mach` stays a TEMPORARY session; it
// must not be able to turn itself into a permanent machine.
const installMarkerName = ".installed"

// InstallLayout names the installed client's service manager, so enrollment
// can start the right service and clean up file ownership.
type InstallLayout string

const (
	LayoutNone    InstallLayout = ""
	LayoutSystemd InstallLayout = "systemd"
	LayoutOpenRC  InstallLayout = "openrc"
	LayoutBrew    InstallLayout = "brew"
	LayoutWindows InstallLayout = "windows"
)

// InstallMarkerPath returns the marker path for a state directory.
func InstallMarkerPath(stateDir string) string {
	return filepath.Join(stateDir, installMarkerName)
}

// IsInstalled reports whether stateDir belongs to an installed mach client.
func IsInstalled(stateDir string) bool {
	st, err := os.Stat(InstallMarkerPath(stateDir))
	return err == nil && !st.IsDir()
}

// MarkInstalled records that the client owning stateDir is an installed one.
// The packages/formula create the file directly; the Windows service and the
// container entrypoint call this when they start.
func MarkInstalled(stateDir string) error {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(InstallMarkerPath(stateDir), []byte("installed\n"), 0o644)
}

// LayoutFor reports the service layout for an installed state dir, or
// LayoutNone for an installed marker in a test/container directory.
func LayoutFor(stateDir string) InstallLayout { return layoutForPath(stateDir) }

// DetectInstalled finds the installed client's state dir: MACH_STATE_DIR or
// the default dir if it carries the marker, else the platform's package
// location. It is used by bare `mach` on an installed-but-unenrolled host and
// by `mach register` when no explicit --state-dir was given.
func DetectInstalled() (string, InstallLayout, bool) {
	first := filepath.Clean(StateDir())
	if IsInstalled(first) {
		return first, layoutForPath(first), true
	}
	for _, c := range platformInstalledCandidates() {
		c = filepath.Clean(c)
		if c == first {
			continue
		}
		if IsInstalled(c) || platformInstalledByService(c) {
			return c, layoutForPath(c), true
		}
	}
	return "", LayoutNone, false
}

// EnsureInstalledWritable checks the state dir can be written by this
// invocation before any prompt or network round trip.
func EnsureInstalledWritable(stateDir string) error {
	f, err := os.CreateTemp(stateDir, ".mach-write-*")
	if err != nil {
		return fmt.Errorf("cannot write the installed state dir %s: %v — run with the privileges that own it (sudo on Linux, an elevated prompt on Windows)", stateDir, err)
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return nil
}

// FinishInstalledEnrollment makes the freshly written enrollment usable by
// the service and starts it. For a temp/container state dir (LayoutNone) there
// is nothing to start.
func FinishInstalledEnrollment(stateDir string, layout InstallLayout) error {
	if err := prepareInstalledState(stateDir, layout); err != nil {
		return err
	}
	return startInstalledService(layout)
}

// brewPrefix derives the Homebrew prefix from this binary's location. The
// formula installs into <prefix>/Cellar/mach/<ver>/bin/mach; bin/mach is a
// symlink to it.
func brewPrefix() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	if i := indexPath("/Cellar/", exe); i > 0 {
		return exe[:i]
	}
	dir := filepath.Dir(exe)
	if filepath.Base(dir) == "bin" {
		return filepath.Dir(dir)
	}
	return ""
}

func indexPath(needle, s string) int {
	for i := 0; i+len(needle) <= len(s); i++ {
		if s[i:i+len(needle)] == needle {
			return i
		}
	}
	return -1
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

// OtherMachOnPath returns another `mach` executable: the installed client on
// PATH or in a platform package location. A downloaded copy refuses to run
// when one exists, so people use the installed client instead of accidentally
// running a stray download.
func OtherMachOnPath() string {
	self, err := os.Executable()
	if err != nil {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(self); err == nil {
		self = resolved
	}
	name := "mach"
	if runtime.GOOS == "windows" {
		name = "mach.exe"
	}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir == "" {
			continue
		}
		if p := otherMachAt(filepath.Join(dir, name), self); p != "" {
			return p
		}
	}
	for _, p := range platformInstalledBinaryCandidates() {
		if found := otherMachAt(p, self); found != "" {
			return found
		}
	}
	return ""
}

func otherMachAt(p, self string) string {
	if !isExecutableFile(p) {
		return ""
	}
	resolved := p
	if r, err := filepath.EvalSymlinks(p); err == nil {
		resolved = r
	}
	if filepath.Clean(resolved) == filepath.Clean(self) {
		return ""
	}
	return p
}

func isExecutableFile(p string) bool {
	st, err := os.Stat(p)
	if err != nil || st.IsDir() {
		return false
	}
	return runtime.GOOS == "windows" || st.Mode().Perm()&0o111 != 0
}
