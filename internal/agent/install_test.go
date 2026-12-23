package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestInstallMarkerGate(t *testing.T) {
	dir := t.TempDir()
	if IsInstalled(dir) {
		t.Fatal("an empty state dir reported installed")
	}
	if err := MarkInstalled(dir); err != nil {
		t.Fatalf("MarkInstalled: %v", err)
	}
	if !IsInstalled(dir) {
		t.Fatal("MarkInstalled did not make the state dir installed")
	}
	if _, err := os.Stat(InstallMarkerPath(dir)); err != nil {
		t.Fatalf("marker file missing: %v", err)
	}
	if got := LayoutFor(dir); got != LayoutNone {
		t.Errorf("temp state dir layout = %q, want LayoutNone", got)
	}
	if err := EnsureInstalledWritable(dir); err != nil {
		t.Errorf("EnsureInstalledWritable(temp): %v", err)
	}
}

func TestOtherMachOnPath(t *testing.T) {
	dir := t.TempDir()
	name := "mach"
	if runtime.GOOS == "windows" {
		name = "mach.exe"
	}
	other := filepath.Join(dir, name)
	if err := os.WriteFile(other, []byte("fake"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	if got := OtherMachOnPath(); got != other {
		t.Fatalf("OtherMachOnPath() = %q, want %q", got, other)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if resolved, err := filepath.EvalSymlinks(self); err == nil {
		self = resolved
	}
	if got := otherMachAt(other, self); got == "" {
		t.Fatal("a different mach on PATH was ignored")
	}
	if got := otherMachAt(self, self); got != "" {
		t.Errorf("the current binary was reported as another mach: %q", got)
	}
}

func TestDetectInstalledHonorsStateDirMarker(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MACH_STATE_DIR", dir)
	if _, _, ok := DetectInstalled(); ok {
		t.Fatal("a bare temp state dir reported installed")
	}
	if err := MarkInstalled(dir); err != nil {
		t.Fatal(err)
	}
	got, layout, ok := DetectInstalled()
	if !ok || got != dir || layout != LayoutNone {
		t.Fatalf("DetectInstalled() = (%q, %q, %v), want (%q, LayoutNone, true)", got, layout, ok, dir)
	}
}
