//go:build darwin

package agent

import "path/filepath"

func platformInstalledCandidates() []string {
	if d := brewStateDir(); d != "" {
		return []string{d}
	}
	return nil
}

func platformInstalledByService(string) bool { return false }

func platformInstalledBinaryCandidates() []string {
	return []string{"/opt/homebrew/bin/mach", "/usr/local/bin/mach"}
}

func layoutForPath(dir string) InstallLayout {
	if d := brewStateDir(); d != "" && filepath.Clean(dir) == filepath.Clean(d) {
		return LayoutBrew
	}
	return LayoutNone
}

func prepareInstalledState(string, InstallLayout) error { return nil }

func startInstalledService(layout InstallLayout) error {
	if layout == LayoutBrew {
		return startBrewService()
	}
	return nil
}
