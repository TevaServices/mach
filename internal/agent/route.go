package agent

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/TevaServices/mach/internal/serverurl"
	"github.com/TevaServices/mach/internal/version"
)

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// Route dispatches the agent subcommands for the unified remote binary.
// The control plane is a separate binary (mach-server) by design.
func Route(args []string) {
	cmd := "help"
	if len(args) > 0 {
		cmd = args[0]
	}
	stateDir := StateDir()

	switch cmd {
	case "register":
		fs := flag.NewFlagSet("register", flag.ContinueOnError)
		serverURL := fs.String("server", envOr("MACH_SERVER", ""), "control plane base URL or hostname (or MACH_SERVER)")
		apiKey := fs.String("api-key", envOr("MACH_API_KEY", ""), "enroll headlessly with an enroll-scoped API key (or MACH_API_KEY; `-` reads it from stdin)")
		name := fs.String("name", envOr("MACH_NAME", ""), "machine name, org-prefixed: <org>-<machine> (or MACH_NAME)")
		org := fs.String("org", envOr("MACH_ORG", ""), "optional org prefix suggestion for the QR prefill")
		// The state dir the SERVICE will also read: on a machine installed
		// through the MSI (Windows service) or by the Linux packages, the
		// enrollment has to land in the directory the service account reads.
		// When not given explicitly, detect the installed client's own dir.
		stateDirP := fs.String("state-dir", os.Getenv("MACH_STATE_DIR"), "state directory the agent (and its service) read and write")
		_ = fs.Parse(args[1:])
		layout := LayoutNone
		if *stateDirP != "" {
			stateDir = *stateDirP
			requireInstalled(stateDir)
			layout = LayoutFor(stateDir)
		} else {
			dir, l, ok := DetectInstalled()
			if !ok {
				requireInstalled(stateDir)
			}
			stateDir, layout = dir, l
		}
		if err := EnsureInstalledWritable(stateDir); err != nil {
			fmt.Fprintln(os.Stderr, "mach: "+err.Error())
			os.Exit(2)
		}
		if *serverURL == "" {
			// Zero-parameter UX: ask once. (Env MACH_SERVER pre-fills/default.)
			def := envOr("MACH_SERVER", "")
			if def != "" {
				fmt.Printf("Control plane URL [%s]: ", def)
			} else {
				fmt.Print("Control plane URL (e.g. https://mach.example.com): ")
			}
			line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			*serverURL = strings.TrimSpace(line)
			if *serverURL == "" {
				*serverURL = def
			}
			if *serverURL == "" {
				fmt.Fprintln(os.Stderr, "mach: a control plane URL is required (pass --server or set MACH_SERVER to skip the prompt)")
				os.Exit(2)
			}
		}
		*serverURL = serverurl.Normalize(*serverURL)
		// Infer org from an org-prefixed --name (e.g. bcross-test-01 → bcross)
		// for the interactive name prompt's example; the org itself is chosen
		// on the enrollment page (QR) or carried by the enroll key (API key).
		if *org == "" && strings.Contains(*name, "-") {
			*org = strings.SplitN(*name, "-", 2)[0]
		}
		// `--api-key -` reads the key from stdin. An enroll key on argv is in
		// `ps` for every local user for the life of the process, and in the
		// shell history of whoever ran it; the container's entrypoint sets it
		// from an environment variable, which has the same problem one step
		// removed. Reading it from a pipe is the shape a provisioning script
		// can use.
		if *apiKey == "-" {
			line, rerr := bufio.NewReader(os.Stdin).ReadString('\n')
			if rerr != nil && strings.TrimSpace(line) == "" {
				fmt.Fprintln(os.Stderr, "mach: --api-key - reads the key from stdin, which was empty")
				os.Exit(2)
			}
			*apiKey = strings.TrimSpace(line)
			if *apiKey == "" {
				fmt.Fprintln(os.Stderr, "mach: --api-key - reads the key from stdin, which was empty")
				os.Exit(2)
			}
		}
		var err error
		switch {
		case *apiKey != "":
			if *name == "" {
				example := "bcross-web-1"
				if *org != "" {
					example = *org + "-web-1"
				}
				fmt.Print("Machine name (org-prefixed, e.g. " + example + "): ")
				line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
				*name = strings.TrimSpace(line)
			}
			if *name == "" {
				fmt.Fprintln(os.Stderr, "mach: a machine name is required")
				os.Exit(2)
			}
			_, err = RegisterAPIKey(*serverURL, *apiKey, *name, *org, stateDir)
		default:
			_, err = RegisterQR(*serverURL, *org, stateDir)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "mach: "+err.Error())
			os.Exit(1)
		}
		cfg, err := LoadConfig(stateDir)
		if err != nil {
			fmt.Fprintln(os.Stderr, "mach: "+err.Error())
			os.Exit(1)
		}
		if err := FinishInstalledEnrollment(stateDir, layout); err != nil {
			fmt.Fprintf(os.Stderr, "mach: enrolled as %q, but could not start the service: %v\n", cfg.Name, err)
			os.Exit(1)
		}
		if layout == LayoutNone {
			fmt.Printf("Enrolled as %q.\n", cfg.Name)
		} else {
			fmt.Printf("Enrolled as %q. The machd service is running.\n", cfg.Name)
		}

	case "run":
		sd := stateDirFlag(stateDir, args[1:])
		requireInstalled(sd)
		if err := Run(sd); err != nil {
			fmt.Fprintln(os.Stderr, "mach: "+err.Error())
			os.Exit(1)
		}

	case "service":
		// Windows: the SCM starts `mach service`; the MSI is who registered it
		// (ServiceInstall/ServiceControl in packaging/wix/mach.wxs — the same
		// place the systemd unit and OpenRC script are for the other platforms).
		// Every other OS refuses (service_other.go).
		serviceMain(stateDirFlag(stateDir, args[1:]))

	case "version":
		fmt.Printf("mach %s (%s/%s)\n", version.Version, runtime.GOOS, runtime.GOARCH)

	default:
		usageAgent()
		os.Exit(2)
	}
}

// stateDirFlag is the --state-dir flag parsing shared by run and service:
// the state dir defaults to the environment/default resolution Route did
// above, and the flag overrides it. (register takes the same flag through
// its own FlagSet.)
func stateDirFlag(def string, args []string) string {
	fs := flag.NewFlagSet("state-dir", flag.ContinueOnError)
	p := fs.String("state-dir", def, "state directory the agent (and its service) read and write")
	_ = fs.Parse(args)
	return *p
}

// requireInstalled refuses permanent enrollment/daemon operation from a
// standalone downloaded binary. The installed packages own the service that
// runs the permanent agent; bare `mach` remains the temporary session.
func requireInstalled(stateDir string) {
	if IsInstalled(stateDir) {
		return
	}
	fmt.Fprintln(os.Stderr, "mach: this is a standalone binary; permanent enrollment requires the installed client.")
	fmt.Fprintln(os.Stderr, "     Install mach first (deb/rpm/apk, Homebrew, MSI, or the agent image),")
	fmt.Fprintln(os.Stderr, "     then run `mach register` from the installed client.")
	fmt.Fprintln(os.Stderr, "     For a temporary session without installing, just run `mach`.")
	os.Exit(2)
}

// IsEnrolled reports whether this machine has completed enrollment.
func IsEnrolled(stateDir string) bool {
	cfg, err := LoadConfig(stateDir)
	return err == nil && cfg != nil && cfg.Name != "" && cfg.Server != ""
}

func usageAgent() {
	fmt.Fprint(os.Stderr, `mach — agent commands (remote-connection binary)

  mach register [--server URL]                      installed client: enroll via QR (org/name on pair page)
  mach register --api-key K --name ORG-machine      installed client: enroll headlessly (enroll-scoped key)
  mach run [--state-dir DIR]                        run the installed agent daemon (outbound-only connection)
  mach service [--state-dir DIR]                    (Windows) the installed service's entry point —
                                                    started by the SCM, not by hand (mach run = interactive)
  mach version

Machine names are org-prefixed: <org>-<machine> (unique; conflicts error out).
The control plane is a separate binary: mach-server (serve, add-api-key, revoke-machine).
Environment: MACH_SERVER, MACH_API_KEY, MACH_NAME, MACH_STATE_DIR, MACH_ORG (optional QR prefill)

Enrollment lands in the state dir the service will also read: on a packaged
Linux install that is the service account's dir (run register as the service
account: sudo -u mach mach register), on a Windows MSI install pass
--state-dir pointing at the service's state directory (the package's README
documents the path).
`)
}
