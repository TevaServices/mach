// Command mach — the remote-connection binary: agent + console in one.
//
// The control plane is a separate binary (mach-server) that ships as a
// container; it is the only publicly reachable component.
//
// On an admin/ops machine (console configured — one-time `mach` wizard):
//
//	mach                      → fleet status table (same as `mach list`)
//	mach exec <machine> <cmd> → one-shot; exit code = remote exit
//	mach exec <machine> -- <argv> → no-shell mode: args pass through byte-exact
//	mach console <machine>    → interactive line-based remote shell
//	mach audit [machine] [n]  → recent command audit log
//
// On a machine to be enrolled as a target:
//
//	mach                      → standalone: temporary QR session held in this
//	                            console until Ctrl-C. Installed client: if
//	                            unenrolled, QR-enroll permanently and start the
//	                            service; if enrolled, refuses a second identity.
//	mach register [...]       → installed client only: prompt-free enrollment
//	                            (API key/env for automation, or QR)
//
// Nothing else is required: enrollment config, console config, and keys all
// live in one state dir (~/.mach under the user profile; /var/lib/mach for
// root; a packaged Windows service reads its own profile's).
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/TevaServices/mach/internal/agent"
	"github.com/TevaServices/mach/internal/console"
	"github.com/TevaServices/mach/internal/serverurl"
)

func main() {
	args := os.Args[1:]

	// A stray downloaded copy must not compete with the installed client on
	// PATH (or a package's binary location).
	if other := agent.OtherMachOnPath(); other != "" {
		fmt.Fprintf(os.Stderr, "mach: an installed mach client is already available at %s\n", other)
		fmt.Fprintln(os.Stderr, "     Run `mach` from your PATH instead of this downloaded binary.")
		os.Exit(2)
	}

	// Flags on bare `mach` configure the temporary session. They are handled
	// before the subcommand switch so `mach --server HOST` works straight from
	// a downloaded binary.
	if serverFlag, bare, err := parseBareFlags(args); bare {
		if err == flag.ErrHelp {
			usage()
			return
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "mach: "+err.Error())
			os.Exit(2)
		}
		bootStrap(serverFlag)
		return
	}

	// Explicit subcommands keep working everywhere. The interrupt guard is
	// installed only for these: the bare path below runs the temporary session,
	// which handles the signal itself so it can say what happened on the way out
	// (and so an abrupt exit does not race that message).
	if len(args) > 0 {
		console.InterruptGuard()
		switch args[0] {
		case "list", "exec", "console", "audit", "trust":
			consoleMain(args)
			return
		case "register", "run", "service", "version", "help":
			agentMain(args)
			return
		case "secrets":
			// Routing by subcommand: `push` and a plain `list` talk to the
			// control plane (the names-only registry, and the sealed-push
			// relay); `add`, `remove`, and `list --local` manage the state
			// dir store on this box. `mach secrets list --local` is the
			// machine's own answer; `mach secrets list` is the registry's.
			sub := ""
			if len(args) >= 2 {
				sub = args[1]
			}
			local := false
			for _, a := range args[2:] {
				if a == "--local" {
					local = true
				}
			}
			switch {
			case sub == "push":
				os.Exit(consoleSecretsPush(args[2:]))
			case sub == "list" && !local:
				os.Exit(consoleSecretsList(args[2:]))
			default:
				os.Exit(agent.SecretsCommand(args))
			}
		default:
			usage()
			os.Exit(2)
		}
	}

	// Plain `mach`: boot strap by context.
	bootStrap("")
}

// parseBareFlags recognizes `mach [--server URL]` as the temporary-session
// invocation rather than an unknown subcommand. It reports bare=false when
// the first argument is not a flag so subcommands keep their meaning.
func parseBareFlags(args []string) (serverFlag string, bare bool, err error) {
	if len(args) == 0 || !strings.HasPrefix(args[0], "-") {
		return "", false, nil
	}
	fs := flag.NewFlagSet("mach", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	server := fs.String("server", "", "control plane URL or hostname")
	if err := fs.Parse(args); err != nil {
		return "", true, err
	}
	if fs.NArg() != 0 {
		return "", true, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	return *server, true, nil
}

func usage() {
	fmt.Fprint(os.Stderr, `mach — remote CLI access to registered machines (agent + console in one binary)

On a machine to wire in:   mach [--server HOST]   (installed: QR-enroll + start service; standalone: temporary session)
Permanent (reboots):       the distribution package's service
On an admin machine:       mach            (first run: setup wizard; then: live fleet status)
Run commands:              mach exec <m> <cmd...>   |   mach exec <m> -- <argv>  (byte-exact)
                           mach console <m>         |   mach list, mach audit [m] [n]
Sealed exec (E2E):         mach exec --e2e <m> <cmd...>  (fail rather than send plaintext)
                           mach trust               pinned E2E keys for each machine
Agent:                     mach register [--server URL | --api-key K --name N], mach run, mach version
Secrets (on a target):     mach secrets add NAME | remove NAME | list   (names only; values never printed)

The control plane is a separate binary: mach-server (runs in a container).
`)
}

func bootStrap(serverFlag string) {
	stateDir := agent.StateDir()

	// Admin box (console configured: control plane URL + API key)?
	// Plain `mach` prints the fleet table — same as `mach list`.
	if _, err := console.LoadConfig(); err == nil {
		consoleMain([]string{"list"})
		return
	}

	// Installed client? It is the only client that may become a permanent
	// agent. If already enrolled, refuse a second identity; if not enrolled
	// yet, run the same short QR flow as the temporary session and then start
	// the service.
	installedDir, layout, installed := agent.DetectInstalled()
	if installed && agent.IsEnrolled(installedDir) {
		fmt.Fprintf(os.Stderr, "This host is already enrolled as a permanent agent (%s).\n", installedDir)
		fmt.Fprintln(os.Stderr, "  mach run                 reconnect that agent")
		fmt.Fprintln(os.Stderr, "  (keep it running across reboots: the distribution package's service)")
		fmt.Fprintln(os.Stderr)
		fmt.Fprintln(os.Stderr, "Delete the enrollment above if you want to enroll it again.")
		os.Exit(2)
	}
	if agent.IsEnrolled(stateDir) {
		fmt.Fprintf(os.Stderr, "This host is already enrolled as a permanent agent (%s).\n", stateDir)
		fmt.Fprintln(os.Stderr, "  mach run                 reconnect that agent")
		fmt.Fprintln(os.Stderr, "  (keep it running across reboots: the distribution package's service)")
		fmt.Fprintln(os.Stderr)
		fmt.Fprintln(os.Stderr, "Plain `mach` is the TEMPORARY session and would enroll this host as a")
		fmt.Fprintln(os.Stderr, "second, separate machine. Delete the enrollment above if that is what you want.")
		os.Exit(2)
	}
	if installed {
		if err := agent.EnsureInstalledWritable(installedDir); err != nil {
			fmt.Fprintln(os.Stderr, "mach: "+err.Error())
			os.Exit(2)
		}
		if err := confirmTrustedOrigin(os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "mach: "+err.Error())
			os.Exit(2)
		}
		cfg, err := agent.RegisterQR(resolveServerURL(serverFlag), "", installedDir)
		if err != nil {
			fmt.Fprintln(os.Stderr, "mach: "+err.Error())
			os.Exit(1)
		}
		if err := agent.FinishInstalledEnrollment(installedDir, layout); err != nil {
			fmt.Fprintf(os.Stderr, "mach: enrolled as %q, but could not start the service: %v\n", cfg.Name, err)
			os.Exit(1)
		}
		if layout == agent.LayoutNone {
			fmt.Printf("Enrolled as %q.\n", cfg.Name)
		} else {
			fmt.Printf("Enrolled as %q. The machd service is running.\n", cfg.Name)
		}
		return
	}

	// Standalone binary: plain `mach` is a temporary session. It enrolls over
	// QR (one URL prompt), holds the live connection, and keeps everything in
	// memory — so Ctrl-C ends it and running `mach` again enrolls from scratch.
	// Surviving reboots is the distribution package's service.
	//
	// Before ANY prompt for server details, the social-engineering guard
	// (#23): enrollment is a standing capability on this host, and the person
	// running this command may have been talked into it. ENTER to continue,
	// anything else to abort.
	if err := confirmTrustedOrigin(os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "mach: "+err.Error())
		os.Exit(2)
	}
	if err := agent.RunEphemeral(resolveServerURL(serverFlag)); err != nil {
		fmt.Fprintln(os.Stderr, "mach: "+err.Error())
		os.Exit(1)
	}
}

// resolveServerURL uses the flag, then MACH_SERVER, and only asks when neither
// supplied one. A bare hostname is normalized to https://.
func resolveServerURL(flagValue string) string {
	if v := serverurl.Normalize(flagValue); v != "" {
		return v
	}
	if v := serverurl.Normalize(os.Getenv("MACH_SERVER")); v != "" {
		return v
	}
	fmt.Print("Server URL: ")
	s := readLine()
	if s == "" {
		fmt.Fprintln(os.Stderr, "mach: a server URL is required (or set MACH_SERVER / pass --server)")
		os.Exit(2)
	}
	return serverurl.Normalize(s)
}

// consoleSecretsList implements `mach secrets list [machine]` against the
// control plane: no machine = the registry for this key's org; a machine =
// the names that machine itself reports, live.
func consoleSecretsList(args []string) int {
	cfg, err := console.LoadConfig()
	if err != nil {
		if isNotConfigured(err) {
			os.Exit(console.FirstRunWizard())
		}
		fmt.Fprintln(os.Stderr, "mach: "+err.Error())
		return 2
	}
	c := console.New(cfg)
	machine := ""
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			machine = a
		}
	}
	if machine == "" {
		return c.SecretsRegistryList()
	}
	return c.SecretsMachineList(machine)
}

// consoleSecretsPush implements `mach secrets push <machine> NAME --value-file F`.
// The value comes from a file or stdin, never argv; it is sealed to the
// machine before it leaves this process.
func consoleSecretsPush(args []string) int {
	valueFile := ""
	var positional []string
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--value-file" && i+1 < len(args):
			valueFile = args[i+1]
			i++
		case strings.HasPrefix(args[i], "--value-file="):
			valueFile = strings.TrimPrefix(args[i], "--value-file=")
		default:
			positional = append(positional, args[i])
		}
	}
	if len(positional) != 2 {
		fmt.Fprintln(os.Stderr, "usage: mach secrets push <machine> NAME --value-file <path|->")
		return 2
	}
	cfg, err := console.LoadConfig()
	if err != nil {
		if isNotConfigured(err) {
			os.Exit(console.FirstRunWizard())
		}
		fmt.Fprintln(os.Stderr, "mach: "+err.Error())
		return 2
	}
	c := console.New(cfg)
	return c.SecretsPush(positional[0], positional[1], valueFile)
}

func consoleMain(args []string) {
	if len(args) == 0 {
		// Default console UI: plain fleet status (one shot).
		if _, err := console.LoadConfig(); err != nil {
			if isNotConfigured(err) {
				os.Exit(console.FirstRunWizard())
			}
			fmt.Fprintln(os.Stderr, "mach: "+err.Error())
			os.Exit(2)
		}
		os.Exit(console.ConsoleDefault())
	}

	cfg, err := console.LoadConfig()
	if err != nil {
		if isNotConfigured(err) && args[0] != "list" {
			fmt.Fprintln(os.Stderr, "mach: "+err.Error())
			os.Exit(console.FirstRunWizard())
		}
		fmt.Fprintln(os.Stderr, "mach: "+err.Error())
		os.Exit(2)
	}
	c := console.New(cfg)

	switch args[0] {
	case "list":
		machines, err := c.Machines()
		if err != nil {
			fmt.Fprintln(os.Stderr, "mach: "+err.Error())
			os.Exit(3)
		}
		if len(machines) == 0 {
			fmt.Println("no machines enrolled")
			return
		}
		// A header row, matching the columns printed below. The interactive
		// table in defaultui.go has one and this did not, which left the AGENT
		// column reading as a bare version string with no label. Note the two
		// tables are not the same shape: this one carries the E2E column and
		// that one does not, so the header cannot simply be copied from it.
		fmt.Printf("%-20s %-8s %-10s %-18s %-8s %s\n", "NAME", "STATE", "OS/ARCH", "HOSTNAME", "E2E", "AGENT")
		for _, m := range machines {
			status := "offline"
			if m.Online {
				status = "online"
			}
			// An operator's soft block is marked distinctly from offline: the
			// machine is still connected (or would be), it is commands that are
			// refused. Without this, "online" next to a refused every command is
			// a confusing pair to read.
			if m.Blocked {
				status = "blocked"
			}
			// The E2E column is here, not in a separate command, because it is
			// a property of what you can do to that machine: whether a command
			// sent to it is sealed or readable by the control plane.
			e2e := "e2e=on"
			if m.E2E == "off" {
				e2e = "e2e=off"
			}
			// Name, OS, arch, hostname and version are all machine-supplied.
			// The table is for a human at a terminal, so the fields a machine
			// chooses go through the console's terminal filter — the same one
			// the command output does.
			fmt.Printf("%-20s %-8s %-10s %-18s %-8s %s\n", m.Name, status,
				console.SafeForTerminal([]byte(m.OS+"/"+m.Arch)),
				console.SafeForTerminal([]byte(m.Hostname)), e2e,
				console.SafeForTerminal([]byte(m.AgentVer)))
		}

	case "exec":
		// mach exec [--json] [--e2e|--no-e2e] <machine> <command...>
		// mach exec [--json] [--e2e|--no-e2e] <machine> -- <argv...>
		rest := args[1:]
		asJSON := false
		e2e := console.E2EObey
		inject := ""
		// Flags stop at the machine name, so nothing in a command can be
		// swallowed as a flag. A bare -- also ends them, for scripts that
		// want to be explicit.
		i := 0
		for i < len(rest) && strings.HasPrefix(rest[i], "--") {
			switch {
			case rest[i] == "--json":
				asJSON = true
			case rest[i] == "--e2e":
				e2e = console.E2ERequire
			case rest[i] == "--no-e2e":
				e2e = console.E2EForbid
			case rest[i] == "--inject" && i+1 < len(rest):
				inject = rest[i+1]
				i++
			case strings.HasPrefix(rest[i], "--inject="):
				inject = strings.TrimPrefix(rest[i], "--inject=")
			case rest[i] == "--":
				// explicit end of flags
			default:
				fmt.Fprintf(os.Stderr, "mach: unknown flag %q\n", rest[i])
				os.Exit(2)
			}
			i++
		}
		rest = rest[i:]
		injectNames, injErr := console.ParseInjectNames(inject)
		if injErr != nil {
			fmt.Fprintln(os.Stderr, "mach: "+injErr.Error())
			os.Exit(2)
		}
		if len(rest) < 2 {
			fmt.Fprintln(os.Stderr, `usage: mach exec [--json] [--e2e|--no-e2e] <machine> <command...>
       mach exec [--json] [--e2e|--no-e2e] <machine> -- <argv...>   (no-shell mode: args pass through byte-exact)

  --json     print the result as one JSON object instead of raw output
             (for programs: output is labeled data and the exit status is
             a field, so nothing has to parse a mixed stream)
  --e2e      require end-to-end encryption: fail rather than send the command
             in plaintext (the control plane decides whether it will accept a
             sealed command; without this flag mach obeys its answer)
  --no-e2e   never seal: send plaintext, where the fleet-wide block list can
             read it and the audit log can record the command itself

By default mach obeys the control plane's E2E setting: it seals when the
control plane accepts sealed commands and the machine has a key, and says so
on stderr when it cannot.`)
			os.Exit(2)
		}
		machine, cmdArgs := rest[0], rest[1:]
		if cmdArgs[0] == "--" {
			// No-shell mode: every argument after -- is delivered as its
			// own JSON string and exec'd directly on the machine. Your
			// local shell does the only quoting pass; the remote side
			// never splits or re-parses anything.
			os.Exit(c.ExecArgv(machine, cmdArgs[1:], injectNames, 0, asJSON, e2e))
		}
		os.Exit(c.Exec(machine, strings.Join(cmdArgs, " "), injectNames, 0, asJSON, e2e))

	case "console":
		// mach console [--no-e2e] <machine>
		rest := args[1:]
		if len(rest) > 0 && rest[0] == "--e2e" {
			fmt.Fprintln(os.Stderr, "mach: console cannot be end-to-end encrypted: a live session is a relay of\n"+
				"      many small frames, and only a single command/result can be sealed.\n"+
				"      Use `mach exec --e2e <machine> <command>` for a sealed one-shot command.")
			os.Exit(2)
		}
		inject := ""
		if len(rest) > 0 && rest[0] == "--no-e2e" {
			rest = rest[1:]
		}
		if len(rest) > 1 && rest[0] == "--inject" {
			inject = rest[1]
			rest = rest[2:]
		} else if len(rest) > 0 && strings.HasPrefix(rest[0], "--inject=") {
			inject = strings.TrimPrefix(rest[0], "--inject=")
			rest = rest[1:]
		}
		if len(rest) < 1 {
			fmt.Fprintln(os.Stderr, "usage: mach console [--inject A,B] <machine>")
			os.Exit(2)
		}
		injectNames, injErr := console.ParseInjectNames(inject)
		if injErr != nil {
			fmt.Fprintln(os.Stderr, "mach: "+injErr.Error())
			os.Exit(2)
		}
		os.Exit(c.Console(rest[0], injectNames))

	case "trust":
		// mach trust                       list pinned E2E keys
		// mach trust <machine>             accept the key the control plane now advertises
		// mach trust --forget <machine>    drop the pin (the next sealed command re-pins)
		rest := args[1:]
		forget := false
		if len(rest) > 0 && rest[0] == "--forget" {
			forget = true
			rest = rest[1:]
		}
		switch {
		case forget && len(rest) == 1:
			existed, err := c.ForgetMachine(rest[0])
			if err != nil {
				fmt.Fprintln(os.Stderr, "mach: "+err.Error())
				os.Exit(3)
			}
			if !existed {
				fmt.Printf("no pin for %s (nothing to forget)\n", rest[0])
				return
			}
			fmt.Printf("forgot the pinned E2E key for %s — the next sealed command will pin again\n", rest[0])
		case forget:
			fmt.Fprintln(os.Stderr, "usage: mach trust --forget <machine>")
			os.Exit(2)
		case len(rest) == 1:
			fingerprint, previous, err := c.TrustMachine(rest[0])
			if err != nil {
				fmt.Fprintln(os.Stderr, "mach: "+err.Error())
				os.Exit(3)
			}
			if previous == "" {
				fmt.Printf("pinned %s -> %s\n", rest[0], fingerprint)
				return
			}
			if previous == fingerprint {
				fmt.Printf("%s is already pinned to %s\n", rest[0], fingerprint)
				return
			}
			// Show both, so the change is visible at the moment it is accepted
			// rather than only in the refusal that prompted it.
			fmt.Printf("re-pinned %s\n  was %s\n  now %s\n", rest[0], previous, fingerprint)
		case len(rest) == 0:
			machines, err := c.PinnedMachines()
			if err != nil {
				fmt.Fprintln(os.Stderr, "mach: "+err.Error())
				os.Exit(3)
			}
			if len(machines) == 0 {
				fmt.Printf("no pinned E2E keys yet (%s)\n", console.PinPath())
				return
			}
			for _, m := range machines {
				fingerprint, pinnedAt, org, _, err := c.PinnedKey(m)
				if err != nil {
					fmt.Fprintln(os.Stderr, "mach: "+err.Error())
					os.Exit(3)
				}
				label := org
				if label == "" {
					label = "-"
				}
				fmt.Printf("%-24s %-20s %-8s %s\n", m, fingerprint, label, pinnedAt)
			}
		default:
			fmt.Fprintln(os.Stderr, "usage: mach trust [<machine>]\n       mach trust --forget <machine>")
			os.Exit(2)
		}

	case "audit":
		machine := "*"
		limit := 50
		if len(args) >= 2 {
			machine = args[1]
		}
		if len(args) >= 3 {
			if n, err := strconv.Atoi(args[2]); err == nil {
				limit = n
			}
		}
		os.Exit(c.Audit(machine, limit))
	}
}

func isNotConfigured(err error) bool {
	_, ok := err.(console.NotConfiguredError)
	return ok
}

func agentMain(args []string) {
	agent.Route(args)
}
