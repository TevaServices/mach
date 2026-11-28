package agent

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/TevaServices/mach/internal/protocol"
)

// Cancellation touches a running process, so its fixtures are real shells that
// announce they started (a marker file) and then sleep. The marker is what makes
// "the command had started" an observable fact rather than a race with the
// cancel.
//
// Callers must guard with requireUnixProcessGroups FIRST: this runs inside the
// goroutine that executes the command, and t.Skip from there ends only that
// goroutine, leaving the test to fail on the marker that was never written.
func sleeperPayload(t *testing.T, marker string) []byte {
	t.Helper()
	payload, err := json.Marshal(protocol.ExecCommand{
		Argv: []string{"/bin/sh", "-c", fmt.Sprintf("touch %q; sleep 60", marker)},
		// Long enough that a command which was NOT stopped cannot finish inside
		// the test's own deadline.
		Timeout: 120,
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return payload
}

// requireUnixProcessGroups gates the fixtures that need a real POSIX shell and
// process-group kill. It must be called from the test's own goroutine: a Skip
// issued inside the exec goroutine ends only that goroutine, so the test would
// carry on and fail on a marker the command never got to write.
func requireUnixProcessGroups(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("process-group termination is unix; the Windows path is CommandContext's own kill")
	}
}

func waitForFile(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("command never started: %s is absent", path)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func waitResult(t *testing.T, done <-chan protocol.ExecResult) protocol.ExecResult {
	t.Helper()
	select {
	case res := <-done:
		return res
	case <-time.After(10 * time.Second):
		t.Fatal("the command did not stop after cancellation")
		return protocol.ExecResult{}
	}
}

// A cancel frame names one ReqID; the matching command stops and reports the
// Ctrl-C status, not a timeout.
func TestExecCancelStopsRunningCommand(t *testing.T) {
	requireUnixProcessGroups(t)
	marker := filepath.Join(t.TempDir(), "started")
	ctrl := &execCancel{}
	reg := newExecRegistry()
	reg.add("req-1", ctrl)
	defer reg.remove("req-1")

	done := make(chan protocol.ExecResult, 1)
	go func() { done <- runCommandResult(sleeperPayload(t, marker), make(chan struct{}, 1), ctrl) }()
	waitForFile(t, marker)

	if !reg.cancel("req-1", "cancelled by caller") {
		t.Fatal("the command was not registered")
	}
	res := waitResult(t, done)
	if res.ExitCode != 130 {
		t.Fatalf("exit = %d (%s), want 130 for a cancelled command", res.ExitCode, res.Error)
	}
	if !strings.Contains(res.Error, "cancelled") {
		t.Fatalf("error = %q, want it to say the command was cancelled", res.Error)
	}
}

// A cancel can land while the command waits for a concurrency slot. It must not
// start the command at all, and must still report the cancellation.
func TestExecCancelBeforeStartSkipsTheCommand(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "never")
	payload, err := json.Marshal(protocol.ExecCommand{
		Argv:    []string{"/bin/sh", "-c", fmt.Sprintf("touch %q", marker)},
		Timeout: 30,
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	ctrl := &execCancel{}
	ctrl.request("cancelled by caller")

	res := runCommandResult(payload, make(chan struct{}, 1), ctrl)
	if res.ExitCode != 130 || !strings.Contains(res.Error, "cancelled") {
		t.Fatalf("result = %+v, want a 130 cancellation", res)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("a cancelled command ran anyway (marker %s exists)", marker)
	}
}

// The connection ending stops every command on it. This is what keeps this
// machine from working for a caller that can no longer receive the result.
func TestExecRegistryCancelAllStopsEveryCommand(t *testing.T) {
	requireUnixProcessGroups(t)
	dir := t.TempDir()
	reg := newExecRegistry()
	type run struct {
		ctrl *execCancel
		done chan protocol.ExecResult
	}
	var runs []run
	for i := 0; i < 2; i++ {
		marker := filepath.Join(dir, fmt.Sprintf("started-%d", i))
		ctrl := &execCancel{}
		reg.add(fmt.Sprintf("req-%d", i), ctrl)
		done := make(chan protocol.ExecResult, 1)
		payload := sleeperPayload(t, marker)
		go func() { done <- runCommandResult(payload, make(chan struct{}, 1), ctrl) }()
		waitForFile(t, marker)
		runs = append(runs, run{ctrl: ctrl, done: done})
	}

	reg.cancelAll("control plane connection closed")
	for i, r := range runs {
		res := waitResult(t, r.done)
		if res.ExitCode != 130 {
			t.Fatalf("command %d exit = %d (%s), want 130", i, res.ExitCode, res.Error)
		}
	}
}

// Cancelling an unknown ReqID is not an error: the command already finished,
// which is the state cancellation wanted.
func TestExecCancelUnknownRequestIsIgnored(t *testing.T) {
	reg := newExecRegistry()
	if reg.cancel("never-registered", "cancelled by caller") {
		t.Fatal("cancelling an absent command claimed it stopped one")
	}
	// And the registry survives a second sweep after every command is gone.
	reg.cancelAll("control plane connection closed")
}
