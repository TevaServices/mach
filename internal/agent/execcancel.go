package agent

import "sync"

// Cancellation of one-shot commands.
//
// Two things can ask a running command to stop: the control plane (an MCP
// caller cancelling a job, relayed as an "exec_cancel" frame), and the
// connection itself ending (the command's output has nowhere to go, and this
// machine should not keep doing work nobody can collect).
//
// A command is registered before it starts, so a cancel that lands during the
// concurrency wait or a policy check is still honoured — the command is never
// started rather than started and immediately killed. The kill function is
// installed once the process exists; before that, a cancel only records the
// decision.

// execCancel is the per-command cancellation handle. Nil is safe: callers that
// do not care about cancellation pass nil and every method is a no-op.
type execCancel struct {
	mu        sync.Mutex
	cancelled bool
	reason    string
	kill      func()
}

// request marks the command cancelled and, if the process exists, stops it.
// Idempotent: a second cancel (or a cancel racing the disconnect sweep) keeps
// the first reason and does not signal twice.
func (x *execCancel) request(reason string) {
	if x == nil {
		return
	}
	x.mu.Lock()
	if x.cancelled {
		x.mu.Unlock()
		return
	}
	x.cancelled = true
	x.reason = reason
	kill := x.kill
	x.mu.Unlock()
	if kill != nil {
		kill()
	}
}

// install registers the function that stops the process and reports whether a
// cancellation was already requested (with its reason), which the caller must
// honour before running anything.
func (x *execCancel) install(kill func()) (bool, string) {
	if x == nil {
		return false, ""
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	x.kill = kill
	return x.cancelled, x.reason
}

func (x *execCancel) state() (bool, string) {
	if x == nil {
		return false, ""
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.cancelled, x.reason
}

// execRegistry is a connection's table of running one-shot commands, keyed by
// the envelope ReqID the control plane sent.
type execRegistry struct {
	mu sync.Mutex
	m  map[string]*execCancel
}

func newExecRegistry() *execRegistry {
	return &execRegistry{m: map[string]*execCancel{}}
}

func (r *execRegistry) add(reqID string, c *execCancel) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.m[reqID] = c
	r.mu.Unlock()
}

func (r *execRegistry) remove(reqID string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	delete(r.m, reqID)
	r.mu.Unlock()
}

// cancel asks one command to stop and reports whether it was still running.
// An unknown id is ignored: the command finished, which is what cancellation
// was trying to achieve anyway.
func (r *execRegistry) cancel(reqID, reason string) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	c := r.m[reqID]
	r.mu.Unlock()
	if c == nil {
		return false
	}
	c.request(reason)
	return true
}

// cancelAll stops every command still running on this connection. It is called
// when the connection loop ends — a dropped link, a control-plane restart, a
// revoked or deleted machine — because those commands' results can no longer
// be delivered and this machine should not keep working on them.
func (r *execRegistry) cancelAll(reason string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	all := make([]*execCancel, 0, len(r.m))
	for _, c := range r.m {
		all = append(all, c)
	}
	r.mu.Unlock()
	for _, c := range all {
		c.request(reason)
	}
}
