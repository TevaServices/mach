package server

// Fire-and-poll exec jobs for the MCP surface.
//
// Why this exists: a one-shot `exec` call holds an HTTP request open for as
// long as the command runs. That is fine for a console (it owns the socket and
// its own timeout) and wrong for an MCP client, which is often a model runtime
// with a tool-call deadline of its own, behind a proxy with another. A long
// build is not less legitimate for outliving both.
//
// The shape is deliberately boring: `exec_start` does exactly what `exec`
// does — the SAME handleExec pipeline, through the same recorder — but in a
// goroutine, and `exec_status` replays the answer that pipeline produced. That
// is what keeps invariant 27 true: org boundary, scopes, per-org E2E, both
// policy layers, the approval gate and the audit row are met once, in
// handleExec, and the job layer only remembers the result. Nothing here
// re-authorizes anything.
//
// What this is not:
//
//   - Not durable. Jobs live in this process's memory; a restart loses them.
//     The audit trail still holds the command and its exit status, which is
//     the durable record.
//   - Not cancellable. The one-shot dispatch path has no kill frame (only the
//     streaming relay does), so a job runs to its timeout or its end. `exec`
//     jobs are bounded by execJobTimeoutMax.
//   - Not cancellable. The one-shot dispatch path has no kill frame (only the
//     streaming relay does), so a job runs to its timeout or its end. Every
//     job is bounded by execJobTimeoutMax.
//   - Not a progress channel. There is no partial output to report: the
//     one-shot result is buffered at the agent, and the whole point of the
//     sealed-compatible shape is one complete result. A job whose agent
//     disconnects is therefore reported when its timeout expires rather than
//     at the disconnect: the reply was tied to the connection that is gone,
//     and the timeout is the bound.
//
// Bounds, because an unauthenticated-ish caller with a valid key could
// otherwise pin the control plane's memory: a small number of running jobs per
// key, a small number of retained results per key, a hard cap on one retained
// result and on all retained results together, and a TTL on every finished
// job. Output is capped at the agent (protocol.MaxOutputBytes per stream), so
// these are second ceilings rather than the only ones.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"sync"
	"time"

	"github.com/TevaServices/mach/internal/protocol"
	"github.com/TevaServices/mach/internal/store"
)

const (
	// jobPollAfterMS is the interval exec_start suggests to a client. It is
	// a hint, not a contract: a client may poll sooner or later.
	jobPollAfterMS = 1000

	// jobResultTTL is how long a finished job's result is kept. Long enough
	// for a client that was sleeping between polls; short enough that the
	// registry does not become a second audit log.
	jobResultTTL = 10 * time.Minute

	// maxRunningJobsPerKey bounds concurrency, not retention: each running job
	// is one agent process and one waiting goroutine.
	maxRunningJobsPerKey = 4

	// maxRetainedJobsPerKey bounds the finished results one key can hold.
	maxRetainedJobsPerKey = 16

	// maxJobsTotal bounds the whole registry, running jobs included.
	maxJobsTotal = 256

	// maxJobResultBytes bounds one retained result. A full 8 MiB + 8 MiB result
	// with both exact-bytes forms is ~37 MiB, so this keeps one large result
	// while refusing to multiply it.
	maxJobResultBytes = 48 << 20

	// maxRetainedJobBytes bounds all retained results together. Finished jobs
	// are evicted oldest-first to stay under it; the job just completed is
	// never the one evicted, because its caller has not had a chance to poll.
	maxRetainedJobBytes = 128 << 20
)

// execJob is one fire-and-poll exec. Running jobs have no body yet; a terminal
// job carries the console handler's own answer, verbatim, so polling is the
// same rendering as a synchronous call.
type execJob struct {
	id      string
	keyName string
	org     string
	machine string
	created time.Time

	// ctrl is the job's handle on its in-flight dispatch. It is created with
	// the job so a cancel that arrives before the exec frame reaches the agent
	// is remembered and sent as soon as the frame exists (see execJobControl).
	ctrl *execJobControl

	// Guarded by execJobRegistry.mu. body is written once, at completion, and
	// never mutated afterwards, so a poll may read it after releasing the lock.
	running    bool
	httpStatus int
	body       []byte
	finished   time.Time
	size       int
}

// execJobControl bridges a job to the exec frame its goroutine dispatches. A
// cancel cannot be sent until handleExec has written the exec frame (the agent
// routes by ReqID, and an id it has not seen is ignored), so a cancel that
// arrives first is queued, not dropped. attach is called exactly once, right
// after the dispatch frame is written.
type execJobControl struct {
	mu     sync.Mutex
	send   func(reason string) error
	queued string
}

// attach installs the cancel sender and flushes a cancel that arrived early.
func (c *execJobControl) attach(send func(reason string) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.send = send
	if c.queued != "" {
		return send(c.queued)
	}
	return nil
}

// cancel asks the agent to stop the command. sent is false when the dispatch
// frame does not exist yet: the request is queued and sent on attach, and the
// command may start briefly before that lands.
func (c *execJobControl) cancel(reason string) (sent bool, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.send != nil {
		return true, c.send(reason)
	}
	if c.queued == "" {
		c.queued = reason
	}
	return false, nil
}

// execJobRegistry is the process-local job table. It is deliberately not
// persisted: a restart loses pending results, while the audit trail keeps the
// durable record of what ran.
type execJobRegistry struct {
	mu    sync.Mutex
	jobs  map[string]*execJob
	bytes int // retained body bytes across all jobs
}

// start registers a job, enforcing the concurrency and retention bounds. The
// job is running from the moment it is returned; runExecJob completes it.
func (r *execJobRegistry) start(keyName, org, machine string) (*execJob, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.jobs == nil {
		r.jobs = map[string]*execJob{}
	}
	r.sweepLocked(time.Now())

	running, retained := 0, 0
	for _, j := range r.jobs {
		if j.keyName != keyName || j.org != org {
			continue
		}
		if j.running {
			running++
		} else {
			retained++
		}
	}
	if running >= maxRunningJobsPerKey {
		return nil, fmt.Errorf("too many exec jobs already running for this key (max %d): "+
			"poll exec_status for one of them, or wait for one to finish", maxRunningJobsPerKey)
	}
	if retained >= maxRetainedJobsPerKey && !r.evictOldestLocked(func(j *execJob) bool {
		return j.keyName == keyName && j.org == org
	}) {
		return nil, fmt.Errorf("too many retained exec results for this key (max %d); "+
			"each result is kept for %s — poll and read the ones you started", maxRetainedJobsPerKey, jobResultTTL)
	}
	if len(r.jobs) >= maxJobsTotal && !r.evictOldestLocked(nil) {
		return nil, fmt.Errorf("too many exec jobs in flight on this control plane; try again shortly")
	}

	j := &execJob{
		id:      store.RandToken(16),
		keyName: keyName,
		org:     org,
		machine: machine,
		created: time.Now(),
		ctrl:    &execJobControl{},
		running: true,
	}
	r.jobs[j.id] = j
	return j, nil
}

// complete records a job's terminal answer. Idempotent, because a panic in the
// job goroutine also calls it and a panic after the normal call must not
// overwrite a real result.
func (r *execJobRegistry) complete(j *execJob, httpStatus int, body []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !j.running {
		return
	}
	// If this was evicted while running (only possible through a cap bug),
	// there is nobody to serve: drop the result rather than resurrect the map
	// entry.
	if r.jobs[j.id] != j {
		return
	}
	j.running = false
	j.httpStatus = httpStatus
	j.finished = time.Now()
	if len(body) > maxJobResultBytes {
		// Retaining this would break the memory bound. Say so, rather than
		// quietly dropping output or growing without limit.
		j.httpStatus = http.StatusInsufficientStorage
		j.body = []byte(`{"error":"exec result too large to retain for polling; ` +
			`the command's exit status is in the audit trail, and a sealed one-shot run returns it directly"}`)
	} else {
		j.body = body
	}
	j.size = len(j.body)
	r.bytes += j.size
	for r.bytes > maxRetainedJobBytes {
		if !r.evictOldestLockedExcept(j) {
			break
		}
	}
}

// snapshot copies what a poll needs. body is immutable once written, so the
// lock is not held while a potentially large answer is rendered.
func (r *execJobRegistry) snapshot(id, keyName, org string) (execJobSnapshot, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sweepLocked(time.Now())
	j, ok := r.jobs[id]
	if !ok || j.keyName != keyName || j.org != org {
		return execJobSnapshot{}, false
	}
	return execJobSnapshot{
		id:         j.id,
		machine:    j.machine,
		running:    j.running,
		httpStatus: j.httpStatus,
		body:       j.body,
		created:    j.created,
		ctrl:       j.ctrl,
	}, true
}

type execJobSnapshot struct {
	id         string
	machine    string
	running    bool
	httpStatus int
	body       []byte
	created    time.Time
	ctrl       *execJobControl
}

func (r *execJobRegistry) sweep() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sweepLocked(time.Now())
}

func (r *execJobRegistry) sweepLocked(now time.Time) {
	for id, j := range r.jobs {
		if !j.running && now.Sub(j.finished) > jobResultTTL {
			delete(r.jobs, id)
			r.bytes -= j.size
		}
	}
	if r.bytes < 0 {
		r.bytes = 0
	}
}

// evictOldestLocked drops the oldest finished job that matches (nil matches
// everything) and reports whether it dropped one. Running jobs are never
// evicted: their caller started them and has not been answered.
func (r *execJobRegistry) evictOldestLocked(match func(*execJob) bool) bool {
	var oldest *execJob
	for _, j := range r.jobs {
		if j.running {
			continue
		}
		if match != nil && !match(j) {
			continue
		}
		if oldest == nil || j.finished.Before(oldest.finished) {
			oldest = j
		}
	}
	if oldest == nil {
		return false
	}
	delete(r.jobs, oldest.id)
	r.bytes -= oldest.size
	if r.bytes < 0 {
		r.bytes = 0
	}
	return true
}

func (r *execJobRegistry) evictOldestLockedExcept(keep *execJob) bool {
	var oldest *execJob
	for _, j := range r.jobs {
		if j == keep || j.running {
			continue
		}
		if oldest == nil || j.finished.Before(oldest.finished) {
			oldest = j
		}
	}
	if oldest == nil {
		return false
	}
	delete(r.jobs, oldest.id)
	r.bytes -= oldest.size
	if r.bytes < 0 {
		r.bytes = 0
	}
	return true
}

// runExecJob runs one job through the real exec pipeline and records its
// answer. It is registered in the server's background WaitGroup, and the
// pipeline's wait selects on cleanupStop, so Close cannot race a job: it
// closes the stop channel, the job records an unknown-fate row and returns,
// and only then does Wait return.
func (s *Server) runExecJob(j *execJob, req protocol.ExecRequest, keyName, scopes, keyOrg string) {
	raw, _ := json.Marshal(req)
	s.bg.Add(1)
	go func() {
		defer s.bg.Done()
		defer func() {
			if p := recover(); p != nil {
				log.Printf("server: exec job %s panicked: %v", j.id, p)
				s.jobs.complete(j, http.StatusInternalServerError,
					[]byte(`{"error":"internal error while running the exec job"}`))
			}
		}()
		r := httptest.NewRequest(http.MethodPost, "/v2/mcp-adapter", bytes.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		s.execReply(rec, r, keyName, scopes, keyOrg, execJobTimeoutMax, j.ctrl)
		s.jobs.complete(j, rec.Code, rec.Body.Bytes())
	}()
}
