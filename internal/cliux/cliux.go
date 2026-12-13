// Package cliux is the one status renderer and event model of the OK CLI
// (OpenKubes CLI Experience: consistent, minimal, observable, protected by
// design). Commands report lifecycle milestones as events; the renderer turns
// them into colored TTY output with a spinner, plain text for CI and
// non-interactive terminals, or newline-delimited JSON. It never decides
// success: a command reports OK only after its operation has succeeded.
package cliux

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// Status is the prefix of one event.
type Status string

const (
	Debug Status = "DEBUG" // diagnostics (--debug only)
	OK    Status = "OK"    // verified successful completion
	Info  Status = "INFO"  // essential information
	Wait  Status = "WAIT"  // operation in progress
	Warn  Status = "WARN"  // non-fatal condition requiring attention
	Error Status = "ERROR" // an error the operation reports while it continues or ends
	Fail  Status = "FAIL"  // operation failed
	Stop  Status = "STOP"  // a safety or authorization gate prevented continuation
)

// Levels are the eight levels of the CLI and of ok-lifecycle/v1, in order.
var Levels = []Status{Debug, Info, Wait, OK, Warn, Error, Fail, Stop}

// Event is one lifecycle event; it is also the JSON schema (ok-cli-event/v1).
type Event struct {
	Format  string            `json:"format"`
	Time    time.Time         `json:"time"`
	Command string            `json:"command"`
	Status  Status            `json:"status"`
	Step    string            `json:"step,omitempty"`
	Message string            `json:"message"`
	Fields  map[string]string `json:"fields,omitempty"`
	Log     string            `json:"log,omitempty"`
}

const EventFormat = "ok-cli-event/v1"

// Mode selects the presentation.
type Mode int

const (
	Plain Mode = iota // no colors, no animation (CI, pipes, NO_COLOR, TERM=dumb)
	TTY               // colors and the animated spinner
	JSON              // ok-cli-event/v1, one object per line
)

// Options are the user's choices; Environment and terminal facts decide the rest.
type Options struct {
	JSON    bool
	Verbose bool
}

// DetectMode applies the rules: --json wins; CI, NO_COLOR, TERM=dumb and
// non-terminal output disable colors and animation.
func DetectMode(opts Options, getenv func(string) string, out io.Writer) Mode {
	if opts.JSON {
		return JSON
	}
	if getenv("NO_COLOR") != "" || getenv("CI") != "" || getenv("TERM") == "dumb" || !isTerminal(out) {
		return Plain
	}
	return TTY
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// Renderer writes events for one command. Safe for concurrent use.
type Renderer struct {
	mode    Mode
	verbose bool
	debug   bool
	command string
	out     io.Writer
	now     func() time.Time
	tick    time.Duration

	mu      sync.Mutex
	spinner chan struct{}
	done    chan struct{}
}

// New returns the renderer of command. Events go to out (stdout).
func New(command string, mode Mode, verbose bool, out io.Writer) *Renderer {
	return &Renderer{mode: mode, verbose: verbose, command: command, out: out, now: time.Now, tick: 120 * time.Millisecond}
}

// SetDebug adds DEBUG events (and implies verbose output).
func (r *Renderer) SetDebug(on bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.debug = on
	if on {
		r.verbose = true
	}
}

func (r *Renderer) Debug() bool     { return r.debug }
func (r *Renderer) Mode() Mode      { return r.mode }
func (r *Renderer) Verbose() bool   { return r.verbose }
func (r *Renderer) JSON() bool      { return r.mode == JSON }
func (r *Renderer) Command() string { return r.command }

const (
	ansiReset = "\x1b[0m"
	ansiClear = "\r\x1b[2K"
)

var colors = map[Status]string{Debug: "\x1b[2m", OK: "\x1b[32m", Info: "\x1b[34m", Wait: "", Warn: "\x1b[33m",
	Error: "\x1b[31m", Fail: "\x1b[31m", Stop: "\x1b[31m"}

// Emit writes one event. Detail events (verbose only) use Detail instead.
func (r *Renderer) Emit(e Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e.Status == Debug && !r.debug {
		return
	}
	r.stopSpinnerLocked()
	r.writeLocked(e)
}

// Raw writes one already-encoded JSON line unchanged (JSON mode passthrough of
// ok-lifecycle/v1 engine events).
func (r *Renderer) Raw(line []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopSpinnerLocked()
	r.out.Write(append(append([]byte(nil), line...), '\n'))
}

// Text writes plain lines (a plan, a summary) without a status prefix; never
// in JSON mode.
func (r *Renderer) Text(lines ...string) {
	if r.mode == JSON {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopSpinnerLocked()
	for _, l := range lines {
		fmt.Fprintln(r.out, l)
	}
}

// Spin shows msg as the running operation: the animated spinner in a
// terminal, a [WAIT] line otherwise. The next event replaces it.
func (r *Renderer) Spin(step, msg string) { r.Start(step, msg, false) }

func (r *Renderer) writeLocked(e Event) {
	e.Format, e.Command = EventFormat, r.command
	if e.Time.IsZero() {
		e.Time = r.now().UTC()
	}
	switch r.mode {
	case JSON:
		data, _ := json.Marshal(e)
		fmt.Fprintf(r.out, "%s\n", data)
	default:
		prefix := "[" + string(e.Status) + "]"
		if r.mode == TTY && colors[e.Status] != "" {
			prefix = colors[e.Status] + prefix + ansiReset
		}
		line := prefix + " " + e.Message
		if e.Log != "" && (e.Status == Fail || e.Status == Stop) {
			line += "\n       technical log: " + e.Log
		}
		if r.verbose {
			for _, k := range sortedKeys(e.Fields) {
				line += "\n       " + k + ": " + e.Fields[k]
			}
		}
		fmt.Fprintln(r.out, line)
	}
}

func (r *Renderer) Info(msg string, fields map[string]string) {
	r.Emit(Event{Status: Info, Message: msg, Fields: fields})
}
func (r *Renderer) Warn(msg string, fields map[string]string) {
	r.Emit(Event{Status: Warn, Message: msg, Fields: fields})
}

// Detail is technical output: shown only with --verbose (in JSON as INFO with
// fields), always available in the technical log.
func (r *Renderer) Detail(msg string, fields map[string]string) {
	if r.verbose || r.mode == JSON && len(fields) > 0 {
		r.Emit(Event{Status: Info, Message: msg, Fields: fields})
	}
}

// Activity is a running operation. Exactly one of Done, Failed or Stopped ends it.
type Activity struct {
	r    *Renderer
	step string
	msg  string
	once sync.Once
}

// Start begins an operation: [WAIT] in plain and JSON mode, an animated green
// "ok" spinner in TTY mode. If interactive, the spinner is not drawn because
// the operation itself writes to the terminal (plans, typed confirmations).
func (r *Renderer) Start(step, msg string, interactive bool) *Activity {
	a := &Activity{r: r, step: step, msg: msg}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopSpinnerLocked()
	if r.mode != TTY || interactive {
		r.writeLocked(Event{Status: Wait, Step: step, Message: msg})
		return a
	}
	stop, done := make(chan struct{}), make(chan struct{})
	r.spinner, r.done = stop, done
	go func() {
		defer close(done)
		frames := []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
		ticker := time.NewTicker(r.tick)
		defer ticker.Stop()
		started := time.Now()
		for i := 0; ; i++ {
			fmt.Fprintf(r.out, "%s%s%s ok%s %s%s", ansiClear, colors[OK], frames[i%len(frames)], ansiReset, msg,
				runningFor(time.Since(started)))
			select {
			case <-stop:
				fmt.Fprint(r.out, ansiClear)
				return
			case <-ticker.C:
			}
		}
	}()
	return a
}

// runningFor is the visible progress of a long step without events (for
// example a Kubernetes rollout): the time it has been running, from 10s on.
func runningFor(d time.Duration) string {
	if d < 10*time.Second {
		return ""
	}
	return " · running " + d.Truncate(time.Second).String()
}

func (r *Renderer) stopSpinnerLocked() {
	if r.spinner != nil {
		close(r.spinner)
		<-r.done
		r.spinner, r.done = nil, nil
	}
}

// Done reports verified success. Call it only after the operation succeeded.
func (a *Activity) Done(msg string, fields map[string]string) {
	a.end(Event{Status: OK, Step: a.step, Message: msg, Fields: fields})
}

// Failed reports a failed operation with the location of its technical log.
func (a *Activity) Failed(msg, log string, fields map[string]string) {
	a.end(Event{Status: Fail, Step: a.step, Message: msg, Log: log, Fields: fields})
}

// Stopped reports that a safety or authorization gate prevented continuation.
func (a *Activity) Stopped(msg, log string, fields map[string]string) {
	a.end(Event{Status: Stop, Step: a.step, Message: msg, Log: log, Fields: fields})
}

func (a *Activity) end(e Event) {
	a.once.Do(func() { a.r.Emit(e) })
}

// Close stops any spinner without reporting (for deferred cleanup after a panic
// path); it never reports success.
func (r *Renderer) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopSpinnerLocked()
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}

// Confirm reads one line and accepts exactly the expected confirmation token.
// The generic token "ok" is case-insensitive; every other (resource-specific or
// stronger) token must match exactly. Surrounding spaces and the line ending
// are ignored; anything else, including a partial or longer answer, is refused.
func Confirm(line, expected string) bool {
	answer := strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r"))
	if expected == "ok" {
		return strings.EqualFold(answer, "ok")
	}
	return answer == expected
}
