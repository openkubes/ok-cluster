// Package lifecycle is the CLI side of the frozen ok-lifecycle/v1 contract
// between the OK CLI and the OKLab lifecycle engine: the private run
// directory, the append-only event stream, the plan and result projections,
// and the rules that decide success. The engine alone plans, authorizes and
// acts; this package only observes, validates and reports. A missing,
// invalid or inconsistent stream is never success.
package lifecycle

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"
)

const (
	SchemaVersion = "1"
	EnvRunID      = "OKC_RUN_ID"
	EnvRunDir     = "OKC_RUN_DIR"

	CodeStarted       = "LIFECYCLE_STARTED"
	CodePlan          = "LIFECYCLE_PLAN"
	CodeAuthRequired  = "AUTHORIZATION_REQUIRED"
	CodeAuthorized    = "PLAN_AUTHORIZED"
	CodeAuthDeclined  = "AUTHORIZATION_DECLINED"
	CodeResult        = "LIFECYCLE_RESULT"
	OutcomeSuccess    = "success"
	OutcomeFailed     = "failed"
	OutcomeStopped    = "stopped"
	OutcomeInterrupt  = "interrupted"
	EngineMarkerFile  = "oklab/lib/lifecycle_events.py"
	maxEventLineBytes = 1 << 20
)

// Levels of ok-lifecycle/v1.
var Levels = map[string]bool{"DEBUG": true, "INFO": true, "WAIT": true, "OK": true, "WARN": true,
	"ERROR": true, "FAIL": true, "STOP": true}

// resultLevel is the level a LIFECYCLE_RESULT must carry for its outcome.
var resultLevel = map[string]string{OutcomeSuccess: "OK", OutcomeFailed: "FAIL", OutcomeStopped: "STOP",
	OutcomeInterrupt: "STOP"}

// Event is one line of events.ndjson.
type Event struct {
	SchemaVersion string          `json:"schema_version"`
	Timestamp     string          `json:"timestamp"`
	RunID         string          `json:"run_id"`
	Sequence      int64           `json:"sequence"`
	Operation     string          `json:"operation"`
	Workspace     string          `json:"workspace"`
	Phase         string          `json:"phase"`
	Step          string          `json:"step"`
	Level         string          `json:"level"`
	Code          string          `json:"code"`
	Message       string          `json:"message"`
	Target        string          `json:"target,omitempty"`
	PlanID        string          `json:"plan_id,omitempty"`
	Details       json.RawMessage `json:"details,omitempty"`
	DurationMS    *int64          `json:"duration_ms,omitempty"`

	Raw []byte `json:"-"` // the exact line as the engine wrote it
}

type Runtime struct {
	IndexDigest  string `json:"index_digest"`
	TreeDigest   string `json:"tree_digest"`
	EngineCommit string `json:"engine_commit,omitempty"`
}

// Plan is the bound plan projection (details.plan, plan.json).
type Plan struct {
	SchemaVersion string  `json:"schema_version"`
	Summary       string  `json:"summary,omitempty"` // CR-1, optional
	Operation     string  `json:"operation"`
	Workspace     string  `json:"workspace"`
	Topology      string  `json:"topology"`
	WorkspaceKind string  `json:"workspace_kind"`
	Target        string  `json:"target"`
	Runtime       Runtime `json:"runtime"`
	Scope         struct {
		ManagementUID string   `json:"management_uid"`
		NamespaceUID  string   `json:"namespace_uid"`
		ClusterUID    string   `json:"cluster_uid"`
		AssetIDs      []string `json:"asset_ids"`
	} `json:"scope"`
	InputsDigest  string   `json:"inputs_digest"`
	StateDigest   string   `json:"state_digest"`
	Role          string   `json:"role"`
	Changes       []string `json:"changes"`
	Warnings      []string `json:"warnings"`
	Protections   []string `json:"protections"`
	Prerequisites []string `json:"prerequisites"`
	ExpiresAt     string   `json:"expires_at"`
	PlanID        string   `json:"plan_id"`
}

// Authorization is the projection of an accepted bound plan.
type Authorization struct {
	SchemaVersion string `json:"schema_version"`
	RunID         string `json:"run_id"`
	PlanID        string `json:"plan_id"`
	Role          string `json:"role"`
	Method        string `json:"method"`
	ApprovedAt    string `json:"approved_at"`
	ExpiresAt     string `json:"expires_at"`
}

// WorkspaceInfo is the allowlisted workspace metadata of a result.
type WorkspaceInfo struct {
	Kind          string  `json:"kind"`
	Topology      string  `json:"topology"`
	Target        string  `json:"target"`
	EngineCommit  string  `json:"engine_commit"`
	ManagementUID string  `json:"management_uid,omitempty"`
	Runtime       Runtime `json:"runtime"`
}

// Binding is the administrator binding a successful authorize reports.
type Binding struct {
	Workload    string `json:"workload"`
	SHA256      string `json:"sha256"`
	Day0Path    string `json:"day0_path"`
	Transferred bool   `json:"transferred,omitempty"` // CR-1: written by the engine inside the bound plan
}

// Kubeconfig is the path (never the content) of an exported kubeconfig.
type Kubeconfig struct {
	Path string `json:"path"`
}

// InstallationInfo describes the engine's local receipt state for a guided
// installation. Live status and every mutation still use the lifecycle targets.
type InstallationInfo struct {
	Management          string   `json:"management"`
	Workload            string   `json:"workload"`
	Authority           bool     `json:"authority"`
	Preparing           bool     `json:"preparing,omitempty"`
	ConfirmationPlan    string   `json:"confirmation_plan,omitempty"`
	ManagementUID       string   `json:"management_uid,omitempty"`
	SlotUID             string   `json:"slot_uid,omitempty"`
	WorkloadUID         string   `json:"workload_uid,omitempty"`
	WorkloadAssets      []string `json:"workload_assets,omitempty"`
	ManagementContainer string   `json:"management_container,omitempty"`
	Protection          string   `json:"protection,omitempty"`
}

// Result is the terminal result projection (details.result, result.json).
type Result struct {
	SchemaVersion        string            `json:"schema_version"`
	RunID                string            `json:"run_id"`
	PlanID               string            `json:"plan_id,omitempty"`
	Outcome              string            `json:"outcome"`
	ExitStatus           int               `json:"exit_status"`
	EvidenceRef          string            `json:"evidence_ref"`
	Workspace            *WorkspaceInfo    `json:"workspace,omitempty"`
	Installation         *InstallationInfo `json:"installation,omitempty"`
	AdministratorBinding *Binding          `json:"administrator_binding,omitempty"`
	Reason               string            `json:"reason,omitempty"`     // CR-1: operator-safe cause
	Next                 string            `json:"next,omitempty"`       // CR-1: supported next step
	Kubeconfig           *Kubeconfig       `json:"kubeconfig,omitempty"` // CR-1
}

// ImplementsV1 reports whether an installed release directory carries an
// engine that implements ok-lifecycle/v1. Older verified releases keep
// their legacy output.
// UnifiedUpMarkerFile marks a release whose workload `make up` plans,
// authorizes and runs the whole pending Day-0 sequence as one bound plan.
const UnifiedUpMarkerFile = "oklab/lib/workload_up.py"

// UnifiedWorkloadUp reports whether a v1 release offers the unified workload up.
func UnifiedWorkloadUp(releaseDir string) bool {
	info, err := os.Lstat(filepath.Join(releaseDir, UnifiedUpMarkerFile))
	return ImplementsV1(releaseDir) && err == nil && info.Mode().IsRegular()
}

func ImplementsV1(releaseDir string) bool {
	info, err := os.Lstat(filepath.Join(releaseDir, EngineMarkerFile))
	return err == nil && info.Mode().IsRegular()
}

// StateRoot is $XDG_STATE_HOME, else ~/.local/state (as the engine computes it).
func StateRoot(getenv func(string) string) (string, error) {
	base := getenv("XDG_STATE_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(home, ".local", "state")
	}
	if !filepath.IsAbs(base) {
		return "", errors.New("XDG_STATE_HOME must be absolute")
	}
	return filepath.Clean(base), nil
}

var runIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
var idPart = regexp.MustCompile(`[^a-z0-9-]+`)

// NewRunID returns a fresh run ID such as 20261212T163100Z-up-bootstrap-1a2b3c.
func NewRunID(label string, now time.Time) string {
	var b [3]byte
	rand.Read(b[:])
	part := strings.Trim(idPart.ReplaceAllString(strings.ToLower(label), "-"), "-")
	if len(part) > 60 {
		part = part[:60]
	}
	id := now.UTC().Format("20060102T150405Z")
	if part != "" {
		id += "-" + part
	}
	return id + "-" + hex.EncodeToString(b[:])
}

// Run is one engine invocation's private run directory.
type Run struct {
	ID  string
	Dir string
}

// CreateRun creates the owner-only directory $state/ok/runs/<id> (mode 0700).
// It refuses an existing directory and a state path that is not canonical,
// because the engine accepts only the canonical directory.
func CreateRun(getenv func(string) string, id string) (*Run, error) {
	if !runIDPattern.MatchString(id) {
		return nil, fmt.Errorf("invalid lifecycle run ID %q", id)
	}
	state, err := StateRoot(getenv)
	if err != nil {
		return nil, err
	}
	runs := filepath.Join(state, "ok", "runs")
	if err := os.MkdirAll(runs, 0o700); err != nil {
		return nil, err
	}
	if resolved, err := filepath.EvalSymlinks(runs); err != nil || resolved != runs {
		return nil, fmt.Errorf("lifecycle state directory %s must be a canonical path without symlinks", runs)
	}
	dir := filepath.Join(runs, id)
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, fmt.Errorf("cannot create lifecycle run directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	return &Run{ID: id, Dir: dir}, nil
}

// Env is the run binding the engine reads.
func (r *Run) Env() []string { return []string{EnvRunID + "=" + r.ID, EnvRunDir + "=" + r.Dir} }

// EventsPath and ResultPath are the run's projections.
func (r *Run) EventsPath() string { return filepath.Join(r.Dir, "events.ndjson") }
func (r *Run) ResultPath() string { return filepath.Join(r.Dir, "result.json") }

// Stream reads and validates events.ndjson incrementally. Not safe for
// concurrent use: one goroutine polls, then Finish runs after it stopped.
type Stream struct {
	// ViaMake marks a stream whose engine runs under GNU make. make ends with
	// its own status 2 when a recipe fails, whatever the engine's non-zero
	// status was (L-1). Only that exact case is mapped; see Finish.
	ViaMake bool

	run      *Run
	offset   int64
	partial  []byte
	last     int64
	terminal *Event
	err      error
	count    int
}

func NewStream(run *Run) *Stream { return &Stream{run: run} }

// Err is the first validation error, if any; it is permanent.
func (s *Stream) Err() error { return s.err }

// Count is the number of valid events seen.
func (s *Stream) Count() int { return s.count }

// Poll reads newly appended complete lines and hands each valid event to
// handle in order. After the first invalid line it stops delivering events.
func (s *Stream) Poll(handle func(Event)) {
	if s.err != nil {
		return
	}
	path := s.run.EventsPath()
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		s.err = err
		return
	}
	if !info.Mode().IsRegular() {
		s.err = errors.New("events.ndjson is not a regular file")
		return
	}
	if info.Size() < s.offset {
		s.err = errors.New("events.ndjson was truncated")
		return
	}
	f, err := os.Open(path)
	if err != nil {
		s.err = err
		return
	}
	defer f.Close()
	if _, err := f.Seek(s.offset, io.SeekStart); err != nil {
		s.err = err
		return
	}
	data, err := io.ReadAll(io.LimitReader(f, maxEventLineBytes*4))
	if err != nil {
		s.err = err
		return
	}
	s.offset += int64(len(data))
	s.partial = append(s.partial, data...)
	for s.err == nil {
		i := bytes.IndexByte(s.partial, '\n')
		if i < 0 {
			if len(s.partial) > maxEventLineBytes {
				s.err = errors.New("event line exceeds the size limit")
			}
			return
		}
		line := append([]byte(nil), s.partial[:i]...)
		s.partial = s.partial[i+1:]
		e, err := s.check(line)
		if err != nil {
			s.err = err
			return
		}
		handle(e)
	}
}

func (s *Stream) check(line []byte) (Event, error) {
	var e Event
	if err := json.Unmarshal(line, &e); err != nil {
		return e, fmt.Errorf("event %d is not valid JSON: %v", s.last+1, err)
	}
	e.Raw = line
	switch {
	case s.terminal != nil:
		return e, fmt.Errorf("event %d follows the terminal result", e.Sequence)
	case e.SchemaVersion != SchemaVersion:
		return e, fmt.Errorf("event %d has schema_version %q", e.Sequence, e.SchemaVersion)
	case e.RunID != s.run.ID:
		return e, fmt.Errorf("event %d belongs to run %q", e.Sequence, e.RunID)
	case e.Sequence != s.last+1:
		return e, fmt.Errorf("event sequence gap: expected %d, got %d", s.last+1, e.Sequence)
	case !Levels[e.Level]:
		return e, fmt.Errorf("event %d has unknown level %q", e.Sequence, e.Level)
	case e.Code == "" || e.Message == "" || e.Step == "":
		return e, fmt.Errorf("event %d lacks code, step or message", e.Sequence)
	}
	if _, err := time.Parse(time.RFC3339Nano, e.Timestamp); err != nil {
		return e, fmt.Errorf("event %d has an invalid timestamp", e.Sequence)
	}
	s.last = e.Sequence
	s.count++
	if e.Code == CodeResult {
		t := e
		s.terminal = &t
	}
	return e, nil
}

// PlanOf returns details.plan of a LIFECYCLE_PLAN event.
func PlanOf(e Event) (Plan, error) {
	var d struct {
		Plan *Plan `json:"plan"`
	}
	if err := json.Unmarshal(e.Details, &d); err != nil || d.Plan == nil {
		return Plan{}, errors.New("LIFECYCLE_PLAN carries no plan")
	}
	return *d.Plan, nil
}

// StepText returns details.text of an AUTHORIZATION_REQUIRED for a step
// without a bound plan.
func StepText(e Event) string {
	var d struct {
		Text string `json:"text"`
	}
	json.Unmarshal(e.Details, &d)
	return d.Text
}

// Verdict is the CLI's decision about one engine invocation.
type Verdict struct {
	Success bool
	Outcome string // success, failed, stopped, interrupted
	Reason  string // why it is not success (empty on success)
	Message string // the engine's terminal message, if any
	Result  *Result
	Elapsed time.Duration // duration_ms of the terminal event (0 if absent)
}

// ExitCode returns the process exit status (-1 for a signal) or an error
// when the process did not run at all.
func ExitCode(procErr error) (int, error) {
	if procErr == nil {
		return 0, nil
	}
	var exit interface{ ExitCode() int }
	if errors.As(procErr, &exit) {
		return exit.ExitCode(), nil
	}
	return 0, procErr
}

// Finish reads the remaining events and decides. Success requires a valid,
// gapless stream ending in LIFECYCLE_RESULT with outcome success, an
// identical result.json, and a process exit status of 0 that matches it.
func (s *Stream) Finish(procErr error, handle func(Event)) Verdict {
	s.Poll(handle)
	exit, startErr := ExitCode(procErr)
	failed := func(reason string) Verdict { return Verdict{Outcome: OutcomeFailed, Reason: reason} }
	if startErr != nil {
		return failed("the engine did not run: " + startErr.Error())
	}
	if s.err != nil {
		return failed("invalid lifecycle event stream: " + s.err.Error())
	}
	if len(s.partial) != 0 {
		return failed("invalid lifecycle event stream: incomplete last line")
	}
	if s.count == 0 {
		return failed(fmt.Sprintf("the engine wrote no lifecycle events (exit status %d)", exit))
	}
	if s.terminal == nil {
		return failed(fmt.Sprintf("the engine ended without a lifecycle result (exit status %d)", exit))
	}
	var d struct {
		Result *Result `json:"result"`
	}
	if err := json.Unmarshal(s.terminal.Details, &d); err != nil || d.Result == nil {
		return failed("LIFECYCLE_RESULT carries no result")
	}
	res := d.Result
	v := Verdict{Outcome: res.Outcome, Message: s.terminal.Message, Result: res}
	if s.terminal.DurationMS != nil {
		v.Elapsed = time.Duration(*s.terminal.DurationMS) * time.Millisecond
	}
	inconsistent := func(reason string) Verdict {
		return Verdict{Outcome: OutcomeFailed, Reason: reason, Message: v.Message, Result: res}
	}
	if level, ok := resultLevel[res.Outcome]; !ok || level != s.terminal.Level {
		return inconsistent(fmt.Sprintf("result outcome %q does not match level %s", res.Outcome, s.terminal.Level))
	}
	if res.SchemaVersion != SchemaVersion || res.RunID != s.run.ID {
		return inconsistent("the lifecycle result belongs to another run or schema")
	}
	if err := sameResult(s.run.ResultPath(), s.terminal.Details); err != nil {
		return inconsistent(err.Error())
	}
	if exit == -1 { // ended by a signal: never success
		if res.Outcome == OutcomeInterrupt {
			v.Reason = "interrupted"
			return v
		}
		return inconsistent("the engine was ended by a signal")
	}
	if res.ExitStatus != exit && !s.makeFailure(exit, res) {
		return inconsistent(fmt.Sprintf("exit status %d differs from the recorded %d", exit, res.ExitStatus))
	}
	if res.Outcome == OutcomeSuccess {
		if exit != 0 {
			return inconsistent(fmt.Sprintf("success with exit status %d", exit))
		}
		v.Success = true
		return v
	}
	if exit == 0 {
		return inconsistent("outcome " + res.Outcome + " with exit status 0")
	}
	v.Reason = s.terminal.Message
	return v
}

// makeFailure is the one accepted difference between the process status and
// the recorded one: GNU make's own status 2 around an engine that recorded a
// non-zero status with a non-success outcome. Everything else Finish requires
// (valid gapless stream, terminal result, identical result.json) has already
// been checked; success always needs recorded 0 and process 0.
func (s *Stream) makeFailure(exit int, res *Result) bool {
	return s.ViaMake && exit == 2 && res.ExitStatus != 0 && res.Outcome != OutcomeSuccess
}

// sameResult requires result.json to be a private regular file equal to
// details.result of the terminal event.
func sameResult(path string, details json.RawMessage) error {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("result.json is missing")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var file, event any
	var d struct {
		Result json.RawMessage `json:"result"`
	}
	if json.Unmarshal(data, &file) != nil || json.Unmarshal(details, &d) != nil || json.Unmarshal(d.Result, &event) != nil {
		return errors.New("result.json is not valid JSON")
	}
	if !reflect.DeepEqual(file, event) {
		return errors.New("result.json differs from the terminal event")
	}
	return nil
}

// PlanLines renders a plan for the operator: what will change, what stays
// protected, what is required, who authorizes and until when. Digests are
// added only when verbose.
func PlanLines(p Plan, verbose bool) []string {
	title := fmt.Sprintf("Plan: %s · %s %s", p.Operation, p.WorkspaceKind, p.Target)
	lines := []string{title}
	if p.Summary != "" {
		lines = append(lines, "  "+p.Summary)
	}
	section := func(title, mark string, items []string) {
		if len(items) == 0 {
			return
		}
		lines = append(lines, "  "+title)
		for _, item := range items {
			lines = append(lines, fmt.Sprintf("    %s %s", mark, item))
		}
	}
	section("Will change:", "-", p.Changes)
	section("Warnings:", "!", p.Warnings)
	section("Stays protected:", "+", p.Protections)
	section("Requires:", "✓", p.Prerequisites)
	if len(p.Scope.AssetIDs) > 0 {
		lines = append(lines, "  Hosts: "+strings.Join(p.Scope.AssetIDs, ", "))
	}
	lines = append(lines, fmt.Sprintf("  Authorized as %s · valid until %s", orDash(p.Role), orDash(p.ExpiresAt)))
	if verbose {
		short := func(d string) string {
			if len(d) > 19 {
				return d[:19] + "…"
			}
			return d
		}
		lines = append(lines,
			"  plan      "+p.PlanID,
			fmt.Sprintf("  release   %s (tree %s, engine %s)", p.Runtime.IndexDigest, short(p.Runtime.TreeDigest), p.Runtime.EngineCommit),
			fmt.Sprintf("  scope     management %s · namespace %s · cluster %s", orDash(p.Scope.ManagementUID),
				orDash(p.Scope.NamespaceUID), orDash(p.Scope.ClusterUID)),
			fmt.Sprintf("  inputs    %s · state %s", short(p.InputsDigest), short(p.StateDigest)))
	} else if p.PlanID != "" {
		id := p.PlanID
		if len(id) > 19 {
			id = id[:19] + "…"
		}
		lines = append(lines, "  Plan ID "+id+" (details: --verbose)")
	}
	return lines
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
