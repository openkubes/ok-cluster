package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openkubes/ok-cluster/internal/lifecycle"
)

// CR-1: STOP and FAIL show the engine's operator-safe reason and supported next step.
func TestStopShowsReasonAndNext(t *testing.T) {
	digest, ws := v1Release(t, "workload")
	var launches, relays []string
	var out bytes.Buffer
	start := fakeEngine(t, workspaceInfo(digest, "workload"), &launches, &relays, map[string]engineScript{"network-check": func(e *engineRun) error {
		return e.finish("stopped", 1, map[string]any{"reason": "temporary network fixtures from an earlier run are still present",
			"next": "ok recover"})
	}})
	err := runByohSingleWith("verify", []string{"--workspace", ws}, nil, &out, &out, start)
	got := out.String()
	if err == nil || !strings.Contains(got, "[STOP] Network verification stopped") ||
		!strings.Contains(got, "reason: temporary network fixtures from an earlier run are still present") ||
		!strings.Contains(got, "next: ok recover") || !strings.Contains(got, "run: ") {
		t.Fatalf("%v\n%s", err, got)
	}
}

// CR-1: ok kubeconfig prints the path and a copyable export, never the content.
func TestKubeconfigPathAndExport(t *testing.T) {
	digest, ws := v1Release(t, "workload")
	path := filepath.Join(ws, "cluster-a.kubeconfig")
	var launches, relays []string
	var out bytes.Buffer
	start := fakeEngine(t, workspaceInfo(digest, "workload"), &launches, &relays, map[string]engineScript{"kubeconfig": func(e *engineRun) error {
		return e.finish("success", 0, map[string]any{"kubeconfig": map[string]any{"path": path}})
	}})
	if err := runByohSingleWith("kubeconfig", []string{"--workspace", ws}, nil, &out, &out, start); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "[INFO] Kubeconfig: "+path) || !strings.Contains(out.String(), "  export KUBECONFIG="+path) {
		t.Fatalf("%s", out.String())
	}
}

// CR-1: a binding the engine already transferred inside the authorized plan is read back,
// with no second question; a missing value is a STOP.
func TestTransferredBindingIsReadBackWithoutQuestion(t *testing.T) {
	digest, mgmt := v1Release(t, "management")
	wl := boundWorkspace(t, digest, "workload")
	day0 := filepath.Join(wl, "day0.yaml")
	sha := strings.Repeat("c", 64)
	term := &fakeTerminal{answers: []string{"ok\n"}} // only the engine's plan question
	term.install(t)
	authorize := func(write bool) engineScript {
		return func(e *engineRun) error {
			plan := frozenPlan(t)
			e.emit("INFO", lifecycle.CodePlan, "Review the administrator binding plan.", "plan", map[string]any{"plan": plan})
			if !e.authorize(plan["plan_id"].(string)) {
				return e.finish("stopped", 1, nil)
			}
			if write {
				os.WriteFile(day0, []byte("kind: workload\nadministrator:\n  sha256: \""+sha+"\"\n"), 0o600)
			}
			return e.finish("success", 0, map[string]any{"administrator_binding": map[string]any{
				"workload": "a", "sha256": sha, "day0_path": day0, "transferred": true}})
		}
	}
	var launches, relays []string
	var out bytes.Buffer
	start := fakeEngine(t, workspaceInfo(digest, "management"), &launches, &relays, map[string]engineScript{"authorize": authorize(true)})
	if err := runByohSingleWith("authorize", []string{"--workspace", mgmt, "--workload", wl}, nil, &out, &out, start); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if len(term.prompts) != 1 || !strings.Contains(out.String(), "Administrator binding is in "+day0+" (read back)") {
		t.Fatalf("prompts=%d\n%s", len(term.prompts), out.String())
	}
	os.WriteFile(day0, []byte("kind: workload\n"), 0o600)
	term2 := &fakeTerminal{answers: []string{"ok\n"}}
	term2.install(t)
	out.Reset()
	start = fakeEngine(t, workspaceInfo(digest, "management"), &launches, &relays, map[string]engineScript{"authorize": authorize(false)})
	if err := runByohSingleWith("authorize", []string{"--workspace", mgmt, "--workload", wl}, nil, &out, &out, start); err == nil ||
		!strings.Contains(out.String(), "does not carry "+sha) {
		t.Fatalf("missing transfer not stopped: %v\n%s", err, out.String())
	}
}

// CR-1: the plan summary and grouped sections are shown; digests only with --verbose.
func TestPlanSummaryIsShown(t *testing.T) {
	digest, ws := v1Release(t, "workload")
	term := &fakeTerminal{answers: []string{"ok\n"}}
	term.install(t)
	var launches, relays []string
	var out bytes.Buffer
	start := fakeEngine(t, workspaceInfo(digest, "workload"), &launches, &relays, map[string]engineScript{"destroy": func(e *engineRun) error {
		plan := frozenPlan(t)
		plan["summary"] = "Remove workload example from 2 hosts and release its reservations."
		e.emit("INFO", lifecycle.CodePlan, "Review the workload teardown plan.", "plan", map[string]any{"plan": plan})
		if !e.authorize(plan["plan_id"].(string)) {
			return e.finish("stopped", 1, nil)
		}
		return e.finish("success", 0, nil)
	}})
	if err := runByohSingleWith("down", []string{"--workspace", ws}, nil, &out, &out, start); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	got := out.String()
	if !strings.Contains(got, "  Remove workload example from 2 hosts and release its reservations.") ||
		!strings.Contains(got, "Will change:") || strings.Contains(got, "sha256:1111111111") {
		t.Fatalf("%s", got)
	}
}

// CR-1: ok logs shows the newest technical log; --follow prints appended lines until Ctrl-C.
func TestLogsShowsAndFollowsTheNewestLog(t *testing.T) {
	state := t.TempDir()
	t.Setenv("XDG_STATE_HOME", state)
	dir := filepath.Join(state, "ok", "logs")
	os.MkdirAll(dir, 0o700)
	old, newest := filepath.Join(dir, "20261201T000000Z-ok-up.1.log"), filepath.Join(dir, "20261213T000000Z-ok-up.2.log")
	os.WriteFile(old, []byte("old\n"), 0o600)
	os.WriteFile(newest, []byte("one\ntwo\nthree\n"), 0o600)
	os.Chtimes(old, time.Now().Add(-time.Hour), time.Now().Add(-time.Hour))
	var out, errOut bytes.Buffer
	if err := runLogs(context.Background(), []string{"--lines", "2"}, &out, &errOut); err != nil {
		t.Fatal(err)
	}
	if out.String() != "two\nthree\n" || !strings.Contains(errOut.String(), newest) {
		t.Fatalf("%q %q", out.String(), errOut.String())
	}
	ctx, cancel := context.WithCancel(context.Background())
	r, w := newSyncBuffer()
	done := make(chan error, 1)
	go func() { done <- runLogs(ctx, []string{"--follow", "--lines", "0"}, w, &errOut) }()
	time.Sleep(100 * time.Millisecond)
	f, _ := os.OpenFile(newest, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("four\n")
	f.Close()
	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(r(), "four") && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil || r() != "four\n" {
		t.Fatalf("follow: %v %q", err, r())
	}
}

type syncBuffer struct {
	mu  chan struct{}
	buf bytes.Buffer
}

func newSyncBuffer() (func() string, *syncBuffer) {
	b := &syncBuffer{mu: make(chan struct{}, 1)}
	return func() string { b.mu <- struct{}{}; defer func() { <-b.mu }(); return b.buf.String() }, b
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu <- struct{}{}
	defer func() { <-b.mu }()
	return b.buf.Write(p)
}
