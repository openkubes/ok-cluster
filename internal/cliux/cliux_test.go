package cliux

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func env(values map[string]string) func(string) string {
	return func(k string) string { return values[k] }
}

func TestModeDetection(t *testing.T) {
	var buf bytes.Buffer
	if m := DetectMode(Options{JSON: true}, env(nil), &buf); m != JSON {
		t.Fatalf("--json: %v", m)
	}
	if m := DetectMode(Options{}, env(nil), &buf); m != Plain {
		t.Fatalf("non-terminal writer must be plain: %v", m)
	}
	tty, err := os.OpenFile("/dev/tty", os.O_WRONLY, 0)
	if err != nil {
		t.Skip("no controlling terminal")
	}
	defer tty.Close()
	if m := DetectMode(Options{}, env(nil), tty); m != TTY {
		t.Fatalf("terminal: %v", m)
	}
	for _, e := range []map[string]string{{"NO_COLOR": "1"}, {"CI": "true"}, {"TERM": "dumb"}} {
		if m := DetectMode(Options{}, env(e), tty); m != Plain {
			t.Fatalf("%v must disable colors and animation: %v", e, m)
		}
	}
}

func TestTTYShowsSpinnerThenStaticGreenOK(t *testing.T) {
	var out syncBuffer
	r := New("ok up", TTY, false, &out)
	r.tick = time.Millisecond
	a := r.Start("verify", "Verifying release", false)
	time.Sleep(20 * time.Millisecond)
	if strings.Contains(out.String(), "[OK]") {
		t.Fatal("[OK] before the operation completed")
	}
	if !strings.Contains(out.String(), "\x1b[32m") || !strings.Contains(out.String(), " ok") {
		t.Fatalf("no green ok spinner: %q", out.String())
	}
	a.Done("Release verified", nil)
	a.Done("again", nil) // ends once
	got := out.String()
	if !strings.HasSuffix(got, "\x1b[32m[OK]\x1b[0m Release verified\n") || strings.Count(got, "[OK]") != 1 {
		t.Fatalf("final line: %q", got)
	}
}

func TestPlainHasNoColorsNoAnimationAndShowsLogOnFailure(t *testing.T) {
	var out bytes.Buffer
	r := New("ok up", Plain, false, &out)
	a := r.Start("bootstrap", "make bootstrap", false)
	a.Failed("make bootstrap failed (exit 2)", "/state/ok/logs/x.log", map[string]string{"release": "sha256:1"})
	r.Warn("runtime is incomplete", nil)
	r.Emit(Event{Status: Stop, Message: "gate"})
	got := out.String()
	if strings.Contains(got, "\x1b[") {
		t.Fatalf("ANSI in plain output: %q", got)
	}
	want := "[WAIT] make bootstrap\n[FAIL] make bootstrap failed (exit 2)\n       technical log: /state/ok/logs/x.log\n[WARN] runtime is incomplete\n[STOP] gate\n"
	if got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
}

func TestVerboseAddsDetailsDefaultDoesNot(t *testing.T) {
	for _, verbose := range []bool{false, true} {
		var out bytes.Buffer
		r := New("ok init", Plain, verbose, &out)
		r.Detail("launch", map[string]string{"tree": "sha256:t", "oklab": "abc"})
		r.Info("Workspace prepared", map[string]string{"workspace": "/w"})
		got := out.String()
		hasDetail := strings.Contains(got, "launch") && strings.Contains(got, "oklab: abc") && strings.Contains(got, "workspace: /w")
		if hasDetail != verbose || !strings.Contains(got, "[INFO] Workspace prepared") {
			t.Fatalf("verbose=%v: %q", verbose, got)
		}
	}
}

func TestJSONIsMachineReadableWithoutPresentation(t *testing.T) {
	var out bytes.Buffer
	r := New("ok up", JSON, false, &out)
	r.now = func() time.Time { return time.Date(2026, 12, 11, 22, 0, 0, 0, time.UTC) }
	a := r.Start("provision", "make provision", false)
	a.Stopped("authorization missing", "/l.log", map[string]string{"step": "provision"})
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 || strings.Contains(out.String(), "\x1b") {
		t.Fatalf("output %q", out.String())
	}
	var events []Event
	for _, l := range lines {
		var e Event
		if err := json.Unmarshal([]byte(l), &e); err != nil {
			t.Fatal(err)
		}
		events = append(events, e)
	}
	if events[0].Status != Wait || events[1].Status != Stop || events[1].Log != "/l.log" || events[1].Format != EventFormat ||
		events[1].Command != "ok up" || events[1].Step != "provision" {
		t.Fatalf("events %+v", events)
	}
}

func TestInteractiveOperationsDrawNoSpinner(t *testing.T) {
	var out syncBuffer
	r := New("ok up", TTY, false, &out)
	r.tick = time.Millisecond
	a := r.Start("bootstrap", "make bootstrap", true)
	time.Sleep(10 * time.Millisecond)
	if strings.Contains(out.String(), "⠋") {
		t.Fatal("spinner drawn over an interactive operation")
	}
	a.Done("bootstrap", nil)
}

func TestInterruptedOperationNeverReportsSuccess(t *testing.T) {
	var out syncBuffer
	r := New("ok up", TTY, false, &out)
	r.tick = time.Millisecond
	a := r.Start("verify", "Verifying", false)
	r.Close() // interrupted: spinner stopped, no outcome reported
	a.Stopped("interrupted; nothing further started", "/l.log", nil)
	got := out.String()
	if strings.Contains(got, "[OK]") || !strings.Contains(got, "[STOP]") {
		t.Fatalf("%q", got)
	}
}

func TestConfirm(t *testing.T) {
	for line, want := range map[string]bool{
		"ok\n": true, "OK\n": true, "Ok": true, "  ok \r\n": true,
		"okay\n": false, "o\n": false, "ok!\n": false, "ok ok\n": false, "\n": false, "no\n": false, "yes\n": false,
	} {
		if Confirm(line, "ok") != want {
			t.Errorf("Confirm(%q, ok) = %v", line, !want)
		}
	}
	// Resource-specific tokens stay exact and case-sensitive.
	if !Confirm("provision cluster-a\n", "provision cluster-a") || Confirm("PROVISION cluster-a\n", "provision cluster-a") ||
		Confirm("ok\n", "provision cluster-a") || Confirm("provision\n", "provision cluster-a") {
		t.Fatal("resource-specific confirmation weakened")
	}
}

func TestLogIsPrivateAndGateClassifiesStops(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "logs")
	l, err := OpenLog(dir, "ok up", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	l.Note("release %s", "sha256:1")
	info, _ := os.Stat(l.Path)
	dinfo, _ := os.Stat(dir)
	if info.Mode().Perm() != 0o600 || dinfo.Mode().Perm() != 0o700 || !strings.HasPrefix(filepath.Base(l.Path), "") {
		t.Fatalf("modes %o %o", info.Mode().Perm(), dinfo.Mode().Perm())
	}
	var g Gate
	g.Write([]byte("plan...\nSTOP: the reservation authority is not commissioned"))
	if g.Stopped() != "the reservation authority is not commissioned" {
		t.Fatalf("gate %q", g.Stopped())
	}
	var r Gate
	r.Write([]byte("all fine\n"))
	if r.Stopped() != "" {
		t.Fatal("false stop")
	}
	var stdout, stderr bytes.Buffer
	jr := New("ok up", JSON, false, &stdout)
	o, _ := Outputs(jr, l, &r, &stdout, &stderr)
	o.Write([]byte("engine output\n"))
	if stdout.Len() != 0 || stderr.String() != "engine output\n" {
		t.Fatalf("JSON mode must keep stdout machine-readable: %q %q", stdout.String(), stderr.String())
	}
}

func TestSpinnerShowsRunningTimeForLongSteps(t *testing.T) {
	if runningFor(9*time.Second) != "" || runningFor(135*time.Second+400*time.Millisecond) != " · running 2m15s" {
		t.Fatalf("%q %q", runningFor(9*time.Second), runningFor(135*time.Second))
	}
}
