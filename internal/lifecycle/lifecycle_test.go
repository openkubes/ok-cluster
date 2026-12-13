package lifecycle

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The frozen ok-lifecycle/v1 fixtures (FROZEN-SHA256SUMS) are copied
// unchanged into testdata/v1.

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "v1", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func fixtureRun(t *testing.T, events, result []byte) *Run {
	t.Helper()
	state := t.TempDir()
	state, _ = filepath.EvalSymlinks(state)
	run, err := CreateRun(func(k string) string {
		if k == "XDG_STATE_HOME" {
			return state
		}
		return ""
	}, "run-example")
	if err != nil {
		t.Fatal(err)
	}
	if events != nil {
		os.WriteFile(run.EventsPath(), events, 0o600)
	}
	if result != nil {
		os.WriteFile(run.ResultPath(), result, 0o600)
	}
	return run
}

func TestCreateRunIsPrivateCanonicalAndNeverReused(t *testing.T) {
	state, _ := filepath.EvalSymlinks(t.TempDir())
	getenv := func(k string) string {
		if k == "XDG_STATE_HOME" {
			return state
		}
		return ""
	}
	id := NewRunID("ok up bootstrap", time.Date(2026, 12, 12, 16, 31, 0, 0, time.UTC))
	if !runIDPattern.MatchString(id) || !strings.HasPrefix(id, "20261212T163100Z-ok-up-bootstrap-") {
		t.Fatalf("run id %q", id)
	}
	run, err := CreateRun(getenv, id)
	if err != nil {
		t.Fatal(err)
	}
	if run.Dir != filepath.Join(state, "ok", "runs", id) {
		t.Fatalf("dir %s", run.Dir)
	}
	info, _ := os.Stat(run.Dir)
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
	env := strings.Join(run.Env(), " ")
	if env != "OKC_RUN_ID="+id+" OKC_RUN_DIR="+run.Dir {
		t.Fatalf("env %s", env)
	}
	if _, err := CreateRun(getenv, id); err == nil {
		t.Fatal("reused a run directory")
	}
	for _, bad := range []string{"", "../x", "a/b", ".hidden", strings.Repeat("a", 129)} {
		if _, err := CreateRun(getenv, bad); err == nil {
			t.Fatalf("accepted run id %q", bad)
		}
	}
	link := filepath.Join(t.TempDir(), "link")
	os.Symlink(state, link)
	if _, err := CreateRun(func(k string) string {
		if k == "XDG_STATE_HOME" {
			return link
		}
		return ""
	}, "x1"); err == nil {
		t.Fatal("accepted a symlinked state root")
	}
}

func TestFrozenFixtureStreamIsSuccess(t *testing.T) {
	run := fixtureRun(t, fixture(t, "events.ndjson"), fixture(t, "result.json"))
	s := NewStream(run)
	var codes []string
	v := s.Finish(nil, func(e Event) { codes = append(codes, e.Level+":"+e.Code) })
	if !v.Success || v.Outcome != OutcomeSuccess || v.Message != "Workload teardown verified." {
		t.Fatalf("verdict %+v", v)
	}
	if strings.Join(codes, ",") != "INFO:LIFECYCLE_PLAN,INFO:PLAN_AUTHORIZED,WAIT:HOST_CLEANUP_PENDING,OK:LIFECYCLE_RESULT" {
		t.Fatalf("codes %v", codes)
	}
}

func TestFrozenFixturePlanAndProjections(t *testing.T) {
	run := fixtureRun(t, fixture(t, "events.ndjson"), nil)
	var plan Plan
	NewStream(run).Poll(func(e Event) {
		if e.Code == CodePlan {
			p, err := PlanOf(e)
			if err != nil {
				t.Fatal(err)
			}
			plan = p
		}
	})
	if plan.PlanID != "sha256:0b481c9c3ce304627e0833184b7f564f2278c32a649134b0a816f9af0f025c47" || plan.Role != "workload-operator" ||
		len(plan.Changes) != 5 || plan.Scope.ClusterUID == "" {
		t.Fatalf("plan %+v", plan)
	}
	short := strings.Join(PlanLines(plan, false), "\n")
	for _, want := range []string{"Plan: down · workload example", "Will change:", "- reset-target-cluster", "Stays protected:",
		"Requires:", "Authorized as workload-operator · valid until 2026-12-12T14:45:00Z", "Plan ID sha256:0b481c9c3ce3"} {
		if !strings.Contains(short, want) {
			t.Fatalf("default plan lacks %q:\n%s", want, short)
		}
	}
	if strings.Contains(short, plan.Runtime.IndexDigest) {
		t.Fatalf("default plan shows digests:\n%s", short)
	}
	text := strings.Join(PlanLines(plan, true), "\n")
	for _, want := range []string{plan.PlanID, "workload-operator", "reset-target-cluster", "! Kubernetes data", "+ preserve-management",
		"verified-backup-receipt", "example-control-plane", "2026-12-12T14:45:00Z", plan.Runtime.IndexDigest} {
		if !strings.Contains(text, want) {
			t.Fatalf("plan display lacks %q:\n%s", want, text)
		}
	}
}

func TestStreamFailuresAreNeverSuccess(t *testing.T) {
	events := fixture(t, "events.ndjson")
	result := fixture(t, "result.json")
	lines := strings.SplitAfter(string(events), "\n")
	exit2 := exec.Command("/bin/sh", "-c", "exit 2").Run()
	cases := map[string]struct {
		events, result []byte
		proc           error
		want           string
	}{
		"no stream":         {nil, nil, nil, "no lifecycle events"},
		"no terminal":       {[]byte(strings.Join(lines[:3], "")), nil, nil, "without a lifecycle result"},
		"gap":               {[]byte(lines[0] + lines[2] + lines[3]), result, nil, "sequence gap"},
		"partial line":      {[]byte(strings.TrimSuffix(string(events), "\n") + "\n{\"schema"), result, nil, "incomplete"},
		"no result.json":    {events, nil, nil, "result.json is missing"},
		"differing result":  {events, bytes.Replace(result, []byte("example-run"), []byte("other-run"), 1), nil, "differs"},
		"exit mismatch":     {events, result, exit2, "exit status 2 differs"},
		"engine not run":    {events, result, errors.New("exec: not found"), "did not run"},
		"wrong run":         {bytes.ReplaceAll(events, []byte("run-example"), []byte("run-other")), result, nil, "belongs to run"},
		"wrong schema":      {bytes.Replace(events, []byte(`"schema_version":"1"`), []byte(`"schema_version":"2"`), 1), result, nil, "schema_version"},
		"level mismatch":    {bytes.Replace(events, []byte(`"level":"OK"`), []byte(`"level":"INFO"`), 1), result, nil, "does not match level"},
		"event after final": {[]byte(string(events) + lines[3]), result, nil, "follows the terminal"},
		"not json":          {[]byte("hello\n"), result, nil, "not valid JSON"},
	}
	for name, c := range cases {
		run := fixtureRun(t, c.events, c.result)
		v := NewStream(run).Finish(c.proc, func(Event) {})
		if v.Success || !strings.Contains(v.Reason, c.want) {
			t.Errorf("%s: %+v", name, v)
		}
	}
}

func TestStoppedAndFailedOutcomesKeepTheirKind(t *testing.T) {
	events := fixture(t, "events.ndjson")
	exit1 := exec.Command("/bin/sh", "-c", "exit 1").Run()
	for outcome, level := range map[string]string{OutcomeStopped: "STOP", OutcomeFailed: "FAIL"} {
		ev := bytes.Replace(events, []byte(`"level":"OK","code":"LIFECYCLE_RESULT"`), []byte(`"level":"`+level+`","code":"LIFECYCLE_RESULT"`), 1)
		ev = bytes.Replace(ev, []byte(`"outcome":"success","exit_status":0`), []byte(`"outcome":"`+outcome+`","exit_status":1`), 1)
		res := []byte(`{"schema_version":"1","run_id":"run-example","plan_id":"sha256:0b481c9c3ce304627e0833184b7f564f2278c32a649134b0a816f9af0f025c47","outcome":"` +
			outcome + `","exit_status":1,"evidence_ref":"example-run/result.json"}`)
		v := NewStream(fixtureRun(t, ev, res)).Finish(exit1, func(Event) {})
		if v.Success || v.Outcome != outcome {
			t.Errorf("%s: %+v", outcome, v)
		}
		// The same stopped result with exit status 0 is inconsistent.
		if v := NewStream(fixtureRun(t, ev, res)).Finish(nil, func(Event) {}); v.Success || v.Outcome != OutcomeFailed {
			t.Errorf("%s with exit 0: %+v", outcome, v)
		}
	}
}

func TestImplementsV1(t *testing.T) {
	dir := t.TempDir()
	if ImplementsV1(dir) {
		t.Fatal("legacy release reported as v1")
	}
	os.MkdirAll(filepath.Join(dir, "oklab", "lib"), 0o755)
	os.WriteFile(filepath.Join(dir, EngineMarkerFile), []byte("#"), 0o644)
	if !ImplementsV1(dir) {
		t.Fatal("v1 release not detected")
	}
}

// L-1: GNU make's status 2 around a recorded non-zero engine status is the only
// accepted difference; it never yields success, and only for streams under make.
func TestMakeExitMappingIsStrict(t *testing.T) {
	events := fixture(t, "events.ndjson")
	exitOf := func(code int) error {
		if code == 0 {
			return nil
		}
		return exec.Command("/bin/sh", "-c", "exit "+strconv.Itoa(code)).Run()
	}
	failed := bytes.Replace(events, []byte(`"level":"OK","code":"LIFECYCLE_RESULT"`), []byte(`"level":"FAIL","code":"LIFECYCLE_RESULT"`), 1)
	failed = bytes.Replace(failed, []byte(`"outcome":"success","exit_status":0`), []byte(`"outcome":"failed","exit_status":1`), 1)
	failedResult := []byte(`{"schema_version":"1","run_id":"run-example","plan_id":"sha256:0b481c9c3ce304627e0833184b7f564f2278c32a649134b0a816f9af0f025c47","outcome":"failed","exit_status":1,"evidence_ref":"example-run/result.json"}`)
	cases := []struct {
		name           string
		events, result []byte
		viaMake        bool
		process        int
		outcome        string
		reasonHas      string
	}{
		{"make 2 around recorded 1", failed, failedResult, true, 2, OutcomeFailed, "Workload teardown verified."},
		{"same without make", failed, failedResult, false, 2, OutcomeFailed, "differs from the recorded 1"},
		{"make 3 around recorded 1", failed, failedResult, true, 3, OutcomeFailed, "differs from the recorded 1"},
		{"make 2 around recorded success", events, fixture(t, "result.json"), true, 2, OutcomeFailed, "differs from the recorded 0"},
		{"make 0 around recorded 1", failed, failedResult, true, 0, OutcomeFailed, "differs from the recorded 1"},
		{"make 2 without result.json", failed, nil, true, 2, OutcomeFailed, "result.json is missing"},
		{"make 2 with gap", []byte(strings.Join(strings.SplitAfter(string(failed), "\n")[1:], "")), failedResult, true, 2, OutcomeFailed, "sequence gap"},
	}
	for _, c := range cases {
		s := NewStream(fixtureRun(t, c.events, c.result))
		s.ViaMake = c.viaMake
		v := s.Finish(exitOf(c.process), func(Event) {})
		if v.Success || v.Outcome != c.outcome || !strings.Contains(v.Reason, c.reasonHas) {
			t.Errorf("%s: %+v", c.name, v)
		}
	}
	// Success remains exact: recorded 0 and process 0.
	s := NewStream(fixtureRun(t, events, fixture(t, "result.json")))
	s.ViaMake = true
	if v := s.Finish(nil, func(Event) {}); !v.Success {
		t.Fatalf("success under make: %+v", v)
	}
}
