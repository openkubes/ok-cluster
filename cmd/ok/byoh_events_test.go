package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openkubes/ok-cluster/internal/installerrelease"
	"github.com/openkubes/ok-cluster/internal/lifecycle"
)

// ok-lifecycle/v1: the CLI observes the engine through its run directory.
// These tests stand in for the engine with a function that writes exactly
// what the frozen contract specifies; the plan is the frozen fixture.

func frozenPlan(t *testing.T) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "internal", "lifecycle", "testdata", "v1", "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	var plan map[string]any
	if err := json.Unmarshal(data, &plan); err != nil {
		t.Fatal(err)
	}
	return plan
}

// v1Release installs a verified release that implements ok-lifecycle/v1 and
// a workspace bound to it (Makefile symlink, as make init creates it).
func v1Release(t *testing.T, kind string) (digest, ws string) {
	t.Helper()
	digest = installByohRelease(t, true, lifecycle.EngineMarkerFile)
	state, _ := filepath.EvalSymlinks(t.TempDir())
	t.Setenv("XDG_STATE_HOME", state)
	ws = boundWorkspace(t, digest, kind)
	return digest, ws
}

func boundWorkspace(t *testing.T, digest, kind string) string {
	t.Helper()
	ws := workspace(t, kind)
	if err := os.Symlink(filepath.Join(installedReleaseDir(digest), "oklab", "Makefile"), filepath.Join(ws, "Makefile")); err != nil {
		t.Fatal(err)
	}
	return ws
}

// fakeTerminal answers prompts from a queue; it records the prompts.
type fakeTerminal struct {
	mu      sync.Mutex
	answers []string
	prompts []string
}

func (f *fakeTerminal) install(t *testing.T) {
	previous := openTerminal
	openTerminal = func() (io.ReadWriteCloser, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.answers) == 0 {
			return nil, errors.New("no controlling terminal")
		}
		a := f.answers[0]
		f.answers = f.answers[1:]
		return &ttyConn{f: f, r: strings.NewReader(a)}, nil
	}
	t.Cleanup(func() { openTerminal = previous })
}

type ttyConn struct {
	f *fakeTerminal
	r io.Reader
}

func (c *ttyConn) Read(p []byte) (int, error) { return c.r.Read(p) }
func (c *ttyConn) Write(p []byte) (int, error) {
	c.f.mu.Lock()
	c.f.prompts = append(c.f.prompts, string(p))
	c.f.mu.Unlock()
	return len(p), nil
}
func (c *ttyConn) Close() error { return nil }

// engineRun is the fake engine's view of one invocation.
type engineRun struct {
	t         *testing.T
	id        string
	dir       string
	seq       int
	events    *os.File
	stdin     *bufio.Reader
	target    string
	workspace string
	args      []string
	relays    *[]string
}

func (e *engineRun) emit(level, code, message, step string, details any) {
	e.seq++
	workspace := e.workspace
	if workspace == "" {
		workspace = "ws"
	}
	ev := map[string]any{"schema_version": "1", "timestamp": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"run_id": e.id, "sequence": e.seq, "operation": e.target, "workspace": workspace, "phase": "lifecycle",
		"step": step, "level": level, "code": code, "message": message, "target": "a"}
	if details != nil {
		ev["details"] = details
	}
	if fields, ok := details.(map[string]any); ok && code == lifecycle.CodeAuthRequired {
		if id, ok := fields["plan_id"].(string); ok && id != "" {
			ev["plan_id"] = id
		}
	}
	if code == lifecycle.CodeResult {
		ev["duration_ms"] = 1200
	}
	data, _ := json.Marshal(ev)
	e.events.Write(append(data, '\n'))
}

// finish writes result.json and the terminal event and returns the
// process outcome for exit.
func (e *engineRun) finish(outcome string, exit int, extra map[string]any) error {
	res := map[string]any{"schema_version": "1", "run_id": e.id, "outcome": outcome, "exit_status": exit,
		"evidence_ref": e.id + "/result.json"}
	for k, v := range extra {
		res[k] = v
	}
	data, _ := json.Marshal(res)
	os.WriteFile(filepath.Join(e.dir, "result.json"), data, 0o600)
	level := map[string]string{"success": "OK", "failed": "FAIL", "stopped": "STOP", "interrupted": "STOP"}[outcome]
	e.emit(level, lifecycle.CodeResult, "Engine finished: "+outcome+".", "result", map[string]any{"result": res})
	return engineExit(exit)
}

func engineExit(code int) error {
	if code == 0 {
		return nil
	}
	return exec.Command("/bin/sh", "-c", fmt.Sprintf("exit %d", code)).Run()
}

// authorize behaves like the engine: it emits AUTHORIZATION_REQUIRED, reads
// one line and accepts only exact "ok\n".
func (e *engineRun) authorize(planID string) bool {
	e.emit("INFO", lifecycle.CodeAuthRequired, "Operator authorization is required.", "authorization", map[string]any{"plan_id": planID})
	line, _ := e.stdin.ReadString('\n')
	*e.relays = append(*e.relays, line)
	if line == "ok\n" {
		e.emit("INFO", lifecycle.CodeAuthorized, "Operator authorized the bound plan.", "authorization", nil)
		return true
	}
	e.emit("STOP", lifecycle.CodeAuthDeclined, "Operator authorization was declined.", "authorization", nil)
	return false
}

type engineScript func(e *engineRun) error

// fakeEngine checks the run binding the CLI provides and runs script per
// Make target. workspace-info answers with the given metadata.
func fakeEngine(t *testing.T, info map[string]any, launches *[]string, relays *[]string, scripts map[string]engineScript) byohStarter {
	return func(l installerrelease.Launch, dir string, stdin io.Reader, stdout, stderr io.Writer) error {
		env := map[string]string{}
		for _, kv := range l.Env {
			k, v, _ := strings.Cut(kv, "=")
			env[k] = v
		}
		id, runDir := env[lifecycle.EnvRunID], env[lifecycle.EnvRunDir]
		state := os.Getenv("XDG_STATE_HOME")
		if id == "" || runDir != filepath.Join(state, "ok", "runs", id) {
			t.Errorf("run binding %q %q", id, runDir)
			return engineExit(2)
		}
		if st, err := os.Stat(runDir); err != nil || st.Mode().Perm() != 0o700 {
			t.Errorf("run directory %s: %v", runDir, err)
		}
		target := l.Args[1]
		*launches = append(*launches, target)
		io.WriteString(stdout, "engine-private output for "+target+"\n")
		f, err := os.OpenFile(filepath.Join(runDir, "events.ndjson"), os.O_CREATE|os.O_EXCL|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			t.Errorf("events: %v", err)
			return engineExit(2)
		}
		defer f.Close()
		e := &engineRun{t: t, id: id, dir: runDir, events: f, stdin: bufio.NewReaderSize(stdin, 1), target: target, args: l.Args, relays: relays}
		e.emit("INFO", lifecycle.CodeStarted, "Engine invocation started.", "start", nil)
		if target == "workspace-info" {
			return e.finish("success", 0, map[string]any{"workspace": info})
		}
		script, ok := scripts[target]
		if !ok {
			return e.finish("success", 0, nil)
		}
		return script(e)
	}
}

func workspaceInfo(digest, kind string) map[string]any {
	return map[string]any{"kind": kind, "topology": "byoh", "target": "a", "engine_commit": byohTestCommit,
		"runtime": map[string]any{"index_digest": digest, "tree_digest": "sha256:" + strings.Repeat("2", 64)}}
}

// destroyScript: the frozen plan, the authorization handshake, a WAIT and
// the verified result.
func destroyScript(t *testing.T) engineScript {
	plan := frozenPlan(t)
	return func(e *engineRun) error {
		e.emit("INFO", lifecycle.CodePlan, "Review the workload teardown plan.", "plan", map[string]any{"plan": plan})
		if !e.authorize(plan["plan_id"].(string)) {
			return e.finish("stopped", 1, nil)
		}
		e.emit("WAIT", "HOST_CLEANUP_PENDING", "Waiting for verified host cleanup.", "verify-host-cleanup", nil)
		e.emit("WARN", "SLOW_HOST", "Host cleanup is slower than usual.", "verify-host-cleanup", nil)
		e.emit("DEBUG", "PROBE", "probe detail", "verify-host-cleanup", nil)
		return e.finish("success", 0, nil)
	}
}

func TestV1DownResolvesTheWorkspaceRendersThePlanAndRelaysTheOperatorInput(t *testing.T) {
	digest, ws := v1Release(t, "workload")
	term := &fakeTerminal{answers: []string{"ok\n"}}
	term.install(t)
	var launches, relays []string
	var out bytes.Buffer
	start := fakeEngine(t, workspaceInfo(digest, "workload"), &launches, &relays, map[string]engineScript{"destroy": destroyScript(t)})
	// No --release, no --topology: both come from the workspace.
	if err := runByohSingleWith("down", []string{"--workspace", ws}, nil, &out, &out, start); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	got := out.String()
	if strings.Join(launches, ",") != "workspace-info,destroy" {
		t.Fatalf("launches %v", launches)
	}
	if strings.Join(relays, "|") != "ok\n" || !strings.Contains(strings.Join(term.prompts, ""), "Type ok to authorize") {
		t.Fatalf("relayed %q prompts %q", relays, term.prompts)
	}
	for _, want := range []string{
		"[INFO] Workspace " + ws + " · workload a",
		"[INFO] Review the workload teardown plan.",
		"Plan: down · workload example",
		"Plan ID sha256:0b481c9c3ce3",
		"reset-target-cluster", "! Kubernetes data on the selected workload will be removed.", "+ preserve-management",
		"[INFO] Operator authorized the bound plan.",
		"[WAIT] [3/5] Waiting for verified host cleanup. · a",
		"[WARN] [3/5] Host cleanup is slower than usual. · a",
		"[OK] Workload teardown: Engine finished: success. · 1s",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in\n%s", want, got)
		}
	}
	for _, not := range []string{"engine-private output", "probe detail", "Engine invocation started", "\x1b["} {
		if strings.Contains(got, not) {
			t.Fatalf("default output shows %q:\n%s", not, got)
		}
	}
}

func TestV1VerboseAndDebugLevels(t *testing.T) {
	digest, ws := v1Release(t, "workload")
	for _, mode := range []string{"--verbose", "--debug"} {
		term := &fakeTerminal{answers: []string{"ok\n"}}
		term.install(t)
		var launches, relays []string
		var out bytes.Buffer
		start := fakeEngine(t, workspaceInfo(digest, "workload"), &launches, &relays, map[string]engineScript{"destroy": destroyScript(t)})
		if err := runByohSingleWith("down", []string{"--workspace", ws, mode}, nil, &out, &out, start); err != nil {
			t.Fatal(err)
		}
		got := out.String()
		if !strings.Contains(got, "[INFO] Engine invocation started.") {
			t.Fatalf("%s lacks INFO: %s", mode, got)
		}
		if (mode == "--debug") != strings.Contains(got, "[DEBUG] [3/5] probe detail") {
			t.Fatalf("%s DEBUG visibility wrong: %s", mode, got)
		}
	}
}

func TestV1DeclinedOrMissingTerminalStops(t *testing.T) {
	digest, ws := v1Release(t, "workload")
	for name, answers := range map[string][]string{"declined": {"yes\n"}, "uppercase": {"OK\n"}, "no terminal": nil} {
		term := &fakeTerminal{answers: answers}
		term.install(t)
		var launches, relays []string
		var out bytes.Buffer
		start := fakeEngine(t, workspaceInfo(digest, "workload"), &launches, &relays, map[string]engineScript{"destroy": destroyScript(t)})
		err := runByohSingleWith("down", []string{"--workspace", ws, "--debug"}, nil, &out, &out, start)
		got := out.String()
		var reported reportedError
		if !errors.As(err, &reported) || !strings.Contains(got, "[STOP] Workload teardown stopped") || strings.Contains(got, "[OK] Workload teardown") ||
			!strings.Contains(got, "run: ") || !strings.Contains(got, "evidence: ") || !strings.Contains(got, "technical log: ") ||
			!strings.Contains(got, "technical log excerpt:") {
			t.Fatalf("%s: %v\n%s", name, err, got)
		}
		want := ""
		if answers != nil {
			want = answers[0]
		}
		if strings.Join(relays, "") != want {
			t.Fatalf("%s: relayed %q", name, relays)
		}
	}
}

func TestV1JSONIsNDJSONOnlyWithEngineEventsPassedThrough(t *testing.T) {
	digest, ws := v1Release(t, "workload")
	term := &fakeTerminal{answers: []string{"ok\n"}}
	term.install(t)
	var launches, relays []string
	var stdout, stderr bytes.Buffer
	start := fakeEngine(t, workspaceInfo(digest, "workload"), &launches, &relays, map[string]engineScript{"destroy": destroyScript(t)})
	if err := runByohSingleWith("down", []string{"--workspace", ws, "--json"}, nil, &stdout, &stderr, start); err != nil {
		t.Fatal(err)
	}
	codes := []string{}
	for _, line := range strings.Split(strings.TrimSpace(stdout.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("not JSON: %q", line)
		}
		if c, ok := m["code"].(string); ok {
			codes = append(codes, c)
		}
	}
	if strings.Join(codes, ",") != "LIFECYCLE_STARTED,LIFECYCLE_RESULT,LIFECYCLE_STARTED,LIFECYCLE_PLAN,AUTHORIZATION_REQUIRED,PLAN_AUTHORIZED,HOST_CLEANUP_PENDING,SLOW_HOST,PROBE,LIFECYCLE_RESULT" {
		t.Fatalf("engine events %v", codes)
	}
	if strings.Contains(stdout.String(), "engine-private") || strings.Contains(stdout.String(), "\x1b[") || stderr.Len() != 0 {
		t.Fatalf("stdout/stderr not clean: %q %q", stdout.String(), stderr.String())
	}
}

func TestV1ResolutionStopsBeforeAnyLifecycleTarget(t *testing.T) {
	digest, ws := v1Release(t, "workload")
	other := "sha256:" + strings.Repeat("a", 64)
	cases := map[string]struct {
		args     []string
		info     map[string]any
		launches string
		want     string
	}{
		"explicit release differs":    {[]string{"--workspace", ws, "--release", other}, workspaceInfo(digest, "workload"), "", "is bound to release"},
		"engine runs another release": {[]string{"--workspace", ws}, workspaceInfo(other, "workload"), "workspace-info", "the engine runs release"},
		"topology differs": {[]string{"--workspace", ws}, func() map[string]any {
			i := workspaceInfo(digest, "workload")
			i["topology"] = "same-plane"
			return i
		}(), "workspace-info", "topology"},
		"wrong kind for command": {[]string{"--workspace", ws}, workspaceInfo(digest, "management"), "workspace-info", "not a command of a management workspace"},
		"unbound workspace":      {[]string{"--workspace", workspace(t, "workload")}, nil, "", "not an initialized OpenKubes workspace"},
	}
	for name, c := range cases {
		var launches, relays []string
		var out bytes.Buffer
		start := fakeEngine(t, c.info, &launches, &relays, nil)
		err := runByohSingleWith("kubeconfig", c.args, nil, &out, &out, start)
		if err == nil || strings.Join(launches, ",") != c.launches || !strings.Contains(out.String(), "[STOP]") || !strings.Contains(out.String(), c.want) {
			t.Errorf("%s: %v launches=%v\n%s", name, err, launches, out.String())
		}
	}
}

func TestV1InconsistentOrMissingResultIsNeverSuccess(t *testing.T) {
	digest, ws := v1Release(t, "workload")
	for name, script := range map[string]engineScript{
		"success with exit 1": func(e *engineRun) error { e.finish("success", 0, nil); return engineExit(1) },
		"no terminal result":  func(e *engineRun) error { return nil },
		"failed result":       func(e *engineRun) error { return e.finish("failed", 3, nil) },
		"result.json missing": func(e *engineRun) error {
			err := e.finish("success", 0, nil)
			os.Remove(filepath.Join(e.dir, "result.json"))
			return err
		},
		"process failed silent": func(e *engineRun) error { return engineExit(2) },
	} {
		var launches, relays []string
		var out bytes.Buffer
		start := fakeEngine(t, workspaceInfo(digest, "workload"), &launches, &relays, map[string]engineScript{"network-check": script})
		err := runByohSingleWith("verify", []string{"--workspace", ws}, nil, &out, &out, start)
		if err == nil || !strings.Contains(out.String(), "[FAIL] Network verification failed") || strings.Contains(out.String(), "[OK] Network verification") {
			t.Errorf("%s: %v\n%s", name, err, out.String())
		}
	}
}

func TestV1UpGroupsOneRunPerTarget(t *testing.T) {
	digest, ws := v1Release(t, "workload")
	var launches, relays []string
	var out bytes.Buffer
	start := fakeEngine(t, workspaceInfo(digest, "workload"), &launches, &relays, nil)
	if err := runByohUpWith([]string{"--workspace", ws, "--verbose"}, nil, &out, &out, start); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if strings.Join(launches, ",") != "workspace-info,bootstrap,reserve,enroll,provision,register-guard,protect" {
		t.Fatalf("launches %v", launches)
	}
	entries, _ := os.ReadDir(filepath.Join(os.Getenv("XDG_STATE_HOME"), "ok", "runs"))
	if len(entries) != 7 || !strings.Contains(out.String(), "runs: ") {
		t.Fatalf("%d run directories\n%s", len(entries), out.String())
	}
}

func TestV1AuthorizeTransfersTheAdministratorBindingAfterConfirmation(t *testing.T) {
	digest, mgmt := v1Release(t, "management")
	wl := boundWorkspace(t, digest, "workload")
	day0 := filepath.Join(wl, "day0.yaml")
	os.WriteFile(day0, []byte("kind: workload\nlab: a\n# administrator: {sha256: \"<digest>\"}\n"), 0o600)
	sha := strings.Repeat("d", 64)
	authorize := func(e *engineRun) error {
		if e.args[len(e.args)-1] != "WORKLOAD="+wl {
			t.Errorf("args %v", e.args)
		}
		plan := frozenPlan(t)
		e.emit("INFO", lifecycle.CodePlan, "Review the administrator binding plan.", "plan", map[string]any{"plan": plan})
		if !e.authorize(plan["plan_id"].(string)) {
			return e.finish("stopped", 1, nil)
		}
		return e.finish("success", 0, map[string]any{"administrator_binding": map[string]any{"workload": "a", "sha256": sha, "day0_path": day0}})
	}
	for _, c := range []struct {
		answers []string
		want    string
	}{
		{[]string{"ok\n", "no\n"}, "Not transferred. Set administrator.sha256 in " + day0},
		{[]string{"ok\n"}, "Not transferred."}, // no terminal for the second confirmation
		{[]string{"ok\n", "ok\n"}, "[OK] Administrator binding transferred into " + day0},
	} {
		term := &fakeTerminal{answers: c.answers}
		term.install(t)
		var launches, relays []string
		var out bytes.Buffer
		start := fakeEngine(t, workspaceInfo(digest, "management"), &launches, &relays, map[string]engineScript{"authorize": authorize})
		if err := runByohSingleWith("authorize", []string{"--workspace", mgmt, "--workload", wl}, nil, &out, &out, start); err != nil {
			t.Fatalf("%v\n%s", err, out.String())
		}
		if !strings.Contains(out.String(), c.want) {
			t.Fatalf("missing %q\n%s", c.want, out.String())
		}
	}
	data, _ := os.ReadFile(day0)
	if string(data) != "kind: workload\nlab: a\n# administrator: {sha256: \"<digest>\"}\nadministrator:\n  sha256: \""+sha+"\"\n" {
		t.Fatalf("day0.yaml:\n%s", data)
	}
	if info, _ := os.Stat(day0); info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
}

func TestSetAdministratorDigest(t *testing.T) {
	d := strings.Repeat("e", 64)
	for name, c := range map[string]struct{ in, out, prev string }{
		"absent":  {"kind: workload\n", "kind: workload\nadministrator:\n  sha256: \"" + d + "\"\n", ""},
		"no eol":  {"kind: workload", "kind: workload\nadministrator:\n  sha256: \"" + d + "\"\n", ""},
		"block":   {"kind: workload\nadministrator:\n  sha256: \"old\"\nlab: a\n", "kind: workload\nadministrator:\n  sha256: \"" + d + "\"\nlab: a\n", "old"},
		"flow":    {"administrator: {sha256: abc}\nlab: a\n", "administrator:\n  sha256: \"" + d + "\"\nlab: a\n", "abc"},
		"comment": {"# administrator: {sha256: x}\n", "# administrator: {sha256: x}\nadministrator:\n  sha256: \"" + d + "\"\n", ""},
	} {
		out, prev, err := setAdministratorDigest([]byte(c.in), d)
		if err != nil || string(out) != c.out || prev != c.prev {
			t.Errorf("%s: %v %q %q", name, err, out, prev)
		}
	}
	if _, _, err := setAdministratorDigest([]byte("administrator:\n  other: 1\n"), d); err == nil {
		t.Error("unexpected form accepted")
	}
}

func TestRouteByohFromABoundWorkspace(t *testing.T) {
	digest, ws := v1Release(t, "workload")
	_ = digest
	if !routeByoh([]string{"--workspace", ws}) || routeByoh([]string{"--workspace", workspace(t, "workload")}) ||
		routeByoh([]string{"--workspace", ws, "--topology", "same-plane"}) || !routeByoh([]string{"--topology", "byoh"}) {
		t.Fatal("routing")
	}
	cwd, _ := os.Getwd()
	t.Cleanup(func() { os.Chdir(cwd) })
	os.Chdir(ws)
	if !routeByoh(nil) {
		t.Fatal("current directory workspace not routed")
	}
}

func TestInitWizardEndsInTheNonInteractivePath(t *testing.T) {
	digest, mgmt := v1Release(t, "management")
	target := filepath.Join(t.TempDir(), "wl")
	var launches, relays []string
	var out bytes.Buffer
	engine := fakeEngine(t, workspaceInfo(digest, "workload"), &launches, &relays, nil)
	// Workload, management path, workspace path, and the release from management.
	answers := "workload\n" + mgmt + "\n" + target + "\n\n"
	var args []string
	start := func(l installerrelease.Launch, dir string, stdin io.Reader, stdout, stderr io.Writer) error {
		args = l.Args
		return engine(installerrelease.Launch{Path: l.Path, Args: append([]string{"-C", "init"}, l.Args...), Env: l.Env, Dir: l.Dir}, dir, stdin, stdout, stderr)
	}
	if err := runByohWizard(context.Background(), strings.NewReader(answers), &out, &out, start); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if len(launches) != 1 || !strings.Contains(strings.Join(args, " "), "init WORKSPACE="+target+" MANAGEMENT="+mgmt) {
		t.Fatalf("launches %+v\n%s", launches, out.String())
	}
	if !strings.Contains(out.String(), "Release    "+digest) || !strings.Contains(out.String(), "ok authorize --workspace "+mgmt+" --workload "+target) ||
		strings.Contains(out.String(), "Type ok") {
		t.Fatalf("output\n%s", out.String())
	}
	// A non-empty target is rejected before the local setup.
	os.MkdirAll(filepath.Join(target, "x"), 0o700)
	for _, a := range []string{"management\n" + target + "\n" + target + "\n" + target + "\n"} {
		launches = nil
		if err := runByohWizard(context.Background(), strings.NewReader(a), &out, &out, start); err == nil || len(launches) != 0 {
			t.Fatalf("wizard %q: %v %d", a, err, len(launches))
		}
	}
}

func TestByohSingleApprovalRejectsASecondUpgradeRequest(t *testing.T) {
	digest := installByohRelease(t, true, lifecycle.EngineMarkerFile, directUpgradeMarker, "oklab/lib/upgrade_run_approval.py")
	state, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_STATE_HOME", state)
	ws := boundWorkspace(t, digest, "workload")
	term := &fakeTerminal{answers: []string{"ok\n", "ok\n"}}
	term.install(t)
	var launches, relays []string
	var output bytes.Buffer
	start := fakeEngine(t, workspaceInfo(digest, "workload"), &launches, &relays, map[string]engineScript{
		"upgrade-run": func(e *engineRun) error {
			if !e.authorize("") || e.authorize("") {
				t.Error("did not accept exactly the first engine authorization")
				return e.finish("failed", 1, nil)
			}
			return e.finish("stopped", 1, nil)
		},
	})
	err = runByohSingleWith("upgrade run", []string{"--workspace", ws, "--kubernetes-version", "v1.36.7"},
		strings.NewReader(""), &output, &output, start)
	if err == nil || len(term.prompts) != 1 || !reflect.DeepEqual(relays, []string{"ok\n", ""}) {
		t.Fatalf("error=%v prompts=%q relays=%q\n%s", err, term.prompts, relays, &output)
	}
	t.Logf("default production prompt count: %d; the second engine request was refused", len(term.prompts))
}

func TestByohYesRelaysOnlyTheVerifiedUpgradePlan(t *testing.T) {
	digest := installByohRelease(t, true, lifecycle.EngineMarkerFile, directUpgradeMarker, singleApprovalMarker)
	state, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_STATE_HOME", state)
	workspace := boundWorkspace(t, digest, "workload")
	launch, err := prepareByoh(digest, nil)
	if err != nil {
		t.Fatal(err)
	}
	runtime := launchRuntime(launch.Env)
	for _, changed := range []bool{false, true} {
		name := "bound"
		if changed {
			name = "changed"
		}
		t.Run(name, func(t *testing.T) {
			term := &fakeTerminal{answers: []string{"ok\n"}}
			term.install(t)
			var launches, relays []string
			var output bytes.Buffer
			start := fakeEngine(t, workspaceInfo(digest, "workload"), &launches, &relays, map[string]engineScript{
				"upgrade-run": func(e *engineRun) error {
					e.workspace = filepath.Base(workspace)
					id := "sha256:" + strings.Repeat("a", 64)
					plan := map[string]any{"plan_id": id, "operation": "upgrade-run", "workspace": e.workspace,
						"topology": "byoh", "workspace_kind": "workload", "target": e.workspace,
						"runtime": runtime, "role": "workload-operator",
						"expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339)}
					e.emit("INFO", lifecycle.CodePlan, "Review the upgrade plan.", "plan", map[string]any{"plan": plan})
					if changed {
						id = "sha256:" + strings.Repeat("b", 64)
					}
					if !e.authorize(id) {
						return e.finish("stopped", 1, nil)
					}
					return e.finish("success", 0, nil)
				},
			})
			err := runByohSingleWith("upgrade run", []string{"--workspace", workspace, "--kubernetes-version", "v1.36.7", "--yes"},
				strings.NewReader(""), &output, &output, start)
			want := "ok\n"
			if changed {
				want = ""
			}
			if (err != nil) != changed || len(term.prompts) != 0 || !reflect.DeepEqual(relays, []string{want}) {
				t.Fatalf("changed=%t error=%v prompts=%q relays=%q\n%s", changed, err, term.prompts, relays, &output)
			}
			t.Logf("explicit production prompt count: %d; changed plan refused: %t", len(term.prompts), changed)
		})
	}
}

func TestVersionReportsArtifactAndTrustExpiry(t *testing.T) {
	installByohRelease(t, true) // trust root valid for 24h
	previous := artifact
	artifact = "sha256:" + strings.Repeat("f", 64)
	t.Cleanup(func() { artifact = previous })
	var out bytes.Buffer
	printVersion(&out, time.Now())
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 || lines[0] != version+" "+revision || lines[1] != "artifact "+artifact || !strings.HasPrefix(lines[2], "[WARN] installer trust expires") {
		t.Fatalf("version:\n%s", out.String())
	}
	out.Reset()
	printVersion(&out, time.Now().Add(48*time.Hour))
	if !strings.Contains(out.String(), "[STOP] installer trust expired") {
		t.Fatalf("expired:\n%s", out.String())
	}
}

// W-1: an interrupt that ends the engine while its question is open is reported
// at once, without waiting for the operator, and relays nothing.
func TestV1EngineEndingDuringTheQuestionIsReportedAtOnce(t *testing.T) {
	digest, ws := v1Release(t, "workload")
	blocked, unblock := io.Pipe() // the operator never answers
	defer unblock.Close()
	previous := openTerminal
	openTerminal = func() (io.ReadWriteCloser, error) {
		return struct {
			io.Reader
			io.Writer
			io.Closer
		}{blocked, io.Discard, io.NopCloser(nil)}, nil
	}
	t.Cleanup(func() { openTerminal = previous })
	for name, c := range map[string]struct {
		outcome string
		exit    int
		want    string
	}{
		"interrupted":        {"interrupted", 130, "[STOP] Workload teardown was interrupted"},
		"success unanswered": {"success", 0, "[FAIL] Workload teardown failed: the engine ended while its authorization question was open"},
	} {
		var launches, relays []string
		var out bytes.Buffer
		start := fakeEngine(t, workspaceInfo(digest, "workload"), &launches, &relays, map[string]engineScript{"destroy": func(e *engineRun) error {
			e.emit("INFO", lifecycle.CodeAuthRequired, "Operator authorization is required.", "authorization", map[string]any{"text": "step"})
			time.Sleep(200 * time.Millisecond) // Ctrl-C reaches the engine, not the CLI
			return e.finish(c.outcome, c.exit, nil)
		}})
		done := make(chan error, 1)
		go func() { done <- runByohSingleWith("down", []string{"--workspace", ws}, nil, &out, &out, start) }()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(out.String(), c.want) || strings.Contains(out.String(), "[OK] Workload teardown") {
				t.Fatalf("%s: %v\n%s", name, err, out.String())
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the CLI still waits for the abandoned question", name)
		}
	}
}

// W-1: Ctrl-C (a cancelled context) ends the wizard at once; nothing is created.
func TestInitWizardHonoursInterrupt(t *testing.T) {
	installByohRelease(t, true)
	ctx, cancel := context.WithCancel(context.Background())
	never, closeNever := io.Pipe()
	defer closeNever.Close()
	var launches []recordedLaunch
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() { done <- runByohWizard(ctx, never, &out, &out, recorder(&launches, "")) }()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, errWizardInterrupted) || len(launches) != 0 {
			t.Fatalf("wizard: %v, %d launches", err, len(launches))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("wizard ignored the interrupt")
	}
}

// The live-qualified idempotence (Run 5, R4/L3b): a repeated ok up whose steps are
// verified no-ops opens no question, relays nothing and succeeds with one run per step.
func TestV1RepeatedUpIsAVerifiedNoop(t *testing.T) {
	digest, ws := v1Release(t, "management")
	term := &fakeTerminal{} // any question would fail: no terminal answers
	term.install(t)
	var launches, relays []string
	var out bytes.Buffer
	start := fakeEngine(t, workspaceInfo(digest, "management"), &launches, &relays, nil) // start + success only
	if err := runByohUpWith([]string{"--workspace", ws}, nil, &out, &out, start); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if len(term.prompts) != 0 || len(relays) != 0 || strings.Contains(out.String(), "Type ok") ||
		strings.Join(launches, ",") != "workspace-info,bootstrap" ||
		!strings.Contains(out.String(), "[OK] Management cluster installation: Engine finished: success.") {
		t.Fatalf("not a verified no-op: prompts=%q relays=%q launches=%v\n%s", term.prompts, relays, launches, out.String())
	}
}

// OKLab 873976a: a release with the unified workload up runs one `make up` with
// one bound plan, ordered [i/n] progress and at most one question; a verified
// repeat asks nothing. --from keeps the individual targets.
func TestUnifiedWorkloadUp(t *testing.T) {
	digest := installByohRelease(t, true, lifecycle.EngineMarkerFile, lifecycle.UnifiedUpMarkerFile)
	state, _ := filepath.EvalSymlinks(t.TempDir())
	t.Setenv("XDG_STATE_HOME", state)
	ws := boundWorkspace(t, digest, "workload")
	done := false
	up := func(e *engineRun) error {
		if done {
			e.emit("OK", "WORKLOAD_VERIFIED_NOOP", "All workload steps are verified.", "verify", nil)
			return e.finish("success", 0, nil)
		}
		plan := frozenPlan(t)
		plan["changes"] = []string{"reserve", "enroll", "provision"}
		plan["summary"] = "Reserve, enroll and provision cluster a."
		e.emit("INFO", lifecycle.CodePlan, "Review the workload plan.", "plan", map[string]any{"plan": plan})
		if !e.authorize(plan["plan_id"].(string)) {
			return e.finish("stopped", 1, nil)
		}
		for _, s := range []string{"reserve", "enroll", "provision"} {
			e.emit("WAIT", "STAGE_STARTED", "Running "+s+".", s, nil)
			e.emit("OK", "STAGE_DONE", "Completed "+s+".", s, nil)
		}
		done = true
		return e.finish("success", 0, nil)
	}
	term := &fakeTerminal{answers: []string{"ok\n"}}
	term.install(t)
	var launches, relays []string
	var out bytes.Buffer
	start := fakeEngine(t, workspaceInfo(digest, "workload"), &launches, &relays, map[string]engineScript{"up": up})
	if err := runByohUpWith([]string{"--workspace", ws}, nil, &out, &out, start); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	got := out.String()
	if strings.Join(launches, ",") != "workspace-info,up" || len(term.prompts) != 1 || strings.Join(relays, "") != "ok\n" ||
		!strings.Contains(got, "Reserve, enroll and provision cluster a.") || !strings.Contains(got, "[OK] [1/3] Completed reserve.") ||
		!strings.Contains(got, "[OK] [3/3] Completed provision.") || !strings.Contains(got, "[OK] Workload lifecycle: ") {
		t.Fatalf("launches=%v prompts=%d\n%s", launches, len(term.prompts), got)
	}
	// Verified repeat: no plan, no question.
	term2 := &fakeTerminal{}
	term2.install(t)
	launches, relays, out = nil, nil, bytes.Buffer{}
	if err := runByohUpWith([]string{"--workspace", ws}, nil, &out, &out, start); err != nil ||
		len(term2.prompts) != 0 || len(relays) != 0 || strings.Contains(out.String(), "Plan:") {
		t.Fatalf("repeat: %v prompts=%d\n%s", err, len(term2.prompts), out.String())
	}
	// No individual step selection: --from is refused before any engine runs.
	launches = nil
	if err := runByohUpWith([]string{"--workspace", ws, "--from", "protect"}, nil, io.Discard, io.Discard, start); err == nil || len(launches) != 0 {
		t.Fatalf("--from: %v %v", err, launches)
	}
	// Denied: STOP, nothing further.
	done = false
	term3 := &fakeTerminal{answers: []string{"no\n"}}
	term3.install(t)
	launches, out = nil, bytes.Buffer{}
	if err := runByohUpWith([]string{"--workspace", ws}, nil, &out, &out, start); err == nil ||
		!strings.Contains(out.String(), "[STOP] Workload lifecycle stopped") || !strings.Contains(out.String(), "Repeat with: ok up") {
		t.Fatalf("denied: %v\n%s", err, out.String())
	}
}

// An explicit --workspace and running inside the workspace route ok up, its
// flags and its help identically to the BYOH lifecycle; nothing reaches the
// legacy Same-Plane/Runner rewrite.
func TestExplicitWorkspaceAndCurrentDirectoryRouteAlike(t *testing.T) {
	_, ws := v1Release(t, "workload")
	cwd, _ := os.Getwd()
	t.Cleanup(func() { os.Chdir(cwd) })
	outside := t.TempDir()
	check := func(where string, extra []string) {
		t.Helper()
		for _, args := range [][]string{
			append([]string{"up"}, extra...),
			append([]string{"up", "--json"}, extra...),
			append([]string{"up", "--verbose"}, extra...),
		} {
			if len(args) == 1 {
				continue // bare ok up in a non-terminal is covered below
			}
			if got := canonicalProductArguments(args); !reflect.DeepEqual(got, args) {
				t.Fatalf("%s: %v rewritten to %v", where, args, got)
			}
			var out bytes.Buffer
			if routeHelp(args, &out) || out.Len() != 0 {
				t.Fatalf("%s: %v answered by help:\n%s", where, args, out.String())
			}
		}
		for _, args := range [][]string{
			append([]string{"up", "--help"}, extra...),
			append(append([]string{"up"}, extra...), "-h"),
			append([]string{"help", "up"}, extra...),
		} {
			var out bytes.Buffer
			if !routeHelp(canonicalProductArguments(args), &out) ||
				!strings.Contains(out.String(), "ok release-transition") || strings.Contains(out.String(), "Talos/KubeVirt") {
				t.Fatalf("%s: %v help:\n%s", where, args, out.String())
			}
		}
	}
	os.Chdir(outside)
	check("explicit", []string{"--workspace", ws})
	check("explicit=", []string{"--workspace=" + ws})
	os.Chdir(ws)
	check("inside", nil)
	var out bytes.Buffer
	if routeHelp([]string{"up"}, &out) {
		t.Fatalf("ok up inside the workspace answered by help:\n%s", out.String())
	}

	// Outside any workspace the Same-Plane workflow is unchanged and points to BYOH.
	os.Chdir(outside)
	out.Reset()
	if !routeHelp([]string{"up", "--help"}, &out) || !strings.Contains(out.String(), "Talos/KubeVirt") ||
		!strings.Contains(out.String(), "ok up --workspace /abs/<workspace>") {
		t.Fatalf("Same-Plane help:\n%s", out.String())
	}
	if got := canonicalProductArguments([]string{"up", "-f", "c.yaml", "--dry-run"}); got[0] != "cluster" {
		t.Fatalf("legacy runner route changed: %v", got)
	}
	if got := canonicalProductArguments([]string{"up", "--workspace", workspace(t, "workload"), "--verbose"}); got[0] != "cluster" {
		t.Fatalf("unbound workspace must not route to BYOH: %v", got)
	}
}

// The complete workload lifecycle through the regular CLI, alternately with an
// explicit --workspace and inside the workspace: up (one ok), verified no-op,
// down (one ok), up of a new cluster generation (one ok), verified no-op, down.
// The CLI keeps no client-side state that could block the next generation.
func TestFullWorkloadLifecycleThroughTheRegularCLI(t *testing.T) {
	digest := installByohRelease(t, true, lifecycle.EngineMarkerFile, lifecycle.UnifiedUpMarkerFile)
	state, _ := filepath.EvalSymlinks(t.TempDir())
	t.Setenv("XDG_STATE_HOME", state)
	ws := boundWorkspace(t, digest, "workload")
	present, generation := false, 0
	base := frozenPlan(t) // read before the test changes directories
	bound := func(e *engineRun, changes []string, summary string) bool {
		plan := map[string]any{}
		for k, v := range base {
			plan[k] = v
		}
		plan["changes"], plan["summary"] = changes, summary
		e.emit("INFO", lifecycle.CodePlan, "Review the workload plan.", "plan", map[string]any{"plan": plan})
		return e.authorize(plan["plan_id"].(string))
	}
	up := func(e *engineRun) error {
		if present {
			e.emit("OK", "WORKLOAD_VERIFIED_NOOP", "All workload steps are verified.", "verify", nil)
			return e.finish("success", 0, nil)
		}
		if !bound(e, []string{"reserve", "enroll", "provision"}, fmt.Sprintf("Bring cluster a up (generation %d).", generation+1)) {
			return e.finish("stopped", 1, nil)
		}
		present, generation = true, generation+1
		return e.finish("success", 0, nil)
	}
	down := func(e *engineRun) error {
		if !present {
			e.emit("OK", "WORKLOAD_ABSENT", "Nothing to remove.", "verify", nil)
			return e.finish("success", 0, nil)
		}
		if !bound(e, []string{"reset", "retire-enrollments", "release-reservations"}, "Remove cluster a.") {
			return e.finish("stopped", 1, nil)
		}
		present = false
		return e.finish("success", 0, nil)
	}
	var launches, relays []string
	start := fakeEngine(t, workspaceInfo(digest, "workload"), &launches, &relays, map[string]engineScript{"up": up, "destroy": down})
	cwd, _ := os.Getwd()
	t.Cleanup(func() { os.Chdir(cwd) })
	steps := []struct {
		command  string
		inside   bool
		asks     bool
		wantGen  int
		wantText string
	}{
		{"up", false, true, 1, "generation 1"},
		{"up", true, false, 1, "All workload steps are verified."},
		{"down", false, true, 1, "Remove cluster a."},
		{"up", true, true, 2, "generation 2"},
		{"up", false, false, 2, "All workload steps are verified."},
		{"down", true, true, 2, "Remove cluster a."},
	}
	for i, s := range steps {
		var answers []string
		if s.asks {
			answers = []string{"ok\n"}
		}
		term := &fakeTerminal{answers: answers}
		term.install(t)
		launches, relays = nil, nil
		var out bytes.Buffer
		args := []string{"--workspace", ws}
		if s.inside {
			os.Chdir(ws)
			args = nil
		} else {
			os.Chdir(t.TempDir())
		}
		if got := canonicalProductArguments(append([]string{s.command}, args...)); got[0] != s.command || !routeByoh(got[1:]) {
			t.Fatalf("step %d: %s not routed to BYOH: %v", i+1, s.command, got)
		}
		var err error
		if s.command == "up" {
			err = runByohUpWith(args, nil, &out, &out, start)
		} else {
			err = runByohSingleWith(s.command, args, nil, &out, &out, start)
		}
		prompts := len(term.prompts)
		if err != nil || (s.asks && (prompts != 1 || strings.Join(relays, "") != "ok\n")) || (!s.asks && (prompts != 0 || len(relays) != 0)) ||
			generation != s.wantGen || present != (s.command == "up") || !strings.Contains(out.String(), s.wantText) {
			t.Fatalf("step %d (%s, inside=%v): err=%v prompts=%d relays=%q generation=%d present=%v\n%s",
				i+1, s.command, s.inside, err, prompts, relays, generation, present, out.String())
		}
	}
}
