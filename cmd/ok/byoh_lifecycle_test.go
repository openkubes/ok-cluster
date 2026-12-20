package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/openkubes/ok-cluster/internal/cliux"
	"github.com/openkubes/ok-cluster/internal/installerrelease"
	"github.com/openkubes/ok-cluster/internal/lifecycle"
)

const byohTestCommit = "0123456789abcdef0123456789abcdef01234567"

// installByohRelease installs a signed test release whose runtime manifest is
// complete or not, and makes the CLI trust its key for the test.
func installByohRelease(t *testing.T, complete bool, extra ...string) string {
	t.Helper()
	digest, layout, root := byohReleaseLayout(t, complete, extra...)
	cache, err := installerrelease.DefaultCacheRoot()
	if err != nil {
		t.Fatal(err)
	}
	ref, err := installerrelease.ParseReference("oci-layout:" + layout + "@" + digest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := installerrelease.Pull(ref, installerrelease.Options{CacheRoot: cache, Platform: runtime.GOOS + "/" + runtime.GOARCH, Trust: root}); err != nil {
		t.Fatal(err)
	}
	return digest
}

func byohReleaseLayout(t *testing.T, complete bool, extra ...string) (string, string, installerrelease.TrustRoot) {
	t.Helper()
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("NO_COLOR", "")
	platform := runtime.GOOS + "/" + runtime.GOARCH
	tree := filepath.Join(t.TempDir(), "tree")
	missing := `[{"component":"BYOH_LOCK","dependency":"D-1"}]`
	if complete {
		missing = `[]`
	}
	files := map[string]string{
		"bin/make":            "#!/bin/sh\nexit 0\n",
		"oklab/Makefile":      "help:\n",
		"oklab/.oklab-commit": byohTestCommit + "\n",
		"ok-runtime.json": `{"format":"ok-installer-runtime/v1","platform":"` + platform + `","oklabCommit":"` +
			byohTestCommit + `","complete":` + map[bool]string{true: "true", false: "false"}[complete] + `,"missing":` + missing + `}`,
	}
	for _, path := range extra {
		files[path] = "# test\n"
	}
	for path, content := range files {
		full := filepath.Join(tree, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		mode := os.FileMode(0o644)
		if strings.HasPrefix(path, "bin/") {
			mode = 0o755
		}
		if err := os.WriteFile(full, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	layout := filepath.Join(t.TempDir(), "layout")
	digest, err := installerrelease.PackLayout(installerrelease.PackInput{Repository: "example.test/ok-installer",
		Version: "v0.0.0-test", OKLabRepo: "https://github.com/openkubes/ok-lab", OKLabCommit: byohTestCommit,
		Trees: map[string]string{platform: tree}, Keys: []ed25519.PrivateKey{private}}, layout)
	if err != nil {
		t.Fatal(err)
	}
	rootJSON, err := installerrelease.TrustRootFor([]ed25519.PublicKey{public}, time.Now().Add(-time.Hour), time.Hour*24)
	if err != nil {
		t.Fatal(err)
	}
	root, err := installerrelease.ParseTrustRoot(rootJSON)
	if err != nil {
		t.Fatal(err)
	}
	previous := installerTrustRoot
	installerTrustRoot = func() (installerrelease.TrustRoot, error) { return root, nil }
	t.Cleanup(func() { installerTrustRoot = previous })
	cache, err := installerrelease.DefaultCacheRoot()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { // installed trees are read-only
		filepath.Walk(cache, func(p string, info os.FileInfo, err error) error {
			if err == nil && info.IsDir() {
				os.Chmod(p, 0o700)
			}
			return nil
		})
	})
	return digest, layout, root
}

type recordedLaunch struct {
	path, dir string
	args, env []string
}

func recorder(launches *[]recordedLaunch, failAt string) byohStarter {
	return func(l installerrelease.Launch, dir string, _ io.Reader, _, _ io.Writer) error {
		*launches = append(*launches, recordedLaunch{path: l.Path, dir: dir, args: l.Args, env: l.Env})
		if failAt != "" && len(l.Args) > 0 && l.Args[len(l.Args)-1] == failAt {
			return errors.New("exit status 2")
		}
		return nil
	}
}

func workspace(t *testing.T, kind string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "ws")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if kind != "" {
		if err := os.WriteFile(filepath.Join(dir, "day0.yaml"), []byte("# OKLab\nkind: "+kind+"\nlab: a\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestByohInitStartsOKLabMakeInitFromTheVerifiedRelease(t *testing.T) {
	digest := installByohRelease(t, true)
	mgmt, ws := workspace(t, ""), workspace(t, "")
	var launches []recordedLaunch
	var out bytes.Buffer
	err := runByohInitWith([]string{"--topology", "byoh", "--release", digest, "--workspace", ws, "--management", mgmt},
		nil, &out, &out, recorder(&launches, ""))
	if err != nil {
		t.Fatal(err)
	}
	if len(launches) != 1 {
		t.Fatalf("launches: %d", len(launches))
	}
	l := launches[0]
	got := strings.Join(l.args, " ")
	if !strings.HasSuffix(l.path, filepath.Join("bin", "make")) || !strings.Contains(got, "/oklab --no-print-directory init WORKSPACE="+ws+" MANAGEMENT="+mgmt) {
		t.Fatalf("launch %s %s", l.path, got)
	}
	if !containsEnv(l.env, "OK_INSTALLER_RELEASE_DIGEST="+digest) || !containsEnv(l.env, "OK_INSTALLER_OKLAB_COMMIT="+byohTestCommit) {
		t.Fatal("handoff missing")
	}
}

func TestByohUpRunsTheWorkloadDay0SequenceInTheWorkspace(t *testing.T) {
	digest := installByohRelease(t, true)
	ws := workspace(t, "workload")
	var launches []recordedLaunch
	var out bytes.Buffer
	if err := runByohUpWith([]string{"--topology", "byoh", "--release", digest, "--workspace", ws}, nil, &out, &out, recorder(&launches, "")); err != nil {
		t.Fatal(err)
	}
	var steps []string
	for _, l := range launches {
		if l.dir != ws {
			t.Fatalf("step ran in %q, want the workspace", l.dir)
		}
		steps = append(steps, l.args[len(l.args)-1])
	}
	if strings.Join(steps, ",") != "bootstrap,reserve,enroll,provision,register-guard,protect" {
		t.Fatalf("steps %v", steps)
	}

	launches = nil
	out.Reset()
	err := runByohUpWith([]string{"--topology", "byoh", "--release", digest, "--workspace", ws}, nil, &out, &out, recorder(&launches, "provision"))
	if err == nil || !strings.Contains(out.String(), "Repeat with: ok up --workspace "+ws) || len(launches) != 4 {
		t.Fatalf("stop and repeat hint: %v %d %q", err, len(launches), out.String())
	}
	// v1.1.0: no step selection; the engine decides what is pending.
	if err := runByohUpWith([]string{"--workspace", ws, "--from", "enroll"}, nil, io.Discard, io.Discard, recorder(&launches, "")); err == nil {
		t.Fatal("--from was accepted")
	}

	mgmt := workspace(t, "management")
	launches = nil
	if err := runByohUpWith([]string{"--topology", "byoh", "--release", digest, "--workspace", mgmt}, nil, &out, &out, recorder(&launches, "")); err != nil || len(launches) != 1 || launches[0].args[len(launches[0].args)-1] != "bootstrap" {
		t.Fatalf("management: %v %d", err, len(launches))
	}
}

func TestByohUpFromRequiresExplicitDistinctDevelopmentDigests(t *testing.T) {
	from := "sha256:" + strings.Repeat("a", 64)
	to := "sha256:" + strings.Repeat("b", 64)
	base := []string{"--workspace", "/lab/workload", "--release", to}
	for _, args := range [][]string{
		{"--release", to, "--from", from},
		append(append([]string{}, base...), "--from", from, "--yes"),
		append(append([]string{}, base...), "--dev", "/lab/runtime", "--from", "not-a-digest"),
		append(append([]string{}, base...), "--dev", "/lab/runtime", "--from", to),
	} {
		if _, err := parseByohFlags("ok up", args, io.Discard, false); err == nil {
			t.Errorf("accepted invalid recovery arguments %v", args)
		}
	}
	args := append(base, "--dev", "/lab/runtime", "--from", from)
	got, err := parseByohFlags("ok up", args, io.Discard, false)
	if err != nil || got.from != from || got.release != to {
		t.Fatalf("unexpected development recovery flags: %+v, %v", got, err)
	}
	got, err = parseByohFlags("ok up", append(base[:len(base):len(base)], "--from", from), io.Discard, false)
	if err != nil || got.from != from || got.release != to || got.yes {
		t.Fatalf("unexpected signed recovery flags: %+v, %v", got, err)
	}
}

func TestByohDevelopmentUpgradeRequiresIsolatedSession(t *testing.T) {
	args := []string{"--dev", "/nonexistent/ok-runtime", "--release", "sha256:" + strings.Repeat("a", 64),
		"--workspace", "/nonexistent/ok-workload"}
	for _, action := range []string{"upgrade check", "upgrade run", "upgrade verify"} {
		t.Run(action, func(t *testing.T) {
			launch := func(installerrelease.Launch, string, io.Reader, io.Writer, io.Writer) error {
				t.Fatal("started an upgrade outside an authenticated development session")
				return nil
			}
			err := runByohSingleWith(action, args, nil, io.Discard, io.Discard, launch)
			if err == nil || strings.Contains(err.Error(), "outside the functional development lifecycle") {
				t.Fatalf("expected the development-session preflight, got %v", err)
			}
		})
	}
}

func TestDevelopmentClusterAddRequiresIsolatedSession(t *testing.T) {
	flags := byohFlags{dev: "/nonexistent/ok-runtime", workspace: "/nonexistent/ok-workload"}
	_, err := newByohRun("ok cluster add", flags, nil, nil, io.Discard, io.Discard)
	if err == nil || strings.Contains(err.Error(), "outside the functional development lifecycle") {
		t.Fatalf("expected the development-session preflight, got %v", err)
	}
}

func TestByohStartsNothingForAnIncompleteRuntime(t *testing.T) {
	digest := installByohRelease(t, false)
	ws := workspace(t, "workload")
	var launches []recordedLaunch
	var out bytes.Buffer
	for _, run := range []func() error{
		func() error {
			return runByohInitWith([]string{"--topology", "byoh", "--release", digest, "--workspace", ws}, nil, &out, &out, recorder(&launches, ""))
		},
		func() error {
			return runByohUpWith([]string{"--topology", "byoh", "--release", digest, "--workspace", ws}, nil, &out, &out, recorder(&launches, ""))
		},
	} {
		if err := run(); err == nil || !strings.Contains(err.Error(), "not a complete BYOH runtime") || !strings.Contains(err.Error(), "BYOH_LOCK") {
			t.Fatalf("incomplete runtime: %v", err)
		}
	}
	if len(launches) != 0 {
		t.Fatalf("started %d commands", len(launches))
	}
}

func TestByohRefusesUnsafeOrUnverifiedInputs(t *testing.T) {
	digest := installByohRelease(t, true)
	ws := workspace(t, "workload")
	bare := workspace(t, "")
	var launches []recordedLaunch
	var out bytes.Buffer
	cache, _ := installerrelease.DefaultCacheRoot()
	inside := filepath.Join(cache, "sha256-"+strings.TrimPrefix(digest, "sha256:"), runtime.GOOS+"-"+runtime.GOARCH, "ws")
	for name, args := range map[string][]string{
		"no topology":           {"--release", digest, "--workspace", ws},
		"same-plane topology":   {"--topology", "same-plane", "--release", digest, "--workspace", ws},
		"relative workspace":    {"--topology", "byoh", "--release", digest, "--workspace", "ws"},
		"unclean workspace":     {"--topology", "byoh", "--release", digest, "--workspace", ws + "/../ws"},
		"make variable":         {"--topology", "byoh", "--release", digest, "--workspace", ws + "$(shell id)"},
		"whitespace":            {"--topology", "byoh", "--release", digest, "--workspace", ws + " x"},
		"release not installed": {"--topology", "byoh", "--release", "sha256:" + strings.Repeat("0", 64), "--workspace", ws},
		"release path":          {"--topology", "byoh", "--release", "/tmp/release", "--workspace", ws},
		"unknown step":          {"--topology", "byoh", "--release", digest, "--workspace", ws, "--from", "destroy"},
		"not a workspace":       {"--topology", "byoh", "--release", digest, "--workspace", bare},
		"inside the release":    {"--topology", "byoh", "--release", digest, "--workspace", inside},
	} {
		if err := runByohUpWith(args, nil, &out, &out, recorder(&launches, "")); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := runByohInitWith([]string{"--topology", "byoh", "--release", digest, "--workspace", inside}, nil, &out, &out, recorder(&launches, "")); err == nil {
		t.Error("init into the release accepted")
	}
	if len(launches) != 0 {
		t.Fatalf("started %d commands", len(launches))
	}
}

func containsEnv(env []string, kv string) bool {
	for _, e := range env {
		if e == kv {
			return true
		}
	}
	return false
}

func TestByohStatusRecoverAndDownUseOKLabTargetsPerWorkspaceKind(t *testing.T) {
	digest := installByohRelease(t, true)
	for kind, want := range map[string][]string{
		"management": {"status", "recover", "destroy"},
		"workload":   {"lifecycle-status", "recover", "destroy"},
	} {
		ws := workspace(t, kind)
		for i, command := range []string{"status", "recover", "down"} {
			var launches []recordedLaunch
			var out bytes.Buffer
			if err := runByohSingleWith(command, []string{"--topology", "byoh", "--release", digest, "--workspace", ws}, nil, &out, &out, recorder(&launches, "")); err != nil {
				t.Fatalf("%s %s: %v", kind, command, err)
			}
			if len(launches) != 1 || launches[0].dir != ws || launches[0].args[len(launches[0].args)-1] != want[i] {
				t.Fatalf("%s %s: %d launches", kind, command, len(launches))
			}
			if !strings.Contains(out.String(), "[OK] "+describe(kind, want[i])+" completed") || strings.Contains(out.String(), "\x1b[") {
				t.Fatalf("%s %s output: %q", kind, command, out.String())
			}
		}
	}
}

func TestProtectedUpgradeProgressNumbersPhasesAndGroupsNodes(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	var out bytes.Buffer
	run, err := newByohRun("ok upgrade", byohFlags{}, nil, nil, &out, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer run.log.Close()
	view := &eventView{r: run, name: "upgrade-run", started: time.Now(),
		steps: []string{"prepare", "upgrade-control-plane", "upgrade-workers", "verify", "close"}}
	emit := func(step, phase, message string) {
		t.Helper()
		details, err := json.Marshal(map[string]string{"upgrade_phase": phase})
		if err != nil {
			t.Fatal(err)
		}
		view.handle(lifecycle.Event{Code: "WORKLOAD_UPGRADE_PROGRESS", Level: "OK",
			Step: step, Message: message, Details: details})
	}
	emit("prepare", "", "Prepare protected upgrade")
	emit("start", "upgrade-control-plane", "Check control-plane gates")
	emit("host", "upgrade-control-plane", "Upgrade cp-1")
	emit("start", "upgrade-control-plane", "Renew control-plane grant")
	emit("host", "upgrade-control-plane", "Upgrade cp-2")
	emit("host", "upgrade-control-plane", "Upgrade cp-3")
	emit("start", "upgrade-workers", "Check worker gates")
	emit("host", "upgrade-workers", "Upgrade worker")
	emit("verify", "", "Verify versions, identities and protection")
	emit("close", "", "Close temporary grants")

	want := []string{
		"[1/5] Prepare protected upgrade",
		"[2/5] Upgrade control planes", "  ↳ Check control-plane gates", "  ↳ Upgrade cp-1",
		"  ↳ Renew control-plane grant", "  ↳ Upgrade cp-2", "  ↳ Upgrade cp-3",
		"[3/5] Upgrade workers", "  ↳ Check worker gates", "  ↳ Upgrade worker",
		"[4/5] Verify versions, identities and protection",
		"[5/5] Close temporary grants",
	}
	remaining := out.String()
	for _, line := range want {
		if strings.Count(out.String(), line) != 1 {
			t.Fatalf("want exactly one %q in %q", line, out.String())
		}
		_, after, ok := strings.Cut(remaining, line)
		if !ok {
			t.Fatalf("%q is out of order in %q", line, out.String())
		}
		remaining = after
	}
}

func TestByohOutputModesAndGates(t *testing.T) {
	digest := installByohRelease(t, true)
	ws := workspace(t, "workload")

	// Default (non-terminal): milestones only, no ANSI; the engine's own output passes through.
	var out bytes.Buffer
	engine := func(l installerrelease.Launch, dir string, _ io.Reader, stdout, _ io.Writer) error {
		io.WriteString(stdout, "OKLab plan for "+l.Args[len(l.Args)-1]+"\n")
		return nil
	}
	if err := runByohUpWith([]string{"--topology", "byoh", "--release", digest, "--workspace", ws}, nil, &out, &out, engine); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{"[OK] Release verified", "[WAIT] Workload protection", "OKLab plan for protect", "[OK] Workload protection completed", "[OK] workload Day-0 sequence completed"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in %q", want, got)
		}
	}
	if strings.Contains(got, "tree: sha256:") || strings.Contains(got, "\x1b[") {
		t.Fatalf("default output shows technical details or ANSI: %q", got)
	}

	// Verbose adds the technical details.
	out.Reset()
	if err := runByohUpWith([]string{"--topology", "byoh", "--release", digest, "--workspace", ws, "--verbose"}, nil, &out, &out, engine); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "tree: sha256:") || !strings.Contains(out.String(), "oklab: "+byohTestCommit) {
		t.Fatalf("verbose: %q", out.String())
	}

	// JSON: stdout carries only ok-cli-event/v1 objects; the engine output goes to stderr.
	var stdout, stderr bytes.Buffer
	if err := runByohUpWith([]string{"--topology", "byoh", "--release", digest, "--workspace", ws, "--json"}, nil, &stdout, &stderr, engine); err != nil {
		t.Fatal(err)
	}
	statuses := []string{}
	for _, line := range strings.Split(strings.TrimSpace(stdout.String()), "\n") {
		var e cliux.Event
		if err := json.Unmarshal([]byte(line), &e); err != nil || e.Format != cliux.EventFormat || e.Command != "ok up" {
			t.Fatalf("not an event: %q (%v)", line, err)
		}
		statuses = append(statuses, string(e.Status))
	}
	if strings.Join(statuses, ",") != strings.Repeat("WAIT,OK,", 12)+"OK" || !strings.Contains(stderr.String(), "OKLab plan for protect") {
		t.Fatalf("json events %v stderr %q", statuses, stderr.String())
	}

	// An OKLab gate (STOP:) is reported as [STOP] with the log location, never as success.
	out.Reset()
	gate := func(_ installerrelease.Launch, _ string, _ io.Reader, stdout, _ io.Writer) error {
		io.WriteString(stdout, "STOP: the workload is not authorized by the management administrator\n")
		return errors.New("exit status 1")
	}
	err := runByohUpWith([]string{"--topology", "byoh", "--release", digest, "--workspace", ws}, nil, &out, &out, gate)
	var reported reportedError
	if !errors.As(err, &reported) || !strings.Contains(out.String(), "[STOP] Workload cluster bootstrap stopped: the workload is not authorized") ||
		!strings.Contains(out.String(), "technical log: ") || strings.Contains(out.String(), "[OK] Workload cluster bootstrap") {
		t.Fatalf("gate: %v %q", err, out.String())
	}
	if !strings.Contains(out.String(), "Repeat with: ok up --workspace "+ws) {
		t.Fatalf("no continuation hint: %q", out.String())
	}
	logPath := out.String()[strings.Index(out.String(), "technical log: ")+len("technical log: "):]
	logPath = strings.TrimSpace(strings.SplitN(logPath, "\n", 2)[0])
	logData, err := os.ReadFile(logPath)
	if err != nil || !strings.Contains(string(logData), "STOP: the workload is not authorized") {
		t.Fatalf("technical log %s: %v %q", logPath, err, logData)
	}
	if info, _ := os.Stat(logPath); info.Mode().Perm() != 0o600 {
		t.Fatalf("log mode %o", info.Mode().Perm())
	}

	// A plain failure is [FAIL].
	out.Reset()
	fail := func(installerrelease.Launch, string, io.Reader, io.Writer, io.Writer) error {
		return errors.New("exit status 2")
	}
	if err := runByohSingleWith("status", []string{"--topology", "byoh", "--release", digest, "--workspace", ws}, nil, &out, &out, fail); err == nil ||
		!strings.Contains(out.String(), "[FAIL] Status check failed") {
		t.Fatalf("fail: %v %q", err, out.String())
	}
}

func TestByohInterruptedStepIsStoppedNotSucceeded(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("signals")
	}
	digest := installByohRelease(t, true)
	ws := workspace(t, "workload")
	var out bytes.Buffer
	var launches []recordedLaunch
	interrupted := func(l installerrelease.Launch, dir string, _ io.Reader, _, _ io.Writer) error {
		launches = append(launches, recordedLaunch{args: l.Args})
		return exec.Command("/bin/sh", "-c", "kill -INT $$").Run()
	}
	err := runByohUpWith([]string{"--topology", "byoh", "--release", digest, "--workspace", ws}, nil, &out, &out, interrupted)
	if err == nil || len(launches) != 1 || !strings.Contains(out.String(), "[STOP] Workload cluster bootstrap was interrupted") ||
		strings.Contains(out.String(), "[OK] Workload cluster bootstrap") || strings.Contains(out.String(), "Day-0 sequence completed") {
		t.Fatalf("interrupt: %v %d %q", err, len(launches), out.String())
	}
}

// Multi-cluster lifecycle parity: every documented OKLab operator target is
// reachable through the CLI in its own workspace kind, and only there.
func TestByohLifecycleParityWithOKLabOperatorTargets(t *testing.T) {
	digest := installByohRelease(t, true)
	mgmt, wl := workspace(t, "management"), workspace(t, "workload")
	cases := []struct {
		args   []string
		ws     string
		target string
		extra  string
	}{
		{[]string{"hosts", "plan"}, mgmt, "hosts-plan", ""},
		{[]string{"hosts", "prepare"}, mgmt, "hosts-prepare", ""},
		{[]string{"commission"}, mgmt, "commission", ""},
		{[]string{"authorize", "--workload", wl}, mgmt, "authorize", "WORKLOAD=" + wl},
		{[]string{"status"}, mgmt, "status", ""},
		{[]string{"recover"}, mgmt, "recover", ""},
		{[]string{"down"}, mgmt, "destroy", ""},
		{[]string{"status"}, wl, "lifecycle-status", ""},
		{[]string{"kubeconfig"}, wl, "kubeconfig", ""},
		{[]string{"network-check"}, wl, "network-check", ""},
		{[]string{"verify"}, wl, "network-check", ""},
		{[]string{"scale-out"}, wl, "scale-out", ""},
		{[]string{"reset"}, wl, "reset", ""},
		{[]string{"upgrade"}, wl, "upgrade", ""},
		{[]string{"pivot-plan"}, wl, "pivot-plan", ""},
		{[]string{"recover"}, wl, "recover", ""},
		{[]string{"down"}, wl, "destroy", ""},
	}
	for _, c := range cases {
		action, rest, ok := byohCommand(append(c.args, "--topology", "byoh", "--release", digest, "--workspace", c.ws))
		if !ok || !isByohTopology(rest) {
			t.Fatalf("%v not routed", c.args)
		}
		var launches []recordedLaunch
		var out bytes.Buffer
		if err := runByohSingleWith(action, rest, nil, &out, &out, recorder(&launches, "")); err != nil {
			t.Fatalf("%v: %v %q", c.args, err, out.String())
		}
		got := launches[0].args
		if len(launches) != 1 || launches[0].dir != c.ws || got[1] != c.target || (c.extra != "" && got[len(got)-1] != c.extra) || (c.extra == "" && len(got) != 2) {
			t.Fatalf("%v: args %v", c.args, got)
		}
	}
	// Commands of the other workspace kind stop before anything starts.
	for _, c := range []struct {
		args []string
		ws   string
	}{{[]string{"commission"}, wl}, {[]string{"hosts", "plan"}, wl}, {[]string{"kubeconfig"}, mgmt}, {[]string{"reset"}, mgmt}, {[]string{"network-check"}, mgmt}, {[]string{"verify"}, mgmt}} {
		action, rest, _ := byohCommand(append(c.args, "--topology", "byoh", "--release", digest, "--workspace", c.ws))
		var launches []recordedLaunch
		var out bytes.Buffer
		if err := runByohSingleWith(action, rest, nil, &out, &out, recorder(&launches, "")); err == nil || len(launches) != 0 || !strings.Contains(out.String(), "[STOP]") {
			t.Fatalf("%v in the wrong workspace kind: %v %q", c.args, err, out.String())
		}
	}
	// authorize needs an explicit, clean workload path.
	var launches []recordedLaunch
	var out bytes.Buffer
	for _, extra := range [][]string{nil, {"--workload", "relative"}, {"--workload", wl + "/../x"}} {
		args := append([]string{"--topology", "byoh", "--release", digest, "--workspace", mgmt}, extra...)
		if err := runByohSingleWith("authorize", args, nil, &out, &out, recorder(&launches, "")); err == nil {
			t.Fatalf("authorize %v accepted", extra)
		}
	}
	if len(launches) != 0 {
		t.Fatal("authorize started without a valid workload")
	}
	if _, _, ok := byohCommand([]string{"hosts", "delete"}); ok {
		t.Fatal("unknown hosts subcommand routed")
	}
}
