package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/openkubes/ok-cluster/internal/installerrelease"
	"github.com/openkubes/ok-cluster/internal/lifecycle"
)

// twoV1Releases installs two signed, complete ok-lifecycle/v1 releases (one key,
// one cache) and returns their digests and a management workspace bound to the first.
func twoV1Releases(t *testing.T, targetExtra ...string) (source, target, ws string) {
	t.Helper()
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	state, _ := filepath.EvalSymlinks(t.TempDir())
	t.Setenv("XDG_STATE_HOME", state)
	t.Setenv("NO_COLOR", "")
	platform := runtime.GOOS + "/" + runtime.GOARCH
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootJSON, _ := installerrelease.TrustRootFor([]ed25519.PublicKey{public}, time.Now().Add(-time.Hour), 24*time.Hour)
	root, err := installerrelease.ParseTrustRoot(rootJSON)
	if err != nil {
		t.Fatal(err)
	}
	previous := installerTrustRoot
	installerTrustRoot = func() (installerrelease.TrustRoot, error) { return root, nil }
	t.Cleanup(func() { installerTrustRoot = previous })
	cache, _ := installerrelease.DefaultCacheRoot()
	var digests []string
	for i, label := range []string{"source", "target"} {
		tree := filepath.Join(t.TempDir(), "tree")
		for path, content := range map[string]string{
			"bin/make": "#!/bin/sh\nexit 0\n", "oklab/Makefile": "help:\n", "oklab/.oklab-commit": byohTestCommit + "\n",
			lifecycle.EngineMarkerFile: "# v1\n", "oklab/RELEASE": label + "\n",
			"ok-runtime.json": `{"format":"ok-installer-runtime/v1","platform":"` + platform + `","oklabCommit":"` +
				byohTestCommit + `","complete":true,"missing":[]}`,
		} {
			full := filepath.Join(tree, path)
			os.MkdirAll(filepath.Dir(full), 0o755)
			mode := os.FileMode(0o644)
			if strings.HasPrefix(path, "bin/") {
				mode = 0o755
			}
			os.WriteFile(full, []byte(content), mode)
		}
		for _, path := range targetExtra {
			if label == "target" {
				os.WriteFile(filepath.Join(tree, path), []byte("# test\n"), 0o644)
			}
		}
		layout := filepath.Join(t.TempDir(), "layout")
		digest, err := installerrelease.PackLayout(installerrelease.PackInput{Repository: "example.test/ok-installer",
			Version: "v0.0.0-test", OKLabRepo: "https://github.com/openkubes/ok-lab", OKLabCommit: byohTestCommit,
			Trees: map[string]string{platform: tree}, Keys: []ed25519.PrivateKey{private}}, layout)
		if err != nil {
			t.Fatal(err)
		}
		ref, _ := installerrelease.ParseReference("oci-layout:" + layout + "@" + digest)
		if _, err := installerrelease.Pull(ref, installerrelease.Options{CacheRoot: cache, Platform: platform, Trust: root}); err != nil {
			t.Fatalf("%d: %v", i, err)
		}
		digests = append(digests, digest)
	}
	t.Cleanup(func() {
		filepath.Walk(cache, func(p string, info os.FileInfo, err error) error {
			if err == nil && info.IsDir() {
				os.Chmod(p, 0o700)
			}
			return nil
		})
	})
	return digests[0], digests[1], boundWorkspace(t, digests[0], "management")
}

const transitionUID = "d3c9fef8-de23-429d-863d-9c037c9e13fe"

// transitionEngine answers workspace-info for whichever release runs it (from
// the -f Makefile) and, for release-transition, plans, asks once and rebinds the
// workspace link, or verifies a no-op when it is already bound. Both runs must
// receive the original digest (handoff: retained across repeats).
func transitionEngine(t *testing.T, source, target string, launches, relays *[]string, uid func() string) byohStarter {
	releaseOf := func(l installerrelease.Launch) string {
		for i, a := range l.Args {
			if a == "-f" && i+1 < len(l.Args) {
				if strings.Contains(l.Args[i+1], strings.TrimPrefix(target, "sha256:")) {
					return target
				}
				return source
			}
		}
		return source
	}
	return func(l installerrelease.Launch, dir string, stdin io.Reader, stdout, stderr io.Writer) error {
		rel := releaseOf(l)
		target := l.Args[3]
		info := workspaceInfo(rel, "management")
		info["management_uid"] = uid()
		inner := fakeEngine(t, info, launches, relays, map[string]engineScript{transitionTarget: func(e *engineRun) error {
			link := filepath.Join(dir, "Makefile")
			if got := e.args[len(e.args)-1]; got != "ORIGINAL_RELEASE="+source {
				t.Errorf("engine input %q, want the original %s", got, source)
			}
			now, _ := boundRelease(dir)
			if now == rel { // already bound: verified no-op
				return e.finish("success", 0, nil)
			}
			plan := frozenPlan(t)
			plan["operation"] = transitionTarget
			e.emit("INFO", lifecycle.CodePlan, "Review the release transition plan.", "plan", map[string]any{"plan": plan})
			if !e.authorize(plan["plan_id"].(string)) {
				return e.finish("stopped", 1, nil)
			}
			os.Remove(link)
			os.Symlink(filepath.Join(installedReleaseDir(rel), "oklab", "Makefile"), link)
			return e.finish("success", 0, nil)
		}})
		l.Args = append([]string{l.Args[0], target}, l.Args[4:]...) // fakeEngine reads the target at Args[1]
		return inner(l, dir, stdin, stdout, stderr)
	}
}

func TestReleaseTransitionPlansOnceRebindsAndRepeatsAsNoop(t *testing.T) {
	source, target, ws := twoV1Releases(t)
	term := &fakeTerminal{answers: []string{"ok\n"}}
	term.install(t)
	var launches, relays []string
	var out bytes.Buffer
	start := transitionEngine(t, source, target, &launches, &relays, func() string { return transitionUID })
	if err := runByohTransitionWith([]string{"--from", source, "--to", target, "--workspace", ws}, nil, &out, &out, start); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if got, _ := boundRelease(ws); got != target || strings.Join(relays, "") != "ok\n" ||
		strings.Join(launches, ",") != "workspace-info,transition-release,workspace-info" ||
		!strings.Contains(out.String(), "Plan ID sha256:0b481c9c") || !strings.Contains(out.String(), "[OK] Workspace bound to "+target) {
		t.Fatalf("bound=%s relays=%q launches=%v\n%s", got, relays, launches, out.String())
	}
	// Repeat: verified no-op, no question, binding unchanged.
	term2 := &fakeTerminal{}
	term2.install(t)
	launches, relays, out = nil, nil, bytes.Buffer{}
	if err := runByohTransitionWith([]string{"--from", source, "--to", target, "--workspace", ws}, nil, &out, &out, start); err != nil {
		t.Fatalf("repeat: %v\n%s", err, out.String())
	}
	if len(term2.prompts) != 0 || len(relays) != 0 || strings.Contains(out.String(), "Plan ID sha256") {
		t.Fatalf("repeat asked: %q %q\n%s", term2.prompts, relays, out.String())
	}
}

func TestReleaseTransitionFailsClosed(t *testing.T) {
	source, target, ws := twoV1Releases(t)
	// Declined: binding unchanged, STOP.
	term := &fakeTerminal{answers: []string{"yes\n"}}
	term.install(t)
	var launches, relays []string
	var out bytes.Buffer
	start := transitionEngine(t, source, target, &launches, &relays, func() string { return transitionUID })
	if err := runByohTransitionWith([]string{"--from", source, "--to", target, "--workspace", ws}, nil, &out, &out, start); err == nil ||
		!strings.Contains(out.String(), "[STOP] Release transition stopped") {
		t.Fatalf("declined: %v\n%s", err, out.String())
	}
	if got, _ := boundRelease(ws); got != source {
		t.Fatalf("declined transition rebound the workspace to %s", got)
	}
	// Identity changes across the transition: FAIL even though the engine reported success.
	term = &fakeTerminal{answers: []string{"ok\n"}}
	term.install(t)
	calls := 0
	start = transitionEngine(t, source, target, &launches, &relays, func() string {
		calls++
		if calls > 1 {
			return "aaaaaaaa-0000-0000-0000-000000000000"
		}
		return transitionUID
	})
	out.Reset()
	if err := runByohTransitionWith([]string{"--from", source, "--to", target, "--workspace", ws}, nil, &out, &out, start); err == nil ||
		!strings.Contains(out.String(), "workspace identity changed") {
		t.Fatalf("identity: %v\n%s", err, out.String())
	}
	// The workspace (now bound to target) matches neither --from nor an unknown --to:
	// stop before any engine run.
	launches = nil
	out.Reset()
	other := "sha256:" + strings.Repeat("b", 64)
	if err := runByohTransitionWith([]string{"--from", source, "--to", other, "--workspace", ws}, nil, &out, &out, start); err == nil ||
		len(launches) != 0 || !strings.Contains(out.String(), "neither --from") {
		t.Fatalf("unrelated binding: %v %v\n%s", err, launches, out.String())
	}
	// Unknown target from the original binding: one workspace-info, then stop before the transition.
	_, _, ws2 := twoV1Releases(t)
	src2, _ := boundRelease(ws2)
	launches = nil
	out.Reset()
	if err := runByohTransitionWith([]string{"--from", src2, "--to", other, "--workspace", ws2}, nil, &out, &out,
		transitionEngine(t, src2, other, &launches, &relays, func() string { return transitionUID })); err == nil ||
		len(launches) != 1 || launches[0] != "workspace-info" {
		t.Fatalf("unknown target: %v %v\n%s", err, launches, out.String())
	}
}

// F-11 (OKLab 1cbac2f): a workload follows its transitioned management with the
// same ok release-transition. The bound release cannot vouch for it, so the
// CLI starts the target engine directly, passes the one-time evidence locator,
// takes the identity from the engine's result and confirms it under the new
// binding. The repeat is the engine's verified no-op with the same arguments.
func TestWorkloadReleaseTransitionUsesTheTargetEngineResult(t *testing.T) {
	source, target, _ := twoV1Releases(t)
	ws := boundWorkspace(t, source, "workload")
	previous, _ := filepath.EvalSymlinks(t.TempDir())
	var launches, relays []string
	omitIdentity := false
	start := func(l installerrelease.Launch, dir string, stdin io.Reader, stdout, stderr io.Writer) error {
		rel := source
		if strings.Contains(l.Args[2], strings.TrimPrefix(target, "sha256:")) {
			rel = target
		}
		name := l.Args[3]
		info := workspaceInfo(rel, "workload")
		info["management_uid"] = transitionUID
		inner := fakeEngine(t, info, &launches, &relays, map[string]engineScript{transitionTarget: func(e *engineRun) error {
			if rel != target || strings.Join(e.args[2:], " ") != "ORIGINAL_RELEASE="+source+" REPROVISION_FROM="+previous {
				t.Errorf("engine %s input %q", rel, e.args)
			}
			result := map[string]any{"workspace": info}
			if omitIdentity {
				result = nil
			}
			if now, _ := boundRelease(dir); now == target {
				return e.finish("success", 0, result) // verified no-op
			}
			plan := frozenPlan(t)
			plan["operation"] = transitionTarget
			e.emit("INFO", lifecycle.CodePlan, "Review the workload release transition.", "plan", map[string]any{"plan": plan})
			if !e.authorize(plan["plan_id"].(string)) {
				return e.finish("stopped", 1, nil)
			}
			link := filepath.Join(dir, "Makefile")
			os.Remove(link)
			os.Symlink(filepath.Join(installedReleaseDir(target), "oklab", "Makefile"), link)
			return e.finish("success", 0, result)
		}})
		l.Args = append([]string{l.Args[0], name}, l.Args[4:]...)
		return inner(l, dir, stdin, stdout, stderr)
	}
	args := []string{"--from", source, "--to", target, "--workspace", ws, "--reprovision-from", previous}

	term := &fakeTerminal{answers: []string{"ok\n"}}
	term.install(t)
	var out bytes.Buffer
	if err := runByohTransitionWith(args, nil, &out, &out, start); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if got, _ := boundRelease(ws); got != target || len(term.prompts) != 1 || strings.Join(relays, "") != "ok\n" ||
		strings.Join(launches, ",") != "transition-release,workspace-info" {
		t.Fatalf("bound=%s prompts=%d launches=%v\n%s", got, len(term.prompts), launches, out.String())
	}

	// Repeat with the same exact arguments: no plan, no question.
	term2 := &fakeTerminal{}
	term2.install(t)
	launches, relays, out = nil, nil, bytes.Buffer{}
	if err := runByohTransitionWith(args, nil, &out, &out, start); err != nil || len(term2.prompts) != 0 || len(relays) != 0 {
		t.Fatalf("repeat: %v prompts=%d\n%s", err, len(term2.prompts), out.String())
	}

	// A result without the verified identity is not a success.
	omitIdentity = true
	out.Reset()
	if err := runByohTransitionWith(args, nil, &out, &out, start); err == nil || !strings.Contains(out.String(), "no verified workspace identity") {
		t.Fatalf("missing identity accepted: %v\n%s", err, out.String())
	}

	// The locator is refused for a management workspace before any engine runs.
	_, _, mgmt := twoV1Releases(t)
	launches = nil
	if err := runByohTransitionWith([]string{"--from", source, "--to", target, "--workspace", mgmt, "--reprovision-from", previous},
		nil, io.Discard, io.Discard, start); err == nil || len(launches) != 0 {
		t.Fatalf("management with --reprovision-from: %v %v", err, launches)
	}
}
