package main

import (
	"bytes"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openkubes/ok-cluster/internal/installerrelease"
	"github.com/openkubes/ok-cluster/internal/lifecycle"
)

// reprovisionEngine answers workspace-info for the release named by -f and runs
// the successor's reprovision-up: one bound plan and one ok for the next
// generation, a verified no-op on the repeat. It never touches the binding.
func reprovisionEngine(t *testing.T, source, target, previous string, launches, relays *[]string, adopted *int) byohStarter {
	return func(l installerrelease.Launch, dir string, stdin io.Reader, stdout, stderr io.Writer) error {
		rel := source
		if strings.Contains(l.Args[2], strings.TrimPrefix(target, "sha256:")) {
			rel = target
		}
		name := l.Args[3]
		inner := fakeEngine(t, workspaceInfo(rel, "workload"), launches, relays, map[string]engineScript{reprovisionTarget: func(e *engineRun) error {
			if rel != target || strings.Join(e.args[2:], " ") != "ORIGINAL_RELEASE="+source+" REPROVISION_FROM="+previous {
				t.Errorf("engine %s input %q", rel, e.args)
			}
			if *adopted > 0 {
				e.emit("OK", "WORKLOAD_VERIFIED_NOOP", "All workload steps are verified.", "verify", nil)
				return e.finish("success", 0, nil)
			}
			plan := frozenPlan(t)
			plan["changes"] = []string{"retire-previous-generation", "bootstrap", "reserve", "provision"}
			plan["summary"] = "Bring the next generation of workload a up."
			e.emit("INFO", lifecycle.CodePlan, "Review the workload plan.", "plan", map[string]any{"plan": plan})
			if !e.authorize(plan["plan_id"].(string)) {
				return e.finish("stopped", 1, nil)
			}
			*adopted++
			return e.finish("success", 0, nil)
		}})
		l.Args = append([]string{l.Args[0], name}, l.Args[4:]...) // fakeEngine reads the target at Args[1]
		return inner(l, dir, stdin, stdout, stderr)
	}
}

func TestReprovisionFromSuccessorKeepsBindingsAndRepeatsAsNoop(t *testing.T) {
	source, target, _ := twoV1Releases(t, lifecycle.UnifiedUpMarkerFile)
	ws := boundWorkspace(t, source, "workload")
	previous, _ := filepath.EvalSymlinks(t.TempDir())
	adopted := 0
	var launches, relays []string
	start := reprovisionEngine(t, source, target, previous, &launches, &relays, &adopted)
	args := []string{"--workspace", ws, "--release", target, "--reprovision-from", previous}
	if got := canonicalProductArguments(append([]string{"up"}, args...)); got[0] != "up" || !routeByoh(got[1:]) {
		t.Fatalf("not routed to BYOH: %v", got)
	}

	term := &fakeTerminal{answers: []string{"ok\n"}}
	term.install(t)
	var out bytes.Buffer
	if err := runByohUpWith(args, nil, &out, &out, start); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if bound, _ := boundRelease(ws); bound != source || adopted != 1 || len(term.prompts) != 1 || strings.Join(relays, "") != "ok\n" ||
		strings.Join(launches, ",") != "workspace-info,reprovision-up,workspace-info" ||
		!strings.Contains(out.String(), "Bring the next generation of workload a up.") {
		t.Fatalf("bound=%s adopted=%d prompts=%d launches=%v\n%s", bound, adopted, len(term.prompts), launches, out.String())
	}

	// Repeat of the same command (no terminal input available): verified no-op.
	term2 := &fakeTerminal{}
	term2.install(t)
	launches, relays, out = nil, nil, bytes.Buffer{}
	if err := runByohUpWith(args, nil, &out, &out, start); err != nil || len(term2.prompts) != 0 || len(relays) != 0 ||
		adopted != 1 || !strings.Contains(out.String(), "All workload steps are verified.") {
		t.Fatalf("repeat: %v prompts=%d\n%s", err, len(term2.prompts), out.String())
	}

	// Every other mismatch keeps the regular rejection.
	out.Reset()
	launches = nil
	if err := runByohUpWith([]string{"--workspace", ws, "--release", target}, nil, &out, &out, start); err == nil ||
		!strings.Contains(out.String(), "is bound to release") || len(launches) != 0 {
		t.Fatalf("plain mismatch: %v launches=%v\n%s", err, launches, out.String())
	}
	for _, bad := range [][]string{
		{"--workspace", ws, "--release", target, "--reprovision-from", "relative/path"},
		{"--workspace", ws, "--reprovision-from", previous},
		{"--workspace", ws, "--release", target, "--reprovision-from", filepath.Join(previous, "missing")},
	} {
		if err := runByohUpWith(bad, nil, io.Discard, io.Discard, start); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
	// A management workspace is refused before any engine target runs.
	mgmt := boundWorkspace(t, source, "management")
	launches = nil
	mstart := func(l installerrelease.Launch, dir string, stdin io.Reader, stdout, stderr io.Writer) error {
		name := l.Args[3]
		inner := fakeEngine(t, workspaceInfo(source, "management"), &launches, &relays, nil)
		l.Args = append([]string{l.Args[0], name}, l.Args[4:]...)
		return inner(l, dir, stdin, stdout, stderr)
	}
	out.Reset()
	if err := runByohUpWith([]string{"--workspace", mgmt, "--release", target, "--reprovision-from", previous}, nil, &out, &out, mstart); err == nil ||
		strings.Join(launches, ",") != "workspace-info" {
		t.Fatalf("management: %v %v\n%s", err, launches, out.String())
	}
}

// Once the workspace is bound to a release with reprovisioning, the same
// command uses its regular up with the evidence locator.
func TestReprovisionWithTheBoundReleaseUsesRegularUp(t *testing.T) {
	digest := installByohRelease(t, true, lifecycle.EngineMarkerFile, lifecycle.UnifiedUpMarkerFile)
	state, _ := filepath.EvalSymlinks(t.TempDir())
	t.Setenv("XDG_STATE_HOME", state)
	ws := boundWorkspace(t, digest, "workload")
	var launches, relays, args []string
	start := func(l installerrelease.Launch, dir string, stdin io.Reader, stdout, stderr io.Writer) error {
		name := l.Args[3]
		if name == "up" {
			args = l.Args[4:]
		}
		inner := fakeEngine(t, workspaceInfo(digest, "workload"), &launches, &relays, nil)
		l.Args = append([]string{l.Args[0], name}, l.Args[4:]...)
		return inner(l, dir, stdin, stdout, stderr)
	}
	var out bytes.Buffer
	if err := runByohUpWith([]string{"--workspace", ws, "--release", digest, "--reprovision-from", ws}, nil, &out, &out, start); err != nil ||
		strings.Join(launches, ",") != "workspace-info,up,workspace-info" || strings.Join(args, " ") != "REPROVISION_FROM="+ws {
		t.Fatalf("%v launches=%v args=%v\n%s", err, launches, args, out.String())
	}
}
