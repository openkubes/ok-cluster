package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/openkubes/ok-cluster/internal/installerrelease"
	"github.com/openkubes/ok-cluster/internal/lifecycle"
)

// guidedTransition: two signed v1 releases (the target with the installation
// transition) and a guided installation whose profile, management and workload
// are bound to the first.
func guidedTransition(t *testing.T, markers ...string) (source, target, profile, mgmt, wl string) {
	t.Helper()
	source, target, _ = twoV1Releases(t, markers...)
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "config"))
	profile, err = installationProfilePath()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(profile)
	if err := prepareInstallationDirectory(dir, ""); err != nil {
		t.Fatal(err)
	}
	p := testInstallationProfile()
	p.Release = source
	if err := publishInstallation(profile, p); err != nil {
		t.Fatal(err)
	}
	mgmt, wl = filepath.Join(dir, "management"), filepath.Join(dir, p.Name)
	for ws, kind := range map[string]string{mgmt: "management", wl: "workload"} {
		if err := os.Mkdir(ws, 0o700); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(ws, "day0.yaml"), []byte("kind: "+kind+"\n"), 0o600)
		if err := os.Symlink(filepath.Join(installedReleaseDir(source), "oklab", "Makefile"), filepath.Join(ws, "Makefile")); err != nil {
			t.Fatal(err)
		}
	}
	return source, target, profile, mgmt, wl
}

// installationEngine models the engine: workspace-info answers for a workspace
// on the original release or a committed one (fenced in between); the
// installation transition plans and asks once, rebinds management then
// workload (stopping in between when interrupt is set) and commits only when
// both are bound and the profile names the target.
func installationEngine(t *testing.T, source, target, profile, mgmt, wl string, launches, relays *[]string, interrupt *bool) byohStarter {
	committed := false
	return func(l installerrelease.Launch, dir string, stdin io.Reader, stdout, stderr io.Writer) error {
		rel := source
		if strings.Contains(l.Args[2], strings.TrimPrefix(target, "sha256:")) {
			rel = target
		}
		op := l.Args[3]
		info := workspaceInfo(rel, "management")
		info["target"], info["management_uid"] = "management", transitionUID
		if dir == wl {
			info["kind"], info["target"] = "workload", "demo"
		}
		scripts := map[string]engineScript{installationTransitionTarget: func(e *engineRun) error {
			if dir != mgmt || !slices.Equal(e.args[2:], []string{"ORIGINAL_RELEASE=" + source, "WORKLOAD=demo"}) {
				t.Errorf("engine ran in %s with %q", dir, e.args)
			}
			m, _ := boundRelease(mgmt)
			w, _ := boundRelease(wl)
			p, _ := readInstallation(profile)
			if m == rel && w == rel {
				committed = committed || p.Release == rel
				return e.finish("success", 0, nil) // bound (pending) or committed
			}
			if m == source && w == source {
				plan := frozenPlan(t)
				plan["operation"] = installationTransitionTarget
				e.emit("INFO", lifecycle.CodePlan, "Review the installation transition plan.", "plan", map[string]any{"plan": plan})
				if !e.authorize(plan["plan_id"].(string)) {
					return e.finish("stopped", 1, nil)
				}
			}
			for _, ws := range []string{mgmt, wl} {
				os.Remove(filepath.Join(ws, "Makefile"))
				os.Symlink(filepath.Join(installedReleaseDir(rel), "oklab", "Makefile"), filepath.Join(ws, "Makefile"))
				if *interrupt {
					*interrupt = false
					return e.finish("failed", 1, nil)
				}
			}
			return e.finish("success", 0, nil)
		}}
		if op == "workspace-info" {
			_, receipts := os.Lstat(filepath.Join(mgmt, "mgmt", "release-transition"))
			if bound, _ := boundRelease(dir); (bound == target || receipts == nil) && !committed {
				scripts["workspace-info"] = func(e *engineRun) error { return e.finish("stopped", 1, nil) }
				op = "workspace-info-fenced"
			}
		}
		inner := fakeEngine(t, info, launches, relays, scripts)
		l.Args = append([]string{l.Args[0], op}, l.Args[4:]...) // fakeEngine reads the target at Args[1]
		return inner(l, dir, stdin, stdout, stderr)
	}
}

func TestInstallationTransitionMovesBothWorkspacesThenTheProfileAndResumes(t *testing.T) {
	source, target, profile, mgmt, wl := guidedTransition(t, installationTransitionMarker)
	term := &fakeTerminal{answers: []string{"ok\n"}}
	term.install(t)
	var launches, relays []string
	var out bytes.Buffer
	interrupt := true
	start := installationEngine(t, source, target, profile, mgmt, wl, &launches, &relays, &interrupt)
	args := []string{"--cluster", "demo", "--from", source, "--to", target}
	if err := runByohTransitionWith(args, nil, &out, &out, start); err == nil {
		t.Fatalf("an interrupted engine run succeeded\n%s", out.String())
	}
	if p, _ := readInstallation(profile); p.Release != source {
		t.Fatalf("the profile moved before both workspaces: %s", p.Release)
	}
	if m, _ := boundRelease(mgmt); m != target {
		t.Fatalf("fixture: management not rebound before the interruption: %s", m)
	}
	// Resume: no second question; both workspaces, then the profile, name the target.
	launches, relays, out = nil, nil, bytes.Buffer{}
	if err := runByohTransitionWith(args, nil, &out, &out, start); err != nil {
		t.Fatalf("resume: %v\n%s", err, out.String())
	}
	if len(relays) != 0 || strings.Join(launches, ",") != "transition-installation,transition-installation,workspace-info,workspace-info" {
		t.Fatalf("resume relays=%q launches=%v\n%s", relays, launches, out.String())
	}
	if p, err := readInstallation(profile); err != nil || p.Release != target {
		t.Fatalf("profile: %+v %v", p, err)
	}
	if !strings.Contains(out.String(), "[OK] Installation demo bound to "+target) {
		t.Fatalf("missing result\n%s", out.String())
	}
	// Repeat: verified no-op.
	launches, relays, out = nil, nil, bytes.Buffer{}
	if err := runByohTransitionWith(args, nil, &out, &out, start); err != nil || len(relays) != 0 {
		t.Fatalf("repeat: %v %q\n%s", err, relays, out.String())
	}
}

func TestInstallationTransitionFirstRunChecksIdentitiesAndAsksOnce(t *testing.T) {
	source, target, profile, mgmt, wl := guidedTransition(t, installationTransitionMarker)
	term := &fakeTerminal{answers: []string{"ok\n"}}
	term.install(t)
	var launches, relays []string
	var out bytes.Buffer
	interrupt := false
	start := installationEngine(t, source, target, profile, mgmt, wl, &launches, &relays, &interrupt)
	if err := runByohTransitionWith([]string{"--cluster", "demo", "--from", source, "--to", target}, nil, &out, &out, start); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if strings.Join(relays, "") != "ok\n" ||
		strings.Join(launches, ",") != "workspace-info,workspace-info,transition-installation,transition-installation,workspace-info,workspace-info" {
		t.Fatalf("relays=%q launches=%v\n%s", relays, launches, out.String())
	}
	if p, _ := readInstallation(profile); p.Release != target {
		t.Fatalf("profile names %s", p.Release)
	}
}

// An interruption before any binding moved leaves both workspaces on the
// original release but fenced by the engine's receipts: the CLI does not ask
// them for their identity first, the engine alone verifies and resumes.
func TestInstallationTransitionResumesFencedWorkspacesOnTheOriginalRelease(t *testing.T) {
	source, target, profile, mgmt, wl := guidedTransition(t, installationTransitionMarker)
	if err := os.MkdirAll(filepath.Join(mgmt, "mgmt", "release-transition"), 0o700); err != nil {
		t.Fatal(err)
	}
	term := &fakeTerminal{answers: []string{"ok\n"}}
	term.install(t)
	var launches, relays []string
	var out bytes.Buffer
	interrupt := false
	start := installationEngine(t, source, target, profile, mgmt, wl, &launches, &relays, &interrupt)
	if err := runByohTransitionWith([]string{"--cluster", "demo", "--from", source, "--to", target}, nil, &out, &out, start); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if strings.Join(relays, "") != "ok\n" ||
		strings.Join(launches, ",") != "transition-installation,transition-installation,workspace-info,workspace-info" {
		t.Fatalf("relays=%q launches=%v\n%s", relays, launches, out.String())
	}
	if p, _ := readInstallation(profile); p.Release != target {
		t.Fatalf("profile names %s", p.Release)
	}
}

func TestInstallationTransitionRefusesBeforeAnyEngineRun(t *testing.T) {
	source, target, profile, mgmt, wl := guidedTransition(t) // the target lacks the installation transition
	var launches, relays []string
	interrupt := false
	start := installationEngine(t, source, target, profile, mgmt, wl, &launches, &relays, &interrupt)
	run := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		launches = nil
		if err := runByohTransitionWith(args, nil, &out, &out, start); err == nil {
			t.Fatalf("accepted %q\n%s", args, out.String())
		}
		if slices.Contains(launches, installationTransitionTarget) {
			t.Fatalf("%q ran the engine transition", args)
		}
		return out.String() + "\n"
	}
	if got := run("--cluster", "demo", "--from", source, "--to", target); !strings.Contains(got, "lacks the installation transition") {
		t.Fatalf("capability: %s", got)
	}
	for _, args := range [][]string{
		{"--cluster", "management", "--from", source, "--to", target},
		{"--cluster", "demo", "--workspace", mgmt, "--from", source, "--to", target},
		{"--cluster", "other", "--from", source, "--to", target},
	} {
		run(args...)
	}
	other := "sha256:" + strings.Repeat("b", 64)
	if got := run("--cluster", "demo", "--from", other, "--to", target); !strings.Contains(got, "not the signed installation") {
		t.Fatalf("unrelated profile release: %s", got)
	}
	extra := filepath.Join(filepath.Dir(profile), "cluster-second.json")
	os.WriteFile(extra, []byte("{}"), 0o600)
	if got := run("--cluster", "demo", "--from", source, "--to", target); !strings.Contains(got, "additional workloads") {
		t.Fatalf("sibling: %s", got)
	}
	os.Remove(extra)
	for _, ws := range []string{mgmt, wl} {
		if r, _ := boundRelease(ws); r != source {
			t.Fatalf("%s rebound to %s", ws, r)
		}
	}
	if p, _ := readInstallation(profile); p.Release != source {
		t.Fatalf("profile changed to %s", p.Release)
	}
}
