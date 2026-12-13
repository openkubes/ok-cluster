package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"

	"github.com/openkubes/ok-cluster/internal/cliux"
	"github.com/openkubes/ok-cluster/internal/lifecycle"
)

// Protected Release Transition (CLI side). The engine of the target release
// plans, asks for one exact ok and rebinds the workspace crash-safely; the CLI
// verifies both releases, shows the plan, relays the operator's own input and
// checks the result. A repeated transition is the engine's verified no-op.

const transitionTarget = "transition-release" // OKLab 0596ecc engine entry

func runByohTransition(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	return runByohTransitionWith(args, stdin, stdout, stderr, startByohLaunch)
}

func runByohTransitionWith(args []string, stdin io.Reader, stdout, stderr io.Writer, start byohStarter) error {
	const name = "ok release-transition"
	var f byohFlags
	var from, to, previous string
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&from, "from", "", "original release sha256:<64 hex> (kept for every repeat)")
	flags.StringVar(&to, "to", "", "target release sha256:<64 hex>")
	flags.StringVar(&previous, "reprovision-from", "", "workload only, once: absolute workspace of the last completed destroy")
	flags.StringVar(&f.workspace, "workspace", "", "absolute workspace directory (default: current directory)")
	flags.BoolVar(&f.verbose, "verbose", false, "add INFO events and technical details")
	flags.BoolVar(&f.debug, "debug", false, "add DEBUG events and technical log excerpts")
	flags.BoolVar(&f.json, "json", false, "NDJSON events only on stdout")
	if err := flags.Parse(args); err != nil {
		return err
	}
	usage := errors.New("usage: ok release-transition --from sha256:<original> --to sha256:<target> [--workspace /abs/ws] [--reprovision-from /abs/previous-workload] [--verbose|--debug|--json]")
	if flags.NArg() != 0 || !releaseDigest.MatchString(from) || !releaseDigest.MatchString(to) || from == to ||
		(previous != "" && (!byohPath.MatchString(previous) || filepath.Clean(previous) != previous)) {
		return usage
	}
	parsed, err := parseByohFlags(name, workspaceArgs(f.workspace), stderr, false, false)
	if err != nil {
		return err
	}
	f.workspace = parsed.workspace
	run, err := newByohRun(name, f, start, stdin, stdout, stderr)
	if err != nil {
		return err
	}
	defer run.close()

	// The workspace is bound to the original (first run) or already to the
	// target (repeat or resume). The original digest stays the engine's input
	// in both cases.
	bound, err := boundRelease(f.workspace)
	if err != nil || (bound != from && bound != to) {
		return run.stop(fmt.Errorf("%s is bound to %q, neither --from %s nor --to %s", f.workspace, bound, from, to))
	}
	// The workspace's own YAML only selects the path; the engine verifies everything.
	kind, err := readWorkspaceKind(f.workspace)
	if err != nil {
		return run.stop(err)
	}
	if previous != "" && kind != "workload" {
		return run.stop(errors.New("--reprovision-from applies to a workload workspace only"))
	}
	run.release = from
	if _, err := run.prepare(nil); err != nil { // the original stays authentic and installed
		return err
	}
	f.release, f.topology = bound, "byoh"
	// Management: the identity under the bound release is the reference. A
	// workload follows its already transitioned management, so the bound
	// release's workspace-info cannot vouch for it; the target engine's own
	// result carries the verified identity instead.
	var before *lifecycle.WorkspaceInfo
	if kind == "management" {
		if before, err = run.workspaceIdentity(&f); err != nil {
			return err
		}
	}

	// Target: verified, complete and an ok-lifecycle/v1 engine.
	run.release = to
	launch, err := run.prepare(nil)
	if err != nil {
		return err
	}
	if !lifecycle.ImplementsV1(launch.Dir) {
		return run.stop(fmt.Errorf("release %s does not implement ok-lifecycle/v1", to))
	}
	if err := outsideRelease(f.workspace, launch.Dir); err != nil {
		return run.stop(err)
	}
	launch.Args = []string{"--no-print-directory", "-f", filepath.Join(launch.Dir, "oklab", "Makefile"),
		transitionTarget, "ORIGINAL_RELEASE=" + from}
	if previous != "" {
		launch.Args = append(launch.Args, "REPROVISION_FROM="+previous)
	}
	res, err := run.engine(launch, f.workspace, transitionTarget, "Release transition", false)
	if err != nil {
		return err
	}
	if before == nil {
		if res == nil || res.Workspace == nil {
			return run.stop(errors.New("the workload transition reported no verified workspace identity"))
		}
		before = res.Workspace
	}

	// Result: the binding names the target, and the target's engine reports
	// the same workspace identity.
	if bound, err := boundRelease(f.workspace); err != nil || bound != to {
		return run.stop(fmt.Errorf("the transition reported success, but the workspace is bound to %q, not %s", bound, to))
	}
	g := byohFlags{workspace: f.workspace, release: to, topology: "byoh"}
	after, err := run.workspaceIdentity(&g)
	if err != nil {
		return err
	}
	if after.Kind != kind || after.Kind != before.Kind || after.Topology != before.Topology || after.Target != before.Target ||
		after.ManagementUID != before.ManagementUID || (kind == "workload" && before.Runtime.IndexDigest != to) {
		return run.stop(fmt.Errorf("workspace identity changed across the transition (%s %s %s -> %s %s %s)",
			before.Kind, before.Target, before.ManagementUID, after.Kind, after.Target, after.ManagementUID))
	}
	run.ui.Emit(cliux.Event{Status: cliux.OK, Message: "Workspace bound to " + to,
		Fields: map[string]string{"from": from, "engine": after.EngineCommit, "management_uid": after.ManagementUID}})
	run.ui.Info("Next: ok up --workspace "+f.workspace+" (expected: verified no-op)", nil)
	return nil
}

func workspaceArgs(ws string) []string {
	if ws == "" {
		return nil
	}
	return []string{"--workspace", ws}
}

// workspaceIdentity is the engine's own workspace-info for the given release
// (v1 releases only), checked against that release.
func (r *byohRun) workspaceIdentity(f *byohFlags) (*lifecycle.WorkspaceInfo, error) {
	r.release = f.release
	launch, err := r.prepare(nil)
	if err != nil {
		return nil, err
	}
	if !lifecycle.ImplementsV1(launch.Dir) {
		return nil, r.stop(fmt.Errorf("release %s does not implement ok-lifecycle/v1 (workspace-info)", f.release))
	}
	launch.Args = []string{"--no-print-directory", "-f", filepath.Join(launch.Dir, "oklab", "Makefile"), "workspace-info"}
	res, err := r.engine(launch, f.workspace, "workspace-info", "Workspace "+f.workspace, true)
	if err != nil {
		return nil, err
	}
	if res == nil || res.Workspace == nil {
		return nil, r.stop(errors.New("workspace-info reported no workspace metadata"))
	}
	if res.Workspace.Runtime.IndexDigest != f.release || res.Workspace.Topology != "byoh" {
		return nil, r.stop(fmt.Errorf("the engine of %s reports release %s, topology %q", f.release,
			res.Workspace.Runtime.IndexDigest, res.Workspace.Topology))
	}
	return res.Workspace, nil
}
