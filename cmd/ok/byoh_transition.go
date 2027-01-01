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
	return runByohTransitionWith(args, stdin, stdout, stderr, byohLaunch)
}

func runByohTransitionWith(args []string, stdin io.Reader, stdout, stderr io.Writer, start byohStarter) error {
	const name = "ok release-transition"
	var f byohFlags
	var from, to, cluster string
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&from, "from", "", "original release sha256:<64 hex> (kept for every repeat)")
	flags.StringVar(&to, "to", "", "target release sha256:<64 hex>")
	flags.StringVar(&f.workspace, "workspace", "", "absolute workspace directory (default: current directory)")
	flags.StringVar(&cluster, "cluster", "", "guided installation workload: move its management and workload together")
	flags.BoolVar(&f.verbose, "verbose", false, "add INFO events and technical details")
	flags.BoolVar(&f.debug, "debug", false, "add DEBUG events and technical log excerpts")
	flags.BoolVar(&f.json, "json", false, "NDJSON events only on stdout")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || !releaseDigest.MatchString(from) || !releaseDigest.MatchString(to) || from == to {
		return errors.New("usage: ok release-transition --from sha256:<original> --to sha256:<target> [--workspace /abs/ws | --cluster <name>] [--verbose|--debug|--json]")
	}
	if cluster != "" {
		if f.workspace != "" || !validInstallationCluster(cluster) || cluster == "management" {
			return errors.New("use ok release-transition --cluster <workload> --from sha256:<original> --to sha256:<target>")
		}
		path, _, err := selectedInstallationProfile()
		if err != nil {
			return err
		}
		f.workspace = filepath.Join(filepath.Dir(path), "management")
	}
	parsed, err := parseByohFlags(name, workspaceArgs(f.workspace), stderr, false)
	if err != nil {
		return err
	}
	f.workspace = parsed.workspace
	run, err := newByohRun(name, f, start, stdin, stdout, stderr)
	if err != nil {
		return err
	}
	defer run.close()
	if cluster != "" {
		return run.installationTransition(cluster, from, to)
	}

	// The workspace is bound to the original (first run) or already to the
	// target (repeat or resume). The original digest stays the engine's input
	// in both cases.
	bound, err := boundRelease(f.workspace)
	if err != nil || (bound != from && bound != to) {
		return run.stop(fmt.Errorf("%s is bound to %q, neither --from %s nor --to %s", f.workspace, bound, from, to))
	}
	// v1.1.0: management workspaces only. Workload release transitions are
	// qualified separately; the workspace YAML only selects this refusal.
	kind, err := readWorkspaceKind(f.workspace)
	if err != nil {
		return run.stop(err)
	}
	if kind != "management" {
		return run.stop(errors.New("ok release-transition applies to a management workspace in this release"))
	}
	run.release = from
	if _, err := run.prepare(nil); err != nil { // the original stays authentic and installed
		return err
	}
	f.release, f.topology = bound, "byoh"
	before, err := run.workspaceIdentity(&f)
	if err != nil {
		return err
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
	if _, err := run.engine(launch, f.workspace, transitionTarget, "Release transition", false); err != nil {
		return err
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
	if after.Kind != before.Kind || after.Topology != before.Topology || after.Target != before.Target ||
		after.ManagementUID != before.ManagementUID {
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
