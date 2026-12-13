package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/openkubes/ok-cluster/internal/cliux"
	"github.com/openkubes/ok-cluster/internal/lifecycle"
)

// Workload reprovisioning after a completed coordinated destroy (F-11, OKLab
// 5358d2a). The engine admits the retained namespace, retires the sealed
// previous generation inside the one bound ok up plan and verifies a repeat as
// a no-op. The CLI only selects the explicit route, verifies both releases,
// relays the operator's own input and checks that no binding moved.
//
//	ok up --workspace <ws> --release <successor> --reprovision-from <previous workload>
//
// <previous workload> locates the completed destroy (another workspace, or the
// same one for later generations); it is evidence, never authority. With a
// successor other than the bound release the engine entry is
// `reprovision-up ORIGINAL_RELEASE=<bound> REPROVISION_FROM=<previous>`; with
// the bound release it is `up REPROVISION_FROM=<previous>`. Every other
// release mismatch keeps the regular rejection.

const reprovisionTarget = "reprovision-up" // OKLab 5358d2a compatible successor entry

func hasReprovisionFrom(args []string) bool { return hasFlag(args, "--reprovision-from") }

func runByohReprovisionWith(args []string, stdin io.Reader, stdout, stderr io.Writer, start byohStarter) error {
	const name = "ok up"
	usage := errors.New("usage: ok up --workspace /abs/ws --release sha256:<successor> --reprovision-from /abs/previous-workload [--verbose|--debug|--json]")
	var f byohFlags
	var successor, previous string
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&successor, "release", "", "compatible signed successor release sha256:<64 hex>")
	flags.StringVar(&previous, "reprovision-from", "", "absolute workspace of the completed previous workload")
	flags.StringVar(&f.workspace, "workspace", "", "absolute workspace directory (default: current directory)")
	flags.StringVar(&f.topology, "topology", "", "byoh")
	flags.BoolVar(&f.verbose, "verbose", false, "add INFO events and technical details")
	flags.BoolVar(&f.debug, "debug", false, "add DEBUG events and technical log excerpts")
	flags.BoolVar(&f.json, "json", false, "NDJSON events only on stdout")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || !releaseDigest.MatchString(successor) || (f.topology != "" && f.topology != "byoh") ||
		!byohPath.MatchString(previous) || filepath.Clean(previous) != previous {
		return usage
	}
	if info, err := os.Stat(previous); err != nil || !info.IsDir() {
		return fmt.Errorf("ok up: --reprovision-from %s is not a directory", previous)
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

	bound, err := boundRelease(f.workspace)
	if err != nil || bound == "" {
		return run.stop(fmt.Errorf("%s is not bound to an installed release", f.workspace))
	}
	f.release, f.topology = bound, "byoh"
	before, err := run.workspaceIdentity(&f) // the bound release stays authentic and installed
	if err != nil {
		return err
	}
	if before.Kind != "workload" {
		return run.stop(fmt.Errorf("--reprovision-from applies to a workload workspace, not %s", before.Kind))
	}

	run.release = successor
	launch, err := run.prepare(nil)
	if err != nil {
		return err
	}
	if !lifecycle.ImplementsV1(launch.Dir) || !lifecycle.UnifiedWorkloadUp(launch.Dir) {
		return run.stop(fmt.Errorf("release %s does not implement the unified ok-lifecycle/v1 workload up", successor))
	}
	if err := outsideRelease(f.workspace, launch.Dir); err != nil {
		return run.stop(err)
	}
	target := []string{reprovisionTarget, "ORIGINAL_RELEASE=" + bound, "REPROVISION_FROM=" + previous}
	if successor == bound {
		target = []string{"up", "REPROVISION_FROM=" + previous}
	}
	launch.Args = append([]string{"--no-print-directory", "-f", filepath.Join(launch.Dir, "oklab", "Makefile")}, target...)
	if _, err := run.engine(launch, f.workspace, "up", describe("workload", "up"), false); err != nil {
		run.ui.Info("Repeat with the same command; the engine resumes or verifies the reprovisioning", nil)
		return err
	}

	// No binding moves: the workspace keeps its release and identity.
	if now, err := boundRelease(f.workspace); err != nil || now != bound {
		return run.stop(fmt.Errorf("the workspace binding changed from %s to %q", bound, now))
	}
	after, err := run.workspaceIdentity(&f)
	if err != nil {
		return err
	}
	if after.Kind != before.Kind || after.Target != before.Target || after.ManagementUID != before.ManagementUID {
		return run.stop(fmt.Errorf("workspace identity changed (%s %s %s -> %s %s %s)",
			before.Kind, before.Target, before.ManagementUID, after.Kind, after.Target, after.ManagementUID))
	}
	run.ui.Emit(cliux.Event{Status: cliux.OK, Message: "workload Day-0 sequence completed in " + f.workspace,
		Fields: map[string]string{"release": bound, "engine_release": successor, "previous": previous}})
	return nil
}
