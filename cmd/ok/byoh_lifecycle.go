package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/openkubes/ok-cluster/internal/installerrelease"
)

// BYOH lifecycle through the Universal Installer (docs/byoh-runtime-packaging.md).
// The CLI selects, sequences and reports; OKLab's Make targets do every check,
// plan and typed confirmation. Each step re-verifies the release and starts
// OKLab only through installerrelease.PrepareLaunch.

const byohUsage = `usage:
  ok init --topology byoh --release sha256:<digest> --workspace /abs/mgmt
  ok init --topology byoh --release sha256:<digest> --workspace /abs/workload --management /abs/mgmt
  ok up   --topology byoh --release sha256:<digest> --workspace /abs/workspace [--from <step>]

init prepares an OKLab workspace from the verified release (make init). up runs
the Day-0 sequence of that workspace: management: bootstrap; workload: bootstrap,
reserve, enroll, provision, register-guard, protect. Every step shows OKLab's plan
and asks for its confirmation. After a stop, rerun with --from <step>, or follow
OKLab's recovery hint (make recover in the workspace).`

var byohDay0 = map[string][]string{
	"management": {"bootstrap"},
	"workload":   {"bootstrap", "reserve", "enroll", "provision", "register-guard", "protect"},
}

// Absolute, clean and free of characters that Make or a shell would interpret.
var byohPath = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)
var workspaceKind = regexp.MustCompile(`(?m)^kind:[ \t]*(management|workload)[ \t]*$`)

func isByohTopology(args []string) bool {
	for i, a := range args {
		if a == "--topology=byoh" || (a == "--topology" && i+1 < len(args) && args[i+1] == "byoh") {
			return true
		}
	}
	return false
}

type byohStarter func(launch installerrelease.Launch, dir string, stdin io.Reader, stdout, stderr io.Writer) error

func startByohLaunch(launch installerrelease.Launch, dir string, stdin io.Reader, stdout, stderr io.Writer) error {
	cmd := exec.Command(launch.Path, launch.Args...)
	cmd.Env, cmd.Dir, cmd.Stdin, cmd.Stdout, cmd.Stderr = launch.Env, dir, stdin, stdout, stderr
	return cmd.Run()
}

func runByohInit(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	return runByohInitWith(args, stdin, stdout, stderr, startByohLaunch)
}

func runByohUp(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	return runByohUpWith(args, stdin, stdout, stderr, startByohLaunch)
}

type byohFlags struct {
	topology, release, workspace, management, from string
}

func parseByohFlags(name string, args []string, stderr io.Writer, withManagement, withFrom bool) (byohFlags, error) {
	var f byohFlags
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&f.topology, "topology", "", "byoh")
	flags.StringVar(&f.release, "release", "", "installed release digest sha256:<64 hex>")
	flags.StringVar(&f.workspace, "workspace", "", "absolute workspace directory")
	if withManagement {
		flags.StringVar(&f.management, "management", "", "absolute management workspace (workload init)")
	}
	if withFrom {
		flags.StringVar(&f.from, "from", "", "continue the Day-0 sequence at this step")
	}
	if err := flags.Parse(args); err != nil {
		return f, err
	}
	if flags.NArg() != 0 || f.topology != "byoh" || f.release == "" || f.workspace == "" {
		return f, errors.New(byohUsage)
	}
	for _, p := range []string{f.workspace, f.management} {
		if p != "" && (!byohPath.MatchString(p) || filepath.Clean(p) != p) {
			return f, fmt.Errorf("%q must be an absolute, clean path of letters, digits and . _ / -", p)
		}
	}
	return f, nil
}

// prepareByoh verifies the release, refuses an incomplete BYOH runtime and
// returns a launch of the release's make.
func prepareByoh(release string, makeArgs []string) (installerrelease.Launch, error) {
	trust, err := installerTrustRoot()
	if err != nil {
		return installerrelease.Launch{}, err
	}
	cache, err := installerrelease.DefaultCacheRoot()
	if err != nil {
		return installerrelease.Launch{}, err
	}
	platform := runtime.GOOS + "/" + runtime.GOARCH
	launch, err := installerrelease.PrepareLaunch(cache, release, platform, trust, time.Now(), "make", makeArgs, os.Environ())
	if err != nil {
		return launch, err
	}
	data, err := os.ReadFile(filepath.Join(launch.Dir, "ok-runtime.json"))
	if err != nil {
		return launch, err
	}
	var manifest struct {
		Complete bool `json:"complete"`
		Missing  []struct {
			Component  string `json:"component"`
			Dependency string `json:"dependency"`
		} `json:"missing"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return launch, fmt.Errorf("ok-runtime.json: %w", err)
	}
	if !manifest.Complete || len(manifest.Missing) != 0 {
		var missing []string
		for _, m := range manifest.Missing {
			missing = append(missing, m.Component+" ("+m.Dependency+")")
		}
		return launch, fmt.Errorf("release %s is not a complete BYOH runtime; missing: %s", release, strings.Join(missing, "; "))
	}
	return launch, nil
}

func outsideRelease(path, releaseDir string) error {
	rel, err := filepath.Rel(releaseDir, path)
	if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("workspace %s is inside the read-only release", path)
	}
	return nil
}

func runByohInitWith(args []string, stdin io.Reader, stdout, stderr io.Writer, start byohStarter) error {
	f, err := parseByohFlags("ok init", args, stderr, true, false)
	if err != nil {
		return err
	}
	launch, err := prepareByoh(f.release, nil)
	if err != nil {
		return err
	}
	for _, p := range []string{f.workspace, f.management} {
		if p != "" {
			if err := outsideRelease(p, launch.Dir); err != nil {
				return err
			}
		}
	}
	launch.Args = []string{"-C", filepath.Join(launch.Dir, "oklab"), "--no-print-directory", "init", "WORKSPACE=" + f.workspace}
	if f.management != "" {
		launch.Args = append(launch.Args, "MANAGEMENT="+f.management)
	}
	fmt.Fprintf(stdout, "OKLab %s from verified release %s: make init\n", launch.Record.OKLabCommit[:12], f.release)
	if err := start(launch, "", stdin, stdout, stderr); err != nil {
		return fmt.Errorf("make init stopped: %w", err)
	}
	return nil
}

func runByohUpWith(args []string, stdin io.Reader, stdout, stderr io.Writer, start byohStarter) error {
	f, err := parseByohFlags("ok up", args, stderr, false, true)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(filepath.Join(f.workspace, "day0.yaml"))
	if err != nil {
		return fmt.Errorf("%s is not an initialized OKLab workspace (run ok init --topology byoh first): %w", f.workspace, err)
	}
	match := workspaceKind.FindSubmatch(data)
	if match == nil {
		return fmt.Errorf("%s/day0.yaml names no kind: management or kind: workload", f.workspace)
	}
	kind := string(match[1])
	steps := byohDay0[kind]
	if f.from != "" {
		i := indexOf(steps, f.from)
		if i < 0 {
			return fmt.Errorf("--from %q is not a %s Day-0 step (%s)", f.from, kind, strings.Join(steps, ", "))
		}
		steps = steps[i:]
	}
	for _, step := range steps {
		launch, err := prepareByoh(f.release, []string{"--no-print-directory", step})
		if err != nil {
			return err
		}
		if err := outsideRelease(f.workspace, launch.Dir); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "== %s workspace %s: make %s (OKLab %s, release %s)\n", kind, f.workspace, step, launch.Record.OKLabCommit[:12], f.release)
		if err := start(launch, f.workspace, stdin, stdout, stderr); err != nil {
			return fmt.Errorf("make %s stopped: %w\ncontinue with: ok up --topology byoh --release %s --workspace %s --from %s",
				step, err, f.release, f.workspace, step)
		}
	}
	fmt.Fprintf(stdout, "%s Day-0 sequence finished in %s\n", kind, f.workspace)
	return nil
}

func indexOf(values []string, value string) int {
	for i, v := range values {
		if v == value {
			return i
		}
	}
	return -1
}
