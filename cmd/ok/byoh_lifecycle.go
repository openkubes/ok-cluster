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

	"github.com/openkubes/ok-cluster/internal/cliux"
	"github.com/openkubes/ok-cluster/internal/installerrelease"
)

// BYOH lifecycle through the Universal Installer (docs/byoh-runtime-packaging.md).
// The CLI selects, sequences and reports; OKLab's Make targets do every check,
// plan and typed confirmation. Each step re-verifies the release and starts
// OKLab only through installerrelease.PrepareLaunch. Output follows the
// OpenKubes CLI Experience (internal/cliux).

const byohUsage = `usage (all with --topology byoh --release sha256:<digest> --workspace /abs/<workspace> [--verbose] [--json]):
  ok init      [--management /abs/mgmt]     prepare a workspace from the verified release (make init)
  ok up        [--from <step>]               Day-0 sequence of the workspace
  ok status                                  read-only status (make status / make lifecycle-status)
  ok recover                                 continue the recorded interrupted step (make recover)
  ok down                                    remove the workspace's installation (make destroy)
 management workspace:
  ok hosts plan | ok hosts prepare           verify declared hosts / confirm reboots and draft inventories
  ok commission                              once: reservation authority and lifecycle slot
  ok authorize --workload /abs/workload      seal the administrator binding of one workload
 workload workspace:
  ok kubeconfig                              verify workload TLS and export a private kubeconfig
  ok verify (alias ok network-check)         confirm temporary fixtures, verify workload networking
  ok scale-out | ok reset | ok upgrade       OKLab scale-out, native reset with hard clean, upgrade

Day-0 sequence: management: bootstrap; workload: bootstrap, reserve, enroll,
provision, register-guard, protect. Every command runs OKLab's own target in the
workspace; OKLab shows each plan and asks for its confirmation. The workload
destroy retires its enrollments and releases its reservations; management and
infrastructure stay. The complete technical log is kept under
$XDG_STATE_HOME/ok/logs.`

var byohDay0 = map[string][]string{
	"management": {"bootstrap"},
	"workload":   {"bootstrap", "reserve", "enroll", "provision", "register-guard", "protect"},
}

// byohActions maps each single-target command to OKLab's documented operator
// target per workspace kind ("" = not a command of that workspace kind).
var byohActions = map[string]struct{ management, workload string }{
	"status":        {"status", "lifecycle-status"},
	"recover":       {"recover", "recover"},
	"down":          {"destroy", "destroy"},
	"hosts-plan":    {"hosts-plan", ""},
	"hosts-prepare": {"hosts-prepare", ""},
	"commission":    {"commission", ""},
	"authorize":     {"authorize", ""},
	"kubeconfig":    {"", "kubeconfig"},
	"verify":        {"", "network-check"}, // verify workload networking (OKLab network-check)
	"network-check": {"", "network-check"},
	"scale-out":     {"", "scale-out"},
	"reset":         {"", "reset"},
	"upgrade":       {"", "upgrade"},
}

// byohCommand returns the action of a BYOH command line ("hosts plan" is
// "hosts-plan") and the remaining arguments, or false.
func byohCommand(args []string) (string, []string, bool) {
	if len(args) >= 2 && args[0] == "hosts" && (args[1] == "plan" || args[1] == "prepare") {
		return "hosts-" + args[1], args[2:], true
	}
	if len(args) >= 1 {
		if _, ok := byohActions[args[0]]; ok {
			return args[0], args[1:], true
		}
	}
	return "", nil, false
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

// reportedError is a failure that the renderer already showed; main keeps the
// existing exit status without printing it again.
type reportedError struct{ err error }

func (e reportedError) Error() string { return e.err.Error() }
func (e reportedError) Unwrap() error { return e.err }

type byohStarter func(launch installerrelease.Launch, dir string, stdin io.Reader, stdout, stderr io.Writer) error

func startByohLaunch(launch installerrelease.Launch, dir string, stdin io.Reader, stdout, stderr io.Writer) error {
	cmd := exec.Command(launch.Path, launch.Args...)
	cmd.Env, cmd.Dir, cmd.Stdin, cmd.Stdout, cmd.Stderr = launch.Env, dir, stdin, stdout, stderr
	return cmd.Run()
}

type byohFlags struct {
	topology, release, workspace, management, from, workload string
	verbose, json                                            bool
}

func parseByohFlags(name string, args []string, stderr io.Writer, withManagement, withFrom bool, withWorkload ...bool) (byohFlags, error) {
	var f byohFlags
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&f.topology, "topology", "", "byoh")
	flags.StringVar(&f.release, "release", "", "installed release digest sha256:<64 hex>")
	flags.StringVar(&f.workspace, "workspace", "", "absolute workspace directory")
	flags.BoolVar(&f.verbose, "verbose", false, "complete technical output and diagnostics")
	flags.BoolVar(&f.json, "json", false, "machine-readable lifecycle events (ok-cli-event/v1)")
	if withManagement {
		flags.StringVar(&f.management, "management", "", "absolute management workspace (workload init)")
	}
	if withFrom {
		flags.StringVar(&f.from, "from", "", "continue the Day-0 sequence at this step")
	}
	if len(withWorkload) > 0 && withWorkload[0] {
		flags.StringVar(&f.workload, "workload", "", "absolute workload workspace to authorize")
	}
	if err := flags.Parse(args); err != nil {
		return f, err
	}
	if flags.NArg() != 0 || f.topology != "byoh" || f.release == "" || f.workspace == "" {
		return f, errors.New(byohUsage)
	}
	for _, p := range []string{f.workspace, f.management, f.workload} {
		if p != "" && (!byohPath.MatchString(p) || filepath.Clean(p) != p) {
			return f, fmt.Errorf("%q must be an absolute, clean path of letters, digits and . _ / -", p)
		}
	}
	return f, nil
}

// byohRun is one command run: its renderer and technical log.
type byohRun struct {
	ui      *cliux.Renderer
	log     *cliux.Log
	start   byohStarter
	stdin   io.Reader
	stdout  io.Writer
	stderr  io.Writer
	release string
}

func newByohRun(command string, f byohFlags, start byohStarter, stdin io.Reader, stdout, stderr io.Writer) (*byohRun, error) {
	mode := cliux.DetectMode(cliux.Options{JSON: f.json, Verbose: f.verbose}, os.Getenv, stdout)
	dir, err := cliux.LogDir(os.Getenv)
	if err != nil {
		return nil, err
	}
	log, err := cliux.OpenLog(dir, command, time.Now())
	if err != nil {
		return nil, fmt.Errorf("cannot create the technical log in %s: %w", dir, err)
	}
	log.Note("%s release=%s workspace=%s", command, f.release, f.workspace)
	return &byohRun{ui: cliux.New(command, mode, f.verbose, stdout), log: log, start: start,
		stdin: stdin, stdout: stdout, stderr: stderr, release: f.release}, nil
}

func (r *byohRun) close() { r.ui.Close(); r.log.Close() }

// stop reports a gate or input refusal before anything was started.
func (r *byohRun) stop(err error) error {
	r.log.Note("STOP: %v", err)
	r.ui.Emit(cliux.Event{Status: cliux.Stop, Message: err.Error(), Log: r.log.Path})
	return reportedError{err}
}

// prepare verifies the release (spinner in a terminal), refuses an incomplete
// BYOH runtime and returns a launch of the release's make.
func (r *byohRun) prepare(makeArgs []string) (installerrelease.Launch, error) {
	activity := r.ui.Start("verify", "Verifying release "+r.release, false)
	launch, err := prepareByoh(r.release, makeArgs)
	if err != nil {
		r.log.Note("verification refused: %v", err)
		activity.Stopped(err.Error(), r.log.Path, nil)
		return launch, reportedError{err}
	}
	fields := map[string]string{"release": launch.Record.IndexDigest, "tree": "sha256:" + launch.Record.TreeSHA256,
		"oklab": launch.Record.OKLabCommit, "version": launch.Record.Version, "directory": launch.Dir}
	r.log.Note("verified release %v", fields)
	activity.Done("Release verified (OKLab "+launch.Record.OKLabCommit[:12]+")", fields)
	return launch, nil
}

// step runs one OKLab target. OKLab writes its plan and typed confirmation to
// the terminal; everything also goes to the technical log. Success is reported
// only after the target exited successfully.
func (r *byohRun) step(launch installerrelease.Launch, dir, name, label string) error {
	r.log.Note("start %s: %s %s (dir %q)", name, launch.Path, strings.Join(launch.Args, " "), dir)
	activity := r.ui.Start(name, label, true)
	var gate cliux.Gate
	out, errOut := cliux.Outputs(r.ui, r.log, &gate, r.stdout, r.stderr)
	err := r.start(launch, dir, r.stdin, out, errOut)
	if err == nil {
		r.log.Note("%s succeeded", name)
		activity.Done(label+" completed", nil)
		return nil
	}
	r.log.Note("%s ended: %v", name, err)
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == -1 { // ended by a signal (Ctrl-C, SIGTERM)
		activity.Stopped(label+" was interrupted; nothing further was started", r.log.Path, nil)
	} else if reason := gate.Stopped(); reason != "" {
		activity.Stopped(label+" stopped: "+reason, r.log.Path, nil)
	} else {
		activity.Failed(fmt.Sprintf("%s failed (%v)", label, err), r.log.Path, nil)
	}
	return reportedError{fmt.Errorf("%s: %w", label, err)}
}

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

func readWorkspaceKind(workspace string) (string, error) {
	data, err := os.ReadFile(filepath.Join(workspace, "day0.yaml"))
	if err != nil {
		return "", fmt.Errorf("%s is not an initialized OKLab workspace (run ok init --topology byoh first)", workspace)
	}
	match := workspaceKind.FindSubmatch(data)
	if match == nil {
		return "", fmt.Errorf("%s/day0.yaml names no kind: management or kind: workload", workspace)
	}
	return string(match[1]), nil
}

func runByohInit(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	return runByohInitWith(args, stdin, stdout, stderr, startByohLaunch)
}

func runByohUp(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	return runByohUpWith(args, stdin, stdout, stderr, startByohLaunch)
}

func runByohSingle(command string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	return runByohSingleWith(command, args, stdin, stdout, stderr, startByohLaunch)
}

func runByohInitWith(args []string, stdin io.Reader, stdout, stderr io.Writer, start byohStarter) error {
	f, err := parseByohFlags("ok init", args, stderr, true, false)
	if err != nil {
		return err
	}
	run, err := newByohRun("ok init", f, start, stdin, stdout, stderr)
	if err != nil {
		return err
	}
	defer run.close()
	launch, err := run.prepare(nil)
	if err != nil {
		return err
	}
	for _, p := range []string{f.workspace, f.management} {
		if p != "" {
			if err := outsideRelease(p, launch.Dir); err != nil {
				return run.stop(err)
			}
		}
	}
	launch.Args = []string{"-C", filepath.Join(launch.Dir, "oklab"), "--no-print-directory", "init", "WORKSPACE=" + f.workspace}
	if f.management != "" {
		launch.Args = append(launch.Args, "MANAGEMENT="+f.management)
	}
	if err := run.step(launch, "", "init", "Workspace "+f.workspace); err != nil {
		return err
	}
	run.ui.Info("Next: ok up --topology byoh --release "+f.release+" --workspace "+f.workspace, nil)
	return nil
}

func runByohUpWith(args []string, stdin io.Reader, stdout, stderr io.Writer, start byohStarter) error {
	f, err := parseByohFlags("ok up", args, stderr, false, true)
	if err != nil {
		return err
	}
	run, err := newByohRun("ok up", f, start, stdin, stdout, stderr)
	if err != nil {
		return err
	}
	defer run.close()
	kind, err := readWorkspaceKind(f.workspace)
	if err != nil {
		return run.stop(err)
	}
	steps := byohDay0[kind]
	if f.from != "" {
		i := indexOf(steps, f.from)
		if i < 0 {
			return run.stop(fmt.Errorf("--from %q is not a %s Day-0 step (%s)", f.from, kind, strings.Join(steps, ", ")))
		}
		steps = steps[i:]
	}
	for _, step := range steps {
		launch, err := run.prepare([]string{"--no-print-directory", step})
		if err != nil {
			return err
		}
		if err := outsideRelease(f.workspace, launch.Dir); err != nil {
			return run.stop(err)
		}
		if err := run.step(launch, f.workspace, step, "make "+step); err != nil {
			run.ui.Info("Continue with: ok up --topology byoh --release "+f.release+" --workspace "+f.workspace+" --from "+step, nil)
			return err
		}
	}
	run.ui.Emit(cliux.Event{Status: cliux.OK, Message: kind + " Day-0 sequence completed in " + f.workspace})
	return nil
}

func runByohSingleWith(command string, args []string, stdin io.Reader, stdout, stderr io.Writer, start byohStarter) error {
	action, ok := byohActions[command]
	if !ok {
		return fmt.Errorf("unknown BYOH command %q", command)
	}
	name := "ok " + strings.Replace(command, "hosts-", "hosts ", 1)
	f, err := parseByohFlags(name, args, stderr, false, false, command == "authorize")
	if err != nil {
		return err
	}
	if command == "authorize" && f.workload == "" {
		return errors.New("ok authorize requires --workload /abs/workload\n" + byohUsage)
	}
	run, err := newByohRun(name, f, start, stdin, stdout, stderr)
	if err != nil {
		return err
	}
	defer run.close()
	kind, err := readWorkspaceKind(f.workspace)
	if err != nil {
		return run.stop(err)
	}
	target := action.management
	if kind == "workload" {
		target = action.workload
	}
	if target == "" {
		return run.stop(fmt.Errorf("%s is not a command of a %s workspace", name, kind))
	}
	makeArgs := []string{"--no-print-directory", target}
	if command == "authorize" {
		makeArgs = append(makeArgs, "WORKLOAD="+f.workload)
	}
	launch, err := run.prepare(makeArgs)
	if err != nil {
		return err
	}
	for _, p := range []string{f.workspace, f.workload} {
		if p != "" {
			if err := outsideRelease(p, launch.Dir); err != nil {
				return run.stop(err)
			}
		}
	}
	return run.step(launch, f.workspace, target, "make "+target)
}

func indexOf(values []string, value string) int {
	for i, v := range values {
		if v == value {
			return i
		}
	}
	return -1
}
