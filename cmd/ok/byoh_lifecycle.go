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
	"sync"
	"time"

	"github.com/openkubes/ok-cluster/internal/cliux"
	"github.com/openkubes/ok-cluster/internal/installerrelease"
	"github.com/openkubes/ok-cluster/internal/lifecycle"
)

// BYOH lifecycle through the Universal Installer (docs/byoh-runtime-packaging.md).
// The CLI selects, sequences and reports; OKLab's Make targets do every check,
// plan and typed confirmation. Each step re-verifies the release and starts
// OKLab only through installerrelease.PrepareLaunch. Output follows the
// OpenKubes CLI Experience (internal/cliux).

const byohUsage = `usage: ok <command> [--workspace /abs/<workspace>] [--release sha256:<digest>] [--topology byoh] [--verbose|--debug] [--json]
  ok init                                    interactive workspace wizard (terminal)
  ok init      --release sha256:<digest> --workspace /abs/ws [--management /abs/mgmt]
                                             non-interactive: prepare a workspace (make init)
  ok up                                      Day-0 sequence of the workspace
  ok status                                  read-only status (make status / make lifecycle-status)
  ok recover                                 continue the recorded interrupted step (make recover)
  ok down                                    remove the workspace's installation (make destroy)
 management workspace:
  ok hosts plan | ok hosts prepare           verify declared hosts / confirm reboots and draft inventories
  ok commission                              initialize or append the reservation authority
  ok authorize --workload /abs/workload      seal the administrator binding of one workload
 workload workspace:
  ok kubeconfig                              verify workload TLS and export a private kubeconfig
  ok verify (alias ok network-check)         confirm temporary fixtures, verify workload networking
  ok scale-out | ok reset                     OKLab scale-out and native reset with hard clean
  ok upgrade check | run --cluster <name> --kubernetes-version vX.Y.Z
  ok upgrade status | verify --cluster <name>
  ok pivot-plan                             inspect a self-pivot without changing either cluster
 management workspace (v1.1.0):
  ok release-transition --from sha256:<original> --to sha256:<target>
                                             move the workspace to another signed release (one bound plan, one ok)
  ok release-transition --cluster <name> --from sha256:<original> --to sha256:<target>
                                             move a guided installation (management + its workload) together

Development lab only: add --dev /abs/runtime --release sha256:<tree-digest>
to every lifecycle command. A system-administered isolated lab session is required.
Use ok up --from sha256:<original-dev-tree> with a compatible fixed runtime
to continue the original active workload provisioning claim.
For a signed pre-apply provisioning continuation, use ok up --workspace /abs/workload
--from sha256:<original> --release sha256:<compatible-target> and review the plan.

The workspace defaults to the current directory. Release, topology and
workspace kind are taken from the initialized workspace and confirmed by the
engine (make workspace-info); an explicit --release or --topology that differs
stops before anything runs. Day-0 sequence: management: bootstrap; workload:
bootstrap, reserve, enroll, provision, register-guard, protect. The engine shows
every plan; only the operator's own input at the terminal can authorize it.
Output: milestones by default, --verbose adds INFO, --debug adds DEBUG and log
excerpts, --json writes NDJSON events only. Run evidence is kept under
$XDG_STATE_HOME/ok/runs, the complete technical log under $XDG_STATE_HOME/ok/logs.`

var byohDay0 = map[string][]string{
	"management": {"bootstrap"},
	"workload":   {"bootstrap", "reserve", "enroll", "provision", "register-guard", "protect"},
}

// byohActions maps each single-target command to OKLab's documented operator
// target per workspace kind ("" = not a command of that workspace kind).
var byohActions = map[string]struct{ management, workload string }{
	"status":         {"status", "lifecycle-status"},
	"recover":        {"recover", "recover"},
	"down":           {"destroy", "destroy"},
	"hosts-plan":     {"hosts-plan", ""},
	"hosts-prepare":  {"hosts-prepare", ""},
	"commission":     {"commission", ""},
	"authorize":      {"authorize", ""},
	"kubeconfig":     {"", "kubeconfig"},
	"verify":         {"", "network-check"}, // verify workload networking (OKLab network-check)
	"network-check":  {"", "network-check"},
	"scale-out":      {"", "scale-out"},
	"reset":          {"", "reset"},
	"upgrade":        {"", "upgrade"},
	"upgrade check":  {"", "upgrade-check"},
	"upgrade run":    {"", "upgrade-run"},
	"upgrade status": {"", "upgrade-status"},
	"upgrade verify": {"", "upgrade-verify"},
	"pivot-plan":     {"", "pivot-plan"},

	// AF-1: close a run before any version change; the engine's abandon gate decides.
	"upgrade abandon": {"", "upgrade-abandon"},
}

// byohCommand returns the action of a BYOH command line ("hosts plan" is
// "hosts-plan") and the remaining arguments, or false.
func byohCommand(args []string) (string, []string, bool) {
	if len(args) >= 2 && args[0] == "upgrade" {
		command := args[0] + " " + args[1]
		if _, ok := byohActions[command]; ok {
			return command, args[2:], true
		}
	}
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
var upgradeVersion = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)

const directUpgradeMarker = "oklab/lib/upgrade_runtime_tools.py"
const singleApprovalMarker = "oklab/lib/upgrade_run_approval.py"
const abandonApprovalMarker = "oklab/lib/upgrade_abandon_approval.py"
const cliApprovalModeEnv = "OKC_CLI_APPROVAL_MODE"

func acceptsLifecycleYes(action string) bool {
	return action == "up" || action == "down" || action == "upgrade" || action == "upgrade run"
}

func acceptsUpgradeVersion(action string) bool {
	return action == "upgrade" || action == "upgrade check" || action == "upgrade run"
}

func upgradeTargetArgs(version string) []string {
	if version == "" {
		return nil
	}
	return []string{"UPGRADE_TARGET_VERSION=" + version}
}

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
	topology, release, workspace, management, workload, dev, from string
	kubernetesVersion                                             string
	verbose, debug, json, yes                                     bool
}

func parseByohFlags(name string, args []string, stderr io.Writer, withManagement bool, withWorkload ...bool) (byohFlags, error) {
	var f byohFlags
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&f.topology, "topology", "", "byoh")
	flags.StringVar(&f.dev, "dev", "", "unsigned runtime directory in the isolated lab session")
	flags.StringVar(&f.release, "release", "", "installed release digest sha256:<64 hex>")
	flags.StringVar(&f.workspace, "workspace", "", "absolute workspace directory")
	if name == "ok up" {
		flags.StringVar(&f.from, "from", "", "original runtime digest of an active provisioning claim")
	}
	if acceptsUpgradeVersion(strings.TrimPrefix(name, "ok ")) {
		flags.StringVar(&f.kubernetesVersion, "kubernetes-version", "", "approved Kubernetes target version (vX.Y.Z)")
	}
	if acceptsLifecycleYes(strings.TrimPrefix(name, "ok ")) {
		flags.BoolVar(&f.yes, "yes", false, "authorize the verified lifecycle plan without a terminal prompt")
	}
	flags.BoolVar(&f.verbose, "verbose", false, "add INFO events and technical details")
	flags.BoolVar(&f.debug, "debug", false, "add DEBUG events and technical log excerpts")
	flags.BoolVar(&f.json, "json", false, "NDJSON events only on stdout (ok-lifecycle/v1 and ok-cli-event/v1)")
	if withManagement {
		flags.StringVar(&f.management, "management", "", "absolute management workspace (workload init)")
	}
	if len(withWorkload) > 0 && withWorkload[0] {
		flags.StringVar(&f.workload, "workload", "", "absolute workload workspace to authorize")
	}
	if err := flags.Parse(args); err != nil {
		return f, err
	}
	if hasFlag(args, "--kubernetes-version") && !upgradeVersion.MatchString(f.kubernetesVersion) {
		return f, errors.New("--kubernetes-version must be vX.Y.Z")
	}
	if flags.NArg() != 0 || (f.topology != "" && f.topology != "byoh") {
		return f, errors.New(byohUsage)
	}
	if f.release != "" && !releaseDigest.MatchString(f.release) {
		return f, fmt.Errorf("--release must be sha256:<64 hex>")
	}
	if f.workspace == "" {
		cwd, err := os.Getwd()
		if err != nil {
			return f, err
		}
		f.workspace = cwd
	}
	if hasFlag(args, "--dev") && (f.dev == "" || f.release == "") {
		return f, fmt.Errorf("--dev requires an absolute runtime and its SHA-256 tree digest in --release")
	}
	if hasFlag(args, "--from") {
		if !releaseDigest.MatchString(f.from) || !releaseDigest.MatchString(f.release) || f.from == f.release {
			return f, errors.New("--from requires distinct original and target runtime digests")
		}
		if f.dev == "" && (!hasFlag(args, "--workspace") || f.yes) {
			return f, errors.New("signed provisioning continuation requires an explicit --workspace and interactive approval")
		}
	}
	for _, p := range []string{f.workspace, f.management, f.workload, f.dev} {
		if p != "" && (!byohPath.MatchString(p) || filepath.Clean(p) != p) {
			return f, fmt.Errorf("%q must be an absolute, clean path of letters, digits and . _ / -", p)
		}
	}
	return f, nil
}

// byohRun is one command run: its renderer, technical log and lifecycle runs.
type byohRun struct {
	command  string
	ui       *cliux.Renderer
	log      *cliux.Log
	start    byohStarter
	stdin    io.Reader
	stdout   io.Writer
	stderr   io.Writer
	release  string
	dev      string
	guided   *guidedApproval
	prompted bool
	yes      bool
	runs     []string // ok-lifecycle/v1 run IDs of this command, in order
}

func newByohRun(command string, f byohFlags, start byohStarter, stdin io.Reader, stdout, stderr io.Writer) (*byohRun, error) {
	if f.dev != "" {
		switch command {
		case "ok init", "ok up", "ok down", "ok recover", "ok status", "ok commission", "ok authorize",
			"ok hosts plan", "ok hosts prepare", "ok kubeconfig", "ok verify", "ok network-check", "ok pivot-plan",
			"ok upgrade check", "ok upgrade run", "ok upgrade verify", "ok cluster add":
		default:
			return nil, fmt.Errorf("%s is outside the functional development lifecycle", command)
		}
		workspaces := []string{f.workspace}
		for _, path := range []string{f.management, f.workload} {
			if path != "" {
				workspaces = append(workspaces, path)
			}
		}
		if _, err := installerrelease.DevelopmentSession(f.dev, workspaces...); err != nil {
			return nil, err
		}
	}
	mode := cliux.DetectMode(cliux.Options{JSON: f.json, Verbose: f.verbose || f.debug}, os.Getenv, stdout)
	dir, err := cliux.LogDir(os.Getenv)
	if err != nil {
		return nil, err
	}
	log, err := cliux.OpenLog(dir, command, time.Now())
	if err != nil {
		return nil, fmt.Errorf("cannot create the technical log in %s: %w", dir, err)
	}
	log.Note("%s release=%s workspace=%s", command, f.release, f.workspace)
	ui := cliux.New(command, mode, f.verbose || f.debug, stdout)
	ui.SetDebug(f.debug)
	return &byohRun{command: command, ui: ui, log: log, start: start,
		stdin: stdin, stdout: stdout, stderr: stderr, release: f.release, dev: f.dev, yes: f.yes}, nil
}

func (r *byohRun) close() {
	if len(r.runs) > 0 {
		r.log.Note("lifecycle runs: %s", strings.Join(r.runs, " "))
	}
	r.ui.Close()
	r.log.Close()
}

// stop reports a gate or input refusal before anything was started.
func (r *byohRun) stop(err error) error {
	r.log.Note("STOP: %v", err)
	r.ui.Emit(cliux.Event{Status: cliux.Stop, Message: err.Error(), Log: r.log.Path})
	return reportedError{err}
}

// prepare verifies the release (spinner in a terminal), refuses an incomplete
// BYOH runtime and returns a launch of the release's make.
func (r *byohRun) prepare(makeArgs []string) (installerrelease.Launch, error) {
	if r.dev != "" {
		launch, err := installerrelease.PrepareDevelopmentLaunch(r.dev, r.release, runtime.GOOS+"/"+runtime.GOARCH, makeArgs, os.Environ())
		if err != nil {
			return launch, r.stop(err)
		}
		if !lifecycle.ImplementsV1(launch.Dir) {
			return launch, r.stop(errors.New("development runtime requires the structured lifecycle protocol"))
		}
		r.log.Note("verified development build %s, OKLab %s", r.release, launch.Record.OKLabCommit)
		return launch, nil
	}
	activity := r.ui.Start("verify", "Verifying release "+r.release, false)
	launch, err := prepareByoh(r.release, makeArgs)
	if err != nil {
		r.log.Note("verification refused: %v", err)
		activity.Stopped(err.Error(), r.log.Path, nil)
		return launch, reportedError{err}
	}
	if r.yes && !implementsSingleApproval(launch.Dir) {
		err := errors.New("this signed runtime does not support verified non-interactive lifecycle approval")
		activity.Stopped(err.Error(), r.log.Path, nil)
		return launch, reportedError{err}
	}
	direct := strings.HasPrefix(r.command, "ok upgrade ")
	for _, arg := range makeArgs {
		direct = direct || strings.HasPrefix(arg, "UPGRADE_TARGET_VERSION=")
	}
	if direct {
		info, err := os.Lstat(filepath.Join(launch.Dir, directUpgradeMarker))
		if err != nil || !info.Mode().IsRegular() {
			err := errors.New("the bound signed runtime lacks the public direct upgrade workflow")
			activity.Stopped(err.Error(), r.log.Path, nil)
			return launch, reportedError{err}
		}
	}
	if r.command == "ok upgrade abandon" {
		info, err := os.Lstat(filepath.Join(launch.Dir, abandonApprovalMarker))
		if err != nil || !info.Mode().IsRegular() {
			err := errors.New("the bound signed runtime lacks guided upgrade abandonment")
			activity.Stopped(err.Error(), r.log.Path, nil)
			return launch, reportedError{err}
		}
	}
	fields := map[string]string{"release": launch.Record.IndexDigest, "tree": "sha256:" + launch.Record.TreeSHA256,
		"oklab": launch.Record.OKLabCommit, "version": launch.Record.Version, "directory": launch.Dir}
	r.log.Note("verified release %v", fields)
	activity.Done("Release verified (OKLab "+launch.Record.OKLabCommit[:12]+")", fields)
	return launch, nil
}

// step runs one OKLab target of a verified launch. A release that implements
// ok-lifecycle/v1 is observed through its event stream; an older verified
// release keeps its legacy terminal output. The result is nil for legacy.
func (r *byohRun) step(launch installerrelease.Launch, dir, name, label string) (*lifecycle.Result, error) {
	if lifecycle.ImplementsV1(launch.Dir) {
		return r.engine(launch, dir, name, label, false)
	}
	return nil, r.legacyStep(launch, dir, name, label)
}

// legacyStep: OKLab writes its plan and typed confirmation to the terminal;
// everything also goes to the technical log. Success is reported only after
// the target exited successfully.
func (r *byohRun) legacyStep(launch installerrelease.Launch, dir, name, label string) error {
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

// openTerminal opens the controlling terminal for operator input. Tests
// replace it.
var openTerminal = func() (io.ReadWriteCloser, error) { return os.OpenFile("/dev/tty", os.O_RDWR, 0) }

// readTerminal shows prompt on the controlling terminal and returns the
// operator's line exactly as typed, including its newline. It reads byte by
// byte so that nothing beyond this answer is consumed.
func readTerminal(prompt string) (string, error) { return readTerminalWith(openTerminal, prompt) }

func readTerminalWith(open func() (io.ReadWriteCloser, error), prompt string) (string, error) {
	tty, err := open()
	if err != nil {
		return "", err
	}
	defer tty.Close()
	if _, err := io.WriteString(tty, prompt); err != nil {
		return "", err
	}
	var line []byte
	b := make([]byte, 1)
	for len(line) < 4096 {
		n, err := tty.Read(b)
		if n == 1 {
			line = append(line, b[0])
			if b[0] == '\n' {
				return string(line), nil
			}
		}
		if err != nil {
			if len(line) == 0 {
				return "", err
			}
			return string(line), nil
		}
	}
	return string(line), nil
}

// engine runs one ok-lifecycle/v1 engine invocation in its own private run
// directory. Engine stdout and stderr go to the technical log only; the
// operator sees rendered events. The operator's own terminal input is relayed
// to the engine at AUTHORIZATION_REQUIRED; the CLI never answers for them.
// quiet runs (workspace-info) show nothing unless they fail.
func (r *byohRun) engine(launch installerrelease.Launch, dir, name, label string, quiet bool) (*lifecycle.Result, error) {
	run, err := lifecycle.CreateRun(os.Getenv, lifecycle.NewRunID(r.command+" "+name, time.Now()))
	if err != nil {
		return nil, r.stop(err)
	}
	r.runs = append(r.runs, run.ID)
	env := launch.Env[:0:0]
	for _, kv := range launch.Env {
		if !strings.HasPrefix(kv, lifecycle.EnvRunID+"=") && !strings.HasPrefix(kv, lifecycle.EnvRunDir+"=") &&
			!strings.HasPrefix(kv, cliApprovalModeEnv+"=") {
			env = append(env, kv)
		}
	}
	single := implementsSingleApproval(launch.Dir)
	if single && r.yes && r.dev == "" {
		env = append(env, cliApprovalModeEnv+"=explicit-cli")
	}
	launch.Env = append(env, run.Env()...)
	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		return nil, r.stop(err)
	}
	defer stdinR.Close()
	r.log.Note("start %s run %s: %s %s (dir %q)", name, run.ID, launch.Path, strings.Join(launch.Args, " "), dir)
	h := &eventView{r: r, name: name, workspace: filepath.Base(dir), label: label, quiet: quiet, stdin: stdinW, started: time.Now(),
		single: single, runtime: launchRuntime(launch.Env)}
	defer h.closeStdin()
	if !quiet {
		r.ui.Spin(name, label)
	}
	stream := lifecycle.NewStream(run)
	stream.ViaMake = filepath.Base(launch.Path) == "make"
	done, polled := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(polled)
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			stream.Poll(h.handle)
			select {
			case <-done:
				return
			case <-ticker.C:
			}
		}
	}()
	procErr := r.start(launch, dir, stdinR, r.log, r.log)
	close(done)
	<-polled
	v := stream.Finish(procErr, h.handle)
	h.closeStdin()
	if h.abandonPrompt() {
		if !r.ui.JSON() {
			r.ui.Text("") // the engine ended while its question was open: end the prompt line (W-1)
		}
		if v.Success { // an unanswered question cannot belong to a successful operation
			v = lifecycle.Verdict{Outcome: lifecycle.OutcomeFailed, Reason: "the engine ended while its authorization question was open", Result: v.Result}
		}
	}
	r.log.Note("%s run %s: success=%t outcome=%s reason=%q process=%v", name, run.ID, v.Success, v.Outcome, v.Reason, procErr)
	elapsed := time.Since(h.started)
	if v.Elapsed > 0 {
		elapsed = v.Elapsed
	}
	if v.Success {
		if !quiet {
			msg := label + " completed"
			if v.Message != "" {
				msg = label + ": " + v.Message
			}
			r.ui.Emit(cliux.Event{Status: cliux.OK, Step: name, Message: msg + suffix("", elapsed),
				Fields: map[string]string{"run": run.ID, "evidence": run.ResultPath(), "target": "make " + name}})
			if k := v.Result.Kubeconfig; k != nil && filepath.IsAbs(k.Path) {
				r.ui.Info("Kubeconfig: "+k.Path, nil)
				r.ui.Text("  export KUBECONFIG=" + shellQuote(k.Path))
			}
			if v.Result.Next != "" {
				r.ui.Info("Next: "+v.Result.Next, nil)
			}
		}
		return v.Result, nil
	}
	status, what := cliux.Fail, "failed"
	switch v.Outcome {
	case lifecycle.OutcomeStopped:
		status, what = cliux.Stop, "stopped"
	case lifecycle.OutcomeInterrupt:
		status, what = cliux.Stop, "was interrupted; nothing further was started"
	}
	msg := label + " " + what
	if v.Reason != "" && v.Reason != "interrupted" {
		msg += ": " + v.Reason
	}
	if v.Result != nil && v.Result.Reason != "" && v.Result.Reason != v.Reason {
		msg += "\n       reason: " + v.Result.Reason
	}
	if v.Result != nil && v.Result.Next != "" {
		msg += "\n       next: " + v.Result.Next
	}
	msg += "\n       run: " + run.Dir
	if _, err := os.Lstat(run.ResultPath()); err == nil {
		msg += "\n       evidence: " + run.ResultPath()
	}
	r.ui.Emit(cliux.Event{Status: status, Step: name, Message: msg, Log: r.log.Path})
	if r.ui.Debug() && !r.ui.JSON() {
		lines := []string{"       technical log excerpt:"}
		for _, l := range r.log.Tail(20) {
			lines = append(lines, "       | "+l)
		}
		r.ui.Text(lines...)
	}
	return v.Result, reportedError{fmt.Errorf("%s %s", label, what)}
}

// eventView renders the events of one engine invocation and relays the
// operator's authorization input.
type eventView struct {
	r         *byohRun
	name      string
	workspace string
	label     string
	quiet     bool
	single    bool
	runtime   lifecycle.Runtime
	started   time.Time

	mu           sync.Mutex
	stdin        *os.File
	prompting    bool
	steps        []string // the authorized sub-steps of the last plan (CR-1 progress)
	plan         lifecycle.Event
	upgradePhase string
}

func implementsSingleApproval(dir string) bool {
	marker, err := os.Lstat(filepath.Join(dir, singleApprovalMarker))
	return err == nil && marker.Mode().IsRegular()
}

func (h *eventView) matchesExplicitPlan(request lifecycle.Event) bool {
	plan, err := lifecycle.PlanOf(h.plan)
	if err != nil || h.plan.RunID != request.RunID || !releaseDigest.MatchString(plan.PlanID) ||
		request.PlanID != plan.PlanID || plan.Runtime != h.runtime || plan.Runtime.IndexDigest != h.r.release ||
		!releaseDigest.MatchString(plan.Runtime.TreeDigest) || plan.Runtime.EngineCommit == "" ||
		plan.Topology != "byoh" || plan.Operation != h.name || plan.Workspace != request.Workspace ||
		plan.Workspace != h.workspace {
		return false
	}
	expiry, err := time.Parse(time.RFC3339, plan.ExpiresAt)
	if err != nil || !expiry.After(time.Now()) {
		return false
	}
	switch h.name {
	case "bootstrap":
		return plan.WorkspaceKind == "management" && plan.Target == "management" && plan.Role == "management-administrator"
	case "up", "upgrade-run":
		return plan.WorkspaceKind == "workload" && plan.Target == plan.Workspace && plan.Role == "workload-operator"
	case "destroy":
		return (plan.WorkspaceKind == "management" && plan.Target == "management" && plan.Role == "management-administrator") ||
			(plan.WorkspaceKind == "workload" && plan.Target == plan.Workspace && plan.Role == "workload-operator")
	}
	return false
}

func (h *eventView) relayApproval() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.stdin != nil {
		if _, err := h.stdin.WriteString("ok\n"); err != nil {
			h.r.log.Note("could not relay the scoped approval: %v", err)
			h.closeStdinLocked()
		}
	}
}

// progress is "[i/n] " for an authorized sub-step of the current plan.
func (h *eventView) progress(step string) string {
	for i, s := range h.steps {
		if s == step {
			return fmt.Sprintf("[%d/%d] ", i+1, len(h.steps))
		}
	}
	return ""
}

// Group the native gate and host events under their numbered plan phase.
func (h *eventView) progressPrefix(e lifecycle.Event) string {
	if h.name == "upgrade-run" && e.Code == "WORKLOAD_UPGRADE_PROGRESS" &&
		(e.Step == "start" || e.Step == "host") {
		var details struct {
			Phase string `json:"upgrade_phase"`
		}
		if json.Unmarshal(e.Details, &details) == nil {
			title := ""
			switch details.Phase {
			case "upgrade-control-plane":
				title = "Upgrade control planes"
			case "upgrade-workers":
				title = "Upgrade workers"
			}
			if prefix := h.progress(details.Phase); title != "" && prefix != "" {
				if h.upgradePhase != details.Phase {
					h.r.ui.Emit(cliux.Event{Status: cliux.Info, Step: details.Phase, Message: prefix + title})
					h.upgradePhase = details.Phase
				}
				return "  ↳ "
			}
		}
	}
	return h.progress(e.Step)
}

func (h *eventView) closeStdin() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closeStdinLocked()
}

func (h *eventView) closeStdinLocked() {
	if h.stdin != nil {
		h.stdin.Close()
		h.stdin = nil
	}
}

func (h *eventView) handle(e lifecycle.Event) {
	r := h.r
	r.log.Note("event %s", e.Raw)
	if r.ui.JSON() {
		r.ui.Raw(e.Raw)
	}
	switch e.Code {
	case lifecycle.CodePlan:
		plan, err := lifecycle.PlanOf(e)
		if err == nil {
			h.steps = plan.Changes
			h.upgradePhase = ""
			h.plan = e
		}
		if err == nil && !r.ui.JSON() {
			r.ui.Emit(cliux.Event{Status: cliux.Info, Step: e.Step, Message: e.Message})
			r.ui.Text(lifecycle.PlanLines(plan, r.ui.Verbose())...)
		}
		return
	case lifecycle.CodeAuthRequired:
		h.authorize(e)
		return
	case lifecycle.CodeResult:
		return // the verdict reports it
	}
	if r.ui.JSON() || h.quiet && e.Level != "WARN" && e.Level != "ERROR" {
		return
	}
	status := cliux.Status(e.Level)
	switch status {
	case cliux.Debug:
		if !r.ui.Debug() {
			return
		}
	case cliux.Info:
		if !r.ui.Verbose() && e.Code != lifecycle.CodeAuthorized {
			return
		}
	}
	var d time.Duration
	if e.DurationMS != nil {
		d = time.Duration(*e.DurationMS) * time.Millisecond
	} else {
		d = time.Since(h.started)
	}
	msg := h.progressPrefix(e) + e.Message + suffix(e.Target, d)
	if status == cliux.Wait {
		r.ui.Spin(e.Step, msg)
		return
	}
	r.ui.Emit(cliux.Event{Status: status, Step: e.Step, Message: msg})
	if r.ui.Mode() == cliux.TTY && !h.quiet && status != cliux.Fail && status != cliux.Stop {
		r.ui.Spin(h.name, h.label) // the engine keeps working
	}
}

// authorize relays exactly one operator line from the controlling terminal.
// Without a terminal, stdin is closed: the engine declines.
func (h *eventView) authorize(e lifecycle.Event) {
	r := h.r
	r.ui.Close()
	if r.guided != nil {
		approved, err := r.guided.authorize(guidedStep(h.name, e.Workspace, r.guided), e, h.plan)
		if err != nil {
			r.log.Note("guided approval evidence could not be saved: %v", err)
			h.closeStdin()
			return
		}
		if approved {
			r.log.Note("installation approval %s covers %s plan %s", r.guided.planID, h.name, e.PlanID)
			h.relayApproval()
			return
		}
		r.log.Note("engine requested authorization outside the approved lifecycle plan")
		r.ui.Emit(cliux.Event{Status: cliux.Stop, Step: "authorization",
			Message: "The engine plan changed after approval. No further authorization was sent."})
		h.closeStdin()
		return
	}
	if r.dev != "" && r.guided == nil {
		r.log.Note("unexpected terminal authorization request in development session")
		h.closeStdin()
		return
	}
	if h.single {
		switch h.name {
		case "init", "installation-info", "installation-validate", "workspace-info", "lifecycle-status", "upgrade-check", "upgrade-status":
			r.log.Note("unexpected authorization request from a non-interactive lifecycle step")
			h.closeStdin()
			return
		}
		switch r.command {
		case "ok up", "ok down", "ok upgrade", "ok upgrade run", "ok upgrade abandon":
			if r.prompted {
				r.log.Note("unexpected second authorization request for one mutating lifecycle operation")
				r.ui.Emit(cliux.Event{Status: cliux.Stop, Step: "authorization",
					Message: "The engine requested another approval outside the authorized operation."})
				h.closeStdin()
				return
			}
			r.prompted = true
		}
	}
	if r.yes {
		if !h.single || !h.matchesExplicitPlan(e) {
			r.log.Note("explicit approval refused an unbound or changed engine plan")
			r.ui.Emit(cliux.Event{Status: cliux.Stop, Step: "authorization",
				Message: "Non-interactive approval requires the verified plan for this exact operation."})
			h.closeStdin()
			return
		}
		r.log.Note("explicit CLI approval covers %s plan %s", h.name, e.PlanID)
		h.relayApproval()
		return
	}
	if text := lifecycle.StepText(e); text != "" && !r.ui.JSON() {
		r.ui.Text(strings.Split(strings.TrimRight(text, "\n"), "\n")...)
	}
	// The question runs beside the event loop, so the CLI notices at once
	// when the engine ends while the question is open (Ctrl-C reaches the
	// engine directly). An abandoned question relays nothing (W-1).
	h.mu.Lock()
	h.prompting = true
	h.mu.Unlock()
	open := openTerminal
	go func() {
		line, err := readTerminalWith(open, "Type ok to authorize (anything else declines): ")
		h.mu.Lock()
		defer h.mu.Unlock()
		if !h.prompting { // abandoned: the engine has ended
			return
		}
		h.prompting = false
		if err != nil {
			r.log.Note("no controlling terminal for authorization: %v", err)
			r.ui.Emit(cliux.Event{Status: cliux.Stop, Step: "authorization",
				Message: "Authorization needs the operator at a terminal; none is available, so the engine declines"})
			h.closeStdinLocked()
			return
		}
		r.log.Note("operator input relayed to the engine (%d bytes)", len(line))
		if h.stdin != nil {
			h.stdin.WriteString(line)
		}
		if !strings.HasSuffix(line, "\n") {
			h.closeStdinLocked()
		}
	}()
}

// abandonPrompt marks an open question as abandoned; true if one was open.
func (h *eventView) abandonPrompt() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	open := h.prompting
	h.prompting = false
	return open
}

// shellQuote quotes a path for a copyable shell line when it needs quoting.
func shellQuote(p string) string {
	if regexp.MustCompile(`^[A-Za-z0-9_./-]+$`).MatchString(p) {
		return p
	}
	return "'" + strings.ReplaceAll(p, "'", `'\''`) + "'"
}

// describe names an OKLab target for the operator; the Make target itself
// stays in --verbose fields and in the technical log.
func describe(kind, target string) string {
	switch target {
	case "bootstrap":
		if kind == "management" {
			return "Management cluster installation"
		}
		return "Workload cluster bootstrap"
	case "up":
		return "Workload lifecycle"
	case "destroy":
		if kind == "management" {
			return "Management teardown"
		}
		return "Workload teardown"
	}
	if d, ok := map[string]string{"reserve": "Host reservation", "enroll": "Host enrollment",
		"provision": "Kubernetes provisioning", "register-guard": "Guard registration", "protect": "Workload protection",
		"status": "Status check", "lifecycle-status": "Status check", "recover": "Recovery of the interrupted step",
		"hosts-plan": "Host verification", "hosts-prepare": "Host preparation", "commission": "Commissioning",
		"authorize": "Administrator binding", "kubeconfig": "Kubeconfig export", "network-check": "Network verification",
		"scale-out": "Scale-out", "reset": "Workload reset", "upgrade": "Upgrade",
		"upgrade-abandon": "Upgrade abandonment", "pivot-plan": "Self-pivot inspection"}[target]; ok {
		return d
	}
	return "make " + target
}

// suffix is " · target <t> · <elapsed>" for milestones.
func suffix(target string, d time.Duration) string {
	s := ""
	if target != "" {
		s += " · " + target
	}
	if d >= time.Second {
		s += " · " + d.Round(time.Second).String()
	}
	return s
}

// boundRelease returns the release a workspace was initialized from: its
// Makefile is a symlink into an installed release
// (…/releases/sha256-<hex>/<platform>/oklab/Makefile). "" if it is not bound.
func boundRelease(workspace string) (string, error) {
	path := filepath.Join(workspace, "Makefile")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return "", nil
	}
	target, err := os.Readlink(path)
	if err != nil {
		return "", err
	}
	m := boundMakefile.FindStringSubmatch(filepath.ToSlash(target))
	if m == nil {
		return "", fmt.Errorf("%s does not point into an installed release", path)
	}
	return "sha256:" + m[1], nil
}

var boundMakefile = regexp.MustCompile(`/releases/sha256-([0-9a-f]{64})/[A-Za-z0-9_.-]+/oklab/Makefile$`)
var releaseDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func installedReleaseDir(release string) string {
	cache, err := installerrelease.DefaultCacheRoot()
	if err != nil {
		return ""
	}
	return filepath.Join(cache, "sha256-"+strings.TrimPrefix(release, "sha256:"), runtime.GOOS+"-"+runtime.GOARCH)
}

// resolve derives release, topology and workspace kind (F-6). A workspace
// bound to a release supplies it; an explicit --release that differs stops.
// A v1 release confirms the workspace through the read-only workspace-info
// target before any lifecycle target, and its answer is binding.
func (r *byohRun) resolve(f *byohFlags) (string, error) {
	if f.dev == "" {
		bound, err := boundRelease(f.workspace)
		if err != nil {
			return "", r.stop(err)
		}
		switch {
		case f.release == "" && bound == "":
			return "", r.stop(fmt.Errorf("%s is not an initialized OpenKubes workspace (run ok init, or pass --release)", f.workspace))
		case f.release == "":
			f.release = bound
		case bound != "" && bound != f.release:
			return "", r.stop(fmt.Errorf("%s is bound to release %s, not %s", f.workspace, bound, f.release))
		}
		if f.topology == "" && bound == "" {
			return "", r.stop(fmt.Errorf("%s is not bound to a BYOH release; pass --topology byoh", f.workspace))
		}
	}
	r.release = f.release
	if f.dev == "" && !lifecycle.ImplementsV1(installedReleaseDir(f.release)) {
		kind, err := readWorkspaceKind(f.workspace)
		if err != nil {
			return "", r.stop(err)
		}
		return kind, nil
	}
	launch, err := r.prepare([]string{"--no-print-directory", "workspace-info"})
	if err != nil {
		return "", err
	}
	if err := outsideRelease(f.workspace, launch.Dir); err != nil {
		return "", r.stop(err)
	}
	if !lifecycle.ImplementsV1(launch.Dir) {
		return "", r.stop(fmt.Errorf("release %s changed during verification", f.release))
	}
	res, err := r.engine(launch, f.workspace, "workspace-info", "Workspace "+f.workspace, true)
	if err != nil {
		return "", err
	}
	if res == nil || res.Workspace == nil {
		return "", r.stop(errors.New("workspace-info reported no workspace metadata"))
	}
	info := res.Workspace
	switch {
	case info.Runtime.IndexDigest != f.release:
		return "", r.stop(fmt.Errorf("the engine runs release %s, not %s", info.Runtime.IndexDigest, f.release))
	case info.Topology != "byoh" || (f.topology != "" && f.topology != info.Topology):
		return "", r.stop(fmt.Errorf("workspace topology is %q, not byoh", info.Topology))
	case info.Kind != "management" && info.Kind != "workload":
		return "", r.stop(fmt.Errorf("workspace kind %q is not management or workload", info.Kind))
	}
	fields := map[string]string{"kind": info.Kind, "target": info.Target, "release": info.Runtime.IndexDigest,
		"tree": info.Runtime.TreeDigest, "engine": info.EngineCommit}
	if info.ManagementUID != "" {
		fields["management_uid"] = info.ManagementUID
	}
	r.ui.Emit(cliux.Event{Status: cliux.Info, Step: "workspace", Message: fmt.Sprintf("Workspace %s · %s %s", f.workspace, info.Kind, info.Target), Fields: fields})
	return info.Kind, nil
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

// byohLaunch starts every BYOH engine run of the real dispatch; tests replace it.
var byohLaunch byohStarter = startByohLaunch

func runByohInit(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	return runByohInitWith(args, stdin, stdout, stderr, byohLaunch)
}

func runByohUp(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	return runByohUpWith(args, stdin, stdout, stderr, byohLaunch)
}

func runByohSingle(command string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	return runByohSingleWith(command, args, stdin, stdout, stderr, byohLaunch)
}

func runByohInitWith(args []string, stdin io.Reader, stdout, stderr io.Writer, start byohStarter) error {
	f, err := parseByohFlags("ok init", args, stderr, true)
	if err != nil {
		return err
	}
	if f.release == "" || !hasFlag(args, "--workspace") {
		return errors.New("ok init needs --release and --workspace (or run ok init in a terminal for the wizard)\n" + byohUsage)
	}
	run, err := newByohRun("ok init", f, start, stdin, stdout, stderr)
	if err != nil {
		return err
	}
	defer run.close()
	if f.management != "" {
		if bound, err := boundRelease(f.management); err == nil && bound != "" && bound != f.release {
			return run.stop(fmt.Errorf("management workspace %s is bound to release %s, not %s", f.management, bound, f.release))
		}
	}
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
	if _, err := run.step(launch, "", "init", "Workspace "+f.workspace); err != nil {
		return err
	}
	if f.management != "" {
		run.ui.Info("Next, the management administrator: ok authorize --workspace "+f.management+" --workload "+f.workspace, nil)
		run.ui.Info("Then the workload operator: ok up --workspace "+f.workspace, nil)
	} else {
		run.ui.Info("Next: ok up --workspace "+f.workspace, nil)
	}
	return nil
}

func runByohUpWith(args []string, stdin io.Reader, stdout, stderr io.Writer, start byohStarter) error {
	f, err := parseByohFlags("ok up", args, stderr, false)
	if err != nil {
		return err
	}
	run, err := newByohRun("ok up", f, start, stdin, stdout, stderr)
	if err != nil {
		return err
	}
	defer run.close()
	if f.from != "" {
		launch, err := run.prepare(nil)
		if err != nil {
			return err
		}
		if err := outsideRelease(f.workspace, launch.Dir); err != nil {
			return run.stop(err)
		}
		target := "up-from-release"
		if f.dev != "" {
			target = "up-from-development"
		}
		launch.Args = []string{"--no-print-directory", "-f", filepath.Join(launch.Dir, "oklab", "Makefile"),
			target, "ORIGINAL_RELEASE=" + f.from}
		_, err = run.engine(launch, f.workspace, "up", "Workload provisioning recovery", false)
		return err
	}
	kind, err := run.resolve(&f)
	if err != nil {
		return err
	}
	steps := byohDay0[kind]
	// A release with the unified workload up plans, authorizes and runs the
	// whole pending sequence as one bound plan: one invocation, one question at
	// most, a verified no-op without any. The engine decides what is pending,
	// including the continuation of an interrupted provisioning.
	if kind == "workload" && (f.dev != "" || lifecycle.UnifiedWorkloadUp(installedReleaseDir(f.release))) {
		steps = []string{"up"}
	}
	for _, step := range steps {
		launch, err := run.prepare([]string{"--no-print-directory", step})
		if err != nil {
			return err
		}
		if err := outsideRelease(f.workspace, launch.Dir); err != nil {
			return run.stop(err)
		}
		if step == "up" && !lifecycle.UnifiedWorkloadUp(launch.Dir) {
			return run.stop(fmt.Errorf("release %s changed during verification", f.release))
		}
		if _, err := run.step(launch, f.workspace, step, describe(kind, step)); err != nil {
			run.ui.Info("Repeat with: ok up --workspace "+f.workspace+" (completed steps are verified, not repeated)", nil)
			return err
		}
	}
	run.ui.Emit(cliux.Event{Status: cliux.OK, Message: kind + " Day-0 sequence completed in " + f.workspace,
		Fields: map[string]string{"runs": strings.Join(run.runs, " ")}})
	return nil
}

func runByohSingleWith(command string, args []string, stdin io.Reader, stdout, stderr io.Writer, start byohStarter) error {
	action, ok := byohActions[command]
	if !ok {
		return fmt.Errorf("unknown BYOH command %q", command)
	}
	name := "ok " + strings.Replace(command, "hosts-", "hosts ", 1)
	f, err := parseByohFlags(name, args, stderr, false, command == "authorize")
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
	kind, err := run.resolve(&f)
	if err != nil {
		return err
	}
	target := action.management
	if kind == "workload" {
		target = action.workload
	}
	if target == "" {
		return run.stop(fmt.Errorf("%s is not a command of a %s workspace", name, kind))
	}
	makeArgs := append([]string{"--no-print-directory", target}, upgradeTargetArgs(f.kubernetesVersion)...)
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
	res, err := run.step(launch, f.workspace, target, describe(kind, target))
	if err != nil {
		return err
	}
	if command == "authorize" && res != nil && res.AdministratorBinding != nil {
		return run.transferBinding(f.workload, *res.AdministratorBinding)
	}
	return nil
}

func hasFlag(args []string, name string) bool {
	for _, a := range args {
		if a == name || strings.HasPrefix(a, name+"=") {
			return true
		}
	}
	return false
}

func flagValue(args []string, name string) string {
	for i, a := range args {
		if a == name && i+1 < len(args) {
			return args[i+1]
		}
		if strings.HasPrefix(a, name+"=") {
			return strings.TrimPrefix(a, name+"=")
		}
	}
	return ""
}

// routeByoh reports whether a lifecycle command line belongs to the BYOH
// path: an explicit --topology byoh, or no --topology at all in (or for) a
// workspace whose Makefile is bound to an installed release.
func routeByoh(args []string) bool {
	if hasFlag(args, "--dev") || isByohTopology(args) {
		return true
	}
	if hasFlag(args, "--topology") {
		return false
	}
	ws := flagValue(args, "--workspace")
	if ws == "" {
		cwd, err := os.Getwd()
		if err != nil {
			return false
		}
		ws = cwd
	}
	bound, err := boundRelease(ws)
	return err == nil && bound != ""
}

func indexOf(values []string, value string) int {
	for i, v := range values {
		if v == value {
			return i
		}
	}
	return -1
}
