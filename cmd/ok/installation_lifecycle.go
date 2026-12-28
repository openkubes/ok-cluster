package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/openkubes/ok-cluster/internal/cliux"
	"github.com/openkubes/ok-cluster/internal/installerrelease"
	"github.com/openkubes/ok-cluster/internal/lifecycle"
	"gopkg.in/yaml.v3"
)

type installationDriver struct {
	ctx        context.Context
	run        *byohRun
	profile    string
	management string
	workload   string
	target     string
	handoff    string
}

func newInstallationDriver(ctx context.Context, name, path string, p installationProfile, flags byohFlags,
	stdin io.Reader, stdout, stderr io.Writer) (*installationDriver, error) {
	dir := filepath.Dir(path)
	flags.workspace, flags.release, flags.dev = dir, p.Release, p.DevelopmentRuntime
	start := func(launch installerrelease.Launch, dir string, stdin io.Reader, stdout, stderr io.Writer) error {
		cmd := exec.CommandContext(ctx, launch.Path, launch.Args...)
		configureGuidedLifecycleProcess(cmd, name == "up" || name == "cluster add")
		cmd.Env, cmd.Dir, cmd.Stdin, cmd.Stdout, cmd.Stderr = launch.Env, dir, stdin, stdout, stderr
		return cmd.Run()
	}
	run, err := newByohRun("ok "+name, flags, start, stdin, stdout, stderr)
	if err != nil {
		return nil, err
	}
	return &installationDriver{ctx: ctx, run: run, profile: path,
		management: filepath.Join(dir, "management"), workload: filepath.Join(dir, p.Name), target: p.Name}, nil
}

func runInstallationCommand(ctx context.Context, name string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	path, err := installationProfilePath()
	if err != nil {
		return err
	}
	if err := trustedInstallationParents(filepath.Dir(path)); err != nil {
		return err
	}
	p, err := readInstallation(path)
	if err != nil {
		return err
	}
	prefs := byohFlags{}
	var handoff string
	for _, arg := range args {
		if value, ok := strings.CutPrefix(arg, "--handoff-to="); ok {
			if name != "down" || p.DevelopmentRuntime != "" || handoff != "" ||
				!releaseDigest.MatchString(value) || value == p.Release {
				return errors.New("--handoff-to requires one different signed release for installation teardown")
			}
			handoff = value
			continue
		}
		switch arg {
		case "--json":
			prefs.json = true
		case "--verbose":
			prefs.verbose = true
		case "--debug":
			prefs.debug = true
		case "--yes":
			if !acceptsLifecycleYes(name) {
				return fmt.Errorf("--yes is not available for ok %s", name)
			}
			prefs.yes = true
		default:
			return fmt.Errorf("unsupported installation flag %q", arg)
		}
	}
	if name != "status" {
		unlock, err := lockInstallation(filepath.Dir(path))
		if err != nil {
			return err
		}
		defer unlock()
	}
	driver, err := newInstallationDriver(ctx, name, path, p, prefs, stdin, stdout, stderr)
	if err != nil {
		return err
	}
	defer driver.run.close()
	if handoff != "" && prefs.yes {
		return errors.New("the signed teardown handoff requires interactive approval")
	}
	driver.handoff = handoff
	switch name {
	case "up":
		return driver.up()
	case "status":
		return driver.status()
	case "recover":
		return driver.recover()
	case "down":
		profiles, err := filepath.Glob(filepath.Join(filepath.Dir(path), "cluster-*.json"))
		if err != nil {
			return err
		}
		if len(profiles) != 0 {
			return errors.New("this installation has additional workloads; use ok down --cluster <name> to choose one")
		}
		declarations, err := readInstallationFile(filepath.Join(driver.management, "hosts.yaml"), 0o077, maxInstallationInventory)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err == nil {
			var inputs struct {
				Workloads map[string]any
			}
			if err := yaml.Unmarshal(declarations, &inputs); err != nil {
				return fmt.Errorf("cannot verify the workload scope: %w", err)
			}
			if len(inputs.Workloads) > 1 {
				return errors.New("this installation declares several workloads; use ok down --cluster <name> to choose one")
			}
		}
		return driver.down()
	default:
		return fmt.Errorf("unsupported installation command %q", name)
	}
}

func (d *installationDriver) prepare(args []string) (installerrelease.Launch, error) {
	launch, err := d.run.prepare(args)
	if err != nil {
		return launch, err
	}
	marker := filepath.Join(launch.Dir, "oklab", "lib", "installation.py")
	info, err := os.Lstat(marker)
	if err != nil || !info.Mode().IsRegular() {
		return launch, d.run.stop(errors.New("this runtime does not support the guided installation"))
	}
	if err := outsideRelease(filepath.Dir(d.profile), launch.Dir); err != nil {
		return launch, d.run.stop(err)
	}
	return launch, nil
}

func (d *installationDriver) prepareHandoff() (installerrelease.Launch, error) {
	original := d.run.release
	d.run.release = d.handoff
	defer func() { d.run.release = original }()
	return d.prepare(nil)
}

func (d *installationDriver) step(dir, name, label string, quiet bool, args ...string) (*lifecycle.Result, error) {
	if err := d.ctx.Err(); err != nil {
		return nil, err
	}
	prepare, target := d.prepare, name
	if name == "destroy" && dir == d.workload && d.handoff != "" {
		prepare, target = func(_ []string) (installerrelease.Launch, error) { return d.prepareHandoff() }, "destroy-from-release"
		args = append(args, "ORIGINAL_RELEASE="+d.run.release)
	}
	launch, err := prepare(nil)
	if err != nil {
		return nil, err
	}
	launch.Args = append([]string{"--no-print-directory", "-f", filepath.Join(launch.Dir, "oklab", "Makefile"), target}, args...)
	if name == "init" {
		dir = filepath.Join(launch.Dir, "oklab")
	}
	// Override this selector only for the fixed, verified local input steps.
	// An inherited setting must not select a different deployment directory.
	launch.Env = slices.DeleteFunc(launch.Env, func(setting string) bool {
		key, _, _ := strings.Cut(setting, "=")
		return key == "OKLAB_WORKSPACE" || key == "OKC_INIT_WORKSPACE" || key == "OKC_INSTALLATION_PROFILE" ||
			key == "OKC_INSTALLATION_ORIGINAL" ||
			key == guidedConfirmationEnv
	})
	if d.run.guided != nil {
		if launchRuntime(launch.Env) != d.run.guided.runtimeFor(guidedStep(name, filepath.Base(dir), d.run.guided)) || !d.run.guided.inputsMatch() {
			return nil, d.run.stop(errors.New("the approved installation inputs or runtime changed"))
		}
		launch.Env = append(launch.Env, guidedConfirmationEnv+"="+guidedConfirmation)
	}
	if target == "destroy-from-release" && d.run.guided == nil {
		if d.handoff == "" || launchRuntime(launch.Env).IndexDigest != d.handoff || dir != d.workload {
			return nil, d.run.stop(errors.New("recovery handoff differs from the verified workload or runtime"))
		}
		// Keep the ordinary named-workload prompt. Never authorize management teardown.
		launch.Env = append(launch.Env, guidedConfirmationEnv+"=interrupted-workload/v1")
		original := d.run.release
		d.run.release = d.handoff
		defer func() { d.run.release = original }()
	}
	guided := d.run.guided
	next := -1
	if guided != nil && guided.nextIs(guidedStep(name, filepath.Base(dir), guided)) {
		next = guided.next
	}
	result, err := d.run.engine(launch, dir, name, label, quiet)
	if err == nil && next >= 0 && guided.next == next {
		// The engine verified that this approved step was already complete.
		guided.next++
	}
	if err == nil {
		err = d.ctx.Err()
	}
	return result, err
}

func (d *installationDriver) targetStep(dir, name, label string, args ...string) error {
	_, err := d.step(dir, name, label, false, args...)
	return err
}

func (d *installationDriver) initWorkspace(dir, management string) error {
	if d.run.dev != "" {
		// The driver verified the existing parent under the system lab policy.
		// The native development handoff also verifies the new workspace itself.
		if err := ensurePrivateDirs(dir); err != nil {
			return err
		}
	}
	args := []string{"WORKSPACE=" + dir, "INSTALLATION_PROFILE=" + d.profile}
	if management != "" {
		args = append(args, "MANAGEMENT="+management)
	}
	return d.targetStep(dir, "init", "Prepare "+filepath.Base(dir)+" workspace", args...)
}

func (d *installationDriver) state() (lifecycle.InstallationInfo, error) {
	if _, err := os.Lstat(filepath.Join(d.management, "Makefile")); errors.Is(err, os.ErrNotExist) {
		return lifecycle.InstallationInfo{Management: "absent", Workload: "absent"}, nil
	} else if err != nil {
		return lifecycle.InstallationInfo{}, err
	}
	result, err := d.step(d.management, "installation-info", "Inspect installation receipts", true,
		"INSTALLATION_PROFILE="+d.profile)
	if err != nil {
		return lifecycle.InstallationInfo{}, err
	}
	if result == nil || result.Installation == nil {
		return lifecycle.InstallationInfo{}, d.run.stop(errors.New("the engine did not report installation state"))
	}
	return *result.Installation, nil
}

func (d *installationDriver) report(message string, fields map[string]string) {
	d.run.ui.Emit(cliux.Event{Status: cliux.OK, Message: message, Fields: fields})
}

func (d *installationDriver) reportRuntime(launch installerrelease.Launch) {
	record := launch.Record
	name := installationContextName(d.profile)
	d.report(fmt.Sprintf("Context %s · CLI %s · runtime %s %s · OKLab %s",
		name, version, record.Version, record.IndexDigest, record.OKLabCommit),
		map[string]string{"context": name, "cli": version, "version": record.Version,
			"release": record.IndexDigest, "oklab": record.OKLabCommit})
}

func (d *installationDriver) initialize() error {
	state, err := d.state()
	if err != nil {
		return err
	}
	switch state.Management {
	case "absent":
		if err := d.initWorkspace(d.management, ""); err != nil {
			return err
		}
	case "removed":
		d.report("This installation has a verified teardown. Start another with ok init --context <new-name>.",
			map[string]string{"target": d.target})
		return nil
	case "tearing-down":
		return d.run.stop(errors.New("this installation has an interrupted teardown; run ok recover"))
	}
	d.report("Installation configured for "+d.target+". Run ok up to install Kubernetes.", map[string]string{"target": d.target})
	return nil
}

func (d *installationDriver) inspectEarlierTeardown(p installationProfile, prefs byohFlags) (bool, error) {
	if p.DevelopmentRuntime != "" || !releaseDigest.MatchString(defaultInstallerDigest) || p.Release == defaultInstallerDigest {
		return false, nil
	}
	if _, err := os.Lstat(filepath.Join(d.management, "mgmt", "teardown")); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	// A marker only selects the read-only inspection. OKLab must authenticate
	// the original release, workspace and receipt before it can report removal.
	original := p.Release
	p.Release = defaultInstallerDigest
	if err := ensureInstallationRuntime(p, d.run.stdout, prefs.json, nil); err != nil {
		return false, err
	}
	inspector, err := newInstallationDriver(d.ctx, "init", d.profile, p, prefs, d.run.stdin, d.run.stdout, d.run.stderr)
	if err != nil {
		return false, err
	}
	defer inspector.run.close()
	result, err := inspector.step(d.management, "installation-retired", "Verify earlier teardown evidence", true,
		"INSTALLATION_PROFILE="+d.profile, "ORIGINAL_RELEASE="+original)
	if err != nil {
		return false, err
	}
	if result == nil || result.Installation == nil || result.Installation.Management != "removed" {
		return false, errors.New("the engine did not verify the earlier management teardown")
	}
	d.report("This installation has a verified teardown. Start another with ok init --context <new-name>.",
		map[string]string{"target": d.target})
	return true, nil
}

func (d *installationDriver) up() error {
	if _, err := exec.LookPath("jq"); err != nil {
		return d.run.stop(errors.New("ok up requires jq on the operator's PATH"))
	}
	state, err := d.state()
	if err != nil {
		return err
	}
	switch state.Management {
	case "absent":
		if err := d.initWorkspace(d.management, ""); err != nil {
			return err
		}
		state, err = d.state()
		if err != nil {
			return err
		}
	case "configured", "bootstrapping", "ready":
	case "tearing-down":
		return d.run.stop(errors.New("management teardown has an open receipt; run ok recover"))
	case "removed":
		return d.run.stop(errors.New("this installation was removed; start another with ok init --context <new-name>"))
	default:
		return d.run.stop(errors.New("the engine reported an unknown management state"))
	}
	if state.Workload == "tearing-down" || state.Workload == "removed" {
		return d.run.stop(errors.New("workload teardown is pending or complete; run ok down to finish this installation"))
	}
	if err := d.beginGuidedApproval(state); err != nil {
		return d.run.stop(err)
	}
	defer func() { d.run.guided = nil }()
	if err := d.targetStep(d.management, "bootstrap", "Management bootstrap"); err != nil {
		return err
	}
	if d.run.guided != nil {
		verified, err := d.state()
		if err != nil {
			return err
		}
		if verified.Management != "ready" || verified.ManagementUID == "" ||
			(d.run.guided.managementUID != "" && d.run.guided.managementUID != verified.ManagementUID) {
			return d.run.stop(errors.New("management identity differs from the approved installation"))
		}
		d.run.guided.managementUID = verified.ManagementUID
	}
	if !state.Authority {
		if err := d.prepareAuthority(); err != nil {
			return err
		}
	}
	if state.Workload == "absent" {
		if err := d.targetStep(d.management, "commission", "Commission reservation authority"); err != nil {
			return err
		}
		if err := d.initWorkspace(d.workload, d.management); err != nil {
			return err
		}
	}
	switch state.Workload {
	case "absent", "configured":
		if d.run.guided != nil {
			verified, err := d.state()
			if err != nil {
				return err
			}
			if d.run.guided.managementUID != verified.ManagementUID {
				return d.run.stop(errors.New("management identity changed during the approved installation"))
			}
			if err := d.run.guided.track(d.workload, "day0.yaml", "cluster.yaml", "inventory.yaml"); err != nil {
				return d.run.stop(err)
			}
		}
		result, err := d.step(d.management, "authorize", "Management administrator handoff", false, "WORKLOAD="+d.workload)
		if err != nil {
			return err
		}
		if result == nil || result.AdministratorBinding == nil {
			return d.run.stop(errors.New("the engine did not report an administrator binding"))
		}
		if err := d.run.writeBinding(d.workload, *result.AdministratorBinding, true); err != nil {
			return err
		}
		if d.run.guided != nil {
			if err := d.run.guided.track(d.workload, "day0.yaml"); err != nil {
				return d.run.stop(err)
			}
		}
		state, err = d.state()
		if err != nil {
			return err
		}
		if state.Workload != "authorized" {
			return d.run.stop(errors.New("the administrator binding was not transferred; run ok up to continue"))
		}
		if d.run.guided != nil {
			if state.ManagementUID != d.run.guided.managementUID || state.SlotUID == "" {
				return d.run.stop(errors.New("the authorized workload does not bind the original management and slot"))
			}
			d.run.guided.slotUID = state.SlotUID
		}
	case "authorized", "installing", "protected", "ready":
	default:
		return d.run.stop(errors.New("the engine reported an unknown workload state"))
	}
	if err := d.targetStep(d.workload, "up", "Workload "+d.target); err != nil {
		return err
	}
	state, err = d.state()
	if err != nil {
		return err
	}
	switch state.Workload {
	case "protected":
		d.report("Kubernetes is ready with Guard protection for "+d.target, map[string]string{"target": d.target, "protection": "guard"})
	case "ready":
		d.report("Kubernetes is ready without Guard protection (protection: none) for "+d.target,
			map[string]string{"target": d.target, "protection": "none"})
	default:
		return d.run.stop(fmt.Errorf("the workload is %s after installation; run ok status", state.Workload))
	}
	return nil
}

func (d *installationDriver) prepareAuthority() error {
	if err := d.targetStep(d.management, "hosts-plan", "Check the declared workload hosts"); err != nil {
		return err
	}
	if err := d.targetStep(d.management, "hosts-prepare", "Prepare the declared workload hosts"); err != nil {
		return err
	}
	if err := d.targetStep(d.management, "installation-authority", "Bind the verified reservation authority",
		"INSTALLATION_PROFILE="+d.profile); err != nil {
		return err
	}
	if d.run.guided != nil {
		if err := d.run.guided.track(d.management, "day0.yaml", "authority.json"); err != nil {
			return d.run.stop(err)
		}
	}
	return nil
}

func (d *installationDriver) status() error {
	launch, err := d.prepare(nil)
	if err != nil {
		return err
	}
	d.reportRuntime(launch)
	state, err := d.state()
	if err != nil {
		return err
	}
	if state.Management == "ready" {
		if err := d.targetStep(d.management, "lifecycle-status", "Management live status", "INSTALLATION_PROFILE="+d.profile); err != nil {
			return err
		}
	}
	if state.Workload == "protected" || state.Workload == "ready" {
		if err := d.targetStep(d.workload, "lifecycle-status", "Workload live status", "INSTALLATION_PROFILE="+d.profile); err != nil {
			return err
		}
	}
	d.report(fmt.Sprintf("%s · management %s · workload %s", d.target, state.Management, state.Workload),
		map[string]string{"target": d.target, "management": state.Management, "workload": state.Workload})
	return nil
}

func (d *installationDriver) recover() error {
	state, err := d.state()
	if err != nil {
		return err
	}
	switch {
	case state.Management == "tearing-down":
		return d.targetStep(d.management, "destroy", "Resume management teardown")
	case state.Management == "bootstrapping":
		return d.targetStep(d.management, "bootstrap", "Resume management bootstrap")
	case state.Workload == "tearing-down":
		if state.Protection == "none" {
			// The engine has no recover target for protection: none (OK-272 B02). The bound teardown continues
			// only through ok down, which asks for approval again.
			return d.run.stop(errors.New("this protection: none workload has an interrupted teardown; continue it with ok down"))
		}
		return d.targetStep(d.workload, "recover", "Recover workload teardown")
	case state.Workload == "installing":
		return d.targetStep(d.workload, "up", "Resume workload installation")
	case state.Preparing && !state.Authority:
		return d.prepareAuthority()
	default:
		d.report("No interrupted lifecycle operation was recorded for "+d.target, nil)
		return nil
	}
}

func (d *installationDriver) down() error {
	state, err := d.state()
	if err != nil {
		return err
	}
	if d.handoff != "" && (state.Management != "ready" || state.ConfirmationPlan != guidedConfirmation ||
		(state.Workload != "protected" && state.Workload != "tearing-down")) {
		return d.run.stop(errors.New("the signed handoff requires the original protected workload and ready management"))
	}
	switch state.Management {
	case "absent", "configured":
		d.report("No installed resources are recorded for "+d.target, nil)
		return nil
	case "removed":
		d.report("Management and workload have a completed teardown for "+d.target, nil)
		return nil
	case "bootstrapping":
		return d.run.stop(errors.New("management bootstrap may still be open; run ok recover before teardown"))
	case "ready":
		switch state.Workload {
		case "protected", "ready", "tearing-down":
			if d.run.dev == "" && state.ConfirmationPlan == guidedConfirmation {
				if err := d.targetStep(d.management, "lifecycle-status", "Verify management identity before teardown"); err != nil {
					return err
				}
				if err := d.beginGuidedTeardown(state); err != nil {
					return d.run.stop(err)
				}
				defer func() { d.run.guided = nil }()
			}
			if err := d.targetStep(d.workload, "destroy", "Tear down workload "+d.target); err != nil {
				return err
			}
		case "installing":
			return d.run.stop(errors.New("workload installation is unfinished; run ok recover before teardown"))
		case "absent", "configured", "authorized", "removed":
			// Management verifies that all workloads, reservations and enrollments are absent.
		default:
			return d.run.stop(errors.New("the engine reported an unknown workload state"))
		}
	case "tearing-down":
		// The engine already bound this management teardown to an empty scope.
	default:
		return d.run.stop(errors.New("the engine reported an unknown management state"))
	}
	if err := d.targetStep(d.management, "destroy", "Tear down management"); err != nil {
		return err
	}
	d.report("Teardown finished for "+d.target, map[string]string{"target": d.target, "workspace": filepath.Dir(d.profile)})
	return nil
}
