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
}

func newInstallationDriver(ctx context.Context, name, path string, p installationProfile, flags byohFlags,
	stdin io.Reader, stdout, stderr io.Writer) (*installationDriver, error) {
	dir := filepath.Dir(path)
	flags.workspace, flags.release, flags.dev = dir, p.Release, p.DevelopmentRuntime
	start := func(launch installerrelease.Launch, dir string, stdin io.Reader, stdout, stderr io.Writer) error {
		cmd := exec.CommandContext(ctx, launch.Path, launch.Args...)
		configureGuidedLifecycleProcess(cmd)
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
	for _, arg := range args {
		switch arg {
		case "--json":
			prefs.json = true
		case "--verbose":
			prefs.verbose = true
		case "--debug":
			prefs.debug = true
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
		declarations, err := readPrivateInstallationFile(filepath.Join(driver.management, "hosts.yaml"))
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

func (d *installationDriver) step(dir, name, label string, quiet bool, args ...string) (*lifecycle.Result, error) {
	if err := d.ctx.Err(); err != nil {
		return nil, err
	}
	launch, err := d.prepare(nil)
	if err != nil {
		return nil, err
	}
	launch.Args = append([]string{"--no-print-directory", "-f", filepath.Join(launch.Dir, "oklab", "Makefile"), name}, args...)
	if name == "init" {
		dir = filepath.Join(launch.Dir, "oklab")
	}
	// Override this selector only for the fixed, verified local input steps.
	// An inherited setting must not select a different deployment directory.
	launch.Env = slices.DeleteFunc(launch.Env, func(setting string) bool {
		key, _, _ := strings.Cut(setting, "=")
		return key == "OKLAB_WORKSPACE" || key == "OKC_INIT_WORKSPACE" || key == "OKC_INSTALLATION_PROFILE" ||
			key == guidedConfirmationEnv
	})
	if d.run.guided != nil {
		launch.Env = append(launch.Env, guidedConfirmationEnv+"="+guidedConfirmation)
	}
	result, err := d.run.engine(launch, dir, name, label, quiet)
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
		d.report("This installation has a verified teardown. Its receipts are retained.", map[string]string{"target": d.target})
		return nil
	case "tearing-down":
		return d.run.stop(errors.New("this installation has an interrupted teardown; run ok recover"))
	}
	d.report("Installation configured for "+d.target+". Run ok up to install Kubernetes.", map[string]string{"target": d.target})
	return nil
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
	case "configured", "bootstrapping", "ready":
	case "tearing-down":
		return d.run.stop(errors.New("management teardown has an open receipt; run ok recover"))
	case "removed":
		return d.run.stop(errors.New("this installation was removed; its workspaces contain the archived evidence"))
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
			d.run.guided.managementUID = verified.ManagementUID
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
		state, err = d.state()
		if err != nil {
			return err
		}
		if state.Workload != "authorized" {
			return d.run.stop(errors.New("the administrator binding was not transferred; run ok up to continue"))
		}
		if d.run.guided != nil && state.ManagementUID == d.run.guided.managementUID {
			d.run.guided.slotUID = state.SlotUID
			if err := d.run.guided.track(d.workload, "day0.yaml"); err != nil {
				return d.run.stop(err)
			}
		}
	case "authorized", "installing", "protected":
	default:
		return d.run.stop(errors.New("the engine reported an unknown workload state"))
	}
	if err := d.targetStep(d.workload, "up", "Workload "+d.target); err != nil {
		return err
	}
	d.report("Kubernetes is ready with Guard protection for "+d.target, map[string]string{"target": d.target})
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
	state, err := d.state()
	if err != nil {
		return err
	}
	if state.Management == "ready" {
		if err := d.targetStep(d.management, "lifecycle-status", "Management live status", "INSTALLATION_PROFILE="+d.profile); err != nil {
			return err
		}
	}
	if state.Workload == "protected" {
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
		case "protected", "tearing-down":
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
