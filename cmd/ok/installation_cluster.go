package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

func validInstallationCluster(name string) bool {
	return installationName.MatchString(name) && name[0] >= 'a' && name[0] <= 'z' &&
		len(name) <= 31 && !strings.HasPrefix(name, "kube-") && name != "default"
}

// A named workload must belong to this installation. The engine revalidates
// its release, management UID, authority and live lifecycle scope separately.
func (d *installationDriver) selectWorkload(name string) (string, error) {
	if !validInstallationCluster(name) || name == "management" {
		return "", errors.New("choose a workload cluster from this installation")
	}
	ws := filepath.Join(filepath.Dir(d.profile), name)
	if err := trustedInstallationParents(ws); err != nil {
		return "", err
	}
	var input struct {
		Kind       string `yaml:"kind"`
		Lab        string `yaml:"lab"`
		Management struct {
			Workspace string `yaml:"workspace"`
		} `yaml:"management"`
	}
	raw, err := readPrivateInstallationFile(filepath.Join(ws, "day0.yaml"))
	if errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("workload %q is not configured in this installation", name)
	}
	if err != nil {
		return "", err
	}
	if err := yaml.Unmarshal(raw, &input); err != nil || input.Kind != "workload" || input.Lab != name || input.Management.Workspace != d.management {
		return "", fmt.Errorf("workload %q does not match this installation", name)
	}
	return ws, nil
}

func validateRecoveryHandoff(target, original, development, name string, yes bool) error {
	if !releaseDigest.MatchString(target) || !releaseDigest.MatchString(original) ||
		target == original || development != "" || name == "management" || !validInstallationCluster(name) || yes {
		return errors.New("interrupted teardown requires a named workload, interactive approval and a different signed release")
	}
	return nil
}

func runNamedInstallationCommand(ctx context.Context, action string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("ok "+action, flag.ContinueOnError)
	flags.SetOutput(stderr)
	name := flags.String("cluster", "", "workload name or management")
	var handoff string
	if action == "down" {
		flags.StringVar(&handoff, "handoff-to", "", "signed recovery runtime digest for an interrupted workload")
	}
	output := ""
	version := ""
	upgrade := action == "upgrade" || strings.HasPrefix(action, "upgrade ")
	if acceptsUpgradeVersion(action) {
		flags.StringVar(&version, "kubernetes-version", "", "approved Kubernetes target version (vX.Y.Z)")
	}
	if action == "kubeconfig" {
		flags.StringVar(&output, "output", "", "write to a new private file")
	}
	prefs := byohFlags{}
	if acceptsLifecycleYes(action) {
		flags.BoolVar(&prefs.yes, "yes", false, "authorize the verified lifecycle plan without a terminal prompt")
	}
	flags.BoolVar(&prefs.verbose, "verbose", false, "show additional progress")
	flags.BoolVar(&prefs.debug, "debug", false, "show technical progress")
	flags.BoolVar(&prefs.json, "json", false, "write NDJSON events only")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || !validInstallationCluster(*name) {
		return fmt.Errorf("use ok %s --cluster <name>", action)
	}
	if hasFlag(args, "--kubernetes-version") && !upgradeVersion.MatchString(version) {
		return errors.New("--kubernetes-version must be vX.Y.Z")
	}
	path, scope, err := selectedInstallationProfile()
	if err != nil {
		return err
	}
	if scope != "" && *name != scope {
		return fmt.Errorf("active workload context selects %q, not %q", scope, *name)
	}
	if *name == "management" && (action == "up" || upgrade) {
		return errors.New("select a workload name for this operation")
	}
	if err := trustedInstallationParents(filepath.Dir(path)); err != nil {
		return err
	}
	p, err := readInstallation(path)
	if err != nil {
		return err
	}
	if handoff != "" || hasFlag(args, "--handoff-to") || hasFlag(args, "-handoff-to") {
		count := 0
		for _, arg := range args {
			key, _, _ := strings.Cut(arg, "=")
			if key == "--handoff-to" || key == "-handoff-to" {
				count++
			}
		}
		if count != 1 {
			return errors.New("choose exactly one signed recovery runtime")
		}
		if err := validateRecoveryHandoff(handoff, p.Release, p.DevelopmentRuntime, *name, prefs.yes); err != nil {
			return err
		}
		if *name != p.Name {
			return errors.New("recovery requires the original installation workload")
		}
	}
	unlock, err := lockInstallation(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer unlock()
	driverAction := action
	if action == "upgrade" {
		driverAction = "upgrade run"
	}
	d, err := newInstallationDriver(ctx, driverAction, path, p, prefs, stdin, stdout, stderr)
	if err != nil {
		return err
	}
	defer d.run.close()
	ws := d.management
	if *name != "management" {
		ws, err = d.selectWorkload(*name)
		if err != nil {
			return err
		}
	}
	if upgrade {
		target := byohActions[driverAction].workload
		return d.targetStep(ws, target, describe("workload", target),
			upgradeTargetArgs(version)...)
	}
	switch action {
	case "status":
		return d.targetStep(ws, "lifecycle-status", "Live status for "+*name)
	case "up":
		return d.targetStep(ws, "up", "Install or resume workload "+*name)
	case "down":
		if handoff != "" {
			if err := d.targetStep(d.management, "lifecycle-status", "Verify management identity before teardown"); err != nil {
				return err
			}
			d.handoff = handoff
		}
		return d.targetStep(ws, "destroy", "Tear down "+*name)
	case "recover":
		return d.targetStep(ws, "recover", "Recover "+*name)
	case "kubeconfig":
		target := filepath.Join(ws, *name+".kubeconfig")
		if *name == "management" {
			if err := d.targetStep(ws, "lifecycle-status", "Verify management identity"); err != nil {
				return err
			}
			target = filepath.Join(ws, "mgmt", "kubeconfig")
		} else if err := d.targetStep(ws, "kubeconfig", "Verify access to workload "+*name); err != nil {
			return err
		}
		if output == "" {
			output = *name + ".kubeconfig"
		}
		if err := trustedInstallationParents(filepath.Dir(target)); err != nil {
			return err
		}
		contents, err := readPrivateInstallationFile(target)
		if err != nil {
			return err
		}
		if err := writePrivateNewFile(output, contents); err != nil {
			return fmt.Errorf("could not export kubeconfig to %s: %w", output, err)
		}
		d.report("Kubeconfig saved to "+output, map[string]string{"path": output, "cluster": *name})
		return nil
	}
	return fmt.Errorf("unsupported installation command %q", action)
}

func runInstallationAdd(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	const usage = "Usage: ok cluster add [--inventory <file> --without-backup] <name>"
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Fprintln(stdout, usage)
		return nil
	}
	flags := flag.NewFlagSet("ok cluster add", flag.ContinueOnError)
	flags.SetOutput(stderr)
	inventory := flags.String("inventory", "", "dedicated DEV hosts.yaml")
	withoutBackup := flags.Bool("without-backup", false, "authorize teardown without a recovery backup")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 1 || !validInstallationCluster(flags.Arg(0)) || flags.Arg(0) == "management" ||
		(*inventory != "") != *withoutBackup {
		return errors.New(usage)
	}
	name := flags.Arg(0)
	path, scope, err := selectedInstallationProfile()
	if err != nil {
		return err
	}
	if scope != "" {
		return errors.New("select the shared management installation before adding a workload")
	}
	dir := filepath.Dir(path)
	if err := trustedInstallationParents(dir); err != nil {
		return err
	}
	primary, err := readInstallation(path)
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("run ok init and ok up before adding a workload")
	}
	if err != nil {
		return err
	}
	if name == primary.Name {
		return fmt.Errorf("%q is already the primary workload", name)
	}
	if *inventory != "" && primary.DevelopmentRuntime == "" {
		return errors.New("noninteractive workload inventory addition requires an authenticated development runtime")
	}
	unlock, err := lockInstallation(dir)
	if err != nil {
		return err
	}
	defer unlock()
	addition := filepath.Join(dir, "cluster-"+name+".json")
	p, err := readInstallation(addition)
	if errors.Is(err, os.ErrNotExist) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if !strings.HasPrefix(entry.Name(), "cluster-") || !strings.HasSuffix(entry.Name(), ".json") {
				continue
			}
			previous, err := readInstallation(filepath.Join(dir, entry.Name()))
			if err != nil {
				return err
			}
			if _, err := os.Lstat(filepath.Join(dir, previous.Name, "Makefile")); errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("finish the staged workload first with ok cluster add %s", previous.Name)
			} else if err != nil {
				return err
			}
		}
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("a workspace already exists for %q; choose another name", name)
		}
		declared, err := installationInventoryHasPool(path, primary, name)
		if err != nil {
			return err
		}
		if *inventory != "" {
			if declared {
				return errors.New("this workload already has an inventory declared by the primary installation")
			}
			source, err := readInstallationFile(*inventory, 0o022, maxInstallationInventory)
			if err != nil {
				return err
			}
			p = primary
			p.Name, p.ControlPlane, p.Worker = name, installationMachine{}, installationMachine{}
			p.InventorySHA256 = guidedDigest(source)
			if err := prepareInstallationDirectory(dir, p.DevelopmentRuntime); err != nil {
				return err
			}
			if err := saveInstallationInventory(dir, p.InventorySHA256, source); err != nil {
				return err
			}
			if err := validateInstallationInventory(ctx, addition, p, byohFlags{}, stdin, stdout, stderr); err != nil {
				return err
			}
		} else if !isTerminalReader(stdin) {
			return errors.New("run ok cluster add in a terminal to enter the new hosts")
		} else if declared {
			p = primary
			p.Name = name
			fmt.Fprintln(stdout, "Using the workload assignment and API listener saved in hosts.yaml for "+name+".")
			fmt.Fprint(stdout, "Allow teardown of this workload without a recovery backup? Type yes to continue: ")
			answer, err := newLineReader(stdin).read(ctx)
			if err != nil {
				return err
			}
			if strings.TrimSpace(answer) != "yes" {
				return errors.New("workload setup was declined")
			}
		} else {
			p, err = promptWorkloadAddition(ctx, stdin, stdout, primary, name)
			if err != nil {
				return err
			}
		}
	} else if err != nil {
		return err
	} else if *inventory != "" {
		source, err := readInstallationFile(*inventory, 0o022, maxInstallationInventory)
		if err != nil {
			return err
		}
		if guidedDigest(source) != p.InventorySHA256 {
			return errors.New("the workload already binds a different inventory; use the original inputs to resume")
		}
	}
	if p.Name != name || p.Release != primary.Release || p.DevelopmentRuntime != primary.DevelopmentRuntime {
		return errors.New("the saved workload does not use this installation's release")
	}
	d, err := newInstallationDriver(ctx, "cluster add", addition, p, byohFlags{}, stdin, stdout, stderr)
	if err != nil {
		return err
	}
	defer d.run.close()
	launch, err := d.prepare(nil)
	if err != nil {
		return err
	}
	makefile, err := os.ReadFile(filepath.Join(launch.Dir, "oklab", "Makefile"))
	if err != nil {
		return err
	}
	if !bytes.Contains(makefile, []byte("installation-authority installation-add")) {
		return errors.New("the runtime bound to this installation does not yet support guided workload addition")
	}
	if err := publishInstallation(addition, p); err != nil {
		return err
	}
	if err := d.addWorkload(); err != nil {
		d.run.ui.Info("To continue the same operation, run ok cluster add "+name, nil)
		return err
	}
	return nil
}

func (d *installationDriver) addWorkload() error {
	if _, err := os.Lstat(filepath.Join(d.workload, "Makefile")); errors.Is(err, os.ErrNotExist) {
		if err := d.targetStep(d.management, "installation-add", "Stage hosts for "+d.target, "INSTALLATION_PROFILE="+d.profile); err != nil {
			return err
		}
		prepared, err := d.additionPrepared()
		if err != nil {
			return err
		}
		if !prepared {
			if err := d.targetStep(d.management, "hosts-prepare", "Prepare the new hosts"); err != nil {
				return err
			}
		}
		if err := d.targetStep(d.management, "commission", "Publish the reservation authority extension"); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if err := d.initWorkspace(d.workload, d.management); err != nil {
		return err
	}
	state, err := d.state()
	if err != nil {
		return err
	}
	switch state.Workload {
	case "authorized", "installing", "protected", "ready":
		return d.targetStep(d.workload, "up", "Install or verify "+d.target)
	case "tearing-down", "removed":
		return errors.New("the workload has entered teardown; use ok status --cluster " + d.target)
	case "configured":
	default:
		return fmt.Errorf("unexpected workload state %q", state.Workload)
	}
	result, err := d.step(d.management, "authorize", "Authorize workload "+d.target, false, "WORKLOAD="+d.workload)
	if err != nil {
		return err
	}
	if result == nil || result.AdministratorBinding == nil {
		return d.run.stop(errors.New("management did not report a verified workload authorization"))
	}
	if err := d.run.transferBinding(d.workload, *result.AdministratorBinding); err != nil {
		return err
	}
	return d.targetStep(d.workload, "up", "Install and protect "+d.target)
}

func promptWorkloadAddition(ctx context.Context, stdin io.Reader, stdout io.Writer, p installationProfile, name string) (installationProfile, error) {
	p.Name, p.ControlPlane, p.Worker = name, installationMachine{}, installationMachine{}
	p.InventorySHA256 = ""
	reader := bufio.NewReader(stdin)
	read := func() (string, error) {
		result := make(chan lineResult, 1)
		go func() {
			line, err := reader.ReadString('\n')
			result <- lineResult{line, err}
		}()
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case line := <-result:
			return line.line, line.err
		}
	}
	fmt.Fprintf(stdout, "Add workload %s to management %s. Use unused hosts with independently verified SSH fingerprints.\n", name, p.Management.SSHHost)
	for _, field := range []struct {
		label string
		value *string
	}{
		{"Control-plane Linux hostname", &p.ControlPlane.Hostname},
		{"Control-plane IPv4 address", &p.ControlPlane.Address},
		{"Control-plane SSH fingerprint", &p.ControlPlane.Fingerprint},
		{"Worker Linux hostname", &p.Worker.Hostname},
		{"Worker IPv4 address", &p.Worker.Address},
		{"Worker SSH fingerprint", &p.Worker.Fingerprint},
	} {
		fmt.Fprint(stdout, field.label+": ")
		value, err := read()
		if err != nil {
			return p, err
		}
		*field.value = strings.TrimSpace(value)
	}
	fmt.Fprint(stdout, "Allow teardown of this workload without a recovery backup? Type yes to continue: ")
	answer, err := read()
	if err != nil {
		return p, err
	}
	p.DestroyWithoutBackup = strings.TrimSpace(answer) == "yes"
	return p, validateInstallation(p)
}

// A prepared extension can have an open commission claim. Re-running host
// preparation would refuse that claim; resume through the commission target.
func (d *installationDriver) additionPrepared() (bool, error) {
	prep := filepath.Join(d.management, "mgmt", "host-preparation")
	var staged, workload struct {
		AuthoritySHA string            `json:"authoritySHA256"`
		Inventories  map[string]string `json:"inventories"`
	}
	// These are engine receipts. Read only the fields needed to choose the next
	// operation; the commission and init targets authenticate the whole receipt.
	for _, item := range []struct {
		path string
		data any
	}{
		{filepath.Join(prep, "append.json"), &staged},
		{filepath.Join(prep, d.target, "prepared.json"), &workload},
	} {
		if err := trustedInstallationParents(filepath.Dir(item.path)); err != nil {
			return false, err
		}
		content, err := readPrivateInstallationFile(item.path)
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if err := json.Unmarshal(content, item.data); err != nil {
			return false, err
		}
	}
	inventory := staged.Inventories[d.target]
	return inventory != "" && inventory == workload.Inventories[d.target] && staged.AuthoritySHA == workload.AuthoritySHA, nil
}
