package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/openkubes/ok-cluster/internal/cliux"
	"github.com/openkubes/ok-cluster/internal/installerrelease"
)

const installationContextUsage = "Usage: ok context [use <installation>[/<workload>] | paths]"

func validInstallationContext(name string) bool {
	return len(name) <= 63 && installationName.MatchString(name)
}

func splitInstallationSelection(name string) (installation, workload string, valid bool) {
	installation, workload, scoped := strings.Cut(name, "/")
	return installation, workload, validInstallationContext(installation) &&
		(!scoped || (validInstallationCluster(workload) && workload != "management"))
}

func installationStateRoot() (string, error) {
	logDir, err := cliux.LogDir(os.Getenv)
	return filepath.Dir(logDir), err
}

func installationContextConfig() (string, error) {
	root, err := okUpHome()
	return filepath.Join(root, "installations"), err
}

func activeInstallationContext() (string, error) {
	dir, err := installationContextConfig()
	if err != nil {
		return "", err
	}
	if err := trustedInstallationParents(dir); err != nil {
		return "", err
	}
	data, err := readPrivateInstallationFile(filepath.Join(dir, "active"))
	if errors.Is(err, os.ErrNotExist) {
		return "default", nil
	}
	if err != nil {
		return "", err
	}
	name := strings.TrimSuffix(string(data), "\n")
	if _, _, valid := splitInstallationSelection(name); !valid {
		return "", errors.New("invalid saved installation context; select one with ok context use <name>")
	}
	return name, nil
}

func contextProfile(root, name string) string {
	if name == "default" {
		return filepath.Join(root, "installation", "profile.json")
	}
	return filepath.Join(root, "installations", name, "profile.json")
}

func installationContextName(path string) string {
	dir := filepath.Dir(path)
	if filepath.Base(filepath.Dir(dir)) == "installations" {
		return filepath.Base(dir)
	}
	return "default"
}

func installationInitCommand(path string) string {
	return "ok init --context " + installationContextName(path)
}

func installationProfilePath() (string, error) {
	path, _, err := selectedInstallationProfile()
	return path, err
}

func selectedInstallationProfile() (string, string, error) {
	name, err := activeInstallationContext()
	if err != nil {
		return "", "", err
	}
	return resolveInstallationSelection(name)
}

func resolveInstallationSelection(name string) (string, string, error) {
	parent, workload, valid := splitInstallationSelection(name)
	if !valid {
		return "", "", errors.New(installationContextUsage)
	}
	path, err := installationProfileFor(parent)
	if err != nil {
		return "", "", err
	}
	if workload == "" {
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) && parent != "default" {
			return "", "", fmt.Errorf("active installation context %q is missing; use ok context use <name> or ok init --context %s", parent, parent)
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", "", err
		}
		return path, "", nil
	}
	if err := trustedInstallationParents(filepath.Dir(path)); err != nil {
		return "", "", err
	}
	profile, err := readInstallation(path)
	if err != nil {
		return "", "", err
	}
	if workload == profile.Name {
		return path, workload, nil
	}
	path = filepath.Join(filepath.Dir(path), "cluster-"+workload+".json")
	addition, err := readInstallation(path)
	if err != nil {
		return "", "", fmt.Errorf("workload %q is not configured in %q: %w", workload, parent, err)
	}
	if addition.Name != workload || addition.Management != profile.Management || addition.Release != profile.Release ||
		addition.DevelopmentRuntime != profile.DevelopmentRuntime {
		return "", "", errors.New("the workload context no longer matches its shared management and runtime")
	}
	return path, workload, nil
}

func installationProfileFor(name string) (string, error) {
	root, err := installationStateRoot()
	if err != nil {
		return "", err
	}
	if name == "" {
		name, err = activeInstallationContext()
		if err != nil {
			return "", err
		}
	}
	if !validInstallationContext(name) {
		return "", errors.New("use a context name of up to 63 lowercase letters, digits or hyphens")
	}
	return contextProfile(root, name), nil
}

func activateInstallationContext(name string) error {
	path, _, err := resolveInstallationSelection(name)
	if err != nil {
		return err
	}
	if err := trustedInstallationParents(filepath.Dir(path)); err != nil {
		return err
	}
	if _, err := readInstallation(path); err != nil {
		return fmt.Errorf("cannot select context %q: %w", name, err)
	}
	dir, err := installationContextConfig()
	if err != nil {
		return err
	}
	if err := prepareInstallationDirectory(dir, ""); err != nil {
		return err
	}
	return writeInstallationFile(filepath.Join(dir, "active"), []byte(name+"\n"), true)
}

func runInstallationContext(args []string, out io.Writer) error {
	if len(args) == 1 && args[0] == "paths" {
		return showInstallationPaths(out)
	}
	if len(args) == 2 && args[0] == "use" {
		if err := activateInstallationContext(args[1]); err != nil {
			return err
		}
		fmt.Fprintln(out, "Active installation context: "+args[1])
		return nil
	}
	if len(args) != 0 {
		return errors.New(installationContextUsage)
	}
	root, err := installationStateRoot()
	if err != nil {
		return err
	}
	active, err := activeInstallationContext()
	if err != nil {
		return err
	}
	names := []string{"default"}
	entries, err := os.ReadDir(filepath.Join(root, "installations"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() && entry.Name() != "default" && validInstallationContext(entry.Name()) {
			names = append(names, entry.Name())
		}
	}
	fmt.Fprintf(out, "CLI %s · active context %s\n", version, active)
	for _, name := range names {
		path := contextProfile(root, name)
		if err := trustedInstallationParents(filepath.Dir(path)); err != nil {
			return err
		}
		profile, err := readInstallation(path)
		if errors.Is(err, os.ErrNotExist) {
			if _, err := os.Lstat(filepath.Join(filepath.Dir(path), "draft.json")); err == nil {
				fmt.Fprintf(out, "%s · setup draft\n", name)
			}
			continue
		}
		if err != nil {
			return fmt.Errorf("context %q: %w", name, err)
		}
		fmt.Fprintf(out, "%s · %s · runtime %s\n", name, profile.Name, profile.Release)
		fmt.Fprintf(out, "%s/%s · workload context\n", name, profile.Name)
		workloads, err := os.ReadDir(filepath.Dir(path))
		if err != nil {
			return err
		}
		for _, file := range workloads {
			cluster := strings.TrimSuffix(strings.TrimPrefix(file.Name(), "cluster-"), ".json")
			if file.Name() == "cluster-"+cluster+".json" && validInstallationCluster(cluster) && cluster != "management" {
				contextName := name + "/" + cluster
				if _, _, err := resolveInstallationSelection(contextName); err != nil {
					return err
				}
				fmt.Fprintf(out, "%s · workload context\n", contextName)
			}
		}
	}
	return nil
}

func showInstallationPaths(out io.Writer) error {
	path, scope, err := selectedInstallationProfile()
	if err != nil {
		return err
	}
	config, err := installationContextConfig()
	if err != nil {
		return err
	}
	runtimeRoot, err := installerrelease.DefaultCacheRoot()
	if err != nil {
		return err
	}
	logs, err := cliux.LogDir(os.Getenv)
	if err != nil {
		return err
	}
	name := installationContextName(path)
	if scope != "" {
		name += "/" + scope
	}
	fmt.Fprintf(out, "CLI %s · context %s\nConfiguration: %s\nSaved inputs: %s\nInstallation state: %s\nLogs: %s\nEvidence: %s\nRuntime store: %s\n",
		version, name, config, path, filepath.Dir(path), logs, filepath.Join(filepath.Dir(logs), "runs"), runtimeRoot)
	fmt.Fprintf(out, "Temporary files: %s (downloads stage in the runtime store for atomic installation)\n", os.TempDir())
	if err := trustedInstallationParents(filepath.Dir(path)); err != nil {
		return err
	}
	p, err := readInstallation(path)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(out, "Runtime binding: no saved installation")
		return nil
	}
	if err != nil {
		return err
	}
	if p.InventorySHA256 != "" {
		fmt.Fprintln(out, "Saved inventory:", installationInventoryPath(filepath.Dir(path), p.InventorySHA256))
	}
	fmt.Fprintln(out, "Runtime binding:", p.Release)
	platform := runtime.GOOS + "/" + runtime.GOARCH
	if p.DevelopmentRuntime != "" {
		record, err := installerrelease.VerifyDevelopmentRuntime(p.DevelopmentRuntime, p.Release, platform)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "Verified development runtime: %s (OKLab %s)\n", p.DevelopmentRuntime, record.OKLabCommit)
		return nil
	}
	trust, err := installerTrustRoot()
	if err != nil {
		return err
	}
	record, dir, err := installerrelease.Verify(runtimeRoot, p.Release, platform, trust, time.Now())
	if err != nil {
		return fmt.Errorf("cannot verify the saved runtime locally: %w", err)
	}
	fmt.Fprintf(out, "Verified runtime: %s (version %s, OKLab %s)\n", dir, record.Version, record.OKLabCommit)
	return nil
}
