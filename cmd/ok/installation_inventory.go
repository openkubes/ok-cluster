package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

const maxInstallationInventory = 8 * 1024 * 1024

func installationInventoryPath(dir, digest string) string {
	return filepath.Join(dir, "hosts-"+strings.TrimPrefix(digest, "sha256:")+".yaml")
}

func saveInstallationInventory(dir, digest string, source []byte) error {
	path := installationInventoryPath(dir, digest)
	content, err := readInstallationFile(path, 0o077, maxInstallationInventory)
	if errors.Is(err, os.ErrNotExist) {
		return writeInstallationFile(path, source, false)
	}
	if err != nil {
		return err
	}
	if guidedDigest(content) != digest {
		return errors.New("the saved hosts.yaml does not match the reviewed inventory")
	}
	return nil
}

// Only project workload names for the CLI. The authenticated OKLab runtime
// validates the complete hosts.yaml and uses its native host preparation.
func installationInventoryHasPool(path string, p installationProfile, name string) (bool, error) {
	if p.InventorySHA256 == "" {
		return false, nil
	}
	raw, err := readInstallationFile(installationInventoryPath(filepath.Dir(path), p.InventorySHA256), 0o077, maxInstallationInventory)
	if err != nil {
		return false, err
	}
	if guidedDigest(raw) != p.InventorySHA256 {
		return false, errors.New("the saved hosts.yaml does not match the installation profile")
	}
	var plan struct {
		Workloads map[string]yaml.Node
	}
	if err := yaml.Unmarshal(raw, &plan); err != nil {
		return false, err
	}
	_, ok := plan.Workloads[name]
	return ok, nil
}

func validateInstallationInventory(ctx context.Context, path string, p installationProfile, prefs byohFlags,
	stdin io.Reader, stdout, stderr io.Writer) error {
	// Validate with the selected runtime before publishing a binding that the
	// operator could otherwise neither resume nor correct.
	if err := ensureInstallationRuntime(p, stdout, prefs.json, nil); err != nil {
		return fmt.Errorf("%w; retry with %s", err, installationInitCommand(path))
	}
	dir := filepath.Dir(path)
	staged, err := os.CreateTemp(dir, ".inventory-profile-")
	if err != nil {
		return err
	}
	defer os.Remove(staged.Name())
	if err := json.NewEncoder(staged).Encode(p); err != nil {
		staged.Close()
		return err
	}
	if err := staged.Close(); err != nil {
		return err
	}
	d, err := newInstallationDriver(ctx, "init", path, p, prefs, stdin, stdout, stderr)
	if err != nil {
		return err
	}
	defer d.run.close()
	return d.targetStep(dir, "installation-validate", "Validate hosts.yaml", "INSTALLATION_PROFILE="+staged.Name())
}
