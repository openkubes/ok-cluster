package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const isolatedSSHMessage = "OpenKubes CLI unit tests must use an SSH fixture"

func TestMain(m *testing.M) {
	root, err := os.MkdirTemp("/tmp", "ok-cli-tests.")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	exit := 1
	if err := isolateUnitTests(root); err != nil {
		fmt.Fprintln(os.Stderr, err)
	} else {
		exit = m.Run()
	}
	if err := os.RemoveAll(root); err != nil {
		fmt.Fprintln(os.Stderr, err)
		exit = 1
	}
	os.Exit(exit)
}

func isolateUnitTests(root string) error {
	root, err := filepath.EvalSymlinks(root)
	if err != nil {
		return err
	}
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		switch {
		case strings.HasPrefix(name, "OK_"), strings.HasPrefix(name, "OKC_"),
			strings.HasPrefix(name, "OKLAB_"), strings.HasPrefix(name, "OKX_"),
			strings.HasPrefix(name, "SSH_"), strings.HasPrefix(name, "TALOS_"),
			strings.HasPrefix(name, "KUBERNETES_SERVICE_"), name == "KUBECONFIG":
			if err := os.Unsetenv(name); err != nil {
				return err
			}
		}
	}
	for name, directory := range map[string]string{
		"HOME": "home", "XDG_CONFIG_HOME": "config", "XDG_DATA_HOME": "data",
		"XDG_STATE_HOME": "state", "XDG_CACHE_HOME": "cache", "TMPDIR": "tmp",
	} {
		path := filepath.Join(root, directory)
		if err := os.Mkdir(path, 0o700); err != nil {
			return err
		}
		if err := os.Setenv(name, path); err != nil {
			return err
		}
	}
	bin := filepath.Join(root, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		return err
	}
	block := "#!/bin/sh\nprintf '%s\\n' '" + isolatedSSHMessage + "' >&2\nexit 97\n"
	for _, name := range []string{"ssh", "scp", "sftp"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(block), 0o700); err != nil {
			return err
		}
	}
	return os.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestBareUpIgnoresInheritedInstallationAndSSH(t *testing.T) {
	const inherited = "OPENCUBES_BARE_UP_TEST_INHERITED_ROOT"
	if outside := os.Getenv(inherited); outside != "" {
		for _, name := range []string{"HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "TMPDIR"} {
			path := os.Getenv(name)
			canonical, err := filepath.EvalSymlinks(path)
			same, relErr := filepath.Rel(outside, path)
			if err != nil || canonical != path || relErr != nil || !strings.HasPrefix(same, ".."+string(filepath.Separator)) {
				t.Fatalf("%s escaped the canonical test root: %q", name, path)
			}
		}
		for _, name := range []string{"OK_CONTEXT", "OKLAB_WORKSPACE", "TALOS_INFRA_KUBECONFIG", "KUBECONFIG", "SSH_AUTH_SOCK"} {
			if _, present := os.LookupEnv(name); present {
				t.Fatalf("inherited target or credential variable %s is present", name)
			}
		}
		if name, err := activeInstallationContext(); err != nil || name != "default" {
			t.Fatalf("inherited installation is reachable: %s (%v)", name, err)
		}
		var stdout, stderr bytes.Buffer
		if err := run([]string{"up"}, &stdout, &stderr); err != nil || stderr.Len() != 0 || !strings.Contains(stdout.String(), "Usage:") {
			t.Fatalf("bare up selected the lifecycle instead of help: %v\n%s\n%s", err, &stdout, &stderr)
		}
		probe, err := exec.Command("ssh", "management.invalid").CombinedOutput()
		var status *exec.ExitError
		if !errors.As(err, &status) || status.ExitCode() != 97 || string(probe) != isolatedSSHMessage+"\n" {
			t.Fatalf("SSH did not select the test guard: %v, %q", err, probe)
		}
		return
	}

	outside := t.TempDir()
	profile := testInstallationProfile()
	profile.Release = "sha256:" + strings.Repeat("a", 64)
	config := filepath.Join(outside, "config", "ok", "installations")
	state := filepath.Join(outside, "state", "ok")
	saved := contextProfile(state, "existing-management")
	for _, dir := range []string{config, filepath.Dir(saved)} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(config, "active"), []byte("existing-management\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := publishInstallation(saved, profile); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(outside, "config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(outside, "state"))
	if path, err := installationProfilePath(); err != nil || path != saved {
		t.Fatalf("poisoned fixture does not select the saved management profile: %q (%v)", path, err)
	}

	command := exec.Command(os.Args[0], "-test.run=^TestBareUpIgnoresInheritedInstallationAndSSH$")
	command.Env = append(os.Environ(),
		inherited+"="+outside, "HOME="+filepath.Join(outside, "home"),
		"XDG_DATA_HOME="+filepath.Join(outside, "data"), "XDG_CACHE_HOME="+filepath.Join(outside, "cache"),
		"TMPDIR="+outside, "OK_CONTEXT=existing-management", "OKLAB_WORKSPACE="+outside,
		"TALOS_INFRA_KUBECONFIG="+saved, "KUBECONFIG="+saved, "SSH_AUTH_SOCK="+filepath.Join(outside, "agent"))
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("test subprocess reached inherited state or SSH: %v\n%s", err, output)
	}
}
