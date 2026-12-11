package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/openkubes/ok-cluster/internal/cliux"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/term"
)

var destroyClusterName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

type destroyClusterRuntime struct {
	input       io.Reader
	interactive bool
	execute     func(context.Context, string, []string, io.Writer, io.Writer) error
}

type destroyLifecycleError struct{ cause error }

func (err *destroyLifecycleError) Error() string {
	return "teardown incomplete or interrupted; preserve durable state, no automatic retry: " + err.cause.Error()
}

func (err *destroyLifecycleError) Unwrap() error { return err.cause }

func runDestroyCluster(ctx context.Context, arguments []string, stdout, stderr io.Writer) error {
	return runDestroyClusterWithRuntime(ctx, arguments, stdout, stderr, destroyClusterRuntime{
		input: os.Stdin, interactive: term.IsTerminal(int(os.Stdin.Fd())),
		execute: executeLifecycleTeardown,
	})
}

func runDestroyClusterWithRuntime(ctx context.Context, arguments []string, stdout, stderr io.Writer, runtime destroyClusterRuntime) error {
	if len(arguments) == 0 {
		return errors.New("usage: ok cluster destroy <name> [flags]; see --help")
	}
	name := arguments[0]
	if err := validateDestroyName(name); err != nil {
		return err
	}
	flags := flag.NewFlagSet("ok cluster destroy", flag.ContinueOnError)
	flags.SetOutput(stderr)
	root := flags.String("lifecycle-root", "", "Trusted ok-cluster checkout (saved path, otherwise current directory)")
	clusterDir := flags.String("cluster-dir", "", "Explicit render/evidence directory (otherwise discover managed preparation or saved inventory)")
	management := flags.String("management-kubeconfig", "", "Explicit management kubeconfig (required)")
	provider := flags.String("provider-kubeconfig", "", "Explicit provider kubeconfig (required)")
	topology := flags.String("topology", "split-plane", "same-plane (explicit opt-in) or split-plane")
	okLinux := flags.String("ok-linux-path", "", "ok-linux checkout (default: sibling of lifecycle-root)")
	configFile := flags.String("config", "", "Local path configuration file (default: user configuration directory/ok/config.json)")
	if err := flags.Parse(arguments[1:]); err != nil {
		return err
	}
	if *topology != "same-plane" && *topology != "split-plane" {
		return errors.New("destroy topology must be explicitly same-plane or split-plane")
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional arguments; use ok cluster destroy <name> [flags]")
	}
	explicitEmpty := false
	flags.Visit(func(f *flag.Flag) {
		if f.Value.String() == "" {
			explicitEmpty = true
		}
	})
	if explicitEmpty {
		return errors.New("explicit path flags must not be empty")
	}
	configUsed := "none (explicit flags/current directory)"
	legacyDirectory := ""
	if *configFile != "" || *root == "" || *okLinux == "" || *clusterDir == "" || *management == "" || *provider == "" {
		path, err := localConfigPath(*configFile)
		if err != nil {
			return err
		}
		config, err := loadLocalConfig(path)
		if err != nil && !(os.IsNotExist(err) && *configFile == "") {
			return fmt.Errorf("cannot load local configuration %s: %w", path, err)
		}
		if err == nil && config.Format == localConfigFormatV2 {
			// A Same-Plane reference is never reused as one half of a split-plane
			// credential pair; this route needs both kubeconfigs explicitly.
			if *management == "" || *provider == "" {
				return fmt.Errorf("%s is a Same-Plane configuration; for clusters created by ok up use: ok destroy %s\n"+
					"  this route needs explicit --management-kubeconfig and --provider-kubeconfig", path, name)
			}
			err = os.ErrNotExist
		}
		if err == nil {
			configUsed = path
			for destination, value := range map[*string]string{root: config.LifecycleRoot, okLinux: config.OKLinuxPath,
				management: config.ManagementKubeconfig, provider: config.ProviderKubeconfig} {
				if *destination == "" {
					*destination = value
				}
			}
			if *clusterDir == "" {
				legacyDirectory = filepath.Join(config.ClustersDir, name)
			}
		}
	}
	if *management == "" || *provider == "" {
		return errors.New("destroy requires explicit --management-kubeconfig and --provider-kubeconfig, or paths saved by ok config init --topology split-plane; no default context is used")
	}
	if *root == "" {
		*root = "."
	}
	rootPath, err := filepath.Abs(*root)
	if err != nil {
		return err
	}
	script := filepath.Join(rootPath, "scripts", "talos_golden_lifecycle.py")
	if err := destroyRegularFile(script); err != nil {
		return fmt.Errorf("select a trusted current ok-cluster checkout with --lifecycle-root: %w", err)
	}
	var managedTargets *clusterIntentTargets
	if *clusterDir == "" {
		if legacyDirectory == "" {
			legacyDirectory = filepath.Join(rootPath, name)
		}
		*clusterDir, managedTargets, err = discoverDestroyDirectory(name, legacyDirectory)
		if err != nil {
			return err
		}
	}
	directory, err := filepath.Abs(*clusterDir)
	if err != nil {
		return err
	}
	if filepath.Base(directory) != name {
		return errors.New("--cluster-dir basename must match the cluster name")
	}
	managementPath, err := filepath.Abs(*management)
	if err != nil {
		return err
	}
	providerPath, err := filepath.Abs(*provider)
	if err != nil {
		return err
	}
	for _, path := range []string{managementPath, providerPath} {
		if err := destroyRegularFile(path); err != nil {
			return fmt.Errorf("explicit kubeconfig is unavailable: %w", err)
		}
	}
	if *topology == "split-plane" && managementPath == providerPath {
		return errors.New("management and provider must be separate kubeconfigs; this command supports split-plane teardown")
	}
	if err := verifyDestroyTargets(managedTargets, managementPath, providerPath); err != nil {
		return err
	}
	if *okLinux == "" {
		*okLinux = filepath.Join(filepath.Dir(rootPath), "ok-linux")
	}
	okLinuxPath, err := filepath.Abs(*okLinux)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !runtime.interactive {
		return errors.New("destroy requires interactive terminal input; piped confirmation and --yes/--force are not supported")
	}
	fmt.Fprintf(stdout, "Topology: %s\n", *topology)
	_, err = fmt.Fprintf(stdout, "Permanently delete cluster %q and its VM/storage data?\nManagement kubeconfig: %s\nProvider kubeconfig:   %s\nLifecycle checkout:    %s\nProfiles checkout:     %s\nPreserve local files:  %s\nPath configuration:    %s\n\nNo credential renewal, force deletion, rollback or automatic retry.\nSeparately installed runner authorities are not removed.\nType ok to delete, or no to cancel [no]: ",
		name, managementPath, providerPath, rootPath, okLinuxPath, directory, configUsed)
	if err != nil {
		return err
	}
	answer, err := readDestroyAnswer(ctx, runtime.input)
	if err != nil {
		return fmt.Errorf("confirmation interrupted; no lifecycle command started: %w", err)
	}
	switch {
	case strings.TrimSpace(answer) == "" || strings.TrimSpace(answer) == "no":
		_, err := fmt.Fprintln(stdout, "Cancelled. No lifecycle command started.")
		return err
	case cliux.Confirm(answer, "ok"):
	default:
		return errors.New("confirmation must be exactly ok or no; no lifecycle command started")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Recheck the effective targets after human review. Never change a user's
	// current-context or silently follow it to a different same-name cluster.
	if managedTargets != nil {
		currentDirectory, currentTargets, err := discoverDestroyDirectory(name, legacyDirectory)
		if err != nil || currentDirectory != directory || currentTargets == nil || *currentTargets != *managedTargets {
			return errors.New("managed selection changed during confirmation; no teardown")
		}
	}
	if err := verifyDestroyTargets(managedTargets, managementPath, providerPath); err != nil {
		return err
	}
	args := []string{script, "--teardown", "--cluster", name, "--cluster-dir", directory,
		"--kubeconfig", managementPath, "--provider-kubeconfig", providerPath,
		"--ok-linux-path", okLinuxPath, "--preserve-local", "--confirm", "yes"}
	if *topology == "same-plane" {
		args = append(args, "--topology", "same-plane")
	}
	if err := runtime.execute(ctx, rootPath, args, stdout, stderr); err != nil {
		return &destroyLifecycleError{cause: err}
	}
	// The lifecycle owner observes convergence and persists its outcome. Do not
	// synthesize a CLI success receipt merely from a successful child invocation.
	return nil
}

func validateDestroyName(name string) error {
	if len(name) > 63 || !destroyClusterName.MatchString(name) || name == "default" || strings.HasPrefix(name, "kube-") {
		return errors.New("cluster name must be a non-reserved Kubernetes namespace name (lowercase, at most 63 characters)")
	}
	return nil
}

func destroyRegularFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("not a regular file: %s", path)
	}
	return nil
}

func readDestroyAnswer(ctx context.Context, input io.Reader) (string, error) {
	type response struct {
		line string
		err  error
	}
	result := make(chan response, 1)
	go func() {
		line, err := bufio.NewReader(io.LimitReader(input, 1025)).ReadString('\n')
		result <- response{line, err}
	}()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case answer := <-result:
		if len(answer.line) > 1024 {
			return "", errors.New("confirmation too long")
		}
		return answer.line, answer.err
	}
}

func executeLifecycleTeardown(ctx context.Context, root string, arguments []string, stdout, stderr io.Writer) error {
	command := exec.CommandContext(ctx, "python3", arguments...)
	command.Dir = root
	command.Stdout, command.Stderr = stdout, stderr
	// No inherited stdin: only the CLI's explicit confirmation can authorize the
	// invocation. Python receives --confirm yes after (and only after) that gate.
	command.Stdin = nil
	return command.Run()
}

func cliExitCode(err error) int {
	// Preserve child status only for this new delegation surface. Existing
	// commands keep their established exit status of 2 on errors.
	var destroy *destroyLifecycleError
	if !errors.As(err, &destroy) {
		return 2
	}
	var status interface{ ExitCode() int }
	if errors.As(destroy.cause, &status) && status.ExitCode() > 0 && status.ExitCode() < 256 {
		return status.ExitCode()
	}
	return 2
}

func writeDestroyHelp(output io.Writer) {
	fmt.Fprint(output, `Destroy a cluster interactively

Usage:
  ok destroy <name>                  # a cluster created by ok up (Same-Plane)
  ok destroy cluster <name> [flags]  # same as ok cluster destroy <name>

Run "ok destroy <name> --help" or "ok cluster destroy --help" for required
inputs and confirmation rules.
`)
}

func writeDestroyClusterHelp(output io.Writer) {
	fmt.Fprint(output, `Destroy one explicitly selected topology through the existing Python lifecycle

Usage:
  ok cluster destroy <name>                 # after ok config init
  ok cluster destroy <name> --management-kubeconfig <file> --provider-kubeconfig <file> [flags]

Compatibility alias: ok destroy cluster <name> [same flags]

Inputs:
  --lifecycle-root          Trusted current ok-cluster checkout (default: current directory)
  --cluster-dir             Explicit render/evidence directory (normally discovered)
  --management-kubeconfig   Explicit management kubeconfig; never the default context
  --provider-kubeconfig     Explicit provider kubeconfig
  --topology                split-plane (compatibility default) or explicit same-plane
  --ok-linux-path           Profile checkout (default: sibling of lifecycle-root)
  --config                  Local path configuration file (default: OS user config directory/ok/config.json)

Same-plane M2b requires --topology same-plane, original preparation/provisioned
UID evidence and matching management/provider API identities. It never falls back
to legacy single-plane cleanup. Split-plane still requires distinct planes.

Run "ok config init --help" to save all five paths once. Saved paths fill omitted
flags only; explicit flags override them. Without --cluster-dir, discover the private
ok up preparation first; otherwise use <clustersDir>/<name> (or <lifecycle-root>/<name>).
If managed and legacy directories both exist, stop and request --cluster-dir.
Managed discovery checks bound name and management/provider target identities locally;
changed/missing targets or incomplete metadata stop before confirmation, without fallback.
Terminal create outcomes and expired create credentials do not prevent discovery.
A malformed existing configuration fails closed; explicit --config never falls back if missing.
With all five path flags explicit, no default configuration is read.
Create runtime credentials are never imported from this path configuration.

Confirmation:
  An interactive terminal is required. Type exactly ok to delete, or no to cancel.
  Empty input cancels; EOF, invalid answers and interruption never start teardown.
  There is no --yes or --force, and no piped confirmation.

Safety:
  Before confirmation, only local paths are checked; no lifecycle process or API is opened.
  After ok, exactly one Python --teardown invocation performs the existing durable,
  UID-bound lifecycle checks and convergence observations. Local files are always preserved.
  No credential renewal, forced finalizers, rollback or automatic retry is added.
  Separately installed runner authorities are not removed. A failed/interrupted run
  remains incomplete; do not infer success from command execution alone.

Requires Python 3 with PyYAML, kubectl, a trusted current lifecycle checkout and its
ok-linux profile dependency. The binary alone does not bundle that lifecycle runtime.
`)
}
