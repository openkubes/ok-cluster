package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/openkubes/ok-cluster/internal/cliux"
	"github.com/openkubes/ok-cluster/internal/installerrelease"
	"github.com/openkubes/ok-cluster/internal/jsonstrict"
)

const installationFormat = "ok-installation/v1"
const installationUsage = "Usage: ok init [--audit-local | --file installation.json] [--verbose|--debug|--json]"

// Set by the release build from the approved immutable installer index.
var defaultInstallerDigest string

var (
	installationName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
	installationHost = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	hostFingerprint  = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
	officialVersion  = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)
)

type installationProfile struct {
	Format               string                 `json:"format"`
	Name                 string                 `json:"name"`
	Management           installationManagement `json:"management"`
	ControlPlane         installationMachine    `json:"control_plane"`
	Worker               installationMachine    `json:"worker"`
	Collector            *installationCollector `json:"collector,omitempty"`
	DestroyWithoutBackup bool                   `json:"destroy_without_backup"`
	Release              string                 `json:"release,omitempty"`
	DevelopmentRuntime   string                 `json:"development_runtime,omitempty"`
}

type installationManagement struct {
	SSHHost     string `json:"ssh_host"`
	APIAddress  string `json:"api_address"`
	Fingerprint string `json:"fingerprint"`
}

type installationMachine struct {
	Hostname    string `json:"hostname"`
	Address     string `json:"address"`
	Fingerprint string `json:"fingerprint"`
	Reboot      bool   `json:"reboot,omitempty"`
}

type installationCollector struct {
	SSHHost     string `json:"ssh_host"`
	Fingerprint string `json:"fingerprint"`
	Path        string `json:"path"`
}

func validateInstallation(p installationProfile) error {
	if p.Format != installationFormat {
		return fmt.Errorf("configuration format must be %s", installationFormat)
	}
	if !installationName.MatchString(p.Name) || p.Name[0] < 'a' || p.Name[0] > 'z' ||
		len(p.Name) > 31 || strings.HasPrefix(p.Name, "kube-") ||
		p.Name == "default" || p.Name == "management" {
		return errors.New("choose a dedicated cluster name of at most 31 lowercase letters, digits or hyphens")
	}
	if p.Release != "" && !releaseDigest.MatchString(p.Release) {
		return errors.New("runtime must be pinned by its SHA-256 digest")
	}
	if p.DevelopmentRuntime != "" {
		if err := cleanPath(p.DevelopmentRuntime); err != nil {
			return err
		}
		if p.Release == "" || p.Collector != nil {
			return errors.New("the isolated development runtime requires a tree digest and uses API audit snapshots")
		}
	} else if p.Collector == nil {
		return errors.New("specify an off-host audit collector for the signed runtime")
	}
	if !p.DestroyWithoutBackup {
		return errors.New("this installation requires an explicit choice of teardown without a backup")
	}
	if !installationHost.MatchString(p.Management.SSHHost) {
		return errors.New("enter the management SSH address as an IPv4 address or DNS name")
	}
	addresses := make(map[string]bool)
	for _, s := range []string{p.Management.APIAddress, p.ControlPlane.Address, p.Worker.Address} {
		ip, err := netip.ParseAddr(s)
		if err != nil || !ip.Is4() || ip.IsLoopback() || ip.IsMulticast() || ip.IsUnspecified() || addresses[s] {
			return errors.New("the management API, control-plane and worker addresses must be distinct routed IPv4 addresses")
		}
		addresses[s] = true
	}
	if p.Management.SSHHost == p.ControlPlane.Address || p.Management.SSHHost == p.Worker.Address {
		return errors.New("the management SSH address cannot be a workload host address")
	}
	if !installationName.MatchString(p.ControlPlane.Hostname) || !installationName.MatchString(p.Worker.Hostname) ||
		len(p.ControlPlane.Hostname) > 63 || len(p.Worker.Hostname) > 63 || p.ControlPlane.Hostname == p.Worker.Hostname {
		return errors.New("enter the two distinct Linux hostnames as DNS labels")
	}
	fingerprints := []string{p.Management.Fingerprint, p.ControlPlane.Fingerprint, p.Worker.Fingerprint}
	if c := p.Collector; c != nil {
		if !installationHost.MatchString(c.SSHHost) || addresses[c.SSHHost] ||
			strings.EqualFold(c.SSHHost, p.Management.SSHHost) {
			return errors.New("the audit collector needs a separate SSH IPv4 address or DNS name")
		}
		if err := cleanPath(c.Path); err != nil {
			return fmt.Errorf("audit archive directory: %w", err)
		}
		switch c.Path {
		case "/", "/etc", "/root", "/usr", "/var":
			return errors.New("specify a dedicated audit archive directory")
		}
		fingerprints = append(fingerprints, c.Fingerprint)
	}
	pins := make(map[string]bool)
	for _, pin := range fingerprints {
		if !hostFingerprint.MatchString(pin) || pins[pin] {
			return errors.New("every host needs a distinct, independently verified ED25519 SHA-256 fingerprint")
		}
		pins[pin] = true
	}
	return nil
}

func installationProfilePath() (string, error) {
	logDir, err := cliux.LogDir(os.Getenv)
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(logDir), "installation", "profile.json"), nil
}

func readInstallation(path string) (installationProfile, error) {
	var p installationProfile
	if err := readInstallationJSON(path, &p); err != nil {
		return p, err
	}
	return p, validateInstallation(p)
}

func readInstallationJSON(path string, value any) error {
	raw, err := readPrivateInstallationFile(path)
	if err != nil {
		return err
	}
	if err := jsonstrict.Decode(raw, value); err != nil {
		return fmt.Errorf("invalid installation configuration: %w", err)
	}
	return nil
}

func readPrivateInstallationFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || !privateConfigMode(info) || info.Size() > 64*1024 {
		return nil, errors.New("installation configuration must be a private regular file up to 64 KiB")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	current, err := file.Stat()
	if err != nil || !os.SameFile(info, current) {
		return nil, errors.New("installation configuration changed while opening")
	}
	raw, err := io.ReadAll(io.LimitReader(file, 64*1024+1))
	if err != nil || len(raw) > 64*1024 {
		return nil, errors.New("cannot read installation configuration")
	}
	return raw, nil
}

func sameInstallation(a, b installationProfile) bool {
	if (a.Collector == nil) != (b.Collector == nil) {
		return false
	}
	if a.Collector != nil && *a.Collector != *b.Collector {
		return false
	}
	a.Collector, b.Collector = nil, nil
	return a == b
}

func selectedInstallation(args []string) bool {
	for _, arg := range args {
		switch arg {
		case "--json", "--verbose", "--debug", "--help", "-h", "help":
		default:
			return false
		}
	}
	path, err := installationProfilePath()
	if err != nil {
		return false
	}
	_, err = os.Lstat(path)
	return !errors.Is(err, os.ErrNotExist)
}

// The signed release selection is a build input, never a tag, a cache directory
// name, or a setting read from the operator configuration.
func ensureInstallationRuntime(p installationProfile, out io.Writer, json bool, client *http.Client) error {
	if p.DevelopmentRuntime != "" {
		_, err := installerrelease.VerifyDevelopmentRuntime(p.DevelopmentRuntime, p.Release, runtime.GOOS+"/"+runtime.GOARCH)
		return err
	}
	if !releaseDigest.MatchString(p.Release) {
		return errors.New("this OK CLI build has no approved installer index for automatic installation")
	}
	cache, err := installerrelease.DefaultCacheRoot()
	if err != nil {
		return err
	}
	trust, err := installerTrustRoot()
	if err != nil {
		return err
	}
	platform := runtime.GOOS + "/" + runtime.GOARCH
	expected := ""
	if officialVersion.MatchString(version) && p.Release == defaultInstallerDigest {
		expected = version
	}
	if rec, _, err := installerrelease.Verify(cache, p.Release, platform, trust, time.Now()); err == nil {
		if expected != "" && rec.Version != expected {
			return fmt.Errorf("the installed runtime is %s, expected %s", rec.Version, expected)
		}
		return nil
	}
	ref, err := installerrelease.ParseReference("ghcr.io/openkubes/ok-installer@" + p.Release)
	if err != nil {
		return err
	}
	if !json {
		fmt.Fprintln(out, "Downloading and verifying the OpenKubes runtime")
	}
	_, err = installerrelease.Pull(ref, installerrelease.Options{
		CacheRoot: cache, Platform: platform, ExpectedVersion: expected, Trust: trust, HTTPClient: client,
	})
	return err
}

func initInstallation(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("ok init", flag.ContinueOnError)
	flags.SetOutput(stderr)
	input := flags.String("file", "", "private JSON installation configuration")
	localAudit := flags.Bool("audit-local", false, "use this Linux operator host as the audit collector")
	prefs := byohFlags{}
	flags.BoolVar(&prefs.verbose, "verbose", false, "show additional progress")
	flags.BoolVar(&prefs.debug, "debug", false, "show technical progress")
	flags.BoolVar(&prefs.json, "json", false, "write NDJSON")
	flags.Usage = func() { fmt.Fprintln(stderr, installationUsage) }
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || (hasFlag(args, "--file") && *input == "") || (*localAudit && *input != "") {
		return errors.New(installationUsage)
	}
	if *localAudit && runtime.GOOS != "linux" {
		return errors.New("local audit uses the Linux operator host; on this platform use a reachable Linux audit collector")
	}
	path, err := installationProfilePath()
	if err != nil {
		return err
	}
	if err := cleanPath(path); err != nil {
		return err
	}
	var requested installationProfile
	if *input != "" {
		requested, err = readInstallation(*input)
		if err != nil {
			return err
		}
		if requested.DevelopmentRuntime == "" && requested.Release != "" {
			return errors.New("omit release in the input file to use the signed release selected by this CLI")
		}
	}
	dir := filepath.Dir(path)
	if err := prepareInstallationDirectory(dir, requested.DevelopmentRuntime); err != nil {
		return err
	}
	unlock, err := lockInstallation(dir)
	if err != nil {
		return err
	}
	defer unlock()
	current, err := readInstallation(path)
	existing := err == nil
	if !existing && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	p := current
	draft := filepath.Join(dir, "draft.json")
	switch {
	case *input != "":
		p = requested
		if existing && p.DevelopmentRuntime == "" {
			p.Release = current.Release
		}
	case !existing:
		if !isTerminalReader(stdin) || prefs.json {
			return errors.New(installationUsage + "\nRun in a terminal or supply --file.")
		}
		if err := readInstallationJSON(draft, &p); err == nil {
			fmt.Fprintln(stdout, "Resuming installation setup. Review the saved defaults or enter a new value.")
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if *localAudit && (p.Collector == nil || p.Collector.SSHHost != "localhost") {
			p.Collector = &installationCollector{SSHHost: "localhost", Path: "/srv/okx-audit"}
		}
		p, err = promptInstallationWithDraft(ctx, stdin, stdout, p, func(draftProfile installationProfile) error {
			return writeInstallationJSON(draft, draftProfile, true)
		})
		if errors.Is(err, errWizardInterrupted) || errors.Is(err, io.EOF) {
			return errors.New("setup interrupted; run ok init to review the saved answers")
		}
		if err != nil {
			return err
		}
	}
	if *localAudit && (p.Collector == nil || p.Collector.SSHHost != "localhost") {
		return errors.New("the saved installation uses a different audit collector")
	}
	if p.Release == "" {
		p.Release = defaultInstallerDigest
	}
	if !releaseDigest.MatchString(p.Release) {
		return errors.New("this OK CLI build has no approved installer index for automatic installation")
	}
	if existing && !sameInstallation(p, current) {
		return errors.New("a different installation is already configured")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Save the reviewed inputs before any download or runtime invocation. A
	// failed or interrupted verification leaves the same inputs for ok init.
	if err := publishInstallation(path, p); err != nil {
		return err
	}
	if err := os.Remove(draft); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := ensureInstallationRuntime(p, stdout, prefs.json, nil); err != nil {
		return fmt.Errorf("%w; run ok init to continue with the saved configuration", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	driver, err := newInstallationDriver(ctx, "init", path, p, prefs, stdin, stdout, stderr)
	if err != nil {
		return err
	}
	defer driver.run.close()
	if _, err := driver.prepare(nil); err != nil {
		return err
	}
	return driver.initialize()
}
