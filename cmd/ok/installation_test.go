package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/openkubes/ok-cluster/internal/installerrelease"
	"github.com/openkubes/ok-cluster/internal/lifecycle"
)

type installerTestTransport func(*http.Request) (*http.Response, error)

func (f installerTestTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestInstallationLocalPathOptOut(t *testing.T) {
	p := testInstallationProfile()
	if !p.localPathEnabled() {
		t.Fatal("fresh installations should enable local-path storage by default")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "installation.json")
	disabled, enabled := false, true
	explicit := p
	explicit.LocalPathStorage = &enabled
	if !sameInstallation(p, explicit) {
		t.Fatal("an explicit default must match an installation with the field omitted")
	}
	explicit.LocalPathStorage = &disabled
	if err := writeInstallationJSON(path, explicit, false); err != nil {
		t.Fatal(err)
	}
	loaded, err := readInstallation(path)
	if err != nil || loaded.localPathEnabled() || !sameInstallation(explicit, loaded) || sameInstallation(p, loaded) {
		t.Fatalf("the saved opt-out must bind this installation: %+v, %v", loaded, err)
	}
	explicit.LocalPathStorage = &enabled
	if err := writeInstallationJSON(path, explicit, true); err != nil {
		t.Fatal(err)
	}
	err = initInstallation(context.Background(), []string{"--file", path, "--no-local-path"}, strings.NewReader(""), io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "conflicts with local_path_storage") {
		t.Fatalf("conflicting local-path settings must fail before initialization: %v", err)
	}
}

func TestInstallationAcquiresAVerifiedRuntimeWithoutPreinstall(t *testing.T) {
	p := testInstallationProfile()
	digest, layout, trust := byohReleaseLayout(t, true, lifecycle.EngineMarkerFile, "oklab/lib/installation.py")
	p.Release = digest
	raw, err := os.ReadFile(filepath.Join(layout, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	var index installerrelease.Index
	if err := json.Unmarshal(raw, &index); err != nil {
		t.Fatal(err)
	}
	tags := map[string]string{}
	for _, manifest := range index.Manifests {
		tags[manifest.Annotations["org.opencontainers.image.ref.name"]] = manifest.Digest
	}
	requests := 0
	client := &http.Client{Transport: installerTestTransport(func(req *http.Request) (*http.Response, error) {
		requests++
		path := req.URL.Path
		if req.URL.Scheme != "https" || req.URL.Host != "ghcr.io" || !strings.HasPrefix(path, "/v2/openkubes/ok-installer/") {
			return nil, fmt.Errorf("unexpected registry request %s", req.URL)
		}
		ref, err := url.PathUnescape(filepath.Base(path))
		if err != nil {
			return nil, err
		}
		if tagged := tags[ref]; tagged != "" {
			ref = tagged
		}
		if !releaseDigest.MatchString(ref) {
			return nil, fmt.Errorf("unexpected release reference %s", ref)
		}
		body, err := os.Open(filepath.Join(layout, "blobs", "sha256", strings.TrimPrefix(ref, "sha256:")))
		if err != nil {
			return nil, err
		}
		header := make(http.Header)
		header.Set("Docker-Content-Digest", ref)
		return &http.Response{StatusCode: 200, Header: header, Body: body}, nil
	})}
	if err := ensureInstallationRuntime(p, io.Discard, false, client); err != nil {
		t.Fatal(err)
	}
	cache, err := installerrelease.DefaultCacheRoot()
	if err != nil {
		t.Fatal(err)
	}
	rec, _, err := installerrelease.Verify(cache, digest, runtime.GOOS+"/"+runtime.GOARCH, trust, time.Now())
	if err != nil || rec.IndexDigest != digest || requests == 0 {
		t.Fatalf("the cold pull did not produce the verified runtime: %v", err)
	}
	cold := requests
	if err := ensureInstallationRuntime(p, io.Discard, false, client); err != nil || requests != cold {
		t.Fatalf("the warm runtime was not reused after verification: %v", err)
	}
}

func testInstallationProfile() installationProfile {
	pin := func(ch string) string { return "SHA256:" + strings.Repeat(ch, 43) }
	return installationProfile{
		Format: installationFormat, Name: "demo", DestroyWithoutBackup: true,
		Management:   installationManagement{SSHHost: "192.0.2.10", APIAddress: "192.0.2.10", Fingerprint: pin("A")},
		ControlPlane: installationMachine{Hostname: "demo-cp", Address: "192.0.2.11", Fingerprint: pin("B")},
		Worker:       installationMachine{Hostname: "demo-worker", Address: "192.0.2.12", Fingerprint: pin("C")},
		Collector:    &installationCollector{SSHHost: "audit.example.test", Fingerprint: pin("D"), Path: "/srv/okx-audit"},
	}
}

func TestInstallationContextsKeepRuntimeBindingsAndEvidenceSeparate(t *testing.T) {
	first := installByohRelease(t, true, lifecycle.EngineMarkerFile, "oklab/lib/installation.py")
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "config"))
	legacy, err := installationProfilePath()
	if err != nil {
		t.Fatal(err)
	}
	p := testInstallationProfile()
	p.Release = "sha256:" + strings.Repeat("3", 64)
	if err := prepareInstallationDirectory(filepath.Dir(legacy), ""); err != nil {
		t.Fatal(err)
	}
	if err := publishInstallation(legacy, p); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(filepath.Dir(legacy), "teardown-evidence")
	if err := os.WriteFile(archive, []byte("retained"), 0o600); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(legacy)
	if err != nil {
		t.Fatal(err)
	}

	fresh := p
	fresh.Release = first
	fresh.Management.Fingerprint = "SHA256:" + strings.Repeat("Z", 43)
	next, err := installationProfileFor("next")
	if err != nil {
		t.Fatal(err)
	}
	if err := prepareInstallationDirectory(filepath.Dir(next), ""); err != nil {
		t.Fatal(err)
	}
	if err := publishInstallation(next, fresh); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := runInstallationContext([]string{"use", "next"}, &output); err != nil {
		t.Fatalf("new context: %v\n%s", err, &output)
	}
	active, err := installationProfilePath()
	if err != nil || active == legacy || installationContextName(active) != "next" {
		t.Fatalf("new context not active: %s %v", active, err)
	}
	got, err := readInstallation(active)
	if err != nil || got.Release != first || got.Management.Fingerprint != fresh.Management.Fingerprint {
		t.Fatalf("new profile was not independently pinned: %+v %v", got, err)
	}
	for path, want := range map[string][]byte{legacy: original, archive: []byte("retained")} {
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("historical state changed at %s: %v", path, err)
		}
	}
	if err := runInstallationContext([]string{"paths"}, &output); err != nil ||
		!strings.Contains(output.String(), "Verified runtime:") || !strings.Contains(output.String(), "Saved inputs: "+active) {
		t.Fatalf("cannot inspect context paths: %v\n%s", err, &output)
	}
	if err := activateInstallationContext("default"); err != nil {
		t.Fatal(err)
	}
	if active, err := installationProfilePath(); err != nil || active != legacy {
		t.Fatalf("cannot select original context: %s %v", active, err)
	}
	if _, err := installationProfileFor("../escape"); err == nil {
		t.Fatal("accepted a context outside the installation state")
	}
}

func TestActiveInstallationRoutesExplicitApproval(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "config"))
	t.Setenv("OK_CONTEXT", "")
	t.Setenv("PATH", filepath.Join(root, "empty-path"))
	path, err := installationProfileFor("protected")
	if err != nil {
		t.Fatal(err)
	}
	if err := prepareInstallationDirectory(filepath.Dir(path), ""); err != nil {
		t.Fatal(err)
	}
	profile := testInstallationProfile()
	profile.Release = "sha256:" + strings.Repeat("3", 64)
	if err := publishInstallation(path, profile); err != nil {
		t.Fatal(err)
	}
	if err := activateInstallationContext("protected"); err != nil {
		t.Fatal(err)
	}
	up := canonicalProductArguments([]string{"up", "--yes"})
	var output bytes.Buffer
	if err := dispatchContext(context.Background(), up, &output, &output); err == nil ||
		!strings.Contains(output.String()+" "+err.Error(), "ok up requires jq on the operator's PATH") {
		t.Fatalf("explicit approval did not reach the installation driver's preflight: %v\n%s", err, &output)
	}
	if err := dispatchContext(context.Background(), []string{"status", "--yes"}, io.Discard, io.Discard); err == nil ||
		err.Error() != "--yes is not available for ok status" {
		t.Fatalf("read-only status unexpectedly accepted approval: %v", err)
	}
}

func TestSharedManagementWorkloadContextsRejectSiblingAndManagementTargets(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_STATE_HOME", filepath.Join(root, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "config"))
	primary, err := installationProfileFor("shared")
	if err != nil {
		t.Fatal(err)
	}
	if err := prepareInstallationDirectory(filepath.Dir(primary), ""); err != nil {
		t.Fatal(err)
	}
	a := testInstallationProfile()
	a.Name, a.Release = "workload-a", "sha256:"+strings.Repeat("3", 64)
	b := a
	b.Name = "workload-b"
	second := filepath.Join(filepath.Dir(primary), "cluster-workload-b.json")
	for path, profile := range map[string]installationProfile{primary: a, second: b} {
		if err := publishInstallation(path, profile); err != nil {
			t.Fatal(err)
		}
	}
	var output bytes.Buffer
	for scope, path := range map[string]string{"workload-a": primary, "workload-b": second} {
		if err := runInstallationContext([]string{"use", "shared/" + scope}, &output); err != nil {
			t.Fatal(err)
		}
		if selected, actual, err := selectedInstallationProfile(); err != nil || actual != scope || selected != path {
			t.Fatalf("selected %q, %q: %v", selected, actual, err)
		}
		for _, cluster := range []string{"workload-a", "workload-b", "management"} {
			if cluster == scope {
				continue
			}
			for _, action := range []string{"up", "down", "status", "recover", "upgrade verify", "kubeconfig"} {
				args := append(strings.Fields(action), "--cluster", cluster)
				if err := run(args, &output, &output); err == nil || !strings.Contains(err.Error(), "active workload context selects") {
					t.Fatalf("%s unexpectedly reached lifecycle dispatch: %v", strings.Join(args, " "), err)
				}
			}
		}
	}
	for _, invalid := range []string{"shared/missing", "shared/management", "shared/../workload-b"} {
		if err := activateInstallationContext(invalid); err == nil {
			t.Fatalf("selected invalid workload context %q", invalid)
		}
	}
	if err := runInstallationContext(nil, &output); err != nil ||
		!strings.Contains(output.String(), "shared/workload-a · workload context") ||
		!strings.Contains(output.String(), "shared/workload-b · workload context") {
		t.Fatalf("cannot list workload contexts: %v\n%s", err, &output)
	}
	if err := activateInstallationContext("shared/workload-b"); err != nil {
		t.Fatal(err)
	}
	b.Management.APIAddress = "192.0.2.99"
	if err := writeInstallationJSON(second, b, true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := selectedInstallationProfile(); err == nil || !strings.Contains(err.Error(), "no longer matches") {
		t.Fatalf("accepted shared management identity drift: %v", err)
	}
}

func TestInventoryWizardRetainsDigestWithoutRepromptingForHosts(t *testing.T) {
	p := testInstallationProfile()
	p.ControlPlane, p.Worker, p.Collector = installationMachine{}, installationMachine{}, nil
	p.InventorySHA256 = guidedDigest([]byte("provided native inventory"))
	input := strings.Join([]string{p.Name, p.Management.APIAddress, "", p.Management.Fingerprint, ""}, "\n")
	var output bytes.Buffer
	got, err := promptInstallationWithDraft(context.Background(), strings.NewReader(input), &output, p, func(draft installationProfile) error {
		if draft.InventorySHA256 != p.InventorySHA256 {
			t.Fatal("draft lost the inventory snapshot binding")
		}
		return nil
	})
	if err != nil || !sameInstallation(got, p) || strings.Contains(output.String(), "Control-plane Linux hostname") ||
		strings.Contains(output.String(), "Type ok") || strings.Contains(output.String(), "Type yes") ||
		strings.Contains(output.String(), "Audit collector SSH") {
		t.Fatalf("inventory wizard produced %+v: %v\n%s", got, err, &output)
	}
}

func TestInstallationWizardAndPrivateConfiguration(t *testing.T) {
	p := testInstallationProfile()
	input := strings.Join([]string{p.Name, p.Management.APIAddress, "", p.Management.Fingerprint,
		p.ControlPlane.Hostname, p.ControlPlane.Address, p.ControlPlane.Fingerprint,
		p.Worker.Hostname, p.Worker.Address, p.Worker.Fingerprint,
		p.Collector.SSHHost, p.Collector.Fingerprint, "", "", ""}, "\n")
	var output bytes.Buffer
	got, err := promptInstallationWithDraft(context.Background(), strings.NewReader(input), &output,
		installationProfile{Collector: &installationCollector{}}, func(installationProfile) error { return nil })
	if err != nil || !sameInstallation(got, p) {
		t.Fatalf("wizard produced %+v: %v\n%s", got, err, &output)
	}
	path := filepath.Join(t.TempDir(), "profile.json")
	p.Release = "sha256:" + strings.Repeat("a", 64)
	if err := publishInstallation(path, p); err != nil {
		t.Fatal(err)
	}
	loaded, err := readInstallation(path)
	if err != nil || !sameInstallation(p, loaded) {
		t.Fatalf("persisted profile differs: %v", err)
	}
	p.Name = "other"
	if err := publishInstallation(path, p); err == nil {
		t.Fatal("an existing installation was overwritten")
	}
	p.Worker.Fingerprint = p.ControlPlane.Fingerprint
	if err := validateInstallation(p); err == nil {
		t.Fatal("shared SSH identity was accepted")
	}
}

func TestInstallationOrchestratesExistingTargets(t *testing.T) {
	for _, mode := range []struct{ name, protection, installed, reported, message, other string }{
		{"guard", "guard", "protected", "guard", "Kubernetes is ready with Guard protection", "Protection: none."},
		{"none", "", "ready", "none", "Kubernetes is ready without Guard protection (protection: none)", "register with Guard"},
		// A workload of a release that protects every workload reports no mode.
		{"legacy", "", "protected", "", "Kubernetes is ready with Guard protection", "without Guard protection"},
	} {
		protection, installed, reported, message, other := mode.protection, mode.installed, mode.reported, mode.message, mode.other
		t.Run(mode.name, func(t *testing.T) {
			p := testInstallationProfile()
			p.Protection = protection
			p.Release = installByohRelease(t, true, lifecycle.EngineMarkerFile, "oklab/lib/installation.py")
			stateRoot, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("XDG_STATE_HOME", stateRoot)
			path, err := installationProfilePath()
			if err != nil {
				t.Fatal(err)
			}
			if err := prepareInstallationDirectory(filepath.Dir(path), ""); err != nil {
				t.Fatal(err)
			}
			if err := publishInstallation(path, p); err != nil {
				t.Fatal(err)
			}
			(&fakeTerminal{answers: []string{"ok\n"}}).install(t)
			var out bytes.Buffer
			driver, err := newInstallationDriver(context.Background(), "up", path, p, byohFlags{}, strings.NewReader(""), &out, &out)
			if err != nil {
				t.Fatal(err)
			}
			defer driver.run.close()
			observed := lifecycle.InstallationInfo{Management: "absent", Workload: "absent"}
			var launches, relays []string
			fake := fakeEngine(t, nil, &launches, &relays, map[string]engineScript{
				"init": func(e *engineRun) error {
					dir := strings.TrimPrefix(e.args[2], "WORKSPACE=")
					if dir == driver.management {
						observed.Management = "configured"
					} else {
						observed.Workload = "configured"
					}
					if err := os.Mkdir(dir, 0o700); err != nil {
						return err
					}
					if err := os.Symlink(filepath.Join(installedReleaseDir(p.Release), "oklab", "Makefile"), filepath.Join(dir, "Makefile")); err != nil {
						return err
					}
					if err := os.WriteFile(filepath.Join(dir, "day0.yaml"), []byte("kind: workload\n"), 0o600); err != nil {
						return err
					}
					return e.finish("success", 0, nil)
				},
				"installation-info": func(e *engineRun) error {
					if observed.Workload == "configured" {
						raw, err := os.ReadFile(filepath.Join(driver.workload, "day0.yaml"))
						if err != nil {
							return err
						}
						if strings.Contains(string(raw), "administrator:") {
							observed.Workload = "authorized"
						}
					}
					return e.finish("success", 0, map[string]any{"installation": observed})
				},
				"bootstrap": func(e *engineRun) error {
					observed.Management = "ready"
					return e.finish("success", 0, nil)
				},
				"installation-authority": func(e *engineRun) error {
					observed.Authority = true
					return e.finish("success", 0, nil)
				},
				"authorize": func(e *engineRun) error {
					binding := lifecycle.Binding{Workload: p.Name, SHA256: strings.Repeat("a", 64), Day0Path: filepath.Join(driver.workload, "day0.yaml")}
					return e.finish("success", 0, map[string]any{"administrator_binding": binding})
				},
				"up": func(e *engineRun) error {
					observed.Workload, observed.Protection = installed, reported
					return e.finish("success", 0, nil)
				},
				"destroy": func(e *engineRun) error {
					switch observed.Workload {
					case installed: // the first workload teardown is interrupted
						observed.Workload = "tearing-down"
						return e.finish("failed", 1, nil)
					case "tearing-down":
						observed.Workload = "removed"
					default:
						observed.Management = "removed"
					}
					return e.finish("success", 0, nil)
				},
				"recover": func(e *engineRun) error {
					return e.finish("success", 0, nil)
				},
			})
			driver.run.start = func(launch installerrelease.Launch, dir string, stdin io.Reader, stdout, stderr io.Writer) error {
				launch.Args = append(append([]string(nil), launch.Args[:1]...), launch.Args[3:]...)
				return fake(launch, dir, stdin, stdout, stderr)
			}
			check := func(action func() error, want ...string) {
				t.Helper()
				launches = nil
				if err := action(); err != nil || !reflect.DeepEqual(launches, want) {
					t.Fatalf("engine targets %v (want %v): %v\n%s", launches, want, err, &out)
				}
			}
			check(driver.initialize, "init")
			check(driver.up, "installation-info", "bootstrap", "hosts-plan", "hosts-prepare", "installation-authority",
				"commission", "init", "authorize", "installation-info", "up", "installation-info")
			if strings.Contains(out.String(), "--workspace") {
				t.Fatal("the guided handoff asked the operator to supply an internal workspace")
			}
			if !strings.Contains(out.String(), message) || strings.Contains(out.String(), other) {
				t.Fatalf("installation output does not state the actual protection (%s):\n%s", message, &out)
			}
			check(driver.up, "installation-info", "bootstrap", "up", "installation-info")
			check(driver.status, "installation-info", "lifecycle-status", "lifecycle-status")
			observed.Workload = "installing"
			check(driver.recover, "installation-info", "up")
			fail := func(action func() error, reason string, want ...string) {
				t.Helper()
				launches = nil
				if err := action(); err == nil || !strings.Contains(err.Error(), reason) || !reflect.DeepEqual(launches, want) {
					t.Fatalf("engine targets %v (want %v): %v\n%s", launches, want, err, &out)
				}
			}
			fail(driver.down, "", "installation-info", "destroy")
			if reported == "none" {
				// The engine has no recover target for protection: none; the teardown continues through ok down.
				fail(driver.recover, "continue it with ok down", "installation-info")
			} else {
				check(driver.recover, "installation-info", "recover")
			}
			check(driver.down, "installation-info", "destroy", "destroy")
			check(driver.down, "installation-info")
		})
	}
}

func TestInstallationProtectionChoice(t *testing.T) {
	for _, value := range []string{"", "none", "guard"} {
		p := testInstallationProfile()
		p.Protection = value
		if err := validateInstallation(p); err != nil {
			t.Fatalf("protection %q refused: %v", value, err)
		}
	}
	for _, value := range []string{"Guard", "off", " none"} {
		p := testInstallationProfile()
		p.Protection = value
		if err := validateInstallation(p); err == nil {
			t.Fatalf("protection %q accepted", value)
		}
	}
	legacy := testInstallationProfile()
	encoded, err := json.Marshal(legacy)
	if err != nil || strings.Contains(string(encoded), "protection") {
		t.Fatalf("a profile without the choice must encode as before: %s %v", encoded, err)
	}
}

func TestInstallationWizardRetainsPartialInputs(t *testing.T) {
	p := testInstallationProfile()
	p.Collector = nil
	draft := filepath.Join(t.TempDir(), "draft.json")
	input := strings.Join([]string{p.Name, p.Management.APIAddress, "", p.Management.Fingerprint, ""}, "\n")
	save := func(value installationProfile) error { return writeInstallationJSON(draft, value, true) }
	if _, err := promptInstallationWithDraft(context.Background(), strings.NewReader(input), io.Discard, installationProfile{}, save); !errors.Is(err, io.EOF) {
		t.Fatalf("expected interruption, got %v", err)
	}
	var saved installationProfile
	if err := readInstallationJSON(draft, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Name != p.Name || saved.Management != p.Management || saved.ControlPlane.Hostname != "" {
		t.Fatalf("unexpected draft: %+v", saved)
	}
	resume := strings.Join([]string{"", "", "", "", p.ControlPlane.Hostname, p.ControlPlane.Address, p.ControlPlane.Fingerprint,
		p.Worker.Hostname, p.Worker.Address, p.Worker.Fingerprint, "", ""}, "\n")
	if got, err := promptInstallationWithDraft(context.Background(), strings.NewReader(resume), io.Discard, saved, save); err != nil || !sameInstallation(got, p) {
		t.Fatalf("resumed wizard produced %+v: %v", got, err)
	}
}

func TestNamedWorkloadRejectsForeignWorkspace(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d := installationDriver{profile: filepath.Join(root, "profile.json"), management: filepath.Join(root, "management")}
	ws := filepath.Join(root, "second")
	if err := os.Mkdir(ws, 0o700); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(ws, "day0.yaml")
	write := func(management string) {
		t.Helper()
		if err := os.WriteFile(config, []byte("kind: workload\nlab: second\nmanagement:\n  workspace: "+management+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(root, "foreign"))
	if _, err := d.selectWorkload("second"); err == nil {
		t.Fatal("accepted a workload bound to a different management workspace")
	}
	write(d.management)
	if got, err := d.selectWorkload("second"); err != nil || got != ws {
		t.Fatalf("could not select the configured workload: %q, %v", got, err)
	}
}

func TestLocalAuditWizardKeepsCollectorOutsideTheWorkload(t *testing.T) {
	p := testInstallationProfile()
	p.Collector = &installationCollector{SSHHost: "localhost", Path: "/srv/okx-audit"}
	operatorPin := "SHA256:" + strings.Repeat("D", 43)
	input := strings.Join([]string{p.Name, p.Management.APIAddress, "", p.Management.Fingerprint,
		p.ControlPlane.Hostname, p.ControlPlane.Address, p.ControlPlane.Fingerprint,
		p.Worker.Hostname, p.Worker.Address, p.Worker.Fingerprint,
		operatorPin, "", "yes", "ok", ""}, "\n")
	got, err := promptInstallationWithDraft(context.Background(), strings.NewReader(input), io.Discard, p, func(installationProfile) error { return nil })
	if err != nil || got.Collector.SSHHost != "localhost" || got.Collector.Fingerprint != operatorPin {
		t.Fatalf("operator audit was not configured: %+v, %v", got.Collector, err)
	}
	got.Collector.Fingerprint = got.Management.Fingerprint
	if err := validateInstallation(got); err == nil {
		t.Fatal("accepted the management host identity as the independent collector")
	}
}

func TestAdditionResumesOnlyItsPreparedAuthority(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d := installationDriver{management: filepath.Join(root, "management"), target: "second"}
	prep := filepath.Join(d.management, "mgmt", "host-preparation")
	if err := os.MkdirAll(filepath.Join(prep, "second"), 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(path, contents string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(prep, path), []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("second/prepared.json", `{"authoritySHA256":"original","inventories":{"second":"verified"}}`)
	write("append.json", `{"authoritySHA256":"other","inventories":{"second":"verified","third":"foreign"}}`)
	if ok, err := d.additionPrepared(); err != nil || ok {
		t.Fatalf("another extension was selected: %v, %v", ok, err)
	}
	write("append.json", `{"authoritySHA256":"original","inventories":{"second":"verified"}}`)
	if ok, err := d.additionPrepared(); err != nil || !ok {
		t.Fatalf("matching staged extension was not selected: %v, %v", ok, err)
	}
}
