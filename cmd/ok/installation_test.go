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

func TestInstallationWizardAndPrivateConfiguration(t *testing.T) {
	p := testInstallationProfile()
	input := strings.Join([]string{p.Name, p.Management.APIAddress, "", p.Management.Fingerprint,
		p.ControlPlane.Hostname, p.ControlPlane.Address, p.ControlPlane.Fingerprint,
		p.Worker.Hostname, p.Worker.Address, p.Worker.Fingerprint,
		p.Collector.SSHHost, p.Collector.Fingerprint, "", "", "yes", "ok", ""}, "\n")
	var output bytes.Buffer
	got, err := promptInstallation(context.Background(), strings.NewReader(input), &output)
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
	p := testInstallationProfile()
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
			observed.Workload = "protected"
			return e.finish("success", 0, nil)
		},
		"destroy": func(e *engineRun) error {
			if observed.Workload == "protected" {
				observed.Workload = "removed"
			} else {
				observed.Management = "removed"
			}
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
		"commission", "init", "authorize", "installation-info", "up")
	if strings.Contains(out.String(), "--workspace") {
		t.Fatal("the guided handoff asked the operator to supply an internal workspace")
	}
	check(driver.up, "installation-info", "bootstrap", "up")
	check(driver.status, "installation-info", "lifecycle-status", "lifecycle-status")
	observed.Workload = "installing"
	check(driver.recover, "installation-info", "up")
	check(driver.down, "installation-info", "destroy", "destroy")
	check(driver.down, "installation-info")
}

func TestInstallationWizardRetainsPartialInputs(t *testing.T) {
	p := testInstallationProfile()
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
		p.Worker.Hostname, p.Worker.Address, p.Worker.Fingerprint, p.Collector.SSHHost, p.Collector.Fingerprint, "", "", "yes", "ok", ""}, "\n")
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
