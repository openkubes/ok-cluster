package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/openkubes/ok-cluster/internal/installerrelease"
)

const byohTestCommit = "0123456789abcdef0123456789abcdef01234567"

// installByohRelease installs a signed test release whose runtime manifest is
// complete or not, and makes the CLI trust its key for the test.
func installByohRelease(t *testing.T, complete bool) string {
	t.Helper()
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	platform := runtime.GOOS + "/" + runtime.GOARCH
	tree := filepath.Join(t.TempDir(), "tree")
	missing := `[{"component":"BYOH_LOCK","dependency":"D-1"}]`
	if complete {
		missing = `[]`
	}
	for path, content := range map[string]string{
		"bin/make":            "#!/bin/sh\nexit 0\n",
		"oklab/Makefile":      "help:\n",
		"oklab/.oklab-commit": byohTestCommit + "\n",
		"ok-runtime.json": `{"format":"ok-installer-runtime/v1","platform":"` + platform + `","oklabCommit":"` +
			byohTestCommit + `","complete":` + map[bool]string{true: "true", false: "false"}[complete] + `,"missing":` + missing + `}`,
	} {
		full := filepath.Join(tree, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		mode := os.FileMode(0o644)
		if strings.HasPrefix(path, "bin/") {
			mode = 0o755
		}
		if err := os.WriteFile(full, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	layout := filepath.Join(t.TempDir(), "layout")
	digest, err := installerrelease.PackLayout(installerrelease.PackInput{Repository: "example.test/ok-installer",
		Version: "v0.0.0-test", OKLabRepo: "https://github.com/openkubes/ok-lab", OKLabCommit: byohTestCommit,
		Trees: map[string]string{platform: tree}, Keys: []ed25519.PrivateKey{private}}, layout)
	if err != nil {
		t.Fatal(err)
	}
	rootJSON, err := installerrelease.TrustRootFor([]ed25519.PublicKey{public}, time.Now().Add(-time.Hour), time.Hour*24)
	if err != nil {
		t.Fatal(err)
	}
	root, err := installerrelease.ParseTrustRoot(rootJSON)
	if err != nil {
		t.Fatal(err)
	}
	previous := installerTrustRoot
	installerTrustRoot = func() (installerrelease.TrustRoot, error) { return root, nil }
	t.Cleanup(func() { installerTrustRoot = previous })
	cache, err := installerrelease.DefaultCacheRoot()
	if err != nil {
		t.Fatal(err)
	}
	ref, err := installerrelease.ParseReference("oci-layout:" + layout + "@" + digest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := installerrelease.Pull(ref, installerrelease.Options{CacheRoot: cache, Platform: platform, Trust: root}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { // installed trees are read-only
		filepath.Walk(cache, func(p string, info os.FileInfo, err error) error {
			if err == nil && info.IsDir() {
				os.Chmod(p, 0o700)
			}
			return nil
		})
	})
	return digest
}

type recordedLaunch struct {
	path, dir string
	args, env []string
}

func recorder(launches *[]recordedLaunch, failAt string) byohStarter {
	return func(l installerrelease.Launch, dir string, _ io.Reader, _, _ io.Writer) error {
		*launches = append(*launches, recordedLaunch{path: l.Path, dir: dir, args: l.Args, env: l.Env})
		if failAt != "" && len(l.Args) > 0 && l.Args[len(l.Args)-1] == failAt {
			return errors.New("exit status 2")
		}
		return nil
	}
}

func workspace(t *testing.T, kind string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "ws")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if kind != "" {
		if err := os.WriteFile(filepath.Join(dir, "day0.yaml"), []byte("# OKLab\nkind: "+kind+"\nlab: a\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestByohInitStartsOKLabMakeInitFromTheVerifiedRelease(t *testing.T) {
	digest := installByohRelease(t, true)
	mgmt, ws := workspace(t, ""), workspace(t, "")
	var launches []recordedLaunch
	var out bytes.Buffer
	err := runByohInitWith([]string{"--topology", "byoh", "--release", digest, "--workspace", ws, "--management", mgmt},
		nil, &out, &out, recorder(&launches, ""))
	if err != nil {
		t.Fatal(err)
	}
	if len(launches) != 1 {
		t.Fatalf("launches %+v", launches)
	}
	l := launches[0]
	got := strings.Join(l.args, " ")
	if !strings.HasSuffix(l.path, filepath.Join("bin", "make")) || !strings.Contains(got, "/oklab --no-print-directory init WORKSPACE="+ws+" MANAGEMENT="+mgmt) {
		t.Fatalf("launch %s %s", l.path, got)
	}
	if !containsEnv(l.env, "OK_INSTALLER_RELEASE_DIGEST="+digest) || !containsEnv(l.env, "OK_INSTALLER_OKLAB_COMMIT="+byohTestCommit) {
		t.Fatalf("handoff missing: %v", l.env)
	}
}

func TestByohUpRunsTheWorkloadDay0SequenceInTheWorkspace(t *testing.T) {
	digest := installByohRelease(t, true)
	ws := workspace(t, "workload")
	var launches []recordedLaunch
	var out bytes.Buffer
	if err := runByohUpWith([]string{"--topology", "byoh", "--release", digest, "--workspace", ws}, nil, &out, &out, recorder(&launches, "")); err != nil {
		t.Fatal(err)
	}
	var steps []string
	for _, l := range launches {
		if l.dir != ws {
			t.Fatalf("step ran in %q, want the workspace", l.dir)
		}
		steps = append(steps, l.args[len(l.args)-1])
	}
	if strings.Join(steps, ",") != "bootstrap,reserve,enroll,provision,register-guard,protect" {
		t.Fatalf("steps %v", steps)
	}

	launches = nil
	err := runByohUpWith([]string{"--topology", "byoh", "--release", digest, "--workspace", ws, "--from", "enroll"}, nil, &out, &out, recorder(&launches, "provision"))
	if err == nil || !strings.Contains(err.Error(), "--from provision") || len(launches) != 2 {
		t.Fatalf("stop and resume hint: %v %+v", err, launches)
	}

	mgmt := workspace(t, "management")
	launches = nil
	if err := runByohUpWith([]string{"--topology", "byoh", "--release", digest, "--workspace", mgmt}, nil, &out, &out, recorder(&launches, "")); err != nil || len(launches) != 1 || launches[0].args[len(launches[0].args)-1] != "bootstrap" {
		t.Fatalf("management: %v %+v", err, launches)
	}
}

func TestByohStartsNothingForAnIncompleteRuntime(t *testing.T) {
	digest := installByohRelease(t, false)
	ws := workspace(t, "workload")
	var launches []recordedLaunch
	var out bytes.Buffer
	for _, run := range []func() error{
		func() error {
			return runByohInitWith([]string{"--topology", "byoh", "--release", digest, "--workspace", ws}, nil, &out, &out, recorder(&launches, ""))
		},
		func() error {
			return runByohUpWith([]string{"--topology", "byoh", "--release", digest, "--workspace", ws}, nil, &out, &out, recorder(&launches, ""))
		},
	} {
		if err := run(); err == nil || !strings.Contains(err.Error(), "not a complete BYOH runtime") || !strings.Contains(err.Error(), "BYOH_LOCK") {
			t.Fatalf("incomplete runtime: %v", err)
		}
	}
	if len(launches) != 0 {
		t.Fatalf("started %+v", launches)
	}
}

func TestByohRefusesUnsafeOrUnverifiedInputs(t *testing.T) {
	digest := installByohRelease(t, true)
	ws := workspace(t, "workload")
	bare := workspace(t, "")
	var launches []recordedLaunch
	var out bytes.Buffer
	cache, _ := installerrelease.DefaultCacheRoot()
	inside := filepath.Join(cache, "sha256-"+strings.TrimPrefix(digest, "sha256:"), runtime.GOOS+"-"+runtime.GOARCH, "ws")
	for name, args := range map[string][]string{
		"no topology":           {"--release", digest, "--workspace", ws},
		"same-plane topology":   {"--topology", "same-plane", "--release", digest, "--workspace", ws},
		"relative workspace":    {"--topology", "byoh", "--release", digest, "--workspace", "ws"},
		"unclean workspace":     {"--topology", "byoh", "--release", digest, "--workspace", ws + "/../ws"},
		"make variable":         {"--topology", "byoh", "--release", digest, "--workspace", ws + "$(shell id)"},
		"whitespace":            {"--topology", "byoh", "--release", digest, "--workspace", ws + " x"},
		"release not installed": {"--topology", "byoh", "--release", "sha256:" + strings.Repeat("0", 64), "--workspace", ws},
		"release path":          {"--topology", "byoh", "--release", "/tmp/release", "--workspace", ws},
		"unknown step":          {"--topology", "byoh", "--release", digest, "--workspace", ws, "--from", "destroy"},
		"not a workspace":       {"--topology", "byoh", "--release", digest, "--workspace", bare},
		"inside the release":    {"--topology", "byoh", "--release", digest, "--workspace", inside},
	} {
		if err := runByohUpWith(args, nil, &out, &out, recorder(&launches, "")); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := runByohInitWith([]string{"--topology", "byoh", "--release", digest, "--workspace", inside}, nil, &out, &out, recorder(&launches, "")); err == nil {
		t.Error("init into the release accepted")
	}
	if len(launches) != 0 {
		t.Fatalf("started %+v", launches)
	}
}

func containsEnv(env []string, kv string) bool {
	for _, e := range env {
		if e == kv {
			return true
		}
	}
	return false
}
