package installerrelease

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const signedCommit = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" // the OKLab commit newFixture signs

// runtimeFiles adds the provenance a real runtime tree carries.
func runtimeFiles(commitFile, manifestCommit, manifestPlatform string) func(t *testing.T, dir string) {
	return func(t *testing.T, dir string) {
		t.Helper()
		writeTree(t, dir)
		for path, content := range map[string]string{
			"oklab/.oklab-commit": commitFile + "\n",
			"ok-runtime.json": `{"format":"ok-installer-runtime/v1","platform":"` + manifestPlatform +
				`","oklabCommit":"` + manifestCommit + `","complete":false}`,
		} {
			if err := os.WriteFile(filepath.Join(dir, path), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// installedWith packs and installs a release whose tree is built by build;
// darwin/arm64 is packed from the same tree to mirror newFixture.
func installedWith(t *testing.T, build func(t *testing.T, dir string)) fixture {
	t.Helper()
	tmp := t.TempDir()
	tree := filepath.Join(tmp, "tree")
	build(t, tree)
	key := newKey(t)
	layout := filepath.Join(tmp, "layout")
	digest, err := PackLayout(PackInput{Repository: "ghcr.io/openkubes/ok-installer", Version: "v0.1.0-poc",
		OKLabRepo: "https://github.com/openkubes/ok-lab", OKLabCommit: signedCommit,
		Trees: map[string]string{testPlatform: tree}, Keys: []ed25519.PrivateKey{key}}, layout)
	if err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(tmp, "cache")
	t.Cleanup(func() { makeWritable(cache) })
	f := fixture{layout: layout, digest: digest, key: key, trust: trustFor(t, key), cache: cache}
	if _, err := Pull(f.ref(t), f.opts()); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f fixture) launch(command string, environ ...string) (Launch, error) {
	return PrepareLaunch(f.cache, f.digest, testPlatform, f.trust, testNow, command, []string{"x"}, environ)
}

func envValue(env []string, key string) []string {
	var values []string
	for _, kv := range env {
		if strings.HasPrefix(kv, key+"=") {
			values = append(values, strings.TrimPrefix(kv, key+"="))
		}
	}
	return values
}

func TestLaunchBindsTheVerifiedReleaseAndReplacesInheritedHandoff(t *testing.T) {
	f := installedWith(t, runtimeFiles(signedCommit, signedCommit, testPlatform))
	l, err := f.launch("hello", "PATH=/usr/bin:/bin", "HOME=/home/op",
		"OK_INSTALLER_RELEASE_DIR=/tmp/forged", "OK_INSTALLER_OKLAB_COMMIT=bbbb", "OK_INSTALLER_EXTRA=1",
		"MAKEFILES=/tmp/unreviewed-makefile", "BASH_ENV=/tmp/unreviewed-shell", "PYTHONPATH=/tmp/unreviewed-python",
		"PYTHONDONTWRITEBYTECODE=")
	if err != nil {
		t.Fatal(err)
	}
	if l.Path != filepath.Join(l.Dir, "bin", "hello") || len(l.Args) != 1 {
		t.Fatalf("launch %+v", l)
	}
	want := map[string]string{
		"OK_INSTALLER_HANDOFF":         HandoffFormat,
		"OK_INSTALLER_RELEASE_DIR":     l.Dir,
		"OK_INSTALLER_RELEASE_DIGEST":  f.digest,
		"OK_INSTALLER_PLATFORM":        testPlatform,
		"OK_INSTALLER_MANIFEST_DIGEST": l.Record.ManifestDigest,
		"OK_INSTALLER_TREE_DIGEST":     "sha256:" + l.Record.TreeSHA256,
		"OK_INSTALLER_OKLAB_COMMIT":    signedCommit,
		"PATH":                         filepath.Join(l.Dir, "bin") + ":/usr/bin:/bin",
		"HOME":                         "/home/op",
		"PYTHONDONTWRITEBYTECODE":      "1",
	}
	for key, value := range want {
		if got := envValue(l.Env, key); len(got) != 1 || got[0] != value {
			t.Errorf("%s = %q, want exactly %q", key, got, value)
		}
	}
	if got := envValue(l.Env, "OK_INSTALLER_EXTRA"); len(got) != 0 {
		t.Errorf("inherited OK_INSTALLER_EXTRA kept: %q", got)
	}
	for _, key := range []string{"MAKEFILES", "BASH_ENV", "PYTHONPATH"} {
		if got := envValue(l.Env, key); len(got) != 0 {
			t.Errorf("inherited %s kept: %q", key, got)
		}
	}
}

func TestLaunchRefusesForgedProvenance(t *testing.T) {
	other := strings.Repeat("b", 40)
	for name, build := range map[string]func(*testing.T, string){
		"commit file differs from signed commit":  runtimeFiles(other, signedCommit, testPlatform),
		"runtime manifest differs from statement": runtimeFiles(signedCommit, other, testPlatform),
		"runtime manifest names another platform": runtimeFiles(signedCommit, signedCommit, "darwin/arm64"),
		"runtime without provenance (PoC tree)":   func(t *testing.T, dir string) { writeTree(t, dir) },
	} {
		t.Run(name, func(t *testing.T) {
			f := installedWith(t, build)
			if _, err := f.launch("hello"); err == nil {
				t.Fatal("launch accepted forged provenance")
			}
		})
	}
}

func TestLaunchRefusesAManipulatedRuntime(t *testing.T) {
	f := installedWith(t, runtimeFiles(signedCommit, signedCommit, testPlatform))
	dir := releaseDir(f.cache, f.digest, testPlatform)
	makeWritable(dir)
	_ = os.Chmod(filepath.Join(dir, "bin", "hello"), 0o755)
	if err := os.WriteFile(filepath.Join(dir, "bin", "hello"), []byte("#!/bin/sh\necho forged\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := f.launch("hello"); err == nil || !strings.Contains(err.Error(), "modified after installation") {
		t.Fatalf("manipulated runtime launched: %v", err)
	}
	// The same holds when only the provenance is rewritten consistently with the tree.
	g := installedWith(t, runtimeFiles(signedCommit, signedCommit, testPlatform))
	gdir := releaseDir(g.cache, g.digest, testPlatform)
	makeWritable(gdir)
	other := strings.Repeat("c", 40)
	commitFile := filepath.Join(gdir, "oklab", ".oklab-commit")
	_ = os.Chmod(commitFile, 0o644)
	if err := os.WriteFile(commitFile, []byte(other+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := g.launch("hello"); err == nil {
		t.Fatal("rewritten provenance launched")
	}
}

func TestLaunchRefusesUnverifiedReleasePaths(t *testing.T) {
	f := installedWith(t, runtimeFiles(signedCommit, signedCommit, testPlatform))
	for _, command := range []string{"/bin/sh", "../oklab/Makefile", "bin/hello", "..", "", "-c", "sh", "Makefile"} {
		if _, err := f.launch(command); err == nil {
			t.Errorf("command %q launched", command)
		}
	}
	if _, err := PrepareLaunch(f.cache, "sha256:"+strings.Repeat("0", 64), testPlatform, f.trust, testNow, "hello", nil, nil); err == nil {
		t.Error("release that is not installed launched")
	}
	if _, err := PrepareLaunch(f.cache, f.digest, "darwin/arm64", f.trust, testNow, "hello", nil, nil); err == nil {
		t.Error("release launched for a platform it is not installed for")
	}
	if _, err := PrepareLaunch(f.cache, "oci-layout:"+f.layout+"@"+f.digest, testPlatform, f.trust, testNow, "hello", nil, nil); err == nil {
		t.Error("launched from a release path instead of an installed digest")
	}
	// A directory placed into the cache by hand is not a verified release.
	fake := releaseDir(f.cache, "sha256:"+strings.Repeat("1", 64), testPlatform)
	makeWritable(f.cache)
	if err := os.MkdirAll(filepath.Join(fake, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(fake, "bin", "hello"), []byte("#!/bin/sh\n"), 0o755)
	if _, err := PrepareLaunch(f.cache, "sha256:"+strings.Repeat("1", 64), testPlatform, f.trust, testNow, "hello", nil, nil); err == nil {
		t.Error("unsigned directory in the cache launched")
	}
	// Revoking the signing key stops launches of the installed release.
	if _, err := PrepareLaunch(f.cache, f.digest, testPlatform, trustFor(t, newKey(t)), testNow, "hello", nil, nil); err == nil {
		t.Error("release launched with a trust root that no longer holds its key")
	}
}
