package installerrelease

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testPlatform = "linux/amd64"

var testNow = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

type fixture struct {
	layout string
	digest string
	key    ed25519.PrivateKey
	trust  TrustRoot
	cache  string
}

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func trustFor(t *testing.T, keys ...ed25519.PrivateKey) TrustRoot {
	t.Helper()
	var public []ed25519.PublicKey
	for _, k := range keys {
		public = append(public, k.Public().(ed25519.PublicKey))
	}
	data, err := TrustRootFor(public, testNow.Add(-time.Hour), 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	root, err := ParseTrustRoot(data)
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func writeTree(t *testing.T, dir string) {
	t.Helper()
	for path, content := range map[string]string{"bin/hello": "#!/bin/sh\necho hello\n", "oklab/Makefile": "help:\n\t@echo ok\n"} {
		full := filepath.Join(dir, path)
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
	if err := os.Symlink("../oklab/Makefile", filepath.Join(dir, "bin", "Makefile")); err != nil {
		t.Fatal(err)
	}
}

func newFixture(t *testing.T, signers ...ed25519.PrivateKey) fixture {
	t.Helper()
	tmp := t.TempDir()
	tree := filepath.Join(tmp, "tree")
	writeTree(t, tree)
	key := newKey(t)
	if len(signers) == 0 {
		signers = []ed25519.PrivateKey{key}
	}
	layout := filepath.Join(tmp, "layout")
	digest, err := PackLayout(PackInput{Repository: "ghcr.io/openkubes/ok-installer", Version: "v0.1.0-poc",
		OKLabRepo: "https://github.com/openkubes/ok-lab", OKLabCommit: strings.Repeat("a", 40),
		Trees: map[string]string{testPlatform: tree, "darwin/arm64": tree}, Keys: signers}, layout)
	if err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(tmp, "cache")
	t.Cleanup(func() { makeWritable(cache) }) // installed trees are read-only
	return fixture{layout: layout, digest: digest, key: signers[0], trust: trustFor(t, signers[0]), cache: cache}
}

func (f fixture) ref(t *testing.T) Reference {
	t.Helper()
	ref, err := ParseReference("oci-layout:" + f.layout + "@" + f.digest)
	if err != nil {
		t.Fatal(err)
	}
	return ref
}

func (f fixture) opts() Options {
	return Options{CacheRoot: f.cache, Platform: testPlatform, Trust: f.trust, Now: func() time.Time { return testNow }}
}

func TestPullInstallsVerifiedReadOnlyReleaseAndReusesIt(t *testing.T) {
	f := newFixture(t)
	res, err := Pull(f.ref(t), f.opts())
	if err != nil {
		t.Fatal(err)
	}
	if res.AlreadyHere || res.Record.Version != "v0.1.0-poc" || len(res.Record.SignedBy) != 1 {
		t.Fatalf("unexpected result %+v", res)
	}
	if got, _ := os.ReadFile(filepath.Join(res.Directory, "bin", "Makefile")); !strings.Contains(string(got), "help:") {
		t.Fatalf("symlinked file not readable: %q", got)
	}
	info, _ := os.Stat(filepath.Join(res.Directory, "bin", "hello"))
	if info.Mode().Perm() != 0o555 {
		t.Fatalf("executable mode %o, want 0555", info.Mode().Perm())
	}
	if info, _ := os.Stat(f.cache); info.Mode().Perm() != 0o700 {
		t.Fatalf("cache mode %o", info.Mode().Perm())
	}
	again, err := Pull(f.ref(t), f.opts())
	if err != nil || !again.AlreadyHere {
		t.Fatalf("second pull: %v %+v", err, again)
	}
	if list, _ := List(f.cache, testPlatform); len(list) != 1 {
		t.Fatalf("list: %+v", list)
	}
}

func TestVerifyDetectsModifiedCacheAndPullRefusesIt(t *testing.T) {
	f := newFixture(t)
	res, err := Pull(f.ref(t), f.opts())
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(res.Directory, "oklab", "Makefile")
	os.Chmod(filepath.Dir(target), 0o755)
	os.Chmod(target, 0o644)
	if err := os.WriteFile(target, []byte("tampered\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Verify(f.cache, f.digest, testPlatform, f.trust, testNow); err == nil || !strings.Contains(err.Error(), "modified") {
		t.Fatalf("Verify: %v", err)
	}
	if _, err := Pull(f.ref(t), f.opts()); err == nil || !strings.Contains(err.Error(), "remove it deliberately") {
		t.Fatalf("Pull over tampered cache: %v", err)
	}
}

func TestPullRefusesUntrustedExpiredRevokedAndEmptyTrust(t *testing.T) {
	f := newFixture(t)
	cases := map[string]TrustRoot{
		"untrusted key": trustFor(t, newKey(t)),
		"empty trust":   {Format: TrustRootFormat},
	}
	expired := trustFor(t, f.key)
	expired.Keys[0].NotAfter = testNow.Add(-time.Minute)
	cases["expired key"] = expired
	revoked := trustFor(t, f.key)
	revoked.Keys[0].Revoked = true
	cases["revoked key"] = revoked
	for name, trust := range cases {
		t.Run(name, func(t *testing.T) {
			opts := f.opts()
			opts.Trust = trust
			if _, err := Pull(f.ref(t), opts); err == nil {
				t.Fatal("pull accepted an untrusted signature")
			}
			if _, err := os.Stat(releaseDir(f.cache, f.digest, testPlatform)); !os.IsNotExist(err) {
				t.Fatal("untrusted release was installed")
			}
		})
	}
}

func TestKeyRotationOverlapAndThreshold(t *testing.T) {
	oldKey, newKeyPair := newKey(t), newKey(t)
	f := newFixture(t, oldKey, newKeyPair)
	both := trustFor(t, oldKey, newKeyPair)
	both.Keys[0].NotAfter = testNow.Add(-time.Minute) // predecessor retired, successor valid
	opts := f.opts()
	opts.Trust = both
	if _, err := Pull(f.ref(t), opts); err != nil {
		t.Fatalf("successor key must carry the release during rotation: %v", err)
	}
	strict := trustFor(t, oldKey, newKeyPair)
	strict.Threshold = 2
	strict.Keys[1].Revoked = true
	opts.Trust, opts.CacheRoot = strict, filepath.Join(t.TempDir(), "cache")
	t.Cleanup(func() { makeWritable(opts.CacheRoot) })
	if _, err := Pull(f.ref(t), opts); err == nil {
		t.Fatal("threshold 2 with one revoked key must fail")
	}
}

func TestPullRefusesVersionPinMismatchAndMissingPlatform(t *testing.T) {
	f := newFixture(t)
	opts := f.opts()
	opts.ExpectedVersion = "v9.9.9"
	if _, err := Pull(f.ref(t), opts); err == nil || !strings.Contains(err.Error(), "not the pinned") {
		t.Fatalf("version pin: %v", err)
	}
	opts = f.opts()
	opts.Platform = "linux/arm64"
	if _, err := Pull(f.ref(t), opts); err == nil || !strings.Contains(err.Error(), "no linux/arm64 runtime") {
		t.Fatalf("missing platform: %v", err)
	}
}

func TestPullRefusesCorruptedLayerBlob(t *testing.T) {
	f := newFixture(t)
	var index Index
	data, _ := os.ReadFile(filepath.Join(f.layout, "blobs", "sha256", strings.TrimPrefix(f.digest, "sha256:")))
	json.Unmarshal(data, &index)
	var manifest Manifest
	mdata, _ := os.ReadFile(filepath.Join(f.layout, "blobs", "sha256", strings.TrimPrefix(index.Manifests[1].Digest, "sha256:")))
	json.Unmarshal(mdata, &manifest)
	layer := filepath.Join(f.layout, "blobs", "sha256", strings.TrimPrefix(manifest.Layers[0].Digest, "sha256:"))
	blob, _ := os.ReadFile(layer)
	blob[len(blob)/2] ^= 0xff
	os.WriteFile(layer, blob, 0o644)
	opts := f.opts()
	opts.Platform = index.Manifests[1].Platform.String()
	if _, err := Pull(f.ref(t), opts); err == nil || !strings.Contains(err.Error(), "does not match digest") {
		t.Fatalf("corrupted layer: %v", err)
	}
	if entries, _ := os.ReadDir(f.cache); len(entries) != 1 { // only the empty sha256-<index> parent
		t.Fatalf("staging left behind: %v", entries)
	}
}

func TestReferencesMustBePinnedByDigest(t *testing.T) {
	good := "ghcr.io/openkubes/ok-installer@sha256:" + strings.Repeat("0", 64)
	if _, err := ParseReference(good); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"ghcr.io/openkubes/ok-installer:v1.0.0",
		"ghcr.io/openkubes/ok-installer@sha256:abc",
		"openkubes/ok-installer@sha256:" + strings.Repeat("0", 64),
		"oci-layout:relative/path@sha256:" + strings.Repeat("0", 64),
		"oci-layout:/a/../b@sha256:" + strings.Repeat("0", 64),
	} {
		if _, err := ParseReference(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestCacheRootWithForeignAccessIsRefused(t *testing.T) {
	f := newFixture(t)
	os.MkdirAll(f.cache, 0o700)
	os.Chmod(f.cache, 0o770)
	if _, err := Pull(f.ref(t), f.opts()); err == nil || !strings.Contains(err.Error(), "accessible by other users") {
		t.Fatalf("group-accessible cache: %v", err)
	}
}

type entry struct {
	h    tar.Header
	body string
}

func layer(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		h := e.h
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(e.body))
		}
		if h.Mode == 0 {
			h.Mode = 0o644
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(e.body))
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func TestExtractRefusesUnsafeArchives(t *testing.T) {
	dir := func(name string) entry { return entry{h: tar.Header{Name: name, Typeflag: tar.TypeDir, Mode: 0o755}} }
	file := func(name string) entry { return entry{h: tar.Header{Name: name, Typeflag: tar.TypeReg}, body: "x"} }
	cases := map[string][]entry{
		"absolute":          {file("/etc/passwd")},
		"parent":            {file("../escape")},
		"nested parent":     {dir("a/"), file("a/../../escape")},
		"symlink escape":    {{h: tar.Header{Name: "l", Typeflag: tar.TypeSymlink, Linkname: "../../outside"}}},
		"absolute symlink":  {{h: tar.Header{Name: "l", Typeflag: tar.TypeSymlink, Linkname: "/etc"}}},
		"write via symlink": {{h: tar.Header{Name: "l", Typeflag: tar.TypeSymlink, Linkname: "d"}}, dir("d/"), file("l/x")},
		"hard link":         {file("a"), {h: tar.Header{Name: "b", Typeflag: tar.TypeLink, Linkname: "a"}}},
		"device":            {{h: tar.Header{Name: "dev", Typeflag: tar.TypeChar}}},
		"fifo":              {{h: tar.Header{Name: "p", Typeflag: tar.TypeFifo}}},
		"setuid":            {{h: tar.Header{Name: "s", Typeflag: tar.TypeReg, Mode: 04755}, body: "x"}},
		"whiteout":          {file(".wh.x")},
		"duplicate":         {file("a"), file("a")},
		"missing parent":    {file("nodir/a")},
	}
	for name, entries := range cases {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			var total int64
			if err := extractLayer(bytes.NewReader(layer(t, entries...)), root, map[string]bool{}, DefaultLimits, &total); err == nil {
				t.Fatal("unsafe archive accepted")
			}
		})
	}
	t.Run("size limits", func(t *testing.T) {
		var total int64
		limits := Limits{MaxFiles: 10, MaxFileBytes: 0, MaxTotalBytes: 10}
		if err := extractLayer(bytes.NewReader(layer(t, file("a"))), t.TempDir(), map[string]bool{}, limits, &total); err == nil {
			t.Fatal("oversized file accepted")
		}
	})
}

// TestRegistrySourceWithBearerChallenge serves the packed layout through a
// minimal OCI distribution endpoint that requires an anonymous bearer token.
func TestRegistrySourceWithBearerChallenge(t *testing.T) {
	f := newFixture(t)
	src, err := newLayoutSource(f.layout)
	if err != nil {
		t.Fatal(err)
	}
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			if r.URL.Query().Get("scope") != "repository:openkubes/ok-installer:pull" {
				http.Error(w, "scope", http.StatusForbidden)
				return
			}
			w.Write([]byte(`{"token":"anon"}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer anon" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+server.URL+`/token",service="test"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v2/openkubes/ok-installer/"), "/")
		if len(parts) != 2 {
			http.NotFound(w, r)
			return
		}
		reference := parts[1]
		if parts[0] == "manifests" && !strings.HasPrefix(reference, "sha256:") {
			d, err := src.resolveTag(reference, "")
			if err != nil {
				http.NotFound(w, r)
				return
			}
			reference = d
		}
		rc, err := src.fetch(reference, "")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer rc.Close()
		w.Header().Set("Docker-Content-Digest", reference)
		buf := new(bytes.Buffer)
		buf.ReadFrom(rc)
		w.Write(buf.Bytes())
	}))
	defer server.Close()
	host := strings.TrimPrefix(server.URL, "https://")
	ref, err := ParseReference(host + "/openkubes/ok-installer@" + f.digest)
	if err != nil {
		t.Fatal(err)
	}
	opts := f.opts()
	opts.HTTPClient = server.Client()
	res, err := Pull(ref, opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.Record.Reference != ref.String() {
		t.Fatalf("record reference %q", res.Record.Reference)
	}
}

func TestStatementMustNameThePinnedIndex(t *testing.T) {
	payload, _ := json.Marshal(Statement{Type: StatementType, PredicateType: PredicateType,
		Subject:   []StatementSubject{{Name: "x", Digest: map[string]string{"sha256": strings.Repeat("1", 64)}}},
		Predicate: ReleasePredicate{Product: Product, Version: "v1.0.0", OKLab: SourceReference{"https://x", strings.Repeat("a", 40)}, Platforms: map[string]PlatformRuntime{testPlatform: {Manifest: "sha256:" + strings.Repeat("2", 64), Tree: "sha256:" + strings.Repeat("4", 64)}}}})
	if _, err := ParseStatement(payload, "sha256:"+strings.Repeat("3", 64)); err == nil {
		t.Fatal("statement for another index accepted")
	}
	if _, err := ParseStatement(payload, "sha256:"+strings.Repeat("1", 64)); err != nil {
		t.Fatal(err)
	}
}

// tamper rewrites oklab/Makefile in an installed release.
func tamper(t *testing.T, dir string) {
	t.Helper()
	target := filepath.Join(dir, "oklab", "Makefile")
	os.Chmod(dir, 0o755)
	os.Chmod(filepath.Dir(target), 0o755)
	os.Chmod(target, 0o644)
	if err := os.WriteFile(target, []byte("tampered\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyIgnoresAConsistentlyForgedInstallRecord(t *testing.T) {
	f := newFixture(t)
	res, err := Pull(f.ref(t), f.opts())
	if err != nil {
		t.Fatal(err)
	}
	tamper(t, res.Directory)
	forged, err := treeDigest(res.Directory)
	if err != nil {
		t.Fatal(err)
	}
	rec := res.Record
	rec.TreeSHA256 = forged
	data, _ := json.MarshalIndent(rec, "", "  ")
	os.Chmod(filepath.Join(res.Directory, recordName), 0o644)
	if err := os.WriteFile(filepath.Join(res.Directory, recordName), data, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Verify(f.cache, f.digest, testPlatform, f.trust, testNow); err == nil || !strings.Contains(err.Error(), "modified") {
		t.Fatalf("runtime and record forged together were accepted: %v", err)
	}
	if _, err := Pull(f.ref(t), f.opts()); err == nil {
		t.Fatal("pull reused a forged installation")
	}
}

func TestVerifyRejectsAReplacedStoredSignature(t *testing.T) {
	f := newFixture(t)
	res, err := Pull(f.ref(t), f.opts())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(res.Directory, envelopeName)
	envelope, _ := os.ReadFile(path)
	var env Envelope
	json.Unmarshal(envelope, &env)
	payload, _ := base64.StdEncoding.DecodeString(env.Payload)
	forged, _ := SignEnvelope(payload, newKey(t)) // same statement, attacker key
	os.Chmod(res.Directory, 0o755)
	os.Chmod(path, 0o644)
	os.WriteFile(path, forged, 0o644)
	if _, _, err := Verify(f.cache, f.digest, testPlatform, f.trust, testNow); err == nil || !strings.Contains(err.Error(), "not trusted") {
		t.Fatalf("envelope signed by an unknown key accepted: %v", err)
	}
}

func TestCacheIsNotReusedAfterTheSigningKeyIsRevoked(t *testing.T) {
	f := newFixture(t)
	if _, err := Pull(f.ref(t), f.opts()); err != nil {
		t.Fatal(err)
	}
	revoked := trustFor(t, f.key)
	revoked.Keys[0].Revoked = true
	if _, _, err := Verify(f.cache, f.digest, testPlatform, revoked, testNow); err == nil || !strings.Contains(err.Error(), "not trusted") {
		t.Fatalf("installed release verified with a revoked key: %v", err)
	}
	opts := f.opts()
	opts.Trust = revoked
	if _, err := Pull(f.ref(t), opts); err == nil || !strings.Contains(err.Error(), "not trusted") {
		t.Fatalf("pull reused a release signed only by a revoked key: %v", err)
	}
	expired := trustFor(t, f.key)
	if _, _, err := Verify(f.cache, f.digest, testPlatform, expired, expired.Keys[0].NotAfter.Add(time.Second)); err == nil {
		t.Fatal("installed release verified after its only key expired")
	}
}

// resign replaces the layout's signature with one over a mutated statement.
func resign(t *testing.T, f fixture, mutate func(*Statement)) {
	t.Helper()
	src, err := newLayoutSource(f.layout)
	if err != nil {
		t.Fatal(err)
	}
	sigDigest, _ := src.resolveTag(signatureTag(f.digest), "")
	blob := func(d string) string {
		return filepath.Join(f.layout, "blobs", "sha256", strings.TrimPrefix(d, "sha256:"))
	}
	var sig Manifest
	data, _ := os.ReadFile(blob(sigDigest))
	json.Unmarshal(data, &sig)
	data, _ = os.ReadFile(blob(sig.Layers[0].Digest))
	var env Envelope
	json.Unmarshal(data, &env)
	payload, _ := base64.StdEncoding.DecodeString(env.Payload)
	var st Statement
	json.Unmarshal(payload, &st)
	mutate(&st)
	payload, _ = json.Marshal(st)
	envelope, _ := SignEnvelope(payload, f.key)
	sum := sha256.Sum256(envelope)
	envDigest := "sha256:" + hex.EncodeToString(sum[:])
	os.WriteFile(blob(envDigest), envelope, 0o644)
	sig.Layers[0].Digest, sig.Layers[0].Size = envDigest, int64(len(envelope))
	manifest, _ := json.Marshal(sig)
	sum = sha256.Sum256(manifest)
	newSig := "sha256:" + hex.EncodeToString(sum[:])
	os.WriteFile(blob(newSig), manifest, 0o644)
	top, _ := os.ReadFile(filepath.Join(f.layout, "index.json"))
	os.WriteFile(filepath.Join(f.layout, "index.json"), []byte(strings.Replace(string(top), sigDigest, newSig, 1)), 0o644)
}

func TestPullRefusesARuntimeThatDiffersFromTheSignedTree(t *testing.T) {
	f := newFixture(t)
	resign(t, f, func(s *Statement) {
		rt := s.Predicate.Platforms[testPlatform]
		rt.Tree = "sha256:" + strings.Repeat("0", 64)
		s.Predicate.Platforms[testPlatform] = rt
	})
	if _, err := Pull(f.ref(t), f.opts()); err == nil || !strings.Contains(err.Error(), "differs from the signed") {
		t.Fatalf("runtime with a different signed tree accepted: %v", err)
	}
	if _, err := os.Stat(releaseDir(f.cache, f.digest, testPlatform)); !os.IsNotExist(err) {
		t.Fatal("mismatching runtime was installed")
	}
}
