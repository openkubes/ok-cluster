package installerrelease

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// PackInput describes a development release: one runtime tree per platform.
// Official releases are produced by the release pipeline; this packer exists
// for tests and for the proof-of-concept workflow (scripts/installer-poc).
type PackInput struct {
	Repository  string            // statement subject name, e.g. ghcr.io/openkubes/ok-installer
	Version     string            // vX.Y.Z[-pre]
	OKLabRepo   string            // https URL
	OKLabCommit string            // full commit
	Trees       map[string]string // "os/arch" -> directory
	Keys        []ed25519.PrivateKey
}

// PackLayout writes a signed release into a new OCI image layout at out and
// returns the index digest.
func PackLayout(in PackInput, out string) (string, error) {
	if err := os.Mkdir(out, 0o755); err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Join(out, "blobs", "sha256"), 0o755); err != nil {
		return "", err
	}
	put := func(data []byte) (string, error) {
		sum := sha256.Sum256(data)
		digest := "sha256:" + hex.EncodeToString(sum[:])
		return digest, os.WriteFile(filepath.Join(out, "blobs", "sha256", hex.EncodeToString(sum[:])), data, 0o644)
	}
	emptyConfig := []byte("{}")
	configDigest, err := put(emptyConfig)
	if err != nil {
		return "", err
	}
	config := Descriptor{MediaType: EmptyConfigMediaType, Digest: configDigest, Size: int64(len(emptyConfig))}
	platforms := make([]string, 0, len(in.Trees))
	for p := range in.Trees {
		platforms = append(platforms, p)
	}
	sort.Strings(platforms)
	index := Index{SchemaVersion: 2, MediaType: IndexMediaType}
	predicate := ReleasePredicate{Product: Product, Version: in.Version,
		OKLab: SourceReference{Repository: in.OKLabRepo, Commit: in.OKLabCommit}, Platforms: map[string]PlatformRuntime{}}
	for _, p := range platforms {
		layer, err := tarGzTree(in.Trees[p])
		if err != nil {
			return "", fmt.Errorf("%s: %w", p, err)
		}
		layerDigest, err := put(layer)
		if err != nil {
			return "", err
		}
		manifest, _ := json.Marshal(Manifest{SchemaVersion: 2, MediaType: ManifestMediaType, Config: config,
			Layers: []Descriptor{{MediaType: LayerMediaType, Digest: layerDigest, Size: int64(len(layer))}}})
		manifestDigest, err := put(manifest)
		if err != nil {
			return "", err
		}
		osName, arch, _ := strings.Cut(p, "/")
		index.Manifests = append(index.Manifests, Descriptor{MediaType: ManifestMediaType, Digest: manifestDigest,
			Size: int64(len(manifest)), Platform: &Platform{OS: osName, Architecture: arch}})
		tree, err := treeDigest(in.Trees[p])
		if err != nil {
			return "", fmt.Errorf("%s: %w", p, err)
		}
		predicate.Platforms[p] = PlatformRuntime{Manifest: manifestDigest, Tree: "sha256:" + tree}
	}
	indexBytes, _ := json.Marshal(index)
	indexDigest, err := put(indexBytes)
	if err != nil {
		return "", err
	}
	statement, _ := json.Marshal(Statement{Type: StatementType, PredicateType: PredicateType, Predicate: predicate,
		Subject: []StatementSubject{{Name: in.Repository, Digest: map[string]string{"sha256": indexDigest[len("sha256:"):]}}}})
	envelope, err := SignEnvelope(statement, in.Keys...)
	if err != nil {
		return "", err
	}
	envDigest, err := put(envelope)
	if err != nil {
		return "", err
	}
	sigManifest, _ := json.Marshal(Manifest{SchemaVersion: 2, MediaType: ManifestMediaType, ArtifactType: SignatureArtifact,
		Config: config, Layers: []Descriptor{{MediaType: DSSEMediaType, Digest: envDigest, Size: int64(len(envelope))}},
		Subject: &Descriptor{MediaType: IndexMediaType, Digest: indexDigest, Size: int64(len(indexBytes))}})
	sigDigest, err := put(sigManifest)
	if err != nil {
		return "", err
	}
	top, _ := json.Marshal(Index{SchemaVersion: 2, MediaType: IndexMediaType, Manifests: []Descriptor{
		{MediaType: IndexMediaType, Digest: indexDigest, Size: int64(len(indexBytes)),
			Annotations: map[string]string{"org.opencontainers.image.ref.name": in.Version}},
		{MediaType: ManifestMediaType, Digest: sigDigest, Size: int64(len(sigManifest)), ArtifactType: SignatureArtifact,
			Annotations: map[string]string{"org.opencontainers.image.ref.name": signatureTag(indexDigest)}},
	}})
	if err := os.WriteFile(filepath.Join(out, "index.json"), top, 0o644); err != nil {
		return "", err
	}
	return indexDigest, os.WriteFile(filepath.Join(out, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`), 0o644)
}

// TrustRootFor returns a trust root document for the given public keys,
// valid from notBefore for validity.
func TrustRootFor(keys []ed25519.PublicKey, notBefore time.Time, validity time.Duration) ([]byte, error) {
	root := TrustRoot{Format: TrustRootFormat, Threshold: 1}
	for _, k := range keys {
		root.Keys = append(root.Keys, TrustKey{KeyID: KeyID(k), Algorithm: "ed25519",
			PublicKey: encodeKey(k), NotBefore: notBefore.UTC(), NotAfter: notBefore.Add(validity).UTC()})
	}
	return json.MarshalIndent(root, "", "  ")
}

// tarGzTree archives dir deterministically: sorted entries, fixed times and
// owners, modes 0755/0644, relative symlinks kept.
func tarGzTree(dir string) ([]byte, error) {
	var paths []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p != dir {
			paths = append(paths, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)
	var buf bytes.Buffer
	gz, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	tw := tar.NewWriter(gz)
	epoch := time.Unix(0, 0).UTC()
	for _, p := range paths {
		rel, _ := filepath.Rel(dir, p)
		info, err := os.Lstat(p)
		if err != nil {
			return nil, err
		}
		h := &tar.Header{Name: filepath.ToSlash(rel), ModTime: epoch, Format: tar.FormatPAX}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return nil, err
			}
			h.Typeflag, h.Linkname, h.Mode = tar.TypeSymlink, target, 0o777
		case info.IsDir():
			h.Typeflag, h.Mode, h.Name = tar.TypeDir, 0o755, h.Name+"/"
		case info.Mode().IsRegular():
			h.Typeflag, h.Size, h.Mode = tar.TypeReg, info.Size(), 0o644
			if info.Mode().Perm()&0o100 != 0 {
				h.Mode = 0o755
			}
		default:
			return nil, fmt.Errorf("unsupported file type at %s", rel)
		}
		if err := tw.WriteHeader(h); err != nil {
			return nil, err
		}
		if h.Typeflag == tar.TypeReg {
			f, err := os.Open(p)
			if err != nil {
				return nil, err
			}
			_, err = io.Copy(tw, f)
			f.Close()
			if err != nil {
				return nil, err
			}
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func encodeKey(k ed25519.PublicKey) string { return base64.StdEncoding.EncodeToString(k) }
