package installerrelease

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// Options controls one pull. Zero values select the defaults.
type Options struct {
	CacheRoot       string
	Platform        string // "os/arch"
	ExpectedVersion string // optional release pin in addition to the digest
	Trust           TrustRoot
	Now             func() time.Time
	HTTPClient      *http.Client
	Limits          Limits
	MaxDocument     int64 // index, manifest and signature size limit
}

// Result describes an installed, verified release runtime.
type Result struct {
	Record      Record
	Directory   string
	AlreadyHere bool
}

// Pull fetches the pinned release, verifies the signed statement and every
// digest, extracts the platform runtime into a staging directory, seals it
// read-only, writes the install record last and renames it into place. An
// existing installation is reused only after Verify succeeds.
func Pull(ref Reference, opts Options) (Result, error) {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Limits == (Limits{}) {
		opts.Limits = DefaultLimits
	}
	if opts.MaxDocument == 0 {
		opts.MaxDocument = 4 << 20
	}
	if !platformPattern.MatchString(opts.Platform) {
		return Result{}, fmt.Errorf("unsupported platform %q", opts.Platform)
	}
	if err := ensurePrivateDir(opts.CacheRoot); err != nil {
		return Result{}, err
	}
	src, err := openSource(ref, opts.HTTPClient)
	if err != nil {
		return Result{}, err
	}

	// 1. The pinned index, verified by digest.
	indexBytes, err := fetchVerified(src, ref.Digest, IndexMediaType, opts.MaxDocument)
	if err != nil {
		return Result{}, fmt.Errorf("release index: %w", err)
	}
	var index Index
	if err := json.Unmarshal(indexBytes, &index); err != nil {
		return Result{}, fmt.Errorf("release index: %w", err)
	}

	// 2. The signature manifest for exactly this index, and its DSSE envelope.
	sigDigest, err := src.resolveTag(signatureTag(ref.Digest), ManifestMediaType)
	if err != nil {
		return Result{}, fmt.Errorf("release signature: %w", err)
	}
	sigManifestBytes, err := fetchVerified(src, sigDigest, ManifestMediaType, opts.MaxDocument)
	if err != nil {
		return Result{}, fmt.Errorf("release signature manifest: %w", err)
	}
	var sigManifest Manifest
	if err := json.Unmarshal(sigManifestBytes, &sigManifest); err != nil {
		return Result{}, fmt.Errorf("release signature manifest: %w", err)
	}
	if sigManifest.ArtifactType != SignatureArtifact || sigManifest.Subject == nil || sigManifest.Subject.Digest != ref.Digest ||
		len(sigManifest.Layers) != 1 || sigManifest.Layers[0].MediaType != DSSEMediaType {
		return Result{}, errors.New("release signature manifest does not sign the pinned index")
	}
	envelope, err := fetchVerified(src, sigManifest.Layers[0].Digest, DSSEMediaType, opts.MaxDocument)
	if err != nil {
		return Result{}, fmt.Errorf("release signature envelope: %w", err)
	}
	payload, signers, err := opts.Trust.VerifyEnvelope(envelope, opts.Now())
	if err != nil {
		return Result{}, err
	}
	statement, err := ParseStatement(payload, ref.Digest)
	if err != nil {
		return Result{}, err
	}
	if opts.ExpectedVersion != "" && statement.Predicate.Version != opts.ExpectedVersion {
		return Result{}, fmt.Errorf("release is version %s, not the pinned %s", statement.Predicate.Version, opts.ExpectedVersion)
	}
	platformDesc, err := PlatformManifest(index, statement, opts.Platform)
	if err != nil {
		return Result{}, err
	}

	signedRuntime := statement.Predicate.Platforms[opts.Platform]

	// 3. Reuse an installation of the same release only after it verifies
	// against its stored signature under the current trust root.
	if rec, dir, err := Verify(opts.CacheRoot, ref.Digest, opts.Platform, opts.Trust, opts.Now()); err == nil {
		return Result{Record: rec, Directory: dir, AlreadyHere: true}, nil
	} else if _, statErr := os.Lstat(releaseDir(opts.CacheRoot, ref.Digest, opts.Platform)); statErr == nil {
		return Result{}, fmt.Errorf("%w; remove it deliberately before pulling again", err)
	}

	// 4. The platform manifest and its layers, each verified while staged.
	manifestBytes, err := fetchVerified(src, platformDesc.Digest, ManifestMediaType, opts.MaxDocument)
	if err != nil {
		return Result{}, fmt.Errorf("platform manifest: %w", err)
	}
	var manifest Manifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return Result{}, fmt.Errorf("platform manifest: %w", err)
	}
	if manifest.SchemaVersion != 2 || manifest.MediaType != ManifestMediaType || len(manifest.Layers) == 0 {
		return Result{}, errors.New("platform manifest is not an OCI image manifest with layers")
	}

	parent := filepath.Join(opts.CacheRoot, "sha256-"+ref.Digest[len("sha256:"):])
	if err := ensurePrivateDir(parent); err != nil {
		return Result{}, err
	}
	staging, err := os.MkdirTemp(opts.CacheRoot, ".staging-")
	if err != nil {
		return Result{}, err
	}
	cleanup := func() { makeWritable(staging); os.RemoveAll(staging) }
	tree := filepath.Join(staging, "tree")
	if err := os.Mkdir(tree, 0o700); err != nil {
		cleanup()
		return Result{}, err
	}
	seen := map[string]bool{}
	var total int64
	for i, layer := range manifest.Layers {
		if layer.MediaType != LayerMediaType || !digestPattern.MatchString(layer.Digest) || layer.Size <= 0 || layer.Size > opts.Limits.MaxTotalBytes {
			cleanup()
			return Result{}, fmt.Errorf("layer %d is not a bounded gzip tar layer", i)
		}
		blob := filepath.Join(staging, fmt.Sprintf("layer-%d", i))
		if err := stageBlob(src, layer, blob); err != nil {
			cleanup()
			return Result{}, fmt.Errorf("layer %d: %w", i, err)
		}
		f, err := os.Open(blob)
		if err != nil {
			cleanup()
			return Result{}, err
		}
		err = extractLayer(f, tree, seen, opts.Limits, &total)
		f.Close()
		os.Remove(blob)
		if err != nil {
			cleanup()
			return Result{}, fmt.Errorf("layer %d: %w", i, err)
		}
	}

	// 5. Compare with the signed tree digest, seal, record, rename.
	digest, err := treeDigest(tree)
	if err == nil && "sha256:"+digest != signedRuntime.Tree {
		err = fmt.Errorf("unpacked runtime tree sha256:%s differs from the signed %s", digest, signedRuntime.Tree)
	}
	if err == nil {
		err = sealTree(tree)
	}
	if err != nil {
		cleanup()
		return Result{}, err
	}
	statementSum := sha256.Sum256(payload)
	rec := Record{
		Format: recordFormat, Reference: ref.String(), IndexDigest: ref.Digest, Platform: opts.Platform,
		ManifestDigest: platformDesc.Digest, Version: statement.Predicate.Version,
		OKLabCommit: statement.Predicate.OKLab.Commit, StatementSHA256: hex.EncodeToString(statementSum[:]),
		SignedBy: signers, TreeSHA256: digest, InstalledAt: opts.Now().UTC(),
	}
	data, _ := json.MarshalIndent(rec, "", "  ")
	if err := os.Chmod(tree, 0o700); err != nil {
		cleanup()
		return Result{}, err
	}
	if err := os.WriteFile(filepath.Join(tree, envelopeName), envelope, 0o444); err != nil {
		cleanup()
		return Result{}, err
	}
	if err := os.WriteFile(filepath.Join(tree, recordName), append(data, '\n'), 0o444); err != nil {
		cleanup()
		return Result{}, err
	}
	// A directory can only be renamed while writable (Linux updates its ".."
	// entry), so the top directory is sealed after the rename.
	final := releaseDir(opts.CacheRoot, ref.Digest, opts.Platform)
	if err := os.Rename(tree, final); err != nil {
		cleanup()
		return Result{}, fmt.Errorf("install release: %w", err)
	}
	os.RemoveAll(staging)
	if err := os.Chmod(final, 0o555); err != nil {
		return Result{}, err
	}
	rec, dir, err := Verify(opts.CacheRoot, ref.Digest, opts.Platform, opts.Trust, opts.Now())
	if err != nil {
		return Result{}, err
	}
	return Result{Record: rec, Directory: dir}, nil
}

func signatureTag(indexDigest string) string {
	return "sha256-" + indexDigest[len("sha256:"):] + SignatureTagSuffix
}

// fetchVerified reads a small document and checks its digest.
func fetchVerified(src source, digest, mediaType string, limit int64) ([]byte, error) {
	if !digestPattern.MatchString(digest) {
		return nil, fmt.Errorf("invalid digest %q", digest)
	}
	rc, err := src.fetch(digest, mediaType)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", digest, limit)
	}
	sum := sha256.Sum256(data)
	if "sha256:"+hex.EncodeToString(sum[:]) != digest {
		return nil, fmt.Errorf("content does not match digest %s", digest)
	}
	return data, nil
}

// stageBlob streams a layer to path and checks size and digest.
func stageBlob(src source, d Descriptor, path string) error {
	rc, err := src.fetch(d.Digest, d.MediaType)
	if err != nil {
		return err
	}
	defer rc.Close()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	var h hash.Hash = sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(rc, d.Size+1))
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if n != d.Size || "sha256:"+hex.EncodeToString(h.Sum(nil)) != d.Digest {
		return fmt.Errorf("content does not match digest %s and size %d", d.Digest, d.Size)
	}
	return nil
}

func makeWritable(root string) {
	filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			os.Chmod(p, 0o700)
		}
		return nil
	})
}
