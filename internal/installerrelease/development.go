package installerrelease

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const DevelopmentHandoff = "ok-installer-development/v1"

// DevelopmentRuntime identifies an unsigned, local development tree. It is
// not an installed release record and carries no release authorization.
type DevelopmentRuntime struct {
	Directory      string `json:"directory"`
	TreeDigest     string `json:"tree_digest"`
	ManifestDigest string `json:"manifest_digest"`
	OKLabCommit    string `json:"oklab_commit"`
	Platform       string `json:"platform"`
}

// VerifyDevelopmentRuntime checks the identity of a local development
// artifact without installing or launching it. expectedTree is an explicit
// build output, not a value read from the untrusted tree.
func VerifyDevelopmentRuntime(dir, expectedTree, platform string) (DevelopmentRuntime, error) {
	if !digestPattern.MatchString(expectedTree) {
		return DevelopmentRuntime{}, fmt.Errorf("a development runtime needs an explicit SHA-256 tree digest")
	}
	record, err := inspectDevelopmentRuntime(dir, platform)
	if err != nil {
		return DevelopmentRuntime{}, err
	}
	if record.TreeDigest != expectedTree {
		return DevelopmentRuntime{}, fmt.Errorf("development runtime tree differs from the expected digest")
	}
	return record, nil
}

// DescribeDevelopmentRuntime produces the digest for an already read-only build tree.
func DescribeDevelopmentRuntime(dir, platform string) (DevelopmentRuntime, error) {
	return inspectDevelopmentRuntime(dir, platform)
}

func inspectDevelopmentRuntime(dir, platform string) (DevelopmentRuntime, error) {
	if !platformPattern.MatchString(platform) || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return DevelopmentRuntime{}, fmt.Errorf("development runtime needs a supported platform and absolute, canonical directory")
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil || resolved != dir {
		return DevelopmentRuntime{}, fmt.Errorf("development runtime directory cannot be verified")
	}
	for _, name := range []string{recordName, envelopeName} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			return DevelopmentRuntime{}, fmt.Errorf("a development runtime cannot contain installed release metadata")
		}
	}
	for _, name := range []string{".", "oklab"} {
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil || !info.IsDir() {
			return DevelopmentRuntime{}, fmt.Errorf("development runtime has no regular directory %s", name)
		}
	}
	err = filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(dir, path)
		if err != nil || strings.ContainsAny(relative, "\r\n") {
			return fmt.Errorf("invalid development runtime path %q", path)
		}
		if entry.Type()&os.ModeSymlink != 0 {
			target, err := os.Readlink(path)
			if err != nil || strings.ContainsAny(relative+target, " \t\r\n") {
				return fmt.Errorf("invalid development runtime link %q", relative)
			}
			if err := checkSymlink(filepath.ToSlash(relative), target); err != nil {
				return err
			}
			resolved, err := filepath.EvalSymlinks(path)
			if err != nil || !strings.HasPrefix(resolved, dir+string(filepath.Separator)) {
				return fmt.Errorf("development runtime link %q must resolve inside its tree", relative)
			}
			return nil
		}
		info, err := entry.Info()
		if err != nil || info.Mode().Perm()&0o222 != 0 {
			return fmt.Errorf("development runtime entry %q must be read-only", relative)
		}
		return nil
	})
	if err != nil {
		return DevelopmentRuntime{}, err
	}
	tree, err := treeDigest(dir)
	if err != nil {
		return DevelopmentRuntime{}, fmt.Errorf("hash development runtime: %w", err)
	}
	raw, err := readRegular(filepath.Join(dir, "ok-runtime.json"), 1<<20)
	if err != nil {
		return DevelopmentRuntime{}, fmt.Errorf("read development runtime manifest: %w", err)
	}
	var manifest struct {
		Format      string            `json:"format"`
		Platform    string            `json:"platform"`
		OKLabCommit string            `json:"oklabCommit"`
		Complete    bool              `json:"complete"`
		Missing     []json.RawMessage `json:"missing"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return DevelopmentRuntime{}, fmt.Errorf("decode development runtime manifest: %w", err)
	}
	if manifest.Format != "ok-installer-runtime/v1" || manifest.Platform != platform ||
		!commitPattern.MatchString(manifest.OKLabCommit) || !manifest.Complete || manifest.Missing == nil || len(manifest.Missing) != 0 {
		return DevelopmentRuntime{}, fmt.Errorf("development runtime manifest is incomplete or does not match the platform")
	}
	marker, err := readRegular(filepath.Join(dir, "oklab", ".oklab-commit"), 128)
	if err != nil || strings.TrimSpace(string(marker)) != manifest.OKLabCommit {
		return DevelopmentRuntime{}, fmt.Errorf("development OKLab commit differs from the runtime manifest")
	}
	return DevelopmentRuntime{Directory: dir, TreeDigest: "sha256:" + tree,
		ManifestDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(raw)),
		OKLabCommit:    manifest.OKLabCommit, Platform: platform}, nil
}

// PrepareDevelopmentLaunch uses the normal launcher with a distinct handoff.
// The development digest identifies a local tree and never enters the release cache.
func PrepareDevelopmentLaunch(dir, tree, platform string, args, environ []string) (Launch, error) {
	dev, err := VerifyDevelopmentRuntime(dir, tree, platform)
	if err != nil {
		return Launch{}, err
	}
	path, err := releaseExecutable(dir, "make")
	if err != nil {
		return Launch{}, err
	}
	record := Record{IndexDigest: dev.TreeDigest, Platform: dev.Platform, ManifestDigest: dev.ManifestDigest,
		TreeSHA256: strings.TrimPrefix(dev.TreeDigest, "sha256:"), OKLabCommit: dev.OKLabCommit, Version: "development"}
	// A site-owned lab runner uses its dedicated SSH files, with no inherited
	// agent socket or cloud credentials from the invoking environment.
	isolated := make([]string, 0, len(environ))
	for _, entry := range environ {
		key, _, _ := strings.Cut(entry, "=")
		switch {
		case key == "SSH_AUTH_SOCK", key == "GPG_AGENT_INFO", key == "GNUPGHOME",
			strings.HasPrefix(key, "AWS_"), strings.HasPrefix(key, "SCW_"):
		default:
			isolated = append(isolated, entry)
		}
	}
	env := handoffEnv(isolated, dir, record)
	for i, entry := range env {
		if strings.HasPrefix(entry, handoffPrefix+"HANDOFF=") {
			env[i] = handoffPrefix + "HANDOFF=" + DevelopmentHandoff
		}
	}
	return Launch{Path: path, Args: args, Env: env, Dir: dir, Record: record}, nil
}

func checkDevelopmentPath(root, path string) error {
	for _, canonical := range []string{root, path} {
		resolved, err := filepath.EvalSymlinks(canonical)
		if err != nil || !filepath.IsAbs(canonical) || resolved != canonical {
			return fmt.Errorf("development lab path %q is not an existing canonical directory", canonical)
		}
		info, err := os.Stat(canonical)
		if err != nil || !info.IsDir() {
			return fmt.Errorf("development lab path %q must be a directory", canonical)
		}
	}
	relative, err := filepath.Rel(root, path)
	if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, "../") {
		return fmt.Errorf("development lab path %q is outside the authorized workspace root", path)
	}
	return nil
}
