package installerrelease

import (
	"crypto/sha256"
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

const (
	recordName   = ".ok-installer-release.json"
	envelopeName = ".ok-installer-release.dsse.json"
)

// Record describes one installed release runtime for display. It is not a
// trust anchor: Verify re-checks the stored signed envelope against the
// current trust root and compares the tree with the signed tree digest.
type Record struct {
	Format          string    `json:"format"`
	Reference       string    `json:"reference"`
	IndexDigest     string    `json:"indexDigest"`
	Platform        string    `json:"platform"`
	ManifestDigest  string    `json:"manifestDigest"`
	Version         string    `json:"version"`
	OKLabCommit     string    `json:"oklabCommit"`
	StatementSHA256 string    `json:"statementSHA256"`
	SignedBy        []string  `json:"signedBy"`
	TreeSHA256      string    `json:"treeSHA256"`
	InstalledAt     time.Time `json:"installedAt"`
}

const recordFormat = "ok-installer-release-record/v1"

// DefaultCacheRoot is $XDG_DATA_HOME/ok/installer/releases, else
// ~/.local/share/ok/installer/releases (macOS included, like the existing
// lifecycle state under ~/.local/state/ok).
func DefaultCacheRoot() (string, error) {
	base := os.Getenv("XDG_DATA_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(home, ".local", "share")
	}
	if !filepath.IsAbs(base) {
		return "", fmt.Errorf("XDG_DATA_HOME must be absolute")
	}
	return filepath.Join(base, "ok", "installer", "releases"), nil
}

// ensurePrivateDir creates dir (mode 0700) and refuses a symlink, a foreign
// owner or group/other access.
func ensurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("release cache %s is not a real directory", dir)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("release cache %s is accessible by other users (mode %o); use mode 0700", dir, info.Mode().Perm())
	}
	return checkOwner(dir, info)
}

// releaseDir is <cache>/sha256-<index hex>/<os>-<arch>.
func releaseDir(cacheRoot, indexDigest, platform string) string {
	return filepath.Join(cacheRoot, strings.Replace(indexDigest, ":", "-", 1), strings.Replace(platform, "/", "-", 1))
}

// treeDigest hashes every entry below root except the record and envelope: path, type,
// executable bit, and file content or symlink target, in sorted order.
func treeDigest(root string) (string, error) {
	type entry struct{ path, line string }
	var entries []entry
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if rel == "." || rel == recordName || rel == envelopeName {
			return nil
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			entries = append(entries, entry{rel, "l " + rel + " " + target})
		case info.IsDir():
			entries = append(entries, entry{rel, "d " + rel})
		case info.Mode().IsRegular():
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			h := sha256.New()
			_, err = io.Copy(h, f)
			f.Close()
			if err != nil {
				return err
			}
			kind := "f"
			if info.Mode().Perm()&0o100 != 0 {
				kind = "x"
			}
			entries = append(entries, entry{rel, kind + " " + rel + " " + hex.EncodeToString(h.Sum(nil))})
		default:
			return fmt.Errorf("unexpected file type at %s", rel)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].path < entries[j].path })
	h := sha256.New()
	for _, e := range entries {
		fmt.Fprintln(h, e.line)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// sealTree makes the extracted tree read-only (files 0444/0555, dirs 0555).
func sealTree(root string) error {
	var dirs []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
		case info.IsDir():
			dirs = append(dirs, p)
		default:
			mode := os.FileMode(0o444)
			if info.Mode().Perm()&0o100 != 0 {
				mode = 0o555
			}
			return os.Chmod(p, mode)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := os.Chmod(dirs[i], 0o555); err != nil {
			return err
		}
	}
	return nil
}

// Verify checks an installed release against its signature, not against the
// local record: the stored DSSE envelope must still be signed by the current
// trust root at now (revoked or expired keys fail), must name this index and
// platform, and the tree on disk must hash to the signed tree digest.
func Verify(cacheRoot, indexDigest, platform string, trust TrustRoot, now time.Time) (Record, string, error) {
	if !digestPattern.MatchString(indexDigest) {
		return Record{}, "", fmt.Errorf("release digest must be sha256:<64 hex>")
	}
	dir := releaseDir(cacheRoot, indexDigest, platform)
	info, err := os.Lstat(dir)
	if err != nil {
		return Record{}, "", fmt.Errorf("release %s is not installed for %s", indexDigest, platform)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return Record{}, "", fmt.Errorf("release directory %s is not a real directory", dir)
	}
	envelope, err := readRegular(filepath.Join(dir, envelopeName), 4<<20)
	if err != nil {
		return Record{}, "", fmt.Errorf("release %s has no stored signature; it is incomplete: %w", indexDigest, err)
	}
	payload, signers, err := trust.VerifyEnvelope(envelope, now)
	if err != nil {
		return Record{}, "", fmt.Errorf("installed release %s: %w", indexDigest, err)
	}
	statement, err := ParseStatement(payload, indexDigest)
	if err != nil {
		return Record{}, "", fmt.Errorf("installed release %s: %w", indexDigest, err)
	}
	signed, ok := statement.Predicate.Platforms[platform]
	if !ok {
		return Record{}, "", fmt.Errorf("installed release %s is not signed for %s", indexDigest, platform)
	}
	got, err := treeDigest(dir)
	if err != nil {
		return Record{}, "", err
	}
	if "sha256:"+got != signed.Tree {
		return Record{}, "", fmt.Errorf("release %s was modified after installation (tree sha256:%s, signed %s); it is not used", indexDigest, got, signed.Tree)
	}
	data, err := readRegular(filepath.Join(dir, recordName), 1<<20)
	if err != nil {
		return Record{}, "", fmt.Errorf("release %s has no install record", indexDigest)
	}
	var rec Record
	if err := decodeStrict(data, &rec); err != nil || rec.Format != recordFormat || rec.IndexDigest != indexDigest ||
		rec.Platform != platform || rec.ManifestDigest != signed.Manifest || rec.Version != statement.Predicate.Version ||
		rec.OKLabCommit != statement.Predicate.OKLab.Commit || "sha256:"+rec.TreeSHA256 != signed.Tree {
		return Record{}, "", fmt.Errorf("release %s has an install record that differs from its signed statement", indexDigest)
	}
	rec.SignedBy = signers
	return rec, dir, nil
}

func readRegular(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("%s is not a bounded regular file", filepath.Base(path))
	}
	return os.ReadFile(path)
}

// List returns the installed releases for platform (records only, unverified).
func List(cacheRoot, platform string) ([]Record, error) {
	entries, err := os.ReadDir(cacheRoot)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Record
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "sha256-") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(cacheRoot, e.Name(), strings.Replace(platform, "/", "-", 1), recordName))
		if err != nil {
			continue
		}
		var rec Record
		if json.Unmarshal(data, &rec) == nil && rec.Format == recordFormat {
			out = append(out, rec)
		}
	}
	return out, nil
}
