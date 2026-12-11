package installerrelease

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// HandoffFormat names the environment contract between the OK CLI and the
// OKLab engine of a verified release (docs/byoh-runtime-packaging.md).
const HandoffFormat = "ok-installer-handoff/v1"

// handoffPrefix marks every variable of the contract; inherited values with
// this prefix are dropped so that only the CLI can set them.
const handoffPrefix = "OK_INSTALLER_"

var commandName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)

// Launch is a command of an installed release, prepared only after the release
// verified against its signature and its provenance bindings held.
type Launch struct {
	Path   string   // absolute path of the release executable (inside Dir/bin)
	Args   []string // arguments after the command name
	Env    []string // environment for the command, including the handoff
	Dir    string   // verified release directory
	Record Record
}

// PrepareLaunch verifies the installed release (signature with the current
// trust root, signed tree digest, install record) and binds the start to it:
//   - the command is a bare name resolved only inside the release's bin/;
//     its target must stay inside the release and be an executable file;
//   - the OKLab commit in the tree (oklab/.oklab-commit, ok-runtime.json) must
//     equal the signed statement's OKLab commit, and the runtime manifest must
//     name this platform;
//   - the handoff variables come only from the verified release; any inherited
//     OK_INSTALLER_* value is removed; Python never writes bytecode into the
//     release (PYTHONDONTWRITEBYTECODE=1).
func PrepareLaunch(cacheRoot, indexDigest, platform string, trust TrustRoot, now time.Time,
	command string, args []string, environ []string) (Launch, error) {
	if !commandName.MatchString(command) {
		return Launch{}, fmt.Errorf("release command %q must be a bare name from the release's bin/", command)
	}
	rec, dir, err := Verify(cacheRoot, indexDigest, platform, trust, now)
	if err != nil {
		return Launch{}, err
	}
	if err := checkProvenance(dir, rec); err != nil {
		return Launch{}, fmt.Errorf("release %s: %w", indexDigest, err)
	}
	path, err := releaseExecutable(dir, command)
	if err != nil {
		return Launch{}, fmt.Errorf("release %s: %w", indexDigest, err)
	}
	return Launch{Path: path, Args: append([]string(nil), args...), Env: handoffEnv(environ, dir, rec), Dir: dir, Record: rec}, nil
}

// checkProvenance compares the provenance carried inside the tree with the
// signed statement (rec equals the statement after Verify). The tree digest
// already covers these files; this catches a release whose producer signed an
// OKLab commit other than the one it packaged.
func checkProvenance(dir string, rec Record) error {
	data, err := readRegular(filepath.Join(dir, "oklab", ".oklab-commit"), 128)
	if err != nil {
		return fmt.Errorf("runtime has no OKLab commit record: %w", err)
	}
	if strings.TrimSpace(string(data)) != rec.OKLabCommit {
		return fmt.Errorf("runtime OKLab commit %q differs from the signed commit %s", strings.TrimSpace(string(data)), rec.OKLabCommit)
	}
	data, err = readRegular(filepath.Join(dir, "ok-runtime.json"), 1<<20)
	if err != nil {
		return fmt.Errorf("runtime has no ok-runtime.json: %w", err)
	}
	var manifest struct {
		Format      string `json:"format"`
		Platform    string `json:"platform"`
		OKLabCommit string `json:"oklabCommit"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return fmt.Errorf("ok-runtime.json: %w", err)
	}
	if manifest.Format != "ok-installer-runtime/v1" || manifest.Platform != rec.Platform || manifest.OKLabCommit != rec.OKLabCommit {
		return fmt.Errorf("ok-runtime.json (%s, %s, oklab %s) differs from the signed release (%s, oklab %s)",
			manifest.Format, manifest.Platform, manifest.OKLabCommit, rec.Platform, rec.OKLabCommit)
	}
	return nil
}

func releaseExecutable(dir, command string) (string, error) {
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", err
	}
	target, err := filepath.EvalSymlinks(filepath.Join(dir, "bin", command))
	if err != nil {
		return "", fmt.Errorf("command %q is not part of the release", command)
	}
	if rel, err := filepath.Rel(root, target); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("command %q resolves outside the release", command)
	}
	info, err := os.Stat(target)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("command %q is not an executable file of the release", command)
	}
	return filepath.Join(dir, "bin", command), nil
}

func handoffEnv(environ []string, dir string, rec Record) []string {
	env := make([]string, 0, len(environ)+9)
	path := ""
	for _, kv := range environ {
		key, _, _ := strings.Cut(kv, "=")
		switch {
		case strings.HasPrefix(kv, handoffPrefix):
		case strings.HasPrefix(kv, "PATH="):
			path = strings.TrimPrefix(kv, "PATH=")
		case key == "MAKEFLAGS", key == "GNUMAKEFLAGS", key == "MFLAGS", key == "MAKEFILES",
			key == "BASH_ENV", key == "ENV", key == "SHELLOPTS", key == "BASHOPTS",
			strings.HasPrefix(key, "BASH_FUNC_"), strings.HasPrefix(key, "PYTHON"),
			strings.HasPrefix(key, "LD_"), strings.HasPrefix(key, "DYLD_"):
		default:
			env = append(env, kv)
		}
	}
	bin := filepath.Join(dir, "bin")
	if path != "" {
		bin += string(os.PathListSeparator) + path
	}
	return append(env,
		"PATH="+bin,
		// Release content must not write into the release; read-only modes do not stop root.
		"PYTHONDONTWRITEBYTECODE=1",
		handoffPrefix+"HANDOFF="+HandoffFormat,
		handoffPrefix+"RELEASE_DIR="+dir,
		handoffPrefix+"RELEASE_DIGEST="+rec.IndexDigest,
		handoffPrefix+"PLATFORM="+rec.Platform,
		handoffPrefix+"MANIFEST_DIGEST="+rec.ManifestDigest,
		handoffPrefix+"TREE_DIGEST=sha256:"+rec.TreeSHA256,
		handoffPrefix+"OKLAB_COMMIT="+rec.OKLabCommit,
		handoffPrefix+"VERSION="+rec.Version,
	)
}
