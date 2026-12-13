//go:build linux

package installerrelease

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	developmentPolicyPath = "/etc/openkubes/development.json"
	labHostNamespace      = "/run/openkubes/host-net"
	nsfsMagic             = 0x6e736673
)

type developmentPolicy struct {
	UID       int       `json:"uid"`
	Workspace string    `json:"workspace_root"`
	Network   string    `json:"network_namespace"`
	ExpiresAt time.Time `json:"expires_at"`
}

// DevelopmentSession authenticates the locally administered lab context.
// Network routing, host accounts and credential isolation are owned by the
// site. The unsigned runtime has no authority to enroll another runner.
func DevelopmentSession(runtimeDir string, workspaces ...string) (string, error) {
	if os.Getuid() == 0 || os.Getuid() != os.Geteuid() {
		return "", fmt.Errorf("development execution needs a dedicated non-root Linux lab runner")
	}
	if err := systemOwned(developmentPolicyPath); err != nil {
		return "", err
	}
	raw, err := readRegular(developmentPolicyPath, 16<<10)
	if err != nil {
		return "", fmt.Errorf("read installed development lab policy: %w", err)
	}
	var policy developmentPolicy
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&policy); err != nil || !json.Valid(raw) || policy.UID != os.Getuid() ||
		!time.Now().Before(policy.ExpiresAt) {
		return "", fmt.Errorf("development lab policy is invalid, expired or names a different account")
	}
	account, err := user.LookupId(strconv.Itoa(policy.UID))
	if err != nil || os.Getenv("HOME") != account.HomeDir || checkDevelopmentPath(policy.Workspace, account.HomeDir) != nil {
		return "", fmt.Errorf("development execution needs the dedicated lab account home")
	}
	for _, name := range []string{"XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"} {
		if path := os.Getenv(name); path != "" {
			if err := checkDevelopmentPath(policy.Workspace, path); err != nil {
				return "", err
			}
		}
	}
	if !strings.HasPrefix(policy.Network, "/run/netns/") || systemOwned(policy.Network) != nil {
		return "", fmt.Errorf("development lab policy needs a system-owned network namespace")
	}
	approved, err := os.Stat(policy.Network)
	current, currentErr := os.Stat("/proc/self/ns/net")
	// A non-root runner generally cannot follow /proc/1/ns/net. The
	// administrator pins the host namespace before entering the lab one.
	if err := systemOwned(labHostNamespace); err != nil {
		return "", err
	}
	initial, initialErr := os.Stat(labHostNamespace)
	var filesystem syscall.Statfs_t
	if err != nil || currentErr != nil || initialErr != nil ||
		syscall.Statfs(labHostNamespace, &filesystem) != nil || filesystem.Type != nsfsMagic ||
		!os.SameFile(approved, current) || os.SameFile(initial, current) {
		return "", fmt.Errorf("process is outside the configured lab network namespace")
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil || !strings.Contains(string(status), "\nNoNewPrivs:\t1\n") ||
		!strings.Contains(string(status), "\nCapPrm:\t0000000000000000\n") {
		return "", fmt.Errorf("development lab runner needs no-new-privileges and no process capabilities")
	}
	for _, path := range append([]string{runtimeDir}, workspaces...) {
		if err := checkDevelopmentPath(policy.Workspace, path); err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(raw)), nil
}

func systemOwned(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("system policy path must be absolute and canonical")
	}
	for {
		info, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("development lab policy or namespace is unavailable: %w", err)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("development lab policy path %q must be controlled by root", path)
		}
		parent := filepath.Dir(path)
		if parent == path {
			return nil
		}
		path = parent
	}
}
