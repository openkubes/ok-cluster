package installerrelease

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func developmentFixture(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"oklab", "bin"} {
		if err := os.Mkdir(filepath.Join(root, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	commit := strings.Repeat("a", 40)
	manifest := fmt.Sprintf(`{"format":"ok-installer-runtime/v1","platform":"linux/arm64","oklabCommit":%q,"complete":true,"missing":[]}`, commit)
	for name, content := range map[string]string{
		"oklab/.oklab-commit": commit, "ok-runtime.json": manifest, "bin/make": "fake make",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, name := range []string{".", "oklab", "bin"} {
			_ = os.Chmod(filepath.Join(root, name), 0o700)
		}
	})
	return root
}

func TestDevelopmentBuildMustMatchExplicitTree(t *testing.T) {
	root := developmentFixture(t)
	if err := sealTree(root); err != nil {
		t.Fatal(err)
	}
	record, err := DescribeDevelopmentRuntime(root, "linux/arm64")
	if err != nil {
		t.Fatal(err)
	}
	launch, err := PrepareDevelopmentLaunch(root, record.TreeDigest, "linux/arm64", []string{"up"},
		[]string{"OK_INSTALLER_HANDOFF=" + HandoffFormat, "OK_INSTALLER_VERSION=v9"})
	if err != nil || launch.Record.OKLabCommit != strings.Repeat("a", 40) ||
		launch.Record.Version != "development" || launch.Path != filepath.Join(root, "bin", "make") {
		t.Fatalf("launch %v, error %v", launch, err)
	}
	for _, entry := range launch.Env {
		if strings.HasPrefix(entry, "OK_INSTALLER_HANDOFF=") && entry != "OK_INSTALLER_HANDOFF="+DevelopmentHandoff {
			t.Fatal(entry)
		}
	}
	if _, err := VerifyDevelopmentRuntime(root, "sha256:"+strings.Repeat("b", 64), "linux/arm64"); err == nil {
		t.Fatal("accepted a different digest")
	}
	if _, err := VerifyDevelopmentRuntime(root, record.TreeDigest, "linux/amd64"); err == nil {
		t.Fatal("accepted a different runtime platform")
	}
	if _, _, err := Verify(filepath.Dir(root), record.TreeDigest, "linux/arm64", TrustRoot{}, time.Now()); err == nil {
		t.Fatal("unsigned local build passed signed release verification")
	}
}

func TestDevelopmentBuildRejectsUnsafeEntries(t *testing.T) {
	for _, name := range []string{"writable child", "escaping link", "signed metadata"} {
		t.Run(name, func(t *testing.T) {
			root := developmentFixture(t)
			var err error
			switch name {
			case "escaping link":
				err = os.Symlink("../../outside", filepath.Join(root, "bin", "escape"))
			case "signed metadata":
				err = os.WriteFile(filepath.Join(root, recordName), []byte("{}"), 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := sealTree(root); err != nil {
				t.Fatal(err)
			}
			if name == "writable child" {
				if err := os.Chmod(filepath.Join(root, "bin", "make"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := DescribeDevelopmentRuntime(root, "linux/arm64"); err == nil {
				t.Fatalf("accepted %s", name)
			}
		})
	}
}

func TestDevelopmentScopeRejectsOtherWorkspaceAndAliases(t *testing.T) {
	root := developmentFixture(t)
	if err := checkDevelopmentPath(root, filepath.Join(root, "oklab")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(root), filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Dir(root), filepath.Join(root, "escape"), root} {
		if err := checkDevelopmentPath(root, path); err == nil {
			t.Fatalf("accepted %s", path)
		}
	}
}
