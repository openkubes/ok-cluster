package main

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/openkubes/ok-cluster/internal/lifecycle"
)

// Every BYOH command through the real dispatch (run), with an explicit
// --workspace and inside the workspace: the command reaches exactly its
// OKLab target under the bound release, and nothing reaches the legacy
// Same-Plane/Runner paths. Only the engine process is replaced.
func TestEveryByohCommandThroughTheRealDispatch(t *testing.T) {
	digest := installByohRelease(t, true, lifecycle.EngineMarkerFile, lifecycle.UnifiedUpMarkerFile)
	workload := boundWorkspace(t, digest, "workload")
	management := boundWorkspace(t, digest, "management")
	var launches, relays []string
	info := map[string][]string{}
	kindOf := map[string]string{workload: "workload", management: "management"}
	previous := byohLaunch
	t.Cleanup(func() { byohLaunch = previous })
	cwd, _ := os.Getwd()
	t.Cleanup(func() { os.Chdir(cwd) })

	type want struct {
		args       []string
		ws, target string
	}
	cases := []want{
		{[]string{"up"}, workload, "up"},
		{[]string{"up"}, management, "bootstrap"},
		{[]string{"down"}, workload, "destroy"},
		{[]string{"down"}, management, "destroy"},
		{[]string{"status"}, workload, "lifecycle-status"},
		{[]string{"status"}, management, "status"},
		{[]string{"recover"}, workload, "recover"},
		{[]string{"kubeconfig"}, workload, "kubeconfig"},
		{[]string{"verify"}, workload, "network-check"},
		{[]string{"hosts", "plan"}, management, "hosts-plan"},
		{[]string{"hosts", "prepare"}, management, "hosts-prepare"},
		{[]string{"commission"}, management, "commission"},
	}
	for _, c := range cases {
		for _, inside := range []bool{false, true} {
			name := strings.Join(c.args, " ") + "/" + kindOf[c.ws]
			byohLaunch = fakeEngine(t, workspaceInfo(digest, kindOf[c.ws]), &launches, &relays, nil)
			launches = nil
			args := append([]string{}, c.args...)
			if inside {
				os.Chdir(c.ws)
			} else {
				os.Chdir(t.TempDir())
				args = append(args, "--workspace", c.ws)
			}
			var out bytes.Buffer
			if err := run(args, &out, &out); err != nil {
				t.Fatalf("%s inside=%v: %v\n%s", name, inside, err, out.String())
			}
			if len(launches) == 0 || launches[len(launches)-1] != c.target {
				t.Fatalf("%s inside=%v: launches %v, want target %s\n%s", name, inside, launches, c.target, out.String())
			}
			info[name] = launches
		}
	}
	// Removed in v1.1.0: step selection and the workload release transition.
	os.Chdir(t.TempDir())
	launches = nil
	var out bytes.Buffer
	if err := run([]string{"up", "--workspace", workload, "--from", "provision"}, &out, &out); err == nil || len(launches) != 0 {
		t.Fatalf("--from accepted: %v %v", err, launches)
	}
	if err := run([]string{"release-transition", "--from", digest, "--to", "sha256:" + strings.Repeat("9", 64),
		"--workspace", workload}, &out, &out); err == nil || len(launches) != 0 {
		t.Fatalf("workload release transition reached an engine: %v %v", err, launches)
	}
}
