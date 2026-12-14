package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openkubes/ok-cluster/internal/lifecycle"
)

func TestGuidedApprovalOnlyRelaysTheExpectedBoundStep(t *testing.T) {
	p := testInstallationProfile()
	rt := lifecycle.Runtime{IndexDigest: "sha256:" + strings.Repeat("a", 64),
		TreeDigest: "sha256:" + strings.Repeat("b", 64), EngineCommit: strings.Repeat("c", 40)}
	planID := "sha256:" + strings.Repeat("d", 64)
	profile := filepath.Join(t.TempDir(), "profile.json")
	content := []byte("owner-controlled profile")
	if err := os.WriteFile(profile, content, 0o600); err != nil {
		t.Fatal(err)
	}
	a := guidedApproval{profilePath: profile, evidence: &lifecycle.Run{Dir: t.TempDir()},
		plan: guidedPlan{Profile: p, Runtime: rt, ProfileSHA: guidedDigest(content), ExpiresAt: time.Now().Add(time.Minute)}}
	request := lifecycle.Event{Operation: "bootstrap", Workspace: "management", RunID: "bootstrap", PlanID: planID}
	expected := map[string]any{"management": map[string]any{"host": p.Management.SSHHost,
		"api": "https://" + p.Management.APIAddress + ":6443", "sshFingerprint": p.Management.Fingerprint},
		"collector": map[string]any{"sshHost": p.Collector.SSHHost, "sshFingerprint": p.Collector.Fingerprint,
			"path": p.Collector.Path}}
	presentation := func(scope map[string]any, changes []string) lifecycle.Event {
		payload := map[string]any{"plan": map[string]any{"operation": "bootstrap", "topology": "byoh",
			"workspace": "management", "workspace_kind": "management", "target": "management",
			"runtime": rt, "role": "management-administrator", "scope": scope, "changes": changes,
			"plan_id": planID, "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339)}}
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		return lifecycle.Event{RunID: "bootstrap", Details: raw}
	}
	changes := []string{"bootstrap-management", "join-management-audit-collector"}
	if !a.matches("bootstrap", request, presentation(expected, changes)) {
		t.Fatal("declined the reviewed plan for the pinned deployment")
	}
	if a.matches("bootstrap", request, presentation(expected, []string{"bootstrap-management", "join-management-audit-collector", "unknown-mutation"})) {
		t.Fatal("accepted a mutation outside the installation plan")
	}
	expected["other_host"] = "192.0.2.90"
	if accepted, err := a.authorize("bootstrap", request, presentation(expected, changes)); accepted || err != nil {
		t.Fatalf("scope change accepted=%t error=%v", accepted, err)
	}
	delete(expected, "other_host")
	if accepted, _ := a.authorize("bootstrap", request, presentation(expected, changes)); accepted {
		t.Fatal("reused the parent approval after scope changed")
	}
	a.next = 0
	if err := os.WriteFile(profile, []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if accepted, _ := a.authorize("bootstrap", request, presentation(expected, changes)); accepted {
		t.Fatal("accepted the plan after its profile changed")
	}
}
