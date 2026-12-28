package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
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
	changes := []string{"bootstrap-management", "prepare-protected-upgrade-components", "join-management-audit-collector"}
	if !a.matches("bootstrap", request, presentation(expected, changes)) {
		t.Fatal("declined the reviewed plan for the pinned deployment")
	}
	a.plan.Profile.Collector = nil
	local := map[string]any{"management": expected["management"]}
	if !a.matches("bootstrap", request, presentation(local, changes[:2])) {
		t.Fatal("declined a verified bootstrap with mandatory local audit")
	}
	a.plan.Profile = p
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

func TestGuidedApprovalUsesAllDeclaredHAHostsAndExactListener(t *testing.T) {
	dir := t.TempDir()
	inventory := `hosts:
  cp1: {private_ip: 192.0.2.1, ssh_fingerprint: one}
  cp2: {private_ip: 192.0.2.2, ssh_fingerprint: two, asset_id: second}
  cp3: {private_ip: 192.0.2.3, ssh_fingerprint: three, reboot: true}
  worker: {private_ip: 192.0.2.4, ssh_fingerprint: four}
workloads:
  ha: {cp1: control-plane, cp2: control-plane, cp3: control-plane, worker: worker}
listeners:
  ha: [{host: 192.0.2.8, port: 6443}]
`
	if err := os.WriteFile(filepath.Join(dir, "hosts.yaml"), []byte(inventory), 0o600); err != nil {
		t.Fatal(err)
	}
	var a guidedApproval
	lines, err := a.inspectInventory(dir, installationProfile{Name: "ha"})
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 5 || len(a.assets) != 4 || a.endpoint["host"] != "192.0.2.8" ||
		a.endpoint["port"] != 6443 || !a.reboots["cp3"] || a.reboots["cp2"] {
		t.Fatalf("incorrect HA approval scope: %v, %v, %v", lines, a.assets, a.endpoint)
	}
	extra := lifecycle.Event{Operation: "hosts-prepare", Workspace: "management"}
	extra.Details = json.RawMessage(`{"text":"Prepare the listed hosts before commissioning. Reboot: cp2. Write the draft inventory files and reservation authority."}`)
	if a.matches("hosts-prepare", extra, lifecycle.Event{}) {
		t.Fatal("auto-authorized a reboot not declared by the operator")
	}
	extra.Details = json.RawMessage(`{"text":"Prepare the listed hosts before commissioning. Reboot: cp3. Write the draft inventory files and reservation authority."}`)
	if !a.matches("hosts-prepare", extra, lifecycle.Event{}) {
		t.Fatal("declined a declared reboot inside the approved scope")
	}
}

func TestGuidedTeardownRefusesChangedManagementContainer(t *testing.T) {
	profile := testInstallationProfile()
	rt := lifecycle.Runtime{IndexDigest: "sha256:" + strings.Repeat("a", 64),
		TreeDigest: "sha256:" + strings.Repeat("b", 64), EngineCommit: strings.Repeat("c", 40)}
	id := "sha256:" + strings.Repeat("d", 64)
	a := guidedApproval{plan: guidedPlan{Runtime: rt, Profile: profile, Steps: []string{"destroy-management"},
		Teardown: &lifecycle.InstallationInfo{ManagementUID: "original-management", ManagementContainer: "original-container"}}}
	request := lifecycle.Event{Operation: "destroy", Workspace: "management", RunID: "down", PlanID: id}
	for _, current := range []string{"original-container", "different-container"} {
		body, err := json.Marshal(map[string]any{"plan": map[string]any{"operation": "destroy", "topology": "byoh",
			"workspace": "management", "workspace_kind": "management", "target": "management",
			"role": "management-administrator", "runtime": rt, "plan_id": id,
			"expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339),
			"changes":    []string{"destroy-owned-kind-management", "archive-management-evidence", "stop-management-audit-observer"},
			"scope": map[string]any{"management_uid": "original-management", "container": current,
				"host": profile.Management.SSHHost, "api": "https://" + profile.Management.APIAddress + ":6443"}}})
		if err != nil {
			t.Fatal(err)
		}
		event := lifecycle.Event{RunID: "down", Details: body}
		if got := a.matchesTeardown("destroy-management", request, event); got != (current == "original-container") {
			t.Fatalf("approved=%t container=%s", got, current)
		}
	}
}

func TestGuidedOperationApprovalPromptCounts(t *testing.T) {
	for _, operation := range []string{"installation", "teardown"} {
		for _, yes := range []bool{false, true} {
			label := "interactive"
			expected := 1
			if yes {
				label, expected = "explicit-cli", 0
			}
			t.Run(operation+"/"+label, func(t *testing.T) {
				term := &fakeTerminal{answers: []string{"ok\n"}}
				term.install(t)
				scratch, err := filepath.EvalSymlinks(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				t.Setenv("XDG_STATE_HOME", scratch)
				path := filepath.Join(scratch, "profile.json")
				content := []byte("owner-controlled profile")
				if err := os.WriteFile(path, content, 0o600); err != nil {
					t.Fatal(err)
				}
				r, err := newByohRun("ok up", byohFlags{yes: yes}, nil, nil, io.Discard, io.Discard)
				if err != nil {
					t.Fatal(err)
				}
				defer r.close()
				a := &guidedApproval{profilePath: path}
				plan := guidedPlan{ProfileSHA: guidedDigest(content), ExpiresAt: time.Now().Add(time.Minute)}
				driver := installationDriver{run: r}
				if err := driver.approveInstallation(a, plan, operation); err != nil {
					t.Fatal(err)
				}
				data, err := os.ReadFile(filepath.Join(a.evidence.Dir, "authorization.json"))
				if err != nil {
					t.Fatal(err)
				}
				var receipt struct {
					Method string `json:"method"`
				}
				if err := json.Unmarshal(data, &receipt); err != nil || len(term.prompts) != expected || receipt.Method != label {
					t.Fatalf("prompts=%q receipt=%+v err=%v", term.prompts, receipt, err)
				}
				t.Logf("%s %s prompt count: %d", operation, label, len(term.prompts))
			})
		}
	}
}

func TestGuidedTeardownBindsHandoffToOriginalWorkloadOnly(t *testing.T) {
	profile := testInstallationProfile()
	source := lifecycle.Runtime{IndexDigest: "sha256:" + strings.Repeat("a", 64),
		TreeDigest: "sha256:" + strings.Repeat("b", 64), EngineCommit: strings.Repeat("c", 40)}
	target := lifecycle.Runtime{IndexDigest: "sha256:" + strings.Repeat("1", 64),
		TreeDigest: "sha256:" + strings.Repeat("2", 64), EngineCommit: strings.Repeat("3", 40)}
	id := "sha256:" + strings.Repeat("d", 64)
	state := &lifecycle.InstallationInfo{ManagementUID: "management-uid", ManagementContainer: "container",
		WorkloadUID: "workload-uid", WorkloadAssets: []string{"original-asset"}}
	approval := guidedApproval{plan: guidedPlan{Runtime: source, Handoff: &target, Profile: profile,
		Steps: []string{"destroy-workload", "destroy-management"}, Teardown: state}}
	for _, tc := range []struct {
		name, step, uid string
		runtime         lifecycle.Runtime
		want            bool
	}{
		{"corrected workload", "destroy-workload", state.WorkloadUID, target, true},
		{"source cannot execute handoff workload", "destroy-workload", state.WorkloadUID, source, false},
		{"changed workload", "destroy-workload", "different", target, false},
		{"management uses original", "destroy-management", "", source, true},
		{"handoff cannot execute management", "destroy-management", "", target, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			workspace, kind, role := profile.Name, "workload", "workload-operator"
			changes := []string{"withdraw-target-guard-registration", "reset-target-cluster", "verify-host-cleanup",
				"retire-target-enrollments", "remove-original-enrollment-csrs", "release-target-reservations", "stop-target-audit-observers-after-teardown"}
			scope := map[string]any{"management_uid": state.ManagementUID, "cluster_uid": tc.uid, "asset_ids": state.WorkloadAssets}
			if tc.step == "destroy-management" {
				workspace, kind, role = "management", "management", "management-administrator"
				changes = []string{"destroy-owned-kind-management", "archive-management-evidence", "stop-management-audit-observer"}
				scope = map[string]any{"management_uid": state.ManagementUID, "container": state.ManagementContainer,
					"host": profile.Management.SSHHost, "api": "https://" + profile.Management.APIAddress + ":6443"}
			}
			body, err := json.Marshal(map[string]any{"plan": map[string]any{"operation": "destroy", "topology": "byoh",
				"workspace": workspace, "workspace_kind": kind, "target": workspace, "role": role,
				"runtime": tc.runtime, "plan_id": id, "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339),
				"changes": changes, "scope": scope, "warnings": []string{"Backup policy: without-backup"}}})
			if err != nil {
				t.Fatal(err)
			}
			request := lifecycle.Event{Operation: "destroy", Workspace: workspace, RunID: "down", PlanID: id}
			if got := approval.matchesTeardown(tc.step, request, lifecycle.Event{RunID: "down", Details: body}); got != tc.want {
				t.Errorf("match = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestCleanupTransitionBoundToGuidedWorkloadApproval(t *testing.T) {
	profile := testInstallationProfile()
	profile.Collector = nil
	profile.Protection = "guard"
	id := "sha256:" + strings.Repeat("a", 64)
	a := guidedApproval{managementUID: "mgmt", slotUID: "slot", assets: []string{"cp"}, plan: guidedPlan{Profile: profile, CleanupTransition: cleanupTransition}}
	req := lifecycle.Event{Operation: "up", RunID: "run", PlanID: id}
	scope := map[string]any{"management_uid": "mgmt", "asset_ids": a.assets, "slot_uid": "slot", "namespace_uid": nil, "cluster_uid": nil, "api_endpoint": nil}
	for _, pin := range []string{"", "unknown", cleanupTransition} {
		if pin != "" {
			scope["cleanup_transition"] = pin
		}
		payload, err := json.Marshal(map[string]any{"plan": map[string]any{
			"operation": "up", "topology": "byoh", "workspace": profile.Name, "workspace_kind": "workload",
			"target": profile.Name, "role": "workload-operator", "scope": scope, "changes": []string{"bootstrap", "reserve", "enroll", "provision", "register-guard", "protect"},
			"plan_id": id, "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339)}})
		if err != nil {
			t.Fatal(err)
		}
		if a.matches("up", req, lifecycle.Event{RunID: "run", Details: payload}) != (pin == cleanupTransition) {
			t.Fatal("unexpected approval for pin", pin)
		}
	}
}

func TestGuidedWorkloadRelayFollowsProtectionChoice(t *testing.T) {
	id := "sha256:" + strings.Repeat("a", 64)
	day0 := []string{"bootstrap", "reserve", "enroll", "provision"}
	guarded := append(append([]string(nil), day0...), "register-guard", "protect")
	for _, protection := range []string{"", "none", "guard"} {
		profile := testInstallationProfile()
		profile.Collector = nil
		profile.Protection = protection
		a := guidedApproval{managementUID: "mgmt", slotUID: "slot", assets: []string{"cp"}, plan: guidedPlan{Profile: profile}}
		req := lifecycle.Event{Operation: "up", RunID: "run", PlanID: id}
		scope := map[string]any{"management_uid": "mgmt", "asset_ids": a.assets, "slot_uid": "slot", "namespace_uid": nil, "cluster_uid": nil, "api_endpoint": nil}
		for _, changes := range [][]string{day0, guarded} {
			payload, err := json.Marshal(map[string]any{"plan": map[string]any{
				"operation": "up", "topology": "byoh", "workspace": profile.Name, "workspace_kind": "workload",
				"target": profile.Name, "role": "workload-operator", "scope": scope, "changes": changes,
				"plan_id": id, "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339)}})
			if err != nil {
				t.Fatal(err)
			}
			want := (protection == "guard") == (len(changes) == len(guarded))
			if got := a.matches("up", req, lifecycle.Event{RunID: "run", Details: payload}); got != want {
				t.Fatalf("protection %q with changes %v: match = %t, want %t", protection, changes, got, want)
			}
		}
	}
}

func TestGuidedTeardownFollowsRecordedProtection(t *testing.T) {
	profile := testInstallationProfile()
	profile.Collector = nil
	rt := lifecycle.Runtime{IndexDigest: "sha256:" + strings.Repeat("a", 64),
		TreeDigest: "sha256:" + strings.Repeat("b", 64), EngineCommit: strings.Repeat("c", 40)}
	id := "sha256:" + strings.Repeat("d", 64)
	reset := []string{"reset-target-cluster", "verify-host-cleanup", "retire-target-enrollments",
		"remove-original-enrollment-csrs", "release-target-reservations"}
	withdraw := append([]string{"withdraw-target-guard-registration"}, reset...)
	// A workload without a reported mode comes from a release that protects every workload.
	for _, protection := range []string{"", "guard", "none"} {
		state := &lifecycle.InstallationInfo{ManagementUID: "m", ManagementContainer: "c", WorkloadUID: "w",
			WorkloadAssets: []string{"asset"}, Workload: "tearing-down", Protection: protection}
		a := guidedApproval{plan: guidedPlan{Runtime: rt, Profile: profile, Steps: []string{"destroy-workload"}, Teardown: state}}
		for _, changes := range [][]string{reset, withdraw} {
			body, err := json.Marshal(map[string]any{"plan": map[string]any{"operation": "destroy", "topology": "byoh",
				"workspace": profile.Name, "workspace_kind": "workload", "target": profile.Name, "role": "workload-operator",
				"runtime": rt, "plan_id": id, "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339),
				"changes": changes, "scope": map[string]any{"management_uid": "m", "cluster_uid": "w", "asset_ids": state.WorkloadAssets},
				"warnings": []string{"Backup policy: without-backup"}}})
			if err != nil {
				t.Fatal(err)
			}
			request := lifecycle.Event{Operation: "destroy", Workspace: profile.Name, RunID: "down", PlanID: id}
			want := (protection == "none") == (len(changes) == len(reset))
			if got := a.matchesTeardown("destroy-workload", request, lifecycle.Event{RunID: "down", Details: body}); got != want {
				t.Fatalf("protection %q with changes %v: match = %t, want %t", protection, changes, got, want)
			}
		}
	}
}

func TestGuidedPromptsDiscloseTheEnginePlans(t *testing.T) {
	for _, protection := range []string{"", "none", "guard"} {
		profile := testInstallationProfile()
		profile.Protection = protection
		text := strings.Join(installationRoleLines(profile), "\n")
		// The administrator binding always delegates Guard registration (authorize-workload-guard-registration).
		if !strings.Contains(text, "Guard registration") && !strings.Contains(text, "permission to register its Cluster with the Guard") {
			t.Fatalf("protection %q: the delegated Guard registration permission is not disclosed:\n%s", protection, text)
		}
		activates := slices.Contains(guidedWorkloadChanges(profile), "register-guard")
		if strings.Contains(text, "register with Guard and verify protection") != activates ||
			strings.Contains(text, "does not use that permission") == activates {
			t.Fatalf("protection %q: the prompt does not match the up plan %v:\n%s", protection, guidedWorkloadChanges(profile), text)
		}
	}
	profile := testInstallationProfile()
	for _, reported := range []string{"", "guard", "none"} {
		state := lifecycle.InstallationInfo{Protection: reported}
		withdraws := slices.Contains(guidedTeardownChanges(profile, state), "withdraw-target-guard-registration")
		if line := teardownGuardLine(state); strings.Contains(line, "Withdraw") != withdraws || withdraws == (reported == "none") {
			t.Fatalf("reported %q: teardown prompt %q does not match the destroy plan", reported, line)
		}
	}
}
