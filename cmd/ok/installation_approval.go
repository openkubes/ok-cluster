package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/openkubes/ok-cluster/internal/lifecycle"
)

const guidedConfirmation = "guided-installation/v1"
const guidedConfirmationEnv = "OKC_INSTALLATION_CONFIRMATION"

var guidedSteps = []string{"bootstrap", "hosts-prepare", "commission", "authorize", "binding", "up"}

type guidedPlan struct {
	Format     string              `json:"format"`
	Profile    installationProfile `json:"profile"`
	ProfileSHA string              `json:"profile_sha256"`
	Runtime    lifecycle.Runtime   `json:"runtime"`
	Steps      []string            `json:"steps"`
	Files      map[string]string   `json:"initial_files"`
	ExpiresAt  time.Time           `json:"expires_at"`
}

type guidedApproval struct {
	plan          guidedPlan
	profilePath   string
	evidence      *lifecycle.Run
	planID        string
	next          int
	managementUID string
	slotUID       string
	files         map[string]string
}

func guidedDigest(data []byte) string { return fmt.Sprintf("sha256:%x", sha256.Sum256(data)) }

func launchRuntime(env []string) lifecycle.Runtime {
	var r lifecycle.Runtime
	for _, v := range env {
		key, value, _ := strings.Cut(v, "=")
		switch key {
		case "OK_INSTALLER_RELEASE_DIGEST":
			r.IndexDigest = value
		case "OK_INSTALLER_TREE_DIGEST":
			r.TreeDigest = value
		case "OK_INSTALLER_OKLAB_COMMIT":
			r.EngineCommit = value
		}
	}
	return r
}

// Begin only on a fresh pair of workspaces owned by the operator who is
// explicitly acting in both roles. Resumes and separate-workspace commands
// continue to use their existing authorizations.
func (d *installationDriver) beginGuidedApproval(state lifecycle.InstallationInfo) error {
	if d.run.ui.JSON() || state.ConfirmationPlan != guidedConfirmation || state.Management != "configured" ||
		state.Workload != "absent" || state.Authority || state.Preparing {
		return nil
	}
	if d.run.dev != "" {
		// Isolated development jobs can still rely on the lab's own approval.
		// Require a real controlling terminal before adding a prompt to one.
		tty, err := openTerminal()
		if err != nil {
			return nil
		}
		tty.Close()
	}
	content, err := os.ReadFile(d.profile)
	if err != nil {
		return err
	}
	profile, err := readInstallation(d.profile)
	if err != nil {
		return err
	}
	launch, err := d.prepare(nil)
	if err != nil {
		return err
	}
	runtime := launchRuntime(launch.Env)
	if runtime.IndexDigest != profile.Release || !releaseDigest.MatchString(runtime.TreeDigest) || runtime.EngineCommit == "" {
		return errors.New("guided authorization requires the verified installation runtime")
	}
	a := &guidedApproval{profilePath: d.profile, files: make(map[string]string)}
	if err := a.track(d.management, "day0.yaml", "hosts.yaml"); err != nil {
		return err
	}
	now := time.Now().UTC()
	initial := make(map[string]string)
	for path, digest := range a.files {
		initial[path] = digest
	}
	plan := guidedPlan{Format: guidedConfirmation, Profile: profile, ProfileSHA: guidedDigest(content),
		Runtime: runtime, Steps: guidedSteps, Files: initial, ExpiresAt: now.Add(30 * time.Minute)}
	encoded, err := json.Marshal(plan)
	if err != nil {
		return err
	}
	planID := guidedDigest(encoded)
	d.run.ui.Close()
	d.run.ui.Text(
		"Installation plan for "+profile.Name,
		"  Runtime "+runtime.IndexDigest,
		fmt.Sprintf("  Management %s · API %s:6443 · SSH %s", profile.Management.SSHHost,
			profile.Management.APIAddress, profile.Management.Fingerprint),
		fmt.Sprintf("  Control plane %s · API %s:6443 · SSH %s", profile.ControlPlane.Hostname,
			profile.ControlPlane.Address, profile.ControlPlane.Fingerprint),
		fmt.Sprintf("  Worker %s · %s · SSH %s", profile.Worker.Hostname,
			profile.Worker.Address, profile.Worker.Fingerprint),
		"  Management administrator: bootstrap, prepare the listed hosts without a reboot, commission the"+
			" reservation authority and lifecycle slot, and grant this workload its binding and Guard registration.",
		"  Workload operator: accept that binding, reserve and enroll those hosts, provision Kubernetes,"+
			" verify audit collection, register with Guard and verify protection.",
	)
	if c := profile.Collector; c != nil {
		d.run.ui.Text(fmt.Sprintf("  Audit collector %s · SSH %s · archive %s", c.SSHHost, c.Fingerprint, c.Path))
	}
	d.run.ui.Text("  A reboot, changed scope or recovery has its own approval.", "  Plan "+planID)
	answer, err := readTerminal("Type ok to authorize this installation in both roles (anything else declines): ")
	if err != nil {
		return err
	}
	if strings.TrimRight(answer, "\r\n") != "ok" || !plan.ExpiresAt.After(time.Now()) {
		return errors.New("installation authorization was declined or expired")
	}
	run, err := lifecycle.CreateRun(os.Getenv, lifecycle.NewRunID("installation approval", now))
	if err != nil {
		return err
	}
	a.plan, a.evidence, a.planID = plan, run, planID
	if err := a.record("plan.json", plan); err != nil {
		return err
	}
	if err := a.record("authorization.json", map[string]any{"plan_id": planID, "method": "interactive",
		"roles": []string{"management-administrator", "workload-operator"}, "approved_at": time.Now().UTC()}); err != nil {
		return err
	}
	d.run.guided = a
	d.run.ui.Info("Installation approved", map[string]string{"plan_id": planID, "evidence": run.Dir})
	return nil
}

func (a *guidedApproval) record(name string, value any) error {
	f, err := os.OpenFile(filepath.Join(a.evidence.Dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := json.NewEncoder(f).Encode(value); err != nil {
		return err
	}
	return f.Sync()
}

func (a *guidedApproval) nextIs(step string) bool {
	if a.next >= len(guidedSteps) || guidedSteps[a.next] != step || !a.plan.ExpiresAt.After(time.Now()) {
		return false
	}
	content, err := os.ReadFile(a.profilePath)
	if err != nil || guidedDigest(content) != a.plan.ProfileSHA {
		return false
	}
	for path, expected := range a.files {
		content, err := os.ReadFile(path)
		if err != nil || guidedDigest(content) != expected {
			return false
		}
	}
	return true
}

func (a *guidedApproval) track(directory string, names ...string) error {
	for _, name := range names {
		path := filepath.Join(directory, name)
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		a.files[path] = guidedDigest(content)
	}
	return nil
}

func (a *guidedApproval) authorize(step string, request, presentation lifecycle.Event) (bool, error) {
	if !a.nextIs(step) || !a.matches(step, request, presentation) {
		a.next = len(guidedSteps) // after a scope change, ask for the remaining approvals individually
		return false, nil
	}
	if err := a.record(step+".json", map[string]any{"installation_plan": a.planID, "run_id": request.RunID,
		"plan_id": request.PlanID, "step": step, "files": a.files}); err != nil {
		return false, err
	}
	a.next++
	return true, nil
}

func (a *guidedApproval) transfer(b lifecycle.Binding, path, previous string) (bool, error) {
	if !a.nextIs("binding") || b.Workload != a.plan.Profile.Name || b.Day0Path != path || previous != "" {
		a.next = len(guidedSteps)
		return false, nil
	}
	if err := a.record("binding.json", map[string]any{"installation_plan": a.planID, "binding": b}); err != nil {
		return false, err
	}
	a.next++
	return true, nil
}

func (a *guidedApproval) matches(step string, request, presentation lifecycle.Event) bool {
	if request.Operation != step {
		return false
	}
	switch step {
	case "hosts-prepare":
		return request.Workspace == "management" && request.PlanID == "" &&
			lifecycle.StepText(request) == "Prepare the listed hosts before commissioning. Reboot: none. Write the draft inventory files and reservation authority."
	case "commission":
		return request.Workspace == "management" && request.PlanID == "" &&
			lifecycle.StepText(request) == "Management administrator: commission the approved reservation authority and the management-wide lifecycle slot, once. Both are kept for the lifetime of this management and are never recreated."
	}
	plan, err := lifecycle.PlanOf(presentation)
	if err != nil || presentation.RunID != request.RunID || !releaseDigest.MatchString(plan.PlanID) ||
		request.PlanID != plan.PlanID || plan.Runtime != a.plan.Runtime ||
		plan.Operation != step || plan.Topology != "byoh" {
		return false
	}
	expiry, err := time.Parse(time.RFC3339, plan.ExpiresAt)
	if err != nil || !expiry.After(time.Now()) {
		return false
	}
	var details struct {
		Plan struct {
			Scope json.RawMessage `json:"scope"`
		} `json:"plan"`
	}
	if json.Unmarshal(presentation.Details, &details) != nil {
		return false
	}
	var scope any
	if json.Unmarshal(details.Plan.Scope, &scope) != nil {
		return false
	}
	p := a.plan.Profile
	role, workspace, target := "management-administrator", "management", p.Name
	var changes []string
	var expected map[string]any
	switch step {
	case "bootstrap":
		target = "management"
		changes = []string{"bootstrap-management"}
		expected = map[string]any{"management": map[string]any{"host": p.Management.SSHHost,
			"api": "https://" + p.Management.APIAddress + ":6443", "sshFingerprint": p.Management.Fingerprint}}
		if p.Collector != nil {
			changes = append(changes, "join-management-audit-collector")
			expected["collector"] = map[string]any{"sshHost": p.Collector.SSHHost, "sshFingerprint": p.Collector.Fingerprint,
				"path": p.Collector.Path}
		}
	case "authorize", "up":
		if a.managementUID == "" {
			return false
		}
		assets := []string{"asset-" + strings.TrimPrefix(guidedDigest([]byte(p.ControlPlane.Hostname)), "sha256:"),
			"asset-" + strings.TrimPrefix(guidedDigest([]byte(p.Worker.Hostname)), "sha256:")}
		slices.Sort(assets)
		expected = map[string]any{"management_uid": a.managementUID, "asset_ids": assets}
		changes = []string{"seal-administrator-binding", "authorize-workload-guard-registration"}
		if step == "up" {
			if a.slotUID == "" {
				return false
			}
			role, workspace = "workload-operator", p.Name
			expected["slot_uid"], expected["namespace_uid"], expected["cluster_uid"] = a.slotUID, nil, nil
			expected["api_endpoint"] = map[string]any{"host": p.ControlPlane.Address, "port": 6443}
			changes = []string{"bootstrap", "reserve", "enroll", "provision"}
			if p.Collector != nil {
				changes = append(changes, "audit-collector")
			}
			changes = append(changes, "register-guard", "protect")
		}
	default:
		return false
	}
	actualBytes, _ := json.Marshal(scope)
	expectedBytes, _ := json.Marshal(expected)
	kind := "management"
	if step == "up" {
		kind = "workload"
	}
	return plan.Role == role && plan.Workspace == workspace && plan.WorkspaceKind == kind &&
		plan.Target == target && slices.Equal(plan.Changes, changes) && bytes.Equal(actualBytes, expectedBytes)
}
