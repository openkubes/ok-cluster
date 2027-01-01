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
	"sort"
	"strings"
	"time"

	"github.com/openkubes/ok-cluster/internal/lifecycle"
	"gopkg.in/yaml.v3"
)

const guidedConfirmation = "guided-installation/v1"
const guidedConfirmationEnv = "OKC_INSTALLATION_CONFIRMATION"

var guidedSteps = []string{"bootstrap", "hosts-prepare", "commission", "authorize", "binding", "up"}

const cleanupTransition = "09675b926810a1cb9a21b775afbbb2d9edc30bc5339e085c73d201c532467180->b9ded8aeed3806e6cc748ae2eae7b101915e127f4afd5e4eca361cc04ba17e68"

type guidedPlan struct {
	CleanupTransition string                      `json:"cleanup_transition,omitempty"`
	Format            string                      `json:"format"`
	Profile           installationProfile         `json:"profile"`
	ProfileSHA        string                      `json:"profile_sha256"`
	Runtime           lifecycle.Runtime           `json:"runtime"`
	Steps             []string                    `json:"steps"`
	Files             map[string]string           `json:"initial_files"`
	ExpiresAt         time.Time                   `json:"expires_at"`
	Teardown          *lifecycle.InstallationInfo `json:"teardown,omitempty"`
	Handoff           *lifecycle.Runtime          `json:"workload_handoff,omitempty"`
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
	assets        []string
	endpoint      map[string]any
	reboots       map[string]bool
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

func (d *installationDriver) beginGuidedApproval(state lifecycle.InstallationInfo) error {
	if d.run.dev != "" || state.ConfirmationPlan != guidedConfirmation || state.Workload == "authorized" ||
		state.Workload == "installing" || state.Workload == "protected" || state.Workload == "ready" {
		return nil
	}
	if state.Management == "bootstrapping" {
		return errors.New("management bootstrap is interrupted; run ok recover before starting workload setup")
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
	a := &guidedApproval{profilePath: d.profile, files: make(map[string]string), managementUID: state.ManagementUID}
	if err := a.track(d.management, "day0.yaml", "hosts.yaml"); err != nil {
		return err
	}
	lines, err := a.inspectInventory(d.management, profile)
	if err != nil {
		return err
	}
	steps := []string{"bootstrap"}
	if !state.Authority {
		steps = append(steps, "hosts-prepare")
	}
	if state.Workload == "absent" {
		steps = append(steps, "commission")
	}
	steps = append(steps, "authorize", "binding", "up")
	now := time.Now().UTC()
	initial := make(map[string]string)
	for path, digest := range a.files {
		initial[path] = digest
	}
	plan := guidedPlan{Format: guidedConfirmation, Profile: profile, ProfileSHA: guidedDigest(content),
		Runtime: runtime, Steps: steps, Files: initial, ExpiresAt: now.Add(30 * time.Minute)}
	if runtime.IndexDigest == defaultInstallerDigest {
		plan.CleanupTransition = cleanupTransition
		lines = append(lines, "  Enrollment may replace the verified v1.2.3 cleanup helper and checksum on the listed workload hosts only: "+cleanupTransition)
	}
	d.run.ui.Close()
	d.run.ui.Text(
		"Installation plan for "+profile.Name,
		"  Runtime "+runtime.IndexDigest,
		fmt.Sprintf("  Management %s · API %s:6443 · SSH %s", profile.Management.SSHHost,
			profile.Management.APIAddress, profile.Management.Fingerprint),
	)
	d.run.ui.Text(lines...)
	d.run.ui.Text(installationRoleLines(profile)...)
	if c := profile.Collector; c != nil {
		d.run.ui.Text(fmt.Sprintf("  Audit collector %s · SSH %s · archive %s", c.SSHHost, c.Fingerprint, c.Path))
	}
	return d.approveInstallation(a, plan, "installation")
}

func (d *installationDriver) beginGuidedTeardown(state lifecycle.InstallationInfo) error {
	if state.ManagementUID == "" || state.WorkloadUID == "" || state.ManagementContainer == "" ||
		len(state.WorkloadAssets) == 0 || !releaseDigest.MatchString(d.run.release) {
		return errors.New("teardown requires the recorded management and workload identities")
	}
	content, err := readPrivateInstallationFile(d.profile)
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
		return errors.New("teardown authorization requires the verified installation runtime")
	}
	a := &guidedApproval{profilePath: d.profile, files: make(map[string]string)}
	if err := a.track(d.management, "day0.yaml", "hosts.yaml", "known_hosts", "mgmt/management.json"); err != nil {
		return err
	}
	if err := a.track(d.workload, "day0.yaml", "cluster.yaml", "inventory.yaml"); err != nil {
		return err
	}
	plan := guidedPlan{Format: guidedConfirmation, Profile: profile, ProfileSHA: guidedDigest(content),
		Runtime: runtime, Steps: []string{"destroy-workload", "destroy-management"}, Files: a.files,
		ExpiresAt: time.Now().UTC().Add(30 * time.Minute), Teardown: &state}
	if d.handoff != "" {
		launch, err := d.prepareHandoff()
		if err != nil {
			return err
		}
		target := launchRuntime(launch.Env)
		if target.IndexDigest != d.handoff || !releaseDigest.MatchString(target.TreeDigest) || target.EngineCommit == "" {
			return errors.New("teardown handoff requires the verified target runtime")
		}
		plan.Handoff = &target
	}
	d.run.ui.Close()
	d.run.ui.Text("Teardown plan for "+profile.Name,
		fmt.Sprintf("  Workload %s · Cluster UID %s · remove Kubernetes data without a recovery backup", profile.Name, state.WorkloadUID),
		"  Release only these workload reservations: "+strings.Join(state.WorkloadAssets, ", "),
		teardownGuardLine(state),
		fmt.Sprintf("  Management %s · UID %s · remove its owned Kind cluster only after verifying it is empty",
			profile.Management.SSHHost, state.ManagementUID),
		"  Preserve infrastructure, sibling workloads and existing audit archives.")
	if plan.Handoff != nil {
		d.run.ui.Text("  Authenticated workload teardown runtime " + plan.Handoff.IndexDigest)
	}
	return d.approveInstallation(a, plan, "teardown")
}

func (d *installationDriver) approveInstallation(a *guidedApproval, plan guidedPlan, operation string) error {
	encoded, err := json.Marshal(plan)
	if err != nil {
		return err
	}
	planID := guidedDigest(encoded)
	if d.run.prompted {
		return errors.New("this lifecycle operation already requested approval")
	}
	d.run.prompted = true
	d.run.ui.Text("  Changed scope stops this operation.", "  Plan "+planID)
	method := "explicit-cli"
	if !d.run.yes {
		answer, err := readTerminal("Type ok to authorize this " + operation + " in both roles (anything else declines): ")
		if err != nil {
			return err
		}
		if strings.TrimRight(answer, "\r\n") != "ok" {
			return errors.New(operation + " authorization was declined")
		}
		method = "interactive"
	}
	a.plan = plan
	if !a.inputsMatch() {
		return errors.New(operation + " inputs changed or the authorization expired")
	}
	run, err := lifecycle.CreateRun(os.Getenv, lifecycle.NewRunID(operation+" approval", time.Now()))
	if err != nil {
		return err
	}
	a.plan, a.evidence, a.planID = plan, run, planID
	if err := a.record("plan.json", plan); err != nil {
		return err
	}
	if err := a.record("authorization.json", map[string]any{"plan_id": planID, "method": method,
		"roles": []string{"management-administrator", "workload-operator"}, "approved_at": time.Now().UTC()}); err != nil {
		return err
	}
	d.run.guided = a
	d.run.ui.Info("Lifecycle operation approved", map[string]string{"plan_id": planID, "evidence": run.Dir})
	return nil
}

func (a *guidedApproval) inspectInventory(management string, p installationProfile) ([]string, error) {
	raw, err := readInstallationFile(filepath.Join(management, "hosts.yaml"), 0o077, maxInstallationInventory)
	if err != nil {
		return nil, err
	}
	type listener struct {
		Host string `yaml:"host"`
		Port int    `yaml:"port"`
	}
	var inventory struct {
		Hosts map[string]struct {
			Address     string `yaml:"private_ip"`
			Fingerprint string `yaml:"ssh_fingerprint"`
			Asset       string `yaml:"asset_id"`
			Reboot      bool   `yaml:"reboot"`
		} `yaml:"hosts"`
		Workloads map[string]map[string]string `yaml:"workloads"`
		Listeners map[string][]listener        `yaml:"listeners"`
	}
	if err := yaml.Unmarshal(raw, &inventory); err != nil {
		return nil, err
	}
	members := inventory.Workloads[p.Name]
	listeners := inventory.Listeners[p.Name]
	if len(listeners) == 0 {
		var aliases []listener
		for name, declared := range inventory.Listeners {
			if _, workload := inventory.Workloads[name]; !workload {
				aliases = append(aliases, declared...)
			}
		}
		if len(inventory.Workloads) == 1 && len(aliases) == 1 {
			listeners = aliases
		} else {
			for _, candidate := range aliases {
				for name, role := range members {
					if role == "control-plane" && inventory.Hosts[name].Address == candidate.Host {
						listeners = append(listeners, candidate)
					}
				}
			}
			if len(listeners) != 1 {
				return nil, errors.New("the approval inventory needs an unambiguous API listener")
			}
		}
	}
	if len(members) == 0 || len(listeners) == 0 {
		return nil, errors.New("single approval requires the workload and its API listener in the verified inventory")
	}
	a.endpoint = map[string]any{"host": listeners[0].Host, "port": listeners[0].Port}
	a.reboots = make(map[string]bool)
	names := make([]string, 0, len(inventory.Hosts))
	for name := range inventory.Hosts {
		names = append(names, name)
	}
	sort.Strings(names)
	lines := []string{fmt.Sprintf("  Workload %s · API %s:%d", p.Name, listeners[0].Host, listeners[0].Port)}
	for _, name := range names {
		host := inventory.Hosts[name]
		role := members[name]
		if role != "" {
			asset := host.Asset
			if asset == "" {
				asset = name
			}
			a.assets = append(a.assets, "asset-"+strings.TrimPrefix(guidedDigest([]byte(asset)), "sha256:"))
		}
		a.reboots[name] = host.Reboot
		lines = append(lines, fmt.Sprintf("  %s · %s · %s · SSH %s · reboot if required: %t",
			name, role, host.Address, host.Fingerprint, host.Reboot))
	}
	slices.Sort(a.assets)
	if len(a.assets) != len(members) {
		return nil, errors.New("the approval inventory has undeclared workload hosts")
	}
	return lines, nil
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
	steps := a.plan.Steps
	if steps == nil {
		steps = guidedSteps
	}
	if a.next >= len(steps) || steps[a.next] != step || !a.plan.ExpiresAt.After(time.Now()) {
		return false
	}
	return a.inputsMatch()
}

func (a *guidedApproval) inputsMatch() bool {
	if !a.plan.ExpiresAt.After(time.Now()) {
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
		a.next = len(guidedSteps)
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
	if a.plan.Teardown != nil {
		return a.matchesTeardown(step, request, presentation)
	}
	if request.Operation != step {
		return false
	}
	switch step {
	case "hosts-prepare":
		const prefix = "Prepare the listed hosts before commissioning. Reboot: "
		const suffix = ". Write the draft inventory files and reservation authority."
		message, ok := strings.CutPrefix(lifecycle.StepText(request), prefix)
		reboots, ends := strings.CutSuffix(message, suffix)
		if !ok || !ends || request.Workspace != "management" || request.PlanID != "" {
			return false
		}
		if reboots != "none" {
			for _, name := range strings.Split(reboots, ", ") {
				if !a.reboots[name] {
					return false
				}
			}
		}
		return true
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
		changes = []string{"bootstrap-management", "prepare-protected-upgrade-components"}
		expected = map[string]any{"management": map[string]any{"host": p.Management.SSHHost,
			"api": "https://" + p.Management.APIAddress + ":6443", "sshFingerprint": p.Management.Fingerprint}}
		if p.Collector != nil {
			collector := map[string]any{"sshHost": p.Collector.SSHHost, "sshFingerprint": p.Collector.Fingerprint,
				"path": p.Collector.Path}
			changes = append(changes, "join-management-audit-collector")
			expected["collector"] = collector
			if a.managementUID != "" && slices.Equal(plan.Changes, []string{"join-management-audit-collector"}) {
				changes = []string{"join-management-audit-collector"}
				expected = map[string]any{"management_uid": a.managementUID, "collector": collector}
			}
		}
	case "authorize", "up":
		if a.managementUID == "" {
			return false
		}
		expected = map[string]any{"management_uid": a.managementUID, "asset_ids": a.assets}
		changes = []string{"seal-administrator-binding", "authorize-workload-guard-registration"}
		if step == "up" {
			if a.slotUID == "" {
				return false
			}
			role, workspace = "workload-operator", p.Name
			expected["slot_uid"], expected["namespace_uid"], expected["cluster_uid"] = a.slotUID, nil, nil
			expected["api_endpoint"] = a.endpoint
			if a.plan.CleanupTransition != "" {
				expected["cleanup_transition"] = a.plan.CleanupTransition
			}
			changes = guidedWorkloadChanges(p)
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

func (a *guidedApproval) runtimeFor(step string) lifecycle.Runtime {
	if step == "destroy-workload" && a.plan.Handoff != nil {
		return *a.plan.Handoff
	}
	return a.plan.Runtime
}

func (a *guidedApproval) matchesTeardown(step string, request, presentation lifecycle.Event) bool {
	state := a.plan.Teardown
	p, err := lifecycle.PlanOf(presentation)
	if err != nil || request.Operation != "destroy" || p.Operation != "destroy" || p.Topology != "byoh" ||
		p.Runtime != a.runtimeFor(step) || p.Scope.ManagementUID != state.ManagementUID ||
		presentation.RunID != request.RunID || !releaseDigest.MatchString(p.PlanID) || p.PlanID != request.PlanID ||
		!slices.Contains(a.plan.Steps, step) {
		return false
	}
	expiry, err := time.Parse(time.RFC3339, p.ExpiresAt)
	if err != nil || !expiry.After(time.Now()) {
		return false
	}
	switch step {
	case "destroy-workload":
		changes := guidedTeardownChanges(a.plan.Profile, *state)
		return p.WorkspaceKind == "workload" && p.Workspace == a.plan.Profile.Name && p.Target == p.Workspace &&
			p.Role == "workload-operator" && p.Scope.ClusterUID == state.WorkloadUID &&
			slices.Equal(p.Scope.AssetIDs, state.WorkloadAssets) && slices.Equal(p.Changes, changes) &&
			slices.Contains(p.Warnings, "Backup policy: without-backup")
	case "destroy-management":
		changes := []string{"destroy-owned-kind-management", "archive-management-evidence"}
		if a.plan.Profile.Collector != nil {
			changes = append(changes, "stop-management-audit-observer")
		}
		var details struct {
			Plan struct {
				Scope struct {
					Host      string `json:"host"`
					API       string `json:"api"`
					Container string `json:"container"`
				} `json:"scope"`
			} `json:"plan"`
		}
		if json.Unmarshal(presentation.Details, &details) != nil {
			return false
		}
		scope := details.Plan.Scope
		return p.WorkspaceKind == "management" && p.Workspace == "management" && p.Target == "management" &&
			p.Role == "management-administrator" && slices.Equal(p.Changes, changes) &&
			scope.Host == a.plan.Profile.Management.SSHHost && scope.API == "https://"+a.plan.Profile.Management.APIAddress+":6443" &&
			state.ManagementContainer != "" && scope.Container == state.ManagementContainer
	}
	return false
}

func guidedStep(name, workspace string, a *guidedApproval) string {
	if name == "destroy" && a.plan.Teardown != nil {
		if workspace == "management" {
			return "destroy-management"
		}
		return "destroy-workload"
	}
	return name
}

// guidedWorkloadChanges is the engine's unified up plan for a fresh guided workload. Without protection: guard the
// workload is neither registered with the Guard nor protected (OK-272 B02).
func guidedWorkloadChanges(p installationProfile) []string {
	changes := []string{"bootstrap", "reserve", "enroll", "provision"}
	if p.Collector != nil {
		changes = append(changes, "audit-collector")
	}
	if p.Protection == "guard" {
		changes = append(changes, "register-guard", "protect")
	}
	return changes
}

// guidedTeardownChanges is the engine's workload destroy plan. Only a workload the engine reports as protection:
// none skips the Guard withdrawal; one without a reported mode comes from a release that protects every workload.
func guidedTeardownChanges(p installationProfile, state lifecycle.InstallationInfo) []string {
	changes := []string{"reset-target-cluster", "verify-host-cleanup",
		"retire-target-enrollments", "remove-original-enrollment-csrs", "release-target-reservations"}
	if state.Protection != "none" {
		changes = append([]string{"withdraw-target-guard-registration"}, changes...)
	}
	if p.Collector != nil {
		changes = append(changes, "stop-target-audit-observers-after-teardown")
	}
	return changes
}

// installationRoleLines describes both roles of the guided installation approval. The administrator binding always
// delegates permission to register the workload's Cluster with the Guard (authorize-workload-guard-registration);
// only protection: guard uses it.
func installationRoleLines(p installationProfile) []string {
	if p.Protection == "guard" {
		return []string{
			"  Management administrator: bootstrap, prepare the listed hosts with only the declared reboot permissions, commission the" +
				" reservation authority and lifecycle slot, and grant this workload its binding and Guard registration.",
			"  Workload operator: accept that binding, reserve and enroll those hosts, provision Kubernetes," +
				" verify API auditing, register with Guard and verify protection.",
		}
	}
	return []string{
		"  Management administrator: bootstrap, prepare the listed hosts with only the declared reboot permissions, commission the" +
			" reservation authority and lifecycle slot, and grant this workload its binding, including permission to register its" +
			" Cluster with the Guard.",
		"  Workload operator: accept that binding, reserve and enroll those hosts, provision Kubernetes and verify API auditing.",
		"  Protection: none. The workload does not use that permission: it is not registered with the Guard or protected," +
			" and Cluster API may replace Machines. Set \"protection\": \"guard\" in the installation file before ok init to enable the Guard.",
	}
}

func teardownGuardLine(state lifecycle.InstallationInfo) string {
	if state.Protection == "none" {
		return "  Protection: none. The workload has no Guard registration to withdraw."
	}
	return "  Withdraw this workload's Guard registration before the reset."
}
