package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/openkubes/ok-cluster/internal/cliux"
	"github.com/openkubes/ok-cluster/internal/lifecycle"
)

// AF-2: a guided installation (its management and its one workload) adopts a
// compatible signed release together. The target release's engine verifies
// both releases, plans once, asks once and rebinds both workspaces, which stay
// fenced. The CLI then publishes exactly the approved profile naming the
// target and runs the engine again, which verifies the profile and commits. A
// repeat or a resume after an interruption reaches the same end state.

const installationTransitionTarget = "transition-installation"
const installationTransitionMarker = "oklab/lib/installation_transition.py"

func (r *byohRun) installationTransition(cluster, from, to string) error {
	path, scope, err := selectedInstallationProfile()
	if err != nil {
		return r.stop(err)
	}
	if scope != "" && scope != cluster {
		return r.stop(fmt.Errorf("active workload context selects %q, not %q", scope, cluster))
	}
	dir := filepath.Dir(path)
	if err := trustedInstallationParents(dir); err != nil {
		return r.stop(err)
	}
	unlock, err := lockInstallation(dir)
	if err != nil {
		return r.stop(err)
	}
	defer unlock()
	p, err := readInstallation(path)
	if err != nil {
		return r.stop(err)
	}
	if p.Name != cluster || p.DevelopmentRuntime != "" || (p.Release != from && p.Release != to) {
		return r.stop(fmt.Errorf("installation %q (release %q) is not the signed installation of %s on --from or --to", p.Name, p.Release, cluster))
	}
	if extra, err := filepath.Glob(filepath.Join(dir, "cluster-*.json")); err != nil || len(extra) != 0 {
		return r.stop(errors.New("the installation transition supports one workload; this installation has additional workloads"))
	}
	management, workload := filepath.Join(dir, "management"), filepath.Join(dir, p.Name)
	bound := map[string]string{}
	for _, ws := range []string{management, workload} {
		release, err := boundRelease(ws)
		if err != nil || (release != from && release != to) {
			return r.stop(fmt.Errorf("%s is bound to %q, neither --from %s nor --to %s", ws, release, from, to))
		}
		bound[ws] = release
	}

	// First run: both workspaces still on the original release report their
	// identity. After an interruption (the engine's journal or receipts exist,
	// which fence both workspaces) the engine alone verifies and resumes.
	var before map[string]*lifecycle.WorkspaceInfo
	if bound[management] == from && bound[workload] == from && p.Release == from && !installationTransitionStarted(management, workload, p.Name) {
		before = map[string]*lifecycle.WorkspaceInfo{}
		for _, ws := range []string{management, workload} {
			info, err := r.workspaceIdentity(&byohFlags{workspace: ws, release: from, topology: "byoh"})
			if err != nil {
				return err
			}
			before[ws] = info
		}
	} else {
		r.release = from
		if _, err := r.prepare(nil); err != nil { // the original stays authentic and installed
			return err
		}
	}

	r.release = to
	launch, err := r.prepare(nil)
	if err != nil {
		return err
	}
	if info, err := os.Lstat(filepath.Join(launch.Dir, installationTransitionMarker)); err != nil || !info.Mode().IsRegular() {
		return r.stop(fmt.Errorf("release %s lacks the installation transition", to))
	}
	if !lifecycle.ImplementsV1(launch.Dir) {
		return r.stop(fmt.Errorf("release %s does not implement ok-lifecycle/v1", to))
	}
	for _, ws := range []string{management, workload} {
		if err := outsideRelease(ws, launch.Dir); err != nil {
			return r.stop(err)
		}
	}
	launch.Args = []string{"--no-print-directory", "-f", filepath.Join(launch.Dir, "oklab", "Makefile"),
		installationTransitionTarget, "ORIGINAL_RELEASE=" + from, "WORKLOAD=" + p.Name}
	transition := func() error {
		_, err := r.engine(launch, management, installationTransitionTarget, "Installation release transition", false)
		return err
	}
	if err := transition(); err != nil {
		return err
	}
	for _, ws := range []string{management, workload} {
		if release, err := boundRelease(ws); err != nil || release != to {
			return r.stop(fmt.Errorf("the transition reported success, but %s is bound to %q, not %s", ws, release, to))
		}
	}
	// Both workspaces are bound and still fenced. Publish exactly the approved
	// profile naming the target; the engine verifies it, and only then commits
	// and reopens both workspaces.
	if p.Release != to {
		p.Release = to
		if err := writeInstallationJSON(path, p, true); err != nil {
			return r.stop(err)
		}
		if err := transition(); err != nil {
			return err
		}
	}
	if got, err := readInstallation(path); err != nil || got.Release != to {
		return r.stop(fmt.Errorf("the installation profile does not name %s: %v", to, err))
	}

	// The committed result: workspace-info answers only for reopened workspaces.
	after := map[string]*lifecycle.WorkspaceInfo{}
	for _, ws := range []string{management, workload} {
		info, err := r.workspaceIdentity(&byohFlags{workspace: ws, release: to, topology: "byoh"})
		if err != nil {
			return err
		}
		after[ws] = info
	}
	m, w := after[management], after[workload]
	if m.Kind != "management" || w.Kind != "workload" || w.Target != p.Name || m.ManagementUID == "" ||
		w.ManagementUID != m.ManagementUID {
		return r.stop(fmt.Errorf("the installation reports management %s/%s and workload %s/%s/%s", m.Kind, m.ManagementUID,
			w.Kind, w.Target, w.ManagementUID))
	}
	for ws, was := range before {
		now := after[ws]
		if now.Kind != was.Kind || now.Topology != was.Topology || now.Target != was.Target || now.ManagementUID != was.ManagementUID {
			return r.stop(fmt.Errorf("workspace identity of %s changed across the transition", ws))
		}
	}
	r.ui.Emit(cliux.Event{Status: cliux.OK, Message: "Installation " + p.Name + " bound to " + to,
		Fields: map[string]string{"from": from, "engine": m.EngineCommit, "management_uid": m.ManagementUID}})
	r.ui.Info("Next: ok status --cluster "+p.Name, nil)
	return nil
}

// installationTransitionStarted reports the engine's traces of a begun
// installation transition: its journal or a workspace receipt directory.
func installationTransitionStarted(management, workload, name string) bool {
	for _, path := range []string{
		filepath.Join(management, "mgmt", "installation-transition"),
		filepath.Join(management, "mgmt", "release-transition"),
		filepath.Join(workload, "workload-"+name, "release-transition"),
	} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	return false
}
