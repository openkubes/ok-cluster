package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/openkubes/ok-cluster/internal/cliux"
	"github.com/openkubes/ok-cluster/internal/installerrelease"
	"github.com/openkubes/ok-cluster/internal/lifecycle"
)

// F-7: guided transfer of the administrator binding. After a successful
// ok authorize, the engine reports the sealed binding's digest and the
// workload's day0.yaml. With a separate operator confirmation the CLI writes
// administrator.sha256 into that file. It changes nothing else: the workload
// operator still runs ok up under their own role, and the engine checks the
// binding as before. Without confirmation it prints the manual step.

var hexDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

var (
	adminFlow  = regexp.MustCompile(`(?m)^administrator:[ \t]*\{[ \t]*sha256:[ \t]*"?([^"}\s]*)"?[ \t]*\}[ \t]*$`)
	adminBlock = regexp.MustCompile(`(?m)^administrator:[ \t]*\n([ \t]+)sha256:[ \t]*"?([^"\s]*)"?[ \t]*$`)
	adminAny   = regexp.MustCompile(`(?m)^administrator:`)
)

// setAdministratorDigest returns day0.yaml with administrator.sha256 set to
// digest, and the previous value ("" if none). Comments and every other line
// stay unchanged.
func setAdministratorDigest(data []byte, digest string) ([]byte, string, error) {
	s := string(data)
	entry := "administrator:\n  sha256: \"" + digest + "\""
	if m := adminFlow.FindStringSubmatchIndex(s); m != nil {
		return []byte(s[:m[0]] + entry + s[m[1]:]), s[m[2]:m[3]], nil
	}
	if m := adminBlock.FindStringSubmatchIndex(s); m != nil {
		line := "administrator:\n" + s[m[2]:m[3]] + "sha256: \"" + digest + "\""
		return []byte(s[:m[0]] + line + s[m[1]:]), s[m[4]:m[5]], nil
	}
	if adminAny.MatchString(s) {
		return nil, "", errors.New("day0.yaml has an administrator entry of an unexpected form")
	}
	if s != "" && !strings.HasSuffix(s, "\n") {
		s += "\n"
	}
	return []byte(s + entry + "\n"), "", nil
}

func (r *byohRun) transferBinding(workload string, b lifecycle.Binding) error {
	return r.writeBinding(workload, b, false)
}

func (r *byohRun) writeBinding(workload string, b lifecycle.Binding, continuing bool) error {
	path := filepath.Join(workload, "day0.yaml")
	digest := strings.TrimPrefix(b.SHA256, "sha256:")
	manual := fmt.Sprintf("Set administrator.sha256 in %s to %s before ok up in the workload", path, digest)
	if continuing {
		manual = "Run ok up to review the administrator handoff again."
	}
	if b.Day0Path != path || !hexDigest.MatchString(digest) {
		r.ui.Warn(fmt.Sprintf("The engine reported binding %q for %s; it was not transferred", b.SHA256, b.Day0Path), nil)
		return nil
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		r.ui.Warn(path+" is not a regular file; not transferred. "+manual, nil)
		return nil
	}
	if b.Transferred { // CR-1: written by the engine inside the authorized plan; only read it back
		data, err := os.ReadFile(path)
		if err != nil {
			return r.stop(err)
		}
		if _, previous, err := setAdministratorDigest(data, digest); err != nil || previous != digest {
			return r.stop(fmt.Errorf("the engine reported the administrator binding as transferred, but %s does not carry %s", path, digest))
		}
		r.ui.Emit(cliux.Event{Status: cliux.OK, Step: "binding", Message: "Administrator binding is in " + path + " (read back)"})
		if !continuing {
			r.ui.Info("Next, the workload operator: ok up --workspace "+workload, nil)
		}
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return r.stop(err)
	}
	updated, previous, err := setAdministratorDigest(data, digest)
	if err != nil {
		r.ui.Warn(err.Error()+"; not transferred. "+manual, nil)
		return nil
	}
	if previous == digest {
		r.ui.Info("The workload day0.yaml already carries this administrator binding", nil)
		return nil
	}
	covered := false
	if continuing && r.guided != nil {
		covered, err = r.guided.transfer(b, path, previous)
		if err != nil {
			return r.stop(err)
		}
		if !covered {
			return r.stop(errors.New("administrator binding differs from the approved installation plan"))
		}
	}
	if r.dev != "" && r.guided == nil {
		if _, err := installerrelease.DevelopmentSession(r.dev, workload); err != nil {
			return r.stop(err)
		}
	} else if !covered {
		lines := []string{"Administrator binding for workload " + b.Workload,
			"  sha256    " + digest,
			"  file      " + path}
		if previous != "" {
			lines = append(lines, "  replaces  "+previous)
		}
		r.ui.Text(lines...)
		prompt := "Type ok to write administrator.sha256 into the workload day0.yaml (anything else skips): "
		if continuing {
			prompt = "Type ok to transfer the verified administrator binding to this workload (anything else skips): "
		}
		line, err := readTerminal(prompt)
		if err != nil || strings.TrimRight(line, "\r\n") != "ok" {
			r.log.Note("binding transfer not confirmed")
			r.ui.Info("Not transferred. "+manual, nil)
			return nil
		}
	}
	tmp, err := os.CreateTemp(workload, ".day0.yaml.*")
	if err != nil {
		return r.stop(err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(updated); err != nil {
		tmp.Close()
		return r.stop(err)
	}
	if err := tmp.Chmod(info.Mode().Perm()); err != nil {
		tmp.Close()
		return r.stop(err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return r.stop(err)
	}
	tmp.Close()
	if err := os.Rename(tmp.Name(), path); err != nil {
		return r.stop(err)
	}
	check, err := os.ReadFile(path)
	if err != nil || string(check) != string(updated) {
		return r.stop(fmt.Errorf("%s readback differs after the transfer", path))
	}
	r.log.Note("administrator binding %s written to %s", digest, path)
	message := "Administrator binding transferred into " + path
	if continuing {
		message = "Verified administrator binding transferred"
	}
	r.ui.Emit(cliux.Event{Status: cliux.OK, Step: "binding", Message: message})
	if !continuing {
		r.ui.Info("Next, the workload operator: ok up --workspace "+workload, nil)
	}
	return nil
}
