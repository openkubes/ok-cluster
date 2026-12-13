package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"time"

	"github.com/openkubes/ok-cluster/internal/installerrelease"
)

// ok installer: fetch, verify and list signed Universal Installer releases in
// the private release cache (docs/installer-release-contract.md), and start a
// command of a verified release (docs/byoh-runtime-packaging.md, handoff).

const installerUsage = `usage:
  ok installer pull <registry>/<repository>@sha256:<digest> [--version vX.Y.Z]
  ok installer pull oci-layout:/absolute/path@sha256:<digest> [--version vX.Y.Z]
  ok installer verify sha256:<digest> [--json]
  ok installer describe-development /absolute/runtime
  ok installer verify-development sha256:<tree-digest> /absolute/runtime
  ok installer list
  ok installer run sha256:<digest> <command> [args...]

Releases are accepted only by digest and only when signed by a key of this
CLI's compiled-in trust root. They are unpacked read-only into
$XDG_DATA_HOME/ok/installer/releases (default ~/.local/share/...). Verify and
reuse re-check the stored signature with the current trust root and compare
the installed tree with the signed tree digest.

run verifies the release first, then starts <command> from the release's bin/
only (for example make or python3) with the release handoff in OK_INSTALLER_*
(release, manifest and tree digests, OKLab commit, release directory).

verify-development checks the contents of a local development runtime without
installing or launching it. It does not verify a release signature.`

// installerTrustRoot is replaced only in development builds (build tag
// okinstallerdev); production builds always use the compiled-in trust root.
var installerTrustRoot = installerrelease.EmbeddedTrustRoot

func runInstaller(arguments []string, stdout, stderr io.Writer) error {
	if len(arguments) == 0 || isHelpArgument(arguments[0]) {
		fmt.Fprintln(stdout, installerUsage)
		return nil
	}
	platform := runtime.GOOS + "/" + runtime.GOARCH
	if arguments[0] == "development-session" {
		if len(arguments) < 3 {
			return errors.New("development-session requires a runtime and at least one workspace")
		}
		session, err := installerrelease.DevelopmentSession(arguments[1], arguments[2:]...)
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(session)
	}
	if arguments[0] == "describe-development" {
		if len(arguments) != 2 {
			return errors.New(installerUsage)
		}
		record, err := installerrelease.DescribeDevelopmentRuntime(arguments[1], platform)
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(record)
	}
	if arguments[0] == "verify-development" {
		if len(arguments) != 3 {
			return errors.New(installerUsage)
		}
		record, err := installerrelease.VerifyDevelopmentRuntime(arguments[2], arguments[1], platform)
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(record)
	}
	cache, err := installerrelease.DefaultCacheRoot()
	if err != nil {
		return err
	}
	switch arguments[0] {
	case "pull":
		flags := flag.NewFlagSet("ok installer pull", flag.ContinueOnError)
		flags.SetOutput(stderr)
		version := flags.String("version", "", "require this release version in addition to the digest")
		reference, rest := splitInstallerReference(arguments[1:])
		if err := flags.Parse(rest); err != nil {
			return err
		}
		if reference == "" || flags.NArg() != 0 {
			return errors.New(installerUsage)
		}
		ref, err := installerrelease.ParseReference(reference)
		if err != nil {
			return err
		}
		trust, err := installerTrustRoot()
		if err != nil {
			return err
		}
		res, err := installerrelease.Pull(ref, installerrelease.Options{CacheRoot: cache, Platform: platform,
			ExpectedVersion: *version, Trust: trust})
		if err != nil {
			return err
		}
		state := "installed"
		if res.AlreadyHere {
			state = "already installed and verified"
		}
		printInstallerRecord(stdout, state, res.Record, res.Directory)
		return nil
	case "verify":
		jsonOutput := len(arguments) == 3 && arguments[2] == "--json"
		if len(arguments) != 2 && !jsonOutput {
			return errors.New(installerUsage)
		}
		trust, err := installerTrustRoot()
		if err != nil {
			return err
		}
		rec, dir, err := installerrelease.Verify(cache, arguments[1], platform, trust, time.Now())
		if err != nil {
			return err
		}
		if jsonOutput {
			return json.NewEncoder(stdout).Encode(map[string]string{
				"index_digest": rec.IndexDigest, "platform": rec.Platform, "manifest_digest": rec.ManifestDigest,
				"tree_sha256": "sha256:" + rec.TreeSHA256, "oklab_commit": rec.OKLabCommit,
				"version": rec.Version, "directory": dir,
			})
		}
		printInstallerRecord(stdout, "verified", rec, dir)
		return nil
	case "run":
		if len(arguments) < 3 {
			return errors.New(installerUsage)
		}
		trust, err := installerTrustRoot()
		if err != nil {
			return err
		}
		launch, err := installerrelease.PrepareLaunch(cache, arguments[1], platform, trust, time.Now(),
			arguments[2], arguments[3:], os.Environ())
		if err != nil {
			return err
		}
		cmd := exec.Command(launch.Path, launch.Args...)
		cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = launch.Env, os.Stdin, stdout, stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("release command %s: %w", arguments[2], err)
		}
		return nil
	case "list":
		if len(arguments) != 1 {
			return errors.New(installerUsage)
		}
		records, err := installerrelease.List(cache, platform)
		if err != nil {
			return err
		}
		if len(records) == 0 {
			fmt.Fprintf(stdout, "No installer release for %s in %s\n", platform, cache)
		}
		for _, rec := range records {
			fmt.Fprintf(stdout, "%s  %s  oklab %s  (unverified listing; run ok installer verify)\n", rec.IndexDigest, rec.Version, rec.OKLabCommit[:12])
		}
		return nil
	}
	return fmt.Errorf("unknown installer command %q\n%s", arguments[0], installerUsage)
}

// splitInstallerReference takes the first non-flag argument as the reference,
// so "pull <ref> --version v1" and "pull --version v1 <ref>" both work.
func splitInstallerReference(arguments []string) (string, []string) {
	for i := 0; i < len(arguments); i++ {
		a := arguments[i]
		if a == "--version" || a == "-version" {
			i++
			continue
		}
		if len(a) > 0 && a[0] != '-' {
			rest := append(append([]string{}, arguments[:i]...), arguments[i+1:]...)
			return a, rest
		}
	}
	return "", arguments
}

func printInstallerRecord(w io.Writer, state string, rec installerrelease.Record, dir string) {
	fmt.Fprintf(w, "Installer release %s\n", state)
	fmt.Fprintf(w, "  version:   %s\n  release:   %s\n  platform:  %s (%s)\n  oklab:     %s\n  signed by: %v\n  tree:      sha256:%s\n  directory: %s\n",
		rec.Version, rec.IndexDigest, rec.Platform, rec.ManifestDigest, rec.OKLabCommit, rec.SignedBy, rec.TreeSHA256, dir)
}
