package main

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestInstallerHelpAndPinnedReferences(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := run([]string{"installer", "--help"}, &out, &errOut); err != nil || !strings.Contains(out.String(), "ok installer pull") {
		t.Fatalf("help: %v %q", err, out.String())
	}
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	for _, ref := range []string{"ghcr.io/openkubes/ok-installer:v1.0.0", "ghcr.io/openkubes/ok-installer@sha256:abc"} {
		err := run([]string{"installer", "pull", ref}, &out, &errOut)
		if err == nil || !strings.Contains(err.Error(), "pinned by digest") {
			t.Fatalf("%s: %v", ref, err)
		}
	}
}

func TestInstallerV110ProductionBuildTrustsAnOwnerKey(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	var out, errOut bytes.Buffer
	err := run([]string{"installer", "pull", "oci-layout:/nonexistent@sha256:" + strings.Repeat("0", 64)}, &out, &errOut)
	if err == nil {
		t.Fatal("pull from a missing layout succeeded")
	}
	root, err := installerTrustRoot()
	if err != nil {
		t.Fatal(err)
	}
	if root.Threshold != 1 || len(root.Keys) != 1 {
		t.Fatal("v1.1.0 requires one trusted owner release key with threshold 1")
	}
	key := root.Keys[0]
	if key.Revoked || key.NotAfter.Sub(key.NotBefore) != 365*24*time.Hour {
		t.Fatal("v1.1.0 requires an unrevoked owner key valid for 365 days")
	}
}

func TestInstallerVerifyAndListEmptyCache(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	var out, errOut bytes.Buffer
	if err := run([]string{"installer", "list"}, &out, &errOut); err != nil || !strings.Contains(out.String(), "No installer release") {
		t.Fatalf("list: %v %q", err, out.String())
	}
	if err := run([]string{"installer", "verify", "sha256:" + strings.Repeat("0", 64)}, &out, &errOut); err == nil {
		t.Fatal("verify of a missing release succeeded")
	}
	out.Reset()
	if err := run([]string{"installer", "verify", "sha256:" + strings.Repeat("0", 64), "--json"}, &out, &errOut); err == nil || out.Len() != 0 {
		t.Fatalf("missing release obtained structured proof: %v %q", err, out.String())
	}
}

func TestInstallerRunStartsNothingWithoutAVerifiedRelease(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	var out, errOut bytes.Buffer
	for _, args := range [][]string{
		{"installer", "run"},
		{"installer", "run", "sha256:" + strings.Repeat("0", 64)},
		{"installer", "run", "sha256:" + strings.Repeat("0", 64), "make", "help"},
		{"installer", "run", "sha256:" + strings.Repeat("0", 64), "/bin/sh", "-c", "true"},
		{"installer", "run", "oci-layout:/tmp/x@sha256:" + strings.Repeat("0", 64), "make"},
	} {
		if err := run(args, &out, &errOut); err == nil {
			t.Errorf("%v started without a verified release", args)
		}
	}
	if out.Len() != 0 {
		t.Errorf("unexpected output %q", out.String())
	}
}
