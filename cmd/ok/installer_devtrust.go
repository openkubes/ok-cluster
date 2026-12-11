//go:build okinstallerdev

package main

import (
	"fmt"
	"os"

	"github.com/openkubes/ok-cluster/internal/installerrelease"
)

// Development builds only (go build -tags okinstallerdev): the trust root is
// read from OK_INSTALLER_DEV_TRUST_ROOT so the proof-of-concept workflow can
// verify releases signed with an ephemeral key. Production builds never
// compile this file and cannot be pointed at another trust root.
func init() {
	installerTrustRoot = func() (installerrelease.TrustRoot, error) {
		path := os.Getenv("OK_INSTALLER_DEV_TRUST_ROOT")
		if path == "" {
			return installerrelease.EmbeddedTrustRoot()
		}
		fmt.Fprintln(os.Stderr, "WARNING: development build: installer trust root from", path)
		data, err := os.ReadFile(path)
		if err != nil {
			return installerrelease.TrustRoot{}, err
		}
		return installerrelease.ParseTrustRoot(data)
	}
}
