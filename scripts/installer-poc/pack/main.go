// Command pack builds a development Universal Installer release for the
// proof-of-concept workflow: one OCI image layout, signed with an ephemeral
// ed25519 key that exists only in this process. It writes the matching
// development trust root next to the layout. Never use it for releases.
//
//	go run ./scripts/installer-poc/pack --out DIR --trust-root FILE \
//	    --version v0.0.0-poc --oklab-commit <40 hex> --tree linux/amd64=DIR [--tree ...]
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/openkubes/ok-cluster/internal/installerrelease"
)

type trees map[string]string

func (t trees) String() string { return fmt.Sprint(map[string]string(t)) }
func (t trees) Set(v string) error {
	platform, dir, ok := strings.Cut(v, "=")
	if !ok {
		return fmt.Errorf("--tree expects os/arch=directory")
	}
	t[platform] = dir
	return nil
}

func main() {
	in := installerrelease.PackInput{Repository: "ghcr.io/openkubes/ok-installer-poc",
		OKLabRepo: "https://github.com/openkubes/ok-lab", Trees: trees{}}
	out := flag.String("out", "", "new OCI image layout directory")
	trustOut := flag.String("trust-root", "", "development trust root output file")
	flag.StringVar(&in.Version, "version", "v0.0.0-poc", "release version")
	flag.StringVar(&in.OKLabCommit, "oklab-commit", "", "OKLab commit in the bundle")
	flag.Var(trees(in.Trees), "tree", "os/arch=directory (repeatable)")
	flag.Parse()
	if *out == "" || *trustOut == "" || len(in.Trees) == 0 {
		fmt.Fprintln(os.Stderr, "usage: pack --out DIR --trust-root FILE --oklab-commit SHA --tree os/arch=DIR")
		os.Exit(2)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	in.Keys = []ed25519.PrivateKey{private}
	digest, err := installerrelease.PackLayout(in, *out)
	check(err)
	root, err := installerrelease.TrustRootFor([]ed25519.PublicKey{public}, time.Now().Add(-time.Minute), 24*time.Hour)
	check(err)
	check(os.WriteFile(*trustOut, root, 0o600))
	fmt.Println(digest)
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "pack:", err)
		os.Exit(1)
	}
}
