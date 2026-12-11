// Command pack builds a Universal Installer release as one OCI image layout.
//
// Development (default): signed with an ephemeral ed25519 key that exists only
// in this process; the matching development trust root is written to FILE.
//
//	pack --out DIR --trust-root FILE --oklab-commit <40 hex> --tree linux/amd64=DIR [--tree ...]
//
// Release signing (docs/installer-release-signing.md): signed with the given
// approved keys (PKCS#8 PEM, e.g. openssl genpkey -algorithm ed25519); no
// trust root is written, the CLI's compiled-in root decides.
//
//	pack --out DIR --signing-key K1.pem [--signing-key K2.pem] --version vX.Y.Z \
//	    --repository REGISTRY/REPO --oklab-commit <40 hex> --tree os/arch=DIR [...]
//
// Trust root for review (printed, never installed by this tool):
//
//	pack trust-root --public-key K1.pub.pem [...] --threshold N --not-before RFC3339 --validity 8760h
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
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

type files []string

func (f *files) String() string     { return strings.Join(*f, ",") }
func (f *files) Set(v string) error { *f = append(*f, v); return nil }

func main() {
	if len(os.Args) > 1 && os.Args[1] == "trust-root" {
		trustRoot(os.Args[2:])
		return
	}
	in := installerrelease.PackInput{OKLabRepo: "https://github.com/openkubes/ok-lab", Trees: trees{}}
	var signingKeys files
	out := flag.String("out", "", "new OCI image layout directory")
	trustOut := flag.String("trust-root", "", "development trust root output file (ephemeral key only)")
	flag.Var(&signingKeys, "signing-key", "approved ed25519 private key, PKCS#8 PEM (repeatable; no ephemeral key)")
	flag.StringVar(&in.Repository, "repository", "ghcr.io/openkubes/ok-installer-poc", "release repository recorded in the statement")
	flag.StringVar(&in.Version, "version", "v0.0.0-poc", "release version")
	flag.StringVar(&in.OKLabCommit, "oklab-commit", "", "OKLab commit in the bundle")
	flag.Var(trees(in.Trees), "tree", "os/arch=directory (repeatable)")
	flag.Parse()
	if *out == "" || len(in.Trees) == 0 || (len(signingKeys) == 0) == (*trustOut == "") {
		fmt.Fprintln(os.Stderr, "usage: pack --out DIR (--trust-root FILE | --signing-key PEM ...) --oklab-commit SHA --tree os/arch=DIR")
		os.Exit(2)
	}
	if len(signingKeys) > 0 {
		for _, path := range signingKeys {
			in.Keys = append(in.Keys, readPrivateKey(path))
		}
		digest, err := installerrelease.PackLayout(in, *out)
		check(err)
		fmt.Println(digest)
		return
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

func readPrivateKey(path string) ed25519.PrivateKey {
	data, err := os.ReadFile(path)
	check(err)
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		check(fmt.Errorf("%s: expected a PKCS#8 PEM private key", path))
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	check(err)
	private, ok := key.(ed25519.PrivateKey)
	if !ok {
		check(fmt.Errorf("%s: not an ed25519 key", path))
	}
	return private
}

func readPublicKey(path string) ed25519.PublicKey {
	data, err := os.ReadFile(path)
	check(err)
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" {
		check(fmt.Errorf("%s: expected a PEM public key (openssl pkey -pubout)", path))
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	check(err)
	public, ok := key.(ed25519.PublicKey)
	if !ok {
		check(fmt.Errorf("%s: not an ed25519 key", path))
	}
	return public
}

// trustRoot prints a trust root for the approved public keys. It is reviewed
// and committed to internal/installerrelease/trust_root.json only after the
// owner's explicit approval; this tool never writes that file.
func trustRoot(args []string) {
	flags := flag.NewFlagSet("pack trust-root", flag.ExitOnError)
	var publicKeys files
	flags.Var(&publicKeys, "public-key", "approved ed25519 public key, PEM (repeatable)")
	threshold := flags.Int("threshold", 1, "signatures required")
	notBefore := flags.String("not-before", "", "key validity start, RFC 3339")
	validity := flags.Duration("validity", 0, "key validity, e.g. 8760h")
	check(flags.Parse(args))
	start, err := time.Parse(time.RFC3339, *notBefore)
	if err != nil || len(publicKeys) == 0 || *validity <= 0 || *threshold < 1 || *threshold > len(publicKeys) {
		check(fmt.Errorf("trust-root needs --public-key ..., --threshold 1..n, --not-before RFC3339 and --validity"))
	}
	var keys []ed25519.PublicKey
	for _, path := range publicKeys {
		keys = append(keys, readPublicKey(path))
	}
	data, err := installerrelease.TrustRootFor(keys, start, *validity)
	check(err)
	var root installerrelease.TrustRoot
	check(json.Unmarshal(data, &root))
	root.Threshold = *threshold
	data, err = json.MarshalIndent(root, "", "  ")
	check(err)
	_, err = installerrelease.ParseTrustRoot(data)
	check(err)
	fmt.Println(string(data))
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "pack:", err)
		os.Exit(1)
	}
}
