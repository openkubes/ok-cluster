// Package installerrelease fetches, verifies and unpacks a signed OpenKubes
// Universal Installer release into a private, content-addressed cache.
//
// Contract (docs/installer-release-contract.md, format v1):
//
//   - A release is an OCI image index, always addressed by its sha256 digest.
//     Each platform entry (os/arch) points to an OCI image manifest whose
//     layers are gzip-compressed tar archives of one runtime tree.
//   - The release statement is an in-toto Statement v1 with predicate type
//     PredicateType. Its single subject is the index digest; the predicate
//     names the version, the OKLab source and, per platform, the manifest
//     digest and the digest of the unpacked runtime tree.
//   - The statement is signed in a DSSE envelope. The envelope is the single
//     layer of a signature manifest whose subject is the index; the manifest is
//     published under the tag "sha256-<index hex>.okrel".
//   - The CLI trusts only the keys of its compiled-in trust root.
//
// Nothing in this package executes content of a release.
package installerrelease

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

const (
	StatementType        = "https://in-toto.io/Statement/v1"
	PredicateType        = "https://openkubes.io/installer-release/v1"
	DSSEPayloadType      = "application/vnd.in-toto+json"
	SignatureArtifact    = "application/vnd.openkubes.installer.signature.v1"
	DSSEMediaType        = "application/vnd.dsse.envelope.v1+json"
	EmptyConfigMediaType = "application/vnd.oci.empty.v1+json"
	IndexMediaType       = "application/vnd.oci.image.index.v1+json"
	ManifestMediaType    = "application/vnd.oci.image.manifest.v1+json"
	LayerMediaType       = "application/vnd.oci.image.layer.v1.tar+gzip"
	SignatureTagSuffix   = ".okrel"
	Product              = "openkubes-universal-installer"
)

var (
	digestPattern   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	versionPattern  = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`)
	commitPattern   = regexp.MustCompile(`^[0-9a-f]{40}$`)
	platformPattern = regexp.MustCompile(`^(linux|darwin)/(amd64|arm64)$`)
)

// Descriptor is the subset of an OCI content descriptor this package uses.
type Descriptor struct {
	MediaType    string            `json:"mediaType"`
	Digest       string            `json:"digest"`
	Size         int64             `json:"size"`
	ArtifactType string            `json:"artifactType,omitempty"`
	Platform     *Platform         `json:"platform,omitempty"`
	Annotations  map[string]string `json:"annotations,omitempty"`
}

type Platform struct {
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
}

func (p Platform) String() string { return p.OS + "/" + p.Architecture }

type Index struct {
	SchemaVersion int          `json:"schemaVersion"`
	MediaType     string       `json:"mediaType"`
	Manifests     []Descriptor `json:"manifests"`
}

type Manifest struct {
	SchemaVersion int          `json:"schemaVersion"`
	MediaType     string       `json:"mediaType"`
	ArtifactType  string       `json:"artifactType,omitempty"`
	Config        Descriptor   `json:"config"`
	Layers        []Descriptor `json:"layers"`
	Subject       *Descriptor  `json:"subject,omitempty"`
}

// Statement is an in-toto Statement v1 carrying a release predicate.
type Statement struct {
	Type          string             `json:"_type"`
	Subject       []StatementSubject `json:"subject"`
	PredicateType string             `json:"predicateType"`
	Predicate     ReleasePredicate   `json:"predicate"`
}

type StatementSubject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

type ReleasePredicate struct {
	Product   string                     `json:"product"`
	Version   string                     `json:"version"`
	OKLab     SourceReference            `json:"oklab"`
	Platforms map[string]PlatformRuntime `json:"platforms"` // key "os/arch"
}

// PlatformRuntime binds one platform to its manifest and to the digest of the
// unpacked runtime tree (see treeDigest), so an installed release can be
// re-verified against the signature at any time.
type PlatformRuntime struct {
	Manifest string `json:"manifest"`
	Tree     string `json:"tree"`
}

type SourceReference struct {
	Repository string `json:"repository"`
	Commit     string `json:"commit"`
}

// ParseStatement decodes and validates a release statement for indexDigest.
func ParseStatement(payload []byte, indexDigest string) (Statement, error) {
	var s Statement
	if err := decodeStrict(payload, &s); err != nil {
		return Statement{}, fmt.Errorf("release statement: %w", err)
	}
	if s.Type != StatementType || s.PredicateType != PredicateType {
		return Statement{}, fmt.Errorf("release statement has type %q / predicate %q", s.Type, s.PredicateType)
	}
	if len(s.Subject) != 1 || len(s.Subject[0].Digest) != 1 || "sha256:"+s.Subject[0].Digest["sha256"] != indexDigest {
		return Statement{}, fmt.Errorf("release statement does not name exactly the pinned index %s", indexDigest)
	}
	p := s.Predicate
	if p.Product != Product || !versionPattern.MatchString(p.Version) {
		return Statement{}, fmt.Errorf("release statement names product %q version %q", p.Product, p.Version)
	}
	if !strings.HasPrefix(p.OKLab.Repository, "https://") || !commitPattern.MatchString(p.OKLab.Commit) {
		return Statement{}, fmt.Errorf("release statement needs an https OKLab repository and a full commit")
	}
	if len(p.Platforms) == 0 {
		return Statement{}, fmt.Errorf("release statement lists no platform")
	}
	for platform, rt := range p.Platforms {
		if !platformPattern.MatchString(platform) || !digestPattern.MatchString(rt.Manifest) || !digestPattern.MatchString(rt.Tree) {
			return Statement{}, fmt.Errorf("release statement has invalid platform entry %q", platform)
		}
	}
	return s, nil
}

// PlatformManifest returns the index descriptor for platform after checking
// that the index and the signed statement agree on every platform.
func PlatformManifest(index Index, s Statement, platform string) (Descriptor, error) {
	if index.SchemaVersion != 2 || index.MediaType != IndexMediaType {
		return Descriptor{}, fmt.Errorf("release is not an OCI image index")
	}
	seen := map[string]Descriptor{}
	for _, d := range index.Manifests {
		if d.Platform == nil || d.MediaType != ManifestMediaType || !digestPattern.MatchString(d.Digest) {
			return Descriptor{}, fmt.Errorf("release index has an entry that is not a platform image manifest")
		}
		key := d.Platform.String()
		if _, dup := seen[key]; dup {
			return Descriptor{}, fmt.Errorf("release index lists platform %s twice", key)
		}
		seen[key] = d
	}
	if len(seen) != len(s.Predicate.Platforms) {
		return Descriptor{}, fmt.Errorf("release index and signed statement list different platforms")
	}
	for key, rt := range s.Predicate.Platforms {
		if seen[key].Digest != rt.Manifest {
			return Descriptor{}, fmt.Errorf("platform %s: index digest differs from the signed statement", key)
		}
	}
	d, ok := seen[platform]
	if !ok {
		available := make([]string, 0, len(seen))
		for key := range seen {
			available = append(available, key)
		}
		sort.Strings(available)
		return Descriptor{}, fmt.Errorf("release has no %s runtime (available: %s)", platform, strings.Join(available, ", "))
	}
	return d, nil
}

func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return fmt.Errorf("trailing data")
	}
	return nil
}
