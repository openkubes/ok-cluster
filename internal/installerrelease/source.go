package installerrelease

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Reference is a digest-pinned release location. Tags are never accepted:
// "ok installer pull" installs exactly the index the operator named.
//
//	ghcr.io/openkubes/ok-installer@sha256:<hex>
//	oci-layout:/absolute/path@sha256:<hex>     (air-gap / tests)
type Reference struct {
	Registry   string // empty for an OCI image layout
	Repository string
	LayoutPath string
	Digest     string
}

var (
	repositoryPattern = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*(/[a-z0-9]+([._-][a-z0-9]+)*)*$`)
	registryPattern   = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$`)
)

func ParseReference(s string) (Reference, error) {
	at := strings.LastIndex(s, "@")
	if at < 0 || !digestPattern.MatchString(s[at+1:]) {
		return Reference{}, fmt.Errorf("release reference must be pinned by digest (…@sha256:<64 hex>); tags are not accepted")
	}
	location, digest := s[:at], s[at+1:]
	if strings.HasPrefix(location, "oci-layout:") {
		path := strings.TrimPrefix(location, "oci-layout:")
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return Reference{}, fmt.Errorf("oci-layout path must be absolute and clean")
		}
		return Reference{LayoutPath: path, Digest: digest}, nil
	}
	slash := strings.Index(location, "/")
	if slash < 0 || !registryPattern.MatchString(location[:slash]) || !strings.Contains(location[:slash], ".") ||
		!repositoryPattern.MatchString(location[slash+1:]) {
		return Reference{}, fmt.Errorf("release reference %q is not <registry>/<repository>@sha256:<hex>", location)
	}
	return Reference{Registry: location[:slash], Repository: location[slash+1:], Digest: digest}, nil
}

func (r Reference) String() string {
	if r.LayoutPath != "" {
		return "oci-layout:" + r.LayoutPath + "@" + r.Digest
	}
	return r.Registry + "/" + r.Repository + "@" + r.Digest
}

// source reads content-addressed OCI objects. Callers verify every digest.
type source interface {
	// fetch returns the object stored under digest (blob or manifest).
	fetch(digest, mediaType string) (io.ReadCloser, error)
	// resolveTag returns the manifest digest a tag points to.
	resolveTag(tag, mediaType string) (string, error)
}

func openSource(ref Reference, client *http.Client) (source, error) {
	if ref.LayoutPath != "" {
		return newLayoutSource(ref.LayoutPath)
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Minute}
	}
	return &registrySource{ref: ref, client: client}, nil
}

// ---- OCI image layout (https://github.com/opencontainers/image-spec/blob/main/image-layout.md)

type layoutSource struct {
	root string
	tags map[string]string
}

func newLayoutSource(root string) (*layoutSource, error) {
	marker, err := os.ReadFile(filepath.Join(root, "oci-layout"))
	if err != nil {
		return nil, fmt.Errorf("not an OCI image layout: %w", err)
	}
	var version struct {
		ImageLayoutVersion string `json:"imageLayoutVersion"`
	}
	if json.Unmarshal(marker, &version) != nil || version.ImageLayoutVersion != "1.0.0" {
		return nil, fmt.Errorf("unsupported OCI image layout version")
	}
	data, err := os.ReadFile(filepath.Join(root, "index.json"))
	if err != nil {
		return nil, err
	}
	var top Index
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, fmt.Errorf("OCI layout index.json: %w", err)
	}
	tags := map[string]string{}
	for _, d := range top.Manifests {
		if name := d.Annotations["org.opencontainers.image.ref.name"]; name != "" && digestPattern.MatchString(d.Digest) {
			tags[name] = d.Digest
		}
	}
	return &layoutSource{root: root, tags: tags}, nil
}

func (l *layoutSource) fetch(digest, _ string) (io.ReadCloser, error) {
	if !digestPattern.MatchString(digest) {
		return nil, fmt.Errorf("invalid digest %q", digest)
	}
	path := filepath.Join(l.root, "blobs", "sha256", strings.TrimPrefix(digest, "sha256:"))
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("layout blob %s is not a regular file", digest)
	}
	return os.Open(path)
}

func (l *layoutSource) resolveTag(tag, _ string) (string, error) {
	if d, ok := l.tags[tag]; ok {
		return d, nil
	}
	return "", fmt.Errorf("OCI layout has no tag %q", tag)
}

// ---- OCI distribution registry (anonymous pull, bearer token challenge)

type registrySource struct {
	ref    Reference
	client *http.Client
	token  string
}

func (r *registrySource) fetch(digest, mediaType string) (io.ReadCloser, error) {
	kind := "blobs"
	if mediaType == IndexMediaType || mediaType == ManifestMediaType {
		kind = "manifests"
	}
	resp, err := r.get(kind, digest, mediaType)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

func (r *registrySource) resolveTag(tag, mediaType string) (string, error) {
	resp, err := r.get("manifests", tag, mediaType)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	d := resp.Header.Get("Docker-Content-Digest")
	if !digestPattern.MatchString(d) {
		return "", fmt.Errorf("registry did not report a digest for tag %q", tag)
	}
	return d, nil
}

func (r *registrySource) get(kind, reference, accept string) (*http.Response, error) {
	u := url.URL{Scheme: "https", Host: r.ref.Registry, Path: "/v2/" + r.ref.Repository + "/" + kind + "/" + reference}
	for attempt := 0; attempt < 2; attempt++ {
		req, err := http.NewRequest(http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, err
		}
		if accept != "" && kind == "manifests" {
			req.Header.Set("Accept", accept)
		}
		if r.token != "" {
			req.Header.Set("Authorization", "Bearer "+r.token)
		}
		resp, err := r.client.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			challenge := resp.Header.Get("WWW-Authenticate")
			resp.Body.Close()
			if err := r.authenticate(challenge); err != nil {
				return nil, err
			}
			continue
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return nil, fmt.Errorf("registry %s %s: HTTP %d", kind, reference, resp.StatusCode)
		}
		return resp, nil
	}
	return nil, errors.New("registry refused anonymous access")
}

var challengeParam = regexp.MustCompile(`([a-z]+)="([^"]*)"`)

func (r *registrySource) authenticate(challenge string) error {
	if !strings.HasPrefix(challenge, "Bearer ") {
		return fmt.Errorf("registry requires unsupported authentication")
	}
	params := map[string]string{}
	for _, m := range challengeParam.FindAllStringSubmatch(challenge, -1) {
		params[m[1]] = m[2]
	}
	realm, err := url.Parse(params["realm"])
	if err != nil || realm.Scheme != "https" {
		return fmt.Errorf("registry token realm must be https")
	}
	q := realm.Query()
	if params["service"] != "" {
		q.Set("service", params["service"])
	}
	q.Set("scope", "repository:"+r.ref.Repository+":pull")
	realm.RawQuery = q.Encode()
	resp, err := r.client.Get(realm.String())
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("registry token request: HTTP %d", resp.StatusCode)
	}
	var body struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err != nil {
		return fmt.Errorf("registry token response: %w", err)
	}
	r.token = body.Token
	if r.token == "" {
		r.token = body.AccessToken
	}
	if r.token == "" {
		return fmt.Errorf("registry returned no token")
	}
	return nil
}
