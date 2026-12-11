package installerrelease

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// TrustRootFormat versions the compiled-in list of release signing keys.
const TrustRootFormat = "ok-installer-trust-root/v1"

// TrustRoot is the set of keys a CLI build accepts for release statements.
// Rotation: a CLI release adds the successor key while the predecessor is
// still valid (overlap), releases are signed by both during the overlap, and
// the predecessor gets NotAfter or Revoked in a later CLI release. Revoked
// keys are never accepted, whatever their validity window.
type TrustRoot struct {
	Format    string     `json:"format"`
	Threshold int        `json:"threshold"`
	Keys      []TrustKey `json:"keys"`
}

type TrustKey struct {
	KeyID     string    `json:"keyid"`     // hex sha256 of the raw public key
	Algorithm string    `json:"algorithm"` // "ed25519"
	PublicKey string    `json:"publicKey"` // base64 raw 32-byte key
	NotBefore time.Time `json:"notBefore"`
	NotAfter  time.Time `json:"notAfter"`
	Revoked   bool      `json:"revoked"`
}

// Envelope is a DSSE v1 envelope (https://github.com/secure-systems-lab/dsse).
type Envelope struct {
	PayloadType string              `json:"payloadType"`
	Payload     string              `json:"payload"`
	Signatures  []EnvelopeSignature `json:"signatures"`
}

type EnvelopeSignature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

var errNoTrustedKeys = errors.New("this OK CLI build trusts no installer release key; use an official OK CLI release")

// ParseTrustRoot validates a trust root document.
func ParseTrustRoot(data []byte) (TrustRoot, error) {
	var root TrustRoot
	if err := decodeStrict(data, &root); err != nil {
		return TrustRoot{}, fmt.Errorf("trust root: %w", err)
	}
	if root.Format != TrustRootFormat {
		return TrustRoot{}, fmt.Errorf("trust root format %q is not %s", root.Format, TrustRootFormat)
	}
	if len(root.Keys) == 0 {
		return root, nil // a build without keys fails closed at verification
	}
	if root.Threshold < 1 || root.Threshold > len(root.Keys) {
		return TrustRoot{}, fmt.Errorf("trust root threshold %d is outside 1..%d", root.Threshold, len(root.Keys))
	}
	seen := map[string]bool{}
	for _, k := range root.Keys {
		raw, err := base64.StdEncoding.DecodeString(k.PublicKey)
		if err != nil || len(raw) != ed25519.PublicKeySize || k.Algorithm != "ed25519" {
			return TrustRoot{}, fmt.Errorf("trust root key %q is not a base64 ed25519 public key", k.KeyID)
		}
		if KeyID(raw) != k.KeyID {
			return TrustRoot{}, fmt.Errorf("trust root key %q does not match its key id", k.KeyID)
		}
		if seen[k.KeyID] {
			return TrustRoot{}, fmt.Errorf("trust root lists key %q twice", k.KeyID)
		}
		if k.NotBefore.IsZero() || k.NotAfter.IsZero() || !k.NotAfter.After(k.NotBefore) {
			return TrustRoot{}, fmt.Errorf("trust root key %q needs notBefore < notAfter", k.KeyID)
		}
		seen[k.KeyID] = true
	}
	return root, nil
}

// KeyID is the lowercase hex sha256 of a raw public key.
func KeyID(public []byte) string {
	sum := sha256.Sum256(public)
	return hex.EncodeToString(sum[:])
}

// PAE is the DSSE v1 pre-authentication encoding.
func PAE(payloadType string, payload []byte) []byte {
	return []byte("DSSEv1 " + strconv.Itoa(len(payloadType)) + " " + payloadType + " " +
		strconv.Itoa(len(payload)) + " " + string(payload))
}

// VerifyEnvelope returns the payload once at least Threshold distinct,
// currently valid, unrevoked trust-root keys have signed it.
func (root TrustRoot) VerifyEnvelope(data []byte, now time.Time) ([]byte, []string, error) {
	if len(root.Keys) == 0 {
		return nil, nil, errNoTrustedKeys
	}
	var env Envelope
	if err := decodeStrict(data, &env); err != nil {
		return nil, nil, fmt.Errorf("signature envelope: %w", err)
	}
	if env.PayloadType != DSSEPayloadType {
		return nil, nil, fmt.Errorf("signature envelope payload type %q is not %s", env.PayloadType, DSSEPayloadType)
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, nil, fmt.Errorf("signature envelope payload is not base64")
	}
	message := PAE(env.PayloadType, payload)
	valid := map[string]bool{}
	var accepted []string
	for _, s := range env.Signatures {
		for _, k := range root.Keys {
			if k.KeyID != s.KeyID || valid[k.KeyID] || k.Revoked || now.Before(k.NotBefore) || !now.Before(k.NotAfter) {
				continue
			}
			sig, err := base64.StdEncoding.DecodeString(s.Sig)
			if err != nil {
				continue
			}
			public, _ := base64.StdEncoding.DecodeString(k.PublicKey)
			if ed25519.Verify(ed25519.PublicKey(public), message, sig) {
				valid[k.KeyID] = true
				accepted = append(accepted, k.KeyID)
			}
		}
	}
	if len(valid) < root.Threshold {
		return nil, nil, fmt.Errorf("release signature not trusted: %d of %d required valid signatures from this CLI's trust root", len(valid), root.Threshold)
	}
	return payload, accepted, nil
}

// SignEnvelope creates a DSSE envelope. It is used only by tests and by the
// development packer (scripts/installer-poc); official releases are signed by
// the release pipeline.
func SignEnvelope(payload []byte, keys ...ed25519.PrivateKey) ([]byte, error) {
	env := Envelope{PayloadType: DSSEPayloadType, Payload: base64.StdEncoding.EncodeToString(payload)}
	for _, key := range keys {
		public := key.Public().(ed25519.PublicKey)
		env.Signatures = append(env.Signatures, EnvelopeSignature{
			KeyID: KeyID(public),
			Sig:   base64.StdEncoding.EncodeToString(ed25519.Sign(key, PAE(DSSEPayloadType, payload))),
		})
	}
	return json.Marshal(env)
}
