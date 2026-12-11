package installerrelease

import _ "embed"

// trustRootJSON is the production trust root compiled into the OK CLI. It is
// empty until the release pipeline's signing key is approved, so every
// production build fails closed ("trusts no installer release key").
//
//go:embed trust_root.json
var trustRootJSON []byte

// EmbeddedTrustRoot returns the compiled-in trust root.
func EmbeddedTrustRoot() (TrustRoot, error) { return ParseTrustRoot(trustRootJSON) }
