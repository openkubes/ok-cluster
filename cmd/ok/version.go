package main

import (
	"fmt"
	"io"
	"time"
)

// trustNotice is how long before expiry ok version reports the installer
// trust window; trustWarn is when it warns.
const (
	trustNotice = 45 * 24 * time.Hour
	trustWarn   = 7 * 24 * time.Hour
)

// printVersion writes "<version> <revision>", then the build artifact and,
// when the effective installer trust root expires soon (acceptance builds),
// its expiry: the released CLI must be restored before then (F-9).
func printVersion(out io.Writer, now time.Time) {
	fmt.Fprintf(out, "%s %s\n", version, revision)
	if artifact != "" {
		fmt.Fprintf(out, "artifact %s\n", artifact)
	}
	root, err := installerTrustRoot()
	if err != nil {
		return
	}
	var expiry time.Time
	for _, k := range root.Keys {
		if !k.Revoked && !k.NotAfter.IsZero() && (expiry.IsZero() || k.NotAfter.Before(expiry)) {
			expiry = k.NotAfter
		}
	}
	if expiry.IsZero() || expiry.Sub(now) > trustNotice {
		return
	}
	left := expiry.Sub(now)
	switch {
	case left <= 0:
		fmt.Fprintf(out, "[STOP] installer trust expired %s: restore the released CLI\n", expiry.UTC().Format(time.RFC3339))
	case left <= trustWarn:
		fmt.Fprintf(out, "[WARN] installer trust expires %s (in %d days): restore the released CLI before then\n",
			expiry.UTC().Format(time.RFC3339), int(left.Hours()/24))
	default:
		fmt.Fprintf(out, "installer trust expires %s (in %d days)\n", expiry.UTC().Format(time.RFC3339), int(left.Hours()/24))
	}
}
