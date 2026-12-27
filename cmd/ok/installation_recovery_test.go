package main

import (
	"strings"
	"testing"
)

func TestRecoveryHandoffScope(t *testing.T) {
	original := "sha256:" + strings.Repeat("a", 64)
	target := "sha256:" + strings.Repeat("b", 64)
	if err := validateRecoveryHandoff(target, original, "", "test-ha", false); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		release, source, dev, name string
		yes                        bool
	}{
		{target, original, "", "management", false},
		{target, original, "", "test-ha", true},
		{target, original, "development", "test-ha", false},
		{original, original, "", "test-ha", false},
		{"", original, "", "test-ha", false},
		{target, "unknown", "", "test-ha", false},
	} {
		if validateRecoveryHandoff(c.release, c.source, c.dev, c.name, c.yes) == nil {
			t.Fatalf("accepted unsafe handoff %+v", c)
		}
	}
}
