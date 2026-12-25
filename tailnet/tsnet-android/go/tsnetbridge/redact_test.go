package tsnetbridge

import (
	"strings"
	"testing"
)

func TestRedactAuthKeyPrefixes(t *testing.T) {
	for _, line := range []string{
		"key hskey-auth-abc123DEF456 in log",
		"key tskey-auth-abc123DEF456 in log",
		"tskey-auth-A2B3C4D5E6F7G8H9",
	} {
		got := redact(line, "")
		if strings.Contains(got, "hskey-auth-abc123DEF456") || strings.Contains(got, "tskey-auth-abc123DEF456") {
			t.Fatalf("redact(%q) left auth key visible: %q", line, got)
		}
		if !strings.Contains(got, "***") {
			t.Fatalf("redact(%q) did not mask anything: %q", line, got)
		}
	}
}

func TestRedactNodeKeyHex(t *testing.T) {
	// Node public keys render as nodekey:<64 hex>; the bare 64-hex tail must
	// be masked by the hex rule (the prefix itself is not a secret).
	nodeKey := "nodekey:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	got := redact(nodeKey, "")
	if got == nodeKey {
		t.Fatalf("redact left node key untouched: %q", got)
	}
	if strings.Contains(got, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef") {
		t.Fatalf("redact left the full node key hex visible: %q", got)
	}
}

func TestRedactURLCredentials(t *testing.T) {
	line := "control https://alice:s3cret@control.example.com/tailnet"
	got := redact(line, "")
	if strings.Contains(got, "alice:s3cret@") {
		t.Fatalf("redact left URL credentials visible: %q", got)
	}
	if !strings.Contains(got, "***:***@") {
		t.Fatalf("redact did not mask credentials: %q", got)
	}
}

func TestRedactExtraKeyVerbatim(t *testing.T) {
	key := "tskey-auth-AAABBBCCC"
	line := "configured auth " + key + " accepted"
	got := redact(line, key)
	if strings.Contains(got, key) {
		t.Fatalf("redact left configured auth key verbatim: %q", got)
	}
	if !strings.Contains(got, "***") {
		t.Fatalf("redact did not mask the configured key: %q", got)
	}
}

func TestRedactLeavesOrdinaryLog(t *testing.T) {
	line := "http proxy: CONNECT dial 100.64.0.3:443 failed: timeout"
	got := redact(line, "")
	if got != line {
		t.Fatalf("redact modified a non-sensitive line: %q -> %q", line, got)
	}
}
