package tsnetbridge

import (
	"regexp"
	"strings"
)

// Sensitive-value patterns that must never reach the app-visible log channel.
var (
	// Tailscale auth keys changed prefix over time: the classic
	// hskey-auth-* and the current tskey-auth-* (base32). Both must never
	// reach the app-visible log channel.
	reAuthKey = regexp.MustCompile(`(?:hs|ts)key-auth-[A-Za-z0-9_-]+`)
	reURLCred = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*)://([^/@\s:]+):([^/@\s]+)@`)
	reHexKey  = regexp.MustCompile(`\b[0-9a-fA-F]{32,}\b`)
)

// redact masks secrets in a log line before it is surfaced through OnLog.
// Tailscale logs may contain auth keys, node/machine keys (long hex) and
// control-plane URLs with embedded credentials. extraKey is the node's
// configured auth key (may be empty); it is masked verbatim if present.
func redact(line, extraKey string) string {
	out := reAuthKey.ReplaceAllString(line, "hskey-auth-***")
	out = reURLCred.ReplaceAllString(out, "$1://***:***@")
	out = reHexKey.ReplaceAllStringFunc(out, func(m string) string {
		if len(m) <= 10 {
			return m
		}
		return m[:6] + "***"
	})
	// Belt and braces: if the configured auth key still appears verbatim
	// (e.g. custom formats), mask it entirely. An empty key never matches.
	if extraKey != "" && strings.Contains(out, extraKey) {
		out = strings.ReplaceAll(out, extraKey, "***")
	}
	return out
}
