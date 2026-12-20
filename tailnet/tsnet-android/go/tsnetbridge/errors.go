package tsnetbridge

import (
	"errors"
	"fmt"
	"strings"
)

// Stable error codes surfaced to the app. They are embedded in error strings
// as "tsnetbridge[<code>]: ..." so gomobile-bound Kotlin code can classify
// failures without relying on struct binding (which gomobile does not
// support for error types).
const (
	CodeNotRunning    = "E_NOT_RUNNING"
	CodeAlreadyRun    = "E_ALREADY_RUNNING"
	CodeBadParam      = "E_BAD_PARAM"
	CodeAuthFailed    = "E_AUTH_FAILED"
	CodeOffline       = "E_OFFLINE"
	CodeTimeout       = "E_TIMEOUT"
	CodeDNSNoMatch    = "E_DNS_NO_MATCH"
	CodeListenFail    = "E_LISTEN_FAIL"
	CodeTokenMismatch = "E_TOKEN_MISMATCH"
	CodeIO            = "E_IO"
	CodeAccessDenied  = "E_ACCESS_DENIED"
)

// BridgeError is a classified error carrying a stable Code.
type BridgeError struct {
	Code string
	Msg  string
	Err  error
}

func (e *BridgeError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("tsnetbridge[%s]: %s: %v", e.Code, e.Msg, e.Err)
	}
	return fmt.Sprintf("tsnetbridge[%s]: %s", e.Code, e.Msg)
}

func (e *BridgeError) Unwrap() error { return e.Err }

// bridgeErr wraps err with a code and message.
func bridgeErr(code, msg string, err error) error {
	return &BridgeError{Code: code, Msg: msg, Err: err}
}

// errorCode returns the stable code embedded in err, or "" when err is nil
// or unclassified. Unexported: gomobile cannot bind an `error` parameter,
// and the Kotlin side parses the embedded code itself (TsnetException.from).
func errorCode(err error) string {
	if err == nil {
		return ""
	}
	var be *BridgeError
	if errors.As(err, &be) {
		return be.Code
	}
	return classifyText(err.Error())
}

// transientCode classifies a failed local operation (DNS query, status
// fetch) that says nothing about whether the name exists. Such failures
// must never be reported as CodeDNSNoMatch: the negative-origin memo keys
// on that code, and a resolver hiccup would otherwise 403 internal
// origins for the whole TTL.
func transientCode(err error) string {
	if err == nil {
		return CodeIO
	}
	return errorCode(err)
}

// classifyText maps legacy/plain error strings onto a stable code. Used as a
// fallback for errors that did not originate from this package's wrapping.
func classifyText(s string) string {
	t := strings.ToLower(s)
	switch {
	case strings.Contains(t, "already start"):
		return CodeAlreadyRun
	case strings.Contains(t, "not running"):
		return CodeNotRunning
	case strings.Contains(t, "timeout") || strings.Contains(t, "deadline"):
		return CodeTimeout
	case strings.Contains(t, "no peer matched"):
		return CodeDNSNoMatch
	case strings.Contains(t, "not in the tailnet"):
		return CodeAccessDenied
	case strings.Contains(t, "auth") || strings.Contains(t, "unauthorized") || strings.Contains(t, "401"):
		return CodeAuthFailed
	case strings.Contains(t, "offline"):
		return CodeOffline
	case strings.Contains(t, "listen"):
		return CodeListenFail
	case strings.Contains(t, "invalid") || strings.Contains(t, "required"):
		return CodeBadParam
	default:
		return CodeIO
	}
}
