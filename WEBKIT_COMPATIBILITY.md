# WebKit compatibility design

Median's 500 KB build keeps the AndroidX WebKit public call shape used by the
browser (`WebViewFeature`, `WebViewCompat`, and `ScriptHandler`) and follows the
same Android System WebView support-library boundary protocol for
`DOCUMENT_START_SCRIPT:1`.

The support-library boundary advertises versioned internal tokens, not the
public feature names: `PROXY_OVERRIDE` maps to `PROXY_OVERRIDE:3` and
`DOCUMENT_START_SCRIPT` to `DOCUMENT_START_SCRIPT:1`. Feature queries must use
the internal tokens; querying a public name alone silently reports
unsupported on every provider.

Only this focused API slice is vendored. This avoids packaging AndroidX Core,
Lifecycle, VersionedParcelable, Kotlin, notification resources, and unrelated
WebKit APIs. The discovered factory and feature table are published once per
process: a transient discovery failure is retried on the next query, a missing
glue entry point is treated as permanently unsupported, and the bridge fails
closed when the feature is unavailable or incompatible.

The cross-ClassLoader boundary interface names are protected from R8 renaming.
The implementation must be tested against the current stable WebView and major
OEM WebView providers before production rollout.
