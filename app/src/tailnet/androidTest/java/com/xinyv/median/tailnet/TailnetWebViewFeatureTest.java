package com.xinyv.median.tailnet;

import static org.junit.Assert.assertTrue;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.webkit.WebViewCompat;
import androidx.webkit.WebViewFeature;

import org.junit.Test;
import org.junit.runner.RunWith;

@RunWith(AndroidJUnit4.class)
public final class TailnetWebViewFeatureTest {
    @Test public void systemWebViewAdvertisesTheVersionedProxyOverrideToken() {
        // The CI emulator (API 35 google_apis) ships a Chromium WebView. The glue
        // boundary publishes versioned internal tokens; querying the public name
        // alone never matches. This assertion catches that mismatch end to end.
        assertTrue("PROXY_OVERRIDE missing from the System WebView feature table; "
                + WebViewCompat.getDocumentStartDiagnosticReport(),
                WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE));
    }

    @Test public void reverseBypassFeatureResolvesThroughTheVendoredFacade() {
        // An unmapped feature name throws; a boolean answer (either value) proves
        // the vendored facade still maps PROXY_OVERRIDE_REVERSE_BYPASS. Whether
        // the System WebView advertises it is environment-dependent;
        // TailnetController already degrades to the all-traffic proxy when it
        // does not.
        WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE_REVERSE_BYPASS);
    }
}
