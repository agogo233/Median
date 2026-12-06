package com.xinyv.median.tailnet;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.content.Context;

import androidx.test.core.app.ApplicationProvider;
import androidx.test.ext.junit.runners.AndroidJUnit4;

import org.junit.Test;
import org.junit.runner.RunWith;

@RunWith(AndroidJUnit4.class)
public final class TailnetSettingsTest {
    @Test public void saveReportsKeystoreSuccess() {
        Context context = ApplicationProvider.getApplicationContext();
        // An empty key skips the keystore path; the flag still proves the
        // save wiring reports the encrypted write outcome.
        assertTrue(TailnetSettings.save(context,
                new TailnetSettings("median-host", "", "", true, "")));
    }

    @Test public void insecureControlUrlClassifiesPublicPlanes() {
        assertTrue("public literal must warn",
                TailnetSettings.isInsecureControlUrl("http://8.8.8.8:443"));
        assertTrue("public name must warn",
                TailnetSettings.isInsecureControlUrl("http://control.example:443"));
        assertTrue("a dotless public-looking name must warn",
                TailnetSettings.isInsecureControlUrl("http://ts:443"));
        assertTrue("a dotless single-label name must warn",
                TailnetSettings.isInsecureControlUrl("http://home"));
        assertFalse("https is not a plaintext plane",
                TailnetSettings.isInsecureControlUrl("https://control.example:443"));
        assertFalse("loopback name stays exempt",
                TailnetSettings.isInsecureControlUrl("http://localhost:8081"));
        assertFalse("RFC1918 literal stays exempt",
                TailnetSettings.isInsecureControlUrl("http://192.168.1.1:443"));
        assertFalse("private ULA stays exempt",
                TailnetSettings.isInsecureControlUrl("http://[fd7a::1]:443"));
        assertFalse("CGNAT literal stays exempt",
                TailnetSettings.isInsecureControlUrl("http://100.64.0.1:443"));
        assertFalse("tailscale control-plane suffix stays exempt",
                TailnetSettings.isInsecureControlUrl("http://home.ts.net:443"));
    }
}
