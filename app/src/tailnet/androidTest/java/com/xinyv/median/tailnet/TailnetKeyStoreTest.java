package com.xinyv.median.tailnet;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.SharedPreferences;

import androidx.test.core.app.ApplicationProvider;
import androidx.test.ext.junit.runners.AndroidJUnit4;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.security.KeyStore;

@RunWith(AndroidJUnit4.class)
public final class TailnetKeyStoreTest {
    private static final String PREFS_NAME = "median_tailnet_v1";

    private SharedPreferences freshPrefs(Context context) throws Exception {
        deleteKey();
        SharedPreferences prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        prefs.edit().clear().apply();
        return prefs;
    }

    private static void deleteKey() throws Exception {
        KeyStore keyStore = KeyStore.getInstance("AndroidKeyStore");
        keyStore.load(null);
        keyStore.deleteEntry(TailnetKeyStore.KEY_ALIAS);
    }

    @Test public void saveAndLoadRoundTrip() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        SharedPreferences prefs = freshPrefs(context);

        assertTrue("save must report success",
                TailnetKeyStore.saveAuthKey(prefs, "tskey-abc123"));

        assertEquals("tskey-abc123", TailnetKeyStore.loadAuthKey(prefs));
        String cipherText = prefs.getString(TailnetKeyStore.PREF_CIPHER, "");
        String ivText = prefs.getString(TailnetKeyStore.PREF_IV, "");
        assertTrue("ciphertext must be stored", cipherText.length() > 0);
        assertFalse("plaintext auth_key must not be persisted",
                prefs.getString(TailnetKeyStore.PREF_LEGACY_PLAIN, "").length() > 0);
        assertFalse("ciphertext must not leak the plaintext", cipherText.contains("tskey"));
        // Re-encrypting must use a fresh IV.
        assertTrue("re-save must report success",
                TailnetKeyStore.saveAuthKey(prefs, "tskey-xyz789"));
        assertNotEquals("each save must use a fresh IV", ivText,
                prefs.getString(TailnetKeyStore.PREF_IV, ""));
        assertEquals("tskey-xyz789", TailnetKeyStore.loadAuthKey(prefs));
    }

    @Test public void legacyPlaintextMigratesOnLoad() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        SharedPreferences prefs = freshPrefs(context);
        prefs.edit().putString("auth_key", "legacy-key-xyz").apply();

        assertEquals("legacy-key-xyz", TailnetSettings.load(context).authKey);
        assertFalse("legacy plaintext must be removed",
                prefs.getString(TailnetKeyStore.PREF_LEGACY_PLAIN, "").length() > 0);
        assertTrue("plaintext must be sealed",
                prefs.getString(TailnetKeyStore.PREF_CIPHER, "").length() > 0);
    }

    @Test public void corruptCiphertextFailsClosedAndClears() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        SharedPreferences prefs = freshPrefs(context);
        prefs.edit()
                .putString(TailnetKeyStore.PREF_CIPHER, "not-base64-garbage!!")
                .putString(TailnetKeyStore.PREF_IV, "also-bad!!")
                .apply();

        assertEquals("corrupt ciphertext must fail closed", "", TailnetKeyStore.loadAuthKey(prefs));
        assertFalse("corrupt ciphertext must be cleared",
                prefs.getString(TailnetKeyStore.PREF_CIPHER, "").length() > 0);
    }

    @Test public void missingKeystoreKeyFailsClosedAndClears() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        SharedPreferences prefs = freshPrefs(context);
        TailnetKeyStore.saveAuthKey(prefs, "tskey-abc123");
        assertTrue("precondition: ciphertext stored",
                prefs.getString(TailnetKeyStore.PREF_CIPHER, "").length() > 0);
        deleteKey();

        assertEquals("lost keystore key must fail closed", "", TailnetKeyStore.loadAuthKey(prefs));
        assertFalse("ciphertext must be cleared after key loss",
                prefs.getString(TailnetKeyStore.PREF_CIPHER, "").length() > 0);
    }

    @Test public void emptyAuthKeyClearsStored() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        SharedPreferences prefs = freshPrefs(context);
        TailnetKeyStore.saveAuthKey(prefs, "tskey-abc123");

        TailnetKeyStore.saveAuthKey(prefs, "");

        assertEquals("", TailnetKeyStore.loadAuthKey(prefs));
        assertFalse("ciphertext must be cleared on empty save",
                prefs.getString(TailnetKeyStore.PREF_CIPHER, "").length() > 0);
    }
}
