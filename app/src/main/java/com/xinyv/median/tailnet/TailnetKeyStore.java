// SPDX-License-Identifier: GPL-3.0-only
// Copyright (C) 2026 Median Browser contributors

package com.xinyv.median.tailnet;

import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Encrypted persistence for the Tailnet auth key.
 *
 * The key is sealed with AES-GCM under an AndroidKeyStore-generated key that
 * is deliberately NOT bound to user authentication, so reconnects can resume
 * silently at app start. Decryption failures clear the stored ciphertext and
 * yield an empty value, which disables the tailnet connection (fail-closed);
 * the settings dialog then invites the user to paste the key again.
 */
public final class TailnetKeyStore {
    static final String KEY_ALIAS = "median_tailnet_authkey";
    static final String PREF_CIPHER = "auth_key_enc";
    static final String PREF_IV = "auth_key_iv";
    static final String PREF_LEGACY_PLAIN = "auth_key";

    private TailnetKeyStore() {
    }

    static String loadAuthKey(SharedPreferences prefs) {
        String cipherText = prefs.getString(PREF_CIPHER, "");
        String ivText = prefs.getString(PREF_IV, "");
        if (cipherText.length() > 0 && ivText.length() > 0) {
            try {
                return decrypt(cipherText, ivText);
            } catch (Exception e) {
                // Corrupt ciphertext or a lost keystore key: drop the stored
                // value and fail closed rather than retrying a dead value.
                clearEncrypted(prefs);
                return "";
            }
        }
        if (cipherText.length() > 0 || ivText.length() > 0) {
            // Half-written ciphertext is unusable, but keep any legacy
            // plaintext around so the migration below can still seal it.
            prefs.edit().remove(PREF_CIPHER).remove(PREF_IV).apply();
        }
        String legacy = prefs.getString(PREF_LEGACY_PLAIN, "");
        if (legacy.length() > 0) {
            // One-time migration: seal the plaintext, then treat a failed
            // seal as an empty value so storage and state stay consistent.
            try {
                writeEncrypted(prefs, legacy);
                return legacy;
            } catch (Exception e) {
                clearEncrypted(prefs);
                return "";
            }
        }
        return "";
    }

    /**
     * Seals the key into prefs. Returns false only when the encrypted write
     * itself failed: the previously sealed value is left untouched so the
     * next load stays consistent, but the caller must surface the failure.
     */
    static boolean saveAuthKey(SharedPreferences prefs, String plainText) {
        if (plainText == null || plainText.length() == 0) {
            clearEncrypted(prefs);
            return true;
        }
        try {
            writeEncrypted(prefs, plainText);
            return true;
        } catch (Exception e) {
            // A failed write must not destroy the previously sealed key: leave
            // the stored ciphertext untouched and let the next load decide.
            return false;
        }
    }

    private static void clearEncrypted(SharedPreferences prefs) {
        prefs.edit()
                .remove(PREF_CIPHER)
                .remove(PREF_IV)
                .remove(PREF_LEGACY_PLAIN)
                .apply();
    }

    private static void writeEncrypted(SharedPreferences prefs, String plainText) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey());
        byte[] plain = plainText.getBytes(StandardCharsets.UTF_8);
        try {
            prefs.edit()
                    .putString(PREF_CIPHER,
                            Base64.encodeToString(cipher.doFinal(plain), Base64.NO_WRAP))
                    .putString(PREF_IV, Base64.encodeToString(cipher.getIV(), Base64.NO_WRAP))
                    .remove(PREF_LEGACY_PLAIN)
                    .apply();
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    private static String decrypt(String cipherText, String ivText) throws Exception {
        SecretKey key = existingKey();
        if (key == null) throw new KeyStoreException("keystore key missing");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec spec = new GCMParameterSpec(128, Base64.decode(ivText, Base64.NO_WRAP));
        cipher.init(Cipher.DECRYPT_MODE, key, spec);
        byte[] plain = cipher.doFinal(Base64.decode(cipherText, Base64.NO_WRAP));
        try {
            return new String(plain, StandardCharsets.UTF_8);
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    private static SecretKey getOrCreateKey() throws Exception {
        KeyStore keyStore = KeyStore.getInstance("AndroidKeyStore");
        keyStore.load(null);
        if (keyStore.containsAlias(KEY_ALIAS)) {
            return ((KeyStore.SecretKeyEntry) keyStore.getEntry(KEY_ALIAS, null)).getSecretKey();
        }
        KeyGenerator generator = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build();
        generator.init(spec);
        return generator.generateKey();
    }

    private static SecretKey existingKey() throws Exception {
        KeyStore keyStore = KeyStore.getInstance("AndroidKeyStore");
        keyStore.load(null);
        if (!keyStore.containsAlias(KEY_ALIAS)) return null;
        return ((KeyStore.SecretKeyEntry) keyStore.getEntry(KEY_ALIAS, null)).getSecretKey();
    }
}
