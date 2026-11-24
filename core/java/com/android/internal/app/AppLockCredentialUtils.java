/*
 * SPDX-FileCopyrightText: 2026 kenway214
 * SPDX-License-Identifier: Apache-2.0
 */

package com.android.internal.app;

import android.app.KeyguardManager;
import android.content.Context;
import android.provider.Settings;
import android.text.TextUtils;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Locale;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * Helper utility class for managing custom App Lock credentials (PIN, Password, Pattern)
 * independent of system device lock screen settings.
 *
 * @hide
 */
public class AppLockCredentialUtils {

    private static final String PBKDF2_ALGORITHM = "PBKDF2WithHmacSHA256";
    private static final String PBKDF2_PREFIX = "pbkdf2$";
    private static final int PBKDF2_ITERATIONS = 100_000;
    private static final int PBKDF2_MIN_ITERATIONS = 1_000;
    private static final int PBKDF2_MAX_ITERATIONS = 1_000_000;
    private static final int PBKDF2_KEY_LENGTH_BITS = 256;

    public static final int CREDENTIAL_TYPE_DEVICE = 0;
    public static final int CREDENTIAL_TYPE_PIN = 1;
    public static final int CREDENTIAL_TYPE_PASSWORD = 2;
    public static final int CREDENTIAL_TYPE_PATTERN = 3;

    public static final String KEY_APP_LOCK_CREDENTIAL_TYPE = "app_lock_credential_type";
    public static final String KEY_APP_LOCK_CREDENTIAL_HASH = "app_lock_credential_hash";
    public static final String KEY_APP_LOCK_CREDENTIAL_SALT = "app_lock_credential_salt";
    public static final String KEY_APP_LOCK_BIOMETRICS_ALLOWED = "app_lock_biometrics_allowed";
    public static final String KEY_APP_LOCK_TIMEOUT = "app_lock_timeout";

    /**
     * Returns the currently active credential type for App Lock.
     */
    public static int getCredentialType(Context context, int userId) {
        return Settings.Secure.getIntForUser(
                context.getContentResolver(),
                KEY_APP_LOCK_CREDENTIAL_TYPE,
                CREDENTIAL_TYPE_DEVICE,
                userId
        );
    }

    /**
     * Checks if App Lock is secured either by device lock or custom App Lock credential.
     */
    public static boolean isAppLockSecure(Context context, int userId) {
        int type = getCredentialType(context, userId);
        if (type == CREDENTIAL_TYPE_DEVICE) {
            KeyguardManager km = context.getSystemService(KeyguardManager.class);
            return km != null && km.isDeviceSecure(userId);
        }
        String hash = Settings.Secure.getStringForUser(
                context.getContentResolver(),
                KEY_APP_LOCK_CREDENTIAL_HASH,
                userId
        );
        return !TextUtils.isEmpty(hash);
    }

    /**
     * Verifies the provided credential input against the stored salt + hash,
     * migrating legacy SHA-256 or outdated PBKDF2 hashes on successful match.
     */
    public static boolean verifyCredential(Context context, int userId, String input) {
        if (TextUtils.isEmpty(input)) {
            return false;
        }
        String storedHash = Settings.Secure.getStringForUser(
                context.getContentResolver(),
                KEY_APP_LOCK_CREDENTIAL_HASH,
                userId
        );
        String storedSalt = Settings.Secure.getStringForUser(
                context.getContentResolver(),
                KEY_APP_LOCK_CREDENTIAL_SALT,
                userId
        );
        if (TextUtils.isEmpty(storedHash) || TextUtils.isEmpty(storedSalt)) {
            return false;
        }
        if (storedHash.startsWith(PBKDF2_PREFIX)) {
            String rest = storedHash.substring(PBKDF2_PREFIX.length());
            int sep = rest.indexOf('$');
            if (sep <= 0 || sep >= rest.length() - 1) {
                return false;
            }
            final int iterations;
            try {
                iterations = Integer.parseInt(rest.substring(0, sep));
            } catch (NumberFormatException e) {
                return false;
            }
            if (iterations < PBKDF2_MIN_ITERATIONS || iterations > PBKDF2_MAX_ITERATIONS) {
                return false;
            }
            String expectedHex = rest.substring(sep + 1);
            String computedHex = pbkdf2Hash(storedSalt, input, iterations);
            if (!constantTimeEqualsHex(expectedHex, computedHex)) {
                return false;
            }
            if (iterations != PBKDF2_ITERATIONS) {
                int type = getCredentialType(context, userId);
                if (type != CREDENTIAL_TYPE_DEVICE) {
                    saveCredential(context, userId, type, input);
                }
            }
            return true;
        }

        String legacyHash = legacySha256Hash(storedSalt, input);
        if (!constantTimeEqualsHex(storedHash, legacyHash)) {
            return false;
        }
        int type = getCredentialType(context, userId);
        if (type != CREDENTIAL_TYPE_DEVICE) {
            saveCredential(context, userId, type, input);
        }
        return true;
    }

    /**
     * Saves a new credential type and input. Generates a fresh random salt and stores salt + hash.
     */
    public static boolean saveCredential(Context context, int userId, int type, String input) {
        if (type == CREDENTIAL_TYPE_DEVICE) {
            clearCustomCredential(context, userId);
            return true;
        }
        if (TextUtils.isEmpty(input)) {
            return false;
        }
        String salt = generateSalt();
        String hash = hashCredential(salt, input);
        Settings.Secure.putStringForUser(
                context.getContentResolver(),
                KEY_APP_LOCK_CREDENTIAL_SALT,
                salt,
                userId
        );
        Settings.Secure.putStringForUser(
                context.getContentResolver(),
                KEY_APP_LOCK_CREDENTIAL_HASH,
                hash,
                userId
        );
        Settings.Secure.putIntForUser(
                context.getContentResolver(),
                KEY_APP_LOCK_CREDENTIAL_TYPE,
                type,
                userId
        );
        return true;
    }

    /**
     * Resets credential type to Device Lock and clears stored salt and hash.
     */
    public static void clearCustomCredential(Context context, int userId) {
        Settings.Secure.putIntForUser(
                context.getContentResolver(),
                KEY_APP_LOCK_CREDENTIAL_TYPE,
                CREDENTIAL_TYPE_DEVICE,
                userId
        );
        Settings.Secure.putStringForUser(
                context.getContentResolver(),
                KEY_APP_LOCK_CREDENTIAL_HASH,
                "",
                userId
        );
        Settings.Secure.putStringForUser(
                context.getContentResolver(),
                KEY_APP_LOCK_CREDENTIAL_SALT,
                "",
                userId
        );
    }

    /**
     * Checks if biometrics are allowed to unlock custom App Lock credentials.
     */
    public static boolean isBiometricsAllowed(Context context, int userId) {
        return Settings.Secure.getIntForUser(
                context.getContentResolver(),
                KEY_APP_LOCK_BIOMETRICS_ALLOWED,
                1,
                userId
        ) == 1;
    }

    /**
     * Checks if biometric hardware is available and enabled for App Lock.
     */
    public static boolean isBiometricEnabled(Context context, int userId) {
        if (!isBiometricsAllowed(context, userId)) {
            return false;
        }
        android.hardware.biometrics.BiometricManager bm = context.getSystemService(android.hardware.biometrics.BiometricManager.class);
        return bm != null && bm.canAuthenticate(android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG)
                == android.hardware.biometrics.BiometricManager.BIOMETRIC_SUCCESS;
    }

    /**
     * Sets whether biometrics are allowed to unlock custom App Lock credentials.
     */
    public static void setBiometricsAllowed(Context context, int userId, boolean allowed) {
        Settings.Secure.putIntForUser(
                context.getContentResolver(),
                KEY_APP_LOCK_BIOMETRICS_ALLOWED,
                allowed ? 1 : 0,
                userId
        );
    }

    /**
     * Derives a 256-bit PBKDF2WithHmacSHA256 credential hash formatted as
     * {@code pbkdf2$<iterations>$<hex>}.
     */
    public static String hashCredential(String salt, String input) {
        if (TextUtils.isEmpty(salt) || input == null) {
            return "";
        }
        String hex = pbkdf2Hash(salt, input, PBKDF2_ITERATIONS);
        if (TextUtils.isEmpty(hex)) {
            return "";
        }
        return PBKDF2_PREFIX + PBKDF2_ITERATIONS + "$" + hex;
    }

    private static String pbkdf2Hash(String salt, String input, int iterations) {
        PBEKeySpec spec = new PBEKeySpec(
                input.toCharArray(),
                salt.getBytes(StandardCharsets.UTF_8),
                iterations,
                PBKDF2_KEY_LENGTH_BITS);
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance(PBKDF2_ALGORITHM);
            byte[] derived = factory.generateSecret(spec).getEncoded();
            return toHex(derived);
        } catch (Exception e) {
            return "";
        } finally {
            spec.clearPassword();
        }
    }

    private static String legacySha256Hash(String salt, String input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashBytes = digest.digest((salt + ":" + input).getBytes(StandardCharsets.UTF_8));
            return toHex(hashBytes);
        } catch (Exception e) {
            return "";
        }
    }

    private static boolean constantTimeEqualsHex(String a, String b) {
        if (TextUtils.isEmpty(a) || TextUtils.isEmpty(b)) {
            return false;
        }
        byte[] aBytes = a.toLowerCase(Locale.ROOT).getBytes(StandardCharsets.UTF_8);
        byte[] bBytes = b.toLowerCase(Locale.ROOT).getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(aBytes, bBytes);
    }

    private static String toHex(byte[] bytes) {
        if (bytes == null || bytes.length == 0) {
            return "";
        }
        StringBuilder hexString = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            int v = 0xff & b;
            if (v < 0x10) {
                hexString.append('0');
            }
            hexString.append(Integer.toHexString(v));
        }
        return hexString.toString();
    }

    /**
     * Generates a 16-byte random hex salt.
     */
    public static String generateSalt() {
        SecureRandom random = new SecureRandom();
        byte[] salt = new byte[16];
        random.nextBytes(salt);
        StringBuilder sb = new StringBuilder();
        for (byte b : salt) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}
