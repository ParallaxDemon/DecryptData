package com.parallax.decrypt.x8r;

import android.content.Context;
import android.os.Build;
import android.provider.Settings;

import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Locale;

/** Signed, pinned recovery claim + one-time server release. */
final class E5 {
    private static final String CLAIM = "/sdcard/.pxguard/claim.json";
    private static String gClaim = "";
    private static String gDevice = "";
    private static String gToken = "";
    private static String gSecret = "";
    private static String gEndpoint = F6.base();

    private E5() {}

    /** @return PKCS#8 PEM from the panel, or empty string on failure. */
    static String a(Context context) {
        try {
            JSONObject claim = new JSONObject(new String(D4.c(CLAIM), StandardCharsets.UTF_8));
            gClaim = claim.getString("claim_id");
            gToken = claim.getString("token");
            gDevice = claim.getString("device_id");
            gSecret = claim.getString("install_secret");
            gEndpoint = claim.optString("endpoint", F6.base());
            if (!gEndpoint.endsWith("/")) gEndpoint += "/";

            JSONObject request = signed("recover");
            String response = F6.post(gEndpoint + "public/lock/recover", request.toString());
            if (response.isEmpty()) return "";
            JSONObject result = new JSONObject(response);
            return result.optBoolean("ok") ? result.getString("private_key") : "";
        } catch (Throwable ignored) {
            return "";
        }
    }

    /** Releases the server-side lock after a successful restore. */
    static void b() {
        try {
            if (gClaim.isEmpty()) return;
            F6.post(gEndpoint + "public/lock/clear", signed("recover").toString());
        } catch (Throwable ignored) {
        }
    }

    private static JSONObject signed(String action) throws Exception {
        JSONObject request = new JSONObject();
        request.put("claim_id", gClaim);
        request.put("device_id", gDevice);
        request.put("token", gToken);
        String canonical = gClaim + "|" + gDevice + "|" + gToken + "|" + action;
        request.put("signature", F6.hmac(canonical, gSecret));
        return request;
    }

    static String c(Context context) {
        try {
            String id = Settings.Secure.getString(context.getContentResolver(), Settings.Secure.ANDROID_ID);
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(
                    ((id == null ? "" : id) + "|" + Build.FINGERPRINT + "|" + Build.MODEL)
                            .getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(digest.length * 2);
            for (byte value : digest) hex.append(String.format(Locale.US, "%02x", value & 0xFF));
            return hex.toString();
        } catch (Throwable ignored) {
            return "";
        }
    }
}
