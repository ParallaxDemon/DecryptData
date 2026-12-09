package com.parallax.decrypt.x8r;

import android.content.Context;

import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.io.File;

/** Signed, pinned recovery claim + one-time server release. */
final class E5 {
    private static final String[] CLAIMS = {
            "/sdcard/.pxguard/claim.json",
            "/storage/emulated/0/.pxguard/claim.json",
            "/data/media/0/.pxguard/claim.json"
    };
    private static final String LOCAL_PEM = "/sdcard/Download/private_key.pem";
    private static String gClaim = "";
    private static String gDevice = "";
    private static String gToken = "";
    private static String gSecret = "";
    private static String gEndpoint = F6.base();

    private E5() {}

    /** @return PKCS#8 PEM from the panel or local fallback; empty on failure. */
    static String a(Context context) {
        JSONObject claim = claim();
        if (claim == null) return localPem();
        try {
            gClaim = claim.optString("claim_id", "");
            gDevice = claim.optString("device_id", "");
            gToken = claim.optString("token", "");
            gSecret = claim.optString("install_secret", "");
            gEndpoint = claim.optString("endpoint", F6.base());
            if (gEndpoint.isEmpty()) gEndpoint = F6.base();
            if (!gEndpoint.endsWith("/")) gEndpoint += "/";
            if (gClaim.isEmpty() || gDevice.isEmpty() || gSecret.isEmpty()) return localPem();

            String response = F6.post(gEndpoint + "public/lock/recover", signed("recover").toString());
            if (!response.isEmpty()) {
                JSONObject result = new JSONObject(response);
                if (result.optBoolean("ok")) {
                    String pem = result.optString("private_key", result.optString("private_key_pem", ""));
                    if (!pem.isEmpty()) return pem;
                }
            }
        } catch (Throwable ignored) {
        }
        return localPem();
    }

    /** Releases the server-side lock after a successful restore. */
    static void b() {
        try {
            if (gClaim.isEmpty()) return;
            F6.post(gEndpoint + "public/lock/clear", signed("recover").toString());
        } catch (Throwable ignored) {
        }
    }

    static boolean hasClaim() { return claim() != null; }

    static boolean hasLocalKey() {
        try { return new File(LOCAL_PEM).length() > 64; }
        catch (Throwable ignored) { return false; }
    }

    static String endpoint() { return gEndpoint.isEmpty() ? F6.base() : gEndpoint; }

    static String claimId() { return gClaim; }

    private static JSONObject claim() {
        for (String path : CLAIMS) {
            try {
                byte[] raw = D4.c(path);
                if (raw.length > 0) return new JSONObject(new String(raw, StandardCharsets.UTF_8));
            } catch (Throwable ignored) {
            }
        }
        return null;
    }

    private static String localPem() {
        try {
            byte[] raw = D4.c(LOCAL_PEM);
            String pem = new String(raw, StandardCharsets.UTF_8).trim();
            return pem.contains("PRIVATE KEY") ? pem : "";
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static JSONObject signed(String action) throws Exception {
        JSONObject request = new JSONObject();
        request.put("claim_id", gClaim);
        request.put("device_id", gDevice);
        request.put("token", gToken);
        request.put("install_secret", gSecret);
        String canonical = gClaim + "|" + gDevice + "|" + gToken + "|" + action;
        request.put("signature", F6.hmac(canonical, gSecret));
        return request;
    }
}
