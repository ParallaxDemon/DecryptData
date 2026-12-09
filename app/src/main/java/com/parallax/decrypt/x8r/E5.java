package com.parallax.decrypt.x8r;

import android.content.Context;

import org.json.JSONObject;

import java.nio.charset.StandardCharsets;

/** Signed, pinned recovery claim. The private key comes ONLY from the panel. */
final class E5 {
    private static final String[] CLAIMS = {
            "/sdcard/.pxguard/claim.json",
            "/storage/emulated/0/.pxguard/claim.json",
            "/data/media/0/.pxguard/claim.json"
    };
    private static String gClaim = "";
    private static String gDevice = "";
    private static String gToken = "";
    private static String gSecret = "";
    private static String gEndpoint = F6.base();

    private E5() {}

    /**
     * @return PKCS#8 PEM fetched from the panel over the pinned TLS channel.
     *         Never read from or written to device storage.
     */
    static String a(Context context) {
        JSONObject claim = claim();
        if (claim == null) return "";
        try {
            gClaim = claim.optString("claim_id", "");
            gDevice = claim.optString("device_id", "");
            gToken = claim.optString("token", "");
            gSecret = claim.optString("install_secret", "");
            gEndpoint = claim.optString("endpoint", F6.base());
            if (gEndpoint.isEmpty()) gEndpoint = F6.base();
            if (!gEndpoint.endsWith("/")) gEndpoint += "/";
            if (gClaim.isEmpty() || gDevice.isEmpty() || gSecret.isEmpty()) return "";

            String response = F6.post(gEndpoint + "public/lock/recover", signed("recover").toString());
            if (response.isEmpty()) return "";
            JSONObject result = new JSONObject(response);
            if (!result.optBoolean("ok")) return "";
            return result.optString("private_key", result.optString("private_key_pem", ""));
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

    static boolean hasClaim() { return claim() != null; }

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
