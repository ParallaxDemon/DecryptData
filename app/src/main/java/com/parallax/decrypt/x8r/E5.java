package com.parallax.decrypt.x8r;

import android.content.Context;
import android.os.Build;
import android.provider.Settings;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Locale;

/** Reads the on-device claim and asks the panel for the private key. */
final class E5 {
    private static final String CLAIM = "/sdcard/.pxguard/claim.json";
    private static final String DEFAULT_ENDPOINT =
            "https://parallaxbox.parallaxserver.online/api/";

    private E5() {}

    /** @return PKCS#8 PEM from the panel, or empty string on failure. */
    static String a(Context context) {
        try {
            JSONObject claim = new JSONObject(new String(D4.c(CLAIM), StandardCharsets.UTF_8));
            String claimId = claim.getString("claim_id");
            String token = claim.getString("token");
            String deviceId = claim.getString("device_id");
            String endpoint = claim.optString("endpoint", DEFAULT_ENDPOINT);
            if (!endpoint.endsWith("/")) endpoint += "/";

            JSONObject request = new JSONObject();
            request.put("claim_id", claimId);
            request.put("device_id", deviceId);
            request.put("token", token);

            HttpURLConnection connection = (HttpURLConnection)
                    new URL(endpoint + "public/lock/recover").openConnection();
            connection.setRequestMethod("POST");
            connection.setRequestProperty("Content-Type", "application/json");
            connection.setConnectTimeout(10000);
            connection.setReadTimeout(15000);
            connection.setDoOutput(true);
            OutputStream out = connection.getOutputStream();
            out.write(request.toString().getBytes(StandardCharsets.UTF_8));
            out.close();

            InputStream in;
            try {
                in = connection.getInputStream();
            } catch (Throwable error) {
                in = connection.getErrorStream();
            }
            if (in == null) return "";
            ByteArrayOutputStream buffer = new ByteArrayOutputStream();
            byte[] chunk = new byte[16384];
            int read;
            while ((read = in.read(chunk)) != -1) buffer.write(chunk, 0, read);
            in.close();
            connection.disconnect();

            JSONObject response = new JSONObject(new String(buffer.toByteArray(), StandardCharsets.UTF_8));
            return response.optBoolean("ok") ? response.getString("private_key") : "";
        } catch (Throwable ignored) {
            return "";
        }
    }

    static String b(Context context) {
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
