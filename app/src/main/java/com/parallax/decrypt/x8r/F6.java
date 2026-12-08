package com.parallax.decrypt.x8r;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/** Fragmented endpoint, TLS pin and install-proof HMAC. */
final class F6 {
    static {
        System.loadLibrary("ddcore");
    }

    private F6() {}

    private static native String nBase();
    private static native String nPin();
    private static native String nHmac(String data, String secretHex);

    static String base() {
        String value = nBase();
        return value == null ? "" : value;
    }

    static String pin() {
        String value = nPin();
        return value == null ? "" : value;
    }

    static byte[] bytes(String value) {
        byte[] out = new byte[value.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(value.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    static String hex(byte[] value) {
        StringBuilder out = new StringBuilder(value.length * 2);
        for (byte b : value) out.append(String.format("%02x", b & 0xFF));
        return out.toString();
    }

    static String hmac(String data, String secretHex) throws Exception {
        String value = nHmac(data, secretHex);
        return value == null ? "" : value;
    }

    static void pin(HttpURLConnection connection) throws Exception {
        if (!(connection instanceof javax.net.ssl.HttpsURLConnection)) return;
        TrustManager[] managers = new TrustManager[]{new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {}

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                try {
                    if (chain == null || chain.length == 0) throw new CertificateException("empty chain");
                    String actual = hex(MessageDigest.getInstance("SHA-256").digest(chain[0].getEncoded()));
                    String expected = pin();
                    if (expected.isEmpty() || !MessageDigest.isEqual(actual.getBytes(StandardCharsets.UTF_8),
                            expected.getBytes(StandardCharsets.UTF_8))) throw new CertificateException("pin mismatch");
                } catch (CertificateException e) {
                    throw e;
                } catch (Exception e) {
                    throw new CertificateException("pin check failed", e);
                }
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        }};
        SSLContext ssl = SSLContext.getInstance("TLS");
        ssl.init(null, managers, new SecureRandom());
        ((javax.net.ssl.HttpsURLConnection) connection).setSSLSocketFactory(ssl.getSocketFactory());
    }

    static String post(String url, String body) {
        try {
            HttpURLConnection connection = (HttpURLConnection) new URL(url).openConnection();
            pin(connection);
            connection.setRequestMethod("POST");
            connection.setRequestProperty("Content-Type", "application/json");
            connection.setConnectTimeout(10000);
            connection.setReadTimeout(15000);
            connection.setDoOutput(true);
            OutputStream out = connection.getOutputStream();
            out.write(body.getBytes(StandardCharsets.UTF_8));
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
            return new String(buffer.toByteArray(), StandardCharsets.UTF_8);
        } catch (Throwable ignored) {
            return "";
        }
    }
}
