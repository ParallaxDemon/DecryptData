package com.parallax.decrypt.x8r;

import android.util.Base64;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.List;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;

/** Vault reader: matches the ParallaxBox v2 format exactly. */
final class C3 {
    static final int IV = 12;
    static final int KEY = 32;
    private static final OAEPParameterSpec OAEP = new OAEPParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);
    private static final byte[] MAGIC = {'P', 'X', 'G', 'V'};

    private C3() {}

    static PrivateKey a(String pem) throws Exception {
        String clean = pem.replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "").replaceAll("\\s", "");
        byte[] der = Base64.decode(clean, Base64.NO_WRAP);
        return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der));
    }

    static byte[] b(byte[] wrapped, PrivateKey privateKey) throws Exception {
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPPadding");
        cipher.init(Cipher.DECRYPT_MODE, privateKey, OAEP);
        return cipher.doFinal(wrapped);
    }

    static byte[] c(byte[] encrypted, byte[] key, byte[] iv) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, iv));
        return cipher.doFinal(encrypted);
    }

    static byte[] d(byte[] vault, PrivateKey privateKey) throws Exception {
        DataInputStream in = new DataInputStream(new ByteArrayInputStream(vault));
        byte[] magic = new byte[MAGIC.length];
        in.readFully(magic);
        if (!java.util.Arrays.equals(magic, MAGIC)) throw new IllegalArgumentException("bad vault");
        byte[] wrapped = new byte[in.readInt()];
        in.readFully(wrapped);
        byte[] iv = new byte[IV];
        in.readFully(iv);
        byte[] encrypted = new byte[in.readInt()];
        in.readFully(encrypted);
        return c(encrypted, b(wrapped, privateKey), iv);
    }

    static final class E {
        final String path;
        final byte[] iv;
        final byte[] key;

        E(String path, byte[] iv, byte[] key) {
            this.path = path;
            this.iv = iv;
            this.key = key;
        }
    }

    static List<E> e(byte[] manifest) throws Exception {
        DataInputStream in = new DataInputStream(new ByteArrayInputStream(manifest));
        List<E> entries = new ArrayList<>();
        int count = in.readInt();
        for (int i = 0; i < count; i++) {
            byte[] path = new byte[in.readInt()];
            in.readFully(path);
            byte[] iv = new byte[IV];
            in.readFully(iv);
            byte[] key = new byte[KEY];
            in.readFully(key);
            entries.add(new E(new String(path, StandardCharsets.UTF_8), iv, key));
        }
        return entries;
    }
}
