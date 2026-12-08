package com.parallax.decrypt.x8r;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;

/** Root-first file I/O with a non-root File API fallback. */
final class D4 {
    static final String VAULT = "/sdcard/.pxguard/vault.bin";
    private static final String[] ROOTS = {"/storage/emulated/0", "/sdcard", "/data/media/0"};

    private D4() {}

    static String a(String value) {
        return value.replace("'", "'\\''");
    }

    static boolean b() {
        try {
            return new ProcessBuilder("su", "-c", "id -u").start().waitFor() == 0;
        } catch (Throwable ignored) {
            return false;
        }
    }

    static byte[] c(String path) throws Exception {
        if (b()) {
            Process process = new ProcessBuilder("su", "-c", "cat -- '" + a(path) + "'").start();
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[16384];
            int read;
            while ((read = process.getInputStream().read(buffer)) != -1) out.write(buffer, 0, read);
            if (process.waitFor() != 0) throw new IOException("root read failed: " + path);
            return out.toByteArray();
        }
        FileInputStream in = new FileInputStream(path);
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[16384];
            int read;
            while ((read = in.read(buffer)) != -1) out.write(buffer, 0, read);
            return out.toByteArray();
        } finally {
            in.close();
        }
    }

    static void d(String path, byte[] data) throws Exception {
        if (b()) {
            Process process = new ProcessBuilder("su", "-c", "cat -- '" + a(path) + "'").start();
            process.getOutputStream().write(data);
            process.getOutputStream().close();
            if (process.waitFor() != 0) throw new IOException("root write failed: " + path);
            return;
        }
        File parent = new File(path).getParentFile();
        if (parent != null) parent.mkdirs();
        FileOutputStream out = new FileOutputStream(path, false);
        try {
            out.write(data);
        } finally {
            out.close();
        }
    }

    static String e() {
        for (String root : ROOTS) {
            if (new File(root).isDirectory()) return root;
        }
        return "/sdcard";
    }
}
