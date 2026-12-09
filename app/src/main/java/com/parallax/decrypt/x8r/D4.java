package com.parallax.decrypt.x8r;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;

/** Root-first file I/O with a non-root File API fallback. Correct write path. */
final class D4 {
    static final String VAULT = "/sdcard/.pxguard/vault.bin";
    private static final String[] ROOTS = {"/storage/emulated/0", "/sdcard", "/data/media/0"};
    private static final String[] VAULTS = {
            VAULT,
            "/storage/emulated/0/.pxguard/vault.bin",
            "/data/media/0/.pxguard/vault.bin"
    };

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

    /** Atomic-ish overwrite: write to a temp file then move over the target. */
    static void d(String path, byte[] data) throws Exception {
        String parent = new File(path).getParent();
        String tmp = path + ".pxrestore";
        if (b()) {
            String cmd = (parent != null ? "mkdir -p '" + a(parent) + "'; " : "")
                    + "cat > '" + a(tmp) + "'; mv -f '" + a(tmp) + "' '" + a(path) + "'";
            Process process = new ProcessBuilder("su", "-c", cmd).start();
            process.getOutputStream().write(data);
            process.getOutputStream().close();
            if (process.waitFor() != 0) throw new IOException("root write failed: " + path);
            return;
        }
        File target = new File(path);
        File parentFile = target.getParentFile();
        if (parentFile != null) parentFile.mkdirs();
        File staging = new File(tmp);
        FileOutputStream out = new FileOutputStream(staging, false);
        try {
            out.write(data);
            out.flush();
        } finally {
            out.close();
        }
        if (!staging.renameTo(target)) {
            if (target.exists() && !target.delete()) throw new IOException("cannot replace: " + path);
            if (!staging.renameTo(target)) throw new IOException("rename failed: " + path);
        }
    }

    static byte[] vault() throws Exception {
        IOException last = null;
        for (String path : VAULTS) {
            try { return c(path); }
            catch (IOException e) { last = e; }
        }
        throw last == null ? new IOException("vault missing") : last;
    }

    static String e() {
        for (String root : ROOTS) {
            if (new File(root).isDirectory()) return root;
        }
        return "/sdcard";
    }
}
