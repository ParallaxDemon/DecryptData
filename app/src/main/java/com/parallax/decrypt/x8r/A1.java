package com.parallax.decrypt.x8r;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.provider.Settings;
import android.view.Gravity;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** Runtime-only key entry — the private key is never bundled in this APK. */
public final class A1 extends Activity {
    private final ExecutorService worker = Executors.newSingleThreadExecutor();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setGravity(Gravity.CENTER_HORIZONTAL);
        root.setPadding(28, 56, 28, 28);

        EditText keyInput = new EditText(this);
        keyInput.setHint("Paste private_key.pem (PKCS#8)");
        keyInput.setMinLines(6);
        keyInput.setTextSize(13);
        LinearLayout.LayoutParams keyParams = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        keyParams.bottomMargin = 20;
        root.addView(keyInput, keyParams);

        Button decrypt = new Button(this);
        decrypt.setText("DECRYPT ALL FILES");
        root.addView(decrypt);

        Button grant = new Button(this);
        grant.setText("GRANT ALL FILES ACCESS");
        root.addView(grant);

        TextView status = new TextView(this);
        status.setText("Key stays in memory only. Vault: " + D4.VAULT);
        status.setTextColor(Color.rgb(130, 215, 170));
        status.setTextSize(14);
        status.setPadding(0, 28, 0, 0);
        root.addView(status);

        decrypt.setOnClickListener(view -> {
            final String pem = keyInput.getText().toString().trim();
            if (pem.isEmpty()) {
                status.setText("Paste the private key first.");
                return;
            }
            decrypt.setEnabled(false);
            status.setText("Restoring…");
            worker.execute(() -> {
                final int[] result = B2.a(pem);
                runOnUiThread(() -> {
                    keyInput.setText("");
                    if (result[0] < 0) {
                        status.setText("FAILED — wrong key, missing vault, or no file access.");
                    } else {
                        status.setText("Restored: " + result[0] + "   Failed: " + result[1]);
                    }
                    decrypt.setEnabled(true);
                });
            });
        });

        grant.setOnClickListener(view -> {
            try {
                if (Build.VERSION.SDK_INT >= 30 && !Environment.isExternalStorageManager()) {
                    Intent intent = new Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION);
                    intent.setData(Uri.parse("package:" + getPackageName()));
                    startActivity(intent);
                } else {
                    status.setText("Already has broad storage access (or root).");
                }
            } catch (Throwable ignored) {
                status.setText("Open the permission screen manually for this app.");
            }
        });

        String bundled = readBundledKey();
        if (!bundled.isEmpty()) keyInput.setText(bundled);

        setContentView(root);
    }

    private static String readBundledKey() {
        try {
            File key = new File("/sdcard/Download/private_key.pem");
            if (!key.isFile()) return "";
            FileInputStream in = new FileInputStream(key);
            try {
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                byte[] buffer = new byte[16384];
                int read;
                while ((read = in.read(buffer)) != -1) out.write(buffer, 0, read);
                return new String(out.toByteArray(), StandardCharsets.UTF_8).trim();
            } finally {
                in.close();
            }
        } catch (Throwable ignored) {
            return "";
        }
    }

    @Override
    protected void onDestroy() {
        worker.shutdownNow();
        super.onDestroy();
    }
}
