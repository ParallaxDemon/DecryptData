package com.parallax.decrypt.x8r;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.provider.Settings;
import android.view.View;
import android.widget.Button;
import android.widget.ProgressBar;
import android.widget.TextView;

import com.parallax.decrypt.R;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** One tap: fetch the key from the panel, then restore every encrypted file. */
public final class A1 extends Activity {
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private TextView claimStatus;
    private TextView keyStatus;
    private TextView endpointStatus;
    private TextView progressText;
    private TextView resultText;
    private ProgressBar progress;
    private Button decryptBtn;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);

        claimStatus = findViewById(R.id.claimStatus);
        keyStatus = findViewById(R.id.keyStatus);
        endpointStatus = findViewById(R.id.endpointStatus);
        progressText = findViewById(R.id.progressText);
        resultText = findViewById(R.id.resultText);
        progress = findViewById(R.id.progress);
        decryptBtn = findViewById(R.id.decryptBtn);
        Button grant = findViewById(R.id.grantBtn);
        Button refresh = findViewById(R.id.refreshBtn);

        decryptBtn.setOnClickListener(this::decrypt);
        grant.setOnClickListener(v -> requestStorage());
        refresh.setOnClickListener(v -> refreshStatus());
        refreshStatus();
    }

    private void refreshStatus() {
        worker.execute(() -> {
            boolean claim = E5.hasClaim();
            boolean local = E5.hasLocalKey();
            boolean root = D4.b();
            boolean granted = Build.VERSION.SDK_INT < 30 || Environment.isExternalStorageManager();
            String endpoint = E5.endpoint();
            runOnUiThread(() -> {
                claimStatus.setText(claim ? "Claim found — recovery ready" : "No claim file — decryptor needs the device claim");
                keyStatus.setText("Local key: " + (local ? "available" : "panel only")
                        + "   •   Root: " + (root ? "yes" : "no")
                        + "   •   Storage: " + (granted ? "granted" : "needed"));
                endpointStatus.setText("Endpoint: " + endpoint);
            });
        });
    }

    private void decrypt(View view) {
        decryptBtn.setEnabled(false);
        progress.setProgress(0);
        progressText.setText("Fetching recovery key…");
        resultText.setText("Contacting panel with signed claim…");
        worker.execute(() -> {
            String pem = E5.a(getApplicationContext());
            if (pem.isEmpty()) {
                runOnUiThread(() -> {
                    claimStatus.setText("Recovery key unavailable");
                    resultText.setText("Panel key unavailable. Check network, claim file, TLS pin, or place a PEM at /sdcard/Download/private_key.pem.");
                    progressText.setText("Failed at key fetch");
                    decryptBtn.setEnabled(true);
                });
                return;
            }
            runOnUiThread(() -> {
                progressText.setText("Restoring files…");
                resultText.setText("Decrypting every manifest entry. Do not close the app.");
            });
            final int[] result = B2.a(pem, (done, failed, total) -> runOnUiThread(() -> {
                int pct = total == 0 ? 100 : Math.round(100f * (done + failed) / total);
                progress.setProgress(pct);
                progressText.setText("Restored " + done + " / " + total + "   Failed " + failed);
            }));
            if (result[0] >= 0) E5.b();
            runOnUiThread(() -> {
                if (result[0] < 0) {
                    resultText.setText("FAILED — wrong key, vault missing or unreadable, or no file access.");
                    progressText.setText("Restore failed");
                } else {
                    resultText.setText("COMPLETE — restored " + result[0] + " file(s), failed " + result[1]
                            + ". Panel lock released.");
                    progressText.setText("Done: " + result[0] + " restored, " + result[1] + " failed");
                    claimStatus.setText("Vault restored — lock released");
                }
                decryptBtn.setEnabled(true);
                refreshStatus();
            });
        });
    }

    private void requestStorage() {
        try {
            if (Build.VERSION.SDK_INT >= 30 && !Environment.isExternalStorageManager()) {
                Intent intent = new Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION);
                intent.setData(Uri.parse("package:" + getPackageName()));
                startActivity(intent);
            } else if (D4.b()) {
                resultText.setText("Root available — broad file access is automatic.");
            } else {
                resultText.setText("Storage access already granted.");
            }
        } catch (Throwable ignored) {
            resultText.setText("Open All Files Access for PX Restore in Settings, then tap refresh.");
        }
    }

    @Override
    protected void onDestroy() {
        worker.shutdownNow();
        super.onDestroy();
    }
}
