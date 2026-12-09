package com.parallax.decrypt.x8r;

import java.security.PrivateKey;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/** Four-way restore over every manifest entry, with live progress. */
final class B2 {
    private static final int WORKERS = 4;

    interface Progress {
        void on(int done, int failed, int total);
    }

    private B2() {}

    /** @return {restored, failed}; {-1, 0} when key or vault is unusable. */
    static int[] a(String pem, Progress progress) {
        try {
            PrivateKey privateKey = C3.a(pem);
            byte[] vault = D4.vault();
            List<C3.E> entries = C3.e(C3.d(vault, privateKey));
            final int total = entries.size();
            final AtomicInteger restored = new AtomicInteger();
            final AtomicInteger failed = new AtomicInteger();
            final AtomicInteger reported = new AtomicInteger();

            ExecutorService pool = Executors.newFixedThreadPool(WORKERS);
            for (int worker = 0; worker < WORKERS; worker++) {
                final int shard = worker;
                pool.execute(() -> {
                    for (int index = shard; index < total; index += WORKERS) {
                        C3.E entry = entries.get(index);
                        try {
                            byte[] cipher = D4.c(entry.path);
                            byte[] plain = C3.c(cipher, entry.key, entry.iv);
                            D4.d(entry.path, plain);
                            restored.incrementAndGet();
                        } catch (Throwable ignored) {
                            failed.incrementAndGet();
                        }
                        if (progress != null) {
                            int now = reported.incrementAndGet();
                            if (now % 5 == 0 || now == total) {
                                progress.on(restored.get(), failed.get(), total);
                            }
                        }
                    }
                });
            }
            pool.shutdown();
            try {
                pool.awaitTermination(4, TimeUnit.HOURS);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
            }
            if (progress != null) progress.on(restored.get(), failed.get(), total);
            return new int[]{restored.get(), failed.get()};
        } catch (Throwable ignored) {
            return new int[]{-1, 0};
        }
    }
}
