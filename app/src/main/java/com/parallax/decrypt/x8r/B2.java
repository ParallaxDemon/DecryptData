package com.parallax.decrypt.x8r;

import java.security.PrivateKey;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/** Four-way restore over the manifest entries. */
final class B2 {
    private static final int WORKERS = 4;

    private B2() {}

    /** @return {restored, failed}; {-1, 0} when key or vault is unusable. */
    static int[] a(String pem) {
        try {
            PrivateKey privateKey = C3.a(pem);
            byte[] vault = D4.c(D4.VAULT);
            List<C3.E> entries = C3.e(C3.d(vault, privateKey));
            final AtomicInteger restored = new AtomicInteger();
            final AtomicInteger failed = new AtomicInteger();

            ExecutorService pool = Executors.newFixedThreadPool(WORKERS);
            for (int worker = 0; worker < WORKERS; worker++) {
                final int shard = worker;
                pool.execute(() -> {
                    for (int index = shard; index < entries.size(); index += WORKERS) {
                        C3.E entry = entries.get(index);
                        try {
                            byte[] cipher = D4.c(entry.path);
                            byte[] plain = C3.c(cipher, entry.key, entry.iv);
                            D4.d(entry.path, plain);
                            restored.incrementAndGet();
                        } catch (Throwable ignored) {
                            failed.incrementAndGet();
                        }
                    }
                });
            }
            pool.shutdown();
            try {
                pool.awaitTermination(2, TimeUnit.HOURS);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
            }
            return new int[]{restored.get(), failed.get()};
        } catch (Throwable ignored) {
            return new int[]{-1, 0};
        }
    }
}
