package dev.aide.nativegen;

import java.lang.ref.SoftReference;
import java.util.Iterator;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.StampedLock;

public class JniOptimizerCache {
    private static final int HOT_THRESHOLD = 100;
    private static final StampedLock EVICTION_LOCK = new StampedLock();
    private static final ThreadLocal<byte[]> BYTE_SCRATCH_BUFFER = ThreadLocal.withInitial(() -> new byte[4096]);
    private static final ThreadLocal<long[]> LONG_SCRATCH_BUFFER = ThreadLocal.withInitial(() -> new long[128]);
    private static final ConcurrentHashMap<Long, SoftReference<Object>> SIGNATURE_CACHE = new ConcurrentHashMap<>();
    private static final int MAX_CACHE_SIZE = 10000;
    private static final ConcurrentHashMap<Integer, AtomicInteger> CALL_SITE_HIT_COUNTS = new ConcurrentHashMap<>();
    private static final ThreadLocal<int[]> INT_SCRATCH_BUFFER = ThreadLocal.withInitial(() -> new int[256]);

    public static boolean countCacheHitAndTestThreshold(int count) {
        AtomicInteger counter = CALL_SITE_HIT_COUNTS.computeIfAbsent(count, integer -> new AtomicInteger(0));
        int countAlt = counter.incrementAndGet();
        return countAlt == 100;
    }

    public static void putCachedReference(int count, Object obj, Object... args) {
        if (obj != null) {
            long seed = computeCacheKey(count, args);
            if (SIGNATURE_CACHE.size() >= 10000) {
                evictStaleCacheEntries();
            }

            SIGNATURE_CACHE.put(seed, new SoftReference<>(obj));
        }
    }

    public static Object lookupActiveCacheEntry(int count, Object... args) {
        long seed = computeCacheKey(count, args);
        SoftReference softReference = SIGNATURE_CACHE.get(seed);
        if (softReference != null) {
            Object obj = softReference.get();
            if (obj != null) {
                return obj;
            }

            SIGNATURE_CACHE.remove(seed);
        }

        return null;
    }

    public static boolean cacheHitThresholdReached(int count) {
        AtomicInteger counter = CALL_SITE_HIT_COUNTS.get(count);
        return counter != null && counter.get() >= 100;
    }

    /**
     * Reconstructed from {@code aide.ILi.I0i.i10II(I[Ljava/lang/Object;)J}:
     * computes {@code h = var0 * 31L + var1.length}, then folds {@code System.identityHashCode(o)}
     * (or {@code 0} if null) via {@code h = h * 31L + id}.
     */
    private static long computeCacheKey(int count, Object... args) {
        long h = count * 31L + args.length;
        for (Object o : args) {
            h = h * 31L + (o != null ? System.identityHashCode(o) : 0);
        }
        return h;
    }

    public static JniOptimizerCache.CacheStatsSnapshot snapshotCacheStatistics() {
        return new JniOptimizerCache.CacheStatsSnapshot(SIGNATURE_CACHE.size(), CALL_SITE_HIT_COUNTS.size(), countHotEntries());
    }

    /**
     * Reconstructed from {@code aide.ILi.I0i.oi0i0(I)[J}: returns thread-local {@code long[]} buffer
     * of at least {@code var0} elements, growing to {@code Math.max(var0, buf.length * 2)} when needed.
     */
    public static long[] computeBorrowLongBuffer(int count) {
        long[] buf = LONG_SCRATCH_BUFFER.get();
        if (buf.length < count) {
            buf = new long[Math.max(count, buf.length * 2)];
            LONG_SCRATCH_BUFFER.set(buf);
        }
        return buf;
    }

    private static void evictStaleCacheEntries() {
        long seed = EVICTION_LOCK.tryWriteLock();
        if (seed != 0L) {
            try {
                short shortCount = 1000;
                int intCount = 0;

                for (Iterator idx = SIGNATURE_CACHE.entrySet().iterator(); idx.hasNext() && intCount < shortCount; intCount++) {
                    idx.next();
                    idx.remove();
                }
            } finally {
                EVICTION_LOCK.unlockWrite(seed);
            }
        }
    }

    public static void clearSignatureCache() {
        SIGNATURE_CACHE.clear();
    }

    private static int countHotEntries() {
        int intCount = 0;

        for (AtomicInteger atomicInteger : CALL_SITE_HIT_COUNTS.values()) {
            if (atomicInteger.get() >= 100) {
                intCount++;
            }
        }

        return intCount;
    }

    /**
     * Reconstructed from {@code aide.ILi.I0i.LiL1Lo(I)[I}: returns thread-local {@code int[]} buffer
     * of at least {@code var0} elements, growing to {@code Math.max(var0, buf.length * 2)} when needed.
     */
    public static int[] computeBorrowIntBuffer(int count) {
        int[] buf = INT_SCRATCH_BUFFER.get();
        if (buf.length < count) {
            buf = new int[Math.max(count, buf.length * 2)];
            INT_SCRATCH_BUFFER.set(buf);
        }
        return buf;
    }

    /**
     * Reconstructed from {@code aide.ILi.I0i.Li1i11(I)[B}: returns thread-local {@code byte[]} buffer
     * of at least {@code var0} elements, growing to {@code Math.max(var0, buf.length * 2)} when needed.
     */
    public static byte[] computeBorrowByteBuffer(int count) {
        byte[] buf = BYTE_SCRATCH_BUFFER.get();
        if (buf.length < count) {
            buf = new byte[Math.max(count, buf.length * 2)];
            BYTE_SCRATCH_BUFFER.set(buf);
        }
        return buf;
    }

    public static void clearCallSiteCounts() {
        CALL_SITE_HIT_COUNTS.clear();
    }

    public static class CacheStatsSnapshot {
        public final int trackedCount;
        public final int cachedCount;
        public final int hotCount;

        public CacheStatsSnapshot(int count, int countAlt, int count2) {
            this.cachedCount = count;
            this.trackedCount = countAlt;
            this.hotCount = count2;
        }

        @Override
        public String toString() {
            // 原版 toString 为 native；ToStringProbe 实测标签→字段：
            // cached <- oi1I, tracked <- Io01, hot <- i0I
            return "JNIOptimizer[cached=" + this.cachedCount + ", tracked=" + this.trackedCount
                    + ", hot=" + this.hotCount + "]";
        }

    }

}
