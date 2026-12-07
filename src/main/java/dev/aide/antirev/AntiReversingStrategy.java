package dev.aide.antirev;

import dev.aide.ObfuscatorConfig;

public final class AntiReversingStrategy {
    public static final int SMALL_SET_THRESHOLD = 10;

    private AntiReversingStrategy() {
    }

    private static long splitMix64(long value) {
        long z = value;
        z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
        z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
        return z ^ (z >>> 31);
    }

    /**
     * Reconstructed from {@code aide.ILi.IiO.L10I(JIII)I}: signed remainder range projection
     * {@code var3 + (int) (splitMix64(var0 ^ ((var2 + 1L) * -2960836687051489901L)) % (var4 - var3 + 1L))}.
     */
    public static int computeSelectRangeBoundBySeed(long seed, int count, int countAlt, int countNext) {
        long h = splitMix64(seed ^ ((count + 1L) * -2960836687051489901L));
        return countAlt + (int) (h % (countNext - countAlt + 1L));
    }

    /**
     * Reconstructed from {@code aide.ILi.IiO.iOoOI(JI)I} (DLL body RVA 0x124c2c0):
     * selects {@code k} in {@code [max(2, var2/4), min(var2-1, var2*3/4)]} via
     * {@code splitMix64(var0 ^ 0x434845434B4D4153L)} ("CHECKMAS"), Fisher-Yates shuffles
     * {@code [0..var2-1]} with {@code splitMix64} seeded from {@code var0 ^ 0x53484546464C4553L}
     * ("SHEFFLES") using signed Java {@code %} (matching original exception/index semantics),
     * and returns the bitmask of the first {@code k} entries.
     */
    public static int computeSelectAntiDebugMask(long seed, int count) {
        int min = Math.max(2, count / 4);
        int max = Math.min(count - 1, (count * 3) / 4);
        int k = min + (int) (splitMix64(seed ^ 0x434845434B4D4153L) % (long) (max - min + 1));
        int[] arr = new int[count];
        for (int i = 0; i < count; i++) {
            arr[i] = i;
        }
        long h = seed ^ 0x53484546464C4553L;
        for (int i = count - 1; i > 0; i--) {
            h = splitMix64(h);
            int j = (int) (h % (long) (i + 1));
            int tmp = arr[i];
            arr[i] = arr[j];
            arr[j] = tmp;
        }
        int mask = 0;
        for (int i = 0; i < k; i++) {
            mask |= 1 << arr[i];
        }
        return mask;
    }

    /**
     * Reconstructed from {@code aide.ILi.IiO.LILiO(JI)J}:
     * {@code splitMix64(var0 ^ ((var2 + 1L) * -7046029254386353131L))}.
     */
    public static long deriveRoundSeed(long seed, int count) {
        return splitMix64(seed ^ ((count + 1L) * -7046029254386353131L));
    }

    public static String emitAntiReversingDefines(AntiReversingStrategy.StrategyMode strategyMode, int count, long value) {
        return "// ===== Anti-Reversing Strategy =====\n#define CHIMERA_ARS_METHOD_COUNT  1\n#define CHIME";
    }

    /**
     * Reconstructed from {@code aide.ILi.IiO.I10L0(ILaide/ILi/I1O;)Laide/ILi/IiO$Li0O;}:
     * chooses {@link Li0O#ANTI_RECOMPILE} if any of original {@code oLiOI}/{@code oiOOo}/{@code oio00}/{@code LOi0L}
     * ({@code constantFlag65}/{@code constantFlag83}/{@code isO1o00}/{@code constantFlag25}) is set on {@code var1}
     * or {@code var0 >= SMALL_SET_THRESHOLD}, else {@link Li0O#ANTI_DUMP}.
     */
    public static AntiReversingStrategy.StrategyMode resolveStrategyMode(int count, ObfuscatorConfig config) {
        if (config.data.nativeConfig.vm.chimera3.contextDynamic || config.data.nativeConfig.vm.chimera3.enable || config.data.nativeConfig.vm.timingChecks || config.data.antiRecompileForced) {
            return StrategyMode.ANTI_RECOMPILE;
        }
        return count < SMALL_SET_THRESHOLD ? StrategyMode.ANTI_DUMP : StrategyMode.ANTI_RECOMPILE;
    }

    long finalizeSplitMixWord(long value) {
        long z = value;
        z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
        z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
        return z ^ (z >>> 31);
    }

    public enum StrategyMode {
        ANTI_RECOMPILE,
        ANTI_DUMP;


        /**
         * Reconstructed from {@code aide.ILi.IiO$Li0O.oLi01()[Laide/ILi/IiO$Li0O;}:
         * synthetic enum {@code $values()} returning {@code [ANTI_DUMP, ANTI_RECOMPILE]} in original declaration order.
         */
        private static AntiReversingStrategy.StrategyMode[] getEnumValues() {
            return new AntiReversingStrategy.StrategyMode[]{ANTI_DUMP, ANTI_RECOMPILE};
        }
    }
}
