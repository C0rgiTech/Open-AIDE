package dev.aide.model;

import dev.aide.Main;

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

public final class ObfuscationMemberRegistry {
    private static final Set<String> INDY_WRAPPERS = ConcurrentHashMap.newKeySet();
    private static final Set<String> PROTECTOR_HELPERS = ConcurrentHashMap.newKeySet();
    private static final AtomicInteger COUNTER = new AtomicInteger();

    private ObfuscationMemberRegistry() {
    }

    private static int computeMixedHashInt(String text, String textAlt, String textNext, int count) {
        int h = 0x7F4A7C15 ^ count;
        h = computeMixedHashInt(h, text);
        h = computeMixedHashInt(h, textAlt);
        h = computeMixedHashInt(h, textNext);
        h ^= h >>> 16;
        h *= 0x85EBCA6B;
        h ^= h >>> 13;
        h *= 0xC2B2AE35;
        h ^= h >>> 16;
        return h & 0x7FFFFFFF;
    }

    public static String makeUniqueMemberName(String text, String textAlt, String text2) {
        return "m" + Integer.toUnsignedString(computeMixedHashInt(text, textAlt, text2, COUNTER.getAndIncrement()), 36);
    }

    /**
     * Whether the triplet is registered in either helper set (original name {@code oIO11}).
     *
     * <p>Measured: false before any registration, true after {@code oOLo} alone and true after {@code iLiii}
     * alone, i.e. the union of the two sets below.
     */
    public static boolean computeMatchesTargetPatternSecondary(String text, String textAlt, String textNext) {
        String textCur = text + Main.runtimeMemberNames[4] + textAlt + textNext;
        return INDY_WRAPPERS.contains(textCur) || PROTECTOR_HELPERS.contains(textCur);
    }

    /**
     * Member key used by this class (original name {@code OILI}).
     *
     * <p>Measured with {@code O.LL0o} filled by labelled strings: the result is always
     * {@code owner + LL0o[4] + name + desc} — the separator is element 4 of that array, independent of the
     * arguments and of the array length (verified with 64- and 16-element fillers).
     */
    private static String formatOutputText(String text, String textAlt, String textNext) {
        return text + Main.runtimeMemberNames[4] + textAlt + textNext;
    }

    /**
     * Registers the triplet as an indy wrapper (original name {@code oOLo}).
     *
     * <p>Measured: added the key to {@code INDY_WRAPPERS} (size 0 -> 1) and made {@code iiL1io} answer true while
     * {@code LLLL0} stayed false.
     */
    public static void computeProcessTargetItemAlt(String text, String textAlt, String textNext) {
        INDY_WRAPPERS.add(formatOutputText(text, textAlt, textNext));
    }

    /**
     * Registers the triplet as a protector helper (original name {@code iLiii}).
     *
     * <p>Measured: added the key to {@code PROTECTOR_HELPERS} and made {@code LLLL0} answer true.
     */
    public static void computeProcessTargetItem(String text, String textAlt, String textNext) {
        PROTECTOR_HELPERS.add(formatOutputText(text, textAlt, textNext));
    }

    public static String formatOutputText(String text, String textAlt, int count) {
        return "w" + Integer.toUnsignedString(computeMixedHashInt(text, textAlt, "i" + count, COUNTER.getAndIncrement()), 36);
    }

    private static int computeMixedHashInt(int count, String text) {
        if (text == null) {
            return count * 0x9E3779B1;
        }
        int h = count;
        for (int i = 0; i < text.length(); i++) {
            h ^= text.charAt(i) + i * 0x045D9F3B;
            h = Integer.rotateLeft(h * 0x9E3779B1, 7);
        }
        return h;
    }

    /**
     * Whether the triplet is a registered indy wrapper (original name {@code iiL1io}).
     *
     * <p>Measured: true exactly after {@code oOLo} registered it, false otherwise.
     */
    public static boolean computeMatchesTargetPatternAlt(String text, String textAlt, String textNext) {
        return INDY_WRAPPERS.contains(formatOutputText(text, textAlt, textNext));
    }

    /**
     * Whether the triplet is a registered protector helper (original name {@code LLLL0}).
     *
     * <p>Measured: true exactly after {@code iLiii} registered it, false otherwise.
     */
    public static boolean computeMatchesTargetPattern(String text, String textAlt, String textNext) {
        return PROTECTOR_HELPERS.contains(formatOutputText(text, textAlt, textNext));
    }

    static String formatOutputText(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "abcabcabc" + text;
    }
}
