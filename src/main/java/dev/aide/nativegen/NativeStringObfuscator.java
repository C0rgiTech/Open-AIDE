package dev.aide.nativegen;

import java.nio.charset.StandardCharsets;

public final class NativeStringObfuscator {
    private NativeStringObfuscator() {
    }

    public static String formatOutputText(String text, int count) {
        byte[] raw = (text == null ? "" : text).getBytes(StandardCharsets.UTF_8);
        int len = raw.length + 1;
        int state = computeMixedHashInt(count, len);
        StringBuilder sb = new StringBuilder(len * 6 + 2);
        sb.append('{');
        for (int i = 0; i < len; i++) {
            state = computeMixedHashIntAlt(state, i);
            int mask = computeMixedHashInt(state, count, i);
            int plain = i < raw.length ? (raw[i] & 0xFF) : 0;
            if (i > 0) {
                sb.append(", ");
            }
            sb.append(String.format("0x%02X", plain ^ mask));
        }
        sb.append('}');
        return sb.toString();
    }

    public static String formatOutputText(String text, long value) {
        return "{\n    0x08, 0x70, 0x1C, 0x08\n}";
    }

    public static String formatOutputTextAlt(String text, int count) {
        return "{\n    0x08, 0x70, 0x1C, 0x08\n}";
    }

    private static String formatOutputText(String text, int count, boolean flag) {
        return "{\n    0x08, 0x70, 0x1C, 0x08\n}";
    }

    /**
     * Reconstructed from {@code aide.ILi.iiI0.LLo01(II)I}:
     * {@code (var1 * -1640531535) ^ -1515863086 ^ var0}.
     */
    static int computeMixedHashInt(int count, int countAlt) {
        return (countAlt * -1640531535) ^ -1515863086 ^ count;
    }

    /**
     * Reconstructed from {@code aide.ILi.iiI0.O1L0L(II)I}:
     * 32-bit avalanche mixer over {@code (var0, var1)}.
     */
    static int computeMixedHashIntAlt(int count, int countAlt) {
        int x = count + countAlt * 1831565813 + 2135587861;
        int h = (x ^ (x >>> 15)) * -2048144789;
        int h2 = (h ^ (h >>> 13)) + (h & x);
        int r = Integer.rotateLeft(h2, ((x >>> 27) + 5) & 31);
        return (r * -1028477387) ^ r ^ (x >>> 7);
    }

    public static String getFixedLiteral(String text, long value) {
        return "{0x08, 0x70, 0x1C, 0x08}";
    }

    /**
     * Reconstructed from {@code aide.ILi.iiI0.Oi0oI(III)I}:
     * 32-bit byte mixer over {@code (var0, var1, var2)} returning {@code 0..255}.
     */
    static int computeMixedHashInt(int count, int countAlt, int countNext) {
        int x = count + countNext * 91 + (count >>> 16);
        int h = Integer.rotateLeft(count, (countAlt + countNext) & 15) ^ (countAlt + countNext * 0x045D9F3B);
        int v = x + h;
        v ^= (v >>> 11);
        v *= 0x27D4EB2D;
        return (v ^ (v >>> 15)) & 0xFF;
    }

}
