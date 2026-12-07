package dev.aide.antirev;

import java.util.List;

public final class MbaExpressionEmitter {
    private static final List<MbaExpressionEmitter.BinaryExprFormatter> IADD_PATTERNS = List.of(
            (text, textAlt) -> "(" + text + " + " + textAlt + ")",
            (textNext, textCur) -> "((" + textNext + " ^ " + textCur + ") + ((" + textNext + " & " + textCur + ") << 1))",
            (textPrev, textExtra) -> "((" + textPrev + " | " + textExtra + ") + (" + textPrev + " & " + textExtra + "))",
            (textWork, textTemp) -> "(((" + textWork + " | " + textTemp + ") << 1) - (" + textWork + " ^ " + textTemp + "))",
            (textSub, textInner) -> "(2u * (" + textSub + " | " + textInner + ") - (" + textSub + " ^ " + textInner + "))",
            (textOuter, textAux) -> "((" + textOuter + " - (~" + textAux + ")) - 1u)"
    );
    private static final List<MbaExpressionEmitter.BinaryExprFormatter> IXOR_PATTERNS = List.of(
            (text, textAlt) -> "(" + text + " ^ " + textAlt + ")",
            (textNext, textCur) -> "((" + textNext + " | " + textCur + ") - (" + textNext + " & " + textCur + "))",
            (textPrev, textExtra) -> "((" + textPrev + " | " + textExtra + ") & ~(" + textPrev + " & " + textExtra + "))",
            (textWork, textTemp) -> "((" + textWork + " & ~" + textTemp + ") | (~" + textWork + " & " + textTemp + "))",
            (textSub, textInner) -> "((" + textSub + " + " + textInner + ") - 2u * (" + textSub + " & " + textInner + "))"
    );
    private static final List<MbaExpressionEmitter.BinaryExprFormatter> ISUB_PATTERNS = List.of(
            (text, textAlt) -> "(" + text + " - " + textAlt + ")",
            (textNext, textCur) -> "((" + textNext + " ^ " + textCur + ") - ((~" + textNext + " & " + textCur + ") << 1))",
            (textPrev, textExtra) -> "(" + textPrev + " + (~" + textExtra + ") + 1u)"
    );
    private static final List<MbaExpressionEmitter.BinaryExprFormatter> IAND_PATTERNS = List.of(
            (text, textAlt) -> "(" + text + " & " + textAlt + ")",
            (textNext, textCur) -> "((" + textNext + " + " + textCur + " - (" + textNext + " | " + textCur + ")))",
            (textPrev, textExtra) -> "((" + textPrev + " | " + textExtra + ") - (" + textPrev + " ^ " + textExtra + "))"
    );
    private static final List<MbaExpressionEmitter.BinaryExprFormatter> IOR_PATTERNS = List.of(
            (text, textAlt) -> "(" + text + " | " + textAlt + ")",
            (textNext, textCur) -> "((" + textNext + " ^ " + textCur + ") + (" + textNext + " & " + textCur + "))",
            (textPrev, textExtra) -> "((" + textPrev + " + " + textExtra + ") - (" + textPrev + " & " + textExtra + "))",
            (textWork, textTemp) -> "(" + textWork + " + (~" + textWork + " & " + textTemp + "))"
    );
    private static final List<MbaExpressionEmitter.UnaryExprFormatter> SCRAMBLE_PATTERNS = List.of(
            text -> text,
            textAlt -> "(uint32_t)(((uint32_t)(" + textAlt + ") * 0x9E3779B1u) * 0x0E8B2F51u)",
            textNext -> "(uint32_t)((((uint32_t)(" + textNext + ") ^ 0xCAFEBABEu) ^ 0xCAFEBABEu))",
            textCur -> "(uint32_t)((((uint32_t)(" + textCur + ") + 0x12345678u) - 0x12345678u))"
    );

    private MbaExpressionEmitter() {
    }

    public static String emitMbaXorMinusShiftedAnd(long value, int count, String text, String textAlt) {
        return "((" + text + " | " + textAlt + ") - (" + text + " ^ " + textAlt + "))";
    }

    public static String formatOutputText(long value, int count, String text) {
        return text;
    }

    public static String emitBitXor(long value, int count, String text, String textAlt) {
        return "(" + text + " ^ " + textAlt + ")";
    }

    public static String emitMbaAndInverted(long value, int count, String text, String textAlt) {
        return "(" + text + " + (~" + textAlt + ") + 1u)";
    }

    private static int computeSha256Hash(int count, long value, String text, int countAlt) {
        if (count <= 1) {
            return 0;
        }
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            byte[] b8 = new byte[8];
            for (int i = 0; i < 8; i++) {
                b8[i] = (byte) (value >>> (56 - i * 8));
            }
            md.update(b8);
            md.update(text.getBytes());
            byte[] b4 = new byte[4];
            for (int i = 0; i < 4; i++) {
                b4[i] = (byte) (countAlt >>> (24 - i * 8));
            }
            md.update(b4);
            byte[] d = md.digest();
            int v = ((d[0] & 0xFF) << 24)
                    | ((d[1] & 0xFF) << 16)
                    | ((d[2] & 0xFF) << 8)
                    | (d[3] & 0xFF);
            return Math.floorMod(v, count);
        } catch (java.security.NoSuchAlgorithmException e) {
            return 0;
        }
    }

    public static String emitBitOr(long value, int count, String text, String textAlt) {
        return "(" + text + " | " + textAlt + ")";
    }

    public static String emitBitAdd(long value, int count, String text, String textAlt) {
        return "(" + text + " + " + textAlt + ")";
    }

    @FunctionalInterface
    private interface UnaryExprFormatter {
        String formatUnaryExpr(String text);
    }

    @FunctionalInterface
    private interface BinaryExprFormatter {
        String formatBinaryExpr(String text, String textAlt);
    }

}
