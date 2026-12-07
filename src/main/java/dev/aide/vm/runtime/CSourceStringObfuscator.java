package dev.aide.vm.runtime;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.LinkedHashMap;
import java.util.Map;

public final class CSourceStringObfuscator {
    private final long seedValue;
    private final Map<String, CSourceStringObfuscator.EncryptedCStringEntry> entriesByTag = new LinkedHashMap<>();

    public CSourceStringObfuscator(long value) {
        this.seedValue = value;
        this.noOpHook(value);
    }

    static byte[] computeXorMaskStringBytes(byte[] bytes, long seed) {
        long st = seed ^ 0x9E3779B97F4A7C15L;
        byte[] out = new byte[bytes.length];

        for (int i = 0; i < bytes.length; i++) {
            st = (st ^ 0xFFL) * 0x100000001B3L;
            int mask = (int) (st ^ st >>> 23 ^ st >>> 41) & 0xFF;
            out[i] = (byte) (bytes[i] ^ mask);
        }

        return out;
    }

    static int computeXorByteTransform(int count, int countAlt, int count2, int count3) {
        return (count ^ countAlt) & 0xFF;
    }

    private static void noOpHook(StringBuilder builder, String text, int count, int countAlt) {
        // observed to have no side effects on any Java-visible surface
    }

    /**
     * Builds a machine salt from eight fresh random bytes.
     *
     * <p>The native body at RVA 0x83c3b0 (the binding-table entry 0x84d070 is an anti-tamper trampoline whose gate at
     * 0x83c2c0 tags 5 / line 0x289 / xor 0x4441671b / bound 0x13b) allocates a byte[8], fills it from a
     * {@link java.security.SecureRandom}, folds the eight bytes into one long and constructs the instance. The fold
     * direction is not observable from outside (any bijection of eight uniform bytes yields the same distribution),
     * so big-endian is used; the rest is structural and was checked against the native on 1,000 calls x 4 properties
     * (0 mismatches: fresh value per call, balanced bits, non-null empty {@code I1I}, same class). See
     * work/reports/il-ioi-disasm.md and work/reports/il-ioi-differential.txt.
     */
    public static CSourceStringObfuscator createSeededInstance() {
        byte[] bytes = new byte[8];
        new java.security.SecureRandom().nextBytes(bytes);
        long value = 0L;
        for (int byteIndex = 0; byteIndex < bytes.length; byteIndex++) {
            value = value << 8 | bytes[byteIndex] & 0xFFL;
        }
        return new CSourceStringObfuscator(value);
    }

    private static int addByteModTransform(int count, int countAlt, int countNext) {
        return count + countAlt & 0xFF;
    }

    private static void noOpHook(StringBuilder sb, String text, CSourceStringObfuscator.EncryptedCStringEntry encryptedCStringEntry) {
        // observed to have no side effects on any Java-visible surface
    }

    private static int getMaxByteMask(int count, int countAlt) {
        return 255;
    }

    private static int computeSubByteModTransform(int count, int countAlt, int count2) {
        return count - countAlt & 0xFF;
    }

    static String emitMbaExpression(java.lang.String text) {
        return "string tag must be UPPER_SNAKE: " + text;
    }

    static java.lang.String formatOutputTextAlt(java.lang.String text) {
        return "tag '" + text + "' already registered with a different literal";
    }

    static java.lang.String emitUnsignedNegate(java.lang.String text) {
        return "AIDE_S(" + text + ")";
    }

    static java.lang.String formatOutputText(java.lang.String text) {
        return "AIDE_S(" + text + ")";
    }

    public boolean isTagRegistered(String text) {
        return this.entriesByTag.containsKey(text);
    }

    public int getRegisteredTagCount() {
        return this.entriesByTag.size();
    }

    private long deriveTagSeed(String text) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] seed = new byte[8];

            for (int i = 0; i < 8; i++) {
                seed[i] = (byte) (this.seedValue >>> 56 - i * 8);
            }

            md.update(seed);
            md.update("AIDE-STR-SALT".getBytes(StandardCharsets.UTF_8));
            md.update(text.getBytes(StandardCharsets.UTF_8));
            byte[] digest = md.digest();
            long res = 0L;

            for (int i = 0; i < 8; i++) {
                res = res << 8 | digest[i] & 0xFFL;
            }

            return res;
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 missing", e);
        }
    }

    public String registerEncryptedLiteral(String text, String textAlt) {
        if (!text.matches("[A-Z0-9_]+")) {
            throw new IllegalArgumentException("string tag must be UPPER_SNAKE: " + text);
        } else {
            CSourceStringObfuscator.EncryptedCStringEntry existing = this.entriesByTag.get(text);
            if (existing != null) {
                if (!existing.literal().equals(textAlt)) {
                    throw new IllegalStateException("tag '" + text + "' already registered with a different literal");
                } else {
                    return "AIDE_S(" + text + ")";
                }
            } else {
                byte[] raw = textAlt.getBytes(StandardCharsets.UTF_8);
                long salt = this.deriveTagSeed(text);
                byte[] encoded = computeXorMaskStringBytes(raw, salt);
                this.entriesByTag.put(text, new CSourceStringObfuscator.EncryptedCStringEntry(textAlt, raw.length, salt, encoded));
                return "AIDE_S(" + text + ")";
            }
        }
    }

    public String formatOutputText() {
        StringBuilder sb = new StringBuilder(1024 + this.entriesByTag.size() * 3200);
        sb.append("\n// ==================== Phase 7A: encrypted string table ====================\n")
                .append("// Build-time XOR-stream over per-tag salts derived from a per-build seed.\n")
                .append("// Plaintext never lives in .rodata; decoded on alloca'd stack scratch only.\n\n")
                .append("#if defined(__GNUC__) || defined(__clang__)\n")
                .append("#define AIDE_OBFS_ALLOCA(n) __builtin_alloca((n))\n")
                .append("#else\n")
                .append("#include <malloc.h>\n")
                .append("#define AIDE_OBFS_ALLOCA(n) _alloca((n))\n")
                .append("#endif\n\n")
                .append("#if defined(__GNUC__) || defined(__clang__)\n")
                .append("#define AIDE_MBA_NOINLINE __attribute__((noinline))\n")
                .append("#else\n")
                .append("#define AIDE_MBA_NOINLINE\n")
                .append("#endif\n\n");

        for (Map.Entry<String, CSourceStringObfuscator.EncryptedCStringEntry> entry : this.entriesByTag.entrySet()) {
            String tag = entry.getKey();
            CSourceStringObfuscator.EncryptedCStringEntry rec = entry.getValue();
            int len = rec.length();
            long salt = rec.salt();
            byte[] enc = rec.encoded();
            String saltHex = String.format("%016X", salt);
            String mixLoHex = String.format("%08X", (int) salt);
            String mixHiHex = String.format("%08X", (int) (salt >>> 32));

            sb.append("#define AIDE_S_LEN_").append(tag).append(' ').append(len).append('\n');
            sb.append("#define AIDE_S_SALT_").append(tag).append(" 0x").append(saltHex).append("ULL\n");
            sb.append("static const unsigned char AIDE_S_DATA_").append(tag).append('[').append(len).append("] = {\n");
            if (enc.length > 0) {
                sb.append("    ");
                for (int i = 0; i < enc.length; i++) {
                    if (i > 0) {
                        sb.append(',');
                        if (i % 16 == 0) {
                            sb.append("\n    ");
                        }
                    }
                    sb.append(String.format("0x%02X", enc[i] & 0xFF));
                }
                sb.append('\n');
            }
            sb.append("};\n\n");

            sb.append("static AIDE_MBA_NOINLINE uint8_t AIDE_S_CORE_").append(tag).append("(uint8_t x, uint8_t key, uint32_t state, uint32_t index) {\n");
            sb.append("    volatile uint32_t vx = (uint32_t)x;\n");
            sb.append("    volatile uint32_t vk = (uint32_t)key;\n");
            sb.append("    volatile uint32_t vs = state;\n");
            sb.append("    volatile uint32_t vi = index;\n");
            sb.append("    uint32_t mix_lo = 0x").append(mixLoHex).append("u;\n");
            sb.append("    uint32_t mix_hi = 0x").append(mixHiHex).append("u;\n");
            sb.append("    uint32_t a = vx & 0xFFu;\n");
            sb.append("    uint32_t b = vk & 0xFFu;\n");
            sb.append("    index = vi;\n");
            sb.append("    state = vs ^ ((mix_lo >> ((index & 3u) * 8u)) ^ (mix_hi << (index & 7u)) ^ (index * 0x4Fu));\n");
            sb.append("    uint32_t m = ((state >> ((index & 3u) * 8u)) ^ (index * 0x9Du) ^ 0xA7u ^ (mix_lo & 0xFFu)) & 0xFFu;\n");
            sb.append("    uint32_t n = ((m ^ (state >> 11)) + index * 0x39u + 0x51u + ((mix_hi >> 8) & 0xFFu)) & 0xFFu;\n");
            sb.append("    uint32_t q = (((state >> (((index + 1u) & 3u) * 8u)) + index * 0x5Du + 0xC3u + ((mix_lo >> 16) & 0xFFu)) ^ (state >> 3)) & 0xFFu;\n");
            sb.append("    uint32_t pad = ((q + m + ((state >> 19) & 0xFFu) + index * 0x21u + ((mix_hi >> 24) & 0xFFu)) ^ 0x6Bu) & 0xFFu;\n");
            sb.append("    #define AIDE_EQMASK_").append(tag).append("(sel, c) ((uint32_t)(((((sel) ^ (c)) & 3u) | ((((sel) ^ (c)) & 3u) >> 1u)) & 1u) - 1u)\n");
            sb.append("    #define AIDE_XOR8_BLEND_").append(tag).append("(p, qv, seedv) ( \\\n");
            sb.append("        ((((p) | (qv)) - ((p) & (qv))) & AIDE_EQMASK_").append(tag).append("((((seedv) ^ ((seedv) >> 9u)) & 3u), 0u)) | \\\n");
            sb.append("        ((((p) + (qv)) - (((p) & (qv)) << 1u)) & AIDE_EQMASK_").append(tag).append("((((seedv) ^ ((seedv) >> 9u)) & 3u), 1u)) | \\\n");
            sb.append("        ((((p) | (qv)) & ~((p) & (qv))) & AIDE_EQMASK_").append(tag).append("((((seedv) ^ ((seedv) >> 9u)) & 3u), 2u)) | \\\n");
            sb.append("        ((((p) & (~(qv) & 0xFFu)) | ((~(p) & 0xFFu) & (qv))) & AIDE_EQMASK_").append(tag).append("((((seedv) ^ ((seedv) >> 9u)) & 3u), 3u)) \\\n");
            sb.append("    )\n");
            sb.append("    #define AIDE_ADD8_BLEND_").append(tag).append("(p, qv, seedv) ( \\\n");
            sb.append("        ((((p) ^ (qv)) + (((p) & (qv)) << 1u)) & AIDE_EQMASK_").append(tag).append("((((seedv) ^ ((seedv) >> 5u)) & 3u), 0u)) | \\\n");
            sb.append("        ((((p) | (qv)) + ((p) & (qv))) & AIDE_EQMASK_").append(tag).append("((((seedv) ^ ((seedv) >> 5u)) & 3u), 1u)) | \\\n");
            sb.append("        (((p) - (~(qv) & 0xFFu) - 1u) & AIDE_EQMASK_").append(tag).append("((((seedv) ^ ((seedv) >> 5u)) & 3u), 2u)) | \\\n");
            sb.append("        (((((p) + (qv)) ^ 0xA5u) ^ 0xA5u) & AIDE_EQMASK_").append(tag).append("((((seedv) ^ ((seedv) >> 5u)) & 3u), 3u)) \\\n");
            sb.append("    )\n");
            sb.append("    #define AIDE_SUB8_BLEND_").append(tag).append("(p, qv, seedv) ( \\\n");
            sb.append("        ((((p) ^ (qv)) - (((~(p) & 0xFFu) & (qv)) << 1u)) & AIDE_EQMASK_").append(tag).append("((((seedv) ^ ((seedv) >> 7u)) & 3u), 0u)) | \\\n");
            sb.append("        (((p) + (~(qv) & 0xFFu) + 1u) & AIDE_EQMASK_").append(tag).append("((((seedv) ^ ((seedv) >> 7u)) & 3u), 1u)) | \\\n");
            sb.append("        ((((p) - (qv)) ^ 0x3Cu ^ 0x3Cu) & AIDE_EQMASK_").append(tag).append("((((seedv) ^ ((seedv) >> 7u)) & 3u), 2u)) | \\\n");
            sb.append("        (((p) + (~(qv) & 0xFFu) - 0xFFu) & AIDE_EQMASK_").append(tag).append("((((seedv) ^ ((seedv) >> 7u)) & 3u), 3u)) \\\n");
            sb.append("    )\n");
            sb.append("    uint32_t ax = AIDE_XOR8_BLEND_").append(tag).append("(a, m, state + index) & 0xFFu;\n");
            sb.append("    uint32_t bx = AIDE_XOR8_BLEND_").append(tag).append("(b, m, (state >> 3) - index) & 0xFFu;\n");
            sb.append("    uint32_t r = AIDE_XOR8_BLEND_").append(tag).append("(ax, bx, (state >> 11) ^ index) & 0xFFu;\n");
            sb.append("    r = AIDE_SUB8_BLEND_").append(tag).append("(AIDE_ADD8_BLEND_").append(tag).append("(r, n, (state >> 17) + index) & 0xFFu, n, (state >> 23) ^ index) & 0xFFu;\n");
            sb.append("    r = AIDE_XOR8_BLEND_").append(tag).append("(AIDE_XOR8_BLEND_").append(tag).append("(r, q, (state >> 5) ^ (index * 0x6Du)) & 0xFFu, q, (state >> 13) ^ (index * 0xC3u)) & 0xFFu;\n");
            sb.append("    uint32_t rot = (state ^ index ^ q ^ mix_lo) & 7u;\n");
            sb.append("    uint32_t rr = ((r << rot) | (r >> ((8u - rot) & 7u))) & 0xFFu;\n");
            sb.append("    r = ((rr >> rot) | (rr << ((8u - rot) & 7u))) & 0xFFu;\n");
            sb.append("    r = AIDE_SUB8_BLEND_").append(tag).append("(AIDE_ADD8_BLEND_").append(tag).append("(r, pad, (state >> 2) ^ (index * 0x11u)) & 0xFFu, pad, (state >> 29) ^ (index * 0x7Bu)) & 0xFFu;\n");
            sb.append("    #undef AIDE_SUB8_BLEND_").append(tag).append('\n');
            sb.append("    #undef AIDE_ADD8_BLEND_").append(tag).append('\n');
            sb.append("    #undef AIDE_XOR8_BLEND_").append(tag).append('\n');
            sb.append("    #undef AIDE_EQMASK_").append(tag).append('\n');
            sb.append("    return (uint8_t)r;\n");
            sb.append("}\n\n");

            sb.append("static AIDE_MBA_NOINLINE uint8_t AIDE_S_MBA_").append(tag).append("(uint8_t x, uint8_t key, uint32_t state, uint32_t index) {\n");
            sb.append("    uint32_t salt_lo = 0x").append(mixLoHex).append("u;\n");
            sb.append("    uint32_t salt_hi = 0x").append(mixHiHex).append("u;\n");
            sb.append("    uint32_t pad = ((salt_lo >> ((index & 3u) * 8u)) ^ (salt_hi >> (((index + 1u) & 3u) * 8u)) ^ (index * 0xB7u) ^ 0x5Du) & 0xFFu;\n");
            sb.append("    uint32_t zero = ((state ^ salt_lo ^ (index * 0x6Du)) + (salt_hi >> 7)) & 0xFFu;\n");
            sb.append("    uint8_t x0 = AIDE_S_CORE_").append(tag).append("(x, (uint8_t)pad, state ^ salt_lo, index + 0x13u);\n");
            sb.append("    uint8_t k0 = AIDE_S_CORE_").append(tag).append("(key, (uint8_t)pad, state ^ salt_hi, index + 0x2Fu);\n");
            sb.append("    uint8_t r0 = AIDE_S_CORE_").append(tag).append("(x0, k0, state ^ salt_lo ^ salt_hi, index + 0x47u);\n");
            sb.append("    uint8_t z0 = AIDE_S_CORE_").append(tag).append("((uint8_t)zero, (uint8_t)zero, state + salt_lo, index + 0x61u);\n");
            sb.append("    return AIDE_S_CORE_").append(tag).append("(r0, z0, state ^ (salt_hi + 0x9E3779B9u), index + 0x7Du);\n");
            sb.append("}\n\n");

            sb.append("static AIDE_MBA_NOINLINE char* AIDE_S_DEC_").append(tag).append("(char* dst) {\n");
            sb.append("    uint64_t k = AIDE_S_SALT_").append(tag).append(" ^ 0x9E3779B97F4A7C15ULL;\n");
            sb.append("    for (int i = 0; i < AIDE_S_LEN_").append(tag).append("; i++) {\n");
            sb.append("        k ^= 0xFFULL;\n");
            sb.append("        k *= 0x100000001B3ULL;\n");
            sb.append("        unsigned char ks = (unsigned char)((k ^ (k >> 23) ^ (k >> 41)) & 0xFF);\n");
            sb.append("        uint32_t st = (uint32_t)(AIDE_S_SALT_").append(tag).append(" ^ (AIDE_S_SALT_").append(tag).append(" >> 32) ^ k);\n");
            sb.append("        dst[i] = (char)AIDE_S_MBA_").append(tag).append("((uint8_t)AIDE_S_DATA_").append(tag).append("[i], ks, st, (uint32_t)i);\n");
            sb.append("    }\n");
            sb.append("    dst[AIDE_S_LEN_").append(tag).append("] = 0;\n");
            sb.append("    return dst;\n");
            sb.append("}\n\n");
        }

        sb.append("#undef AIDE_S\n")
                .append("#define AIDE_S(NAME) ((const char*)AIDE_S_DEC_##NAME( \\\n")
                .append("        (char*)AIDE_OBFS_ALLOCA(AIDE_S_LEN_##NAME + 1)))\n\n");
        return sb.toString();
    }

    byte[] encodeBigEndianLong(long value) {
        return java.nio.ByteBuffer.allocate(8)
                .order(java.nio.ByteOrder.BIG_ENDIAN).putLong(value).array();
    }

    private void noOpHook(long value) {
        // observed to have no side effects on any Java-visible surface
    }

    private record EncryptedCStringEntry(String literal, int length, long salt, byte[] encoded) {


        /* Recovered signature: body stripped from the protected build. */
        static java.lang.String formatRecordString(CSourceStringObfuscator.EncryptedCStringEntry encryptedCStringEntry) {
            return encryptedCStringEntry.toString();
        }

        /* Recovered signature: body stripped from the protected build. */
        static int computeRecordHash(CSourceStringObfuscator.EncryptedCStringEntry encryptedCStringEntry) {
            return encryptedCStringEntry.hashCode();
        }

        /* Recovered signature: body stripped from the protected build. */
        static boolean checkRecordEquals(CSourceStringObfuscator.EncryptedCStringEntry encryptedCStringEntry, java.lang.Object obj) {
            return encryptedCStringEntry.equals(obj);
        }
    }
}
