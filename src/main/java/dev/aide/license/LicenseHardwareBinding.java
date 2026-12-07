package dev.aide.license;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class LicenseHardwareBinding {
    static final int CHUNK_HWID = 2;
    static final int CHUNK_PRODUCT_CODE = 4;
    static final int CHUNK_EXPIRATION = 1;
    static final int CHUNK_BLACKLIST = 3;
    public final byte[] rawBytes;
    public final long hardwareSaltLow;
    public final long hardwareSaltHigh;

    private LicenseHardwareBinding(byte[] data, long value, long valueAlt) {
        this.rawBytes = data;
        this.hardwareSaltLow = value;
        this.hardwareSaltHigh = valueAlt;
    }

    private static long computeMixedHashLong(byte[] bytes) {
        long h = 0xCBF29CE484222325L;

        for (int i = 0; i < bytes.length; i++) {
            h ^= (long) ((bytes[i] & 0xFF) + (i & 0xFF));
            h *= 0x100000001B3L;
            h ^= h >>> 29;
        }

        return h;
    }

    private static String normalizeTextOrCheckBlank() {
        try {
            String id = SystemFingerprintReader.readMachineFingerprint();
            return id != null && !id.isBlank() ? id : "unknown-hwid";
        } catch (Throwable ignored) {
            return "unknown-hwid";
        }
    }

    private static byte[] encodeBytePayload(int count, byte[] bytes) {
        int len = bytes.length;
        byte[] out = new byte[3 + len];
        out[0] = (byte) count;
        out[1] = (byte) (len >>> 8);
        out[2] = (byte) len;
        System.arraycopy(bytes, 0, out, 3, len);
        return out;
    }

    private static byte[] encodeBytePayload(byte[]... bytes) {
        int total = 0;

        for (byte[] part : bytes) {
            total += part.length;
        }

        byte[] out = new byte[total];
        int pos = 0;

        for (byte[] part : bytes) {
            System.arraycopy(part, 0, out, pos, part.length);
            pos += part.length;
        }

        return out;
    }

    private static long computeLongResult(byte[] bytes, int count) {
        long res = 0L;

        for (int i = 0; i < 8; i++) {
            res = res << 8 | (long) (bytes[count + i] & 0xFF);
        }

        return res;
    }

    public static LicenseHardwareBinding computeSha256Hash(String text, long seed) {
        String trimmed = text == null ? "" : text.trim();
        byte[] expBytes = new byte[8];
        byte[] hwidBytes = normalizeTextOrCheckBlank().getBytes(StandardCharsets.UTF_8);
        byte[] blacklistHash;
        byte[] prodHash;

        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            blacklistHash = md.digest(("blacklist/" + trimmed).getBytes(StandardCharsets.UTF_8));
            md.reset();
            prodHash = Arrays.copyOf(
                    md.digest(("product-code/" + trimmed + "/" + Long.toUnsignedString(seed)).getBytes(StandardCharsets.UTF_8)),
                    16
            );
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new RuntimeException("SHA-256 not available", e);
        }

        byte[] payload = encodeBytePayload(
                LicenseHardwareBinding.encodeBytePayload(1, expBytes),
                LicenseHardwareBinding.encodeBytePayload(2, hwidBytes),
                LicenseHardwareBinding.encodeBytePayload(3, blacklistHash),
                LicenseHardwareBinding.encodeBytePayload(4, prodHash)
        );
        long h1 = computeMixedHashLong(payload);
        long h2 = computeLongResult(prodHash, 0) ^ computeLongResult(prodHash, 8) ^ h1 ^ seed;
        return new LicenseHardwareBinding(payload, h1, h2);
    }

    static String emitMbaExpression(java.lang.String text) {
        return "blacklist/" + text;
    }

    static String buildProductCode(java.lang.String text, java.lang.String textAlt) {
        return "product-code/abc/" + text;
    }

    byte[] encodeBigEndianLong(long value) {
        return java.nio.ByteBuffer.allocate(8)
                .order(java.nio.ByteOrder.BIG_ENDIAN).putLong(value).array();
    }

    byte[] sha256OfUtf8(String text) {
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            return md.digest(text.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new RuntimeException("SHA-256 not available", e);
        }
    }
}
