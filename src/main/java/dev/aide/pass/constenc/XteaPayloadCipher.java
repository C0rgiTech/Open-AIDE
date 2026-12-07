package dev.aide.pass.constenc;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

public final class XteaPayloadCipher {
    public static final int DEFAULT_XTEA_ROUNDS = 96;
    private static final long DELTA = 2654435769L;
    private static final int BLOCK_SIZE = 8;

    private XteaPayloadCipher() {
        throw new AssertionError();
    }

    public static byte[] encryptUtf8Payload(String text, String textAlt, long value, long valueAlt, long value2, long value3, int count, int countAlt, EncryptionLevel level) {
        return encryptPayloadWithLevel(text.getBytes(StandardCharsets.UTF_8), textAlt, value, valueAlt, value2, value3, count, countAlt, level);
    }

    public static void applyXteaWithRounds(byte[] data, int count, int countAlt, long[] numbers, long value) {
        applyXteaToRange(data, count, countAlt, numbers, value, 96);
    }

    public static byte[] encryptPayloadWithLevel(byte[] data, String text, long value, long valueAlt, long value2, long value3, int count, int countAlt, EncryptionLevel level) {
        byte[] len = new byte[data.length];
        System.arraycopy(data, 0, len, 0, data.length);
        long seed = computeLongResult(count, countAlt) ^ hashPayloadWithKey(text, value, valueAlt, value2, value3, count);
        if (level.useXtea()) {
            long[] longArray = sha256Digest(text, value, valueAlt, value2, value3);
            applyXteaToRange(len, 0, len.length, longArray, seed, level.xteaRounds());
            if (level.mbaLayer()) {
                mixXteaWordsWithKey(len, 0, len.length, longArray, seed);
            }

            longArray[0] = 0L;
            longArray[1] = 0L;
        } else {
            applyXteaByteStream(len, 0, len.length, seed);
        }

        return len;
    }

    private static byte[] encodeBigEndianLong(long value) {
        return ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(value).array();
    }

    public static byte[] encryptPackedCount(int count, String text, long value, long valueAlt, long value2, long value3, int countAlt, int count2, EncryptionLevel level) {
        byte[] bytes = new byte[]{(byte) (count >>> 24), (byte) (count >>> 16), (byte) (count >>> 8), (byte) count};
        return encryptPayloadWithLevel(bytes, text, value, valueAlt, value2, value3, countAlt, count2, level);
    }

    public static byte[] encodeBytePayload(int count, String text, long value, long valueAlt, long value2, long value3, int countAlt, int count2) {
        return encryptPackedCount(count, text, value, valueAlt, value2, value3, countAlt, count2, EncryptionLevel.HEAVY);
    }

    public static byte[] encodeBytePayload(long value, String text, long valueAlt, long value2, long value3, long value4, int count, int countAlt) {
        return encodeBytePayload(value, text, valueAlt, value2, value3, value4, count, countAlt, EncryptionLevel.HEAVY);
    }

    private static long rotateLeftLong(long value, int count) {
        return value << count | value >>> 64 - count;
    }

    public static byte[] encodeBytePayload(String text, String textAlt, long value, long valueAlt, long value2, long value3, int count, int countAlt) {
        return encryptUtf8Payload(text, textAlt, value, valueAlt, value2, value3, count, countAlt, EncryptionLevel.HEAVY);
    }

    public static long hashPayloadWithKey(String text, long value, long valueAlt, long value2, long value3, int count) {
        long seed = -3750763034362895579L ^ value ^ Long.rotateLeft(valueAlt, 17);
        seed ^= Long.rotateLeft(value2, 31) ^ Long.rotateLeft(value3, 47);
        seed ^= count * -7046029254386353131L;

        for (int idx = 0; idx < text.length(); idx++) {
            seed ^= text.charAt(idx);
            seed *= 1099511628211L;
            seed ^= seed >>> 32;
        }

        seed = (seed ^ seed >>> 33) * -49064778989728563L;
        seed = (seed ^ seed >>> 33) * -4265267296055464877L;
        return seed ^ seed >>> 33;
    }

    public static byte[] encodeBytePayload(double amount, String text, long value, long valueAlt, long value2, long value3, int count, int countAlt) {
        return encodeBytePayload(amount, text, value, valueAlt, value2, value3, count, countAlt, EncryptionLevel.HEAVY);
    }

    private static void buildXteaKeySchedule(long value, long[] numbers, byte[] data, int count) {
        int countAlt = (int) (value >>> 32);
        int countNext = (int) value;
        int countCur = (int) (numbers[0] >>> 32);
        int countPrev = (int) numbers[0];
        int countExtra = (int) (numbers[1] >>> 32);
        int countWork = (int) numbers[1];
        int intCount = 0;

        for (int idx = 0; idx < count; idx++) {
            countAlt += (countNext << 4 ^ countNext >>> 5) + countNext ^ intCount + countCur;
            if ((intCount & 3) == 1) {
                countAlt += countPrev - countCur;
            }

            if ((intCount & 3) == 2) {
                countAlt += countExtra - countPrev;
            }

            if ((intCount & 3) == 3) {
                countAlt += countWork - countExtra;
            }

            intCount = (int) (intCount + 2654435769L);
            countNext += (countAlt << 4 ^ countAlt >>> 5) + countAlt ^ intCount + countWork;
            if ((intCount >>> 11 & 3) == 0) {
                countNext += countCur - countWork;
            }

            if ((intCount >>> 11 & 3) == 1) {
                countNext += countPrev - countCur;
            }

            if ((intCount >>> 11 & 3) == 2) {
                countNext += countExtra - countPrev;
            }
        }

        data[0] = (byte) (countAlt >>> 24);
        data[1] = (byte) (countAlt >>> 16);
        data[2] = (byte) (countAlt >>> 8);
        data[3] = (byte) countAlt;
        data[4] = (byte) (countNext >>> 24);
        data[5] = (byte) (countNext >>> 16);
        data[6] = (byte) (countNext >>> 8);
        data[7] = (byte) countNext;
    }

    public static void mixXteaWordsWithKey(byte[] data, int count, int countAlt, long[] numbers, long value) {
        long seed = numbers[0] ^ rotateLeftLong(value, 17);
        long seedAlt = numbers[1] ^ rotateLeftLong(value, 41);
        int countNext = (int) (seed & 255L);
        int countCur = (int) (seed >>> 16 & 255L);
        int countPrev = (int) (seedAlt >>> 8 & 255L);
        int countExtra = (int) (seedAlt >>> 32 & 255L);

        for (int idx = 0; idx < countAlt; idx++) {
            int countWork = data[count + idx] & 255;
            int countTemp = countNext + idx * 55 ^ countCur ^ idx << 2 ^ countPrev + (idx >>> 1) ^ countExtra ^ idx * 109;
            int countSub = countWork + (countTemp & 0xFF) & 0xFF;
            int countInner = (int) (seed ^ seedAlt ^ idx * 2654435769L);
            data[count + idx] = (byte) deriveFourMasks(countSub, countTemp >>> 3 & 0xFF, countInner, idx);
        }
    }

    private static long readBigEndianLong(byte[] data, int count) {
        return (long) (data[count] & 0xFF) << 56
                | (long) (data[count + 1] & 0xFF) << 48
                | (long) (data[count + 2] & 0xFF) << 40
                | (long) (data[count + 3] & 0xFF) << 32
                | (long) (data[count + 4] & 0xFF) << 24
                | (long) (data[count + 5] & 0xFF) << 16
                | (long) (data[count + 6] & 0xFF) << 8
                | data[count + 7] & 0xFF;
    }

    public static void applyXteaToRange(byte[] data, int count, int countAlt, long[] numbers, long value, int count2) {
        if (countAlt > 0) {
            int countNext = countAlt / 8;
            int countCur = countAlt % 8;
            long seed = value;
            byte[] bytes = new byte[8];

            for (int idx = 0; idx < countNext; idx++) {
                buildXteaKeySchedule(seed, numbers, bytes, count2);
                int countPrev = count + idx * 8;
                int countExtra = (int) (seed ^ seed >>> 32 ^ idx * 2654435769L);

                for (int idxAlt = 0; idxAlt < 8; idxAlt++) {
                    int countWork = data[countPrev + idxAlt] & 255;
                    int countTemp = bytes[idxAlt] & 255;
                    data[countPrev + idxAlt] = (byte) deriveFourMasks(countWork, countTemp, countExtra, idxAlt);
                }

                seed++;
            }

            if (countCur > 0) {
                buildXteaKeySchedule(seed, numbers, bytes, count2);
                int countSub = count + countNext * 8;
                int countInner = (int) (seed ^ seed >>> 32 ^ countNext * 2654435769L);

                for (int idxNext = 0; idxNext < countCur; idxNext++) {
                    int countOuter = data[countSub + idxNext] & 255;
                    int countAux = bytes[idxNext] & 255;
                    data[countSub + idxNext] = (byte) deriveFourMasks(countOuter, countAux, countInner, idxNext);
                }
            }
        }
    }

    public static byte[] encodeBytePayload(double amount, String text, long value, long valueAlt, long value2, long value3, int count, int countAlt, EncryptionLevel level) {
        return encodeBytePayload(Double.doubleToLongBits(amount), text, value, valueAlt, value2, value3, count, countAlt, level);
    }

    public static long computeLongResult(int count, int countAlt) {
        long seed = (long) count << 32 ^ countAlt & 4294967295L;
        long seedAlt = seed ^ -6510615555426900571L;
        seedAlt = (seedAlt ^ seedAlt >>> 33) * -49064778989728563L;
        seedAlt = (seedAlt ^ seedAlt >>> 33) * -4265267296055464877L;
        return seedAlt ^ seedAlt >>> 33;
    }

    private static int deriveTwoBitSelector(int count, int countAlt) {
        int countNext = (count ^ countAlt) & 3;
        countNext |= countNext >>> 1;
        countNext &= 1;
        return countNext - 1 & 0xFF;
    }

    public static void applyXteaByteStream(byte[] data, int count, int countAlt, long value) {
        int countNext = (int) (value & 255L);
        int countCur = (int) (value >>> 13 & 255L);
        int countPrev = (int) (value >>> 27 & 255L);

        for (int idx = 0; idx < countAlt; idx++) {
            int countExtra = data[count + idx] & 255;
            int countWork = countNext ^ idx * 157 ^ countCur + idx ^ countPrev ^ idx << 3;
            int countTemp = (int) (value ^ value >>> 32 ^ idx * 73244475L);
            data[count + idx] = (byte) deriveFourMasks(countExtra, countWork, countTemp, idx);
        }
    }

    public static byte[] encodeBytePayload(float ratio, String text, long value, long valueAlt, long value2, long value3, int count, int countAlt, EncryptionLevel level) {
        return encryptPackedCount(Float.floatToIntBits(ratio), text, value, valueAlt, value2, value3, count, countAlt, level);
    }

    public static long[] sha256Digest(String text, long value, long valueAlt, long value2, long value3) {
        long seed = value ^ valueAlt ^ value2 ^ value3;

        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(text.getBytes(StandardCharsets.UTF_8));
            md.update(encodeBigEndianLong(seed));
            byte[] digestBytes = md.digest();
            return new long[]{readBigEndianLong(digestBytes, 0), readBigEndianLong(digestBytes, 8)};
        } catch (NoSuchAlgorithmException algoEx) {
            throw new RuntimeException("SHA-256 missing", algoEx);
        }
    }

    private static int deriveThreeByteOperands(int count, int countAlt, int count2) {
        count &= 255;
        countAlt &= 255;
        int countNext = (count2 ^ count2 >>> 9) & 3;
        int countCur = (count | countAlt) - (count & countAlt) & 0xFF;
        int countPrev = count + countAlt - ((count & countAlt) << 1) & 0xFF;
        int countExtra = (count | countAlt) & ~(count & countAlt) & 0xFF;
        int countWork = (count & ~countAlt & 0xFF | ~count & 0xFF & countAlt) & 0xFF;
        return countCur & deriveTwoBitSelector(countNext, 0) | countPrev & deriveTwoBitSelector(countNext, 1) | countExtra & deriveTwoBitSelector(countNext, 2) | countWork & deriveTwoBitSelector(countNext, 3);
    }

    private static int deriveThreeByteOperandsSecondary(int count, int countAlt, int count2) {
        count &= 255;
        countAlt &= 255;
        int countNext = (count2 ^ count2 >>> 5) & 3;
        int countCur = (count ^ countAlt) + ((count & countAlt) << 1) & 0xFF;
        int countPrev = (count | countAlt) + (count & countAlt) & 0xFF;
        int countExtra = count - (~countAlt & 0xFF) - 1 & 0xFF;
        int countWork = (count + countAlt ^ 165 ^ 165) & 0xFF;
        return countCur & deriveTwoBitSelector(countNext, 0) | countPrev & deriveTwoBitSelector(countNext, 1) | countExtra & deriveTwoBitSelector(countNext, 2) | countWork & deriveTwoBitSelector(countNext, 3);
    }

    public static int deriveFourMasks(int count, int countAlt, int count2, int count3) {
        int countNext = count & 0xFF;
        int countCur = countAlt & 0xFF;
        int countPrev = (count2 >>> (count3 & 3) * 8 ^ count3 * 157 ^ 167) & 0xFF;
        int countExtra = (countPrev ^ count2 >>> 11) + count3 * 57 + 81 & 0xFF;
        int countWork = ((count2 >>> (count3 + 1 & 3) * 8) + count3 * 93 + 195 ^ count2 >>> 3) & 0xFF;
        int countTemp = (countWork + countPrev + (count2 >>> 19 & 0xFF) + count3 * 33 ^ 107) & 0xFF;
        int countSub = deriveThreeByteOperands(countNext, countPrev, count2 + count3);
        int countInner = deriveThreeByteOperands(countCur, countPrev, (count2 >>> 3) - count3);
        int countOuter = deriveThreeByteOperands(countSub, countInner, count2 >>> 11 ^ count3);
        countOuter = deriveThreeByteOperandsAlt(deriveThreeByteOperandsSecondary(countOuter, countExtra, (count2 >>> 17) + count3), countExtra, count2 >>> 23 ^ count3);
        countOuter = deriveThreeByteOperands(deriveThreeByteOperands(countOuter, countWork, count2 >>> 5 ^ count3 * 109), countWork, count2 >>> 13 ^ count3 * 195);
        int countAux = (count2 ^ count3 ^ countWork) & 7;
        int countFirst = (countOuter << countAux | countOuter >>> (8 - countAux & 7)) & 0xFF;
        countOuter = (countFirst >>> countAux | countFirst << (8 - countAux & 7)) & 0xFF;
        return deriveThreeByteOperandsAlt(deriveThreeByteOperandsSecondary(countOuter, countTemp, count2 >>> 2 ^ count3 * 17), countTemp, count2 >>> 29 ^ count3 * 123);
    }

    public static byte[] encryptAtHeavyLevel(float ratio, String text, long value, long valueAlt, long value2, long value3, int count, int countAlt) {
        return encodeBytePayload(ratio, text, value, valueAlt, value2, value3, count, countAlt, EncryptionLevel.HEAVY);
    }

    public static byte[] encodeBytePayload(long value, String text, long valueAlt, long value2, long value3, long value4, int count, int countAlt, EncryptionLevel level) {
        byte[] bytes = new byte[]{
                (byte) (value >>> 56),
                (byte) (value >>> 48),
                (byte) (value >>> 40),
                (byte) (value >>> 32),
                (byte) (value >>> 24),
                (byte) (value >>> 16),
                (byte) (value >>> 8),
                (byte) value
        };
        return encryptPayloadWithLevel(bytes, text, valueAlt, value2, value3, value4, count, countAlt, level);
    }

    private static int deriveThreeByteOperandsAlt(int count, int countAlt, int count2) {
        count &= 255;
        countAlt &= 255;
        int countNext = (count2 ^ count2 >>> 7) & 3;
        int countCur = (count ^ countAlt) - ((~count & 0xFF & countAlt) << 1) & 0xFF;
        int countPrev = count + (~countAlt & 0xFF) + 1 & 0xFF;
        int countExtra = (count - countAlt ^ 60 ^ 60) & 0xFF;
        int countWork = count + (~countAlt & 0xFF) - 255 & 0xFF;
        return countCur & deriveTwoBitSelector(countNext, 0) | countPrev & deriveTwoBitSelector(countNext, 1) | countExtra & deriveTwoBitSelector(countNext, 2) | countWork & deriveTwoBitSelector(countNext, 3);
    }
}
