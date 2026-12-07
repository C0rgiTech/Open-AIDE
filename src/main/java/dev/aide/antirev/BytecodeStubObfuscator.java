package dev.aide.antirev;

import java.security.SecureRandom;
import java.util.List;

public class BytecodeStubObfuscator {
    private static final int[] ANTI_DEBUG_OPCODES = new int[]{173, 219, 208, 209, 210, 211, 212, 213};
    private static final int FAKE_OPCODE_START = 240;
    private static final int FAKE_OPCODE_END = 255;
    private final SecureRandom secureRandom;
    private final long seedValue;

    public BytecodeStubObfuscator(long value) {
        this.seedValue = value;
        this.secureRandom = new SecureRandom(encodeLittleEndianLong(value));
        this.noOpHook(value);
    }

    public byte[] encodeBytePayload(int count) {
        byte[] out = new byte[4];
        out[0] = (byte) -83;
        out[1] = (byte) (count & 0xFF);
        out[2] = (byte) ((count >> 8) & 0xFF);
        out[3] = (byte) this.secureRandom.nextInt(256);
        return out;
    }

    public int[] resolveInt(int count, int countAlt) {
        int[] out = new int[countAlt];
        for (int i = 0; i < countAlt; i++) {
            out[i] = i;
        }
        java.util.Random rng = new java.util.Random(this.seedValue ^ ((long) count * 0x9E3779B97F4A7C15L));
        for (int i = countAlt - 1; i > 0; i--) {
            int j = rng.nextInt(i + 1);
            int tmp = out[i];
            out[i] = out[j];
            out[j] = tmp;
        }
        long mul = 0x5DEECE66DL;
        long add = (long) count * 11L;
        for (int i = 0; i < countAlt; i++) {
            out[i] = (int) Math.abs(((long) out[i] * mul + add) % (long) countAlt);
        }
        for (int i = 0; i < countAlt - 1; i += 2) {
            if (((count >>> i) & 1) != 0) {
                int tmp = out[i];
                out[i] = out[i + 1];
                out[i + 1] = tmp;
            }
        }
        return out;
    }

    public int computeMixedHashInt(byte[] bytes, int count) {
        int h = 0xDEADBEEF ^ count;
        for (int i = 0; i < bytes.length; i++) {
            h ^= (bytes[i] & 0xFF) << ((i % 4) * 8);
            h = Integer.rotateLeft(h, 7);
        }
        return h;
    }

    public byte[] encodeBytePayload(int count, int countAlt) {
        int len = count + this.secureRandom.nextInt(countAlt - count + 1);
        byte[] out = new byte[len];
        for (int i = 0; i < len; i++) {
            out[i] = (byte) (FAKE_OPCODE_START + this.secureRandom.nextInt(FAKE_OPCODE_END - FAKE_OPCODE_START + 1));
        }
        return out;
    }

    public byte[] encodeBytePayloadAlt(int count) {
        byte[] out = new byte[6];
        out[0] = (byte) ANTI_DEBUG_OPCODES[count % ANTI_DEBUG_OPCODES.length];
        out[1] = (byte) (count & 0xFF);
        out[2] = (byte) ((count >> 8) & 0xFF);
        int val = 1 + this.secureRandom.nextInt(5);
        out[3] = (byte) (val & 0xFF);
        out[4] = (byte) ((val >> 8) & 0xFF);
        out[5] = (byte) ((val >> 16) & 0xFF);
        return out;
    }

    public void noOpHook(byte[] data, int count) {
        // observed to have no side effects on any Java-visible surface
    }

    byte[] padWithSixteenBytePrefix(byte[] data, int count) {
        byte[] out = new byte[16 + data.length];
        System.arraycopy(data, 0, out, 16, data.length);
        return out;
    }

    public byte[] encodeBytePayload(byte[] bytes, List<Integer> list) {
        byte[] out = java.util.Arrays.copyOf(bytes, bytes.length);
        for (int i = 0; i + 1 < list.size(); i += 2) {
            int start = list.get(i);
            int end = list.get(i + 1);
            if (end <= out.length && end > start) {
                for (int j = end - 1; j > start; j--) {
                    int k = start + this.secureRandom.nextInt(j - start + 1);
                    byte tmp = out[j];
                    out[j] = out[k];
                    out[k] = tmp;
                }
            }
        }
        return out;
    }

    public byte[] encodeBytePayloadAlt(int count, int countAlt) {
        byte[] out = new byte[countAlt];
        long state = this.seedValue ^ ((long) count * 0x517CC1B727220A95L);
        for (int i = 0; i < countAlt; i++) {
            state = state * 0x5DEECE66DL + 11L;
            state ^= state >>> 33;
            state *= 0xFF51AFD7ED558CCDL;
            state ^= state >>> 33;
            state *= 0xC4CEB9FE1A85EC53L;
            state ^= state >>> 33;
            out[i] = (byte) state;
        }
        return out;
    }

    byte[] encodeLittleEndianLong(long value) {
        return java.nio.ByteBuffer.allocate(8)
                .order(java.nio.ByteOrder.LITTLE_ENDIAN).putLong(value).array();
    }

    public byte[] encodeBytePayload(int count, boolean flag) {
        byte[] out = new byte[8];
        out[0] = (byte) -49;
        out[1] = (byte) (count & 0xFF);
        out[2] = (byte) ((count >> 8) & 0xFF);
        out[3] = (byte) (flag ? 1 : 0);
        int r = this.secureRandom.nextInt();
        out[4] = (byte) (r & 0xFF);
        out[5] = (byte) ((r >> 8) & 0xFF);
        out[6] = (byte) ((r >> 16) & 0xFF);
        out[7] = (byte) ((r >> 24) & 0xFF);
        return out;
    }

    byte[] buildMarkerBytes(int count) {
        return new byte[]{(byte) 0xCC, (byte) (count & 0xFF), (byte) ((count >> 8) & 0xFF)};
    }

    private void noOpHook(long value) {
        // observed to have no side effects on any Java-visible surface
    }
}
