package dev.aide.vm;

public final class VmCryptoPrimitives {
    public static final int BLOCK_SIZE = 64;
    private static final int XTEA_ROUNDS = 96;
    private static final int DELTA = -1640531527;
    private static final byte[] CHAIN_DOMAIN =
            "AIDE-VMP-CHAIN".getBytes(java.nio.charset.StandardCharsets.UTF_8);
    private static final byte[] CHAIN_OPS_DOMAIN =
            "AIDE-VMP-CHAIN-OPS".getBytes(java.nio.charset.StandardCharsets.UTF_8);
    private static final byte[] KDF_DOMAIN = "AIDE-VMP-BC".getBytes(java.nio.charset.StandardCharsets.UTF_8);

    private VmCryptoPrimitives() {
    }

    private static void noOpSeedHook(long value, long valueAlt, long value2, byte[] data) {
        // observed to have no side effects on any Java-visible surface
    }

    private static long splitMix64(long value) {
        long z = value;
        z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
        z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
        return z ^ (z >>> 31);
    }

    /**
     * Reconstructed from {@code aide.ILi.iOi.Ioi01o(Laide/ILi/iOi$Li0i;I)J}:
     * {@code var0.o1iI[(var1 >>> 1) & 7] ^ ((long) var1 * -4417276706812531889L)}.
     */
    private static long deriveByteKeyAtIndex(VmCryptoPrimitives.VmKeyState vmKeyState, int count) {
        return vmKeyState.roundKeys[(count >>> 1) & 7] ^ ((long) count * -4417276706812531889L);
    }

    private static void noOpSeedHook(byte[] data, int count, int countAlt, long value, long valueAlt, long value2, byte[] dataAlt, int count2) {
        // observed to have no side effects on any Java-visible surface
    }

    /**
     * Reconstructed from {@code aide.ILi.iOi.LI0i(II)I}: 8-bit rotate right without pre-masking operands.
     */
    private static int computeRotateByteRight(int count, int countAlt) {
        return ((count >>> countAlt) | (count << (8 - countAlt))) & 0xFF;
    }

    /**
     * Reconstructed from {@code aide.ILi.iOi.IiOIi([BJIJ)[B} (DLL body RVA 0x4bfbf90):
     * derives an 8-word {@link Li0i} key chain via {@link #io1ii(long, int, long)}, initializes two
     * 64-bit state accumulators {@code s0}/{@code s1} salted with {@code var0.length}, runs 4 rounds of
     * {@link #Io1L(int, int, int)} per byte, XORs with {@code splitMix64(s0 ^ s1 ^ i * 0xA24BAED4963EE407L)},
     * and advances {@code s0}/{@code s1} from the plaintext and ciphertext bytes.
     */
    public static byte[] computeDecryptVmBytecode(byte[] bytes, long seed, int count, long seedAlt) {
        VmKeyState chain = deriveVmKeyState(seed, count, seedAlt);
        byte[] out = new byte[bytes.length];
        long s0 = chain.getStateWordZero() ^ ((long) bytes.length * 0x9E3779B97F4A7C15L);
        long s1 = chain.getStateWordOne() ^ ((long) bytes.length * 0xD6E8FEB86659FD93L);
        for (int i = 0; i < bytes.length; i++) {
            int p = bytes[i] & 0xFF;
            int v = p;
            for (int r = 0; r < 4; r++) {
                v = applyByteRoundTransform(v, chain.computeSelectThreeBitLane(r), chain.computeIndexedMixByte(r, i));
            }
            long mask = splitMix64(s0 ^ s1 ^ ((long) i * 0xA24BAED4963EE407L));
            int cbyte = (v ^ (int) mask) & 0xFF;
            out[i] = (byte) cbyte;
            s0 = Long.rotateLeft(s0 ^ ((long) cbyte << 8) ^ (long) p ^ chain.computeMixWithStateWordThree(deriveByteKeyAtIndex(chain, i)), (i & 15) + 7);
            s1 = splitMix64(s1 + ((long) p << (i * 8)) + ((long) (i + 1) * 0x9E3779B185EBCA87L));
        }
        return out;
    }

    /**
     * Two-stage SHA-256 chain over {@code (a, b, c)} returning eight big-endian 64-bit words.
     *
     * <pre>
     *   d1 = SHA-256("AIDE-VMP-CHAIN"     || be64(a) || be32(b) || be64(c))
     *   d2 = SHA-256("AIDE-VMP-CHAIN-OPS" || d1      || be64(a ^ c))
     *   out[i] = big-endian word i of (d1 || d2), i in 0..7
     * </pre>
     *
     * <p>Recovered from the native body at RVA 0x550d910 (the binding-table entry 0x554afc0 is an anti-tamper
     * trampoline whose gate at 0x550d820 tags 0xc / line 0x627 / xor 0x9adf3677 / bound 0xf6). The two domain
     * labels and the eight-word output width were recovered by replaying the vault's own string and integer
     * decryptors (work/behaviour/OiiDecryptProbe.java, skipping only the verifyCaller whitelist). Verified against the
     * native on 1,500 inputs x 8 words (0 mismatches, including 0, -1 and Long.MIN/MAX); see
     * work/reports/il-ioi-disasm.md and work/reports/il-ioi-differential.txt.
     */
    public static VmCryptoPrimitives.VmKeyState deriveVmKeyState(long seed, int count, long seedAlt) {
        byte[] first = new byte[CHAIN_DOMAIN.length + 8 + 4 + 8];
        System.arraycopy(CHAIN_DOMAIN, 0, first, 0, CHAIN_DOMAIN.length);
        int at = CHAIN_DOMAIN.length;
        for (int shift = 56; shift >= 0; shift -= 8) {
            first[at++] = (byte) (seed >>> shift);
        }
        for (int shift = 24; shift >= 0; shift -= 8) {
            first[at++] = (byte) (count >>> shift);
        }
        for (int shift = 56; shift >= 0; shift -= 8) {
            first[at++] = (byte) (seedAlt >>> shift);
        }
        byte[] d1 = sha256(first);

        long mixed = seed ^ seedAlt;
        byte[] second = new byte[CHAIN_OPS_DOMAIN.length + d1.length + 8];
        System.arraycopy(CHAIN_OPS_DOMAIN, 0, second, 0, CHAIN_OPS_DOMAIN.length);
        System.arraycopy(d1, 0, second, CHAIN_OPS_DOMAIN.length, d1.length);
        at = CHAIN_OPS_DOMAIN.length + d1.length;
        for (int shift = 56; shift >= 0; shift -= 8) {
            second[at++] = (byte) (mixed >>> shift);
        }
        byte[] d2 = sha256(second);

        long[] words = new long[8];
        for (int word = 0; word < words.length; word++) {
            byte[] source = word < 4 ? d1 : d2;
            int offset = (word & 3) * 8;
            long value = 0L;
            for (int byteIndex = 0; byteIndex < 8; byteIndex++) {
                value = value << 8 | source[offset + byteIndex] & 0xFFL;
            }
            words[word] = value;
        }
        return new VmCryptoPrimitives.VmKeyState(words);
    }

    private static byte[] sha256(byte[] bytes) {
        try {
            return java.security.MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch (java.security.NoSuchAlgorithmException algoEx) {
            throw new IllegalStateException("SHA-256 missing", algoEx);
        }
    }

    /**
     * Reconstructed from {@code aide.ILi.iOi.Io1L(III)I}: 8-operation byte S-box selected by {@code var1 & 7}.
     */
    private static int applyByteRoundTransform(int count, int countAlt, int countNext) {
        int v = count & 0xFF;
        int k = countNext & 0xFF;
        switch (countAlt & 7) {
            case 0:
                return v ^ k;
            case 1:
                return (v + k) & 0xFF;
            case 2:
                return (v - k) & 0xFF;
            case 3:
                return computeRotateByteLeft(v, (k & 7) + 1);
            case 4:
                return computeRotateByteRight(v, (k & 7) + 1);
            case 5:
                return (~v) & 0xFF;
            case 6:
                return (k - v) & 0xFF;
            case 7:
                return Integer.reverse(v) >>> 24;
            default:
                return v;
        }
    }

    /**
     * Reconstructed from {@code aide.ILi.iOi.I0i1i(II)I}: 8-bit rotate left without pre-masking operands.
     */
    private static int computeRotateByteLeft(int count, int countAlt) {
        return ((count << countAlt) | (count >>> (8 - countAlt))) & 0xFF;
    }

    /**
     * Encrypts/decrypts {@code var0} with XTEA-96 in counter mode over 64-byte blocks.
     *
     * <p>Recovered from the native body at RVA 0x44d23f0 (the binding-table entry points at an anti-tamper
     * trampoline; the real body is the preceding function, see work/reports/i10lo-disasm.md). Layout: every
     * 64-byte block pulls its key material from {@link #O0iioO(long, int, int)} as
     * {@code {k0, k1, counter}} with the block index as the third argument, then encrypts the eight
     * consecutive counters {@code counter..counter+7} with a 96-round XTEA core keyed by
     * {@code (k0>>>32, k0, k1>>>32, k1)}, and XORs the big-endian output into the data. The trailing partial
     * block is truncated byte-wise (no padding), so the result always has the same length as the input.
     * The third argument is a salt mixed into the key schedule, not a length. Despite the name, the blocks are
     * independent (counter mode), not chained.
     *
     * <p>Matches the native implementation on 2,100 sampled inputs (0 mismatches, lengths
     * 0/1/7/8/9/16/17/63/64/65/1000 plus random).
     */
    public static byte[] computeXteaCtrCryptPayload(byte[] bytes, long seed, int count) {
        if (bytes == null) {
            return null;
        }
        byte[] out = new byte[bytes.length];
        for (int base = 0; base < bytes.length; base += BLOCK_SIZE) {
            long[] longArray = deriveXteaKeysKdf(seed, count, base / BLOCK_SIZE);
            long k0 = longArray[0];
            long k1 = longArray[1];
            long counter = longArray[2];
            int end = Math.min(base + BLOCK_SIZE, bytes.length);
            for (int word = 0; word < 8; word++) {
                byte[] keystream = xteaBlock(counter + word, k0, k1);
                int offset = base + word * 8;
                for (int j = 0; j < 8; j++) {
                    int at = offset + j;
                    if (at < end) {
                        out[at] = (byte) (bytes[at] ^ keystream[j]);
                    }
                }
            }
        }
        return out;
    }

    /**
     * One 96-round XTEA block over the two halves of {@code counter}, big-endian output.
     */
    private static byte[] xteaBlock(long counter, long k0, long k1) {
        int v0 = (int) (counter >>> 32);
        int v1 = (int) counter;
        int[] subkey = {(int) (k0 >>> 32), (int) k0, (int) (k1 >>> 32), (int) k1};
        int sum = 0;
        for (int round = 0; round < XTEA_ROUNDS; round++) {
            v0 += (((v1 << 4) ^ (v1 >>> 5)) + v1) ^ (sum + subkey[sum & 3]);
            sum += DELTA;
            v1 += (((v0 << 4) ^ (v0 >>> 5)) + v0) ^ (sum + subkey[(sum >>> 11) & 3]);
        }
        byte[] out = new byte[8];
        out[0] = (byte) (v0 >>> 24);
        out[1] = (byte) (v0 >>> 16);
        out[2] = (byte) (v0 >>> 8);
        out[3] = (byte) v0;
        out[4] = (byte) (v1 >>> 24);
        out[5] = (byte) (v1 >>> 16);
        out[6] = (byte) (v1 >>> 8);
        out[7] = (byte) v1;
        return out;
    }

    /**
     * Key-derivation token: SHA-256 over the domain label followed by the seed, a and b, each big-endian
     * (8 + 4 + 4 = 16 bytes), returning the first 24 digest bytes as three big-endian longs.
     *
     * <p>Recovered from the disassembly of the native implementation at RVA 0x8041140 (see
     * work/reports/o0iioo-disasm.md); the digest label was recovered by re-running the vault's own string
     * decryptor (work/behaviour/OiiDecryptProbe.java). Despite living next to the XTEA fields in this class it
     * is not an XTEA derivative. Matches the native implementation on 5,000 sampled inputs (0 mismatches,
     * including 0, -1, Long.MIN/MAX and Integer.MIN/MAX).
     */
    public static long[] deriveXteaKeysKdf(long seed, int a, int b) {
        byte[] len = new byte[KDF_DOMAIN.length + 16];
        System.arraycopy(KDF_DOMAIN, 0, len, 0, KDF_DOMAIN.length);
        int at = KDF_DOMAIN.length;
        for (int shift = 56; shift >= 0; shift -= 8) {
            len[at++] = (byte) (seed >>> shift);
        }
        for (int shift = 24; shift >= 0; shift -= 8) {
            len[at++] = (byte) (a >>> shift);
        }
        for (int shift = 24; shift >= 0; shift -= 8) {
            len[at++] = (byte) (b >>> shift);
        }
        byte[] digest;
        try {
            digest = java.security.MessageDigest.getInstance("SHA-256").digest(len);
        } catch (java.security.NoSuchAlgorithmException algoEx) {
            throw new IllegalStateException("SHA-256 missing", algoEx);
        }
        long[] words = new long[3];
        for (int word = 0; word < 3; word++) {
            long value = 0L;
            for (int byteIndex = 0; byteIndex < 8; byteIndex++) {
                value = value << 8 | digest[word * 8 + byteIndex] & 0xFFL;
            }
            words[word] = value;
        }
        return words;
    }

    /**
     * Reconstructed from {@code aide.ILi.iOi.LoIoo(I)[B}: big-endian 4-byte encoding of {@code var0}.
     */
    private static byte[] encodeBigEndianInt(int count) {
        return new byte[]{(byte) (count >>> 24), (byte) (count >>> 16), (byte) (count >>> 8), (byte) count};
    }

    /**
     * Reconstructed from {@code aide.ILi.iOi.LioIi([BI)J}: big-endian 8-byte decode at offset {@code var1}.
     */
    private static long readBigEndianLong(byte[] bytes, int offset) {
        long v = 0L;
        for (int i = 0; i < 8; i++) {
            v = (v << 8) | (bytes[offset + i] & 0xFFL);
        }
        return v;
    }

    byte[] encodeBigEndianLong(long value) {
        return java.nio.ByteBuffer.allocate(8)
                .order(java.nio.ByteOrder.BIG_ENDIAN).putLong(value).array();
    }

    long finalizeSplitMixWord(long value) {
        long z = value;
        z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
        z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
        return z ^ (z >>> 31);
    }

    public static final class VmKeyState {
        final long[] roundKeys;

        VmKeyState(long[] longArray) {
            this.roundKeys = longArray;
        }

        /**
         * Reconstructed from {@code aide.ILi.iOi$Li0i.o1oi()J}: returns {@code this.o1iI[3]}.
         */
        public long getStateWordThree() {
            return this.roundKeys[3];
        }

        /**
         * Reconstructed from {@code aide.ILi.iOi$Li0i.i0ii0()J}: returns {@code this.o1iI[1]}.
         */
        public long getStateWordOne() {
            return this.roundKeys[1];
        }

        /**
         * Reconstructed from {@code aide.ILi.iOi$Li0i.OiILi(II)I}:
         * {@code (int) (splitMix64(o1iI[4 + (var1 & 3)] ^ var2 * -3372029247567499371L ^ var1 * -7046029254386353131L) & 0xFFL)}.
         */
        int computeIndexedMixByte(int count, int countAlt) {
            return (int) (splitMix64(
                    this.roundKeys[4 + (count & 3)]
                            ^ ((long) countAlt * -3372029247567499371L)
                            ^ ((long) count * -7046029254386353131L)
            ) & 0xFFL);
        }

        /**
         * Returns a defensive copy of the table (原始名 {@code LI11i}).
         *
         * <p>Measured with a synthetic receiver whose {@code o1iI} table is {@code [11,22,33,44]}: two consecutive
         * calls returned two <em>different</em> array instances ({@code r1 == r2} was false, {@code r1 == o1iI} false)
         * with equal contents, and writing {@code r1[0] = 999} left both the field and the second result at 11.
         * So the native clones the array instead of handing it out.
         */
        public long[] copyStateWords() {
            return this.roundKeys.clone();
        }

        /**
         * Reconstructed from {@code aide.ILi.iOi$Li0i.i10Io(J)J}: {@code splitMix64(var1 ^ this.o1iI[3])}.
         */
        long computeMixWithStateWordThree(long seed) {
            return splitMix64(seed ^ this.roundKeys[3]);
        }

        /**
         * Reconstructed from {@code aide.ILi.iOi$Li0i.iiL00(I)I}: {@code (int) ((o1iI[4 + (var1 & 3)] >>> ((var1 * 11) & 63)) & 7L)}.
         */
        int computeSelectThreeBitLane(int count) {
            return (int) ((this.roundKeys[4 + (count & 3)] >>> ((count * 11) & 63)) & 7L);
        }

        /**
         * Reconstructed from {@code aide.ILi.iOi$Li0i.iLOiL()J}: returns {@code this.o1iI[0]}.
         */
        public long getStateWordZero() {
            return this.roundKeys[0];
        }

        /**
         * Reconstructed from {@code aide.ILi.iOi$Li0i.oioO1()J}: returns {@code this.o1iI[2]}.
         */
        public long getStateWordTwo() {
            return this.roundKeys[2];
        }

    }
}
