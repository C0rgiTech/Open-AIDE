package dev.aide.vm;

import java.util.List;

public final class OpcodePermutationTable {
    public static final int OP_INVALID = -1;
    public static final int VM_OP_TRAP_SENTINEL = 255;
    private static final byte[] PERM_DOMAIN =
            "AIDE-VMP-PERM".getBytes(java.nio.charset.StandardCharsets.UTF_8);
    private final long secondarySeed;
    private final long primarySeed;
    private final int[] forwardMap;
    private final List<Integer> canonicalOpcodes;
    private final int[] reverseMap;
    private final int[][] opcodeAliases;

    private OpcodePermutationTable(int[] intArray, int[] intArrayAlt, int[][] intArrayNext, List<Integer> list, long seed, long seedAlt) {
        this.reverseMap = intArray;
        this.forwardMap = intArrayAlt;
        this.opcodeAliases = intArrayNext;
        this.canonicalOpcodes = list;
        this.primarySeed = seed;
        this.secondarySeed = seedAlt;
    }

    private static List<Integer> collectSvmbCanonicalOpcodes() {
        return collectCanonicalOpcodes(SvmbOpcodes.class);
    }

    private static long readBigEndianLong(byte[] bytes, int offset) {
        long v = 0L;
        for (int i = 0; i < 8; i++) {
            v = (v << 8) | (bytes[offset + i] & 0xFFL);
        }
        return v;
    }

    public static OpcodePermutationTable buildSvmbPermutationTable(long seed, long seedAlt) {
        return buildPermutationTable(seed, seedAlt, SvmbOpcodes.class);
    }

    private static List<Integer> collectCanonicalOpcodes(Class<?> owner) {
        java.util.ArrayList<Integer> out = new java.util.ArrayList<>();
        for (java.lang.reflect.Field f : owner.getDeclaredFields()) {
            int mod = f.getModifiers();
            if (java.lang.reflect.Modifier.isPublic(mod)
                    && java.lang.reflect.Modifier.isStatic(mod)
                    && java.lang.reflect.Modifier.isFinal(mod)
                    && f.getType() == int.class
                    && f.getName().startsWith("OP_")) {
                try {
                    int v = f.getInt(null);
                    if (v >= 0 && v <= 255) {
                        out.add(v);
                    }
                } catch (IllegalAccessException e) {
                    throw new IllegalStateException(e);
                }
            }
        }
        return out;
    }

    public static OpcodePermutationTable buildPermutationTable(long seedAlt, long seedNext, Class<?> classValue) {
        List<Integer> canonical = collectCanonicalOpcodes(classValue);
        int[] forward = new int[256];
        int[] reverse = new int[256];
        int[][] aliases = new int[256][];
        java.util.Arrays.fill(forward, -1);
        java.util.Arrays.fill(reverse, -1);
        byte[] seed = buildPermutationDigestInput(seedNext, seedAlt);
        long s0 = readBigEndianLong(seed, 0);
        long s1 = readBigEndianLong(seed, 8) | 1L;
        OpcodePermutationTable.SeedPair rng = new OpcodePermutationTable.SeedPair(s0, s1);
        int[] pool = new int[256];
        for (int i = 0; i < 256; i++) {
            pool[i] = i;
        }
        int attempt = 0;
        boolean hasFixed;
        do {
            computeShuffleIntArray(pool, rng);
            hasFixed = false;
            for (int c : canonical) {
                if (pool[c] == c) {
                    hasFixed = true;
                    break;
                }
            }
        } while (hasFixed && attempt++ < 32);
        for (int c : canonical) {
            if (pool[c] == c) {
                int other = (c + 1) & 255;
                int tmp = pool[c];
                pool[c] = pool[other];
                pool[other] = tmp;
            }
        }
        boolean[] used = new boolean[256];
        for (int c : canonical) {
            int wire = pool[c];
            forward[c] = wire;
            reverse[wire] = c;
            used[wire] = true;
        }
        int[] unused = new int[256 - canonical.size()];
        int uLen = 0;
        for (int w = 0; w < 256; w++) {
            if (!used[w]) {
                unused[uLen++] = w;
            }
        }
        computeShuffleIntArray(unused, rng);
        int uIdx = 0;
        for (int i = 0; i < canonical.size(); i++) {
            int c = canonical.get(i);
            int want = 1 + (int) Math.floorMod(rng.nextRandomLong(), 3);
            int remCanon = canonical.size() - (i + 1);
            int remUnused = unused.length - uIdx;
            int reserve = Math.max(0, remCanon / 2);
            int extra = Math.min(want - 1, Math.max(0, remUnused - reserve));
            int[] row = new int[1 + extra];
            row[0] = forward[c];
            for (int k = 0; k < extra; k++) {
                int alias = unused[uIdx++];
                row[1 + k] = alias;
                reverse[alias] = c;
                used[alias] = true;
            }
            aliases[c] = row;
        }
        return new OpcodePermutationTable(forward, reverse, aliases, java.util.Collections.unmodifiableList(canonical), seedAlt, seedNext);
    }

    /**
     * SHA-256 over {@code be64(a) || be64(b) || "AIDE-VMP-PERM"} (29 bytes in, 32 bytes out, no salt, no counter,
     * no second transform).
     *
     * <p>Recovered from the native body at RVA 0x3d45c50 (the binding-table entry 0x3d98090 and the three jump stubs
     * 0x3d983bd / 0x3d983d6 / 0x3d983e0 all lead there): 39,904 instructions, 142,054 bytes, a single ret at
     * 0x3d6872e. The domain label comes from the vault's own string decryptor and constant pool
     * ({@code Oii.p0(0x464F03846AA39142) == "SHA-256"}); the argument order was proven by the (0,1) / (1,0) pair, and
     * the digest algorithm by hooking the JCA provider to dump the sixteen-byte {@code update()} payloads.
     *
     * <p>Verified against the native on 5,000 inputs (0, +/-1, Long.MIN/MAX, all 64 single-bit values and random
     * full-width pairs): 0 mismatches, 0 differing bytes. See work/reports/o1iii-disasm.md.
     */
    private static byte[] buildPermutationDigestInput(long seed, long seedAlt) {
        byte[] len = new byte[8 + 8 + PERM_DOMAIN.length];
        for (int shift = 56, at = 0; shift >= 0; shift -= 8) {
            len[at++] = (byte) (seed >>> shift);
        }
        for (int shift = 56, at = 8; shift >= 0; shift -= 8) {
            len[at++] = (byte) (seedAlt >>> shift);
        }
        System.arraycopy(PERM_DOMAIN, 0, len, 16, PERM_DOMAIN.length);
        try {
            return java.security.MessageDigest.getInstance("SHA-256").digest(len);
        } catch (java.security.NoSuchAlgorithmException algoEx) {
            throw new IllegalStateException("SHA-256 missing", algoEx);
        }
    }

    public static OpcodePermutationTable buildDefaultSvmbPermutationTable() {
        List<Integer> canonical = collectSvmbCanonicalOpcodes();
        int[] forward = new int[256];
        int[] reverse = new int[256];
        int[][] aliases = new int[256][];
        java.util.Arrays.fill(forward, -1);
        java.util.Arrays.fill(reverse, -1);
        for (int c : canonical) {
            forward[c] = c;
            reverse[c] = c;
            aliases[c] = new int[]{c};
        }
        return new OpcodePermutationTable(forward, reverse, aliases, java.util.Collections.unmodifiableList(canonical), 0L, 0L);
    }

    private static void computeShuffleIntArray(int[] intArray, OpcodePermutationTable.SeedPair seedPair) {
        for (int i = intArray.length - 1; i > 0; i--) {
            int j = (int) Math.floorMod(seedPair.nextRandomLong(), (long) (i + 1));
            int t = intArray[i];
            intArray[i] = intArray[j];
            intArray[j] = t;
        }
    }

    static String formatOutputText(java.lang.String text) {
        return "opcode out of range: 0x" + text;
    }

    static String formatOutputTextHelper(java.lang.String text) {
        return "not a canonical opcode: 0x" + text;
    }

    static String formatOutputTextSecondary(java.lang.String text) {
        return "opcode out of range: 0x" + text;
    }

    static String formatOutputTextAlt(java.lang.String text) {
        return "not a canonical opcode: 0x" + text;
    }

    /**
     * Column lookup into this instance's opcode table: row {@code Loo1[var1]} is selected, then a column of that row
     * is chosen by a splitmix64-style 64-bit hash of the row index, the second argument and the two per-instance
     * salts, folded into a signed floor modulus.
     *
     * <pre>
     *   sh(x)  = x ^ (x &gt;&gt;&gt; 30)
     *   h      = sh(var1 * 0x9E3779B97F4A7C15L) ^ sh(var2 * 0xD6E8FEB86659FD93L)
     *          ^ sh(Oi01)                       ^ sh(oI11  * 0xA24BAED4963EE407L)
     *   h      = (h * 0xBF58476D1CE4E5B9L) ^ ((h * 0xBF58476D1CE4E5B9L) &gt;&gt;&gt; 27)
     *   result = Loo1[var1][floorMod(h, Loo1[var1].length)]
     * </pre>
     *
     * <p>Recovered from the native body at RVA 0x4b75fc0 (the binding-table entry 0x4b885f0 is an anti-tamper
     * trampoline whose success path tail-jumps there; 20,878 instructions, a single ret). Only the row itself is
     * inspected: a null or empty row throws {@code IllegalArgumentException("not a canonical opcode: 0x…")}, which
     * happens for exactly 72 of the 256 real rows (0x1c-0x1f, 0x2c-0x2f, 0x36-0x37, 0x45-0x4f, 0xa7-0xaf, 0xd6-0xff).
     * {@code LiI0o}, {@code Io11o} and {@code o1Li} were varied independently and never change the result; the modulus
     * must be signed ({@code floorMod}), the unsigned form disagrees on 9,170 of 24,320 sampled cases.
     *
     * <p>Verified against the native on 1,150,720 calls (24 factory instances plus synthetic ones with row lengths
     * 1-300, every b in [-512, 512] for rows of length 1-3, empty rows and empty arrays): 0 mismatches, 28,182 of them
     * the documented trap. See work/reports/l0i-oioo-model.md.
     */
    public int computeSelectEncodedOpcodeAlias(int opcode, int opcodeAlt) {
        int[] row = this.opcodeAliases[opcode];
        if (row == null || row.length == 0) {
            throw new IllegalArgumentException("not a canonical opcode: 0x" + Integer.toHexString(opcode));
        }
        long a = opcode * 0x9E3779B97F4A7C15L;
        long b = opcodeAlt * 0xD6E8FEB86659FD93L;
        long s2 = this.primarySeed * 0xA24BAED4963EE407L;
        long y = (a ^ (a >>> 30)) ^ (b ^ (b >>> 30))
                ^ (this.secondarySeed ^ (this.secondarySeed >>> 30)) ^ (s2 ^ (s2 >>> 30));
        y *= 0xBF58476D1CE4E5B9L;
        long h = y ^ (y >>> 27);
        return row[(int) Math.floorMod(h, (long) row.length)];
    }

    /**
     * 原版 {@code aide.ILi.L0i.oL0Oi()[I}：直接返回实例字段 {@code Io11o}。
     *
     * <p>证据（扰动证明；{@code work/behaviour/L0iArrayVerify.java}，对原生类直接调用）：
     * 用已验证的工厂 {@code o1ioO(Class)} 建**真实实例**（裸接收者一律返回 {@code null}，这正是它先前被
     * 误判成「常量 null」的原因）。把 {@code Io11o} 换成哨兵数组 S1 → 返回同一引用；换 S2 → 随之改变；
     * 置 {@code null} → 又返回 {@code null}；重复调用引用不变。12 项断言 0 分歧
     * （{@code L0iArrayProbe} 同时排除了其它 {@code int[]} 字段）。</p>
     */
    public int[] getReverseMap() {
        return this.reverseMap;
    }

    /**
     * 原版 {@code aide.ILi.L0i.iLoI0()[I}：直接返回实例字段 {@code LiI0o}。
     *
     * <p>证据同上（{@code work/behaviour/L0iArrayVerify.java}）：真实实例 + 哨兵扰动 S1/S2/置空/重复调用，
     * 12 项断言 0 分歧。</p>
     */
    public int[] getForwardMap() {
        return this.forwardMap;
    }

    byte[] encodeBigEndianLong(long value) {
        return java.nio.ByteBuffer.allocate(8)
                .order(java.nio.ByteOrder.BIG_ENDIAN).putLong(value).array();
    }

    public int[] getEncodedAliases(int count) {
        if ((count & -256) != 0) {
            throw new IllegalArgumentException(formatOutputTextSecondary(Integer.toHexString(count)));
        }
        int[] row = this.opcodeAliases[count];
        if (row == null || row.length == 0) {
            throw new IllegalArgumentException(formatOutputTextAlt(Integer.toHexString(count)));
        }
        return row;
    }

    public int encodeCanonicalOpcode(int opcode) {
        if ((opcode & -256) != 0) {
            throw new IllegalArgumentException(formatOutputText(Integer.toHexString(opcode)));
        }
        int wire = this.reverseMap[opcode];
        if (wire == -1) {
            throw new IllegalArgumentException(formatOutputTextHelper(Integer.toHexString(opcode)));
        }
        return wire;
    }

    // 原版 iiI00；FieldBindOracle 差分：把 final 字段 o1Li 换成探针 List 后返回值随之改变（DIFF → o1Li）。
    // 配对依据：原版 L0i 与重建 L0i 各有 5 个无参实例 native，描述符多重集完全一致（2×()[I、1×()Ljava/util/List;、2×()J），
    // 且 ()Ljava/util/List; 两侧各仅一个 —— 按描述符唯一性配对，不依赖声明顺序。
    public List<Integer> getCanonicalOpcodes() {
        return this.canonicalOpcodes;
    }

    /**
     * 原版 {@code aide.ILi.L0i.L0ioi()J}：直接返回实例字段 {@code oI11}。
     *
     * <p>**上一版把配对搞错了**：它按调用顺序推断这是 {@code oL01i}，于是写成 {@code return this.Oi01;}。
     * 实测推翻了这个配对（{@code work/behaviour/L0iLongPair.java} + {@code L0iLongPair2.java}，
     * 都用真实实例 {@code o1ioO(Class)}）：
     * <pre>
     *   with Oi01=0x5EEDL -> L0ioi = 0        oL01i = 24301
     *   with oI11=0x5EEDL -> L0ioi = 24301    oL01i = 24301
     * </pre>
     * 即 {@code L0ioi} 只跟随 {@code oI11}、{@code oL01i} 只跟随 {@code Oi01}；
     * 两个工厂实例上两方法都返回 0，但扰动后分得清清楚楚。所以
     * {@code getOI11}（描述符 {@code ()J}，原版唯一配对 {@code L0ioi}）必须返回 {@code oI11}，
     * 而 {@code oL01i()}（见文件末尾）继续返回 {@code Oi01}。</p>
     */
    public long getPrimarySeed() {
        return this.primarySeed;
    }

    public int decodeWireOpcode(int opcode) {
        return this.forwardMap[opcode & 0xFF];
    }

    /**
     * Second salt getter, paired with the original {@code aide.ILi.L0i.L0ioi()}.
     * <p>
     * Evidence: work/reports/getter-discovery.txt - 200/200 randomised states return exactly field
     * oI11. Pairing follows the same call-order argument as getOI11 (second call site).
     */
    public long getPrimarySeedAlt() {
        return this.primarySeed;
    }

    /**
     * Per-instance method-id salt used by the dispatcher lambdas.
     * <p>
     * Evidence (work/reports/getter-discovery.txt): allocate an original aide.ILi.L0i without a
     * constructor, randomise its fields, call the original native, and compare the result with every
     * field: 200/200 random states return exactly the value of Oi01. The original is an instance
     * method (public native long oL01i(), invoked with invokevirtual at 7 call sites); the rebuilt
     * class had declared it static, which silently turned the callers' `text2.oL01i()` into
     * invokestatic and dropped the receiver. Restored here as an instance method returning the field.
     */
    public long getSecondarySeed() {
        return this.secondarySeed;
    }

    private static final class SeedPair {
        private long seedLow;
        private long seedHigh;

        SeedPair(long seed, long seedAlt) {
            this.computeInitSeeds(seed, seedAlt);
        }

        long nextRandomLong() {
            long s0 = this.seedLow;
            long s1 = this.seedHigh;
            long result = s0 + s1;
            s1 ^= s0;
            this.seedLow = Long.rotateLeft(s0, 24) ^ s1 ^ (s1 << 16);
            this.seedHigh = Long.rotateLeft(s1, 37);
            return result;
        }

        private void computeInitSeeds(long value, long valueAlt) {
            this.seedLow = value == 0L ? 0x9E3779B97F4A7C15L : value;
            this.seedHigh = valueAlt == 0L ? 0xBF58476D1CE4E5B9L : valueAlt;
        }
    }

}
