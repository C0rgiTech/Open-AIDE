package dev.aide.vm;

public final class DfvmOpcodes {
    public static final int OP_IREM = 20;
    public static final int OP_IXOR = 23;
    public static final int OP_DREM = 60;
    public static final int OP_IMUL = 18;
    public static final int OP_IFGT = 101;
    public static final int OP_GETSTATIC_L = 129;
    public static final int OP_LUSHR = 42;
    public static final int OP_RETURN = 144;
    public static final int OP_LOAD_LOCAL = 6;
    public static final int OP_CONST_F64 = 4;
    public static final int OP_LOR = 38;
    public static final int OP_IOR = 22;
    public static final int OP_LDIV = 35;
    public static final int OP_F2D = 88;
    public static final int OP_LNEG = 43;
    public static final int OP_L2I = 83;
    public static final int OP_LSHL = 40;
    public static final int OP_IFLE = 102;
    public static final int OP_L2D = 85;
    public static final int OP_D2I = 89;
    public static final int OP_LADD = 32;
    public static final int OP_ISUB = 17;
    public static final int OP_FCMPL = 65;
    public static final int OP_PUTSTATIC_A = 136;
    public static final int OP_IF_ACMPEQ = 109;
    public static final int OP_CONST_NULL = 5;
    public static final int OP_BZERO_LOCAL = 113;
    public static final int SZ_4 = 2;
    public static final int OP_LRETURN = 146;
    public static final int OP_ISHL = 24;
    public static final int OP_F2I = 86;
    public static final int OP_MADD_I = 28;
    public static final int OP_ISHR = 25;
    public static final int OP_INEG = 27;
    public static final int OP_IUSHR = 26;
    public static final int OP_CALL_NATIVE = 128;
    public static final int OP_IF_ICMPEQ = 103;
    public static final int OP_INC_LOCAL = 31;
    public static final int OP_GETSTATIC_A = 135;
    public static final int OP_TABLESWITCH = 115;
    public static final int OP_NOP_EXT = 9;
    public static final int OP_DCMPL = 67;
    public static final int OP_IDIV = 19;
    public static final int OP_DADD = 56;
    public static final int OP_FCMPG = 66;
    public static final int OP_DSUB = 57;
    public static final int OP_IFNULL = 111;
    public static final int OP_CONST_F32 = 3;
    public static final int OP_GETSTATIC_F = 131;
    public static final int OP_IFNE = 98;
    public static final int RK_OBJECT = 5;
    public static final int OP_MSUB_I = 29;
    public static final int OP_IF_ICMPLT = 105;
    public static final int OP_LOOP = 114;
    public static final int OP_IFLT = 99;
    public static final int OP_FRETURN = 147;
    public static final int OP_LSUB = 33;
    public static final int OP_LSHR = 41;
    public static final int OP_IF_ICMPNE = 104;
    public static final int OP_DDIV = 59;
    public static final int OP_LXOR = 39;
    public static final int OP_L2F = 84;
    public static final int OP_I2D = 82;
    public static final int SZ_2 = 1;
    public static final int OP_DNEG = 61;
    public static final int OP_FREM = 52;
    public static final int OP_FSUB = 49;
    public static final int OP_SWAP_N = 11;
    public static final int OP_I2C = 93;
    public static final int OP_LAND = 37;
    public static final int OP_D2F = 91;
    public static final int OP_PUTSTATIC_D = 134;
    public static final int OP_CMOV_I = 30;
    public static final int RK_LONG = 2;
    public static final int OP_CMOV_L = 46;
    public static final int OP_I2B = 92;
    public static final int OP_POP_N = 8;
    public static final int RK_FLOAT = 3;
    public static final int OP_FDIV = 51;
    public static final int OP_GETSTATIC_D = 133;
    public static final int RK_DOUBLE = 4;
    public static final int OP_LOOKUPSWITCH = 116;
    public static final int OP_I2F = 81;
    public static final int OP_I2L = 80;
    public static final int OP_CONST_I64 = 2;
    public static final int OP_IF_ICMPGE = 106;
    public static final int OP_CONST_I32 = 1;
    public static final int OP_MSUB_L = 45;
    public static final int RK_INT = 1;
    public static final int OP_INVOKESTATIC = 141;
    public static final int OP_GOTO = 96;
    public static final int OP_IAND = 21;
    public static final int OP_IF_ACMPNE = 110;
    public static final int OP_LMUL = 34;
    public static final int OP_IF_ICMPGT = 107;
    public static final int OP_KEY_MIX = 12;
    public static final int OP_FMUL = 50;
    public static final int OP_FADD = 48;
    public static final int OP_I2S = 94;
    public static final int OP_D2L = 90;
    public static final int OP_PUTSTATIC_F = 132;
    public static final int OP_PUTFIELD = 138;
    public static final int OP_IFEQ = 97;
    public static final int OP_LCMP = 64;
    public static final int OP_F2L = 87;
    public static final int OP_IRETURN = 145;
    public static final int OP_LDC_STRING = 142;
    public static final int OP_IFGE = 100;
    public static final int OP_LREM = 36;
    public static final int OP_NOP = 0;
    public static final int OP_GETSTATIC_I = 122;
    public static final int SZ_1 = 0;
    public static final int OP_STORE_LOCAL = 7;
    public static final int OP_FNEG = 53;
    public static final int RK_VOID = 0;
    public static final int OP_IFNONNULL = 112;
    public static final int OP_DUP_N = 10;
    public static final int OP_IADD = 16;
    public static final int OP_DMUL = 58;
    public static final int OP_MADD_L = 44;
    public static final int OP_ARETURN = 149;
    public static final int OP_DRETURN = 148;
    public static final int OP_PUTSTATIC_L = 130;
    public static final int SZ_8 = 3;
    public static final int OP_DCMPG = 68;
    public static final int OP_INVOKEVIRTUAL = 139;
    public static final int OP_INVOKESPECIAL = 140;
    public static final int OP_PUTSTATIC_I = 123;
    public static final int OP_IF_ICMPLE = 108;
    public static final int OP_GETFIELD = 137;

    private DfvmOpcodes() {
    }

    /**
     * Packs two 2-bit values into one nibble: the low two bits come from {@code var0}, bits 2-3 from
     * {@code var1}.
     * <p>
     * Sampled from the original native through the shipped library: a 16x16 grid over the low nibble of both
     * arguments, 23 boundary values (0, ±1, powers of two, MIN/MAX_VALUE) crossed with each other, and 40,000
     * fresh random full-width pairs all agree with {@code ((var1 & 3) << 2) | (var0 & 3)} - 40,785/40,785
     * samples (work/reports/o01ii-formula.txt). The runner-up candidates matched less than 60% of the same
     * samples, so the fit is not accidental. Confirmed again after the restore by differential sampling
     * against the native on disjoint inputs.
     */
    public static int computeIntResult(int count, int countAlt) {
        return ((countAlt & 3) << 2) | (count & 3);
    }

    /**
     * 原版 {@code OOLO0(I)I}：整型常量落进常量池时该用几字节宽度（返回 {@link #SZ_1}/{@link #SZ_2}/{@link #SZ_4}）。
     *
     * <p>配对依据：{@code aide.ILi.IO} 有 3 个同描述符 {@code (I)I} 的静态 native（{@code OOLO0}、{@code IIioI}、
     * {@code iLiO1L}），而唯一相关调用方 {@code aide.ILi.Oi1} 里只引用 {@code OOLO0:(I)I} 和 {@code o01ii:(II)I}，
     * 另两个零引用；字节码上下文（`emitConstantPoolRef` 后按宽度写值 + 记录跳过长度）与
     * {@code trash.aide.Oi1#emitIntConstantPoolRef} 逐条对应。
     *
     * <p>测量结论（137,334 组输入，0 不符）：返回值只在 -32768 / -128 / 128 / 32768 四个点变化，
     * 即 {@code [-128,127] -> SZ_1}、{@code [-32768,32767] -> SZ_2}、其余（含 Integer 两端）{@code -> SZ_4}。
     */
    public static int countMatchingItemsAlt(int count) {
        if (count >= -128 && count <= 127) {
            return SZ_1;
        }
        if (count >= -32768 && count <= 32767) {
            return SZ_2;
        }
        return SZ_4;
    }

    /**
     * 原版 {@code IIioI(I)I}：值是否落在「无符号字节」区间 {@code 0..255}（是则 0，否则 1）。
     *
     * <p>与原版的判定顺序对应：{@code 0} 表示「能用一个字节表达」，{@code 1} 表示不能。实测零集恰为
     * {@code 0..255}（无符号区间），所以不能写成「有符号字节」判定 —— 若用 {@code (byte) x == x}，
     * {@code -1} 会得 0，而实测 {@code IIioI(-1) = 1}。
     *
     * <p>证据（{@code work/reports/gap-numeric-model.md}）：输出集只有 {@code {0,1}}，唯一台阶在 0/256；
     * 留出验证 402,917 组 0 失配（其中 126 组落在字节档、102,996 组在区间外）。
     */
    public static int countMatchingItems(int count) {
        return (count & ~0xFF) != 0 ? 1 : 0;
    }

    /**
     * 原版 {@code iLiO1L(I)I}：在全部采样输入上恒为 0。
     *
     * <p>这是**采样结论，不是证明**：205,711 个互异输入（覆盖 {@code -2^31..2^31-1} 的 {@code [-70000,70000]}
     * 全段、所有 {@code ±2^k±1}、多组步长倍数、40,000 个均匀随机、位型边界）与 403,020 个留出输入全部返回 0，
     * 一个反例都没有。黑盒无法否证未采样的输入，要闭合必须静态分析 RVA {@code 0x2847890}；报告里如实标注了这一点。
     * 调用点上下文里它的返回值被当作「无额外偏移」使用，与恒 0 一致。
     */
    public static int computeIntResult(int count) {
        return 0;
    }

}
