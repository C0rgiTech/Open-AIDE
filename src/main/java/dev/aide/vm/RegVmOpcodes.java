package dev.aide.vm;

public final class RegVmOpcodes {
    public static final int HALT = 255;
    public static final int LSHR = 42;
    public static final int INVOKEVIRTUAL = 128;
    public static final int IREM = 20;
    public static final int NEWARRAY = 117;
    public static final int I2D = 66;
    public static final int IFLT = 98;
    public static final int PUSH = 1;
    public static final int L2D = 69;
    public static final int LXOR = 40;
    public static final int BASTORE = 93;
    public static final int LREM = 36;
    public static final int GETFIELD = 112;
    public static final int DRETURN = 164;
    public static final int LSUB = 33;
    public static final int ARRAYLEN = 119;
    public static final int IFNONNULL = 106;
    public static final int D2F = 75;
    public static final int IALOAD = 80;
    public static final int INVOKESPECIAL = 129;
    public static final int ARETURN = 165;
    public static final int LDCI64 = 147;
    public static final int LUSHR = 43;
    public static final int DASTORE = 91;
    public static final int DADD = 54;
    public static final int L2I = 67;
    public static final int UNSPILL = 4;
    public static final int IASTORE = 88;
    public static final int FNEG = 53;
    public static final int F2L = 71;
    public static final int MOV = 144;
    public static final int DMUL = 56;
    public static final int IXOR = 24;
    public static final int RETURN = 160;
    public static final int LDC = 145;
    public static final int DDIV = 57;
    public static final int IOR = 23;
    public static final int BALOAD = 85;
    public static final int I2F = 65;
    public static final int F2D = 72;
    public static final int IFLE = 101;
    public static final int IFGT = 100;
    public static final int DREM = 58;
    public static final int LOR = 39;
    public static final int DALOAD = 83;
    public static final int LALOAD = 81;
    public static final int FRETURN = 163;
    public static final int SALOAD = 87;
    public static final int IDIV = 19;
    public static final int L2F = 68;
    public static final int FASTORE = 90;
    public static final int NOP = 0;
    public static final int PUTSTATIC = 115;
    public static final int DSUB = 55;
    public static final int LADD = 32;
    public static final int CHECKCAST = 121;
    public static final int INSTANCEOF = 120;
    public static final int POP = 2;
    public static final int IF_ICMPNE = 103;
    public static final int FMUL = 50;
    public static final int LAND = 38;
    public static final int IUSHR = 27;
    public static final int TRAP = 240;
    public static final int IFNE = 97;
    public static final int ISHL = 25;
    public static final int DUP = 5;
    public static final int F2I = 70;
    public static final int FREM = 52;
    public static final int IF_ICMPEQ = 102;
    public static final int D2L = 74;
    public static final int CALOAD = 86;
    public static final int NEW = 116;
    public static final int FDIV = 51;
    public static final int INVOKESTATIC = 130;
    public static final int MODE_IMM32 = 2;
    public static final int IADD = 16;
    public static final int LSHL = 41;
    public static final int SWAP = 6;
    public static final int GOTO = 104;
    public static final int LNEG = 37;
    public static final int DNEG = 59;
    public static final int IRETURN = 161;
    public static final int AALOAD = 84;
    public static final int INVOKEINTERFACE = 131;
    public static final int CASTORE = 94;
    public static final int IFGE = 99;
    public static final int ANEWARRAY = 118;
    public static final int LRETURN = 162;
    public static final int SPILL = 3;
    public static final int SASTORE = 95;
    public static final int LMUL = 34;
    public static final int MODE_IMM8 = 1;
    public static final int LDIV = 35;
    public static final int MODE_REG = 0;
    public static final int IFEQ = 96;
    public static final int IFNULL = 105;
    public static final int I2L = 64;
    public static final int ISHR = 26;
    public static final int IAND = 22;
    public static final int ISUB = 17;
    public static final int FADD = 48;
    public static final int PUTFIELD = 113;
    public static final int LDCI32 = 146;
    public static final int GETSTATIC = 114;
    public static final int MODE_SPILL = 3;
    public static final int AASTORE = 92;
    public static final int LASTORE = 89;
    public static final int IMUL = 18;
    public static final int FALOAD = 82;
    public static final int FSUB = 49;
    public static final int INEG = 21;
    public static final int D2I = 73;

    private RegVmOpcodes() {
    }

    /* 原版 aide.ILi.iiio.OoioL(byte[], int, int) 是 native，负责把 int 按小端写进调用方数组。
       实测（work/behaviour/IiioProbe.java，原始 native 镜像 libaide_real.dll）：
         OoioL(buf,0,0x11223344) -> 44 33 22 11
         OoioL(buf,0,0x01020304) -> 04 03 02 01
         OoioL(buf,2,0x11223344) -> 00 00 44 33 22 11 00 00   （只写 off..off+3）
       即 data[off+i] = (byte)(v >>> (8*i))。 */
    public static void writeLittleEndianInt(byte[] data, int off, int value) {
        for (int i = 0; i < 4; i++) {
            data[off + i] = (byte) (value >>> (8 * i));
        }
    }

    /* 原版 aide.ILi.iiio.o0ii0(int,int,int) 是 native。用原始 native 镜像跑穷举真值表
       （a<16, b<64, c<256 = 262,144 行，work/reports/iiio-grid2.tsv）反推出唯一公式：
          (a & 7) | ((b & 7) << 3) | ((c & 3) << 6)
       即把三个字段按 3/3/2 位打包进一个字节（低 3 位取 a、3..5 位取 b、6..7 位取 c）。
       262,144 行全部吻合，0 例不符。 */
    public static int computePackThreeRegOperands(int a, int b, int c) {
        return (a & 7) | ((b & 7) << 3) | ((c & 3) << 6);
    }

    /* 原版 aide.ILi.iiio.o0Oio(int,int) 是 native，同样是寄存器打包：
          ((b & 0x1F) << 3) | (a & 7)
       低 3 位取 a、第 3..7 位取 b。1,024 行穷举（a<16, b<64）加 165 行边界值全部吻合。 */
    public static int computePackRegAndImmOperands(int a, int b) {
        return ((b & 0x1F) << 3) | (a & 7);
    }

    /* 同族的 aide.ILi.iiio.iiLO1(byte[], int, long)：实测
         iiLO1(buf,0,0x1122334455667788L) -> 88 77 66 55 44 33 22 11
       同样是小端，写 8 字节。 */
    public static void writeLittleEndianLong(byte[] data, int off, long value) {
        for (int i = 0; i < 8; i++) {
            data[off + i] = (byte) (value >>> (8 * i));
        }
    }

    public static int getDefaultConstantInt(int count) {
        return 3;
    }

}
