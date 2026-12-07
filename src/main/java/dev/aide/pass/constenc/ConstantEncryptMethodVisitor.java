package dev.aide.pass.constenc;

import dev.aide.Main;
import dev.aide.util.AideLogger;
import dev.aide.util.ThrowingAction;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Type;
import org.objectweb.asm.commons.GeneratorAdapter;
import org.objectweb.asm.commons.Method;

import java.io.IOException;
import java.security.SecureRandom;
import java.util.concurrent.atomic.AtomicInteger;

public class ConstantEncryptMethodVisitor extends MethodVisitor {
    static final long PACK_XOR = -8306560040656073257L;
    static final long PACK_ADD = -3335678366873096957L;
    static final long TOKEN_XOR = -4658895280553007687L;
    static final long TOKEN_ADD = -7723592293110705685L;
    private static final int MAX_CLINIT_CONSTANTS = 500;
    private static final int ESTIMATED_BYTES_PER_ENCRYPTION = 40;
    private static final int SAFE_METHOD_SIZE_THRESHOLD = 60000;
    private static final int MAX_METHOD_SIZE = 65535;
    private final String nameOrTagSecondary;
    private final AtomicInteger counterTertiary;
    private final GeneratorAdapter stateValueSecondary;
    private final ThrowingAction stateValueTertiary;
    private final AtomicInteger counterSecondary;
    private final boolean flagTertiary;
    private final String nameOrTagQuaternary;
    private final String nameOrTag;
    private final String nameOrTagAuxiliary;
    private final AtomicInteger counter;
    private final ConstantPoolBuffer constantPool;
    private final long seedValue;
    private final SecureRandom secureRandom;
    private final boolean flagSecondary;
    private final int indexOrCountSecondary;
    private final ConstantEncryptionConfig stateValue;
    private final long[] seedWords;
    private final String nameOrTagTertiary;
    private final int indexOrCount;
    private boolean flag = false;

    public ConstantEncryptMethodVisitor(
            MethodVisitor mvAlt,
            int count,
            String text,
            String textAlt,
            String textNext,
            SecureRandom secureRandomAlt,
            String textCur,
            ConstantEncryptionConfig constantEncryptionConfig,
            ConstantPoolBuffer constantPoolBuffer,
            ThrowingAction throwingAction,
            AtomicInteger atomicInteger,
            AtomicInteger atomicIntegerAlt,
            boolean flagAlt,
            String textPrev,
            int countAlt,
            long[] longArray,
            AtomicInteger atomicIntegerNext
    ) {
        super(589824, mvAlt);
        this.nameOrTagQuaternary = textNext;
        this.nameOrTagTertiary = text;
        this.nameOrTagAuxiliary = textAlt;
        this.indexOrCount = count;
        this.stateValueSecondary = new GeneratorAdapter(mvAlt, count, text, textAlt);
        this.secureRandom = secureRandomAlt;
        this.nameOrTag = textCur;
        this.stateValue = constantEncryptionConfig;
        this.constantPool = constantPoolBuffer;
        this.stateValueTertiary = throwingAction;
        this.counterTertiary = atomicInteger;
        this.counterSecondary = atomicIntegerAlt;
        this.flagSecondary = Main.runtimeMemberNames[0].equals(text);
        this.flagTertiary = flagAlt;
        this.nameOrTagSecondary = textPrev;
        this.indexOrCountSecondary = countAlt;
        this.seedWords = longArray;
        this.counter = atomicIntegerNext;
        this.seedValue = XteaPayloadCipher.hashPayloadWithKey(textPrev, longArray[0], longArray[1], longArray[2], longArray[3], countAlt);
    }

    static long tokenTableOverflow(int count, ConstantTokenKind constantTokenKind, int countAlt, int countNext, int countCur, int countPrev, long seed) {
        if (count >= 0 && count < 268435456) {
            long seedAlt = packCountersToLong(count, constantTokenKind.ordinal(), countAlt, countNext, countCur, countPrev, seed);
            long seedNext = count & 268435455L | (constantTokenKind.ordinal() & 15L) << 28 | seedAlt << 32;
            return Long.rotateLeft(seedNext ^ -4658895280553007687L, 17) + -7723592293110705685L;
        } else {
            throw new IllegalStateException("Too many encrypted constants for token table: " + count);
        }
    }

    static boolean countersWithinBounds(int count, int countAlt, int count2, int count3) {
        return count >= 0 && count < 268435456 && countAlt >= 0 && countAlt < 65536 && count2 >= 0 && count2 < 4096 && count3 >= 0 && count3 < 256;
    }

    static long packFourBitFields(int count, int countAlt, int count2, int count3) {
        long seed = count & 268435455L;
        long seedAlt = countAlt & 65535L;
        long seedNext = count2 & 4095L;
        long seedCur = count3 & 255L;
        long seedPrev = seed | seedAlt << 28 | seedNext << 44 | seedCur << 56;
        seedPrev = Long.rotateLeft(seedPrev ^ -8306560040656073257L, 23);
        return seedPrev + -3335678366873096957L;
    }

    private static long computeMixedHashLong(long value) {
        long seed = value * -7046029254386353131L;
        seed = (seed ^ seed >>> 33) * -49064778989728563L;
        seed = (seed ^ seed >>> 33) * -4265267296055464877L;
        return seed ^ seed >>> 33;
    }

    static long packCountersToLong(int count, int countAlt, int count2, int count3, int count4, int count5, long value) {
        long seed = value ^ (long) count2 << 32 ^ count3 & 4294967295L ^ (long) count4 << 48 ^ (long) count5 << 16 ^ (long) countAlt << 8 ^ count;
        return computeMixedHashLong(seed) & 4294967295L;
    }

    private void computeProcessTargetItem(int count) throws IOException {
        int countAlt = this.counter.getAndIncrement();
        byte[] bytes = XteaPayloadCipher.encryptPackedCount(count, this.nameOrTagSecondary, this.seedWords[0], this.seedWords[1], this.seedWords[2], this.seedWords[3], this.indexOrCountSecondary, countAlt, this.stateValue.level());
        int countNext = this.constantPool.countMatchingItems(bytes);
        int countCur = this.constantPool.readSharedNativeState(new ConstantTokenEntry(ConstantTokenKind.INT, countNext, 4, this.indexOrCountSecondary, countAlt));
        this.stateValueSecondary.push(tokenTableOverflow(countCur, ConstantTokenKind.INT, countNext, 4, this.indexOrCountSecondary, countAlt, this.seedValue));
        this.stateValueSecondary.invokeStatic(Type.getType("L" + this.nameOrTag + ";"), new Method("p1", "(J)I"));
    }

    private void newReflectMethod(double dVal) throws IOException {
        int count = this.counter.getAndIncrement();
        byte[] bytes = XteaPayloadCipher.encodeBytePayload(dVal, this.nameOrTagSecondary, this.seedWords[0], this.seedWords[1], this.seedWords[2], this.seedWords[3], this.indexOrCountSecondary, count, this.stateValue.level());
        int countAlt = this.constantPool.countMatchingItems(bytes);
        int countNext = this.constantPool.readSharedNativeState(new ConstantTokenEntry(ConstantTokenKind.DOUBLE, countAlt, 8, this.indexOrCountSecondary, count));
        this.stateValueSecondary.push(tokenTableOverflow(countNext, ConstantTokenKind.DOUBLE, countAlt, 8, this.indexOrCountSecondary, count, this.seedValue));
        this.stateValueSecondary.invokeStatic(Type.getType("L" + this.nameOrTag + ";"), new Method("p4", "(J)D"));
    }

    private void advanceByteBudget() {
        this.counterTertiary.addAndGet(40);
        if (this.flagSecondary) {
            this.counterSecondary.incrementAndGet();
        }
    }

    private void newReflectMethodString(String text) throws IOException {
        int count = this.counter.getAndIncrement();
        byte[] bytes = XteaPayloadCipher.encryptUtf8Payload(text, this.nameOrTagSecondary, this.seedWords[0], this.seedWords[1], this.seedWords[2], this.seedWords[3], this.indexOrCountSecondary, count, this.stateValue.level());
        int countAlt = this.constantPool.countMatchingItems(bytes);
        int len = this.constantPool.readSharedNativeState(new ConstantTokenEntry(ConstantTokenKind.STRING, countAlt, bytes.length, this.indexOrCountSecondary, count));
        this.stateValueSecondary.push(tokenTableOverflow(len, ConstantTokenKind.STRING, countAlt, bytes.length, this.indexOrCountSecondary, count, this.seedValue));
        this.stateValueSecondary.invokeStatic(Type.getType("L" + this.nameOrTag + ";"), new Method("p0", "(J)Ljava/lang/String;"));
    }

    private boolean classifyInputType(Object input) {
        if (!(input instanceof String text)) {
            return input instanceof Number ? this.isLegacyClassVersion() : false;
        } else {
            int len = text.length();
            return len >= this.stateValue.minStringLength() && len <= this.stateValue.maxStringLength() && this.stateValue.encryptStrings();
        }
    }

    private void logDetailFailure(String text, IOException iOException) {
        if (iOException != null) {
            AideLogger.warn("{} in {}.{} — Detail: {}", text, this.nameOrTagQuaternary, this.nameOrTagTertiary, AideLogger.getThrowableDetail(iOException), iOException);
        } else {
            AideLogger.warn("{} in {}.{}", text, this.nameOrTagQuaternary, this.nameOrTagTertiary);
        }
    }

    @Override
    public void visitIntInsn(int count, int countAlt) {
        if (count != 16 && count != 17) {
            super.visitIntInsn(count, countAlt);
        } else if (!this.isLegacyClassVersion()) {
            super.visitIntInsn(count, countAlt);
        } else if (this.usedByVisitLdcInsn()) {
            if (!this.flag) {
                this.flag = true;
                this.logDetailFailure("Method size limit in " + this.nameOrTagQuaternary + Main.runtimeMemberNames[4] + this.nameOrTagTertiary, null);
            }

            super.visitIntInsn(count, countAlt);
        } else {
            try {
                this.computeProcessTargetItem(countAlt);
                this.stateValueTertiary.computeExecuteAction();
                this.advanceByteBudget();
            } catch (IOException ioEx) {
                this.logDetailFailure("Failed to encrypt BIPUSH/SIPUSH", ioEx);
                super.visitIntInsn(count, countAlt);
            }
        }
    }

    private boolean usedByVisitLdcInsn() {
        return this.flagSecondary && this.counterSecondary.get() >= 500 ? true : this.counterTertiary.get() >= 60000;
    }

    @Override
    public void visitLdcInsn(Object input) {
        if (!this.classifyInputType(input)) {
            super.visitLdcInsn(input);
        } else if (this.usedByVisitLdcInsn()) {
            if (!this.flag) {
                this.flag = true;
                this.logDetailFailure("Method size approaching limit, skipping encryption in " + this.nameOrTagQuaternary + Main.runtimeMemberNames[4] + this.nameOrTagTertiary, null);
            }

            super.visitLdcInsn(input);
        } else {
            try {
                if (input instanceof String text) {
                    this.newReflectMethodString(text);
                    this.stateValueTertiary.computeExecuteAction();
                    this.advanceByteBudget();
                } else if (input instanceof Integer integer) {
                    this.computeProcessTargetItem(integer);
                    this.stateValueTertiary.computeExecuteAction();
                    this.advanceByteBudget();
                } else if (input instanceof Long longValue) {
                    this.computeProcessTargetItem(longValue);
                    this.stateValueTertiary.computeExecuteAction();
                    this.advanceByteBudget();
                } else if (input instanceof Float floatValue) {
                    this.newReflectMethodShort(floatValue);
                    this.stateValueTertiary.computeExecuteAction();
                    this.advanceByteBudget();
                } else if (input instanceof Double doubleValue) {
                    this.newReflectMethod(doubleValue);
                    this.stateValueTertiary.computeExecuteAction();
                    this.advanceByteBudget();
                } else {
                    super.visitLdcInsn(input);
                }
            } catch (IOException ioEx) {
                this.logDetailFailure("Failed to encrypt constant", ioEx);
                super.visitLdcInsn(input);
            }
        }
    }

    private boolean locateEntry() {
        if ((this.indexOrCount & 8) == 0) {
            return false;
        } else if ((this.indexOrCount & 1280) != 0) {
            return false;
        } else {
            return !this.nameOrTagAuxiliary.endsWith("V") ? false : this.nameOrTagAuxiliary.indexOf(76) < 0 && this.nameOrTagAuxiliary.indexOf(91) < 0 && this.nameOrTagAuxiliary.indexOf(47) < 0;
        }
    }

    private boolean isLegacyClassVersion() {
        if (!this.stateValue.encryptNumbers()) {
            return false;
        } else {
            return this.flagTertiary ? false : !this.locateEntry();
        }
    }

    private void computeProcessTargetItem(long seed) throws IOException {
        int count = this.counter.getAndIncrement();
        byte[] bytes = XteaPayloadCipher.encodeBytePayload(seed, this.nameOrTagSecondary, this.seedWords[0], this.seedWords[1], this.seedWords[2], this.seedWords[3], this.indexOrCountSecondary, count, this.stateValue.level());
        int countAlt = this.constantPool.countMatchingItems(bytes);
        int countNext = this.constantPool.readSharedNativeState(new ConstantTokenEntry(ConstantTokenKind.LONG, countAlt, 8, this.indexOrCountSecondary, count));
        this.stateValueSecondary.push(tokenTableOverflow(countNext, ConstantTokenKind.LONG, countAlt, 8, this.indexOrCountSecondary, count, this.seedValue));
        this.stateValueSecondary.invokeStatic(Type.getType("L" + this.nameOrTag + ";"), new Method("p2", "(J)J"));
    }

    @Override
    public void visitInsn(int count) {
        boolean flagAlt = switch (count) {
            case 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 -> true;
            default -> false;
        };
        if (!flagAlt || !this.isLegacyClassVersion()) {
            super.visitInsn(count);
        } else if (this.usedByVisitLdcInsn()) {
            if (!this.flag) {
                this.flag = true;
                this.logDetailFailure("Method size limit reached in " + this.nameOrTagQuaternary + Main.runtimeMemberNames[4] + this.nameOrTagTertiary, null);
            }

            super.visitInsn(count);
        } else {
            try {
                switch (count) {
                    case 2:
                        this.computeProcessTargetItem(-1);
                        this.stateValueTertiary.computeExecuteAction();
                        break;
                    case 3:
                        this.computeProcessTargetItem(0);
                        this.stateValueTertiary.computeExecuteAction();
                        break;
                    case 4:
                        this.computeProcessTargetItem(1);
                        this.stateValueTertiary.computeExecuteAction();
                        break;
                    case 5:
                        this.computeProcessTargetItem(2);
                        this.stateValueTertiary.computeExecuteAction();
                        break;
                    case 6:
                        this.computeProcessTargetItem(3);
                        this.stateValueTertiary.computeExecuteAction();
                        break;
                    case 7:
                        this.computeProcessTargetItem(4);
                        this.stateValueTertiary.computeExecuteAction();
                        break;
                    case 8:
                        this.computeProcessTargetItem(5);
                        this.stateValueTertiary.computeExecuteAction();
                        break;
                    case 9:
                        this.computeProcessTargetItem(0L);
                        this.stateValueTertiary.computeExecuteAction();
                        break;
                    case 10:
                        this.computeProcessTargetItem(1L);
                        this.stateValueTertiary.computeExecuteAction();
                        break;
                    case 11:
                        this.newReflectMethodShort(0.0F);
                        this.stateValueTertiary.computeExecuteAction();
                        break;
                    case 12:
                        this.newReflectMethodShort(1.0F);
                        this.stateValueTertiary.computeExecuteAction();
                        break;
                    case 13:
                        this.newReflectMethodShort(2.0F);
                        this.stateValueTertiary.computeExecuteAction();
                        break;
                    case 14:
                        this.newReflectMethod(0.0);
                        this.stateValueTertiary.computeExecuteAction();
                        break;
                    case 15:
                        this.newReflectMethod(1.0);
                        this.stateValueTertiary.computeExecuteAction();
                        break;
                    default:
                        super.visitInsn(count);
                }

                this.advanceByteBudget();
            } catch (IOException ioEx) {
                this.logDetailFailure("Failed to encrypt constant opcode", ioEx);
                super.visitInsn(count);
            }
        }
    }

    private void newReflectMethodShort(float fVal) throws IOException {
        int count = this.counter.getAndIncrement();
        byte[] bytes = XteaPayloadCipher.encodeBytePayload(fVal, this.nameOrTagSecondary, this.seedWords[0], this.seedWords[1], this.seedWords[2], this.seedWords[3], this.indexOrCountSecondary, count, this.stateValue.level());
        int countAlt = this.constantPool.countMatchingItems(bytes);
        int countNext = this.constantPool.readSharedNativeState(new ConstantTokenEntry(ConstantTokenKind.FLOAT, countAlt, 4, this.indexOrCountSecondary, count));
        this.stateValueSecondary.push(tokenTableOverflow(countNext, ConstantTokenKind.FLOAT, countAlt, 4, this.indexOrCountSecondary, count, this.seedValue));
        this.stateValueSecondary.invokeStatic(Type.getType("L" + this.nameOrTag + ";"), new Method("p3", "(J)F"));
    }
}
