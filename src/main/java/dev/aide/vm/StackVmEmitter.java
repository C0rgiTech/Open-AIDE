package dev.aide.vm;

import dev.aide.Main;
import dev.aide.model.ClassMetadataEntry;
import dev.aide.model.MethodAccessFlags;
import dev.aide.nativegen.NativeCodegenSupport;
import dev.aide.nativegen.NativeCompilationSession;
import dev.aide.nativegen.NativeSourceShardManager;
import dev.aide.nativegen.NativeStringObfuscator;
import dev.aide.util.AideLogger;
import org.objectweb.asm.Label;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.*;
import org.objectweb.asm.tree.analysis.*;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.Map.Entry;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

public class StackVmEmitter {
    private static final AtomicInteger METHOD_COUNTER = new AtomicInteger();
    private final AtomicInteger totalEmittedCount;
    private final AtomicInteger unsupportedCount;
    private final AtomicInteger counter;
    private final AtomicInteger counterQuaternary;
    private final int paddingMax;
    private final boolean stackIntegrityChecks;
    private final AtomicInteger compiledMethodCount;
    private final int maxRegisters;
    private final int paddingMin;
    private final AtomicInteger counterTertiary;
    private final long polymorphicSeed;
    private final AtomicInteger fallbackCount = new AtomicInteger();
    private final Set<Integer> emittedOpcodeSet;
    private final AtomicInteger skippedCount;
    private final boolean encryptedBytecodeEnabled;
    private final AtomicLong longCounter;
    private final AtomicLong totalBytecodeBytes;
    private final AtomicInteger emittedInstructionsCount;
    private final int maxBytecodeSize;
    private final boolean polymorphicDispatcher;
    private final AtomicInteger counterSecondary;
    private volatile long licenseSaltMask;
    private volatile String lastFailureReason;
    private volatile Map<String, MethodNode> methodMap;

    public StackVmEmitter(int count, int countAlt, int count2, int count3) {
        this(count, countAlt, count2, count3, false, 0L, false, false);
    }

    public StackVmEmitter(int count, int countAlt, int count2, int count3, boolean flag, long value, boolean flagAlt, boolean flag2) {
        this.compiledMethodCount = new AtomicInteger();
        this.totalBytecodeBytes = new AtomicLong();
        this.longCounter = new AtomicLong();
        this.emittedInstructionsCount = new AtomicInteger();
        this.unsupportedCount = new AtomicInteger();
        this.skippedCount = new AtomicInteger();
        this.counterTertiary = new AtomicInteger();
        this.counter = new AtomicInteger();
        this.counterSecondary = new AtomicInteger();
        this.totalEmittedCount = new AtomicInteger();
        this.counterQuaternary = new AtomicInteger();
        this.emittedOpcodeSet = ConcurrentHashMap.newKeySet();
        this.methodMap = Collections.emptyMap();
        this.lastFailureReason = "none";
        this.licenseSaltMask = 0L;
        this.maxRegisters = Math.min(count, 255);
        this.maxBytecodeSize = Math.max(countAlt, 1024);
        this.paddingMin = Math.max(0, count2);
        this.paddingMax = Math.max(this.paddingMin, count3);
        this.polymorphicDispatcher = flag;
        this.polymorphicSeed = value;
        this.encryptedBytecodeEnabled = flagAlt && flag;
        this.stackIntegrityChecks = flag2;
    }

    public StackVmEmitter(int count, int countAlt, int count2, int count3, boolean flag, long value) {
        this(count, countAlt, count2, count3, flag, value, false, false);
    }

    public StackVmEmitter(int count, int countAlt, int count2, int count3, boolean flag, long value, boolean flagAlt) {
        this(count, countAlt, count2, count3, flag, value, flagAlt, false);
    }

    private static int reportNegativeLocal(StackVmEmitter.EmitContext emitContext, int count) {
        if (count < 0) {
            throw new StackVmEmitter.StackVmLiftException("negative local");
        } else {
            reportSlotOverflow(emitContext, count + 1);
            int countAlt = emitContext.indexTable[count];
            if (countAlt >= 0 && countAlt <= 255) {
                return countAlt;
            } else {
                throw new StackVmEmitter.StackVmLiftException("vm local slot overflow");
            }
        }
    }

    private static void emitInterfaceFieldText(StringBuilder builder, int count, int countAlt, String text, String textAlt, int count2) {
        appendFormattedSection(builder, "vmp_if_", count, countAlt, text, textAlt, count2);
    }

    private static void emitFramePushInstruction(StackVmEmitter.EmitContext emitContext, int count) {
        emitContext.entriesInternal.add(new StackVmEmitter.BytecodePatchSpan(emitContext.bytecodeBuffer.size(), 2));
        writeIntLittleEndian(emitContext.bytecodeBuffer, count);
    }

    private static void emitMethodRefPrefix(StringBuilder builder, int count, int countAlt, String text) {
        emitDecCstrCtxCall(builder, "vmp_mr_", count, countAlt, text);
    }

    private static String toHex8(int count) {
        return "0x" + String.format("%08X", count);
    }

    private static void emitSlotFrameField(StringBuilder builder, int count, int countAlt, String text, String textAlt, int count2) {
        appendFormattedSection(builder, "vmp_sf_", count, countAlt, text, textAlt, count2);
    }

    private static void emitIfPrefix(StringBuilder builder, int count, int countAlt, String text) {
        appendFormattedSection(builder, "vmp_if_", count, countAlt, text);
    }

    private static void reportSlotOverflow(StackVmEmitter.EmitContext emitContext, int count) {
        int intBound = Math.max(1, count);
        if (emitContext.flag) {
            if (intBound > emitContext.indexTable.length) {
                throw new StackVmEmitter.StackVmLiftException("vm local slot overflow");
            }
        } else if (intBound > emitContext.indexTable.length) {
            int intLength = emitContext.indexTable.length;
            int[] intArray = Arrays.copyOf(emitContext.indexTable, intBound);
            int countAlt = intLength;

            while (countAlt < intBound) {
                intArray[countAlt] = countAlt++;
            }

            emitContext.indexTable = intArray;
            emitContext.indexOrCountSecondary = Math.max(emitContext.indexOrCountSecondary, intBound);
        }
    }

    private static void emitSlotFrameFieldAlt(StringBuilder builder, int count, int countAlt, String text, String textAlt, int count2) {
        appendFormattedSection(builder, "vmp_mr_", count, countAlt, text, textAlt, count2);
    }

    private static void emitStaticFieldPrefix(StringBuilder builder, int count, int countAlt, String text) {
        emitDecCstrCtxCall(builder, "vmp_sf_", count, countAlt, text);
    }

    private static long computeMixedHashLong(byte[] data, int count, int countAlt, int count2, int count3, long value) {
        long seed = value;
        int intLength = data.length;

        for (int idx = 0; idx < intLength; idx++) {
            long seedAlt = data[idx] & 0xFF ^ idx * 91 & 0xFF;
            seed ^= seedAlt << (idx & 7) * 8;
            seed *= 1099511628211L;
            seed ^= seed >>> 29 ^ seed << 17;
        }

        seed ^= (long) (data[intLength - 1] & 0xFF) << 48 ^ (long) count << 17 ^ countAlt;
        seed ^= (long) count2 << 33 ^ (long) count3 << 7;
        seed = Long.rotateLeft(seed, count2 + count3 & 31);

        for (int idxAlt = 0; idxAlt < count; idxAlt++) {
            seed ^= idxAlt * -2960836687051489901L ^ -6752110988234923001L;
            seed = Long.rotateLeft(seed, 13);
        }

        return seed;
    }

    private static long finalizeSplitMixWord(int count, int countAlt, int count2) {
        long seed = count * -7046029254386353131L ^ countAlt * -2960836687051489901L ^ count2;
        seed ^= seed >>> 30;
        seed *= -4658895280553007687L;
        seed ^= seed >>> 27;
        seed *= -7723592293110705685L;
        return seed ^ seed >>> 31;
    }

    private static long computeMixedHashLong(long value, int count) {
        long seed = value ^ count * -7046029254386353131L ^ -4417276706812531889L;
        seed ^= seed >>> 33;
        seed *= -49064778989728563L;
        seed ^= seed >>> 29;
        seed *= -7723592293110705685L;
        return seed ^ seed >>> 32;
    }

    private static void emitIllegalStateThrow(StringBuilder builder, int count, int countAlt, String textAlt) {
        String text = "java/lang/IllegalStateException";
        int countNext = computeMixedHashIntAlt(text, count ^ countAlt ^ 4805445);
        int countCur = hashNameWithCounters(textAlt + "_throw_", count, countAlt, "illegal_state", text, 4805445);
        String textNext = textAlt + "_ise_" + count + "_" + countAlt;
        builder.append("        static const uint8_t ").append(textNext).append("_enc[] = ").append(obfuscateConstantString(text, countNext ^ countCur)).append(";\n");
        builder.append("        char ").append(textNext).append("[sizeof(").append(textNext).append("_enc)];\n");
        builder.append("        aide_dec_cstr_ctx(")
                .append(textNext)
                .append(", ")
                .append(textNext)
                .append("_enc, sizeof(")
                .append(textNext)
                .append("_enc), ")
                .append(Integer.toUnsignedString(countNext))
                .append("u, ")
                .append(Integer.toUnsignedString(countCur))
                .append("u);\n");
        builder.append("        jclass ").append(textAlt).append("_ex_cls = (*env)->FindClass(env, ").append(textNext).append(");\n");
        builder.append("        aide_wipe(").append(textNext).append(", sizeof(").append(textNext).append("));\n");
        builder.append("        if (").append(textAlt).append("_ex_cls != NULL) {\n");
        builder.append("            (*env)->ThrowNew(env, ").append(textAlt).append("_ex_cls, \"\");\n");
        builder.append("            (*env)->DeleteLocalRef(env, ").append(textAlt).append("_ex_cls);\n");
        builder.append("        }\n");
    }

    private static void emitWipeStaticFields(StackVmEmitter.EmitContext emitContext, StringBuilder builder, int count, String text) {
        builder.append("        if (").append(text).append(") {\n");
        if (!emitContext.entriesSecondary.isEmpty()) {
            builder.append("            vmp_wipe_static_fields_").append(count).append("();\n");
            builder.append("            vmp_static_fields_").append(count).append("_decoded = 0;\n");
        }

        builder.append("            return VM_STATE_EXCEPTION;\n");
        builder.append("        }\n");
    }

    private static int computeMixedHashInt(String text, int count) {
        int countAlt = 1511506897 ^ count;
        if (text != null) {
            for (int idx = 0; idx < text.length(); idx++) {
                countAlt ^= text.charAt(idx) + idx * 73244475;
                countAlt = Integer.rotateLeft(countAlt * -1640531535, 7);
            }
        }

        return (countAlt & 127) + 49;
    }

    private static int finalizeSplitMixWord(long value, int count, int countAlt, int count2) {
        long seed = value << 7 ^ value >>> 11 ^ count * -4658895280553007687L ^ (countAlt + count2) * -3372029247567499371L;
        seed ^= seed >>> 30;
        seed *= -4658895280553007687L;
        seed ^= seed >>> 27;
        return (int) seed & 0xFF;
    }

    private static String obfuscateConstantString(String text, int count) {
        return NativeStringObfuscator.formatOutputTextAlt(text, count);
    }

    private static void reportPatchOffsetOverflow(ByteArrayOutputStream byteArrayOutputStream, int offset, int offsetAlt) {
        if (offsetAlt >= 0 && offsetAlt <= 65535) {
            byte[] rawBytes = byteArrayOutputStream.toByteArray();
            if (offset >= 0 && offset + 1 < rawBytes.length) {
                rawBytes[offset] = (byte) (offsetAlt >> 8 & 0xFF);
                rawBytes[offset + 1] = (byte) (offsetAlt & 0xFF);
                byteArrayOutputStream.reset();
                byteArrayOutputStream.write(rawBytes, 0, rawBytes.length);
            } else {
                throw new StackVmEmitter.StackVmLiftException("u16 patch offset overflow: " + offset + " len=" + rawBytes.length);
            }
        } else {
            throw new StackVmEmitter.StackVmLiftException("u16 patch overflow: " + offsetAlt);
        }
    }

    private static int mixRotatedValueAndCount(long value, int count) {
        long seed = value ^ count * -6752110988234923001L ^ Long.rotateLeft(value, count & 63);
        seed ^= seed >>> 30;
        seed *= -4658895280553007687L;
        seed ^= seed >>> 27;
        return (int) seed & 0xFF;
    }

    private static int computeMixedHashInt(long value, int count, int countAlt, int count2) {
        long seed = value ^ count * -7046029288634856825L ^ countAlt * -4417276706812531889L ^ count2 * 1609587929392839161L;
        seed ^= seed >>> 33;
        seed *= -49064778989728563L;
        seed ^= seed >>> 29;
        return (int) seed & 0xFF;
    }

    private static int[] sampleBoundedInts(int count, int countAlt, boolean flag) {
        int intBound = Math.max(1, Math.min(256, countAlt));
        int[] intArray = new int[intBound];
        int intCount = 0;

        while (intCount < intBound) {
            intArray[intCount] = intCount++;
        }

        if (flag && intBound > 1) {
            long seed = finalizeSplitMixWord(count, intBound, 20903);

            for (int idx = intBound - 1; idx > 0; idx--) {
                seed = finalizeSplitMixWord(count, idx, (int) seed);
                int countNext = (int) Math.floorMod(seed, idx + 1L);
                int countCur = intArray[idx];
                intArray[idx] = intArray[countNext];
                intArray[countNext] = countCur;
            }

            return intArray;
        } else {
            return intArray;
        }
    }

    private static void emitWipeInstanceFields(StackVmEmitter.EmitContext emitContext, StringBuilder builder, int count, String text) {
        builder.append("        if (").append(text).append(") {\n");
        if (!emitContext.entriesScoped.isEmpty()) {
            builder.append("            vmp_wipe_instance_fields_").append(count).append("();\n");
            builder.append("            vmp_instance_fields_").append(count).append("_decoded = 0;\n");
        }

        builder.append("            return VM_STATE_EXCEPTION;\n");
        builder.append("        }\n");
    }

    private static void emitFramePushInstruction(StackVmEmitter.EmitContext emitContext, long value) {
        emitContext.entriesInternal.add(new StackVmEmitter.BytecodePatchSpan(emitContext.bytecodeBuffer.size(), 8));
        writeIntLittleEndian(emitContext.bytecodeBuffer, value);
    }

    private static int readBytes(int count, String text) {
        if (text == null) {
            return Integer.rotateLeft(count ^ -1640531527, 7);
        }

        byte[] utfBytes = text.getBytes(StandardCharsets.UTF_8);

        for (byte bVal : utfBytes) {
            count ^= bVal & 255;
            count *= 16777619;
            count = Integer.rotateLeft(count, 5) ^ count >>> 11;
        }

        return count;
    }

    private static void appendFormattedSection(StringBuilder builder, String text, int count, int countAlt, String textAlt) {
        String textNext = text + count + "_" + countAlt + "_" + textAlt;
        builder.append("    aide_wipe(" + textNext + ", sizeof(" + textNext + "));\n");
    }

    private static boolean isOpcodeInLowBand(int count) {
        return count == 167 || count == 168 || count >= 153 && count <= 166 || count == 198 || count == 199 || count == 170 || count == 171;
    }

    private static void emitIfPrefixAlt(StringBuilder builder, int count, int countAlt, String text) {
        emitDecCstrCtxCall(builder, "vmp_if_", count, countAlt, text);
    }

    private static void writeIntLittleEndian(ByteArrayOutputStream byteArrayOutputStream, int count) {
        byteArrayOutputStream.write(count >> 8 & 0xFF);
        byteArrayOutputStream.write(count & 0xFF);
    }

    private static int computeMixedHashIntAlt(String text, int count) {
        int countAlt = 1511506897 ^ count;
        if (text != null) {
            for (int idx = 0; idx < text.length(); idx++) {
                countAlt ^= text.charAt(idx) + idx * 73244475;
                countAlt = Integer.rotateLeft(countAlt * -1640531535, 7);
            }
        }

        countAlt ^= countAlt >>> 16;
        countAlt *= -2048144789;
        countAlt ^= countAlt >>> 13;
        countAlt *= -1028477387;
        countAlt ^= countAlt >>> 16;
        return countAlt == 0 ? 1831565813 : countAlt;
    }

    private static void emitSlotFrameFieldTextAlt(StringBuilder builder, int count, int countAlt, String text) {
        appendFormattedSection(builder, "vmp_mr_", count, countAlt, text);
    }

    private static void renderConditionalText(StackVmEmitter.EmitContext emitContext, StringBuilder builder, int count, String text) {
        builder.append("        if (").append(text).append(") {\n");
        if (!emitContext.entriesBackup.isEmpty()) {
            builder.append("            vmp_wipe_method_refs_").append(count).append("();\n");
            builder.append("            vmp_method_refs_").append(count).append("_decoded = 0;\n");
        }

        builder.append("            return VM_STATE_EXCEPTION;\n");
        builder.append("        }\n");
    }

    private static int computeMixedHashInt(int count, int countAlt, int count2, int count3, int count4, int count5) {
        int countNext = count & 0xFF;
        int countCur = countNext + countAlt * 91 + (countNext << 1) & 0xFF;
        int countPrev = count2 ^ Integer.rotateLeft(count3 + -1640531535, count5 & 31) ^ count4 * -2048144789 ^ count5 * 668265261;
        int countExtra = Integer.rotateLeft(countPrev ^ countAlt * 73244475 ^ countNext << 17, countNext + countAlt + count5 & 31);
        int countWork = (countExtra ^ countExtra >>> 11 ^ countExtra >>> 23) & 0xFF;
        return (countCur ^ countWork) & 0xFF;
    }

    private static void emitDecCstrCtxCall(StringBuilder builder, String text, int count, int countAlt, String textAlt) {
        String textNext = text + count + "_" + countAlt + "_" + textAlt;
        builder.append("        aide_dec_cstr_ctx(")
                .append(textNext)
                .append(", ")
                .append(textNext)
                .append("_enc, sizeof(")
                .append(textNext)
                .append("_enc), ")
                .append(textNext)
                .append("_key, ")
                .append(textNext)
                .append("_ctx);\n");
    }

    private static void emitFramePushInstructionAlt(StackVmEmitter.EmitContext emitContext, int count) {
        emitContext.entriesInternal.add(new StackVmEmitter.BytecodePatchSpan(emitContext.bytecodeBuffer.size(), 1));
        reportU8Overflow(emitContext.bytecodeBuffer, count);
    }

    private static void writeIntLittleEndian(ByteArrayOutputStream byteArrayOutputStream, long seed) {
        byteArrayOutputStream.write((int) (seed >> 56 & 255L));
        byteArrayOutputStream.write((int) (seed >> 48 & 255L));
        byteArrayOutputStream.write((int) (seed >> 40 & 255L));
        byteArrayOutputStream.write((int) (seed >> 32 & 255L));
        byteArrayOutputStream.write((int) (seed >> 24 & 255L));
        byteArrayOutputStream.write((int) (seed >> 16 & 255L));
        byteArrayOutputStream.write((int) (seed >> 8 & 255L));
        byteArrayOutputStream.write((int) (seed & 255L));
    }

    private static void writeOnce(ByteArrayOutputStream byteArrayOutputStream, int count) {
        byteArrayOutputStream.write(count & 0xFF);
    }

    private static void recordOpcodeSlot(StackVmEmitter.EmitContext emitContext, int count) {
        emitContext.indexOrCountBackup++;
        if ((count & -256) == 0) {
            emitContext.flagSecondary[count & 0xFF] = true;
        }

        int len = emitContext.stateValue != null ? emitContext.stateValue.computeSelectEncodedOpcodeAlias(count, emitContext.bytecodeBuffer.size()) : count;
        if (emitContext.stateValue != null) {
            len ^= mixRotatedValueAndCount(computeMixedHashLong(emitContext.stateValue.getPrimarySeed(), (int) emitContext.stateValue.getPrimarySeedAlt()), emitContext.bytecodeBuffer.size());
        }

        emitContext.bytecodeBuffer.write(len & 0xFF);
    }

    private static void reportU8Overflow(ByteArrayOutputStream byteArrayOutputStream, int count) {
        if (count >= 0 && count <= 255) {
            byteArrayOutputStream.write(count & 0xFF);
        } else {
            throw new StackVmEmitter.StackVmLiftException("u8 overflow: " + count);
        }
    }

    private static void reportAndAppend(StackVmEmitter.EmitContext emitContext, int count) {
        emitContext.entriesInternal.add(new StackVmEmitter.BytecodePatchSpan(emitContext.bytecodeBuffer.size(), 2));
        reportU16Overflow(emitContext.bytecodeBuffer, count);
    }

    private static byte deriveRotationFromCounters(byte b, long value, int count, int countAlt, int count2, int count3) {
        int countNext = (countAlt + count2 * 3 + count3 * 5 & 7) + 1;
        int countCur = computeMixedHashInt(value, countAlt, count2, count3);
        int countPrev = computeMixedHashIntAlt(value, countAlt, count2, count3);
        int countExtra = finalizeSplitMixWord(value, countAlt, count2, count3);
        int countWork = Byte.toUnsignedInt(b);

        return switch (count) {
            case 0 ->
                    (byte) (((countWork ^ countCur) << countNext | (countWork ^ countCur) >>> 8 - countNext) + countPrev & 0xFF);
            case 1 -> (byte) ((countWork + countExtra & 0xFF ^ countCur) + countPrev & 0xFF);
            case 2 -> (byte) (((countWork ^ countExtra) + countPrev & 0xFF ^ countCur) & 0xFF);
            default -> {
                int countTemp = (countWork << countNext | countWork >>> 8 - countNext) & 0xFF;
                yield (byte) ((countTemp + countPrev ^ countCur) & 0xFF);
            }
        };
    }

    private static void reportU16Overflow(ByteArrayOutputStream byteArrayOutputStream, int count) {
        if (count >= 0 && count <= 65535) {
            byteArrayOutputStream.write(count >> 8 & 0xFF);
            byteArrayOutputStream.write(count & 0xFF);
        } else {
            throw new StackVmEmitter.StackVmLiftException("u16 overflow: " + count);
        }
    }

    private static int computeMixedHashIntAlt(long value, int count, int countAlt, int count2) {
        long seed = value + count * -2960836687051489901L + (countAlt + 1) * -6510615555426900571L + count2;
        seed ^= seed >>> 32;
        seed *= -7723592293110705685L;
        seed ^= seed >>> 31;
        return (int) seed & 0xFF;
    }

    private static void writeOutput(ByteArrayOutputStream byteArrayOutputStream, int count) {
        byteArrayOutputStream.write(count >> 24 & 0xFF);
        byteArrayOutputStream.write(count >> 16 & 0xFF);
        byteArrayOutputStream.write(count >> 8 & 0xFF);
        byteArrayOutputStream.write(count & 0xFF);
    }

    private static void emitFramePushInstructionSecondary(StackVmEmitter.EmitContext emitContext, int count) {
        emitContext.entriesInternal.add(new StackVmEmitter.BytecodePatchSpan(emitContext.bytecodeBuffer.size(), 4));
        writeOutput(emitContext.bytecodeBuffer, count);
    }

    private static int hashNameWithCounters(String text, int count, int countAlt, String textAlt, String text2, int count2) {
        int countNext = -2128831035 ^ count2 ^ Integer.rotateLeft(count * 73244475, 5) ^ Integer.rotateLeft(countAlt * -1640531535, 11);
        countNext = readBytes(countNext, text);
        countNext = readBytes(countNext, textAlt);
        countNext = readBytes(countNext, text2);
        countNext ^= countNext >>> 15;
        countNext *= 2146121005;
        countNext ^= countNext >>> 16;
        countNext *= -2073254261;
        countNext ^= countNext >>> 16;
        return countNext == 0 ? -1515863087 : countNext;
    }

    private static int computeIntResult(long value) {
        return (int) ((value ^ value >>> 17 ^ value >>> 41) & 3L);
    }

    private static void emitSlotFrameFieldText(StringBuilder builder, int count, int countAlt, String text) {
        appendFormattedSection(builder, "vmp_sf_", count, countAlt, text);
    }

    private static String formatOutputText(StackVmEmitter.EmitContext emitContext, AbstractInsnNode instruction, int count) {
        String entryName = emitContext != null && emitContext.classEntry != null && emitContext.methodEntry != null
                ? emitContext.classEntry.getName() + "#" + emitContext.methodEntry.getMethodNode().name + emitContext.methodEntry.getMethodNode().desc
                : "<unknown>";
        String text = instruction == null ? "null" : instruction.getClass().getSimpleName();
        int intOpcode = instruction == null ? Integer.MIN_VALUE : instruction.getOpcode();
        return entryName + " jvmIdx=" + count + " opcode=" + intOpcode + " insn=" + text;
    }

    private static void appendFormattedSection(StringBuilder builder, String text, int count, int countAlt, String textAlt, String text2, int count2) {
        int countNext = computeMixedHashIntAlt(text2, count ^ countAlt ^ count2);
        int countCur = hashNameWithCounters(text, count, countAlt, textAlt, text2, count2);
        String textNext = text + count + "_" + countAlt + "_" + textAlt;
        builder.append("static const uint8_t ").append(textNext).append("_enc[] = ").append(obfuscateConstantString(text2, countNext ^ countCur)).append(";\n");
        builder.append("static char ").append(textNext).append("[sizeof(").append(textNext).append("_enc)];\n");
        builder.append("static const uint32_t ").append(textNext).append("_key = ").append(Integer.toUnsignedString(countNext)).append("u;\n");
        builder.append("static const uint32_t ").append(textNext).append("_ctx = ").append(Integer.toUnsignedString(countCur)).append("u;\n");
    }

    private String describeModeName() {
        if (!this.polymorphicDispatcher) {
            return "switch";
        } else {
            return this.encryptedBytecodeEnabled ? "polymorphic-encrypted" : "polymorphic";
        }
    }

    private void emitArgumentWidths(StringBuilder builder, MethodInsnNode call) {
        Type[] types = Type.getArgumentTypes(call.desc);
        int[] len = new int[types.length];
        int intCount = 0;

        for (int idx = 0; idx < types.length; idx++) {
            len[idx] = intCount;
            intCount += types[idx].getSize();
        }

        builder.append("    {\n");

        for (int idxAlt = types.length - 1; idxAlt >= 0; idxAlt--) {
            Type type = types[idxAlt];
            builder.append("        locals[")
                    .append(len[idxAlt])
                    .append("].")
                    .append(NativeCodegenSupport.descriptorLetterForSort(type))
                    .append(" = stack[--sp].")
                    .append(NativeCodegenSupport.descriptorLetterForSort(type))
                    .append(";\n");
        }

        builder.append("        sp = 0;\n");
        builder.append("        goto CORE_START_;\n");
        builder.append("    }\n");
    }

    private void emitLongFramePushAlt(StackVmEmitter.EmitContext emitContext, int count) {
        recordOpcodeSlot(emitContext, 9);
        emitFramePushInstructionAlt(emitContext, count);
    }

    private int countWideStackSlots(StackVmEmitter.EmitContext emitContext, int count) {
        Frame frame = emitContext.frames[count];
        if (frame != null && frame.getStackSize() >= 1) {
            BasicValue basicValue = (BasicValue) frame.getStack(frame.getStackSize() - 1);
            if (basicValue.getSize() == 2) {
                return 1;
            }

            if (frame.getStackSize() < 2) {
                return -1;
            }

            BasicValue basicValueAlt = (BasicValue) frame.getStack(frame.getStackSize() - 2);
            return basicValueAlt.getSize() == 1 ? 0 : -1;
        } else {
            return -1;
        }
    }

    private void usedByEmitRunMethodTrampoline(StackVmEmitter.EmitContext emitContext, StringBuilder builder, int count) {
        if (!emitContext.entriesSecondary.isEmpty()) {
            for (int idx = 0; idx < emitContext.entriesSecondary.size(); idx++) {
                StackVmEmitter.ClassMemberRef classMemberRef = emitContext.entriesSecondary.get(idx);
                emitSlotFrameField(builder, count, idx, "owner", classMemberRef.owner, 1331121746);
                emitSlotFrameField(builder, count, idx, "name", classMemberRef.name, 1312902469);
                emitSlotFrameField(builder, count, idx, "desc", classMemberRef.desc, 1145393987);
            }
        }

        builder.append("static vmp_static_field_ref vmp_static_fields_").append(count).append("[] = {");
        if (emitContext.entriesSecondary.isEmpty()) {
            builder.append(" { NULL, NULL, NULL, NULL, NULL } ");
        } else {
            for (int idxAlt = 0; idxAlt < emitContext.entriesSecondary.size(); idxAlt++) {
                if (idxAlt % 4 == 0) {
                    builder.append("\n    ");
                }

                builder.append("{ vmp_sf_")
                        .append(count)
                        .append("_")
                        .append(idxAlt)
                        .append("_owner, vmp_sf_")
                        .append(count)
                        .append("_")
                        .append(idxAlt)
                        .append("_name, vmp_sf_")
                        .append(count)
                        .append("_")
                        .append(idxAlt)
                        .append("_desc, NULL, NULL }");
                if (idxAlt < emitContext.entriesSecondary.size() - 1) {
                    builder.append(", ");
                }
            }

            builder.append("\n");
        }

        builder.append("};\n");
        builder.append("static const int vmp_static_fields_").append(count).append("_count = ").append(emitContext.entriesSecondary.size()).append(";\n");
        builder.append("static int vmp_static_fields_").append(count).append("_decoded = 0;\n");
        if (!emitContext.entriesSecondary.isEmpty()) {
            builder.append("static void vmp_wipe_static_fields_").append(count).append("(void) {\n");

            for (int idxNext = 0; idxNext < emitContext.entriesSecondary.size(); idxNext++) {
                emitSlotFrameFieldText(builder, count, idxNext, "owner");
                emitSlotFrameFieldText(builder, count, idxNext, "name");
                emitSlotFrameFieldText(builder, count, idxNext, "desc");
            }

            builder.append("}\n");
            builder.append("static void vmp_wipe_static_field_owners_names_").append(count).append("(void) {\n");

            for (int idxCur = 0; idxCur < emitContext.entriesSecondary.size(); idxCur++) {
                emitSlotFrameFieldText(builder, count, idxCur, "owner");
                emitSlotFrameFieldText(builder, count, idxCur, "name");
            }

            builder.append("}\n");
        }

        builder.append("static int vmp_init_static_fields_").append(count).append("(JNIEnv *env) {\n");
        if (!emitContext.entriesSecondary.isEmpty()) {
            builder.append("    if (!vmp_static_fields_").append(count).append("_decoded) {\n");

            for (int idxPrev = 0; idxPrev < emitContext.entriesSecondary.size(); idxPrev++) {
                emitStaticFieldPrefix(builder, count, idxPrev, "owner");
                emitStaticFieldPrefix(builder, count, idxPrev, "name");
                emitStaticFieldPrefix(builder, count, idxPrev, "desc");
            }

            builder.append("        vmp_static_fields_").append(count).append("_decoded = 1;\n");
            builder.append("    }\n");
        }

        builder.append("    for (int i = 0; i < vmp_static_fields_").append(count).append("_count; i++) {\n");
        builder.append("        if (vmp_static_fields_").append(count).append("[i].fid != NULL) continue;\n");
        builder.append("        jclass local_cls = (*env)->FindClass(env, vmp_static_fields_").append(count).append("[i].owner);\n");
        emitWipeStaticFields(emitContext, builder, count, "local_cls == NULL");
        builder.append("        vmp_static_fields_").append(count).append("[i].cls = (jclass)(*env)->NewGlobalRef(env, local_cls);\n");
        builder.append("        (*env)->DeleteLocalRef(env, local_cls);\n");
        emitWipeStaticFields(emitContext, builder, count, "vmp_static_fields_" + count + "[i].cls == NULL");
        builder.append("        vmp_static_fields_")
                .append(count)
                .append("[i].fid = (*env)->GetStaticFieldID(env, vmp_static_fields_")
                .append(count)
                .append("[i].cls, vmp_static_fields_")
                .append(count)
                .append("[i].name, vmp_static_fields_")
                .append(count)
                .append("[i].desc);\n");
        emitWipeStaticFields(emitContext, builder, count, "vmp_static_fields_" + count + "[i].fid == NULL");
        builder.append("    }\n");
        if (!emitContext.entriesSecondary.isEmpty()) {
            builder.append("    vmp_wipe_static_field_owners_names_").append(count).append("();\n");
        }

        builder.append("    return VM_STATE_OK;\n");
        builder.append("}\n\n");
    }

    private void emitReportedPush(StackVmEmitter.EmitContext emitContext, int count, int countArg) {
        recordOpcodeSlot(emitContext, count);
        emitFramePushInstructionAlt(emitContext, reportNegativeLocal(emitContext, countArg));
    }

    public int readCachedCounterSecondary() {
        return this.totalEmittedCount.get();
    }

    private String emitRunMethodTrampoline(StackVmEmitter.EmitContext emitContext, Type type, Type[] types, boolean flag) {
        StringBuilder out = new StringBuilder(8192 + emitContext.bytecodeBuffer.size() * 6);
        int count = emitContext.indexOrCountQuaternary;

        for (String textAlt : emitContext.entriesTertiary) {
            out.append(textAlt);
        }

        byte[] rawBytes = emitContext.bytecodeBuffer.toByteArray();
        Object obj = null;
        int[] intArray = null;
        if (emitContext.stateValue != null && !emitContext.entriesPending.isEmpty()) {
            int intSize = emitContext.entriesPending.size();
            obj = new int[intSize];
            intArray = new int[intSize];
            int intCount = 0;

            while (intCount < intSize) {
                ((Object[]) obj)[intCount] = intCount++;
            }

            long seed = -3750763034362895579L ^ this.polymorphicSeed ^ count * -7046029254386353131L;

            for (int idx = intSize - 1; idx > 0; idx--) {
                long seedAlt = seed ^ 255L;
                seed = seedAlt * 1099511628211L;
                int countAlt = Math.floorMod(seed, idx + 1);
                int countNext = (int) ((Object[]) obj)[idx];
                ((Object[]) obj)[idx] = ((Object[]) obj)[countAlt];
                ((Object[]) obj)[countAlt] = countNext;
            }

            int countCur = 0;

            while (countCur < intSize) {
                intArray[((int[]) obj)[countCur]] = countCur++;
            }

            for (int countPrev : emitContext.entriesActive) {
                int countExtra = (rawBytes[countPrev] & 255) << 8 | rawBytes[countPrev + 1] & 255;
                int countWork = (int) ((Object[]) obj)[countExtra];
                rawBytes[countPrev] = (byte) (countWork >> 8 & 0xFF);
                rawBytes[countPrev + 1] = (byte) (countWork & 0xFF);
            }
        }

        if (emitContext.stateValue != null) {
            this.emitFieldKeyedPush(emitContext, rawBytes);
        }

        VmDispatcherSourceEmitter.MethodDispatchMetadata methodDispatchMetadata = null;
        String textNext;
        if (emitContext.stateValue != null) {
            String text = "vm_run_method_" + count;
            if (this.encryptedBytecodeEnabled) {
                long len = this.licenseSaltMask ^ finalizeSplitMixWord(count, rawBytes.length, emitContext.indexOrCountBackup);
                byte[] bytes = VmCryptoPrimitives.computeDecryptVmBytecode(rawBytes, this.polymorphicSeed, count, len);
                VmCryptoPrimitives.VmKeyState vmKeyState = VmCryptoPrimitives.deriveVmKeyState(this.polymorphicSeed, count, len);
                methodDispatchMetadata = new VmDispatcherSourceEmitter.MethodDispatchMetadata(bytes, vmKeyState.copyStateWords(), VmDispatcherSourceEmitter.computeHashBytecodePayload(rawBytes), this.finalizeSplitMixWord(count, 65), this.finalizeSplitMixWord(count, 115), this.finalizeSplitMixWord(count, 169));
            }

            long seedNext = this.computeLongResult(emitContext.indexOrCountQuaternary);
            out.append(VmDispatcherSourceEmitter.renderDispatcherBodyWithMask(text, emitContext.stateValue, methodDispatchMetadata, this.stackIntegrityChecks, seedNext, computeIntResult(seedNext), emitContext.flagSecondary));
            textNext = text;
        } else {
            textNext = "vm_run";
        }

        if (methodDispatchMetadata == null) {
            out.append("static const AIDE_CVMP_SECTION uint8_t vmp_bytecode_").append(count).append("[] = {");

            for (int idxAlt = 0; idxAlt < rawBytes.length; idxAlt++) {
                if (idxAlt % 16 == 0) {
                    out.append("\n    ");
                }

                out.append("0x").append(String.format("%02X", rawBytes[idxAlt] & 255));
                if (idxAlt < rawBytes.length - 1) {
                    out.append(", ");
                }
            }

            out.append("\n};\n");
            out.append("static const uint32_t vmp_bytecode_").append(count).append("_len = ").append(rawBytes.length).append(";\n\n");
        } else {
            out.append("static const AIDE_CVMP_SECTION uint8_t vmp_bytecode_").append(count).append("[1] = {0};\n");
            out.append("static const uint32_t vmp_bytecode_").append(count).append("_len = ").append(rawBytes.length).append(";\n\n");
        }

        for (String textCur : emitContext.entriesPending) {
            out.append(textCur);
        }

        this.usedByEmitRunMethodTrampoline(emitContext, out, count);
        this.emitOwnerNameLookup(emitContext, out, count);
        this.computeProcessTargetItem(emitContext, out, count);
        out.append("static vmp_bridge_fn vmp_methods_").append(count).append("[] = {");
        if (emitContext.entriesPending.isEmpty()) {
            out.append(" (vmp_bridge_fn)NULL ");
        } else {
            for (int idxNext = 0; idxNext < emitContext.entriesPending.size(); idxNext++) {
                if (idxNext % 6 == 0) {
                    out.append("\n    ");
                }

                int countTemp = intArray != null ? intArray[idxNext] : idxNext;
                out.append("vmp_bridge_").append(count).append("_").append(countTemp);
                if (idxNext < emitContext.entriesPending.size() - 1) {
                    out.append(", ");
                }
            }

            out.append("\n");
        }

        out.append("};\n");
        out.append("static const int vmp_methods_").append(count).append("_count = ").append(emitContext.entriesPending.size()).append(";\n\n");
        this.emitExceptionCatch(emitContext, out, count);
        byte[] bytesAlt = methodDispatchMetadata == null ? rawBytes : VmDispatcherSourceEmitter.computeEncryptMetadataBytecode(methodDispatchMetadata);
        String textPrev = methodDispatchMetadata == null ? null : methodDispatchMetadata.nameOrTagSecondary + "_a";
        this.appendFormattedSection(out, count, bytesAlt, textPrev, rawBytes.length, emitContext.entriesPending.size(), emitContext.entriesSecondary.size(), emitContext.entriesScoped.size(), emitContext.entriesBackup.size());
        String textExtra = emitContext.nameOrTag;
        String textWork = flag ? "jclass" : "jobject";
        String textTemp = textExtra + "_aot_core";
        boolean flagAlt = this.isNotInvokePackageRef(emitContext);
        out.append("static __attribute__((visibility(\"hidden\"), used)) ")
                .append(NativeCodegenSupport.voidTypeName(type))
                .append(" ")
                .append(textTemp)
                .append("(JNIEnv *env, ")
                .append(textWork)
                .append(" thiz");

        for (int idxCur = 0; idxCur < types.length; idxCur++) {
            out.append(", ").append(NativeCodegenSupport.voidTypeName(types[idxCur])).append(" arg").append(idxCur);
        }

        out.append(");\n");
        this.emitJniRefLocals(emitContext, out, type, types, flag, textTemp);
        out.append("__attribute__((visibility(\"hidden\"), noinline, used)) ")
                .append(NativeCodegenSupport.voidTypeName(type))
                .append(" JNICALL ")
                .append(textExtra)
                .append("(JNIEnv *env, ")
                .append(textWork)
                .append(" thiz");

        for (int idxPrev = 0; idxPrev < types.length; idxPrev++) {
            out.append(", ").append(NativeCodegenSupport.voidTypeName(types[idxPrev])).append(" arg").append(idxPrev);
        }

        out.append(") {\n");
        out.append("    log_debug(\"v:e\\n\");\n");
        out.append("    int vm_ad_score = nbsp_antidebug_check();\n");
        int lenAlt = (int) (this.computeLongResult(emitContext.indexOrCountQuaternary) ^ 43248410349L ^ (long) rawBytes.length << 7);
        out.append("    uint32_t vm_probe_bias = 0u;\n");
        out.append("    if (vm_ad_score >= aide_entry_threshold_v(").append(emitContext.indexOrCountQuaternary).append(", ").append(toHex8(lenAlt)).append("u)) {\n");
        out.append("        vm_probe_bias = ((uint32_t)vm_ad_score ^ ").append(toHex8(lenAlt)).append("u) | 1u;\n");
        out.append("    }\n");
        out.append("    if (vmp_entry_guard_")
                .append(count)
                .append("(vmp_bytecode_")
                .append(count)
                .append(", vmp_bytecode_")
                .append(count)
                .append("_len, vmp_methods_")
                .append(count)
                .append(", vmp_methods_")
                .append(count)
                .append("_count, vmp_static_fields_")
                .append(count)
                .append("_count, vmp_instance_fields_")
                .append(count)
                .append("_count, vmp_method_refs_")
                .append(count)
                .append("_count, vm_probe_bias) != 0) {\n");
        emitIllegalStateThrow(out, count, 0, "vm");
        out.append("        return").append(type.getSort() == 0 ? "" : " 0").append(";\n");
        out.append("    }\n");
        if (flagAlt) {
            this.appendFormattedSection(out, type, types, textTemp);
            out.append("}\n\n");
            return out.toString();
        }

        int intBound = Math.max(1, emitContext.indexOrCountSecondary);
        out.append("    StackValue locals[").append(intBound).append("];\n");
        out.append("    StackValue stack[").append(emitContext.indexOrCountExtended).append("];\n");
        out.append("    memset(locals, 0, sizeof(StackValue) * ").append(intBound).append(");\n");
        int countSub = 0;
        if (!flag) {
            out.append("    locals[").append(reportNegativeLocal(emitContext, 0)).append("].l = thiz;\n");
            countSub = 1;
        }

        for (int idxExtra = 0; idxExtra < types.length; idxExtra++) {
            String textSub = NativeCodegenSupport.descriptorLetterForSort(types[idxExtra]);
            out.append("    locals[").append(reportNegativeLocal(emitContext, countSub)).append("].").append(textSub).append(" = arg").append(idxExtra).append(";\n");
            countSub += types[idxExtra].getSize();
        }

        boolean booleanEnabled = true;

        for (Type typeAlt : types) {
            if (typeAlt.getSort() == 10 || typeAlt.getSort() == 9) {
                booleanEnabled = true;
                break;
            }
        }

        int lenNext = emitContext.methodEntry.getMethodNode().instructions.size();
        int countInner = Math.min(65535, Math.max(4096, lenNext * 32 + 2048));
        if (booleanEnabled) {
            out.append("    if ((*env)->PushLocalFrame(env, ").append(countInner).append(") != JNI_OK) {\n");
            out.append("        return").append(type.getSort() == 0 ? "" : " 0").append(";\n");
            out.append("    }\n");
        }

        out.append("    if (vmp_init_static_fields_").append(count).append("(env) != VM_STATE_OK) {\n");
        if (booleanEnabled) {
            out.append("        (*env)->PopLocalFrame(env, NULL);\n");
        }

        out.append("        return").append(type.getSort() == 0 ? "" : " 0").append(";\n");
        out.append("    }\n");
        out.append("    if (vmp_init_instance_fields_").append(count).append("(env) != VM_STATE_OK) {\n");
        if (booleanEnabled) {
            out.append("        (*env)->PopLocalFrame(env, NULL);\n");
        }

        out.append("        return").append(type.getSort() == 0 ? "" : " 0").append(";\n");
        out.append("    }\n");
        out.append("    if (vmp_init_method_refs_").append(count).append("(env) != VM_STATE_OK) {\n");
        if (booleanEnabled) {
            out.append("        (*env)->PopLocalFrame(env, NULL);\n");
        }

        out.append("        return").append(type.getSort() == 0 ? "" : " 0").append(";\n");
        out.append("    }\n");
        out.append("    vmp_decode_ex_types_").append(count).append("();\n");
        out.append("    StackValue ret; memset(&ret, 0, sizeof(ret));\n");
        out.append("    int rc = ")
                .append(textNext)
                .append("(env, thiz, vmp_bytecode_")
                .append(count)
                .append(", vmp_bytecode_")
                .append(count)
                .append("_len, locals, ")
                .append(intBound)
                .append(", stack, ")
                .append(emitContext.indexOrCountExtended)
                .append(", vmp_methods_")
                .append(count)
                .append(", vmp_methods_")
                .append(count)
                .append("_count, vmp_static_fields_")
                .append(count)
                .append(", vmp_static_fields_")
                .append(count)
                .append("_count, vmp_instance_fields_")
                .append(count)
                .append(", vmp_instance_fields_")
                .append(count)
                .append("_count, vmp_method_refs_")
                .append(count)
                .append(", vmp_method_refs_")
                .append(count)
                .append("_count, vmp_ex_table_")
                .append(count)
                .append(", vmp_ex_table_")
                .append(count)
                .append("_count, vmp_ex_types_")
                .append(count)
                .append(", vmp_ex_type_count_")
                .append(count)
                .append(", ")
                .append(emitContext.indexOrCountQuaternary)
                .append(", &ret);\n");
        out.append("    if (rc != VM_STATE_OK) {\n");
        out.append("        if ((*env)->ExceptionCheck(env)) {\n");
        if (booleanEnabled) {
            out.append("            (*env)->PopLocalFrame(env, NULL);\n");
        }

        switch (type.getSort()) {
            case 0:
                out.append("            return;\n");
                break;
            case 1:
            case 2:
            case 3:
            case 4:
            case 5:
            default:
                out.append("            return 0;\n");
                break;
            case 6:
                out.append("            return 0.0f;\n");
                break;
            case 7:
                out.append("            return 0LL;\n");
                break;
            case 8:
                out.append("            return 0.0;\n");
                break;
            case 9:
            case 10:
                out.append("            return NULL;\n");
        }

        out.append("        }\n");
        emitIllegalStateThrow(out, count, 1, "vm");
        if (booleanEnabled) {
            out.append("        (*env)->PopLocalFrame(env, NULL);\n");
        }

        switch (type.getSort()) {
            case 0:
                out.append("        return;\n");
                break;
            case 1:
            case 2:
            case 3:
            case 4:
            case 5:
            default:
                out.append("        return 0;\n");
                break;
            case 6:
                out.append("        return 0.0f;\n");
                break;
            case 7:
                out.append("        return 0LL;\n");
                break;
            case 8:
                out.append("        return 0.0;\n");
                break;
            case 9:
            case 10:
                out.append("        return NULL;\n");
        }

        out.append("    }\n");
        switch (type.getSort()) {
            case 0:
                if (booleanEnabled) {
                    out.append("    (*env)->PopLocalFrame(env, NULL);\n");
                }

                out.append("    return;\n");
                break;
            case 9:
            case 10:
                out.append("    return (*env)->PopLocalFrame(env, ret.l);\n");
                break;
            default:
                String textInner = NativeCodegenSupport.descriptorLetterForSort(type);
                if (booleanEnabled) {
                    out.append("    (*env)->PopLocalFrame(env, NULL);\n");
                }

                out.append("    return ").append(NativeCodegenSupport.castToPrimitive(type, "ret." + textInner)).append(";\n");
        }

        out.append("}\n\n");
        return out.toString();
    }

    private boolean isEligibleMethodOrInsn(MethodNode methodNode, Frame<BasicValue>[] frame) {
        if (frame == null) {
            return false;
        }

        for (AbstractInsnNode insn : methodNode.instructions) {
            int intOpcode = insn.getOpcode();
            if (intOpcode >= 0) {
                switch (intOpcode) {
                    case 168:
                    case 169:
                        return false;
                    case 186:
                        if (!(insn instanceof InvokeDynamicInsnNode invokeDynamicInsnNode && this.computeMatchesTargetPattern(invokeDynamicInsnNode))) {
                            return false;
                        }
                }
            }
        }

        return true;
    }

    public String getLastFailureReason() {
        return this.lastFailureReason;
    }

    private boolean isNotInvokePackageRef(StackVmEmitter.EmitContext emitContext) {
        return !this.isInvokePackageRef(emitContext.methodEntry.getMethodNode());
    }

    private String setCurrentMethodName(String text) {
        this.lastFailureReason = text;
        this.compiledMethodCount.incrementAndGet();
        return null;
    }

    public int getUnsupportedOpcodeCount() {
        return this.counterQuaternary.get();
    }

    private boolean readBytesWithSeed(StackVmEmitter.EmitContext emitContext, int count, String text) {
        return this.readBytes(emitContext, count, text, 1415139397);
    }

    private String findMethodByNameAndDesc(ClassMetadataEntry context, String text, String textArg) {
        for (MethodAccessFlags methodEntry : context.getMethods()) {
            MethodNode methodNode = methodEntry.getMethodNode();
            if (methodNode != null && methodNode.name.equals(text) && methodNode.desc.equals(textArg)) {
                return methodEntry.getMethodName();
            }
        }

        return text;
    }

    private MethodNode createMethodIfAbsent(StackVmEmitter.EmitContext emitContext, String text, String textArg) {
        if (emitContext.methodEntry.getMethodNode().name.equals(text) && emitContext.methodEntry.getMethodNode().desc.equals(textArg)) {
            return null;
        }

        MethodNode methodNode = this.methodMap.get(emitContext.classEntry.getName() + Main.runtimeMemberNames[4] + text + textArg);
        if (methodNode != null) {
            return methodNode;
        }

        String entryName = this.internalToBinaryName(emitContext.classEntry.getName(), emitContext.session.formatOutputText());
        methodNode = this.methodMap.get(entryName + Main.runtimeMemberNames[4] + text + textArg);
        return methodNode != null ? methodNode : this.methodMap.get(entryName + Main.runtimeMemberNames[4] + this.findMethodByNameAndDesc(emitContext.classEntry, text, textArg) + textArg);
    }

    private void emitIntMicroAlu(StackVmEmitter.EmitContext emitContext, int count) {
        if (count == 116) {
            recordOpcodeSlot(emitContext, 176);
            this.emitConstPoolSlot(emitContext, count, 0);
            recordOpcodeSlot(emitContext, 179);
            this.emitConstPoolSlot(emitContext, count, 1);
            recordOpcodeSlot(emitContext, 181);
            recordOpcodeSlot(emitContext, 178);
        } else {
            recordOpcodeSlot(emitContext, 177);
            this.emitConstPoolSlot(emitContext, count, 0);
            recordOpcodeSlot(emitContext, 176);
            this.emitConstPoolSlot(emitContext, count, 1);
            switch (count) {
                case 96:
                    recordOpcodeSlot(emitContext, 183);
                    break;
                case 97:
                case 98:
                case 99:
                case 101:
                case 102:
                case 103:
                case 105:
                case 106:
                case 107:
                case 109:
                case 110:
                case 111:
                case 113:
                case 114:
                case 115:
                case 116:
                case 117:
                case 118:
                case 119:
                case 121:
                case 123:
                case 125:
                case 127:
                case 129:
                default:
                    throw new StackVmEmitter.StackVmLiftException("unsupported int micro alu opcode " + count);
                case 100:
                    recordOpcodeSlot(emitContext, 180);
                    this.emitConstPoolSlot(emitContext, count, 2);
                    recordOpcodeSlot(emitContext, 182);
                    recordOpcodeSlot(emitContext, 183);
                    break;
                case 104:
                    recordOpcodeSlot(emitContext, 189);
                    break;
                case 108:
                    recordOpcodeSlot(emitContext, 190);
                    break;
                case 112:
                    recordOpcodeSlot(emitContext, 191);
                    break;
                case 120:
                    recordOpcodeSlot(emitContext, 192);
                    break;
                case 122:
                    recordOpcodeSlot(emitContext, 193);
                    break;
                case 124:
                    recordOpcodeSlot(emitContext, 194);
                    break;
                case 126:
                    recordOpcodeSlot(emitContext, 184);
                    recordOpcodeSlot(emitContext, 179);
                    break;
                case 128:
                    recordOpcodeSlot(emitContext, 185);
                    recordOpcodeSlot(emitContext, 179);
                    break;
                case 130:
                    recordOpcodeSlot(emitContext, 186);
                    this.emitConstPoolSlot(emitContext, count, 2);
                    recordOpcodeSlot(emitContext, 187);
                    recordOpcodeSlot(emitContext, 188);
                    recordOpcodeSlot(emitContext, 184);
            }

            recordOpcodeSlot(emitContext, 178);
        }
    }

    private int internInvokeRef(StackVmEmitter.EmitContext emitContext, MethodInsnNode call, int count) {
        StackVmEmitter.MethodCallRef methodCallRef = new StackVmEmitter.MethodCallRef(call.owner, call.name, call.desc, count);

        for (int idx = 0; idx < emitContext.entriesBackup.size(); idx++) {
            if (emitContext.entriesBackup.get(idx).equals(methodCallRef)) {
                return idx;
            }
        }

        if (emitContext.entriesBackup.size() > 65535) {
            throw new StackVmEmitter.StackVmLiftException("too many VM method refs");
        }

        emitContext.entriesBackup.add(methodCallRef);
        return emitContext.entriesBackup.size() - 1;
    }

    private boolean emitFieldAccessReference(StackVmEmitter.EmitContext emitContext, FieldInsnNode fieldAccess, int count) {
        int countAlt = this.descriptorLetterToLoadOpcode(fieldAccess.desc, count == 180);
        if (countAlt < 0) {
            return false;
        }

        int countNext = this.reportInstanceFieldOverflow(emitContext, fieldAccess);
        recordOpcodeSlot(emitContext, countAlt);
        reportAndAppend(emitContext, countNext);
        return true;
    }

    private void emitLongMicroAlu(StackVmEmitter.EmitContext emitContext, int count) {
        if (count == 117) {
            recordOpcodeSlot(emitContext, 195);
            this.emitConstPoolSlot(emitContext, count, 0);
            recordOpcodeSlot(emitContext, 198);
            this.emitConstPoolSlot(emitContext, count, 1);
            recordOpcodeSlot(emitContext, 200);
            recordOpcodeSlot(emitContext, 197);
        } else {
            if (count != 121 && count != 123 && count != 125) {
                recordOpcodeSlot(emitContext, 196);
            } else {
                recordOpcodeSlot(emitContext, 177);
            }

            this.emitConstPoolSlot(emitContext, count, 0);
            recordOpcodeSlot(emitContext, 195);
            this.emitConstPoolSlot(emitContext, count, 1);
            switch (count) {
                case 97:
                    recordOpcodeSlot(emitContext, 202);
                    break;
                case 98:
                case 99:
                case 100:
                case 102:
                case 103:
                case 104:
                case 106:
                case 107:
                case 108:
                case 110:
                case 111:
                case 112:
                case 114:
                case 115:
                case 116:
                case 117:
                case 118:
                case 119:
                case 120:
                case 122:
                case 124:
                case 126:
                case 128:
                case 130:
                default:
                    throw new StackVmEmitter.StackVmLiftException("unsupported long micro alu opcode " + count);
                case 101:
                    recordOpcodeSlot(emitContext, 199);
                    this.emitConstPoolSlot(emitContext, count, 2);
                    recordOpcodeSlot(emitContext, 201);
                    recordOpcodeSlot(emitContext, 202);
                    break;
                case 105:
                    recordOpcodeSlot(emitContext, 208);
                    break;
                case 109:
                    recordOpcodeSlot(emitContext, 209);
                    break;
                case 113:
                    recordOpcodeSlot(emitContext, 210);
                    break;
                case 121:
                    recordOpcodeSlot(emitContext, 211);
                    break;
                case 123:
                    recordOpcodeSlot(emitContext, 212);
                    break;
                case 125:
                    recordOpcodeSlot(emitContext, 213);
                    break;
                case 127:
                    recordOpcodeSlot(emitContext, 203);
                    recordOpcodeSlot(emitContext, 198);
                    break;
                case 129:
                    recordOpcodeSlot(emitContext, 204);
                    recordOpcodeSlot(emitContext, 198);
                    break;
                case 131:
                    recordOpcodeSlot(emitContext, 205);
                    this.emitConstPoolSlot(emitContext, count, 2);
                    recordOpcodeSlot(emitContext, 206);
                    recordOpcodeSlot(emitContext, 207);
                    recordOpcodeSlot(emitContext, 203);
            }

            recordOpcodeSlot(emitContext, 197);
        }
    }

    private int countWideStackSlotsSecondary(StackVmEmitter.EmitContext emitContext, int count) {
        Frame frame = emitContext.frames[count];
        if (frame != null && frame.getStackSize() >= 2) {
            BasicValue basicValue = (BasicValue) frame.getStack(frame.getStackSize() - 1);
            if (basicValue.getSize() == 2) {
                BasicValue basicValueAlt = (BasicValue) frame.getStack(frame.getStackSize() - 2);
                if (basicValueAlt.getSize() == 2) {
                    return 3;
                }

                if (frame.getStackSize() < 3) {
                    return -1;
                }

                BasicValue basicValueNext = (BasicValue) frame.getStack(frame.getStackSize() - 3);
                return basicValueAlt.getSize() == 1 && basicValueNext.getSize() == 1 ? 2 : -1;
            } else {
                if (frame.getStackSize() < 3) {
                    return -1;
                }

                BasicValue basicValueCur = (BasicValue) frame.getStack(frame.getStackSize() - 2);
                BasicValue basicValuePrev = (BasicValue) frame.getStack(frame.getStackSize() - 3);
                if (basicValueCur.getSize() != 1) {
                    return -1;
                }

                if (basicValuePrev.getSize() == 2) {
                    return 1;
                }

                if (frame.getStackSize() < 4) {
                    return -1;
                }

                BasicValue basicValueExtra = (BasicValue) frame.getStack(frame.getStackSize() - 4);
                return basicValuePrev.getSize() == 1 && basicValueExtra.getSize() == 1 ? 0 : -1;
            }
        } else {
            return -1;
        }
    }

    private boolean matchesOwnerOrName(StackVmEmitter.EmitContext emitContext, String text) {
        return emitContext.methodEntry.getMethodNode().name.equals(text) || emitContext.methodEntry.getMethodName().equals(text);
    }

    private boolean locateEntry(StackVmEmitter.EmitContext emitContext, AbstractInsnNode instruction) {
        if (instruction instanceof MethodInsnNode methodInsn && instruction.getOpcode() == 184) {
            MethodNode methodNode = emitContext.methodEntry.getMethodNode();
            int intSlot = methodNode.instructions.indexOf(methodInsn);
            return emitContext.methodEntry.isStaticFlag()
                    && this.internalToBinaryName(emitContext, methodInsn.owner)
                    && this.matchesOwnerOrName(emitContext, methodInsn.name)
                    && (methodNode.desc.equals(methodInsn.desc) || emitContext.methodEntry.getMethodDescriptor().equals(methodInsn.desc))
                    && Type.getReturnType(methodInsn.desc).getSort() == 0
                    && this.walkFromRoot(methodNode, intSlot);
        } else {
            return false;
        }
    }

    public void setUnknownLabel(String text) {
        this.lastFailureReason = text != null && !text.isBlank() ? text : "unknown";
    }

    private AbstractInsnNode walkInstructionChain(MethodNode methodNode, int count) {
        for (int idx = count; idx >= 0; idx--) {
            AbstractInsnNode abstractInsnNode = methodNode.instructions.get(idx);
            if (!(abstractInsnNode instanceof LabelNode) && !(abstractInsnNode instanceof FrameNode) && !(abstractInsnNode instanceof LineNumberNode)) {
                return abstractInsnNode;
            }
        }

        return null;
    }

    private long computeLongResult(int count) {
        return computeMixedHashLong(this.polymorphicSeed, count);
    }

    public long getEmittedBytecodeBytes() {
        return this.longCounter.get();
    }

    private void emitJniRefLocals(StackVmEmitter.EmitContext emitContext, StringBuilder builder, Type type, Type[] types, boolean flag, String textArg) {
        MethodNode methodNode = emitContext.methodEntry.getMethodNode();
        InsnList insns = methodNode.instructions;
        List items = methodNode.tryCatchBlocks;
        HashMap map = new HashMap();
        HashMap mapAlt = new HashMap();
        int intCount = 0;

        for (AbstractInsnNode insn : insns) {
            if (insn instanceof LabelNode label) {
                map.put(label, intCount);
                Label labelAlt = label.getLabel();
                if (labelAlt != null) {
                    mapAlt.put(labelAlt, intCount);
                }
            }

            intCount++;
        }

        int intBound = Math.min(8192, Math.max(256, Math.max(emitContext.indexOrCountExtended, methodNode.maxStack * 4 + 100)));
        int count = Math.min(4096, Math.max(128, Math.max(emitContext.indexOrCount, methodNode.maxLocals) * 3 + 16));
        String textAlt = flag ? "jclass" : "jobject";
        builder.append("static __attribute__((noinline, used)) ")
                .append(NativeCodegenSupport.voidTypeName(type))
                .append(" ")
                .append(textArg)
                .append("(JNIEnv *env, ")
                .append(textAlt)
                .append(" thiz");

        for (int idx = 0; idx < types.length; idx++) {
            builder.append(", ").append(NativeCodegenSupport.voidTypeName(types[idx])).append(" arg").append(idx);
        }

        builder.append(") {\n");
        String textNext = emitContext.session.getCodegenSupport().usedByEmitJniRefLocals(emitContext.classEntry, emitContext.methodEntry, type, true);
        if (textNext != null) {
            builder.append(textNext);
            builder.append("}\n\n");
        } else {
            builder.append("    StackValue stack[").append(intBound).append("];\n");
            builder.append("    StackValue locals[").append(count).append("];\n");
            builder.append("    aide_vm_shadow_array aide_shadow_arrays[16];\n");
            builder.append("    for (int _sai = 0; _sai < 16; _sai++) aide_vm_shadow_init(&aide_shadow_arrays[_sai]);\n");
            builder.append("    const int maxStack = ").append(intBound).append(";\n");
            builder.append("    const int maxLocals = ").append(count).append(";\n");
            builder.append("    int sp = 0;\n");
            builder.append("    memset(locals, 0, sizeof(StackValue) * ").append(count).append(");\n");
            int countAlt = 0;
            if (!flag) {
                builder.append("    locals[0].l = thiz;\n");
                countAlt = 1;
            }

            for (int idxAlt = 0; idxAlt < types.length; idxAlt++) {
                String textCur = NativeCodegenSupport.descriptorLetterForSort(types[idxAlt]);
                builder.append("    locals[").append(countAlt).append("].").append(textCur).append(" = arg").append(idxAlt).append(";\n");
                countAlt += types[idxAlt].getSize();
            }

            builder.append("\n");
            NativeCompilationSession nativeCompilationSession = emitContext.session;
            ClassMetadataEntry classEntry = nativeCompilationSession.currentClassEntry;
            String textPrev = nativeCompilationSession.currentClassName;
            String textExtra = nativeCompilationSession.currentMethodName;
            Map mapNext = nativeCompilationSession.labelNodeIndices;
            Map mapCur = nativeCompilationSession.labelIndices;
            Frame[] frameArray = nativeCompilationSession.currentFrames;
            List list = nativeCompilationSession.activeTryCatchBlocks;
            NativeCodegenSupport nativeCodegenSupport = emitContext.session.getCodegenSupport();
            boolean flagAlt = nativeCodegenSupport.isVmFallbackPermitted();
            boolean flagNext = nativeCodegenSupport.isPreferRegisterVm();
            boolean flagCur = nativeCodegenSupport.isVmFallbackEnabled();
            boolean flagPrev = emitContext.stateValueSecondary.isExceptionCheckEnabled();
            boolean flagExtra = emitContext.stateValueSecondary.isStrictModeEnabled();
            boolean flagWork = emitContext.stateValueSecondary.isAntiDebugEnabled();
            Map mapPrev = emitContext.stateValueSecondary.getCachedClassRefs();
            String textWork = emitContext.stateValueSecondary.getLastErrorMessage();
            String text = "";
            nativeCompilationSession.currentFrames = emitContext.frames;
            nativeCompilationSession.activeTryCatchBlocks = items;
            nativeCompilationSession.labelNodeIndices = map;
            nativeCompilationSession.labelIndices = mapAlt;
            nativeCompilationSession.currentClassName = emitContext.classEntry.getName();
            nativeCompilationSession.currentMethodName = emitContext.methodEntry.getMethodName();
            nativeCompilationSession.currentClassEntry = emitContext.classEntry;
            nativeCodegenSupport.setVmFallbackPermitted(true);
            nativeCodegenSupport.setPreferRegisterVm(false);
            nativeCodegenSupport.usedByEmitJniRefLocals(true);
            emitContext.stateValueSecondary.setExceptionCheckEnabled(true);
            emitContext.stateValueSecondary.setStrictModeEnabled(false);
            emitContext.stateValueSecondary.setAntiDebugEnabled(true);

            try {
                boolean flagTemp = this.isEligibleMethodOrInsn(emitContext, type, types, flag, items);
                Map mapExtra = flagTemp ? nativeCodegenSupport.staticFieldCacheMap(emitContext.classEntry, emitContext.methodEntry) : Map.of();
                String textTemp = nativeCodegenSupport.emitTextField(mapExtra, type, "    ");
                String textSub = nativeCodegenSupport.normalizeTextOrCheckBlank(mapExtra, "    ");
                text = textSub;
                emitContext.stateValueSecondary.assignLocalMapNullSafe(mapExtra);
                emitContext.stateValueSecondary.storeTextOrEmpty(textSub);
                builder.append(textTemp);
                if (flagTemp) {
                    builder.append("CORE_START_:; \n");
                }

                int countNext = 0;
                HashSet seen = new HashSet();

                for (AbstractInsnNode insnAlt : insns) {
                    if (insnAlt instanceof LabelNode labelNext) {
                        String textInner = NativeCodegenSupport.descriptorNameFor(labelNext);
                        if (seen.add(textInner)) {
                            builder.append(textInner).append(":; \n");
                        }
                    }

                    for (java.util.Map.Entry entry : ((java.util.Map<?, ?>) map.entrySet()).entrySet()) {
                        if ((Integer) entry.getValue() == countNext && entry.getKey() != insnAlt) {
                            String textOuter = NativeCodegenSupport.descriptorNameFor((LabelNode) entry.getKey());
                            if (seen.add(textOuter)) {
                                builder.append(textOuter).append(":; \n");
                            }
                        }
                    }

                    if (flagTemp && this.locateEntry(emitContext, insnAlt)) {
                        this.emitArgumentWidths(builder, (MethodInsnNode) insnAlt);
                        countNext++;
                    } else {
                        builder.append(emitContext.stateValueSecondary.emitMethodDispatch(insnAlt, map, countNext, type, emitContext.frames, items, emitContext.classEntry.getName(), methodNode.name, methodNode.desc));
                        countNext++;
                    }
                }
            } finally {
                nativeCompilationSession.currentClassEntry = classEntry;
                nativeCompilationSession.currentClassName = textPrev;
                nativeCompilationSession.currentMethodName = textExtra;
                nativeCompilationSession.labelNodeIndices = mapNext;
                nativeCompilationSession.labelIndices = mapCur;
                nativeCompilationSession.currentFrames = frameArray;
                nativeCompilationSession.activeTryCatchBlocks = list;
                nativeCodegenSupport.setVmFallbackPermitted(flagAlt);
                nativeCodegenSupport.setPreferRegisterVm(flagNext);
                nativeCodegenSupport.usedByEmitJniRefLocals(flagCur);
                emitContext.stateValueSecondary.setExceptionCheckEnabled(flagPrev);
                emitContext.stateValueSecondary.setStrictModeEnabled(flagExtra);
                emitContext.stateValueSecondary.setAntiDebugEnabled(flagWork);
                emitContext.stateValueSecondary.assignLocalMapNullSafe(mapPrev);
                emitContext.stateValueSecondary.storeTextOrEmpty(textWork);
            }

            builder.append(text);
            this.usedByEmitJniRefLocals(builder, type);
            builder.append("}\n\n");
        }
    }

    private int reportStaticFieldOverflow(StackVmEmitter.EmitContext emitContext, FieldInsnNode fieldAccess) {
        StackVmEmitter.ClassMemberRef classMemberRef = new StackVmEmitter.ClassMemberRef(fieldAccess.owner, fieldAccess.name, fieldAccess.desc);

        for (int idx = 0; idx < emitContext.entriesSecondary.size(); idx++) {
            if (emitContext.entriesSecondary.get(idx).equals(classMemberRef)) {
                return idx;
            }
        }

        if (emitContext.entriesSecondary.size() > 65535) {
            throw new StackVmEmitter.StackVmLiftException("too many VM static field refs");
        }

        emitContext.entriesSecondary.add(classMemberRef);
        return emitContext.entriesSecondary.size() - 1;
    }

    public long readCachedCounter() {
        return this.totalBytecodeBytes.get();
    }

    private void usedByEmitJniRefLocals(StringBuilder builder, Type type) {
        switch (type.getSort()) {
            case 0:
                builder.append("    return;\n");
                break;
            case 1:
            case 2:
            case 3:
            case 4:
            case 5:
            default:
                builder.append("    if (sp > 0 && sp <= maxStack) return stack[sp - 1].i;\n");
                builder.append("    return 0;\n");
                break;
            case 6:
                builder.append("    if (sp > 0 && sp <= maxStack) return stack[sp - 1].f;\n");
                builder.append("    return 0.0f;\n");
                break;
            case 7:
                builder.append("    if (sp > 0 && sp <= maxStack) return stack[sp - 1].j;\n");
                builder.append("    return 0LL;\n");
                break;
            case 8:
                builder.append("    if (sp > 0 && sp <= maxStack) return stack[sp - 1].d;\n");
                builder.append("    return 0.0;\n");
                break;
            case 9:
            case 10:
                builder.append("    if (sp > 0 && sp <= maxStack) return stack[sp - 1].l;\n");
                builder.append("    return NULL;\n");
        }
    }

    private boolean readBytes(StackVmEmitter.EmitContext emitContext, int count, String text, int countArg) {
        byte[] utfBytes = text.getBytes(StandardCharsets.UTF_8);
        if (utfBytes.length != 0 && utfBytes.length <= 240) {
            int intSize = emitContext.bytecodeBuffer.size();
            int countAlt = computeMixedHashInt(text, emitContext.indexOrCountQuaternary ^ intSize ^ countArg);
            recordOpcodeSlot(emitContext, count);
            emitFramePushInstructionAlt(emitContext, utfBytes.length);
            emitFramePushInstructionAlt(emitContext, countAlt);

            for (int idx = 0; idx < utfBytes.length; idx++) {
                int len = computeMixedHashInt(countAlt, idx, emitContext.indexOrCountQuaternary, intSize, utfBytes.length, count);
                emitFramePushInstructionAlt(emitContext, utfBytes[idx] & 255 ^ len);
            }

            return true;
        } else {
            return false;
        }
    }

    private void emitFloatFramePush(StackVmEmitter.EmitContext emitContext, float ratio) {
        recordOpcodeSlot(emitContext, 3);
        emitFramePushInstructionSecondary(emitContext, Float.floatToRawIntBits(ratio));
    }

    private int nextRandomInt(MethodNode methodNode, Type[] types, boolean flag) {
        int count = methodNode.maxLocals;
        int countAlt = flag ? 0 : 1;

        for (Type type : types) {
            countAlt += type.getSize();
        }

        count = Math.max(count, countAlt);

        for (AbstractInsnNode insn : methodNode.instructions) {
            if (insn instanceof VarInsnNode varInsn) {
                byte bVal = switch (varInsn.getOpcode()) {
                    case 22, 24, 55, 57 -> 2;
                    default -> 1;
                };
                count = Math.max(count, varInsn.var + bVal);
            } else if (insn instanceof IincInsnNode iincInsnNode) {
                count = Math.max(count, iincInsnNode.var + 1);
            }
        }

        return count;
    }

    private void emitOwnerNameLookup(StackVmEmitter.EmitContext emitContext, StringBuilder builder, int count) {
        if (!emitContext.entriesScoped.isEmpty()) {
            for (int idx = 0; idx < emitContext.entriesScoped.size(); idx++) {
                StackVmEmitter.FieldRef fieldRef = emitContext.entriesScoped.get(idx);
                emitInterfaceFieldText(builder, count, idx, "owner", fieldRef.owner, 1331121746);
                emitInterfaceFieldText(builder, count, idx, "name", fieldRef.name, 1312902469);
                emitInterfaceFieldText(builder, count, idx, "desc", fieldRef.desc, 1145393987);
            }
        }

        builder.append("static vmp_static_field_ref vmp_instance_fields_").append(count).append("[] = {");
        if (emitContext.entriesScoped.isEmpty()) {
            builder.append(" { NULL, NULL, NULL, NULL, NULL } ");
        } else {
            for (int idxAlt = 0; idxAlt < emitContext.entriesScoped.size(); idxAlt++) {
                if (idxAlt % 4 == 0) {
                    builder.append("\n    ");
                }

                builder.append("{ vmp_if_")
                        .append(count)
                        .append("_")
                        .append(idxAlt)
                        .append("_owner, vmp_if_")
                        .append(count)
                        .append("_")
                        .append(idxAlt)
                        .append("_name, vmp_if_")
                        .append(count)
                        .append("_")
                        .append(idxAlt)
                        .append("_desc, NULL, NULL }");
                if (idxAlt < emitContext.entriesScoped.size() - 1) {
                    builder.append(", ");
                }
            }

            builder.append("\n");
        }

        builder.append("};\n");
        builder.append("static const int vmp_instance_fields_").append(count).append("_count = ").append(emitContext.entriesScoped.size()).append(";\n");
        builder.append("static int vmp_instance_fields_").append(count).append("_decoded = 0;\n");
        if (!emitContext.entriesScoped.isEmpty()) {
            builder.append("static void vmp_wipe_instance_fields_").append(count).append("(void) {\n");

            for (int idxNext = 0; idxNext < emitContext.entriesScoped.size(); idxNext++) {
                emitIfPrefix(builder, count, idxNext, "owner");
                emitIfPrefix(builder, count, idxNext, "name");
                emitIfPrefix(builder, count, idxNext, "desc");
            }

            builder.append("}\n");
            builder.append("static void vmp_wipe_instance_field_owners_names_").append(count).append("(void) {\n");

            for (int idxCur = 0; idxCur < emitContext.entriesScoped.size(); idxCur++) {
                emitIfPrefix(builder, count, idxCur, "owner");
                emitIfPrefix(builder, count, idxCur, "name");
            }

            builder.append("}\n");
        }

        builder.append("static int vmp_init_instance_fields_").append(count).append("(JNIEnv *env) {\n");
        if (!emitContext.entriesScoped.isEmpty()) {
            builder.append("    if (!vmp_instance_fields_").append(count).append("_decoded) {\n");

            for (int idxPrev = 0; idxPrev < emitContext.entriesScoped.size(); idxPrev++) {
                emitIfPrefixAlt(builder, count, idxPrev, "owner");
                emitIfPrefixAlt(builder, count, idxPrev, "name");
                emitIfPrefixAlt(builder, count, idxPrev, "desc");
            }

            builder.append("        vmp_instance_fields_").append(count).append("_decoded = 1;\n");
            builder.append("    }\n");
        }

        builder.append("    for (int i = 0; i < vmp_instance_fields_").append(count).append("_count; i++) {\n");
        builder.append("        if (vmp_instance_fields_").append(count).append("[i].fid != NULL) continue;\n");
        builder.append("        jclass local_cls = (*env)->FindClass(env, vmp_instance_fields_").append(count).append("[i].owner);\n");
        emitWipeInstanceFields(emitContext, builder, count, "local_cls == NULL");
        builder.append("        vmp_instance_fields_").append(count).append("[i].cls = (jclass)(*env)->NewGlobalRef(env, local_cls);\n");
        builder.append("        (*env)->DeleteLocalRef(env, local_cls);\n");
        emitWipeInstanceFields(emitContext, builder, count, "vmp_instance_fields_" + count + "[i].cls == NULL");
        builder.append("        vmp_instance_fields_")
                .append(count)
                .append("[i].fid = (*env)->GetFieldID(env, vmp_instance_fields_")
                .append(count)
                .append("[i].cls, vmp_instance_fields_")
                .append(count)
                .append("[i].name, vmp_instance_fields_")
                .append(count)
                .append("[i].desc);\n");
        emitWipeInstanceFields(emitContext, builder, count, "vmp_instance_fields_" + count + "[i].fid == NULL");
        builder.append("    }\n");
        if (!emitContext.entriesScoped.isEmpty()) {
            builder.append("    vmp_wipe_instance_field_owners_names_").append(count).append("();\n");
        }

        builder.append("    return VM_STATE_OK;\n");
        builder.append("}\n\n");
    }

    private boolean canInternInvoke(StackVmEmitter.EmitContext emitContext, MethodInsnNode call, int count) {
        if (this.lookupByIndex(count) < 0 || Type.getArgumentTypes(call.desc).length > 255) {
            return false;
        }

        if (count == 185) {
            return false;
        }

        int countAlt = this.internInvokeRef(emitContext, call, count);
        recordOpcodeSlot(emitContext, this.lookupByIndex(count));
        reportAndAppend(emitContext, countAlt);
        return true;
    }

    private boolean computeMatchesTargetPattern(InvokeDynamicInsnNode invokeDynamicInsnNode) {
        if (invokeDynamicInsnNode != null && invokeDynamicInsnNode.bsm != null) {
            Type type = Type.getReturnType(invokeDynamicInsnNode.desc);
            return type.getSort() == 10
                    && "java/lang/String".equals(type.getInternalName())
                    && "java/lang/invoke/StringConcatFactory".equals(invokeDynamicInsnNode.bsm.getOwner())
                    && ("makeConcatWithConstants".equals(invokeDynamicInsnNode.name) || "makeConcat".equals(invokeDynamicInsnNode.name));
        } else {
            return false;
        }
    }

    private boolean isEligibleMethodOrInsn(MethodNode methodNode, int count) {
        AbstractInsnNode abstractInsnNode = this.walkInstructionChain(methodNode, count - 1);
        return abstractInsnNode != null && abstractInsnNode.getOpcode() == 100;
    }

    private void computeProcessTargetItem(StackVmEmitter.EmitContext emitContext, AbstractInsnNode instruction, int count) {
        if (this.paddingMax > 0) {
            int countAlt = this.paddingMax - this.paddingMin + 1;
            int countNext = this.paddingMin + Math.floorMod(emitContext.indexOrCountQuaternary * 31 + count * 17 + instruction.getOpcode(), countAlt);
            boolean flag = isOpcodeInLowBand(instruction.getOpcode()) || instruction instanceof TableSwitchInsnNode || instruction instanceof LookupSwitchInsnNode;

            for (int idx = 0; idx < countNext; idx++) {
                long len = finalizeSplitMixWord(emitContext.indexOrCountQuaternary, count, idx) ^ emitContext.bytecodeBuffer.size() * -6752110988234923001L;
                boolean flagAlt = emitContext.stateValue != null && (flag || (len >>> 3 & 3L) == 0L);
                if (emitContext.stateValue != null && (len >>> 5 & 3L) == 0L) {
                    this.emitLongFramePushTagged(emitContext, len ^ Long.rotateLeft(len, 23));
                } else if (flagAlt) {
                    recordOpcodeSlot(emitContext, 10);
                    int countCur = Math.floorMod(len ^ len >>> 17, 3);
                    emitFramePushInstructionAlt(emitContext, countCur);
                    if (countCur == 0) {
                        emitFramePushInstruction(emitContext, (int) len);
                    } else if (countCur == 1) {
                        emitFramePushInstructionSecondary(emitContext, (int) Long.rotateLeft(len, 11));
                    } else {
                        emitFramePushInstruction(emitContext, len ^ Long.rotateLeft(len, 29));
                    }
                } else {
                    recordOpcodeSlot(emitContext, 0);
                }
            }
        }
    }

    private void computeProcessTargetItem(StackVmEmitter.EmitContext emitContext, StringBuilder builder, int count) {
        if (!emitContext.entriesBackup.isEmpty()) {
            for (int idx = 0; idx < emitContext.entriesBackup.size(); idx++) {
                StackVmEmitter.MethodCallRef methodCallRef = emitContext.entriesBackup.get(idx);
                emitSlotFrameFieldAlt(builder, count, idx, "owner", methodCallRef.owner, 1331121746);
                emitSlotFrameFieldAlt(builder, count, idx, "name", methodCallRef.name, 1312902469);
                emitSlotFrameFieldAlt(builder, count, idx, "desc", methodCallRef.desc, 1145393987);
            }
        }

        builder.append("static vmp_method_ref vmp_method_refs_").append(count).append("[] = {");
        if (emitContext.entriesBackup.isEmpty()) {
            builder.append(" { NULL, NULL, NULL, 0, NULL, NULL } ");
        } else {
            for (int idxAlt = 0; idxAlt < emitContext.entriesBackup.size(); idxAlt++) {
                StackVmEmitter.MethodCallRef methodCallRefAlt = emitContext.entriesBackup.get(idxAlt);
                if (idxAlt % 4 == 0) {
                    builder.append("\n    ");
                }

                builder.append("{ vmp_mr_")
                        .append(count)
                        .append("_")
                        .append(idxAlt)
                        .append("_owner, vmp_mr_")
                        .append(count)
                        .append("_")
                        .append(idxAlt)
                        .append("_name, vmp_mr_")
                        .append(count)
                        .append("_")
                        .append(idxAlt)
                        .append("_desc, ")
                        .append(methodCallRefAlt.opcode)
                        .append(", NULL, NULL }");
                if (idxAlt < emitContext.entriesBackup.size() - 1) {
                    builder.append(", ");
                }
            }

            builder.append("\n");
        }

        builder.append("};\n");
        builder.append("static const int vmp_method_refs_").append(count).append("_count = ").append(emitContext.entriesBackup.size()).append(";\n");
        builder.append("static int vmp_method_refs_").append(count).append("_decoded = 0;\n");
        if (!emitContext.entriesBackup.isEmpty()) {
            builder.append("static void vmp_wipe_method_refs_").append(count).append("(void) {\n");

            for (int idxNext = 0; idxNext < emitContext.entriesBackup.size(); idxNext++) {
                emitSlotFrameFieldTextAlt(builder, count, idxNext, "owner");
                emitSlotFrameFieldTextAlt(builder, count, idxNext, "name");
                emitSlotFrameFieldTextAlt(builder, count, idxNext, "desc");
            }

            builder.append("}\n");
            builder.append("static void vmp_wipe_method_ref_owners_").append(count).append("(void) {\n");

            for (int idxCur = 0; idxCur < emitContext.entriesBackup.size(); idxCur++) {
                emitSlotFrameFieldTextAlt(builder, count, idxCur, "owner");
            }

            builder.append("}\n");
        }

        builder.append("static int vmp_init_method_refs_").append(count).append("(JNIEnv *env) {\n");
        if (!emitContext.entriesBackup.isEmpty()) {
            builder.append("    if (!vmp_method_refs_").append(count).append("_decoded) {\n");

            for (int idxPrev = 0; idxPrev < emitContext.entriesBackup.size(); idxPrev++) {
                emitMethodRefPrefix(builder, count, idxPrev, "owner");
                emitMethodRefPrefix(builder, count, idxPrev, "name");
                emitMethodRefPrefix(builder, count, idxPrev, "desc");
            }

            builder.append("        vmp_method_refs_").append(count).append("_decoded = 1;\n");
            builder.append("    }\n");
        }

        builder.append("    for (int i = 0; i < vmp_method_refs_").append(count).append("_count; i++) {\n");
        builder.append("        if (vmp_method_refs_").append(count).append("[i].mid != NULL) continue;\n");
        builder.append("        jclass local_cls = (*env)->FindClass(env, vmp_method_refs_").append(count).append("[i].owner);\n");
        renderConditionalText(emitContext, builder, count, "local_cls == NULL");
        builder.append("        vmp_method_refs_").append(count).append("[i].cls = (jclass)(*env)->NewGlobalRef(env, local_cls);\n");
        builder.append("        (*env)->DeleteLocalRef(env, local_cls);\n");
        renderConditionalText(emitContext, builder, count, "vmp_method_refs_" + count + "[i].cls == NULL");
        builder.append("        if (vmp_method_refs_").append(count).append("[i].opcode == ").append(184).append(") {\n");
        builder.append("            vmp_method_refs_")
                .append(count)
                .append("[i].mid = (*env)->GetStaticMethodID(env, vmp_method_refs_")
                .append(count)
                .append("[i].cls, vmp_method_refs_")
                .append(count)
                .append("[i].name, vmp_method_refs_")
                .append(count)
                .append("[i].desc);\n");
        builder.append("        } else {\n");
        builder.append("            vmp_method_refs_")
                .append(count)
                .append("[i].mid = (*env)->GetMethodID(env, vmp_method_refs_")
                .append(count)
                .append("[i].cls, vmp_method_refs_")
                .append(count)
                .append("[i].name, vmp_method_refs_")
                .append(count)
                .append("[i].desc);\n");
        builder.append("        }\n");
        renderConditionalText(emitContext, builder, count, "vmp_method_refs_" + count + "[i].mid == NULL");
        builder.append("    }\n");
        if (!emitContext.entriesBackup.isEmpty()) {
            builder.append("    vmp_wipe_method_ref_owners_").append(count).append("();\n");
        }

        builder.append("    return VM_STATE_OK;\n");
        builder.append("}\n\n");
    }

    private void emitExceptionCatch(StackVmEmitter.EmitContext emitContext, StringBuilder builder, int count) {
        ArrayList items = new ArrayList();

        for (StackVmEmitter.ExceptionHandlerEntry exceptionHandlerEntry : emitContext.entries) {
            Integer integer = emitContext.labelNode.get(exceptionHandlerEntry.labelNodeTertiary);
            Integer integerAlt = emitContext.labelNode.get(exceptionHandlerEntry.labelNodeSecondary);
            Integer integerNext = emitContext.labelNode.get(exceptionHandlerEntry.labelNode);
            if (integer != null && integerAlt != null && integerNext != null && integer < emitContext.entriesAuxiliary.size() && integerAlt < emitContext.entriesAuxiliary.size() && integerNext < emitContext.entriesAuxiliary.size()) {
                int countAlt = emitContext.entriesAuxiliary.get(integer);
                int countNext = emitContext.entriesAuxiliary.get(integerAlt);
                int countCur = emitContext.entriesAuxiliary.get(integerNext);
                if (countAlt <= 65535 && countNext <= 65535 && countCur <= 65535) {
                    items.add(new int[]{countAlt, countNext, countCur, exceptionHandlerEntry.nameOrTag != null ? items.size() : 65535});
                }
            }
        }

        int intCount = 0;
        ArrayList list = new ArrayList();

        for (StackVmEmitter.ExceptionHandlerEntry exceptionHandlerEntryAlt : emitContext.entries) {
            if (exceptionHandlerEntryAlt.nameOrTag != null) {
                String text = exceptionHandlerEntryAlt.nameOrTag;
                int countPrev = computeMixedHashIntAlt(text, count ^ intCount ^ 4544596);
                int countExtra = hashNameWithCounters("vmp_ex_type_", count, intCount, "catch", text, 4544596);
                builder.append("static const uint8_t vmp_ex_type_")
                        .append(count)
                        .append("_")
                        .append(intCount)
                        .append("_enc[] = ")
                        .append(obfuscateConstantString(text, countPrev ^ countExtra))
                        .append(";\n");
                builder.append("static char vmp_ex_type_")
                        .append(count)
                        .append("_")
                        .append(intCount)
                        .append("[sizeof(vmp_ex_type_")
                        .append(count)
                        .append("_")
                        .append(intCount)
                        .append("_enc)];\n");
                builder.append("static const uint32_t vmp_ex_type_")
                        .append(count)
                        .append("_")
                        .append(intCount)
                        .append("_key = ")
                        .append(Integer.toUnsignedString(countPrev))
                        .append("u;\n");
                builder.append("static const uint32_t vmp_ex_type_")
                        .append(count)
                        .append("_")
                        .append(intCount)
                        .append("_ctx = ")
                        .append(Integer.toUnsignedString(countExtra))
                        .append("u;\n");
                list.add(intCount);
                intCount++;
            } else {
                list.add(65535);
            }
        }

        items.clear();
        int countWork = 0;

        for (StackVmEmitter.ExceptionHandlerEntry exceptionHandlerEntryNext : emitContext.entries) {
            Integer integerCur = emitContext.labelNode.get(exceptionHandlerEntryNext.labelNodeTertiary);
            Integer integerPrev = emitContext.labelNode.get(exceptionHandlerEntryNext.labelNodeSecondary);
            Integer integerExtra = emitContext.labelNode.get(exceptionHandlerEntryNext.labelNode);
            if (integerCur != null && integerPrev != null && integerExtra != null) {
                if (integerCur < emitContext.entriesAuxiliary.size() && integerPrev < emitContext.entriesAuxiliary.size() && integerExtra < emitContext.entriesAuxiliary.size()) {
                    int countTemp = emitContext.entriesAuxiliary.get(integerCur);
                    int countSub = emitContext.entriesAuxiliary.get(integerPrev);
                    int countInner = emitContext.entriesAuxiliary.get(integerExtra);
                    if (countTemp <= 65535 && countSub <= 65535 && countInner <= 65535) {
                        items.add(new int[]{countTemp, countSub, countInner, (Integer) list.get(countWork)});
                        countWork++;
                    } else {
                        countWork++;
                    }
                } else {
                    countWork++;
                }
            } else {
                countWork++;
            }
        }

        if (intCount > 0) {
            builder.append("static const char *vmp_ex_types_").append(count).append("[] = {");

            for (int idx = 0; idx < intCount; idx++) {
                if (idx > 0) {
                    builder.append(", ");
                }

                builder.append("vmp_ex_type_").append(count).append("_").append(idx);
            }

            builder.append("};\n");
        } else {
            builder.append("static const char **vmp_ex_types_").append(count).append(" = NULL;\n");
        }

        builder.append("static const int vmp_ex_type_count_").append(count).append(" = ").append(intCount).append(";\n");
        builder.append("static __attribute__((noinline, used)) void vmp_decode_ex_types_").append(count).append("(void) {\n");
        if (intCount > 0) {
            for (int idxAlt = 0; idxAlt < intCount; idxAlt++) {
                builder.append("    aide_dec_cstr_ctx(vmp_ex_type_")
                        .append(count)
                        .append("_")
                        .append(idxAlt)
                        .append(", vmp_ex_type_")
                        .append(count)
                        .append("_")
                        .append(idxAlt)
                        .append("_enc, sizeof(vmp_ex_type_")
                        .append(count)
                        .append("_")
                        .append(idxAlt)
                        .append("_enc), vmp_ex_type_")
                        .append(count)
                        .append("_")
                        .append(idxAlt)
                        .append("_key, vmp_ex_type_")
                        .append(count)
                        .append("_")
                        .append(idxAlt)
                        .append("_ctx);\n");
            }
        }

        builder.append("}\n\n");
        builder.append("static const vmp_ex_entry vmp_ex_table_").append(count).append("[] = {");
        if (items.isEmpty()) {
            builder.append(" {0,0,0,0xFFFF} ");
        } else {
            for (int idxNext = 0; idxNext < items.size(); idxNext++) {
                int[] intArray = (int[]) items.get(idxNext);
                if (idxNext % 4 == 0) {
                    builder.append("\n    ");
                }

                builder.append("{").append(intArray[0]).append(",").append(intArray[1]).append(",").append(intArray[2]).append(",").append(intArray[3]).append("}");
                if (idxNext < items.size() - 1) {
                    builder.append(", ");
                }
            }

            builder.append("\n");
        }

        builder.append("};\n");
        builder.append("static const int vmp_ex_table_").append(count).append("_count = ").append(items.size()).append(";\n\n");
    }

    public int getInlinedMethodCount() {
        return this.counterSecondary.get();
    }

    private void emitLongFramePush(StackVmEmitter.EmitContext emitContext, int count) {
        recordOpcodeSlot(emitContext, 1);
        emitFramePushInstructionSecondary(emitContext, count);
    }

    private int lookupByIndex(int count) {
        return switch (count) {
            case 182 -> 160;
            case 183 -> 161;
            case 184 -> 162;
            case 185 -> 163;
            default -> -1;
        };
    }

    private void emitFieldKeyedPush(StackVmEmitter.EmitContext emitContext, byte[] data) {
        long seed = this.computeLongResult(emitContext.indexOrCountQuaternary);
        int count = computeIntResult(seed);

        for (StackVmEmitter.BytecodePatchSpan bytecodePatchSpan : emitContext.entriesInternal) {
            for (int idx = 0; idx < bytecodePatchSpan.width(); idx++) {
                int countAlt = bytecodePatchSpan.offset() + idx;
                data[countAlt] = deriveRotationFromCounters(data[countAlt], seed, count, countAlt, idx, bytecodePatchSpan.width());
            }
        }
    }

    public void setMethodMap(Map<String, MethodNode> map) {
        this.methodMap = map == null ? Collections.emptyMap() : map;
    }

    private int descriptorLetterToLoadOpcode(String text, boolean flag) {
        return switch (text.charAt(0)) {
            case 'B', 'C', 'D', 'F', 'I', 'J', 'L', 'S', 'Z', '[' -> flag ? 158 : 159;
            default -> -1;
        };
    }

    private boolean isInvokePackageRef(MethodNode methodNode) {
        if (methodNode != null && methodNode.instructions != null) {
            for (AbstractInsnNode idx = methodNode.instructions.getFirst(); idx != null; idx = idx.getNext()) {
                if (idx instanceof MethodInsnNode methodInsn && methodInsn.owner != null && methodInsn.owner.startsWith("java/lang/invoke/")) {
                    return true;
                }
            }

            return false;
        } else {
            return false;
        }
    }

    private String internalToBinaryName(String text, Map<String, String> map) {
        if (map != null && !map.isEmpty()) {
            String textAlt = text.replace('/', '.');

            for (Entry entry : map.entrySet()) {
                String textNext = (String) entry.getValue();
                if (textNext != null && textNext.replace('/', '.').equals(textAlt)) {
                    return ((String) entry.getKey()).replace('.', '/');
                }
            }

            return text;
        } else {
            return text;
        }
    }

    private boolean isSupportedTypeShape(Type type) {
        int intSort = type.getSort();
        return intSort != 10 && intSort != 9 && intSort != 11 && intSort != 0;
    }

    private int computeIntResult(String text, boolean flag) {
        return switch (text.charAt(0)) {
            case 'B', 'C', 'I', 'S', 'Z' -> flag ? 129 : 130;
            case 'D' -> flag ? 135 : 136;
            default -> -1;
            case 'F' -> flag ? 133 : 134;
            case 'J' -> flag ? 131 : 132;
            case 'L', '[' -> flag ? 137 : 138;
        };
    }

    private void emitLabelPush(StackVmEmitter.EmitContext emitContext, LabelNode label) {
        int intSize = emitContext.bytecodeBuffer.size();
        reportAndAppend(emitContext, 0);
        emitContext.entriesExtended.add(new StackVmEmitter.BranchFixup(label, intSize));
    }

    public String joinInstanceNames() {
        if (this.emittedOpcodeSet.isEmpty()) {
            return "";
        }

        ArrayList items = new ArrayList<>(this.emittedOpcodeSet);
        Collections.sort(items);
        return items.toString();
    }

    private boolean isEligibleMethodOrInsn(StackVmEmitter.EmitContext emitContext, MethodInsnNode call, int count, int countArg) {
        MethodNode methodNode = emitContext.methodEntry.getMethodNode();
        int intSlot = methodNode.instructions.indexOf(call);
        boolean flag = this.walkFromRoot(methodNode, intSlot);
        boolean flagAlt = this.isEligibleMethodOrInsn(methodNode, intSlot);
        boolean flagNext = emitContext.methodEntry.isStaticFlag();
        boolean flagCur = countArg == 0;
        boolean flagPrev = this.internalToBinaryName(emitContext, call.owner);
        boolean flagExtra = this.matchesOwnerOrName(emitContext, call.name);
        boolean flagWork = methodNode.desc.equals(call.desc) || emitContext.methodEntry.getMethodDescriptor().equals(call.desc);
        boolean flagTemp = Type.getReturnType(call.desc).getSort() == 0;
        if (flag && flagAlt && flagNext && flagCur && flagPrev && flagExtra && flagWork && flagTemp) {
            Type[] types = Type.getArgumentTypes(call.desc);
            if (types.length == 1 && types[0].getSort() == 5 && methodNode.maxLocals == 1) {
                int intCount = 0;

                for (int idx = types.length - 1; idx >= 0; idx--) {
                    intCount += types[idx].getSize();
                }

                for (int idxAlt = types.length - 1; idxAlt >= 0; idxAlt--) {
                    intCount -= types[idxAlt].getSize();
                    this.emitReportedPush(emitContext, 8, intCount);
                }

                recordOpcodeSlot(emitContext, 96);
                reportAndAppend(emitContext, 0);
                return true;
            } else {
                return false;
            }
        } else {
            return false;
        }
    }

    public String usedByEmitAotCoreBody(ClassMetadataEntry classEntry, MethodAccessFlags methodEntry, NativeCompilationSession nativeCompilationSession, NativeSourceShardManager nativeSourceShardManager, NativeVmCommonUtils nativeVmCommonUtils, Frame<BasicValue>[] frame, String text) {
        this.lastFailureReason = "none";
        MethodNode methodNode = methodEntry.getMethodNode();
        if (!this.isEligibleMethodOrInsn(methodNode, frame)) {
            return this.setCurrentMethodName("preflight rejected unsupported opcode or missing frames");
        }

        Type type = Type.getReturnType(methodEntry.getMethodDescriptor());
        Type[] types = Type.getArgumentTypes(methodEntry.getMethodDescriptor());
        boolean flag = methodEntry.isStaticFlag();
        int count = this.nextRandomInt(methodNode, types, flag);
        int intBound = Math.max(16, methodNode.maxStack * 2 + 16);
        if (count > this.maxRegisters) {
            AideLogger.debug("VM lift: locals {} > max {} for {}#{}", count, this.maxRegisters, classEntry.getName(), methodEntry.getMethodName());
            return this.setCurrentMethodName("locals " + count + " > max " + this.maxRegisters);
        }

        StackVmEmitter.EmitContext emitContext = new StackVmEmitter.EmitContext();
        emitContext.indexOrCount = count;
        emitContext.indexOrCountAuxiliary = methodNode.maxStack;
        emitContext.indexOrCountExtended = intBound;
        emitContext.frames = frame;
        emitContext.stateValueSecondary = nativeVmCommonUtils;
        emitContext.session = nativeCompilationSession;
        emitContext.indexOrCountQuaternary = METHOD_COUNTER.getAndIncrement();
        emitContext.nameOrTag = text;
        emitContext.classEntry = classEntry;
        emitContext.methodEntry = methodEntry;
        emitContext.flag = false;
        emitContext.indexOrCountSecondary = Math.max(1, count);
        emitContext.indexTable = sampleBoundedInts(emitContext.indexOrCountQuaternary, emitContext.indexOrCountSecondary, emitContext.flag);
        if (this.polymorphicDispatcher) {
            emitContext.stateValue = OpcodePermutationTable.buildSvmbPermutationTable(emitContext.indexOrCountQuaternary, this.polymorphicSeed);
        }

        InsnList insns = methodNode.instructions;
        int intCount = 0;

        for (AbstractInsnNode insn : insns) {
            if (insn instanceof LabelNode) {
                emitContext.labelNode.put((LabelNode) insn, intCount);
            }

            intCount++;
        }

        if (methodNode.tryCatchBlocks != null) {
            for (TryCatchBlockNode tryCatch : methodNode.tryCatchBlocks) {
                if (emitContext.labelNode.containsKey(tryCatch.start) && emitContext.labelNode.containsKey(tryCatch.end) && emitContext.labelNode.containsKey(tryCatch.handler)) {
                    emitContext.entries.add(new StackVmEmitter.ExceptionHandlerEntry(tryCatch.start, tryCatch.end, tryCatch.handler, tryCatch.type));
                }
            }
        }

        try {
            int countAlt = 0;
            this.emitCounterXorPush(emitContext);

            for (AbstractInsnNode insnAlt : insns) {
                emitContext.entriesAuxiliary.add(emitContext.bytecodeBuffer.size());
                if (frame[countAlt] == null) {
                    countAlt++;
                } else if (!(insnAlt instanceof LabelNode) && !(insnAlt instanceof FrameNode) && !(insnAlt instanceof LineNumberNode)) {
                    int countNext = NativeCodegenSupport.countWideStackSlots(frame[countAlt]);
                    Frame len = countAlt + 1 < frame.length ? frame[countAlt + 1] : null;
                    int countCur = len != null ? NativeCodegenSupport.countWideStackSlots(len) : 0;
                    if (!this.checkThresholdOrCondition(emitContext, insnAlt, countAlt, countNext, countCur)) {
                        AideLogger.debug("VM lift: cannot emit opcode {} in {}#{} — falling back", insnAlt.getOpcode(), classEntry.getName(), methodEntry.getMethodName());
                        return this.setCurrentMethodName("cannot emit opcode " + insnAlt.getOpcode() + " at JVM instruction " + countAlt + " (" + insnAlt.getClass().getSimpleName() + ")");
                    }

                    this.computeProcessTargetItem(emitContext, insnAlt, countAlt);
                    if (emitContext.bytecodeBuffer.size() > this.maxBytecodeSize) {
                        AideLogger.debug("VM lift: bytecode > {} bytes for {}#{}", this.maxBytecodeSize, classEntry.getName(), methodEntry.getMethodName());
                        return this.setCurrentMethodName("bytecode size " + emitContext.bytecodeBuffer.size() + " > max " + this.maxBytecodeSize);
                    }

                    countAlt++;
                } else {
                    countAlt++;
                }
            }

            emitContext.entriesAuxiliary.add(emitContext.bytecodeBuffer.size());
        } catch (StackVmEmitter.StackVmLiftException ex) {
            String textAlt = AideLogger.getThrowableDetail(ex);
            AideLogger.debug("VM lift: {} for {}#{}", textAlt, classEntry.getName(), methodEntry.getMethodName());
            return this.setCurrentMethodName(textAlt);
        }

        for (StackVmEmitter.SwitchBlock switchBlock : emitContext.entriesCached) {
            switchBlock.indexOrCountQuaternary = emitContext.bytecodeBuffer.size();
            if (switchBlock.indexOrCountQuaternary > 65535) {
                AideLogger.debug("VM lift: switch table offset overflow ({}) for {}#{}", switchBlock.indexOrCountQuaternary, classEntry.getName(), methodEntry.getMethodName());
                return this.setCurrentMethodName("switch table offset overflow: " + switchBlock.indexOrCountQuaternary);
            }

            reportAndAppend(emitContext, 0);
            if (switchBlock.flag) {
                emitFramePushInstructionSecondary(emitContext, switchBlock.indexOrCountTertiary);
                emitFramePushInstructionSecondary(emitContext, switchBlock.indexOrCountSecondary);

                for (int idx = 0; idx < switchBlock.labelNode.length; idx++) {
                    reportAndAppend(emitContext, 0);
                }
            } else {
                reportAndAppend(emitContext, switchBlock.indexTable.length);

                for (int idxAlt = 0; idxAlt < switchBlock.indexTable.length; idxAlt++) {
                    emitFramePushInstructionSecondary(emitContext, switchBlock.indexTable[idxAlt]);
                    reportAndAppend(emitContext, 0);
                }
            }

            reportPatchOffsetOverflow(emitContext.bytecodeBuffer, switchBlock.indexOrCount, switchBlock.indexOrCountQuaternary);
        }

        if (emitContext.bytecodeBuffer.size() > 65536) {
            AideLogger.debug("VM lift: bytecode size {} exceeds u16 addressable for {}#{}", emitContext.bytecodeBuffer.size(), classEntry.getName(), methodEntry.getMethodName());
            return this.setCurrentMethodName("bytecode size " + emitContext.bytecodeBuffer.size() + " exceeds u16 addressable range");
        }

        for (StackVmEmitter.BranchFixup branchFixup : emitContext.entriesExtended) {
            int countPrev = emitContext.labelNode.get(branchFixup.labelNode);
            int countExtra = emitContext.entriesAuxiliary.get(countPrev);
            if (countExtra > 65535) {
                AideLogger.debug("VM lift: branch target overflow for {}#{}", classEntry.getName(), methodEntry.getMethodName());
                return this.setCurrentMethodName("branch target overflow: " + countExtra);
            }

            reportPatchOffsetOverflow(emitContext.bytecodeBuffer, branchFixup.indexOrCount, countExtra);
        }

        for (StackVmEmitter.SwitchBlock switchBlockAlt : emitContext.entriesCached) {
            int countWork = emitContext.entriesAuxiliary.get(emitContext.labelNode.get(switchBlockAlt.labelNodeSecondary));
            if (countWork > 65535) {
                AideLogger.debug("VM lift: switch default target overflow for {}#{}", classEntry.getName(), methodEntry.getMethodName());
                return this.setCurrentMethodName("switch default target overflow: " + countWork);
            }

            reportPatchOffsetOverflow(emitContext.bytecodeBuffer, switchBlockAlt.indexOrCountQuaternary, countWork);
            if (switchBlockAlt.flag) {
                int countTemp = switchBlockAlt.indexOrCountQuaternary + 2 + 4 + 4;

                for (int idxNext = 0; idxNext < switchBlockAlt.labelNode.length; idxNext++) {
                    int countSub = emitContext.entriesAuxiliary.get(emitContext.labelNode.get(switchBlockAlt.labelNode[idxNext]));
                    if (countSub > 65535) {
                        AideLogger.debug("VM lift: tableswitch target[{}] overflow for {}#{}", idxNext, classEntry.getName(), methodEntry.getMethodName());
                        return this.setCurrentMethodName("tableswitch target[" + idxNext + "] overflow: " + countSub);
                    }

                    reportPatchOffsetOverflow(emitContext.bytecodeBuffer, countTemp + idxNext * 2, countSub);
                }
            } else {
                int countInner = switchBlockAlt.indexOrCountQuaternary + 2 + 2;

                for (int idxCur = 0; idxCur < switchBlockAlt.indexTable.length; idxCur++) {
                    int countOuter = emitContext.entriesAuxiliary.get(emitContext.labelNode.get(switchBlockAlt.labelNodeTertiary[idxCur]));
                    if (countOuter > 65535) {
                        AideLogger.debug("VM lift: lookupswitch target[{}] overflow for {}#{}", idxCur, classEntry.getName(), methodEntry.getMethodName());
                        return this.setCurrentMethodName("lookupswitch target[" + idxCur + "] overflow: " + countOuter);
                    }

                    reportPatchOffsetOverflow(emitContext.bytecodeBuffer, countInner + idxCur * 6 + 4, countOuter);
                }
            }
        }

        int intSize = emitContext.entriesPending.size();
        boolean flagAlt = intSize == 0;
        AideLogger.debug(
                "VM lift success: {}#{}{} methodId={} bytecode={}B opcodes={} dispatcher={} encrypted={} bridges={} strictNoBridge={}",
                classEntry.getName(),
                methodEntry.getMethodName(),
                methodEntry.getMethodDescriptor(),
                emitContext.indexOrCountQuaternary,
                emitContext.bytecodeBuffer.size(),
                emitContext.indexOrCountBackup,
                this.describeModeName(),
                this.encryptedBytecodeEnabled,
                intSize,
                flagAlt
        );
        String textNext = this.emitRunMethodTrampoline(emitContext, type, types, flag);
        this.fallbackCount.incrementAndGet();
        this.totalBytecodeBytes.addAndGet(emitContext.bytecodeBuffer.size());
        this.longCounter.addAndGet(emitContext.indexOrCountBackup);
        this.emittedInstructionsCount.addAndGet(intSize);
        if (flagAlt) {
            this.unsupportedCount.incrementAndGet();
        }

        if (this.encryptedBytecodeEnabled) {
            this.skippedCount.incrementAndGet();
        }

        return textNext;
    }

    public int readCachedCounterAlt() {
        return this.fallbackCount.get();
    }

    private String typeSortOf(Type type) {
        if (type.getSort() == 9) {
            return type.getDescriptor().replace('.', '/');
        } else {
            return type.getSort() == 10 ? type.getInternalName() : type.getDescriptor();
        }
    }

    public int getCompiledMethodCount() {
        return this.compiledMethodCount.get();
    }

    private boolean isEligibleMethodOrInsn(MethodNode methodNode, int count, Set<Integer> keys) {
        for (int idx = count; idx < methodNode.instructions.size(); idx++) {
            if (!keys.add(idx)) {
                return false;
            }

            AbstractInsnNode abstractInsnNode = methodNode.instructions.get(idx);
            if (!(abstractInsnNode instanceof LabelNode) && !(abstractInsnNode instanceof FrameNode) && !(abstractInsnNode instanceof LineNumberNode)) {
                int intOpcode = abstractInsnNode.getOpcode();
                if (intOpcode != 0) {
                    if (intOpcode == 177) {
                        return true;
                    }

                    if (intOpcode == 167) {
                        return this.isEligibleMethodOrInsn(methodNode, methodNode.instructions.indexOf(((JumpInsnNode) abstractInsnNode).label), keys);
                    }

                    return false;
                }
            }
        }

        return false;
    }

    public int readCachedCounterHelper() {
        return this.skippedCount.get();
    }

    public void setLicenseSaltMask(long value) {
        this.licenseSaltMask = value;
    }

    public int getFallbackMethodCount() {
        return this.counterTertiary.get();
    }

    private void emitCounterXorPush(StackVmEmitter.EmitContext emitContext) {
        if (emitContext.stateValue != null) {
            long seed = finalizeSplitMixWord(emitContext.indexOrCountQuaternary, emitContext.indexOrCount + emitContext.indexOrCountAuxiliary, 0) ^ 8796040305761435870L;

            for (int idx = 0; idx < 2; idx++) {
                this.emitLongFramePushTagged(emitContext, seed ^ Long.rotateLeft(seed, 17 + idx * 11));
            }
        }
    }

    private int countWideStackSlotsAlt(StackVmEmitter.EmitContext emitContext, int count) {
        Frame frame = emitContext.frames[count];
        if (frame != null && frame.getStackSize() >= 2) {
            BasicValue basicValue = (BasicValue) frame.getStack(frame.getStackSize() - 1);
            BasicValue basicValueAlt = (BasicValue) frame.getStack(frame.getStackSize() - 2);
            if (basicValue.getSize() != 1) {
                return -1;
            }

            if (basicValueAlt.getSize() == 2) {
                return 1;
            }

            if (frame.getStackSize() < 3) {
                return -1;
            }

            BasicValue basicValueNext = (BasicValue) frame.getStack(frame.getStackSize() - 3);
            return basicValueNext.getSize() == 1 ? 0 : -1;
        } else {
            return -1;
        }
    }

    private void emitConstPoolSlot(StackVmEmitter.EmitContext emitContext, int count, int countArg) {
        if (emitContext.stateValue != null) {
            long len = finalizeSplitMixWord(emitContext.indexOrCountQuaternary, count ^ emitContext.bytecodeBuffer.size(), countArg);
            if ((len & 3L) == 0L) {
                this.emitLongFramePushTagged(emitContext, len ^ Long.rotateLeft(len, 17 + countArg));
            }
        }
    }

    public int getEmittedInstructionsCount() {
        return this.emittedInstructionsCount.get();
    }

    public int getProcessedMethodCount() {
        return this.counter.get();
    }

    private boolean checkThresholdOrCondition(StackVmEmitter.EmitContext emitContext, AbstractInsnNode instruction, int count, int countArg, int count2) {
        int intOpcode = instruction.getOpcode();
        if (intOpcode < 0) {
            return true;
        }

        switch (intOpcode) {
            case 0:
                recordOpcodeSlot(emitContext, 0);
                break;
            case 1:
                recordOpcodeSlot(emitContext, 5);
                break;
            case 2:
            case 3:
            case 4:
            case 5:
            case 6:
            case 7:
            case 8:
                this.emitLongFramePush(emitContext, intOpcode - 3);
                break;
            case 9:
            case 10:
                this.emitLongFramePush(emitContext, intOpcode - 9);
                break;
            case 11:
                this.emitFloatFramePush(emitContext, 0.0F);
                break;
            case 12:
                this.emitFloatFramePush(emitContext, 1.0F);
                break;
            case 13:
                this.emitFloatFramePush(emitContext, 2.0F);
                break;
            case 14:
                this.emitFloatFramePush(emitContext, 0.0);
                break;
            case 15:
                this.emitFloatFramePush(emitContext, 1.0);
                break;
            case 16:
            case 17:
                this.emitLongFramePush(emitContext, ((IntInsnNode) instruction).operand);
                break;
            case 18:
                LdcInsnNode ldcInsnNode = (LdcInsnNode) instruction;
                Object obj = ldcInsnNode.cst;
                if (obj instanceof Integer) {
                    this.emitLongFramePush(emitContext, (Integer) obj);
                } else if (obj instanceof Long) {
                    this.emitLongFramePush(emitContext, (Long) obj);
                } else if (obj instanceof Float) {
                    this.emitFloatFramePush(emitContext, (Float) obj);
                } else if (obj instanceof Double) {
                    this.emitFloatFramePush(emitContext, (Double) obj);
                } else if (obj instanceof String) {
                    if (!this.readBytes(emitContext, 164, (String) obj, 1279542099)) {
                        this.emitStackMapEntry(emitContext, instruction, count, countArg, count2);
                    }
                } else if (obj instanceof Type type) {
                    if (!this.readBytesWithSeed(emitContext, 165, this.typeSortOf(type))) {
                        this.emitStackMapEntry(emitContext, instruction, count, countArg, count2);
                    }
                } else {
                    this.emitStackMapEntry(emitContext, instruction, count, countArg, count2);
                }
                break;
            case 19:
            case 20:
            case 26:
            case 27:
            case 28:
            case 29:
            case 30:
            case 31:
            case 32:
            case 33:
            case 34:
            case 35:
            case 36:
            case 37:
            case 38:
            case 39:
            case 40:
            case 41:
            case 42:
            case 43:
            case 44:
            case 45:
            case 59:
            case 60:
            case 61:
            case 62:
            case 63:
            case 64:
            case 65:
            case 66:
            case 67:
            case 68:
            case 69:
            case 70:
            case 71:
            case 72:
            case 73:
            case 74:
            case 75:
            case 76:
            case 77:
            case 78:
            case 168:
            case 169:
            case 196:
            default:
                return false;
            case 21:
            case 22:
            case 23:
            case 24:
            case 25:
                this.emitReportedPush(emitContext, 6, emitContext.indexOrCountTertiary + ((VarInsnNode) instruction).var);
                break;
            case 46:
                recordOpcodeSlot(emitContext, 115);
                break;
            case 47:
                recordOpcodeSlot(emitContext, 116);
                break;
            case 48:
                recordOpcodeSlot(emitContext, 117);
                break;
            case 49:
                recordOpcodeSlot(emitContext, 118);
                break;
            case 50:
                recordOpcodeSlot(emitContext, 119);
                break;
            case 51:
                recordOpcodeSlot(emitContext, 120);
                break;
            case 52:
                recordOpcodeSlot(emitContext, 121);
                break;
            case 53:
                recordOpcodeSlot(emitContext, 122);
                break;
            case 54:
            case 55:
            case 56:
            case 57:
            case 58:
                this.emitReportedPush(emitContext, 8, emitContext.indexOrCountTertiary + ((VarInsnNode) instruction).var);
                break;
            case 79:
                recordOpcodeSlot(emitContext, 123);
                break;
            case 80:
                recordOpcodeSlot(emitContext, 124);
                break;
            case 81:
                recordOpcodeSlot(emitContext, 125);
                break;
            case 82:
                recordOpcodeSlot(emitContext, 126);
                break;
            case 83:
                recordOpcodeSlot(emitContext, 127);
                break;
            case 84:
                recordOpcodeSlot(emitContext, 139);
                break;
            case 85:
                recordOpcodeSlot(emitContext, 140);
                break;
            case 86:
                recordOpcodeSlot(emitContext, 141);
                break;
            case 87:
                this.emitLongFramePushAlt(emitContext, 1);
                break;
            case 88:
                Frame frame = emitContext.frames[count];
                BasicValue basicValue = (BasicValue) frame.getStack(frame.getStackSize() - 1);
                this.emitLongFramePushAlt(emitContext, basicValue.getSize() == 2 ? 1 : 2);
                break;
            case 89:
                recordOpcodeSlot(emitContext, 12);
                break;
            case 90:
                recordOpcodeSlot(emitContext, 13);
                break;
            case 91:
                this.emitDupStackTransform(emitContext, 14, this.countWideStackSlotsAlt(emitContext, count));
                break;
            case 92:
                this.emitDupStackTransform(emitContext, 15, this.countWideStackSlots(emitContext, count));
                break;
            case 93:
                this.emitDupStackTransform(emitContext, 62, this.countWideStackSlotsHelper(emitContext, count));
                break;
            case 94:
                this.emitDupStackTransform(emitContext, 63, this.countWideStackSlotsSecondary(emitContext, count));
                break;
            case 95:
                recordOpcodeSlot(emitContext, 95);
                break;
            case 96:
            case 100:
            case 104:
            case 108:
            case 112:
            case 116:
            case 120:
            case 122:
            case 124:
            case 126:
            case 128:
            case 130:
                this.emitIntMicroAlu(emitContext, intOpcode);
                break;
            case 97:
            case 101:
            case 105:
            case 109:
            case 113:
            case 117:
            case 121:
            case 123:
            case 125:
            case 127:
            case 129:
            case 131:
                this.emitLongMicroAlu(emitContext, intOpcode);
                break;
            case 98:
                recordOpcodeSlot(emitContext, 48);
                break;
            case 99:
                recordOpcodeSlot(emitContext, 56);
                break;
            case 102:
                recordOpcodeSlot(emitContext, 49);
                break;
            case 103:
                recordOpcodeSlot(emitContext, 57);
                break;
            case 106:
                recordOpcodeSlot(emitContext, 50);
                break;
            case 107:
                recordOpcodeSlot(emitContext, 58);
                break;
            case 110:
                recordOpcodeSlot(emitContext, 51);
                break;
            case 111:
                recordOpcodeSlot(emitContext, 59);
                break;
            case 114:
                recordOpcodeSlot(emitContext, 52);
                break;
            case 115:
                recordOpcodeSlot(emitContext, 60);
                break;
            case 118:
                recordOpcodeSlot(emitContext, 53);
                break;
            case 119:
                recordOpcodeSlot(emitContext, 61);
                break;
            case 132:
                IincInsnNode iincInsnNode = (IincInsnNode) instruction;
                recordOpcodeSlot(emitContext, 7);
                emitFramePushInstructionAlt(emitContext, reportNegativeLocal(emitContext, emitContext.indexOrCountTertiary + iincInsnNode.var));
                emitFramePushInstruction(emitContext, iincInsnNode.incr);
                break;
            case 133:
                recordOpcodeSlot(emitContext, 80);
                break;
            case 134:
                recordOpcodeSlot(emitContext, 81);
                break;
            case 135:
                recordOpcodeSlot(emitContext, 82);
                break;
            case 136:
                recordOpcodeSlot(emitContext, 83);
                break;
            case 137:
                recordOpcodeSlot(emitContext, 84);
                break;
            case 138:
                recordOpcodeSlot(emitContext, 85);
                break;
            case 139:
                recordOpcodeSlot(emitContext, 86);
                break;
            case 140:
                recordOpcodeSlot(emitContext, 87);
                break;
            case 141:
                recordOpcodeSlot(emitContext, 88);
                break;
            case 142:
                recordOpcodeSlot(emitContext, 89);
                break;
            case 143:
                recordOpcodeSlot(emitContext, 90);
                break;
            case 144:
                recordOpcodeSlot(emitContext, 91);
                break;
            case 145:
                recordOpcodeSlot(emitContext, 92);
                break;
            case 146:
                recordOpcodeSlot(emitContext, 93);
                break;
            case 147:
                recordOpcodeSlot(emitContext, 94);
                break;
            case 148:
                recordOpcodeSlot(emitContext, 64);
                break;
            case 149:
                recordOpcodeSlot(emitContext, 65);
                break;
            case 150:
                recordOpcodeSlot(emitContext, 66);
                break;
            case 151:
                recordOpcodeSlot(emitContext, 67);
                break;
            case 152:
                recordOpcodeSlot(emitContext, 68);
                break;
            case 153:
            case 154:
            case 155:
            case 156:
            case 157:
            case 158:
                recordOpcodeSlot(emitContext, 97 + (intOpcode - 153));
                this.emitLabelPush(emitContext, ((JumpInsnNode) instruction).label);
                break;
            case 159:
            case 160:
            case 161:
            case 162:
            case 163:
            case 164:
                recordOpcodeSlot(emitContext, 103 + (intOpcode - 159));
                this.emitLabelPush(emitContext, ((JumpInsnNode) instruction).label);
                break;
            case 165:
            case 166:
                recordOpcodeSlot(emitContext, intOpcode == 165 ? 109 : 110);
                this.emitLabelPush(emitContext, ((JumpInsnNode) instruction).label);
                break;
            case 167:
                recordOpcodeSlot(emitContext, 96);
                this.emitLabelPush(emitContext, ((JumpInsnNode) instruction).label);
                break;
            case 170:
                TableSwitchInsnNode tableSwitchInsnNode = (TableSwitchInsnNode) instruction;
                recordOpcodeSlot(emitContext, 113);
                int intSize = emitContext.bytecodeBuffer.size();
                reportAndAppend(emitContext, 0);
                StackVmEmitter.SwitchBlock switchBlock = new StackVmEmitter.SwitchBlock();
                switchBlock.flag = true;
                switchBlock.indexOrCountTertiary = tableSwitchInsnNode.min;
                switchBlock.indexOrCountSecondary = tableSwitchInsnNode.max;
                switchBlock.labelNodeSecondary = tableSwitchInsnNode.dflt;
                switchBlock.labelNode = tableSwitchInsnNode.labels.toArray(new LabelNode[0]);
                switchBlock.indexOrCount = intSize;
                emitContext.entriesCached.add(switchBlock);
                break;
            case 171:
                LookupSwitchInsnNode lookupSwitchInsnNode = (LookupSwitchInsnNode) instruction;
                recordOpcodeSlot(emitContext, 114);
                int len = emitContext.bytecodeBuffer.size();
                reportAndAppend(emitContext, 0);
                StackVmEmitter.SwitchBlock switchBlockAlt = new StackVmEmitter.SwitchBlock();
                switchBlockAlt.flag = false;
                switchBlockAlt.labelNodeSecondary = lookupSwitchInsnNode.dflt;
                int lenAlt = lookupSwitchInsnNode.keys.size();
                switchBlockAlt.indexTable = new int[lenAlt];
                switchBlockAlt.labelNodeTertiary = new LabelNode[lenAlt];

                for (int idx = 0; idx < lenAlt; idx++) {
                    switchBlockAlt.indexTable[idx] = lookupSwitchInsnNode.keys.get(idx);
                    switchBlockAlt.labelNodeTertiary[idx] = lookupSwitchInsnNode.labels.get(idx);
                }

                switchBlockAlt.indexOrCount = len;
                emitContext.entriesCached.add(switchBlockAlt);
                break;
            case 172:
                recordOpcodeSlot(emitContext, 145);
                break;
            case 173:
                recordOpcodeSlot(emitContext, 146);
                break;
            case 174:
                recordOpcodeSlot(emitContext, 147);
                break;
            case 175:
                recordOpcodeSlot(emitContext, 148);
                break;
            case 176:
                recordOpcodeSlot(emitContext, 149);
                break;
            case 177:
                recordOpcodeSlot(emitContext, 144);
                break;
            case 178:
            case 179:
                if (!this.emitFieldAccessReferenceAlt(emitContext, (FieldInsnNode) instruction, intOpcode)) {
                    this.emitStackMapEntry(emitContext, instruction, count, countArg, count2);
                }
                break;
            case 180:
            case 181:
                FieldInsnNode fieldInsnNode = (FieldInsnNode) instruction;
                if (!this.emitFieldAccessReference(emitContext, fieldInsnNode, intOpcode)) {
                    this.emitStackMapEntry(emitContext, instruction, count, countArg, count2);
                }
                break;
            case 182:
            case 183:
            case 185:
                MethodInsnNode methodInsnNode = (MethodInsnNode) instruction;
                if (!this.canInternInvoke(emitContext, methodInsnNode, intOpcode)) {
                    this.emitStackMapEntry(emitContext, instruction, count, countArg, count2);
                }
                break;
            case 184:
                MethodInsnNode methodInsn = (MethodInsnNode) instruction;
                if (!this.isEligibleMethodOrInsn(emitContext, methodInsn, count, count2) && !this.analyzeFrame(emitContext, methodInsn, countArg, count2) && !this.canInternInvoke(emitContext, methodInsn, intOpcode)) {
                    this.emitStackMapEntry(emitContext, instruction, count, countArg, count2);
                }
                break;
            case 186:
                InvokeDynamicInsnNode invokeDynamicInsnNode = (InvokeDynamicInsnNode) instruction;
                if (!this.computeMatchesTargetPattern(invokeDynamicInsnNode)) {
                    return false;
                }

                this.emitStackMapEntry(emitContext, instruction, count, countArg, count2);
                break;
            case 187:
                if (!this.readBytesWithSeed(emitContext, 154, ((TypeInsnNode) instruction).desc)) {
                    this.emitStackMapEntry(emitContext, instruction, count, countArg, count2);
                }
                break;
            case 188:
                recordOpcodeSlot(emitContext, 143);
                emitFramePushInstructionAlt(emitContext, ((IntInsnNode) instruction).operand);
                break;
            case 189:
                if (!this.readBytesWithSeed(emitContext, 155, ((TypeInsnNode) instruction).desc)) {
                    this.emitStackMapEntry(emitContext, instruction, count, countArg, count2);
                }
                break;
            case 190:
                recordOpcodeSlot(emitContext, 142);
                break;
            case 191:
                recordOpcodeSlot(emitContext, 150);
                break;
            case 192:
                if (!this.readBytesWithSeed(emitContext, 156, ((TypeInsnNode) instruction).desc)) {
                    this.emitStackMapEntry(emitContext, instruction, count, countArg, count2);
                }
                break;
            case 193:
                if (!this.readBytesWithSeed(emitContext, 157, ((TypeInsnNode) instruction).desc)) {
                    this.emitStackMapEntry(emitContext, instruction, count, countArg, count2);
                }
                break;
            case 194:
                recordOpcodeSlot(emitContext, 152);
                break;
            case 195:
                recordOpcodeSlot(emitContext, 153);
                break;
            case 197:
                MultiANewArrayInsnNode multiANewArrayInsnNode = (MultiANewArrayInsnNode) instruction;
                if (this.readBytesWithSeed(emitContext, 166, multiANewArrayInsnNode.desc)) {
                    emitFramePushInstructionAlt(emitContext, multiANewArrayInsnNode.dims);
                } else {
                    this.emitStackMapEntry(emitContext, instruction, count, countArg, count2);
                }
                break;
            case 198:
            case 199:
                recordOpcodeSlot(emitContext, intOpcode == 198 ? 111 : 112);
                this.emitLabelPush(emitContext, ((JumpInsnNode) instruction).label);
        }

        return true;
    }

    private int countWideStackSlotsHelper(StackVmEmitter.EmitContext emitContext, int count) {
        Frame frame = emitContext.frames[count];
        if (frame != null && frame.getStackSize() >= 2) {
            BasicValue basicValue = (BasicValue) frame.getStack(frame.getStackSize() - 1);
            if (basicValue.getSize() == 2) {
                BasicValue basicValueAlt = (BasicValue) frame.getStack(frame.getStackSize() - 2);
                return basicValueAlt.getSize() == 1 ? 1 : -1;
            }

            if (frame.getStackSize() < 3) {
                return -1;
            }

            BasicValue basicValueNext = (BasicValue) frame.getStack(frame.getStackSize() - 2);
            BasicValue basicValueCur = (BasicValue) frame.getStack(frame.getStackSize() - 3);
            return basicValueNext.getSize() == 1 && basicValueCur.getSize() == 1 ? 0 : -1;
        } else {
            return -1;
        }
    }

    private void appendFormattedSection(StringBuilder builder, int count, byte[] data, String text, int countAlt, int count2, int count3, int count4, int count5) {
        long seed = this.computeLongResult(count)
                ^ -6358698469428066715L
                ^ (long) countAlt << 32
                ^ (long) count2 << 16
                ^ count3
                ^ Long.rotateLeft(count4 * -7046029254386353131L, 11)
                ^ Long.rotateLeft(count5 * -2960836687051489901L, 23);
        long seedAlt = computeMixedHashLong(data, count2, count3, count4, count5, seed);
        builder.append("static __attribute__((noinline, used)) int vmp_entry_guard_")
                .append(count)
                .append(
                        "(const uint8_t *bc, uint32_t bc_len, vmp_bridge_fn *bridges, int bridge_count, int static_field_count, int instance_field_count, int method_ref_count, uint32_t probe_bias) {\n"
                );
        builder.append("    uint64_t s = 0x").append(String.format("%016X", seed)).append("ULL;\n");
        builder.append("    s ^= ((uint64_t)probe_bias * 0xD6E8FEB86659FD93ULL);\n");
        builder.append("    if (bc_len != ")
                .append(countAlt)
                .append("u || bridge_count != ")
                .append(count2)
                .append(" || static_field_count != ")
                .append(count3)
                .append(" || instance_field_count != ")
                .append(count4)
                .append(" || method_ref_count != ")
                .append(count5)
                .append(") return 1;\n");
        builder.append("    if (bc_len == 0u || bc == NULL || bridges == NULL) return 1;\n");
        builder.append("    const uint8_t *guard_src = ").append(text == null ? "bc" : text).append(";\n");
        builder.append("    if (guard_src == NULL) return 1;\n");
        builder.append("    uint32_t sample_len = ").append(data.length).append("u;\n");
        builder.append("    if (sample_len == 0u) return 1;\n");
        builder.append("    for (uint32_t i = 0; i < sample_len; i++) {\n");
        builder.append("        uint64_t b = (uint64_t)(uint8_t)(guard_src[i] ^ (uint8_t)(i * 0x5Bu));\n");
        builder.append("        s ^= b << ((i & 7u) * 8u);\n");
        builder.append("        s *= 0x100000001B3ULL;\n");
        builder.append("        s ^= (s >> 29) ^ (s << 17);\n");
        builder.append("    }\n");
        builder.append("    s ^= ((uint64_t)guard_src[sample_len - 1u] << 48) ^ ((uint64_t)bridge_count << 17) ^ (uint64_t)static_field_count;\n");
        builder.append("    s ^= (((uint64_t)(uint32_t)instance_field_count) << 33) ^ (((uint64_t)(uint32_t)method_ref_count) << 7);\n");
        builder.append("    uint32_t meta_rot = (uint32_t)(instance_field_count + method_ref_count) & 31u;\n");
        builder.append("    if (meta_rot != 0u) s = (s << meta_rot) | (s >> (64u - meta_rot));\n");
        builder.append("    for (int i = 0; i < bridge_count; i++) {\n");
        builder.append("        if (bridges[i] == NULL) return 1;\n");
        builder.append("        s ^= ((uint64_t)(uint32_t)i * 0xD6E8FEB86659FD93ULL) ^ 0xA24BAED4963EE407ULL;\n");
        builder.append("        s = (s << 13) | (s >> 51);\n");
        builder.append("    }\n");
        builder.append("    return s != 0x").append(String.format("%016X", seedAlt)).append("ULL;\n");
        builder.append("}\n\n");
    }

    private boolean isEligibleMethodOrInsn(StackVmEmitter.EmitContext emitContext, Type type, Type[] types, boolean flag, List<TryCatchBlockNode> items) {
        MethodNode methodNode = emitContext.methodEntry.getMethodNode();
        if (flag && methodNode != null && methodNode.instructions != null) {
            if (type.getSort() != 0) {
                return false;
            }

            if (items != null && !items.isEmpty()) {
                return false;
            }

            for (Type typeAlt : types) {
                if (!this.isSupportedTypeShape(typeAlt)) {
                    return false;
                }
            }

            boolean booleanFlag = false;

            for (AbstractInsnNode idx = methodNode.instructions.getFirst(); idx != null; idx = idx.getNext()) {
                int intOpcode = idx.getOpcode();
                if (intOpcode >= 0) {
                    if (idx instanceof MethodInsnNode) {
                        if (!this.locateEntry(emitContext, idx)) {
                            return false;
                        }

                        booleanFlag = true;
                    } else if (idx instanceof FieldInsnNode fieldInsn) {
                        if (intOpcode != 178 && intOpcode != 179) {
                            return false;
                        }

                        if (!this.isSupportedTypeShape(Type.getType(fieldInsn.desc))) {
                            return false;
                        }
                    } else {
                        if (idx instanceof LdcInsnNode ldcInsn && !(ldcInsn.cst instanceof Number)) {
                            return false;
                        }

                        if (idx instanceof TypeInsnNode || idx instanceof InvokeDynamicInsnNode) {
                            return false;
                        }

                        if (intOpcode == 25
                                || intOpcode == 58
                                || intOpcode == 176
                                || intOpcode == 1
                                || intOpcode == 186
                                || intOpcode == 182
                                || intOpcode == 183
                                || intOpcode == 185
                                || intOpcode == 180
                                || intOpcode == 181
                                || intOpcode == 187
                                || intOpcode == 189
                                || intOpcode == 192
                                || intOpcode == 193
                                || intOpcode == 191
                                || intOpcode == 194
                                || intOpcode == 195
                                || intOpcode == 197) {
                            return false;
                        }

                        if (intOpcode == 46
                                || intOpcode == 47
                                || intOpcode == 48
                                || intOpcode == 49
                                || intOpcode == 50
                                || intOpcode == 51
                                || intOpcode == 52
                                || intOpcode == 53
                                || intOpcode == 79
                                || intOpcode == 80
                                || intOpcode == 81
                                || intOpcode == 82
                                || intOpcode == 83
                                || intOpcode == 84
                                || intOpcode == 85
                                || intOpcode == 86
                                || intOpcode == 190
                                || intOpcode == 188) {
                            return false;
                        }
                    }
                }
            }

            return booleanFlag;
        } else {
            return false;
        }
    }

    private void reportBranchTargetError(StackVmEmitter.EmitContext emitContext) {
        for (StackVmEmitter.BranchFixup branchFixup : emitContext.entriesExtended) {
            Integer integer = emitContext.labelNode.get(branchFixup.labelNode);
            if (integer == null) {
                throw new StackVmEmitter.StackVmLiftException("inline branch target missing");
            }

            int count = emitContext.entriesAuxiliary.get(integer);
            if (count > 65535) {
                throw new StackVmEmitter.StackVmLiftException("inline branch target overflow");
            }

            reportPatchOffsetOverflow(emitContext.bytecodeBuffer, branchFixup.indexOrCount, count);
        }

        for (StackVmEmitter.SwitchBlock switchBlock : emitContext.entriesCached) {
            switchBlock.indexOrCountQuaternary = emitContext.bytecodeBuffer.size();
            if (switchBlock.indexOrCountQuaternary > 65535) {
                throw new StackVmEmitter.StackVmLiftException("inline switch table overflow");
            }

            reportAndAppend(emitContext, 0);
            if (switchBlock.flag) {
                emitFramePushInstructionSecondary(emitContext, switchBlock.indexOrCountTertiary);
                emitFramePushInstructionSecondary(emitContext, switchBlock.indexOrCountSecondary);

                for (int idx = 0; idx < switchBlock.labelNode.length; idx++) {
                    reportAndAppend(emitContext, 0);
                }
            } else {
                reportAndAppend(emitContext, switchBlock.indexTable.length);

                for (int idxAlt = 0; idxAlt < switchBlock.indexTable.length; idxAlt++) {
                    emitFramePushInstructionSecondary(emitContext, switchBlock.indexTable[idxAlt]);
                    reportAndAppend(emitContext, 0);
                }
            }

            reportPatchOffsetOverflow(emitContext.bytecodeBuffer, switchBlock.indexOrCount, switchBlock.indexOrCountQuaternary);
        }

        for (StackVmEmitter.SwitchBlock switchBlockAlt : emitContext.entriesCached) {
            Integer integerAlt = emitContext.labelNode.get(switchBlockAlt.labelNodeSecondary);
            if (integerAlt == null) {
                throw new StackVmEmitter.StackVmLiftException("inline switch default missing");
            }

            int countAlt = emitContext.entriesAuxiliary.get(integerAlt);
            if (countAlt > 65535) {
                throw new StackVmEmitter.StackVmLiftException("inline switch default overflow");
            }

            reportPatchOffsetOverflow(emitContext.bytecodeBuffer, switchBlockAlt.indexOrCountQuaternary, countAlt);
            if (switchBlockAlt.flag) {
                int countNext = switchBlockAlt.indexOrCountQuaternary + 2 + 4 + 4;

                for (int idxNext = 0; idxNext < switchBlockAlt.labelNode.length; idxNext++) {
                    Integer integerNext = emitContext.labelNode.get(switchBlockAlt.labelNode[idxNext]);
                    if (integerNext == null) {
                        throw new StackVmEmitter.StackVmLiftException("inline tableswitch target missing");
                    }

                    int countCur = emitContext.entriesAuxiliary.get(integerNext);
                    if (countCur > 65535) {
                        throw new StackVmEmitter.StackVmLiftException("inline tableswitch target overflow");
                    }

                    reportPatchOffsetOverflow(emitContext.bytecodeBuffer, countNext + idxNext * 2, countCur);
                }
            } else {
                int countPrev = switchBlockAlt.indexOrCountQuaternary + 2 + 2;

                for (int idxCur = 0; idxCur < switchBlockAlt.indexTable.length; idxCur++) {
                    Integer integerCur = emitContext.labelNode.get(switchBlockAlt.labelNodeTertiary[idxCur]);
                    if (integerCur == null) {
                        throw new StackVmEmitter.StackVmLiftException("inline lookupswitch target missing");
                    }

                    int countExtra = emitContext.entriesAuxiliary.get(integerCur);
                    if (countExtra > 65535) {
                        throw new StackVmEmitter.StackVmLiftException("inline lookupswitch target overflow");
                    }

                    reportPatchOffsetOverflow(emitContext.bytecodeBuffer, countPrev + idxCur * 6 + 4, countExtra);
                }
            }
        }
    }

    private boolean walkFromRoot(MethodNode methodNode, int count) {
        return this.isEligibleMethodOrInsn(methodNode, count + 1, new HashSet<>());
    }

    private boolean emitFieldAccessReferenceAlt(StackVmEmitter.EmitContext emitContext, FieldInsnNode fieldAccess, int count) {
        int countAlt = this.computeIntResult(fieldAccess.desc, count == 178);
        if (countAlt < 0) {
            return false;
        }

        int countNext = this.reportStaticFieldOverflow(emitContext, fieldAccess);
        recordOpcodeSlot(emitContext, countAlt);
        reportAndAppend(emitContext, countNext);
        return true;
    }

    private void emitStackMapEntry(StackVmEmitter.EmitContext emitContext, AbstractInsnNode instruction, int count, int countArg, int count2) {
        int intSize = emitContext.entriesPending.size();
        recordOpcodeSlot(emitContext, 128);
        emitContext.entriesActive.add(emitContext.bytecodeBuffer.size());
        reportAndAppend(emitContext, intSize);

        String textAlt;
        try {
            textAlt = emitContext.stateValueSecondary
                    .emitMethodDispatch(instruction, Collections.emptyMap(), count, Type.VOID_TYPE, emitContext.frames, null, emitContext.classEntry.getName(), emitContext.methodEntry.getMethodNode().name, emitContext.methodEntry.getMethodNode().desc);
        } catch (RuntimeException ex) {
            throw new StackVmEmitter.StackVmLiftException("delegate threw at " + formatOutputText(emitContext, instruction, count) + ": " + AideLogger.getThrowableDetail(ex), ex);
        }

        if (textAlt == null) {
            textAlt = "";
        }

        textAlt = textAlt.replace("(*env)->PushLocalFrame(env, NULL)", "/* bridge: PushLocalFrame elided */ JNI_OK");
        textAlt = textAlt.replace("(*env)->PopLocalFrame(env, NULL);", "/* bridge: PopLocalFrame elided */;");
        StringBuilder out = new StringBuilder(textAlt.length() + 1024);
        String text = "vmp_bridge_" + emitContext.indexOrCountQuaternary + "_" + intSize;
        emitContext.entriesTertiary
                .add(
                        "static __attribute__((noinline, used)) void "
                                + text
                                + "(JNIEnv *env, jobject thiz, StackValue *locals, StackValue *stack, int *sp_ptr, int maxLocals, int maxStack, int *vm_state);\n"
                );
        out.append("static __attribute__((noinline, used)) void ")
                .append(text)
                .append("(JNIEnv *env, jobject thiz, StackValue *locals, StackValue *stack, int *sp_ptr, int maxLocals, int maxStack, int *vm_state) {\n");
        out.append("    (void)thiz;\n");
        out.append("    aide_vm_shadow_array aide_shadow_arrays[16];\n");
        out.append("    for (int _sai = 0; _sai < 16; _sai++) aide_vm_shadow_init(&aide_shadow_arrays[_sai]);\n");
        out.append("    int sp = *sp_ptr;\n");
        out.append("    if (sp != ")
                .append(countArg)
                .append(") { aide_vm_last_reason = 50u; aide_vm_last_mid = ")
                .append(intSize)
                .append("u; aide_vm_last_argc = ")
                .append(countArg)
                .append("u; aide_vm_last_sp = (uint32_t)sp; *vm_state = VM_STATE_EXCEPTION; return; }\n");
        out.append("    do {\n");
        out.append(textAlt);
        out.append("    } while (0);\n");
        out.append("    if ((*env)->ExceptionCheck(env)) { aide_vm_last_reason = 51u; aide_vm_last_mid = ")
                .append(intSize)
                .append("u; aide_vm_last_argc = ")
                .append(count2)
                .append("u; aide_vm_last_sp = (uint32_t)sp; *vm_state = VM_STATE_EXCEPTION; return; }\n");
        out.append("    if (sp != ")
                .append(count2)
                .append(") { aide_vm_last_reason = 52u; aide_vm_last_mid = ")
                .append(intSize)
                .append("u; aide_vm_last_argc = ")
                .append(count2)
                .append("u; aide_vm_last_sp = (uint32_t)sp; *vm_state = VM_STATE_EXCEPTION; return; }\n");
        out.append("    *sp_ptr = sp;\n");
        out.append("}\n\n");
        emitContext.entriesQuaternary.add("jvmIdx=" + count + ", opcode=" + instruction.getOpcode() + ", insn=" + instruction.getClass().getSimpleName());
        emitContext.entriesPending.add(out.toString());
    }

    private void emitFloatFramePush(StackVmEmitter.EmitContext emitContext, double amount) {
        recordOpcodeSlot(emitContext, 4);
        emitFramePushInstruction(emitContext, Double.doubleToRawLongBits(amount));
    }

    private void emitLongFramePushTagged(StackVmEmitter.EmitContext emitContext, long value) {
        recordOpcodeSlot(emitContext, 11);
        emitFramePushInstructionSecondary(emitContext, (int) (value ^ Long.rotateLeft(value, 19)));
    }

    private String finalizeSplitMixWord(int count, int countAlt) {
        long seed = this.computeLongResult(count) ^ countAlt * -2960836687051489901L;
        seed ^= seed >>> 30;
        seed *= -4658895280553007687L;
        seed ^= seed >>> 27;
        seed *= -7723592293110705685L;
        seed ^= seed >>> 31;
        return String.format("a_%016x_%02x", seed, countAlt & 0xFF);
    }

    private void writeOutput(StackVmEmitter.EmitContext emitContext, byte[] data, int count, int countArg, int count2, int count3, int count4, int count5, int count6) {
        emitContext.bytecodeBuffer.reset();
        emitContext.bytecodeBuffer.write(data, 0, data.length);

        while (emitContext.entriesInternal.size() > count) {
            emitContext.entriesInternal.remove(emitContext.entriesInternal.size() - 1);
        }

        while (emitContext.entriesSecondary.size() > countArg) {
            emitContext.entriesSecondary.remove(emitContext.entriesSecondary.size() - 1);
        }

        while (emitContext.entriesScoped.size() > count2) {
            emitContext.entriesScoped.remove(emitContext.entriesScoped.size() - 1);
        }

        while (emitContext.entriesBackup.size() > count3) {
            emitContext.entriesBackup.remove(emitContext.entriesBackup.size() - 1);
        }

        while (emitContext.entriesPending.size() > count4) {
            emitContext.entriesPending.remove(emitContext.entriesPending.size() - 1);
        }

        while (emitContext.entriesQuaternary.size() > count4) {
            emitContext.entriesQuaternary.remove(emitContext.entriesQuaternary.size() - 1);
        }

        while (emitContext.entriesTertiary.size() > count5) {
            emitContext.entriesTertiary.remove(emitContext.entriesTertiary.size() - 1);
        }

        while (emitContext.entriesActive.size() > count6) {
            emitContext.entriesActive.remove(emitContext.entriesActive.size() - 1);
        }
    }

    private void emitLongFramePush(StackVmEmitter.EmitContext emitContext, long value) {
        recordOpcodeSlot(emitContext, 2);
        emitFramePushInstruction(emitContext, value);
    }

    private boolean isEligibleMethodOrInsn(MethodNode methodNode) {
        if (methodNode.tryCatchBlocks != null && !methodNode.tryCatchBlocks.isEmpty()) {
            return false;
        }

        if (methodNode.maxLocals <= 16 && methodNode.instructions.size() <= 384) {
            boolean booleanFlag = false;

            for (AbstractInsnNode insn : methodNode.instructions) {
                int intOpcode = insn.getOpcode();
                if (intOpcode >= 0) {
                    if (intOpcode == 177) {
                        booleanFlag = true;
                    }

                    switch (intOpcode) {
                        case 0:
                        case 1:
                        case 2:
                        case 3:
                        case 4:
                        case 5:
                        case 6:
                        case 7:
                        case 8:
                        case 9:
                        case 10:
                        case 11:
                        case 12:
                        case 13:
                        case 14:
                        case 15:
                        case 16:
                        case 17:
                        case 21:
                        case 22:
                        case 23:
                        case 24:
                        case 25:
                        case 54:
                        case 55:
                        case 56:
                        case 57:
                        case 58:
                        case 87:
                        case 88:
                        case 96:
                        case 97:
                        case 98:
                        case 99:
                        case 100:
                        case 101:
                        case 102:
                        case 103:
                        case 104:
                        case 105:
                        case 106:
                        case 107:
                        case 108:
                        case 109:
                        case 110:
                        case 111:
                        case 112:
                        case 113:
                        case 114:
                        case 115:
                        case 116:
                        case 117:
                        case 118:
                        case 119:
                        case 120:
                        case 121:
                        case 122:
                        case 123:
                        case 124:
                        case 125:
                        case 126:
                        case 127:
                        case 128:
                        case 129:
                        case 130:
                        case 131:
                        case 132:
                        case 133:
                        case 134:
                        case 135:
                        case 136:
                        case 137:
                        case 138:
                        case 139:
                        case 140:
                        case 141:
                        case 142:
                        case 143:
                        case 144:
                        case 145:
                        case 146:
                        case 147:
                        case 148:
                        case 149:
                        case 150:
                        case 151:
                        case 152:
                        case 153:
                        case 154:
                        case 155:
                        case 156:
                        case 157:
                        case 158:
                        case 159:
                        case 160:
                        case 161:
                        case 162:
                        case 163:
                        case 164:
                        case 165:
                        case 166:
                        case 167:
                        case 170:
                        case 171:
                        case 177:
                        case 178:
                        case 179:
                        case 198:
                        case 199:
                            break;
                        case 18:
                            Object obj = ((LdcInsnNode) insn).cst;
                            if (!(obj instanceof Integer) && !(obj instanceof Long) && !(obj instanceof Float) && !(obj instanceof Double)) {
                                return false;
                            }
                            break;
                        case 19:
                        case 20:
                        case 26:
                        case 27:
                        case 28:
                        case 29:
                        case 30:
                        case 31:
                        case 32:
                        case 33:
                        case 34:
                        case 35:
                        case 36:
                        case 37:
                        case 38:
                        case 39:
                        case 40:
                        case 41:
                        case 42:
                        case 43:
                        case 44:
                        case 45:
                        case 46:
                        case 47:
                        case 48:
                        case 49:
                        case 50:
                        case 51:
                        case 52:
                        case 53:
                        case 59:
                        case 60:
                        case 61:
                        case 62:
                        case 63:
                        case 64:
                        case 65:
                        case 66:
                        case 67:
                        case 68:
                        case 69:
                        case 70:
                        case 71:
                        case 72:
                        case 73:
                        case 74:
                        case 75:
                        case 76:
                        case 77:
                        case 78:
                        case 79:
                        case 80:
                        case 81:
                        case 82:
                        case 83:
                        case 84:
                        case 85:
                        case 86:
                        case 89:
                        case 90:
                        case 91:
                        case 92:
                        case 93:
                        case 94:
                        case 95:
                        case 168:
                        case 169:
                        case 172:
                        case 173:
                        case 174:
                        case 175:
                        case 176:
                        case 180:
                        case 181:
                        case 182:
                        case 183:
                        case 184:
                        case 185:
                        case 186:
                        case 187:
                        case 188:
                        case 189:
                        case 190:
                        case 191:
                        case 192:
                        case 193:
                        case 194:
                        case 195:
                        case 196:
                        case 197:
                        default:
                            this.emittedOpcodeSet.add(intOpcode);
                            return false;
                    }
                }
            }

            return booleanFlag;
        } else {
            return false;
        }
    }

    private void appendFormattedSection(StringBuilder builder, Type type, Type[] types, String text) {
        builder.append("    ");
        if (type.getSort() != 0) {
            builder.append("return ");
        }

        builder.append(text).append("(env, thiz");

        for (int idx = 0; idx < types.length; idx++) {
            builder.append(", arg").append(idx);
        }

        builder.append(");\n");
        if (type.getSort() == 0) {
            builder.append("    return;\n");
        }
    }

    private void emitDupStackTransform(StackVmEmitter.EmitContext emitContext, int count, int countArg) {
        if (countArg < 0) {
            throw new StackVmEmitter.StackVmLiftException("unsupported dup stack shape for opcode " + count);
        }

        recordOpcodeSlot(emitContext, count);
        emitFramePushInstructionAlt(emitContext, countArg);
    }

    private boolean internalToBinaryName(StackVmEmitter.EmitContext emitContext, String text) {
        if (emitContext.classEntry.getName().equals(text)) {
            return true;
        } else {
            Map map = emitContext.session.formatOutputText();
            if (map != null && !map.isEmpty()) {
                String name = (String) map.get(emitContext.classEntry.getName().replace('/', '.'));
                return name != null && name.replace('.', '/').equals(text);
            } else {
                return false;
            }
        }
    }

    public int getUnsupportedMethodCount() {
        return this.unsupportedCount.get();
    }

    private boolean analyzeFrame(StackVmEmitter.EmitContext emitContext, MethodInsnNode call, int count, int countArg) {
        byte[] rawBytes = emitContext.bytecodeBuffer.toByteArray();
        int intSize = emitContext.entriesInternal.size();
        int len = emitContext.entriesSecondary.size();
        int lenAlt = emitContext.entriesScoped.size();
        int lenNext = emitContext.entriesBackup.size();
        int lenCur = emitContext.entriesPending.size();
        int lenPrev = emitContext.entriesTertiary.size();
        int lenExtra = emitContext.entriesActive.size();
        if (this.internalToBinaryName(emitContext, call.owner) && Type.getReturnType(call.desc).getSort() == 0 && count == 0 && countArg == 0) {
            Type[] types = Type.getArgumentTypes(call.desc);
            if (types.length != 0) {
                return false;
            }

            this.counterTertiary.incrementAndGet();
            MethodNode methodNode = this.createMethodIfAbsent(emitContext, call.name, call.desc);
            if (methodNode == null) {
                this.counterSecondary.incrementAndGet();
                return false;
            }

            if (!this.isEligibleMethodOrInsn(methodNode)) {
                this.totalEmittedCount.incrementAndGet();
                return false;
            }

            Frame[] frameArray = emitContext.frames;
            int countAlt = emitContext.indexOrCountTertiary;
            int countNext = emitContext.indexOrCount;
            Map map = emitContext.labelNode;
            List items = emitContext.entriesAuxiliary;
            List list = emitContext.entriesExtended;
            List listAlt = emitContext.entriesCached;

            try {
                Analyzer analyzer = new Analyzer<>(new BasicInterpreter());
                Frame[] entryName = analyzer.analyze(emitContext.classEntry.getName(), methodNode);
                int countCur = emitContext.indexOrCount;
                int countPrev = countCur + methodNode.maxLocals;
                if (countPrev > this.maxRegisters) {
                    return false;
                }

                emitContext.indexOrCount = countPrev;
                reportSlotOverflow(emitContext, countPrev);
                emitContext.frames = entryName;
                emitContext.indexOrCountTertiary = countCur;
                emitContext.labelNode = new IdentityHashMap<>();
                emitContext.entriesAuxiliary = new ArrayList<>();
                emitContext.entriesExtended = new ArrayList<>();
                emitContext.entriesCached = new ArrayList<>();
                int intCount = 0;

                for (AbstractInsnNode insn : methodNode.instructions) {
                    if (insn instanceof LabelNode label) {
                        emitContext.labelNode.put(label, intCount);
                    }

                    intCount++;
                }

                int countExtra = 0;

                for (AbstractInsnNode insnAlt : methodNode.instructions) {
                    emitContext.entriesAuxiliary.add(emitContext.bytecodeBuffer.size());
                    if (entryName[countExtra] != null && !(insnAlt instanceof LabelNode) && !(insnAlt instanceof FrameNode) && !(insnAlt instanceof LineNumberNode)) {
                        if (insnAlt.getOpcode() == 177) {
                            countExtra++;
                        } else {
                            Frame lenWork = countExtra + 1 < entryName.length ? entryName[countExtra + 1] : null;
                            int countWork = NativeCodegenSupport.countWideStackSlots(entryName[countExtra]);
                            int countTemp = lenWork != null ? NativeCodegenSupport.countWideStackSlots(lenWork) : 0;
                            if (!this.checkThresholdOrCondition(emitContext, insnAlt, countExtra, countWork, countTemp)) {
                                this.counterQuaternary.incrementAndGet();
                                this.writeOutput(emitContext, rawBytes, intSize, len, lenAlt, lenNext, lenCur, lenPrev, lenExtra);
                                emitContext.indexOrCount = countNext;
                                return false;
                            }

                            this.computeProcessTargetItem(emitContext, insnAlt, countExtra);
                            countExtra++;
                        }
                    } else {
                        countExtra++;
                    }
                }

                emitContext.entriesAuxiliary.add(emitContext.bytecodeBuffer.size());
                this.reportBranchTargetError(emitContext);
                this.counter.incrementAndGet();
                return true;
            } catch (AnalyzerException | RuntimeException ex) {
                this.counterQuaternary.incrementAndGet();
                this.writeOutput(emitContext, rawBytes, intSize, len, lenAlt, lenNext, lenCur, lenPrev, lenExtra);
                emitContext.indexOrCount = countNext;
                return false;
            } finally {
                emitContext.frames = frameArray;
                emitContext.indexOrCountTertiary = countAlt;
                emitContext.labelNode = map;
                emitContext.entriesAuxiliary = items;
                emitContext.entriesExtended = list;
                emitContext.entriesCached = listAlt;
            }
        } else {
            return false;
        }
    }

    private int reportInstanceFieldOverflow(StackVmEmitter.EmitContext emitContext, FieldInsnNode fieldAccess) {
        StackVmEmitter.FieldRef fieldRef = new StackVmEmitter.FieldRef(fieldAccess.owner, fieldAccess.name, fieldAccess.desc);

        for (int idx = 0; idx < emitContext.entriesScoped.size(); idx++) {
            if (emitContext.entriesScoped.get(idx).equals(fieldRef)) {
                return idx;
            }
        }

        if (emitContext.entriesScoped.size() > 65535) {
            throw new StackVmEmitter.StackVmLiftException("too many VM instance field refs");
        }

        emitContext.entriesScoped.add(fieldRef);
        return emitContext.entriesScoped.size() - 1;
    }

    private static final class BranchFixup {
        final LabelNode labelNode;
        final int indexOrCount;

        BranchFixup(LabelNode label, int count) {
            this.labelNode = label;
            this.indexOrCount = count;
        }
    }

    private record ClassMemberRef(String owner, String name, String desc) {

    }

    private static final class EmitContext {
        final List<StackVmEmitter.MethodCallRef> entriesBackup;
        final List<Integer> entriesActive;
        final List<StackVmEmitter.ClassMemberRef> entriesSecondary;
        final ByteArrayOutputStream bytecodeBuffer;
        final List<String> entriesQuaternary;
        final List<StackVmEmitter.ExceptionHandlerEntry> entries;
        final List<String> entriesTertiary;
        final boolean[] flagSecondary;
        final List<StackVmEmitter.BytecodePatchSpan> entriesInternal;
        final List<StackVmEmitter.FieldRef> entriesScoped;
        final List<String> entriesPending;
        int indexOrCountQuaternary;
        NativeCompilationSession session;
        String nameOrTag;
        int indexOrCountSecondary;
        OpcodePermutationTable stateValue;
        int indexOrCountTertiary;
        int indexOrCountExtended;
        boolean flag;
        NativeVmCommonUtils stateValueSecondary;
        int indexOrCount;
        List<Integer> entriesAuxiliary;
        Map<LabelNode, Integer> labelNode;
        int[] indexTable = new int[0];
        int indexOrCountBackup;
        int indexOrCountAuxiliary;
        Frame<BasicValue>[] frames;
        ClassMetadataEntry classEntry;
        List<StackVmEmitter.SwitchBlock> entriesCached;
        MethodAccessFlags methodEntry;
        List<StackVmEmitter.BranchFixup> entriesExtended;

        private EmitContext() {
            this.flagSecondary = new boolean[256];
            this.bytecodeBuffer = new ByteArrayOutputStream(2048);
            this.entriesAuxiliary = new ArrayList<>();
            this.labelNode = new IdentityHashMap<>();
            this.entriesExtended = new ArrayList<>();
            this.entriesCached = new ArrayList<>();
            this.entriesPending = new ArrayList<>();
            this.entriesTertiary = new ArrayList<>();
            this.entriesQuaternary = new ArrayList<>();
            this.entriesActive = new ArrayList<>();
            this.entriesSecondary = new ArrayList<>();
            this.entriesScoped = new ArrayList<>();
            this.entriesBackup = new ArrayList<>();
            this.entriesInternal = new ArrayList<>();
            this.entries = new ArrayList<>();
        }
    }

    private static final class SwitchBlock {
        int indexOrCountQuaternary;
        boolean flag;
        LabelNode[] labelNode;
        LabelNode labelNodeSecondary;
        int indexOrCount;
        int indexOrCountTertiary;
        int[] indexTable;
        int indexOrCountSecondary;
        LabelNode[] labelNodeTertiary;
    }

    private record MethodCallRef(String owner, String name, String desc, int opcode) {


        public int opcode() {
            return this.opcode;
        }




        /* Recovered signature: body stripped from the protected build. */
        /* Recovered signature: body stripped from the protected build. */
        /* Recovered signature: body stripped from the protected build. */
    }

    private record FieldRef(String owner, String name, String desc) {





        /* Recovered signature: body stripped from the protected build. */
        /* Recovered signature: body stripped from the protected build. */
        /* Recovered signature: body stripped from the protected build. */
    }

    private static final class StackVmLiftException extends RuntimeException {
        StackVmLiftException(String text, Throwable ex) {
            super(text, ex);
        }

        StackVmLiftException(String text) {
            super(text);
        }
    }

    private static final class ExceptionHandlerEntry {
        final LabelNode labelNodeSecondary;
        final LabelNode labelNode;
        final LabelNode labelNodeTertiary;
        final String nameOrTag;

        ExceptionHandlerEntry(LabelNode label, LabelNode labelAlt, LabelNode labelNext, String text) {
            this.labelNodeTertiary = label;
            this.labelNodeSecondary = labelAlt;
            this.labelNode = labelNext;
            this.nameOrTag = text;
        }
    }

    private record BytecodePatchSpan(int offset, int width) {


        public int width() {
            return this.width;
        }

        public int offset() {
            return this.offset;
        }

        /* Recovered signature: body stripped from the protected build. */
        /* Recovered signature: body stripped from the protected build. */
        /* Recovered signature: body stripped from the protected build. */
    }
}
