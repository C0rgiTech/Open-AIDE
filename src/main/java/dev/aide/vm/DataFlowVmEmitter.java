package dev.aide.vm;

import dev.aide.model.ClassMetadataEntry;
import dev.aide.model.MethodAccessFlags;
import dev.aide.nativegen.NativeCodegenSupport;
import dev.aide.nativegen.NativeCompilationSession;
import dev.aide.nativegen.NativeSourceShardManager;
import dev.aide.nativegen.NativeStringObfuscator;
import dev.aide.util.AideLogger;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.*;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.Frame;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

public class DataFlowVmEmitter {
    private static final ConcurrentHashMap<String, Integer> STABLE_METHOD_IDS = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<Integer, String> STABLE_METHOD_ID_KEYS = new ConcurrentHashMap<>();
    private final AtomicInteger counter;
    private final boolean flagSecondary;
    private final AtomicInteger counterSecondary = new AtomicInteger();
    private final int minStack;
    private final boolean flagTertiary;
    private final long seedValue;
    private final int reservedLimit;
    private final boolean flag;
    private final int reservedBase;
    private final int maxRegisters;

    public DataFlowVmEmitter(int count, int countAlt, int count2, int count3, boolean flag, long value, boolean flagAlt, boolean flag2) {
        this.counter = new AtomicInteger();
        this.maxRegisters = Math.min(count, 255);
        this.minStack = Math.max(countAlt, 1024);
        this.reservedBase = Math.max(0, count2);
        this.reservedLimit = Math.max(this.reservedBase, count3);
        this.flagSecondary = flag;
        this.seedValue = value;
        this.flag = flagAlt && flag;
        this.flagTertiary = flag2;
    }

    private static byte deriveRotationFromCounters(byte b, long value, int count, int countAlt, int count2, int count3) {
        int countNext = (countAlt + count2 * 3 + count3 * 5 & 7) + 1;
        int countCur = mixKeyedByteNarrow(value, countAlt, count2, count3);
        int countPrev = deriveByteKey(value, countAlt, count2, count3);
        int countExtra = deriveKeyedByte(value, countAlt, count2, count3);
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

    private static String toHexString(int count) {
        return "0x" + String.format("%08X", count);
    }

    private static void patchShort(ByteArrayOutputStream byteArrayOutputStream, int count, int countAlt) {
        byte[] rawBytes = byteArrayOutputStream.toByteArray();
        rawBytes[count] = (byte) (countAlt >> 8 & 0xFF);
        rawBytes[count + 1] = (byte) (countAlt & 0xFF);
        byteArrayOutputStream.reset();
        byteArrayOutputStream.write(rawBytes, 0, rawBytes.length);
    }

    private static int mixKeyedByteNarrow(long value, int count, int countAlt, int count2) {
        long seed = value ^ count * -7046029288634856825L ^ countAlt * -4417276706812531889L ^ count2 * 1609587929392839161L;
        seed ^= seed >>> 33;
        seed *= -49064778989728563L;
        seed ^= seed >>> 29;
        return (int) seed & 0xFF;
    }

    private static int hashNameAndArgs(String text, int count, int countAlt, String textAlt, String text2, int count2) {
        int countNext = -2128831035 ^ count2 ^ Integer.rotateLeft(count * 73244475, 5) ^ Integer.rotateLeft(countAlt * -1640531535, 11);
        countNext = hashName(countNext, text);
        countNext = hashName(countNext, textAlt);
        countNext = hashName(countNext, text2);
        countNext ^= countNext >>> 15;
        countNext *= 2146121005;
        countNext ^= countNext >>> 16;
        countNext *= -2073254261;
        countNext ^= countNext >>> 16;
        return countNext == 0 ? -1515863087 : countNext;
    }

    private static long mixValueAndCount(long value, int count) {
        long seed = value ^ count * -7046029254386353131L ^ -3191563178797241084L;
        seed ^= seed >>> 33;
        seed *= -49064778989728563L;
        seed ^= seed >>> 29;
        seed *= -7723592293110705685L;
        return seed ^ seed >>> 32;
    }

    private static int readBytes(String text, int count) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(text.getBytes(StandardCharsets.UTF_8));
            md.update((byte) (count >>> 24));
            md.update((byte) (count >>> 16));
            md.update((byte) (count >>> 8));
            md.update((byte) count);
            byte[] digestBytes = md.digest();
            return (digestBytes[0] & 127) << 24 | (digestBytes[1] & 0xFF) << 16 | (digestBytes[2] & 0xFF) << 8 | digestBytes[3] & 0xFF;
        } catch (NoSuchAlgorithmException algoEx) {
            throw new IllegalStateException("SHA-256 unavailable", algoEx);
        }
    }

    private static long emitXteaByteLoop(byte[] data, long value, int count, int countAlt, int count2, int count3) {
        long seed = value;
        int intLength = data.length;

        for (int idx = 0; idx < intLength; idx++) {
            long seedAlt = data[idx] & 0xFF ^ idx * 91 & 0xFF;
            seed ^= seedAlt << (idx & 7) * 8;
            seed *= 1099511628211L;
            seed ^= seed >>> 29 ^ seed << 17;
        }

        for (int idxAlt = 0; idxAlt < count; idxAlt++) {
            seed ^= idxAlt * -2960836687051489901L ^ -6752110988234923001L;
            seed = seed << 13 | seed >>> 51;
        }

        seed ^= (long) countAlt << 32 ^ (long) count2 << 16 ^ count3;
        return seed << 11 | seed >>> 53;
    }

    private static int hashTextRollingVariant(String text, int count) {
        int countAlt = 1511506897 ^ count;
        if (text != null) {
            for (int idx = 0; idx < text.length(); idx++) {
                countAlt ^= text.charAt(idx) + idx * 73244475;
                countAlt = Integer.rotateLeft(countAlt * -1640531535, 7);
            }
        }

        return (countAlt & 127) + 49;
    }

    private static int deriveKeyedByte(long value, int count, int countAlt, int count2) {
        long seed = value << 7 ^ value >>> 11 ^ count * -4658895280553007687L ^ (countAlt + count2) * -3372029247567499371L;
        seed ^= seed >>> 30;
        seed *= -4658895280553007687L;
        seed ^= seed >>> 27;
        return (int) seed & 0xFF;
    }

    private static int deriveByteKey(long value, int count, int countAlt, int count2) {
        long seed = value + count * -2960836687051489901L + (countAlt + 1) * -6510615555426900571L + count2;
        seed ^= seed >>> 32;
        seed *= -7723592293110705685L;
        seed ^= seed >>> 31;
        return (int) seed & 0xFF;
    }

    private static String lookupOrDefault(String text, int count) {
        return NativeStringObfuscator.formatOutputText(text, count);
    }

    private static int internFieldRef(DataFlowVmEmitter.EmitContext emitContext, FieldInsnNode fieldAccess) {
        String text = fieldAccess.owner + "." + fieldAccess.name + "." + fieldAccess.desc;

        for (int idx = 0; idx < emitContext.entriesBackup.size(); idx++) {
            if (emitContext.entriesBackup.get(idx).equals(text)) {
                return idx;
            }
        }

        if (emitContext.entriesBackup.size() >= 65535) {
            throw new DataFlowVmEmitter.DfvmLiftException("too many static fields");
        }

        emitContext.entriesBackup.add(text);
        return emitContext.entriesBackup.size() - 1;
    }

    private static String describeInsn(DataFlowVmEmitter.EmitContext emitContext, AbstractInsnNode instruction, int count) {
        String entryName = emitContext != null && emitContext.classEntry != null && emitContext.methodEntry != null
                ? emitContext.classEntry.getName() + "#" + emitContext.methodEntry.getMethodNode().name + emitContext.methodEntry.getMethodNode().desc
                : "<unknown>";
        String text = instruction == null ? "null" : instruction.getClass().getSimpleName();
        int intOpcode = instruction == null ? Integer.MIN_VALUE : instruction.getOpcode();
        return entryName + " jvmIdx=" + count + " opcode=" + intOpcode + " insn=" + text;
    }

    private static int hashWithSeed(String text, int count) {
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

    private static int foldBitsToTwo(long value) {
        return (int) ((value ^ value >>> 17 ^ value >>> 41) & 3L);
    }

    private static int internMethodRef(DataFlowVmEmitter.EmitContext emitContext, MethodInsnNode call, int count) {
        DataFlowVmEmitter.MethodCallRef methodCallRef = new DataFlowVmEmitter.MethodCallRef(call.owner, call.name, call.desc, count);

        for (int idx = 0; idx < emitContext.entriesExtended.size(); idx++) {
            if (emitContext.entriesExtended.get(idx).equals(methodCallRef)) {
                return idx;
            }
        }

        if (emitContext.entriesExtended.size() >= 65535) {
            throw new DataFlowVmEmitter.DfvmLiftException("too many method refs");
        }

        emitContext.entriesExtended.add(methodCallRef);
        return emitContext.entriesExtended.size() - 1;
    }

    private static void writeOutput(DataFlowVmEmitter.EmitContext emitContext, int count) {
        int len = emitContext.stateValueSecondary != null ? emitContext.stateValueSecondary.computeSelectEncodedOpcodeAlias(count, emitContext.bytecodeBuffer.size()) : count;
        if (emitContext.stateValueSecondary != null) {
            len ^= deriveClassKey(emitContext.stateValueSecondary.getPrimarySeed(), (int) emitContext.stateValueSecondary.getPrimarySeedAlt(), emitContext.bytecodeBuffer.size());
        }

        emitContext.bytecodeBuffer.write(len & 0xFF);
    }

    private static int deriveClassKey(long value, int count, int countAlt) {
        long seed = mixValueAndCount(value, count);
        long seedAlt = seed ^ countAlt * -6752110988234923001L ^ Long.rotateLeft(seed, countAlt & 63);
        seedAlt ^= seedAlt >>> 30;
        seedAlt *= -4658895280553007687L;
        seedAlt ^= seedAlt >>> 27;
        return (int) seedAlt & 0xFF;
    }

    private static void writeShortBigEndian(DataFlowVmEmitter.EmitContext emitContext, int count) {
        emitContext.bytecodeBuffer.write(count >> 8 & 0xFF);
        emitContext.bytecodeBuffer.write(count & 0xFF);
    }

    private static int xorByteWithSalt(int count, int countAlt, int count2, int count3, int count4) {
        int countNext = count & 0xFF ^ 90;
        int countCur = countNext + countAlt * 91 + (countNext << 1) & 0xFF;
        int countPrev = count2 ^ Integer.rotateLeft(count3 + 2135587861, (count4 ^ countAlt) & 31) ^ count4 * 668265261 ^ 1398164802;
        int countExtra = Integer.rotateLeft(countPrev ^ countAlt * 295559667 ^ countNext << 19, countNext + countAlt + count4 & 31);
        int countWork = (countExtra ^ countExtra >>> 9 ^ countExtra >>> 21) & 0xFF;
        return (countCur ^ countWork) & 0xFF;
    }

    private static void writeOutput(DataFlowVmEmitter.EmitContext emitContext, long value) {
        emitContext.bytecodeBuffer.write((int) (value >> 56 & 255L));
        emitContext.bytecodeBuffer.write((int) (value >> 48 & 255L));
        emitContext.bytecodeBuffer.write((int) (value >> 40 & 255L));
        emitContext.bytecodeBuffer.write((int) (value >> 32 & 255L));
        emitContext.bytecodeBuffer.write((int) (value >> 24 & 255L));
        emitContext.bytecodeBuffer.write((int) (value >> 16 & 255L));
        emitContext.bytecodeBuffer.write((int) (value >> 8 & 255L));
        emitContext.bytecodeBuffer.write((int) (value & 255L));
    }

    private static void writeShortBigEndianLow(DataFlowVmEmitter.EmitContext emitContext, int count) {
        emitContext.bytecodeBuffer.write(count >> 8 & 0xFF);
        emitContext.bytecodeBuffer.write(count & 0xFF);
    }

    private static void emitIllegalStateThrow(StringBuilder builder, int count, int countAlt, String textAlt) {
        String text = "java/lang/IllegalStateException";
        int countNext = hashWithSeed(text, count ^ countAlt ^ 4805445);
        int countCur = hashNameAndArgs(textAlt + "_throw_", count, countAlt, "illegal_state", text, 4805445);
        String textNext = textAlt + "_ise_" + count + "_" + countAlt;
        builder.append("        static const uint8_t ").append(textNext).append("_enc[] = ").append(lookupOrDefault(text, countNext ^ countCur)).append(";\n");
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

    private static void writeOutputAlt(DataFlowVmEmitter.EmitContext emitContext, int count) {
        emitContext.bytecodeBuffer.write(count & 0xFF);
    }

    private static int hashName(int count, String text) {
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

    private static void writeIntBigEndian(DataFlowVmEmitter.EmitContext emitContext, int count) {
        emitContext.bytecodeBuffer.write(count >> 24 & 0xFF);
        emitContext.bytecodeBuffer.write(count >> 16 & 0xFF);
        emitContext.bytecodeBuffer.write(count >> 8 & 0xFF);
        emitContext.bytecodeBuffer.write(count & 0xFF);
    }

    private static int resolveInstanceFieldIndex(DataFlowVmEmitter.EmitContext emitContext, FieldInsnNode fieldAccess) {
        String text = fieldAccess.owner + "." + fieldAccess.name + "." + fieldAccess.desc;

        for (int idx = 0; idx < emitContext.entriesTertiary.size(); idx++) {
            if (emitContext.entriesTertiary.get(idx).equals(text)) {
                return idx;
            }
        }

        if (emitContext.entriesTertiary.size() >= 65535) {
            throw new DataFlowVmEmitter.DfvmLiftException("too many instance fields");
        }

        emitContext.entriesTertiary.add(text);
        return emitContext.entriesTertiary.size() - 1;
    }

    private static int lookupByIndex(int count) {
        return switch (count) {
            case 0 -> 1;
            case 1 -> 2;
            case 2 -> 4;
            case 3 -> 8;
            default -> 0;
        };
    }

    private static long mixThreeCounters(int count, int countAlt, int count2) {
        long seed = count * -7046029254386353131L ^ countAlt * -2960836687051489901L ^ count2;
        seed ^= seed >>> 30;
        seed *= -4658895280553007687L;
        seed ^= seed >>> 27;
        seed *= -7723592293110705685L;
        return seed ^ seed >>> 31;
    }

    private static int stableMethodId(ClassMetadataEntry context, MethodAccessFlags output, String text) {
        String name = context.getName() + "\u0000" + output.getMethodName() + "\u0000" + output.getMethodDescriptor() + "\u0000" + text;
        return STABLE_METHOD_IDS.computeIfAbsent(name, textAlt -> {
            for (int idx = 0; idx < 1024; idx++) {
                int count = readBytes(textAlt, idx);
                String textNext = STABLE_METHOD_ID_KEYS.putIfAbsent(count, textAlt);
                if (textNext == null || textNext.equals(textAlt)) {
                    return count;
                }
            }

            throw new IllegalStateException("unable to allocate stable StackVM-B method id");
        });
    }

    private void emitFieldPoolRef(DataFlowVmEmitter.EmitContext emitContext, FieldInsnNode fieldAccess, int count) {
        int countAlt = resolveInstanceFieldIndex(emitContext, fieldAccess);
        this.emitConstantPoolRef(emitContext, count == 180 ? 137 : 138, 1, 0);
        writeShortBigEndianLow(emitContext, countAlt);
        this.recordSkipSpan(emitContext, lookupByIndex(1));
    }

    public String inspectMethodNode(ClassMetadataEntry classEntry, MethodAccessFlags methodEntry, NativeCompilationSession nativeCompilationSession, NativeSourceShardManager nativeSourceShardManager, NativeVmCommonUtils nativeVmCommonUtils, Frame<BasicValue>[] frame, String text) {
        MethodNode methodNode = methodEntry.getMethodNode();
        if (!this.isEligibleMethodOrInsn(methodNode, frame)) {
            this.counter.incrementAndGet();
            return null;
        }

        Type type = Type.getReturnType(methodEntry.getMethodDescriptor());
        Type[] types = Type.getArgumentTypes(methodEntry.getMethodDescriptor());
        boolean flagAlt = methodEntry.isStaticFlag();
        int count = methodNode.maxLocals;
        int intBound = Math.max(16, methodNode.maxStack * 2 + 16);
        if (count > this.maxRegisters) {
            this.counter.incrementAndGet();
            return null;
        }

        DataFlowVmEmitter.EmitContext emitContext = new DataFlowVmEmitter.EmitContext();
        emitContext.indexOrCountTertiary = count;
        emitContext.indexOrCount = methodNode.maxStack;
        emitContext.indexOrCountSecondary = intBound;
        emitContext.frames = frame;
        emitContext.stateValue = nativeVmCommonUtils;
        emitContext.session = nativeCompilationSession;
        emitContext.indexOrCountQuaternary = stableMethodId(classEntry, methodEntry, text);
        emitContext.nameOrTag = text;
        emitContext.classEntry = classEntry;
        emitContext.methodEntry = methodEntry;
        if (this.flagSecondary) {
            emitContext.stateValueSecondary = OpcodePermutationTable.buildPermutationTable(emitContext.indexOrCountQuaternary, this.seedValue, DfvmOpcodes.class);
        }

        InsnList insns = methodNode.instructions;
        int intCount = 0;

        for (AbstractInsnNode insn : insns) {
            if (insn instanceof LabelNode) {
                emitContext.labelNode.put((LabelNode) insn, intCount);
            }

            intCount++;
        }

        try {
            this.mixCountersForFrame(emitContext);
            int countAlt = 0;

            for (AbstractInsnNode insnAlt : insns) {
                emitContext.entriesSecondary.add(emitContext.bytecodeBuffer.size());
                if (frame[countAlt] == null) {
                    countAlt++;
                } else if (!(insnAlt instanceof LabelNode) && !(insnAlt instanceof FrameNode) && !(insnAlt instanceof LineNumberNode)) {
                    int countNext = NativeCodegenSupport.countWideStackSlots(frame[countAlt]);
                    Frame len = countAlt + 1 < frame.length ? frame[countAlt + 1] : null;
                    int countCur = len != null ? NativeCodegenSupport.countWideStackSlots(len) : 0;
                    if (!this.checkThresholdOrCondition(emitContext, insnAlt, countAlt, countNext, countCur)) {
                        this.counter.incrementAndGet();
                        return null;
                    }

                    this.emitSkipSpan(emitContext, insnAlt, countAlt);
                    if (emitContext.bytecodeBuffer.size() > this.minStack) {
                        this.counter.incrementAndGet();
                        return null;
                    }

                    countAlt++;
                } else {
                    countAlt++;
                }
            }

            emitContext.entriesSecondary.add(emitContext.bytecodeBuffer.size());
        } catch (DataFlowVmEmitter.DfvmLiftException ex) {
            this.counter.incrementAndGet();
            return null;
        }

        for (DataFlowVmEmitter.SwitchDispatchEntry switchDispatchEntry : emitContext.entries) {
            switchDispatchEntry.indexOrCount = emitContext.bytecodeBuffer.size();
            if (switchDispatchEntry.indexOrCount > 65535) {
                this.counter.incrementAndGet();
                return null;
            }

            writeShortBigEndianLow(emitContext, 0);
            if (switchDispatchEntry.flag) {
                writeIntBigEndian(emitContext, switchDispatchEntry.indexOrCountSecondary);
                writeIntBigEndian(emitContext, switchDispatchEntry.indexOrCountTertiary);

                for (int idx = 0; idx < switchDispatchEntry.labelNodeTertiary.length; idx++) {
                    writeShortBigEndianLow(emitContext, 0);
                }
            } else {
                writeShortBigEndianLow(emitContext, switchDispatchEntry.indexTable.length);

                for (int idxAlt = 0; idxAlt < switchDispatchEntry.indexTable.length; idxAlt++) {
                    writeIntBigEndian(emitContext, switchDispatchEntry.indexTable[idxAlt]);
                    writeShortBigEndianLow(emitContext, 0);
                }
            }

            patchShort(emitContext.bytecodeBuffer, switchDispatchEntry.indexOrCountQuaternary, switchDispatchEntry.indexOrCount);
        }

        if (emitContext.bytecodeBuffer.size() > 65536) {
            this.counter.incrementAndGet();
            return null;
        }

        for (DataFlowVmEmitter.JumpPatchTarget jumpPatchTarget : emitContext.entriesCached) {
            int countPrev = emitContext.entriesSecondary.get(emitContext.labelNode.get(jumpPatchTarget.targetLabel));
            if (countPrev > 65535) {
                this.counter.incrementAndGet();
                return null;
            }

            patchShort(emitContext.bytecodeBuffer, jumpPatchTarget.patchOffset, countPrev);
        }

        for (DataFlowVmEmitter.SwitchDispatchEntry switchDispatchEntryAlt : emitContext.entries) {
            int countExtra = emitContext.entriesSecondary.get(emitContext.labelNode.get(switchDispatchEntryAlt.labelNodeSecondary));
            if (countExtra > 65535) {
                this.counter.incrementAndGet();
                return null;
            }

            patchShort(emitContext.bytecodeBuffer, switchDispatchEntryAlt.indexOrCount, countExtra);
            if (switchDispatchEntryAlt.flag) {
                int countWork = switchDispatchEntryAlt.indexOrCount + 2 + 4 + 4;

                for (int idxNext = 0; idxNext < switchDispatchEntryAlt.labelNodeTertiary.length; idxNext++) {
                    int countTemp = emitContext.entriesSecondary.get(emitContext.labelNode.get(switchDispatchEntryAlt.labelNodeTertiary[idxNext]));
                    if (countTemp > 65535) {
                        this.counter.incrementAndGet();
                        return null;
                    }

                    patchShort(emitContext.bytecodeBuffer, countWork + idxNext * 2, countTemp);
                }
            } else {
                int countSub = switchDispatchEntryAlt.indexOrCount + 2 + 2;

                for (int idxCur = 0; idxCur < switchDispatchEntryAlt.indexTable.length; idxCur++) {
                    int countInner = emitContext.entriesSecondary.get(emitContext.labelNode.get(switchDispatchEntryAlt.labelNode[idxCur]));
                    if (countInner > 65535) {
                        this.counter.incrementAndGet();
                        return null;
                    }

                    patchShort(emitContext.bytecodeBuffer, countSub + idxCur * 6 + 4, countInner);
                }
            }
        }

        String textAlt = this.emitRunMethodEntry(emitContext, type, types, flagAlt);
        this.counterSecondary.incrementAndGet();
        return textAlt;
    }

    private void writeValueByWidth(DataFlowVmEmitter.EmitContext emitContext, int count, int countArg) {
        switch (countArg) {
            case 0:
                writeOutputAlt(emitContext, count & 0xFF);
                break;
            case 1:
                writeShortBigEndian(emitContext, count);
                break;
            case 2:
                writeIntBigEndian(emitContext, count);
                break;
            default:
                writeOutput(emitContext, count);
        }
    }

    private int invokeOpcodeCode(int count) {
        return switch (count) {
            case 182 -> 139;
            case 183 -> 140;
            case 184 -> 141;
            default -> -1;
        };
    }

    private boolean checkThresholdOrCondition(DataFlowVmEmitter.EmitContext emitContext, AbstractInsnNode instruction, int count, int countArg, int count2) {
        int intOpcode = instruction.getOpcode();
        if (intOpcode < 0) {
            return true;
        }

        switch (intOpcode) {
            case 0:
                this.emitZeroByte(emitContext, 0);
                break;
            case 1:
                this.emitZeroByte(emitContext, 5);
                break;
            case 2:
            case 3:
            case 4:
            case 5:
            case 6:
            case 7:
            case 8:
                this.emitIntConstantPoolRef(emitContext, intOpcode - 3);
                break;
            case 9:
            case 10:
                this.emitLongConst(emitContext, intOpcode - 9);
                break;
            case 11:
                this.emitFloatConstant(emitContext, 0.0F);
                break;
            case 12:
                this.emitFloatConstant(emitContext, 1.0F);
                break;
            case 13:
                this.emitFloatConstant(emitContext, 2.0F);
                break;
            case 14:
                this.emitDoubleConst(emitContext, 0.0);
                break;
            case 15:
                this.emitDoubleConst(emitContext, 1.0);
                break;
            case 16:
            case 17:
                this.emitIntConstantPoolRef(emitContext, ((IntInsnNode) instruction).operand);
                break;
            case 18:
                LdcInsnNode ldcInsnNode = (LdcInsnNode) instruction;
                Object obj = ldcInsnNode.cst;
                if (obj instanceof Integer) {
                    this.emitIntConstantPoolRef(emitContext, (Integer) obj);
                } else if (obj instanceof Long) {
                    this.emitLongConst(emitContext, (Long) obj);
                } else if (obj instanceof Float) {
                    this.emitFloatConstant(emitContext, (Float) obj);
                } else if (obj instanceof Double) {
                    this.emitDoubleConst(emitContext, (Double) obj);
                } else if (!(obj instanceof String) || !this.isShortString(emitContext, (String) obj)) {
                    this.computeProcessTargetItem(emitContext, instruction, count, countArg, count2);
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
            case 186:
            case 196:
            case 197:
            default:
                return false;
            case 21:
            case 22:
            case 23:
            case 24:
            case 25:
                this.emitConstPoolIndex(emitContext, 6, ((VarInsnNode) instruction).var);
                break;
            case 46:
            case 47:
            case 48:
            case 49:
            case 50:
            case 51:
            case 52:
            case 53:
            case 79:
            case 80:
            case 81:
            case 82:
            case 83:
            case 84:
            case 85:
            case 86:
            case 90:
            case 91:
            case 93:
            case 94:
            case 95:
            case 185:
            case 187:
            case 188:
            case 189:
            case 190:
            case 191:
            case 192:
            case 193:
            case 194:
            case 195:
                this.computeProcessTargetItem(emitContext, instruction, count, countArg, count2);
                break;
            case 54:
            case 55:
            case 56:
            case 57:
            case 58:
                this.emitConstPoolIndex(emitContext, 7, ((VarInsnNode) instruction).var);
                break;
            case 87:
                this.emitConstantPoolRef(emitContext, 8, 0, 0);
                writeOutputAlt(emitContext, 1);
                this.recordSkipSpan(emitContext, 1);
                break;
            case 88:
                Frame frame = emitContext.frames[count];
                BasicValue basicValue = (BasicValue) frame.getStack(frame.getStackSize() - 1);
                this.emitConstantPoolRef(emitContext, 8, 0, 0);
                writeOutputAlt(emitContext, basicValue.getSize() == 2 ? 1 : 2);
                this.recordSkipSpan(emitContext, 1);
                break;
            case 89:
                this.emitConstantPoolRef(emitContext, 10, 0, 0);
                writeOutputAlt(emitContext, 1);
                this.recordSkipSpan(emitContext, 1);
                break;
            case 92:
                this.emitConstantPoolRef(emitContext, 10, 0, 0);
                writeOutputAlt(emitContext, 2);
                this.recordSkipSpan(emitContext, 1);
                break;
            case 96:
                this.emitZeroByte(emitContext, 16);
                break;
            case 97:
                this.emitZeroByte(emitContext, 32);
                break;
            case 98:
                this.emitZeroByte(emitContext, 48);
                break;
            case 99:
                this.emitZeroByte(emitContext, 56);
                break;
            case 100:
                this.emitZeroByte(emitContext, 17);
                break;
            case 101:
                this.emitZeroByte(emitContext, 33);
                break;
            case 102:
                this.emitZeroByte(emitContext, 49);
                break;
            case 103:
                this.emitZeroByte(emitContext, 57);
                break;
            case 104:
                this.emitZeroByte(emitContext, 18);
                break;
            case 105:
                this.emitZeroByte(emitContext, 34);
                break;
            case 106:
                this.emitZeroByte(emitContext, 50);
                break;
            case 107:
                this.emitZeroByte(emitContext, 58);
                break;
            case 108:
                this.emitZeroByte(emitContext, 19);
                break;
            case 109:
                this.emitZeroByte(emitContext, 35);
                break;
            case 110:
                this.emitZeroByte(emitContext, 51);
                break;
            case 111:
                this.emitZeroByte(emitContext, 59);
                break;
            case 112:
                this.emitZeroByte(emitContext, 20);
                break;
            case 113:
                this.emitZeroByte(emitContext, 36);
                break;
            case 114:
                this.emitZeroByte(emitContext, 52);
                break;
            case 115:
                this.emitZeroByte(emitContext, 60);
                break;
            case 116:
                this.emitZeroByte(emitContext, 27);
                break;
            case 117:
                this.emitZeroByte(emitContext, 43);
                break;
            case 118:
                this.emitZeroByte(emitContext, 53);
                break;
            case 119:
                this.emitZeroByte(emitContext, 61);
                break;
            case 120:
                this.emitZeroByte(emitContext, 24);
                break;
            case 121:
                this.emitZeroByte(emitContext, 40);
                break;
            case 122:
                this.emitZeroByte(emitContext, 25);
                break;
            case 123:
                this.emitZeroByte(emitContext, 41);
                break;
            case 124:
                this.emitZeroByte(emitContext, 26);
                break;
            case 125:
                this.emitZeroByte(emitContext, 42);
                break;
            case 126:
                this.emitZeroByte(emitContext, 21);
                break;
            case 127:
                this.emitZeroByte(emitContext, 37);
                break;
            case 128:
                this.emitZeroByte(emitContext, 22);
                break;
            case 129:
                this.emitZeroByte(emitContext, 38);
                break;
            case 130:
                this.emitZeroByte(emitContext, 23);
                break;
            case 131:
                this.emitZeroByte(emitContext, 39);
                break;
            case 132:
                IincInsnNode iincInsnNode = (IincInsnNode) instruction;
                this.emitConstantPoolRef(emitContext, 31, 0, 1);
                writeOutputAlt(emitContext, iincInsnNode.var);
                this.recordSkipSpan(emitContext, lookupByIndex(0));
                writeShortBigEndian(emitContext, iincInsnNode.incr);
                this.recordSkipSpan(emitContext, lookupByIndex(1));
                break;
            case 133:
                this.emitZeroByte(emitContext, 80);
                break;
            case 134:
                this.emitZeroByte(emitContext, 81);
                break;
            case 135:
                this.emitZeroByte(emitContext, 82);
                break;
            case 136:
                this.emitZeroByte(emitContext, 83);
                break;
            case 137:
                this.emitZeroByte(emitContext, 84);
                break;
            case 138:
                this.emitZeroByte(emitContext, 85);
                break;
            case 139:
                this.emitZeroByte(emitContext, 86);
                break;
            case 140:
                this.emitZeroByte(emitContext, 87);
                break;
            case 141:
                this.emitZeroByte(emitContext, 88);
                break;
            case 142:
                this.emitZeroByte(emitContext, 89);
                break;
            case 143:
                this.emitZeroByte(emitContext, 90);
                break;
            case 144:
                this.emitZeroByte(emitContext, 91);
                break;
            case 145:
                this.emitZeroByte(emitContext, 92);
                break;
            case 146:
                this.emitZeroByte(emitContext, 93);
                break;
            case 147:
                this.emitZeroByte(emitContext, 94);
                break;
            case 148:
                this.emitZeroByte(emitContext, 64);
                break;
            case 149:
                this.emitZeroByte(emitContext, 65);
                break;
            case 150:
                this.emitZeroByte(emitContext, 66);
                break;
            case 151:
                this.emitZeroByte(emitContext, 67);
                break;
            case 152:
                this.emitZeroByte(emitContext, 68);
                break;
            case 153:
                this.emitConditionalJump(emitContext, 97, (JumpInsnNode) instruction);
                break;
            case 154:
                this.emitConditionalJump(emitContext, 98, (JumpInsnNode) instruction);
                break;
            case 155:
                this.emitConditionalJump(emitContext, 99, (JumpInsnNode) instruction);
                break;
            case 156:
                this.emitConditionalJump(emitContext, 100, (JumpInsnNode) instruction);
                break;
            case 157:
                this.emitConditionalJump(emitContext, 101, (JumpInsnNode) instruction);
                break;
            case 158:
                this.emitConditionalJump(emitContext, 102, (JumpInsnNode) instruction);
                break;
            case 159:
                this.emitConditionalJump(emitContext, 103, (JumpInsnNode) instruction);
                break;
            case 160:
                this.emitConditionalJump(emitContext, 104, (JumpInsnNode) instruction);
                break;
            case 161:
                this.emitConditionalJump(emitContext, 105, (JumpInsnNode) instruction);
                break;
            case 162:
                this.emitConditionalJump(emitContext, 106, (JumpInsnNode) instruction);
                break;
            case 163:
                this.emitConditionalJump(emitContext, 107, (JumpInsnNode) instruction);
                break;
            case 164:
                this.emitConditionalJump(emitContext, 108, (JumpInsnNode) instruction);
                break;
            case 165:
                this.emitConditionalJump(emitContext, 109, (JumpInsnNode) instruction);
                break;
            case 166:
                this.emitConditionalJump(emitContext, 110, (JumpInsnNode) instruction);
                break;
            case 167:
                this.emitConditionalJump(emitContext, 96, (JumpInsnNode) instruction);
                break;
            case 170:
                TableSwitchInsnNode tableSwitchInsnNode = (TableSwitchInsnNode) instruction;
                this.emitZeroByte(emitContext, 115);
                int intSize = emitContext.bytecodeBuffer.size();
                writeShortBigEndianLow(emitContext, 0);
                this.recordSkipSpan(emitContext, 2);
                DataFlowVmEmitter.SwitchDispatchEntry switchDispatchEntry = new DataFlowVmEmitter.SwitchDispatchEntry();
                switchDispatchEntry.flag = true;
                switchDispatchEntry.indexOrCountSecondary = tableSwitchInsnNode.min;
                switchDispatchEntry.indexOrCountTertiary = tableSwitchInsnNode.max;
                switchDispatchEntry.labelNodeSecondary = tableSwitchInsnNode.dflt;
                switchDispatchEntry.labelNodeTertiary = tableSwitchInsnNode.labels.toArray(new LabelNode[0]);
                switchDispatchEntry.indexOrCountQuaternary = intSize;
                emitContext.entries.add(switchDispatchEntry);
                break;
            case 171:
                LookupSwitchInsnNode lookupSwitchInsnNode = (LookupSwitchInsnNode) instruction;
                this.emitZeroByte(emitContext, 116);
                int len = emitContext.bytecodeBuffer.size();
                writeShortBigEndianLow(emitContext, 0);
                this.recordSkipSpan(emitContext, 2);
                DataFlowVmEmitter.SwitchDispatchEntry switchDispatchEntryAlt = new DataFlowVmEmitter.SwitchDispatchEntry();
                switchDispatchEntryAlt.flag = false;
                switchDispatchEntryAlt.labelNodeSecondary = lookupSwitchInsnNode.dflt;
                int lenAlt = lookupSwitchInsnNode.keys.size();
                switchDispatchEntryAlt.indexTable = new int[lenAlt];
                switchDispatchEntryAlt.labelNode = new LabelNode[lenAlt];

                for (int idx = 0; idx < lenAlt; idx++) {
                    switchDispatchEntryAlt.indexTable[idx] = lookupSwitchInsnNode.keys.get(idx);
                    switchDispatchEntryAlt.labelNode[idx] = lookupSwitchInsnNode.labels.get(idx);
                }

                switchDispatchEntryAlt.indexOrCountQuaternary = len;
                emitContext.entries.add(switchDispatchEntryAlt);
                break;
            case 172:
                this.emitZeroByte(emitContext, 145);
                break;
            case 173:
                this.emitZeroByte(emitContext, 146);
                break;
            case 174:
                this.emitZeroByte(emitContext, 147);
                break;
            case 175:
                this.emitZeroByte(emitContext, 148);
                break;
            case 176:
                this.emitZeroByte(emitContext, 149);
                break;
            case 177:
                this.emitZeroByte(emitContext, 144);
                break;
            case 178:
            case 179:
                FieldInsnNode fieldInsnNode = (FieldInsnNode) instruction;
                if (this.isPrimitiveOrReferenceDescriptorAlt(fieldInsnNode.desc)) {
                    this.emitFieldConst(emitContext, fieldInsnNode, intOpcode);
                } else {
                    this.computeProcessTargetItem(emitContext, instruction, count, countArg, count2);
                }
                break;
            case 180:
            case 181:
                FieldInsnNode fieldInsn = (FieldInsnNode) instruction;
                if (this.isPrimitiveOrReferenceDescriptor(fieldInsn.desc)) {
                    this.emitFieldPoolRef(emitContext, fieldInsn, intOpcode);
                } else {
                    this.computeProcessTargetItem(emitContext, instruction, count, countArg, count2);
                }
                break;
            case 182:
            case 183:
            case 184:
                MethodInsnNode methodInsnNode = (MethodInsnNode) instruction;
                if (!this.resolveInvokeOpcode(emitContext, methodInsnNode, intOpcode)) {
                    this.computeProcessTargetItem(emitContext, instruction, count, countArg, count2);
                }
                break;
            case 198:
                this.emitConditionalJump(emitContext, 111, (JumpInsnNode) instruction);
                break;
            case 199:
                this.emitConditionalJump(emitContext, 112, (JumpInsnNode) instruction);
        }

        return true;
    }

    private void emitDecCstrCtxCall(StringBuilder builder, String text, int count, int countAlt, String textAlt) {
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

    /**
     * Maps an ASM type descriptor to the VM opcode used by the emitter.
     * <p>Transcribed from the original bytecode: sort 1-5 → (var2 ? 122 : 123);
     * 6 → (131 : 132); 7 → (129 : 130); 8 → (133 : 134); 9/10 → (135 : 136);
     * anything else throws {@link Oi1.oo}.
     */
    private int descriptorOpcode(String text, boolean flag) {
        int intSort = Type.getType(text).getSort();
        return switch (intSort) {
            case 1, 2, 3, 4, 5 -> flag ? 122 : 123;
            case 6 -> flag ? 131 : 132;
            case 7 -> flag ? 129 : 130;
            case 8 -> flag ? 133 : 134;
            case 9, 10 -> flag ? 135 : 136;
            default -> throw new DataFlowVmEmitter.DfvmLiftException(text);
        };
    }

    private void emitZeroByte(DataFlowVmEmitter.EmitContext emitContext, int count) {
        writeOutput(emitContext, count);
        emitContext.bytecodeBuffer.write(0);
        this.recordSkipSpan(emitContext, 0);
    }

    private void emitConditionalJump(DataFlowVmEmitter.EmitContext emitContext, int count, JumpInsnNode jumpInsn) {
        this.emitConstantPoolRef(emitContext, count, 1, 0);
        int intSize = emitContext.bytecodeBuffer.size();
        writeShortBigEndianLow(emitContext, 0);
        this.recordSkipSpan(emitContext, lookupByIndex(1));
        emitContext.entriesCached.add(new DataFlowVmEmitter.JumpPatchTarget(jumpInsn.label, intSize));
    }

    private void emitIntConstantPoolRef(DataFlowVmEmitter.EmitContext emitContext, int count) {
        int countAlt = DfvmOpcodes.countMatchingItemsAlt(count);
        this.emitConstantPoolRef(emitContext, 1, countAlt, 0);
        this.writeValueByWidth(emitContext, count, countAlt);
        this.recordSkipSpan(emitContext, lookupByIndex(countAlt));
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
                    case 186:
                    case 197:
                        return false;
                }
            }
        }

        return true;
    }

    private String usedByEmitRunMethodEntry(int count, int countAlt) {
        long seed = this.computeLongResult(count) ^ countAlt * -2960836687051489901L;
        seed ^= seed >>> 30;
        seed *= -4658895280553007687L;
        seed ^= seed >>> 27;
        seed *= -7723592293110705685L;
        seed ^= seed >>> 31;
        return String.format("b_%016x_%02x", seed, countAlt & 0xFF);
    }

    private void emitDecCstrCall(StringBuilder builder, String text, int count, int countAlt, String textAlt, String text2) {
        int countNext = hashWithSeed(text2, count ^ countAlt ^ textAlt.hashCode());
        int countCur = hashNameAndArgs(text, count, countAlt, textAlt, text2, textAlt.hashCode());
        String textNext = text + count + "_" + countAlt + "_" + textAlt;
        builder.append("static const uint8_t ").append(textNext).append("_enc[] = ").append(lookupOrDefault(text2, countNext ^ countCur)).append(";\n");
        builder.append("static char ").append(textNext).append("[sizeof(").append(textNext).append("_enc)];\n");
        builder.append("static const uint32_t ").append(textNext).append("_key = ").append(Integer.toUnsignedString(countNext)).append("u;\n");
        builder.append("static const uint32_t ").append(textNext).append("_ctx = ").append(Integer.toUnsignedString(countCur)).append("u;\n");
    }

    private void emitDoubleConst(DataFlowVmEmitter.EmitContext emitContext, double amount) {
        this.emitConstantPoolRef(emitContext, 4, 3, 0);
        writeOutput(emitContext, Double.doubleToRawLongBits(amount));
        this.recordSkipSpan(emitContext, lookupByIndex(3));
    }

    private boolean isPrimitiveOrReferenceDescriptorAlt(String text) {
        int intSort = Type.getType(text).getSort();

        return switch (intSort) {
            case 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 -> true;
            default -> false;
        };
    }

    private void emitFieldConst(DataFlowVmEmitter.EmitContext emitContext, FieldInsnNode fieldAccess, int count) {
        int countAlt = internFieldRef(emitContext, fieldAccess);
        int countNext = this.descriptorOpcode(fieldAccess.desc, count == 178);
        this.emitConstantPoolRef(emitContext, countNext, 1, 0);
        writeShortBigEndianLow(emitContext, countAlt);
        this.recordSkipSpan(emitContext, lookupByIndex(1));
    }

    private void emitWideLiteral(DataFlowVmEmitter.EmitContext emitContext, long value) {
        writeOutput(emitContext, 12);
        emitContext.bytecodeBuffer.write(DfvmOpcodes.computeIntResult(2, 0));
        writeIntBigEndian(emitContext, (int) (value ^ Long.rotateLeft(value, 19)));
        this.recordSkipSpan(emitContext, 4);
    }

    private void emitStaticMethodRefBody(DataFlowVmEmitter.EmitContext emitContext, StringBuilder builder, int count) {
        if (!emitContext.entriesTertiary.isEmpty()) {
            for (int idx = 0; idx < emitContext.entriesTertiary.size(); idx++) {
                String text = emitContext.entriesTertiary.get(idx);
                String[] strings = text.split("\\.", 3);
                this.emitDecCstrCall(builder, "svmb_if_", count, idx, "owner", strings[0]);
                this.emitDecCstrCall(builder, "svmb_if_", count, idx, "name", strings[1]);
                this.emitDecCstrCall(builder, "svmb_if_", count, idx, "desc", strings[2]);
            }
        }

        builder.append("static vmp_static_field_ref svmb_instance_fields_").append(count).append("[] = {");
        if (emitContext.entriesTertiary.isEmpty()) {
            builder.append(" { NULL, NULL, NULL, NULL, NULL } ");
        } else {
            for (int idxAlt = 0; idxAlt < emitContext.entriesTertiary.size(); idxAlt++) {
                if (idxAlt % 4 == 0) {
                    builder.append("\n    ");
                }

                builder.append("{ svmb_if_")
                        .append(count)
                        .append("_")
                        .append(idxAlt)
                        .append("_owner, svmb_if_")
                        .append(count)
                        .append("_")
                        .append(idxAlt)
                        .append("_name, svmb_if_")
                        .append(count)
                        .append("_")
                        .append(idxAlt)
                        .append("_desc, NULL, NULL }");
                if (idxAlt < emitContext.entriesTertiary.size() - 1) {
                    builder.append(", ");
                }
            }

            builder.append("\n");
        }

        builder.append("};\n");
        builder.append("static const int svmb_instance_fields_").append(count).append("_count = ").append(emitContext.entriesTertiary.size()).append(";\n");
        builder.append("static int svmb_instance_fields_").append(count).append("_decoded = 0;\n");
        if (!emitContext.entriesTertiary.isEmpty()) {
            builder.append("static void svmb_wipe_instance_fields_").append(count).append("(void) {\n");

            for (int idxNext = 0; idxNext < emitContext.entriesTertiary.size(); idxNext++) {
                this.emitWipeCall(builder, "svmb_if_", count, idxNext, "owner");
                this.emitWipeCall(builder, "svmb_if_", count, idxNext, "name");
                this.emitWipeCall(builder, "svmb_if_", count, idxNext, "desc");
            }

            builder.append("}\n");
            builder.append("static void svmb_wipe_instance_field_owners_names_").append(count).append("(void) {\n");

            for (int idxCur = 0; idxCur < emitContext.entriesTertiary.size(); idxCur++) {
                this.emitWipeCall(builder, "svmb_if_", count, idxCur, "owner");
                this.emitWipeCall(builder, "svmb_if_", count, idxCur, "name");
            }

            builder.append("}\n");
        }

        builder.append("static int svmb_init_instance_fields_").append(count).append("(JNIEnv *env) {\n");
        if (!emitContext.entriesTertiary.isEmpty()) {
            builder.append("    if (!svmb_instance_fields_").append(count).append("_decoded) {\n");

            for (int idxPrev = 0; idxPrev < emitContext.entriesTertiary.size(); idxPrev++) {
                this.emitDecCstrCtxCall(builder, "svmb_if_", count, idxPrev, "owner");
                this.emitDecCstrCtxCall(builder, "svmb_if_", count, idxPrev, "name");
                this.emitDecCstrCtxCall(builder, "svmb_if_", count, idxPrev, "desc");
            }

            builder.append("        svmb_instance_fields_").append(count).append("_decoded = 1;\n");
            builder.append("    }\n");
        }

        builder.append("    for (int i = 0; i < svmb_instance_fields_").append(count).append("_count; i++) {\n");
        builder.append("        if (svmb_instance_fields_").append(count).append("[i].fid != NULL) continue;\n");
        builder.append("        jclass local_cls = (*env)->FindClass(env, svmb_instance_fields_").append(count).append("[i].owner);\n");
        builder.append("        if (local_cls == NULL) {");
        if (!emitContext.entriesTertiary.isEmpty()) {
            builder.append(" svmb_wipe_instance_fields_").append(count).append("(); svmb_instance_fields_").append(count).append("_decoded = 0;");
        }

        builder.append(" return VM_STATE_EXCEPTION; }\n");
        builder.append("        svmb_instance_fields_").append(count).append("[i].cls = (jclass)(*env)->NewGlobalRef(env, local_cls);\n");
        builder.append("        (*env)->DeleteLocalRef(env, local_cls);\n");
        builder.append("        if (svmb_instance_fields_").append(count).append("[i].cls == NULL) {");
        if (!emitContext.entriesTertiary.isEmpty()) {
            builder.append(" svmb_wipe_instance_fields_").append(count).append("(); svmb_instance_fields_").append(count).append("_decoded = 0;");
        }

        builder.append(" return VM_STATE_EXCEPTION; }\n");
        builder.append("        svmb_instance_fields_")
                .append(count)
                .append("[i].fid = (*env)->GetFieldID(env, svmb_instance_fields_")
                .append(count)
                .append("[i].cls, svmb_instance_fields_")
                .append(count)
                .append("[i].name, svmb_instance_fields_")
                .append(count)
                .append("[i].desc);\n");
        builder.append("        if (svmb_instance_fields_").append(count).append("[i].fid == NULL) {");
        if (!emitContext.entriesTertiary.isEmpty()) {
            builder.append(" svmb_wipe_instance_fields_").append(count).append("(); svmb_instance_fields_").append(count).append("_decoded = 0;");
        }

        builder.append(" return VM_STATE_EXCEPTION; }\n");
        builder.append("    }\n");
        if (!emitContext.entriesTertiary.isEmpty()) {
            builder.append("    svmb_wipe_instance_field_owners_names_").append(count).append("();\n");
        }

        builder.append("    return VM_STATE_OK;\n");
        builder.append("}\n\n");
    }

    private void emitConstPoolTable(DataFlowVmEmitter.EmitContext emitContext, byte[] data) {
        long seed = this.computeLongResult(emitContext.indexOrCountQuaternary);
        int count = foldBitsToTwo(seed);

        for (DataFlowVmEmitter.PatchSpan patchSpan : emitContext.entriesAuxiliary) {
            for (int idx = 0; idx < patchSpan.width; idx++) {
                int countAlt = patchSpan.offset + idx;
                data[countAlt] = deriveRotationFromCounters(data[countAlt], seed, count, countAlt, idx, patchSpan.width);
            }
        }
    }

    public int getCompiledDfvmCount() {
        return this.counterSecondary.get();
    }

    private void mixCountersForFrame(DataFlowVmEmitter.EmitContext emitContext) {
        if (emitContext.stateValueSecondary != null) {
            long seed = mixThreeCounters(emitContext.indexOrCountQuaternary, emitContext.indexOrCountTertiary + emitContext.indexOrCount, 0) ^ -8420957182590340897L;

            for (int idx = 0; idx < 2; idx++) {
                this.emitWideLiteral(emitContext, seed ^ Long.rotateLeft(seed, 13 + idx * 9));
            }
        }
    }

    private void recordSkipSpan(DataFlowVmEmitter.EmitContext emitContext, int count) {
        if (count > 0) {
            emitContext.entriesAuxiliary.add(new DataFlowVmEmitter.PatchSpan(emitContext.bytecodeBuffer.size() - count, count));
        }
    }

    private boolean resolveInvokeOpcode(DataFlowVmEmitter.EmitContext emitContext, MethodInsnNode call, int count) {
        int countAlt = this.invokeOpcodeCode(count);
        if (countAlt >= 0 && Type.getArgumentTypes(call.desc).length <= 255) {
            int countNext = internMethodRef(emitContext, call, count);
            this.emitConstantPoolRef(emitContext, countAlt, 1, 0);
            writeShortBigEndianLow(emitContext, countNext);
            this.recordSkipSpan(emitContext, lookupByIndex(1));
            return true;
        } else {
            return false;
        }
    }

    private void emitSkipSpan(DataFlowVmEmitter.EmitContext emitContext, AbstractInsnNode instruction, int count) {
        if (this.reservedLimit > 0) {
            int countAlt = this.reservedLimit - this.reservedBase + 1;
            int countNext = this.reservedBase + Math.floorMod(emitContext.indexOrCountQuaternary * 31 + count * 17 + instruction.getOpcode(), countAlt);

            for (int idx = 0; idx < countNext; idx++) {
                long seed = mixThreeCounters(emitContext.indexOrCountQuaternary, count, idx);
                int countCur = (int) (seed & 3L);

                byte bVal = switch (countCur) {
                    case 0 -> 0;
                    case 1 -> 2;
                    case 2 -> 4;
                    default -> 8;
                };
                if (emitContext.stateValueSecondary != null && (seed >>> 5 & 3L) == 0L) {
                    this.emitWideLiteral(emitContext, seed ^ Long.rotateLeft(seed, 21));
                } else {
                    this.emitConstantPoolRef(emitContext, 9, bVal == 0 ? 0 : (bVal == 2 ? 1 : (bVal == 4 ? 2 : 3)), 0);
                    if (bVal > 0) {
                        for (int idxAlt = 0; idxAlt < bVal; idxAlt++) {
                            emitContext.bytecodeBuffer.write((int) (seed >>> idxAlt * 8 & 255L));
                        }

                        this.recordSkipSpan(emitContext, bVal);
                    }
                }
            }
        }
    }

    private String emitRunMethodEntry(DataFlowVmEmitter.EmitContext emitContext, Type type, Type[] types, boolean flag) {
        StringBuilder out = new StringBuilder(8192 + emitContext.bytecodeBuffer.size() * 8);
        int count = emitContext.indexOrCountQuaternary;

        for (String textAlt : emitContext.entriesInternal) {
            out.append(textAlt);
        }

        byte[] rawBytes = emitContext.bytecodeBuffer.toByteArray();
        int[] intArray = null;
        if (emitContext.stateValueSecondary != null && !emitContext.entriesActive.isEmpty()) {
            int intSize = emitContext.entriesActive.size();
            int[] intArrayAlt = new int[intSize];
            intArray = new int[intSize];
            int intCount = 0;

            while (intCount < intSize) {
                intArrayAlt[intCount] = intCount++;
            }

            long seed = -3750763034362895579L ^ this.seedValue ^ count * -7046029254386353131L;

            for (int idx = intSize - 1; idx > 0; idx--) {
                long seedAlt = seed ^ 255L;
                seed = seedAlt * 1099511628211L;
                int countAlt = Math.floorMod(seed, idx + 1);
                int countNext = intArrayAlt[idx];
                intArrayAlt[idx] = intArrayAlt[countAlt];
                intArrayAlt[countAlt] = countNext;
            }

            int countCur = 0;

            while (countCur < intSize) {
                intArray[intArrayAlt[countCur]] = countCur++;
            }

            for (int countPrev : emitContext.entriesQuaternary) {
                int countExtra = (rawBytes[countPrev] & 255) << 8 | rawBytes[countPrev + 1] & 255;
                int countWork = intArrayAlt[countExtra];
                rawBytes[countPrev] = (byte) (countWork >> 8 & 0xFF);
                rawBytes[countPrev + 1] = (byte) (countWork & 0xFF);
            }
        }

        if (emitContext.stateValueSecondary != null) {
            this.emitConstPoolTable(emitContext, rawBytes);
        }

        VmDispatcherSourceEmitter.MethodDispatchMetadata methodDispatchMetadata = null;
        String textNext;
        if (emitContext.stateValueSecondary != null) {
            String text = "svmb_run_method_" + count;
            if (this.flag) {
                byte[] bytes = VmCryptoPrimitives.computeXteaCtrCryptPayload(rawBytes, this.seedValue, count);
                int len = (bytes.length + 64 - 1) / 64;
                long[][] longArray = new long[len][];

                for (int idxAlt = 0; idxAlt < len; idxAlt++) {
                    longArray[idxAlt] = VmCryptoPrimitives.deriveXteaKeysKdf(this.seedValue, count, idxAlt);
                }

                methodDispatchMetadata = new VmDispatcherSourceEmitter.MethodDispatchMetadata(bytes, longArray, VmDispatcherSourceEmitter.computeHashBytecodePayload(rawBytes), this.usedByEmitRunMethodEntry(count, 66), this.usedByEmitRunMethodEntry(count, 116), this.usedByEmitRunMethodEntry(count, 186));
            }

            long seedNext = this.computeLongResult(count);
            out.append(VmPolymorphicDispatcher.renderPolymorphicDispatcher(text, emitContext.stateValueSecondary, methodDispatchMetadata, this.flagTertiary, seedNext, foldBitsToTwo(seedNext)));
            textNext = text;
        } else {
            textNext = "svmb_run";
        }

        if (methodDispatchMetadata == null) {
            out.append("static const AIDE_CVMP_SECTION uint8_t svmb_bytecode_").append(count).append("[] = {");

            for (int idxNext = 0; idxNext < rawBytes.length; idxNext++) {
                if (idxNext % 16 == 0) {
                    out.append("\n    ");
                }

                out.append("0x").append(String.format("%02X", rawBytes[idxNext] & 255));
                if (idxNext < rawBytes.length - 1) {
                    out.append(", ");
                }
            }

            out.append("\n};\n");
            out.append("static const uint32_t svmb_bytecode_").append(count).append("_len = ").append(rawBytes.length).append(";\n\n");
        } else {
            out.append("static const AIDE_CVMP_SECTION uint8_t svmb_bytecode_").append(count).append("[1] = {0};\n");
            out.append("static const uint32_t svmb_bytecode_").append(count).append("_len = ").append(rawBytes.length).append(";\n\n");
        }

        for (String textCur : emitContext.entriesActive) {
            out.append(textCur);
        }

        this.emitStaticFieldRefBody(emitContext, out, count);
        this.emitStaticMethodRefBody(emitContext, out, count);
        this.emitMethodRefBody(emitContext, out, count);
        out.append("static vmp_bridge_fn svmb_methods_").append(count).append("[] = {");
        if (emitContext.entriesActive.isEmpty()) {
            out.append(" (vmp_bridge_fn)NULL ");
        } else {
            for (int idxCur = 0; idxCur < emitContext.entriesActive.size(); idxCur++) {
                if (idxCur % 6 == 0) {
                    out.append("\n    ");
                }

                int countTemp = intArray != null ? intArray[idxCur] : idxCur;
                out.append("svmb_bridge_").append(count).append("_").append(countTemp);
                if (idxCur < emitContext.entriesActive.size() - 1) {
                    out.append(", ");
                }
            }

            out.append("\n");
        }

        out.append("};\n");
        out.append("static const int svmb_methods_").append(count).append("_count = ").append(emitContext.entriesActive.size()).append(";\n\n");
        byte[] bytesAlt = methodDispatchMetadata == null ? rawBytes : VmDispatcherSourceEmitter.computeEncryptMetadataBytecode(methodDispatchMetadata);
        String textPrev = methodDispatchMetadata == null ? null : methodDispatchMetadata.nameOrTagSecondary + "_a";
        this.emitEntryGuard(out, count, bytesAlt, textPrev, rawBytes.length, emitContext.entriesActive.size(), emitContext.entriesBackup.size(), emitContext.entriesTertiary.size(), emitContext.entriesExtended.size());
        String textExtra = emitContext.nameOrTag;
        String textWork = flag ? "jclass" : "jobject";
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
        out.append("    int svmb_ad_score = nbsp_antidebug_check();\n");
        int lenAlt = (int) (this.computeLongResult(emitContext.indexOrCountQuaternary) ^ 6491872692996466158L ^ (long) rawBytes.length << 9);
        out.append("    uint32_t svmb_probe_bias = 0u;\n");
        out.append("    if (svmb_ad_score >= aide_entry_threshold_v(").append(emitContext.indexOrCountQuaternary).append(", ").append(toHexString(lenAlt)).append("u)) {\n");
        out.append("        svmb_probe_bias = ((uint32_t)svmb_ad_score ^ ").append(toHexString(lenAlt)).append("u) | 1u;\n");
        out.append("    }\n");
        out.append("    if (svmb_entry_guard_")
                .append(count)
                .append("(svmb_bytecode_")
                .append(count)
                .append(", svmb_bytecode_")
                .append(count)
                .append("_len, svmb_methods_")
                .append(count)
                .append(", svmb_methods_")
                .append(count)
                .append("_count, svmb_static_fields_")
                .append(count)
                .append("_count, svmb_instance_fields_")
                .append(count)
                .append("_count, svmb_method_refs_")
                .append(count)
                .append("_count, svmb_probe_bias) != 0) {\n");
        emitIllegalStateThrow(out, count, 0, "svmb");
        out.append("        return").append(type.getSort() == 0 ? "" : " 0").append(";\n");
        out.append("    }\n");
        out.append("    StackValue locals[").append(Math.max(1, emitContext.indexOrCountTertiary)).append("];\n");
        out.append("    StackValue stack[").append(emitContext.indexOrCountSecondary).append("];\n");
        out.append("    memset(locals, 0, sizeof(StackValue) * ").append(Math.max(1, emitContext.indexOrCountTertiary)).append(");\n");
        int countSub = 0;
        if (!flag) {
            out.append("    locals[0].l = thiz;\n");
            countSub = 1;
        }

        for (int idxExtra = 0; idxExtra < types.length; idxExtra++) {
            String textTemp = NativeCodegenSupport.descriptorLetterForSort(types[idxExtra]);
            out.append("    locals[").append(countSub).append("].").append(textTemp).append(" = arg").append(idxExtra).append(";\n");
            countSub += types[idxExtra].getSize();
        }

        boolean flagAlt = type.getSort() == 10 || type.getSort() == 9 || !emitContext.entriesActive.isEmpty();

        for (Type typeAlt : types) {
            if (typeAlt.getSort() == 10 || typeAlt.getSort() == 9) {
                flagAlt = true;
                break;
            }
        }

        int lenNext = emitContext.methodEntry.getMethodNode().instructions.size();
        int intBound = Math.min(8192, Math.max(512, emitContext.indexOrCountTertiary * 2 + emitContext.indexOrCount * 2 + lenNext + 200));
        if (flagAlt) {
            out.append("    if ((*env)->PushLocalFrame(env, ").append(intBound).append(") != JNI_OK) {\n");
            out.append("        return").append(type.getSort() == 0 ? "" : " 0").append(";\n");
            out.append("    }\n");
        }

        out.append("    if (svmb_init_static_fields_").append(count).append("(env) != VM_STATE_OK) {\n");
        if (flagAlt) {
            out.append("        (*env)->PopLocalFrame(env, NULL);\n");
        }

        out.append("        return").append(type.getSort() == 0 ? "" : " 0").append(";\n");
        out.append("    }\n");
        out.append("    if (svmb_init_instance_fields_").append(count).append("(env) != VM_STATE_OK) {\n");
        if (flagAlt) {
            out.append("        (*env)->PopLocalFrame(env, NULL);\n");
        }

        out.append("        return").append(type.getSort() == 0 ? "" : " 0").append(";\n");
        out.append("    }\n");
        out.append("    if (svmb_init_method_refs_").append(count).append("(env) != VM_STATE_OK) {\n");
        if (flagAlt) {
            out.append("        (*env)->PopLocalFrame(env, NULL);\n");
        }

        out.append("        return").append(type.getSort() == 0 ? "" : " 0").append(";\n");
        out.append("    }\n");
        out.append("    StackValue ret; memset(&ret, 0, sizeof(ret));\n");
        out.append("    int rc = ")
                .append(textNext)
                .append("(env, thiz, svmb_bytecode_")
                .append(count)
                .append(", svmb_bytecode_")
                .append(count)
                .append("_len, locals, ")
                .append(Math.max(1, emitContext.indexOrCountTertiary))
                .append(", stack, ")
                .append(emitContext.indexOrCountSecondary)
                .append(", svmb_methods_")
                .append(count)
                .append(", svmb_methods_")
                .append(count)
                .append("_count, svmb_static_fields_")
                .append(count)
                .append(", svmb_static_fields_")
                .append(count)
                .append("_count, svmb_instance_fields_")
                .append(count)
                .append(", svmb_instance_fields_")
                .append(count)
                .append("_count, svmb_method_refs_")
                .append(count)
                .append(", svmb_method_refs_")
                .append(count)
                .append("_count, ")
                .append(emitContext.indexOrCountQuaternary)
                .append(", &ret);\n");
        out.append("    if (rc != VM_STATE_OK) {\n");
        out.append("        if ((*env)->ExceptionCheck(env)) {\n");
        if (flagAlt) {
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
        emitIllegalStateThrow(out, count, 1, "svmb");
        if (flagAlt) {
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
                if (flagAlt) {
                    out.append("    (*env)->PopLocalFrame(env, NULL);\n");
                }

                out.append("    return;\n");
                break;
            case 9:
            case 10:
                out.append("    return (*env)->PopLocalFrame(env, ret.l);\n");
                break;
            default:
                String textSub = NativeCodegenSupport.descriptorLetterForSort(type);
                if (flagAlt) {
                    out.append("    (*env)->PopLocalFrame(env, NULL);\n");
                }

                out.append("    return ").append(NativeCodegenSupport.castToPrimitive(type, "ret." + textSub)).append(";\n");
        }

        out.append("}\n\n");
        return out.toString();
    }

    private void emitWipeCall(StringBuilder builder, String text, int count, int countAlt, String textAlt) {
        String textNext = text + count + "_" + countAlt + "_" + textAlt;
        builder.append("    aide_wipe(" + textNext + ", sizeof(" + textNext + "));\n");
    }

    private void emitStaticFieldRefBody(DataFlowVmEmitter.EmitContext emitContext, StringBuilder builder, int count) {
        if (!emitContext.entriesBackup.isEmpty()) {
            for (int idx = 0; idx < emitContext.entriesBackup.size(); idx++) {
                String text = emitContext.entriesBackup.get(idx);
                String[] strings = text.split("\\.", 3);
                this.emitDecCstrCall(builder, "svmb_sf_", count, idx, "owner", strings[0]);
                this.emitDecCstrCall(builder, "svmb_sf_", count, idx, "name", strings[1]);
                this.emitDecCstrCall(builder, "svmb_sf_", count, idx, "desc", strings[2]);
            }
        }

        builder.append("static vmp_static_field_ref svmb_static_fields_").append(count).append("[] = {");
        if (emitContext.entriesBackup.isEmpty()) {
            builder.append(" { NULL, NULL, NULL, NULL, NULL } ");
        } else {
            for (int idxAlt = 0; idxAlt < emitContext.entriesBackup.size(); idxAlt++) {
                if (idxAlt % 4 == 0) {
                    builder.append("\n    ");
                }

                builder.append("{ svmb_sf_")
                        .append(count)
                        .append("_")
                        .append(idxAlt)
                        .append("_owner, svmb_sf_")
                        .append(count)
                        .append("_")
                        .append(idxAlt)
                        .append("_name, svmb_sf_")
                        .append(count)
                        .append("_")
                        .append(idxAlt)
                        .append("_desc, NULL, NULL }");
                if (idxAlt < emitContext.entriesBackup.size() - 1) {
                    builder.append(", ");
                }
            }

            builder.append("\n");
        }

        builder.append("};\n");
        builder.append("static const int svmb_static_fields_").append(count).append("_count = ").append(emitContext.entriesBackup.size()).append(";\n");
        builder.append("static int svmb_static_fields_").append(count).append("_decoded = 0;\n");
        if (!emitContext.entriesBackup.isEmpty()) {
            builder.append("static void svmb_wipe_static_fields_").append(count).append("(void) {\n");

            for (int idxNext = 0; idxNext < emitContext.entriesBackup.size(); idxNext++) {
                this.emitStaticFieldWipe(builder, count, idxNext, "owner");
                this.emitStaticFieldWipe(builder, count, idxNext, "name");
                this.emitStaticFieldWipe(builder, count, idxNext, "desc");
            }

            builder.append("}\n");
            builder.append("static void svmb_wipe_static_field_owners_names_").append(count).append("(void) {\n");

            for (int idxCur = 0; idxCur < emitContext.entriesBackup.size(); idxCur++) {
                this.emitWipeCall(builder, "svmb_sf_", count, idxCur, "owner");
                this.emitWipeCall(builder, "svmb_sf_", count, idxCur, "name");
            }

            builder.append("}\n");
        }

        builder.append("static int svmb_init_static_fields_").append(count).append("(JNIEnv *env) {\n");
        if (!emitContext.entriesBackup.isEmpty()) {
            builder.append("    if (!svmb_static_fields_").append(count).append("_decoded) {\n");

            for (int idxPrev = 0; idxPrev < emitContext.entriesBackup.size(); idxPrev++) {
                this.emitDecCstrCtxCall(builder, "svmb_sf_", count, idxPrev, "owner");
                this.emitDecCstrCtxCall(builder, "svmb_sf_", count, idxPrev, "name");
                this.emitDecCstrCtxCall(builder, "svmb_sf_", count, idxPrev, "desc");
            }

            builder.append("        svmb_static_fields_").append(count).append("_decoded = 1;\n");
            builder.append("    }\n");
        }

        builder.append("    for (int i = 0; i < svmb_static_fields_").append(count).append("_count; i++) {\n");
        builder.append("        if (svmb_static_fields_").append(count).append("[i].fid != NULL) continue;\n");
        builder.append("        jclass local_cls = (*env)->FindClass(env, svmb_static_fields_").append(count).append("[i].owner);\n");
        builder.append("        if (local_cls == NULL) {");
        if (!emitContext.entriesBackup.isEmpty()) {
            builder.append(" svmb_wipe_static_fields_").append(count).append("(); svmb_static_fields_").append(count).append("_decoded = 0;");
        }

        builder.append(" return VM_STATE_EXCEPTION; }\n");
        builder.append("        svmb_static_fields_").append(count).append("[i].cls = (jclass)(*env)->NewGlobalRef(env, local_cls);\n");
        builder.append("        (*env)->DeleteLocalRef(env, local_cls);\n");
        builder.append("        if (svmb_static_fields_").append(count).append("[i].cls == NULL) {");
        if (!emitContext.entriesBackup.isEmpty()) {
            builder.append(" svmb_wipe_static_fields_").append(count).append("(); svmb_static_fields_").append(count).append("_decoded = 0;");
        }

        builder.append(" return VM_STATE_EXCEPTION; }\n");
        builder.append("        svmb_static_fields_")
                .append(count)
                .append("[i].fid = (*env)->GetStaticFieldID(env, svmb_static_fields_")
                .append(count)
                .append("[i].cls, svmb_static_fields_")
                .append(count)
                .append("[i].name, svmb_static_fields_")
                .append(count)
                .append("[i].desc);\n");
        builder.append("        if (svmb_static_fields_").append(count).append("[i].fid == NULL) {");
        if (!emitContext.entriesBackup.isEmpty()) {
            builder.append(" svmb_wipe_static_fields_").append(count).append("(); svmb_static_fields_").append(count).append("_decoded = 0;");
        }

        builder.append(" return VM_STATE_EXCEPTION; }\n");
        builder.append("    }\n");
        if (!emitContext.entriesBackup.isEmpty()) {
            builder.append("    svmb_wipe_static_field_owners_names_").append(count).append("();\n");
        }

        builder.append("    return VM_STATE_OK;\n");
        builder.append("}\n\n");
    }

    private void computeProcessTargetItem(DataFlowVmEmitter.EmitContext emitContext, AbstractInsnNode instruction, int count, int countArg, int count2) {
        int intSize = emitContext.entriesActive.size();
        this.emitConstantPoolRef(emitContext, 128, 1, 0);
        int len = emitContext.bytecodeBuffer.size();
        writeShortBigEndianLow(emitContext, intSize);
        this.recordSkipSpan(emitContext, lookupByIndex(1));
        emitContext.entriesQuaternary.add(len);

        String textAlt;
        try {
            textAlt = emitContext.stateValue
                    .emitMethodDispatch(instruction, Collections.emptyMap(), count, Type.VOID_TYPE, emitContext.frames, null, emitContext.classEntry.getName(), emitContext.methodEntry.getMethodNode().name, emitContext.methodEntry.getMethodNode().desc);
        } catch (RuntimeException ex) {
            throw new DataFlowVmEmitter.DfvmLiftException("delegate threw at " + describeInsn(emitContext, instruction, count) + ": " + AideLogger.getThrowableDetail(ex), ex);
        }

        if (textAlt == null) {
            textAlt = "";
        }

        textAlt = textAlt.replace("(*env)->PushLocalFrame(env, NULL)", "/* elided */ JNI_OK");
        textAlt = textAlt.replace("(*env)->PopLocalFrame(env, NULL);", "/* elided */;");
        StringBuilder out = new StringBuilder(textAlt.length() + 1024);
        String text = "svmb_bridge_" + emitContext.indexOrCountQuaternary + "_" + intSize;
        emitContext.entriesInternal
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
        out.append("    if (sp != ").append(countArg).append(") { *vm_state = VM_STATE_EXCEPTION; return; }\n");
        out.append("    do {\n");
        out.append(textAlt);
        out.append("    } while (0);\n");
        out.append("    if ((*env)->ExceptionCheck(env)) { *vm_state = VM_STATE_EXCEPTION; return; }\n");
        out.append("    if (sp != ").append(count2).append(") { *vm_state = VM_STATE_EXCEPTION; return; }\n");
        out.append("    *sp_ptr = sp;\n");
        out.append("}\n\n");
        emitContext.entriesActive.add(out.toString());
    }

    private void emitMethodRefBody(DataFlowVmEmitter.EmitContext emitContext, StringBuilder builder, int count) {
        if (!emitContext.entriesExtended.isEmpty()) {
            for (int idx = 0; idx < emitContext.entriesExtended.size(); idx++) {
                DataFlowVmEmitter.MethodCallRef methodCallRef = emitContext.entriesExtended.get(idx);
                this.emitDecCstrCall(builder, "svmb_mr_", count, idx, "owner", methodCallRef.owner);
                this.emitDecCstrCall(builder, "svmb_mr_", count, idx, "name", methodCallRef.name);
                this.emitDecCstrCall(builder, "svmb_mr_", count, idx, "desc", methodCallRef.desc);
            }
        }

        builder.append("static vmp_method_ref svmb_method_refs_").append(count).append("[] = {");
        if (emitContext.entriesExtended.isEmpty()) {
            builder.append(" { NULL, NULL, NULL, 0, NULL, NULL } ");
        } else {
            for (int idxAlt = 0; idxAlt < emitContext.entriesExtended.size(); idxAlt++) {
                DataFlowVmEmitter.MethodCallRef methodCallRefAlt = emitContext.entriesExtended.get(idxAlt);
                if (idxAlt % 4 == 0) {
                    builder.append("\n    ");
                }

                builder.append("{ svmb_mr_")
                        .append(count)
                        .append("_")
                        .append(idxAlt)
                        .append("_owner, svmb_mr_")
                        .append(count)
                        .append("_")
                        .append(idxAlt)
                        .append("_name, svmb_mr_")
                        .append(count)
                        .append("_")
                        .append(idxAlt)
                        .append("_desc, ")
                        .append(methodCallRefAlt.opcode)
                        .append(", NULL, NULL }");
                if (idxAlt < emitContext.entriesExtended.size() - 1) {
                    builder.append(", ");
                }
            }

            builder.append("\n");
        }

        builder.append("};\n");
        builder.append("static const int svmb_method_refs_").append(count).append("_count = ").append(emitContext.entriesExtended.size()).append(";\n");
        builder.append("static int svmb_method_refs_").append(count).append("_decoded = 0;\n");
        if (!emitContext.entriesExtended.isEmpty()) {
            builder.append("static void svmb_wipe_method_refs_").append(count).append("(void) {\n");

            for (int idxNext = 0; idxNext < emitContext.entriesExtended.size(); idxNext++) {
                this.emitWipeCall(builder, "svmb_mr_", count, idxNext, "owner");
                this.emitWipeCall(builder, "svmb_mr_", count, idxNext, "name");
                this.emitWipeCall(builder, "svmb_mr_", count, idxNext, "desc");
            }

            builder.append("}\n");
            builder.append("static void svmb_wipe_method_ref_owners_").append(count).append("(void) {\n");

            for (int idxCur = 0; idxCur < emitContext.entriesExtended.size(); idxCur++) {
                this.emitWipeCall(builder, "svmb_mr_", count, idxCur, "owner");
            }

            builder.append("}\n");
        }

        builder.append("static int svmb_init_method_refs_").append(count).append("(JNIEnv *env) {\n");
        if (!emitContext.entriesExtended.isEmpty()) {
            builder.append("    if (!svmb_method_refs_").append(count).append("_decoded) {\n");

            for (int idxPrev = 0; idxPrev < emitContext.entriesExtended.size(); idxPrev++) {
                this.emitDecCstrCtxCall(builder, "svmb_mr_", count, idxPrev, "owner");
                this.emitDecCstrCtxCall(builder, "svmb_mr_", count, idxPrev, "name");
                this.emitDecCstrCtxCall(builder, "svmb_mr_", count, idxPrev, "desc");
            }

            builder.append("        svmb_method_refs_").append(count).append("_decoded = 1;\n");
            builder.append("    }\n");
        }

        builder.append("    for (int i = 0; i < svmb_method_refs_").append(count).append("_count; i++) {\n");
        builder.append("        if (svmb_method_refs_").append(count).append("[i].mid != NULL) continue;\n");
        builder.append("        jclass local_cls = (*env)->FindClass(env, svmb_method_refs_").append(count).append("[i].owner);\n");
        builder.append("        if (local_cls == NULL) {");
        if (!emitContext.entriesExtended.isEmpty()) {
            builder.append(" svmb_wipe_method_refs_").append(count).append("(); svmb_method_refs_").append(count).append("_decoded = 0;");
        }

        builder.append(" return VM_STATE_EXCEPTION; }\n");
        builder.append("        svmb_method_refs_").append(count).append("[i].cls = (jclass)(*env)->NewGlobalRef(env, local_cls);\n");
        builder.append("        (*env)->DeleteLocalRef(env, local_cls);\n");
        builder.append("        if (svmb_method_refs_").append(count).append("[i].cls == NULL) {");
        if (!emitContext.entriesExtended.isEmpty()) {
            builder.append(" svmb_wipe_method_refs_").append(count).append("(); svmb_method_refs_").append(count).append("_decoded = 0;");
        }

        builder.append(" return VM_STATE_EXCEPTION; }\n");
        builder.append("        if (svmb_method_refs_").append(count).append("[i].opcode == ").append(184).append(") {\n");
        builder.append("            svmb_method_refs_")
                .append(count)
                .append("[i].mid = (*env)->GetStaticMethodID(env, svmb_method_refs_")
                .append(count)
                .append("[i].cls, svmb_method_refs_")
                .append(count)
                .append("[i].name, svmb_method_refs_")
                .append(count)
                .append("[i].desc);\n");
        builder.append("        } else {\n");
        builder.append("            svmb_method_refs_")
                .append(count)
                .append("[i].mid = (*env)->GetMethodID(env, svmb_method_refs_")
                .append(count)
                .append("[i].cls, svmb_method_refs_")
                .append(count)
                .append("[i].name, svmb_method_refs_")
                .append(count)
                .append("[i].desc);\n");
        builder.append("        }\n");
        builder.append("        if (svmb_method_refs_").append(count).append("[i].mid == NULL) {");
        if (!emitContext.entriesExtended.isEmpty()) {
            builder.append(" svmb_wipe_method_refs_").append(count).append("(); svmb_method_refs_").append(count).append("_decoded = 0;");
        }

        builder.append(" return VM_STATE_EXCEPTION; }\n");
        builder.append("    }\n");
        if (!emitContext.entriesExtended.isEmpty()) {
            builder.append("    svmb_wipe_method_ref_owners_").append(count).append("();\n");
        }

        builder.append("    return VM_STATE_OK;\n");
        builder.append("}\n\n");
    }

    private void emitConstantPoolRef(DataFlowVmEmitter.EmitContext emitContext, int count, int countArg, int count2) {
        writeOutput(emitContext, count);
        emitContext.bytecodeBuffer.write(DfvmOpcodes.computeIntResult(countArg, count2));
    }

    private void emitLongConst(DataFlowVmEmitter.EmitContext emitContext, long value) {
        this.emitConstantPoolRef(emitContext, 2, 3, 0);
        writeOutput(emitContext, value);
        this.recordSkipSpan(emitContext, lookupByIndex(3));
    }

    private void emitFloatConstant(DataFlowVmEmitter.EmitContext emitContext, float ratio) {
        this.emitConstantPoolRef(emitContext, 3, 2, 0);
        writeIntBigEndian(emitContext, Float.floatToRawIntBits(ratio));
        this.recordSkipSpan(emitContext, lookupByIndex(2));
    }

    /**
     * True when the ASM sort is one of the primitive/void kinds 1-10.
     */
    private boolean isPrimitiveOrReferenceDescriptor(String text) {
        int intSort = Type.getType(text).getSort();
        return intSort >= 1 && intSort <= 10;
    }

    private void emitConstPoolIndex(DataFlowVmEmitter.EmitContext emitContext, int count, int countArg) {
        this.emitConstantPoolRef(emitContext, count, 0, 0);
        writeOutputAlt(emitContext, countArg);
        this.recordSkipSpan(emitContext, lookupByIndex(0));
    }

    private void emitEntryGuard(StringBuilder builder, int count, byte[] data, String text, int countAlt, int count2, int count3, int count4, int count5) {
        long seed = this.computeLongResult(count) ^ -6358698469428066715L ^ (long) countAlt << 32 ^ (long) count3 << 17 ^ (long) count4 << 41 ^ (long) count5 << 7;
        long seedAlt = emitXteaByteLoop(data, seed, count2, count3, count4, count5);
        builder.append("static __attribute__((noinline, used)) int svmb_entry_guard_")
                .append(count)
                .append(
                        "(const uint8_t *bc, uint32_t bc_len, vmp_bridge_fn *bridges, int bridge_count, int static_field_count, int instance_field_count, int method_ref_count, uint32_t probe_bias) {\n"
                );
        builder.append("    uint64_t s = 0x").append(String.format("%016X", seed)).append("ULL;\n");
        builder.append("    s ^= ((uint64_t)probe_bias * 0xD6E8FEB86659FD93ULL);\n");
        builder.append("    if (bc_len != ").append(countAlt).append("u || bc == NULL || bridges == NULL) return 1;\n");
        builder.append("    if (static_field_count != ")
                .append(count3)
                .append(" || instance_field_count != ")
                .append(count4)
                .append(" || method_ref_count != ")
                .append(count5)
                .append(") return 1;\n");
        builder.append("    const uint8_t *guard_src = ").append(text == null ? "bc" : text).append(";\n");
        builder.append("    if (guard_src == NULL) return 1;\n");
        builder.append("    uint32_t sample_len = ").append(data.length).append("u;\n");
        builder.append("    if (sample_len == 0u) return 1;\n");
        builder.append("    for (uint32_t i = 0; i < sample_len; i++) {\n");
        builder.append("        uint64_t b = (uint64_t)(uint8_t)(guard_src[i] ^ (uint8_t)(i * 0x5Bu));\n");
        builder.append("        s ^= b << ((i & 7u) * 8u);\n");
        builder.append("        s *= 0x100000001B3ULL; s ^= (s >> 29) ^ (s << 17);\n");
        builder.append("    }\n");
        builder.append("    for (int i = 0; i < bridge_count; i++) {\n");
        builder.append("        if (bridges[i] == NULL) return 1;\n");
        builder.append("        s ^= ((uint64_t)(uint32_t)i * 0xD6E8FEB86659FD93ULL) ^ 0xA24BAED4963EE407ULL;\n");
        builder.append("        s = (s << 13) | (s >> 51);\n");
        builder.append("    }\n");
        builder.append("    s ^= ((uint64_t)(uint32_t)static_field_count << 32) ^ ((uint64_t)(uint32_t)instance_field_count << 16) ^ (uint32_t)method_ref_count;\n");
        builder.append("    s = (s << 11) | (s >> 53);\n");
        builder.append("    return s != 0x").append(String.format("%016X", seedAlt)).append("ULL;\n");
        builder.append("}\n\n");
    }

    private void emitStaticFieldWipe(StringBuilder builder, int count, int countAlt, String text) {
        this.emitWipeCall(builder, "svmb_sf_", count, countAlt, text);
    }

    public int getInstructionCounter() {
        return this.counter.get();
    }

    private long computeLongResult(int count) {
        return mixValueAndCount(this.seedValue, count);
    }

    private boolean isShortString(DataFlowVmEmitter.EmitContext emitContext, String text) {
        byte[] utfBytes = text.getBytes(StandardCharsets.UTF_8);
        if (utfBytes.length > 240) {
            return false;
        }

        int intSize = emitContext.bytecodeBuffer.size();
        int len = hashTextRollingVariant(text, emitContext.indexOrCountQuaternary ^ emitContext.bytecodeBuffer.size() ^ 5330002);
        this.emitConstantPoolRef(emitContext, 142, 0, 0);
        writeOutputAlt(emitContext, utfBytes.length);
        this.recordSkipSpan(emitContext, lookupByIndex(0));
        writeOutputAlt(emitContext, len);
        this.recordSkipSpan(emitContext, lookupByIndex(0));

        for (int idx = 0; idx < utfBytes.length; idx++) {
            int lenAlt = xorByteWithSalt(len, idx, emitContext.indexOrCountQuaternary, intSize, utfBytes.length);
            writeOutputAlt(emitContext, utfBytes[idx] & 255 ^ lenAlt);
        }

        return true;
    }

    private static final class SwitchDispatchEntry {
        LabelNode[] labelNode;
        int indexOrCountSecondary;
        int indexOrCountTertiary;
        LabelNode labelNodeSecondary;
        int[] indexTable;
        int indexOrCount;
        int indexOrCountQuaternary;
        boolean flag;
        LabelNode[] labelNodeTertiary;
    }

    private static final class EmitContext {
        final List<String> entriesBackup;
        final ByteArrayOutputStream bytecodeBuffer = new ByteArrayOutputStream(2048);
        final Map<LabelNode, Integer> labelNode;
        final List<String> entriesTertiary;
        final List<Integer> entriesSecondary = new ArrayList<>();
        final List<String> entriesInternal;
        final List<DataFlowVmEmitter.PatchSpan> entriesAuxiliary;
        final List<DataFlowVmEmitter.SwitchDispatchEntry> entries;
        final List<DataFlowVmEmitter.JumpPatchTarget> entriesCached;
        final List<Integer> entriesQuaternary;
        final List<DataFlowVmEmitter.MethodCallRef> entriesExtended;
        final List<String> entriesActive;
        NativeVmCommonUtils stateValue;
        NativeCompilationSession session;
        ClassMetadataEntry classEntry;
        int indexOrCountQuaternary;
        MethodAccessFlags methodEntry;
        int indexOrCount;
        String nameOrTag;
        Frame<BasicValue>[] frames;
        OpcodePermutationTable stateValueSecondary;
        int indexOrCountSecondary;
        int indexOrCountTertiary;

        private EmitContext() {
            this.labelNode = new IdentityHashMap<>();
            this.entriesCached = new ArrayList<>();
            this.entries = new ArrayList<>();
            this.entriesActive = new ArrayList<>();
            this.entriesInternal = new ArrayList<>();
            this.entriesQuaternary = new ArrayList<>();
            this.entriesBackup = new ArrayList<>();
            this.entriesTertiary = new ArrayList<>();
            this.entriesExtended = new ArrayList<>();
            this.entriesAuxiliary = new ArrayList<>();
        }
    }

    private record PatchSpan(int offset, int width) {
    }

    private record JumpPatchTarget(LabelNode targetLabel, int patchOffset) {


        public int patchOffset() {
            return this.patchOffset;
        }

        public LabelNode targetLabel() {
            return this.targetLabel;
        }

        /* Recovered signature: body stripped from the protected build. */
        /* Recovered signature: body stripped from the protected build. */
        /* Recovered signature: body stripped from the protected build. */
    }

    private record MethodCallRef(String owner, String name, String desc, int opcode) {


        public String desc() {
            return this.desc;
        }

        public String owner() {
            return this.owner;
        }

        public String name() {
            return this.name;
        }

        public int opcode() {
            return this.opcode;
        }

        /* Recovered signature: body stripped from the protected build. */
        /* Recovered signature: body stripped from the protected build. */
        /* Recovered signature: body stripped from the protected build. */
    }

    private static final class DfvmLiftException extends RuntimeException {
        DfvmLiftException(String text) {
            super(text);
        }

        DfvmLiftException(String text, Throwable ex) {
            super(text, ex);
        }
    }

}
