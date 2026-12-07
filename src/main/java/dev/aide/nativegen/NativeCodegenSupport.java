package dev.aide.nativegen;

import dev.aide.Main;
import dev.aide.ObfuscatorConfig;
import dev.aide.antirev.AntiDebugThresholdTable;
import dev.aide.model.ClassMetadataEntry;
import dev.aide.model.MethodAccessFlags;
import dev.aide.model.ObfuscationMemberRegistry;
import dev.aide.pass.bytecode.MemberRenamerPass;
import dev.aide.util.AideLogger;
import dev.aide.vm.*;
import org.jetbrains.annotations.NotNull;
import org.objectweb.asm.Label;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.*;
import org.objectweb.asm.tree.analysis.*;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;
import java.util.Map.Entry;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

public class NativeCodegenSupport {
    private static final int STACKVMB_RESCUE_METHOD_CAP = 96;
    private static final int VFLAGS_LIGHTWEIGHT_INSN_CAP = 240;
    private static final int VFLAGS_BRIDGE_INSN_CAP = 80;
    private static final int STACKVMB_GLOBAL_METHOD_CAP = 192;
    private static final AtomicInteger METHOD_COUNTER = new AtomicInteger(0);
    private static final int CRACKME_HOTSPOT_THRESHOLD = 12;
    private static final int VFLAGS_GLOBAL_METHOD_CAP = 48;
    private static final ConcurrentHashMap<String, Frame<BasicValue>[]> FRAME_CACHE = new ConcurrentHashMap<>();
    private static final int MAX_CACHE_SIZE = 10000;
    private static final int STACKVMB_LIGHTWEIGHT_INSN_CAP = 900;
    private static final int STACKVMB_BRIDGE_INSN_CAP = 420;
    private final AtomicInteger vmAttemptBudget;
    private final DataFlowVmEmitter dataFlowVmEmitter;
    private final ObfuscatorConfig config;
    private final AtomicInteger inlineProbeBudget;
    private final NativeCodegenSupport.VmTierCounters tierCounters;
    private final VFlagsVmEmitter vflagsVmEmitter;
    private final AntiDebugThresholdTable antiDebugThresholdTable;
    private final NativeMethodRegistry methodRegistry;
    private final NativeVmCommonUtils commonUtils;
    private final AtomicInteger activeDepth;
    private final RegisterVmEmitter registerVmEmitter;
    private final AtomicInteger fallbackCount;
    private final NativeSourceShardManager shardManager;
    private final StackVmEmitter stackVmEmitter;
    private final NativeCompilationSession session;
    private final Set<String> generatedMethodKeys;
    private final DataFlowGraphEmitter dfgEmitter;
    private final Set<String> emittedMethodKeys;
    private boolean preferRegisterVm = true;
    private boolean vmFallbackEnabled;
    private boolean vmFallbackPermitted;

    public NativeCodegenSupport(NativeCompilationSession nativeCompilationSession, ObfuscatorConfig configAlt, NativeSourceShardManager nativeSourceShardManager, NativeMethodRegistry nativeMethodRegistry, StackVmEmitter stackVmEmitterAlt, DataFlowVmEmitter dataFlowVmEmitterAlt, RegisterVmEmitter registerVmEmitterAlt, DataFlowGraphEmitter dataFlowGraphEmitter, VFlagsVmEmitter vFlagsVmEmitter) {
        this(nativeCompilationSession, configAlt, nativeSourceShardManager, nativeMethodRegistry, stackVmEmitterAlt, dataFlowVmEmitterAlt, registerVmEmitterAlt, dataFlowGraphEmitter, vFlagsVmEmitter, new NativeCodegenSupport.VmTierCounters(), new AntiDebugThresholdTable(configAlt));
    }

    NativeCodegenSupport(NativeCompilationSession nativeCompilationSession, ObfuscatorConfig configAlt, NativeSourceShardManager nativeSourceShardManager, NativeMethodRegistry nativeMethodRegistry, StackVmEmitter stackVmEmitterAlt, DataFlowVmEmitter dataFlowVmEmitterAlt, RegisterVmEmitter registerVmEmitterAlt, DataFlowGraphEmitter dataFlowGraphEmitter, VFlagsVmEmitter vFlagsVmEmitter, NativeCodegenSupport.VmTierCounters vmTierCounters, AntiDebugThresholdTable antiDebugThresholdTableAlt) {
        this.session = nativeCompilationSession;
        this.config = configAlt;
        this.shardManager = nativeSourceShardManager;
        this.methodRegistry = nativeMethodRegistry;
        this.stackVmEmitter = stackVmEmitterAlt;
        this.dataFlowVmEmitter = dataFlowVmEmitterAlt;
        this.registerVmEmitter = registerVmEmitterAlt;
        this.dfgEmitter = dataFlowGraphEmitter;
        this.vflagsVmEmitter = vFlagsVmEmitter;
        this.tierCounters = vmTierCounters == null ? new NativeCodegenSupport.VmTierCounters() : vmTierCounters;
        this.generatedMethodKeys = this.tierCounters.trackedKeys;
        this.emittedMethodKeys = this.tierCounters.trackedKeysSecondary;
        this.fallbackCount = this.tierCounters.counterAuxiliary;
        this.inlineProbeBudget = this.tierCounters.counterBackup;
        this.vmAttemptBudget = this.tierCounters.counterSecondary;
        this.activeDepth = this.tierCounters.counter;
        this.antiDebugThresholdTable = antiDebugThresholdTableAlt == null ? new AntiDebugThresholdTable(configAlt) : antiDebugThresholdTableAlt;
        this.commonUtils = new NativeVmCommonUtils(nativeCompilationSession, configAlt, this, this.tierCounters.counterQuaternary, this.tierCounters.counterTertiary);
    }

    private static String lookupOrDefault(String text, int count) {
        return NativeStringObfuscator.formatOutputText(text, count);
    }

    private static String computeMemberSha256Hex(String text, String textAlt, String text2, String text3) {
        String textNext = textAlt + Main.runtimeMemberNames[4] + text2 + text3;

        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] utfBytes = md.digest(textNext.getBytes(StandardCharsets.UTF_8));
            StringBuilder out = new StringBuilder(text.length() + 66);
            out.append(text).append('_');

            for (int idx = 0; idx < 16; idx++) {
                int count = utfBytes[idx] & 255;
                if (count < 16) {
                    out.append('0');
                }

                out.append(Integer.toHexString(count));
            }

            return out.toString();
        } catch (NoSuchAlgorithmException algoEx) {
            throw new IllegalStateException("SHA-256 is not available", algoEx);
        }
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

    private static int hashTwoStringsSeeded(String text, String textAlt, int count) {
        int countAlt = -2128831035 ^ count;
        countAlt = readBytes(countAlt, text);
        countAlt = readBytes(countAlt, textAlt);
        countAlt ^= countAlt >>> 15;
        countAlt *= 2146121005;
        countAlt ^= countAlt >>> 16;
        countAlt *= -2073254261;
        countAlt ^= countAlt >>> 16;
        return countAlt == 0 ? -1515863087 : countAlt;
    }

    @NotNull
    private static StringBuilder renderTypeDescriptor(Type type) {
        StringBuilder out = new StringBuilder(512);
        out.append("    if ((*env)->ExceptionCheck(env)) {\n");
        out.append("        jthrowable ex = (*env)->ExceptionOccurred(env);\n");
        out.append("        if (ex == NULL) {\n");
        out.append("            (*env)->PopLocalFrame(env, NULL);\n");
        out.append("            ").append(formatOutputText(type)).append("\n");
        out.append("        }\n");
        out.append("        (*env)->ExceptionClear(env);\n");
        out.append("        (*env)->Throw(env, ex);\n");
        out.append("        (*env)->DeleteLocalRef(env, ex);\n");
        out.append("        (*env)->PopLocalFrame(env, NULL);\n");
        out.append("            ").append(formatOutputText(type)).append("\n");
        out.append("    }\n");
        return out;
    }

    private static boolean isTooLarge(String text) {
        if (text == null) {
            return false;
        }

        String textAlt = text.toLowerCase(Locale.ROOT);
        return textAlt.contains("bytecode size")
                || textAlt.contains("u16 addressable")
                || textAlt.contains("branch target overflow")
                || textAlt.contains("switch default target overflow")
                || textAlt.contains("tableswitch target")
                || textAlt.contains("lookupswitch target")
                || textAlt.contains("switch table offset overflow")
                || textAlt.startsWith("locals ") && textAlt.contains(" > max ");
    }

    private static int analyzeFrameAndMore(String text4) {
        if (text4 != null && text4.length() >= 4) {
            String text = text4.toLowerCase();
            byte byteCount = 0;
            if (containsAnyName(text, "flag{", "ctf{", "key{", "license", "serial", "token", "secret", "password", "crackme")) {
                byteCount += 12;
            }

            if (text4.length() >= 12) {
                byteCount += 2;
            }

            if (text4.length() >= 24) {
                byteCount += 2;
            }

            if (scanCharactersWithBudget(text4)) {
                byteCount += 4;
            }

            if (buildCharFrequency(text4) >= 3.4) {
                byteCount += 4;
            }

            return byteCount;
        } else {
            return 0;
        }
    }

    public static String escapeJavaStringLiteral(String text) {
        return text == null ? "" : text.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t");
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

    public static String cTypeForVoid(Type type) {
        return switch (type.getSort()) {
            case 0 -> "Void";
            case 1 -> "Boolean";
            case 2 -> "Char";
            case 3 -> "Byte";
            case 4 -> "Short";
            case 5 -> "Int";
            case 6 -> "Float";
            case 7 -> "Long";
            case 8 -> "Double";
            default -> "Object";
        };
    }

    private static void deriveIndexFromHash(StringBuilder builder, String text, String textAlt, int count, String text2) {
        int countAlt = computeMixedHashInt(textAlt, count);
        int countNext = hashTwoStringsSeeded(text, textAlt, count);
        int countCur = countAlt ^ countNext;
        long seed = (long) countCur << 32 ^ Integer.toUnsignedLong(countNext) ^ count ^ -4132994306676758123L;
        int countPrev = (int) (seed >>> 8 & 7L);
        int countExtra = (int) ((seed >>> 1) % 27L + 5L);
        int countWork = (int) ((seed >>> 7) % 25L + 7L);
        int countTemp = (int) ((seed >>> 13) % 29L + 3L);
        int countSub = (int) (seed >>> 19 & 255L | 1L);
        builder.append(text2).append("static const uint8_t ").append(text).append("_enc[] = ").append(formatOutputText(textAlt, countCur, countExtra, countWork, countTemp, countSub)).append(";\n");
        builder.append(text2).append("char *").append(text).append(" = (char*)malloc(sizeof(").append(text).append("_enc));\n");
        builder.append(text2).append("if (").append(text).append(" == NULL) return;\n");
        builder.append(text2).append("{\n");
        builder.append(text2)
                .append("    uint32_t _s = ")
                .append(Integer.toUnsignedString(countAlt))
                .append("u ^ ")
                .append(Integer.toUnsignedString(countNext))
                .append("u;\n");
        builder.append(text2).append("    _s ^= 0xA5A5C3D2u ^ ((uint32_t)sizeof(").append(text).append("_enc) * 0x9E3779B1u);\n");
        switch (countPrev) {
            case 0:
            case 1:
                builder.append(text2).append("    for (unsigned _i = 0; _i < sizeof(").append(text).append("_enc); _i++) {\n");
                builder.append(text2)
                        .append("        _s ^= _s << ")
                        .append(countExtra)
                        .append("; _s ^= _s >> ")
                        .append(countWork)
                        .append("; _s ^= _s << ")
                        .append(countTemp)
                        .append(";\n");
                builder.append(text2)
                        .append("        ")
                        .append(text)
                        .append("[_i] = (char)(")
                        .append(text)
                        .append("_enc[_i] ^ (uint8_t)(_s + _i * 0x")
                        .append(String.format("%02X", countSub))
                        .append("u + (_s >> 16)));\n");
                builder.append(text2).append("    }\n");
                break;
            case 2:
            case 3:
                long seedAlt = seed * 5871781006564002453L >>> 32;
                builder.append(text2).append("    uint32_t _k2 = 0x").append(String.format("%08X", (int) seedAlt)).append("u;\n");
                builder.append(text2).append("    uint32_t *_states = (uint32_t*)malloc(sizeof(uint32_t) * sizeof(").append(text).append("_enc));\n");
                builder.append(text2).append("    if (_states == NULL) { free(").append(text).append("); return; }\n");
                builder.append(text2).append("    for (unsigned _i = 0; _i < sizeof(").append(text).append("_enc); _i++) {\n");
                builder.append(text2)
                        .append("        _s ^= _s << ")
                        .append(countExtra)
                        .append("; _s ^= _s >> ")
                        .append(countWork)
                        .append("; _s ^= _s << ")
                        .append(countTemp)
                        .append(";\n");
                builder.append(text2).append("        _states[_i] = _s;\n");
                builder.append(text2).append("    }\n");
                builder.append(text2).append("    for (int _i = (int)sizeof(").append(text).append("_enc) - 1; _i >= 0; _i--) {\n");
                builder.append(text2)
                        .append("        uint8_t _m = (uint8_t)(_states[_i] + (unsigned)_i * 0x")
                        .append(String.format("%02X", countSub))
                        .append("u + (_states[_i] >> 16));\n");
                builder.append(text2).append("        ").append(text).append("[_i] = (char)(").append(text).append("_enc[_i] ^ _m);\n");
                builder.append(text2).append("        _k2 = (_k2 >> 3) | (_k2 << 29);\n");
                builder.append(text2).append("    }\n");
                builder.append(text2).append("    aide_wipe(_states, sizeof(uint32_t) * sizeof(").append(text).append("_enc));\n");
                builder.append(text2).append("    free(_states);\n");
                break;
            case 4:
            case 5:
                long seedNext = (seed ^ 7809847782465536322L) & 4294967295L;
                builder.append(text2).append("    uint32_t _r = 0x").append(String.format("%08X", (int) seedNext)).append("u;\n");
                builder.append(text2).append("    for (unsigned _i = 0; _i < sizeof(").append(text).append("_enc); _i++) {\n");
                builder.append(text2)
                        .append("        _s ^= _s << ")
                        .append(countExtra)
                        .append("; _s ^= _s >> ")
                        .append(countWork)
                        .append("; _s ^= _s << ")
                        .append(countTemp)
                        .append(";\n");
                builder.append(text2).append("        uint8_t _m = (uint8_t)(_s + _i * 0x").append(String.format("%02X", countSub)).append("u + (_s >> 16));\n");
                builder.append(text2).append("        uint8_t _b = ").append(text).append("_enc[_i] ^ _m;\n");
                builder.append(text2).append("        _b ^= (uint8_t)(_r >> ((_i & 3u) * 8u));\n");
                builder.append(text2).append("        _b ^= (uint8_t)(_r >> ((_i & 3u) * 8u));\n");
                builder.append(text2).append("        ").append(text).append("[_i] = (char)_b;\n");
                builder.append(text2).append("        _r = (_r * 0x01000193u) ^ (uint32_t)_b;\n");
                builder.append(text2).append("    }\n");
                break;
            default:
                long seedCur = seed ^ -4658895280553007687L;
                builder.append(text2).append("    uint64_t _mix = 0x").append(String.format("%016X", seedCur)).append("ULL;\n");
                builder.append(text2).append("    for (unsigned _i = 0; _i < sizeof(").append(text).append("_enc); _i++) {\n");
                builder.append(text2)
                        .append("        _s ^= _s << ")
                        .append(countExtra)
                        .append("; _s ^= _s >> ")
                        .append(countWork)
                        .append("; _s ^= _s << ")
                        .append(countTemp)
                        .append(";\n");
                builder.append(text2).append("        uint8_t _m = (uint8_t)(_s + _i * 0x").append(String.format("%02X", countSub)).append("u + (_s >> 16));\n");
                builder.append(text2).append("        _mix ^= _mix >> 17; _mix *= 0xBF58476D1CE4E5B9ULL; _mix ^= _mix >> 31;\n");
                builder.append(text2).append("        ").append(text).append("[_i] = (char)(").append(text).append("_enc[_i] ^ _m);\n");
                builder.append(text2).append("    }\n");
        }

        builder.append(text2).append("}\n");
    }

    private static String formatOutputText(String text, int count, int countAlt, int count2, int count3, int count4) {
        byte[] utfBytes = (text == null ? "" : text).getBytes(StandardCharsets.UTF_8);
        StringBuilder out = new StringBuilder("{");
        int len = count ^ -1515863086 ^ (utfBytes.length + 1) * -1640531535;

        for (int idx = 0; idx <= utfBytes.length; idx++) {
            int countNext = len ^ len << countAlt;
            int countCur = countNext ^ countNext >>> count2;
            len = countCur ^ countCur << count3;
            int lenAlt = idx == utfBytes.length ? 0 : utfBytes[idx] & 0xFF;
            int countPrev = len + idx * count4 + (len >>> 16) & 0xFF;
            int countExtra = lenAlt ^ countPrev;
            if (idx > 0) {
                out.append(", ");
            }

            out.append(String.format("0x%02X", countExtra & 0xFF));
        }

        out.append("}");
        return out.toString();
    }

    public static String descriptorLetterForSort(Type type) {
        return switch (type.getSort()) {
            case 1, 2, 3, 4, 5 -> "i";
            case 6 -> "f";
            case 7 -> "j";
            case 8 -> "d";
            default -> "l";
        };
    }

    private static boolean containsAnyName(String text4, String... strings) {
        for (String text : strings) {
            if (text4.contains(text)) {
                return true;
            }
        }

        return false;
    }

    private static boolean scanCharactersWithBudget(String text) {
        int intCount = 0;
        int count = 0;

        for (int idx = 0; idx < text.length(); idx++) {
            char ch = text.charAt(idx);
            if (ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f' || ch >= 'A' && ch <= 'F') {
                intCount++;
            }

            if (ch >= '0' && ch <= '9'
                    || ch >= 'a' && ch <= 'z'
                    || ch >= 'A' && ch <= 'Z'
                    || ch == '+'
                    || ch == '/'
                    || ch == '='
                    || ch == '_'
                    || ch == '-') {
                count++;
            }
        }

        return text.length() >= 16 && (intCount == text.length() || count == text.length());
    }

    private static String isBooleanWrapper(Type type) {
        return switch (type.getSort()) {
            case 1 -> "java/lang/Boolean";
            case 2 -> "java/lang/Character";
            case 3 -> "java/lang/Byte";
            case 4 -> "java/lang/Short";
            case 5 -> "java/lang/Integer";
            case 6 -> "java/lang/Float";
            case 7 -> "java/lang/Long";
            case 8 -> "java/lang/Double";
            default -> throw new IllegalArgumentException("Not a primitive: " + type);
        };
    }

    public static String descriptorNameFor(LabelNode text4) {
        return "L" + Integer.toHexString(text4.hashCode());
    }

    public static String castToPrimitive(Type type, String text) {
        return switch (type.getSort()) {
            case 1 -> "((" + text + ") != 0 ? JNI_TRUE : JNI_FALSE)";
            case 2 -> "(jchar)(" + text + ")";
            case 3 -> "(jbyte)(" + text + ")";
            case 4 -> "(jshort)(" + text + ")";
            case 5 -> "(jint)(" + text + ")";
            case 6 -> "(jfloat)(" + text + ")";
            case 7 -> "(jlong)(" + text + ")";
            case 8 -> "(jdouble)(" + text + ")";
            default -> "(jobject)(" + text + ")";
        };
    }

    private static int locateOperandIndex(boolean text4, Type[] types) {
        int count = text4 ? 0 : 1;
        if (types != null) {
            for (Type type : types) {
                count += type.getSize();
            }
        }

        return count;
    }

    private static double buildCharFrequency(String text) {
        int[] text3 = new int[128];
        int intCount = 0;

        for (int text6 = 0; text6 < text.length(); text6++) {
            char outputArg = text.charAt(text6);
            if (outputArg < text3.length) {
                text3[outputArg]++;
                intCount++;
            }
        }

        if (intCount == 0) {
            return 0.0;
        }

        double dVal = 0.0;

        for (int count : text3) {
            if (count != 0) {
                double dValAlt = (double) count / intCount;
                dVal -= dValAlt * (Math.log(dValAlt) / Math.log(2.0));
            }
        }

        return dVal;
    }

    public static boolean isPrimitiveOrReferenceDescriptor(BasicValue text4) {
        if (text4 == null) {
            return false;
        }

        Type type = text4.getType();
        return type != null && (type.getSort() == 10 || type.getSort() == 9);
    }

    private static Frame<BasicValue>[] resolveBasicValue(String text4, String text3, MethodNode text5) throws AnalyzerException {
        Frame[] text6 = null;
        if (FRAME_CACHE.size() < 10000) {
            text6 = FRAME_CACHE.get(text4);
        }

        if (text6 != null) {
            return text6;
        }

        Analyzer outputArg = new Analyzer<>(new BasicInterpreter());
        Frame[] frameArray = outputArg.analyze(text3, text5);
        if (FRAME_CACHE.size() < 10000) {
            Frame[] frameArrayAlt = FRAME_CACHE.putIfAbsent(text4, frameArray);
            if (frameArrayAlt != null) {
                return frameArrayAlt;
            }
        }

        return frameArray;
    }

    public static int countWideStackSlots(Frame<BasicValue> text4) {
        int intCount = 0;

        for (int text5 = 0; text5 < text4.getStackSize(); text5++) {
            intCount++;
            if (((BasicValue) text4.getStack(text5)).getSize() == 2 && text5 + 1 < text4.getStackSize()) {
                BasicValue text6 = (BasicValue) text4.getStack(text5 + 1);
                if (text6 != null && text6.equals(BasicValue.UNINITIALIZED_VALUE)) {
                    text5++;
                }
            }
        }

        return intCount;
    }

    private static void appendFormattedSection(StringBuilder builder, String text, String textAlt) {
        builder.append(textAlt)
                .append("if (")
                .append(text)
                .append(" != NULL) { aide_wipe(")
                .append(text)
                .append(", sizeof(")
                .append(text)
                .append("_enc)); free(")
                .append(text)
                .append("); ")
                .append(text)
                .append(" = NULL; }\n");
    }

    public static String voidTypeName(Type type) {
        return switch (type.getSort()) {
            case 0 -> "void";
            case 1 -> "jboolean";
            case 2 -> "jchar";
            case 3 -> "jbyte";
            case 4 -> "jshort";
            case 5 -> "jint";
            case 6 -> "jfloat";
            case 7 -> "jlong";
            case 8 -> "jdouble";
            default -> "jobject";
        };
    }

    private static String formatOutputText(Type type) {
        if (type.getSort() == 0) {
            return "return;";
        } else if (type.getSort() == 10 || type.getSort() == 9) {
            return "return NULL;";
        } else if (type.getSort() == 6) {
            return "return 0.0f;";
        } else if (type.getSort() == 8) {
            return "return 0.0;";
        } else {
            return type.getSort() == 7 ? "return 0LL;" : "return 0;";
        }
    }

    private String joinWithSeparator(String text, String textAlt, String text2) {
        return text + Main.runtimeMemberNames[4] + textAlt + text2;
    }

    private AbstractInsnNode nextRealInstruction(AbstractInsnNode instruction) {
        for (AbstractInsnNode idx = instruction.getNext(); idx != null; idx = idx.getNext()) {
            if (idx.getOpcode() >= 0) {
                return idx;
            }
        }

        return null;
    }

    public AtomicInteger getMETHOD_COUNTER() {
        return METHOD_COUNTER;
    }

    private int transformInstructions(AbstractInsnNode instruction) {
        AbstractInsnNode abstractInsnNode = this.nextRealInstruction(instruction);
        return abstractInsnNode == null ? -1 : abstractInsnNode.getOpcode();
    }

    public String usedByEmitJniRefLocals(ClassMetadataEntry context, MethodAccessFlags output, Type type, boolean flag) {
        String text = this.classNameOrFallback(context);
        String textAlt = this.resolveProtectorOutput(text, output);
        return this.isProbeClass(text, textAlt, output.getMethodDescriptor(), output, type, flag);
    }

    private String emitJniGetStaticFieldExpr(Type type, String text) {
        return "(*env)->GetStatic" + cTypeForVoid(type) + "Field(env, " + text + "_cls, " + text + "_fid)";
    }

    private boolean isEligibleMethodOrInsn(MethodAccessFlags output, boolean flag) {
        MethodNode methodNode = output.getMethodNode();
        if (methodNode.instructions == null) {
            return false;
        }

        int intSize = methodNode.instructions.size();
        int count = flag ? 900 : 420;
        if (intSize > count) {
            return false;
        }

        int intCount = 0;
        int countAlt = 0;
        int countNext = flag ? 96 : 56;
        int countCur = flag ? 160 : 96;

        for (AbstractInsnNode idx = methodNode.instructions.getFirst(); idx != null; idx = idx.getNext()) {
            if (idx instanceof MethodInsnNode || idx instanceof FieldInsnNode || idx instanceof TypeInsnNode || idx instanceof LdcInsnNode) {
                if (++intCount > countNext) {
                    return false;
                }
            }

            if (idx instanceof JumpInsnNode || idx instanceof LookupSwitchInsnNode || idx instanceof TableSwitchInsnNode) {
                if (++countAlt > countCur) {
                    return false;
                }
            }
        }

        return true;
    }

    private boolean hasNoVoidReferenceType(Type type, Type[] types) {
        if (type.getSort() == 11) {
            return false;
        }

        for (Type typeAlt : types) {
            int intSort = typeAlt.getSort();
            if (intSort == 11 || intSort == 0) {
                return false;
            }
        }

        return true;
    }

    private String resolveProtectorOutput(String text, MethodAccessFlags output) {
        MemberRenamerPass memberRenamerPass = this.session.getPipeline().getMain().getRenamerPass();
        if (memberRenamerPass == null) {
            return output.getMethodName();
        }

        Map map = memberRenamerPass.getPackageMappings();
        if (map != null && !map.isEmpty()) {
            String textAlt = output.getMethodNode().name;
            String descriptor = output.getMethodNode().desc;

            for (java.util.Map.Entry entry : ((java.util.Map<?, ?>) map.entrySet()).entrySet()) {
                String textNext = (String) entry.getKey();
                if (((String) entry.getValue()).equals(textAlt) && textNext.startsWith(text + Main.runtimeMemberNames[4]) && textNext.endsWith(descriptor)) {
                    int len = text.length() + Main.runtimeMemberNames[4].length();
                    int lenAlt = textNext.length() - descriptor.length();
                    if (lenAlt >= len) {
                        return textNext.substring(len, lenAlt);
                    }
                }
            }

            return output.getMethodName();
        } else {
            return output.getMethodName();
        }
    }

    public boolean isVmFallbackPermitted() {
        return this.vmFallbackPermitted;
    }

    public void setVmFallbackPermitted(boolean flag) {
        this.vmFallbackPermitted = flag;
    }

    public StackVmEmitter getStackVmEmitter() {
        return this.stackVmEmitter;
    }

    public Set<String> getGeneratedMethodKeys() {
        return this.generatedMethodKeys;
    }

    private boolean isEligibleMethodOrInsn(MethodNode methodNode) {
        if (methodNode != null && methodNode.instructions != null) {
            for (AbstractInsnNode idx = methodNode.instructions.getFirst(); idx != null; idx = idx.getNext()) {
                if (idx.getOpcode() == 185) {
                    return true;
                }
            }

            return false;
        } else {
            return false;
        }
    }

    private void usedByEmitAotCoreBody() {
        this.vmAttemptBudget.updateAndGet(text4 -> Math.max(0, text4 - 1));
    }

    public VFlagsVmEmitter getVflagsVmEmitter() {
        return this.vflagsVmEmitter;
    }

    public void recordJoinedSignature(String text, String textAlt, String text2) {
        if (text != null && textAlt != null && text2 != null) {
            this.generatedMethodKeys.add(this.joinWithSeparator(text, textAlt, text2));
        }
    }

    private void appendFormattedSection(MethodInsnNode call, StringBuilder builder) {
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
            builder.append("        locals[").append(len[idxAlt]).append("].").append(descriptorLetterForSort(type)).append(" = stack[--sp].").append(descriptorLetterForSort(type)).append(";\n");
        }

        builder.append("        sp = 0;\n");
        builder.append("        goto CORE_START_;\n");
        builder.append("    }\n");
    }

    private void usedByEmitAotCoreBodyAlt() {
        this.activeDepth.updateAndGet(text4 -> Math.max(0, text4 - 1));
    }

    public String emitTextField(Map<NativeVmCommonUtils.MethodSignatureRef, NativeVmCommonUtils.LocalVarDescriptor> map, Type type, String text) {
        if (map != null && !map.isEmpty()) {
            StringBuilder out = new StringBuilder(map.size() * 512);

            for (Entry entry : map.entrySet()) {
                NativeVmCommonUtils.MethodSignatureRef methodSignatureRef = (NativeVmCommonUtils.MethodSignatureRef) entry.getKey();
                NativeVmCommonUtils.LocalVarDescriptor localVarDescriptor = (NativeVmCommonUtils.LocalVarDescriptor) entry.getValue();
                String textAlt = localVarDescriptor.varName();
                out.append(text).append("static jclass ").append(textAlt).append("_cls = NULL;\n");
                out.append(text).append("static jfieldID ").append(textAlt).append("_fid = NULL;\n");
                out.append(text).append(localVarDescriptor.cType()).append(" ").append(textAlt).append(" = 0;\n");
                out.append(text).append("if (").append(textAlt).append("_fid == NULL) {\n");
                deriveIndexFromHash(out, textAlt + "_owner", methodSignatureRef.owner(), textAlt.hashCode() ^ 5457487, text + "    ");
                deriveIndexFromHash(out, textAlt + "_name", methodSignatureRef.name(), textAlt.hashCode() ^ 5457486, text + "    ");
                deriveIndexFromHash(out, textAlt + "_desc", methodSignatureRef.desc(), textAlt.hashCode() ^ 5457476, text + "    ");
                out.append(text).append("    jclass tmp_").append(textAlt).append(" = (*env)->FindClass(env, ").append(textAlt).append("_owner);\n");
                appendFormattedSection(out, textAlt + "_owner", text + "    ");
                out.append(text).append("    if (tmp_").append(textAlt).append(" == NULL) { ").append(formatOutputText(type)).append(" }\n");
                out.append(text).append("    ").append(textAlt).append("_cls = (jclass)(*env)->NewGlobalRef(env, tmp_").append(textAlt).append(");\n");
                out.append(text).append("    (*env)->DeleteLocalRef(env, tmp_").append(textAlt).append(");\n");
                out.append(text).append("    if (").append(textAlt).append("_cls == NULL) { ").append(formatOutputText(type)).append(" }\n");
                out.append(text)
                        .append("    ")
                        .append(textAlt)
                        .append("_fid = (*env)->GetStaticFieldID(env, ")
                        .append(textAlt)
                        .append("_cls, ")
                        .append(textAlt)
                        .append("_name, ")
                        .append(textAlt)
                        .append("_desc);\n");
                appendFormattedSection(out, textAlt + "_name", text + "    ");
                appendFormattedSection(out, textAlt + "_desc", text + "    ");
                out.append(text).append("    if (").append(textAlt).append("_fid == NULL || (*env)->ExceptionCheck(env)) { ").append(formatOutputText(type)).append(" }\n");
                out.append(text).append("}\n");
                out.append(text).append(textAlt).append(" = ").append(this.emitJniGetStaticFieldExpr(localVarDescriptor.type(), textAlt)).append(";\n");
                out.append(text).append("if ((*env)->ExceptionCheck(env)) { ").append(formatOutputText(type)).append(" }\n");
            }

            return out.toString();
        } else {
            return "";
        }
    }

    private boolean isEligibleForRewrite(MethodAccessFlags output, boolean flag, boolean flagArg) {
        return this.vmAttemptBudget.get() == 0 && flag && flagArg && !this.scanLabelNodesAlt(output) && !this.isShortName(output) && this.hasNonEmptyInstructions(output);
    }

    private int countChars(String text) {
        int intCount = 0;

        for (int idx = 0; idx < text.length(); idx++) {
            intCount = intCount * 31 + text.charAt(idx);
        }

        return intCount;
    }

    private int[] emitNodeByKind(MethodAccessFlags output, int count, boolean flag, boolean flagArg, boolean flag2) {
        if (this.isEligibleForRewrite(output, flag, flagArg)) {
            return flag2 ? new int[]{1, 0, 4, 2, 3} : new int[]{1, 0, 2, 3};
        }

        if ((flag || flagArg) && this.scanLabelNodesAlt(output)) {
            return flag2 ? new int[]{0, 2, 4, 1, 3} : new int[]{0, 2, 1, 3};
        }

        if (flag) {
            return switch (count) {
                case 1 -> flag2 ? new int[]{1, 4, 0, 2, 3} : new int[]{1, 0, 2, 3};
                case 2 -> flag2 ? new int[]{2, 1, 4, 0, 3} : new int[]{2, 1, 0, 3};
                case 3 -> flag2 ? new int[]{3, 1, 4, 0, 2} : new int[]{3, 1, 0, 2};
                case 4 -> flag2 ? new int[]{4, 1, 0, 2, 3} : new int[]{1, 0, 2, 3};
                default -> flag2 ? new int[]{0, 1, 4, 2, 3} : new int[]{0, 1, 2, 3};
            };
        } else if (flagArg) {
            return switch (count) {
                case 1 -> flag2 ? new int[]{0, 1, 4} : new int[]{0, 1};
                case 4 -> flag2 ? new int[]{0, 4, 1} : new int[]{0, 4};
                default -> flag2 ? new int[]{0, 1, 4} : new int[]{0, 1};
            };
        } else {
            return new int[]{0};
        }
    }

    public boolean isPreferRegisterVm() {
        return this.preferRegisterVm;
    }

    public void setPreferRegisterVm(boolean flag) {
        this.preferRegisterVm = flag;
    }

    private boolean delegateTripleMatch(String text, String textAlt, String text2, String text3) {
        return ObfuscationMemberRegistry.computeMatchesTargetPattern(text, textAlt, text2);
    }

    private boolean isProbeResultType(MethodAccessFlags output) {
        MethodNode methodNode = output.getMethodNode();
        if (methodNode != null && methodNode.instructions != null) {
            boolean booleanFlag = false;
            boolean flag = false;
            boolean flagAlt = false;

            for (AbstractInsnNode idx = methodNode.instructions.getFirst(); idx != null; idx = idx.getNext()) {
                if (idx instanceof MethodInsnNode methodInsn) {
                    if ("dev/aide/jvmobf/core/ProbeResult".equals(methodInsn.owner)
                            && "of".equals(methodInsn.name)
                            && "(Ljava/lang/String;Ljava/lang/String;I)Ldev/aide/jvmobf/core/ProbeResult;".equals(methodInsn.desc)) {
                        booleanFlag = true;
                    } else if ("java/lang/Integer".equals(methodInsn.owner) && "toHexString".equals(methodInsn.name) && "(I)Ljava/lang/String;".equals(methodInsn.desc)) {
                        flag = true;
                    }
                } else if (idx instanceof IntInsnNode intInsn && (intInsn.operand == 5000 || intInsn.operand == 6000)) {
                    flagAlt = true;
                }
            }

            return flag && flagAlt;
        } else {
            return false;
        }
    }

    public void usedByEmitJniRefLocals(boolean flag) {
        this.vmFallbackEnabled = flag;
        this.commonUtils.setAntiDebugEnabled(flag);
    }

    private boolean usedByEmitAotCoreBodySecondary() {
        int count;
        do {
            count = this.inlineProbeBudget.get();
            if (count >= 48) {
                return false;
            }
        } while (!this.inlineProbeBudget.compareAndSet(count, count + 1));

        return true;
    }

    private String isProbeClass(String text, String textArg, String text2, MethodAccessFlags output, Type type, boolean flag) {
        if (text != null && textArg != null && text2 != null) {
            if (type.getSort() != 10 && type.getSort() != 9) {
                return null;
            }

            if (!this.isProbeResultDesc(text2, output.getMethodNode().desc)) {
                return null;
            }

            return switch (text) {
                case "dev/aide/jvmobf/probes/InheritanceProbe" -> this.describeDispatchClass(flag);
                case "dev/aide/jvmobf/probes/ReflectionProbe" -> this.usedByIsProbeClass(flag);
                case "dev/aide/jvmobf/probes/EnumProbe" -> this.describeEnumClass(flag);
                case "dev/aide/jvmobf/probes/VisitorProbe" -> this.usedByIsProbeClassAlt(flag);
                case "dev/aide/jvmobf/probes/InnerClassProbe" -> this.formatOutputText(flag);
                default -> null;
            };
        } else {
            return null;
        }
    }

    private int usedByEmitAotCoreBody(String text) {
        long seed = -3750763034362895579L;

        for (int idx = 0; idx < text.length(); idx++) {
            seed ^= text.charAt(idx);
            seed *= 1099511628211L;
        }

        seed ^= this.session.getConfig().data.polymorphicSeedHash;
        seed *= 1099511628211L;
        long seedAlt = Math.floorMod(seed, 20L);
        if (seedAlt < 5L) {
            return 0;
        } else if (seedAlt < 9L) {
            return 1;
        } else if (seedAlt < 13L) {
            return 2;
        } else {
            return seedAlt < 17L ? 4 : 3;
        }
    }

    public void renderTextWithFallback(ClassMetadataEntry context, MethodAccessFlags output, String textArg, String text2, String text3, boolean flag) {
        String entryName = context.getName();
        int count = METHOD_COUNTER.getAndIncrement();
        String textAlt = computeMemberSha256Hex("h", entryName, textArg + Main.runtimeMemberNames[4] + text2, text3 + count);
        StringBuilder out = new StringBuilder();
        out.append("__attribute__((visibility(\"hidden\"), used)) void JNICALL ").append(textAlt).append("(JNIEnv *env, jclass thiz);\n");
        this.shardManager.appendForwardDeclaration(out.toString());
        StringBuilder sb = new StringBuilder(4096);
        sb.append("__attribute__((visibility(\"hidden\"), used)) void JNICALL ").append(textAlt).append("(JNIEnv *env, jclass thiz) {\n");
        sb.append(this.antiDebugThresholdTable.renderConfigThresholdGuard("void"));
        deriveIndexFromHash(sb, "init_field_name", "initialized", count ^ 1229867348, "    ");
        deriveIndexFromHash(sb, "init_field_sig", "Z", count ^ 90, "    ");
        sb.append("    jfieldID fid_init = (*env)->GetStaticFieldID(env, thiz, init_field_name, init_field_sig);\n");
        appendFormattedSection(sb, "init_field_name", "    ");
        appendFormattedSection(sb, "init_field_sig", "    ");
        sb.append("    if (fid_init == NULL) {\n");
        sb.append("        log_debug(\"i:f0\\n\");\n");
        sb.append("        return;\n");
        sb.append("    }\n");
        sb.append("    if ((*env)->GetStaticBooleanField(env, thiz, fid_init)) {\n");
        sb.append("        return;\n");
        sb.append("    }\n");
        sb.append("    if ((*env)->PushLocalFrame(env, 128) != JNI_OK) {\n");
        sb.append("        log_debug(\"i:f1\\n\");\n");
        sb.append("        return;\n");
        sb.append("    }\n");
        int countAlt = count * 997;
        this.emitCachedJstringDecl(sb, textArg, "clsNameStr", countAlt + 1);
        sb.append("    const char *clsNameUtf = (*env)->GetStringUTFChars(env, clsNameStr, NULL);\n");
        sb.append("    if (clsNameUtf == NULL) { (*env)->PopLocalFrame(env, NULL); return; }\n");
        sb.append("    jclass targetCls = (*env)->FindClass(env, clsNameUtf);\n");
        sb.append("    (*env)->ReleaseStringUTFChars(env, clsNameStr, clsNameUtf);\n");
        sb.append("    (*env)->DeleteLocalRef(env, clsNameStr);\n");
        sb.append("    if (targetCls == NULL) {\n");
        sb.append("        log_debug(\"i:f2\\n\");\n");
        sb.append("        (*env)->PopLocalFrame(env, NULL);\n");
        sb.append("        return;\n");
        sb.append("    }\n");
        Type[] types = Type.getArgumentTypes(text3);
        deriveIndexFromHash(sb, "class_cls_name", "java/lang/Class", count ^ 1129070931, "    ");
        sb.append("    jclass classCls = (*env)->FindClass(env, class_cls_name);\n");
        appendFormattedSection(sb, "class_cls_name", "    ");
        sb.append("    if (classCls == NULL) { (*env)->PopLocalFrame(env, NULL); return; }\n");
        sb.append("    jobjectArray paramArr = (*env)->NewObjectArray(env, ").append(types.length).append(", classCls, NULL);\n");
        sb.append("    if (paramArr == NULL) { (*env)->PopLocalFrame(env, NULL); return; }\n");

        for (int idx = 0; idx < types.length; idx++) {
            Type type = types[idx];
            String descriptor = type.getSort() == 10 ? type.getInternalName() : type.getDescriptor();
            String text = "argDescStr_" + idx;
            this.emitCachedJstringDecl(sb, descriptor, text, countAlt + 10 + idx);
            if (type.getSort() != 10 && type.getSort() != 9) {
                String textNext = isBooleanWrapper(type);
                String textCur = "TYPE";
                String textPrev = "Ljava/lang/Class;";
                String textExtra = "wrapper_cls_name_" + idx;
                String textWork = "wrapper_field_name_" + idx;
                String textTemp = "wrapper_field_sig_" + idx;
                sb.append("    {\n");
                deriveIndexFromHash(sb, textExtra, textNext, countAlt ^ idx ^ 1465008464, "        ");
                sb.append("        jclass wCls = (*env)->FindClass(env, ").append(textExtra).append(");\n");
                appendFormattedSection(sb, textExtra, "        ");
                sb.append("        if (wCls == NULL) { (*env)->PopLocalFrame(env, NULL); return; }\n");
                deriveIndexFromHash(sb, textWork, textCur, countAlt ^ idx ^ 1415139397, "        ");
                deriveIndexFromHash(sb, textTemp, textPrev, countAlt ^ idx ^ 5458247, "        ");
                sb.append("        jfieldID fid_TYPE = (*env)->GetStaticFieldID(env, wCls, ").append(textWork).append(", ").append(textTemp).append(");\n");
                appendFormattedSection(sb, textWork, "        ");
                appendFormattedSection(sb, textTemp, "        ");
                sb.append("        if (fid_TYPE == NULL) { (*env)->DeleteLocalRef(env, wCls); (*env)->PopLocalFrame(env, NULL); return; }\n");
                sb.append("        jclass argCls = (jclass)(*env)->GetStaticObjectField(env, wCls, fid_TYPE);\n");
                sb.append("        (*env)->DeleteLocalRef(env, wCls);\n");
                sb.append("        (*env)->DeleteLocalRef(env, ").append(text).append(");\n");
                sb.append("        if (argCls == NULL) { (*env)->PopLocalFrame(env, NULL); return; }\n");
                sb.append("        (*env)->SetObjectArrayElement(env, paramArr, ").append(idx).append(", argCls);\n");
                sb.append("        (*env)->DeleteLocalRef(env, argCls);\n");
                sb.append("    }\n");
            } else {
                sb.append("    {\n");
                sb.append("        const char *argDescUtf = (*env)->GetStringUTFChars(env, ").append(text).append(", NULL);\n");
                sb.append("        if (argDescUtf == NULL) { (*env)->PopLocalFrame(env, NULL); return; }\n");
                sb.append("        jclass argCls = (*env)->FindClass(env, argDescUtf);\n");
                sb.append("        (*env)->ReleaseStringUTFChars(env, ").append(text).append(", argDescUtf);\n");
                sb.append("        (*env)->DeleteLocalRef(env, ").append(text).append(");\n");
                sb.append("        if (argCls == NULL) { (*env)->PopLocalFrame(env, NULL); return; }\n");
                sb.append("        (*env)->SetObjectArrayElement(env, paramArr, ").append(idx).append(", argCls);\n");
                sb.append("        (*env)->DeleteLocalRef(env, argCls);\n");
                sb.append("    }\n");
            }
        }

        deriveIndexFromHash(sb, "get_method_name", "getMethod", count ^ 1195725901, "    ");
        deriveIndexFromHash(sb, "get_method_sig", "(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;", count ^ 1195725907, "    ");
        sb.append("    jmethodID mid_getMethod = (*env)->GetMethodID(env, classCls, get_method_name, get_method_sig);\n");
        appendFormattedSection(sb, "get_method_name", "    ");
        appendFormattedSection(sb, "get_method_sig", "    ");
        sb.append("    if (mid_getMethod == NULL) {\n");
        sb.append("        log_debug(\"i:f3\\n\");\n");
        sb.append("        (*env)->PopLocalFrame(env, NULL); return;\n");
        sb.append("    }\n");
        this.emitCachedJstringDecl(sb, text2, "methodNameStr", countAlt + 2);
        sb.append("    jobject methodObj = (*env)->CallObjectMethod(env, targetCls, mid_getMethod, methodNameStr, paramArr);\n");
        sb.append("    (*env)->DeleteLocalRef(env, methodNameStr);\n");
        sb.append("    if (methodObj == NULL || (*env)->ExceptionCheck(env)) {\n");
        sb.append("        log_debug(\"i:f4\\n\");\n");
        sb.append("        (*env)->PopLocalFrame(env, NULL); return;\n");
        sb.append("    }\n");
        deriveIndexFromHash(sb, "target_field_name", "targetMethod", count ^ 1413567047, "    ");
        deriveIndexFromHash(sb, "target_field_sig", "Ljava/lang/reflect/Method;", count ^ 1296389192, "    ");
        sb.append("    jfieldID fid_target = (*env)->GetStaticFieldID(env, thiz, target_field_name, target_field_sig);\n");
        appendFormattedSection(sb, "target_field_name", "    ");
        appendFormattedSection(sb, "target_field_sig", "    ");
        sb.append("    if (fid_target == NULL) { (*env)->PopLocalFrame(env, NULL); return; }\n");
        sb.append("    (*env)->SetStaticObjectField(env, thiz, fid_target, methodObj);\n");
        sb.append("    (*env)->SetStaticBooleanField(env, thiz, fid_init, JNI_TRUE);\n");
        sb.append("    (*env)->PopLocalFrame(env, NULL);\n");
        sb.append("}\n\n");

        try {
            this.shardManager.writeMethodBodyToCurrentShard(sb.toString());
        } catch (IOException ioEx) {
            throw new RuntimeException("Failed to write trampoline ensureInit native method", ioEx);
        }

        this.methodRegistry.registerMember(entryName, output.getMethodNode().name, output.getMethodNode().desc, textAlt, true);
    }

    NativeCodegenSupport copyWithSharedState(NativeCompilationSession nativeCompilationSession) {
        return new NativeCodegenSupport(nativeCompilationSession, this.config, this.shardManager, this.methodRegistry, this.stackVmEmitter, this.dataFlowVmEmitter, this.registerVmEmitter, this.dfgEmitter, this.vflagsVmEmitter, this.tierCounters, this.antiDebugThresholdTable);
    }

    public int getDefaultVmOpcodeBand() {
        return 12;
    }

    private boolean isSupportedTypeShape(Type type) {
        int intSort = type.getSort();
        return intSort != 10 && intSort != 9 && intSort != 11 && intSort != 0;
    }

    private boolean isAideImplClass(String text) {
        if (text == null) {
            return false;
        }

        String textAlt = text.replace('/', '.');
        return textAlt.startsWith("aide.ILi.LL0")
                || textAlt.startsWith("aide.ILi.iii")
                || textAlt.startsWith("aide.ILi.i0i")
                || textAlt.startsWith("aide.ILi.iOOO")
                || textAlt.startsWith("aide.ILi.o0")
                || textAlt.startsWith("aide.ILi.Oi1")
                || textAlt.startsWith("aide.ILi.i0")
                || textAlt.startsWith("aide.ILi.iiiI")
                || textAlt.startsWith("aide.ILi.ii00")
                || textAlt.startsWith("aide.ILi.oi");
    }

    private boolean isOperationBudgetExhaustedAlt() {
        int count;
        do {
            count = this.vmAttemptBudget.get();
            if (count >= 192) {
                return false;
            }
        } while (!this.vmAttemptBudget.compareAndSet(count, count + 1));

        return true;
    }

    private boolean isSupportedTypeShape(Type type, boolean flag) {
        int intSort = type.getSort();
        return flag && intSort == 0 || intSort != 10 && intSort != 9 && intSort != 11 && intSort != 0;
    }

    private boolean scoreSuspiciousName(String text3, String text5, String text6, MethodAccessFlags outputArg) {
        int intCount = 0;
        boolean booleanFlag = false;
        boolean flag = false;
        String text = text5 == null ? "" : text5.toLowerCase();
        String textAlt = text;
        if (containsAnyName(textAlt, "license", "serial", "token", "secret", "password", "crack", "flag")) {
            intCount += 10;
            booleanFlag = true;
            flag = true;
        } else if (containsAnyName(textAlt, "auth", "key")) {
            intCount += 8;
            booleanFlag = true;
        } else if (containsAnyName(textAlt, "check", "verify", "valid")) {
            intCount += 3;
        }

        int count = 0;
        int countAlt = 0;
        int countNext = 0;

        for (AbstractInsnNode idx = outputArg.getMethodNode().instructions.getFirst(); idx != null; idx = idx.getNext()) {
            int intOpcode = idx.getOpcode();
            if (intOpcode >= 153 && intOpcode <= 166) {
                count++;
            }

            if (intOpcode == 198 || intOpcode == 199) {
                count++;
            }

            if (intOpcode == 148 || intOpcode == 149 || intOpcode == 150 || intOpcode == 151 || intOpcode == 152) {
                countAlt++;
            }

            if (idx instanceof LdcInsnNode ldcInsn) {
                Object obj = ldcInsn.cst;
                if (obj instanceof String textNext) {
                    countNext++;
                    int countCur = analyzeFrameAndMore(textNext);
                    intCount += countCur;
                    if (containsAnyName(textNext.toLowerCase(), "flag{", "ctf{", "key{", "license", "serial", "token", "secret", "password", "crackme")) {
                        booleanFlag = true;
                        flag = true;
                    }
                } else if (obj instanceof Integer || obj instanceof Long || obj instanceof Float || obj instanceof Double) {
                    countNext++;
                }
            } else if (idx instanceof IntInsnNode) {
                countNext++;
            } else if (idx instanceof FieldInsnNode fieldInsn) {
                String textCur = (fieldInsn.owner + "." + fieldInsn.name + fieldInsn.desc).toLowerCase();
                if (containsAnyName(textCur, "secret", "license", "serial", "token", "password", "flag")) {
                    intCount += 8;
                    booleanFlag = true;
                    flag = true;
                } else if (containsAnyName(textCur, "key", "hash", "digest")) {
                    intCount += 6;
                    booleanFlag = true;
                }
            } else if (idx instanceof MethodInsnNode methodInsn) {
                String textPrev = (methodInsn.owner + "." + methodInsn.name + methodInsn.desc).toLowerCase();
                if (containsAnyName(textPrev, "java/security/messagedigest", "javax/crypto", "arrays.equals", "decrypt", "encrypt", "digest", "checksum", "crc32")) {
                    intCount += 7;
                    booleanFlag = true;
                } else if (containsAnyName(textPrev, "java/util/base64")) {
                    intCount += 4;
                    booleanFlag = true;
                } else if (containsAnyName(textPrev, "verify", "validate")) {
                    intCount += 4;
                }
            }
        }

        if (booleanFlag && count >= 3 && countAlt >= 1) {
            intCount += 4;
        }

        if (booleanFlag && countNext >= 4 && count >= 2) {
            intCount += 3;
        }

        return flag && booleanFlag && intCount >= 12;
    }

    private boolean scanLabelNodesAlt(MethodAccessFlags output) {
        if (output != null && output.getMethodNode() != null && output.getMethodNode().instructions != null) {
            MethodNode methodNode = output.getMethodNode();
            if (!StringConcatAnalyzer.scanLabelNodes(methodNode)) {
                return false;
            }

            int intCount = 0;
            int outputArg = 0;

            for (AbstractInsnNode idx = methodNode.instructions.getFirst(); idx != null; idx = idx.getNext()) {
                int intOpcode = idx.getOpcode();
                if (intOpcode >= 0) {
                    if (this.isOpcodeInLowBand(intOpcode)
                            || idx instanceof IincInsnNode
                            || idx instanceof InvokeDynamicInsnNode invokeDynamicInsnNode && StringConcatAnalyzer.computeMatchesTargetPattern(invokeDynamicInsnNode)
                            || idx instanceof MethodInsnNode methodInsn && this.isStringClass(output, methodInsn)) {
                        intCount++;
                    } else if (idx instanceof MethodInsnNode || idx instanceof FieldInsnNode || idx instanceof TypeInsnNode) {
                        outputArg++;
                    }
                }
            }

            return intCount >= 4 && intCount >= outputArg;
        } else {
            return false;
        }
    }

    public AntiDebugThresholdTable getAntiDebugThresholdTable() {
        return this.antiDebugThresholdTable;
    }

    private boolean isShortName(MethodAccessFlags output) {
        if (output != null && output.getMethodNode() != null && output.getMethodNode().instructions != null) {
            MethodNode methodNode = output.getMethodNode();
            if (!StringConcatAnalyzer.scanLabelNodes(methodNode)) {
                return false;
            }

            boolean booleanFlag = false;
            boolean outputArg = false;
            boolean flag = false;
            boolean flagAlt = false;

            for (AbstractInsnNode idx = methodNode.instructions.getFirst(); idx != null; idx = idx.getNext()) {
                int intOpcode = idx.getOpcode();
                if (intOpcode == 25 || intOpcode == 58) {
                    flag = true;
                }

                if (idx instanceof InvokeDynamicInsnNode invokeDynamicInsnNode && StringConcatAnalyzer.computeMatchesTargetPattern(invokeDynamicInsnNode)) {
                    outputArg = true;
                } else if (idx instanceof MethodInsnNode methodInsn) {
                    if (methodInsn.getOpcode() == 182 && "java/lang/String".equals(methodInsn.owner) && "length".equals(methodInsn.name) && "()I".equals(methodInsn.desc)) {
                        booleanFlag = true;
                    } else if (this.isEligibleMethodOrInsn(output, methodInsn)) {
                        outputArg = true;
                    }

                    Type type = Type.getReturnType(methodInsn.desc);
                    if (type.getSort() == 10 || type.getSort() == 9) {
                        flagAlt = true;
                    }

                    for (Type typeAlt : Type.getArgumentTypes(methodInsn.desc)) {
                        int intSort = typeAlt.getSort();
                        if (intSort == 10 || intSort == 9) {
                            flagAlt = true;
                            break;
                        }
                    }
                }
            }

            return flag && (outputArg || flagAlt) && (booleanFlag || this.scanLabelNodesAlt(output));
        } else {
            return false;
        }
    }

    public NativeSourceShardManager getShardManager() {
        return this.shardManager;
    }

    public RegisterVmEmitter getRegisterVmEmitter() {
        return this.registerVmEmitter;
    }

    /**
     * Opcode gate used by the VM emitter. Transcribed 1:1 from the original bytecode, which
     * answers {@code true} for the opcode ranges 2-18, 21-25, 54-58, 96-119, 132-144, 149-164.
     */
    private boolean isOpcodeInLowBand(int count) {
        return (count >= 2 && count <= 18)
                || (count >= 21 && count <= 25)
                || (count >= 54 && count <= 58)
                || (count >= 96 && count <= 119)
                || (count >= 132 && count <= 144)
                || (count >= 149 && count <= 164);
    }

    public boolean lookupClassEntry(String text, String textAlt, String text2) {
        return this.generatedMethodKeys.contains(this.joinWithSeparator(text, textAlt, text2));
    }

    private String describeEnumClass(boolean flag) {
        StringBuilder out = new StringBuilder(4096);
        if (flag) {
            this.appendFormattedSection(out, "enm", "enum=", "count=4");
        }

        out.append("    static const jint enum_factor[4] = {3, 5, 7, 11};\n");
        out.append("    static const jint enum_hash[4] = {\n");
        out.append("        ")
                .append(this.countChars("ALPHA"))
                .append(", ")
                .append(this.countChars("BETA"))
                .append(", ")
                .append(this.countChars("GAMMA"))
                .append(", ")
                .append(this.countChars("DELTA"))
                .append("\n");
        out.append("    };\n");
        out.append("    jint acc = arg0;\n");
        out.append("    for (jint i = 0; i < 8000; i++) {\n");
        out.append("        jint idx = i & 3;\n");
        out.append("        jint factor = enum_factor[idx];\n");
        out.append("        jint folded = aide_rotl32((uint32_t)((jint)((uint32_t)(acc + i) * (uint32_t)factor) + idx), factor & 15) ^ enum_hash[idx];\n");
        out.append("        acc ^= folded;\n");
        out.append("        acc += idx;\n");
        out.append("    }\n");
        out.append("    return aide_probe_result(env, probe_result_cls_enm, probe_result_ctor_enm, \"enum=\", acc, probe_detail_enm, acc ^ enum_hash[3]);\n");
        return out.toString();
    }

    private String formatOutputText(
            ClassMetadataEntry text3,
            MethodAccessFlags text5,
            String text6,
            String outputArg,
            Type typeAlt,
            Type[] typeArray,
            int count,
            int countAlt,
            InsnList insns,
            Map<LabelNode, Integer> map,
            Frame<BasicValue>[] frame,
            List<TryCatchBlockNode> list,
            boolean flag
    ) {
        StringBuilder out = new StringBuilder(Math.max(1024, insns.size() * 64));
        String text = text5.isStaticFlag() ? "jclass" : "jobject";
        out.append("__attribute__((visibility(\"hidden\"), used)) ")
                .append(voidTypeName(typeAlt))
                .append(" ")
                .append(text6)
                .append("(JNIEnv *env, ")
                .append(text)
                .append(" thiz");

        for (int idx = 0; idx < typeArray.length; idx++) {
            out.append(", ").append(voidTypeName(typeArray[idx])).append(" arg").append(idx);
        }

        out.append(") {\n");
        String textAlt = this.classNameOrFallback(text3);
        String textNext = this.resolveProtectorOutput(textAlt, text5);
        String textCur = this.isProbeClass(textAlt, textNext, text5.getMethodDescriptor(), text5, typeAlt, true);
        if (textCur != null) {
            out.append(textCur);
            out.append("}\n\n");
            return out.toString();
        }

        if (!flag) {
            out.append("    ");
            if (typeAlt.getSort() != 0) {
                out.append("return ");
            }

            out.append(outputArg).append("(env, thiz");

            for (int idxAlt = 0; idxAlt < typeArray.length; idxAlt++) {
                out.append(", arg").append(idxAlt);
            }

            out.append(");\n");
            if (typeAlt.getSort() == 0) {
                out.append("    return;\n");
            }

            out.append("}\n\n");
            return out.toString();
        } else {
            out.append("    StackValue stack[").append(count).append("];\n");
            out.append("    StackValue locals[").append(countAlt).append("];\n");
            out.append("    aide_vm_shadow_array aide_shadow_arrays[16];\n");
            out.append("    for (int _sai = 0; _sai < 16; _sai++) aide_vm_shadow_init(&aide_shadow_arrays[_sai]);\n");
            out.append("    const int maxStack = ").append(count).append(";\n");
            out.append("    const int maxLocals = ").append(countAlt).append(";\n");
            out.append("    int sp = 0;\n");
            int intCount = 0;
            if (!text5.isStaticFlag()) {
                out.append("    locals[0].l = thiz;\n");
                intCount = 1;
            }

            for (int idxNext = 0; idxNext < typeArray.length; idxNext++) {
                Type type = typeArray[idxNext];
                out.append("    locals[").append(intCount).append("].").append(descriptorLetterForSort(type)).append(" = arg").append(idxNext).append(";\n");
                intCount += type.getSize();
            }

            out.append("\n");
            out.append("CORE_START_:; ");
            out.append("\n");
            boolean flagAlt = this.vmFallbackPermitted;
            boolean flagNext = this.vmFallbackEnabled;
            this.vmFallbackPermitted = true;
            this.vmFallbackEnabled = false;
            this.commonUtils.setExceptionCheckEnabled(true);
            this.commonUtils.setAntiDebugEnabled(false);

            try {
                int countNext = 0;
                HashSet seen = new HashSet();

                for (AbstractInsnNode insn : insns) {
                    if (insn instanceof LabelNode) {
                        String textPrev = descriptorNameFor((LabelNode) insn);
                        if (!seen.contains(textPrev)) {
                            out.append(textPrev).append(":; \n");
                            seen.add(textPrev);
                        }
                    }

                    for (Entry entry : map.entrySet()) {
                        if ((Integer) entry.getValue() == countNext && entry.getKey() != insn) {
                            String textExtra = descriptorNameFor((LabelNode) entry.getKey());
                            if (!seen.contains(textExtra)) {
                                out.append(textExtra).append(":; \n");
                                seen.add(textExtra);
                            }
                        }
                    }

                    if (this.computeMatchesTargetPattern(insn, text5)) {
                        this.appendFormattedSection((MethodInsnNode) insn, out);
                        countNext++;
                    } else {
                        out.append(this.commonUtils.emitMethodDispatch(insn, map, countNext, typeAlt, frame, list, text3.getName(), text5.getMethodNode().name, text5.getMethodNode().desc));
                        countNext++;
                    }
                }
            } finally {
                this.vmFallbackPermitted = flagAlt;
                this.vmFallbackEnabled = flagNext;
                this.commonUtils.setExceptionCheckEnabled(flagAlt);
                this.commonUtils.setAntiDebugEnabled(flagNext);
            }

            out.append("    return;\n");
            out.append("}\n\n");
            return out.toString();
        }
    }

    private void emitCachedJstringDecl(StringBuilder builder, String text, String textAlt, int count) {
        AntiDebugThresholdTable.GateThresholdConfig gateThresholdConfig = this.antiDebugThresholdTable.getStateMachine().resolveGateThresholdConfig(text);
        builder.append("    jstring ").append(textAlt).append(";\n");
        builder.append("    {\n");
        builder.append("        static jstring cached_").append(count).append(" = NULL;\n");
        builder.append("        if (cached_").append(count).append(" == NULL) {\n");
        int countAlt = AntiDebugThresholdTable.AntiDebugStateMachine.computeHashGateName(text, count ^ 1414679888);
        int countNext = AntiDebugThresholdTable.AntiDebugStateMachine.computeMixRegisterSelector(gateThresholdConfig.indexOrCount, countAlt);
        builder.append("            jstring tmp = string_vault_get_bound(env, ")
                .append(Integer.toUnsignedString(countNext))
                .append("u, ")
                .append(Integer.toUnsignedString(countAlt))
                .append("u);\n");
        builder.append("            if (tmp == NULL) { (*env)->PopLocalFrame(env, NULL); return; }\n");
        builder.append("            cached_").append(count).append(" = (*env)->NewGlobalRef(env, tmp);\n");
        builder.append("            (*env)->DeleteLocalRef(env, tmp);\n");
        builder.append("            if (cached_").append(count).append(" == NULL) { (*env)->PopLocalFrame(env, NULL); return; }\n");
        builder.append("        }\n");
        builder.append("        ").append(textAlt).append(" = (*env)->NewLocalRef(env, cached_").append(count).append(");\n");
        builder.append("    }\n");
    }

    public int computeIntResult() {
        return 10000;
    }

    public DataFlowVmEmitter getDataFlowVmEmitter() {
        return this.dataFlowVmEmitter;
    }

    public int getFallbackMethodCount() {
        return this.commonUtils.getFallbackMethodCount();
    }

    String joinWithSeparatorAlt(String text, String textAlt, String text2) {
        String outputArg = this.methodRegistry.lookupNativeSymbol(text, textAlt, text2);
        return outputArg != null ? outputArg : computeMemberSha256Hex("f", text, textAlt, text2);
    }

    private boolean isOperationBudgetExhausted() {
        int text3;
        do {
            text3 = this.activeDepth.get();
            if (text3 >= 96) {
                return false;
            }
        } while (!this.activeDepth.compareAndSet(text3, text3 + 1));

        return true;
    }

    private boolean isInvokePackage(MethodNode methodNode) {
        if (methodNode != null && methodNode.instructions != null) {
            for (AbstractInsnNode text5 = methodNode.instructions.getFirst(); text5 != null; text5 = text5.getNext()) {
                if (text5 instanceof MethodInsnNode text6 && text6.owner != null && text6.owner.startsWith("java/lang/invoke/")) {
                    return true;
                }
            }

            return false;
        } else {
            return false;
        }
    }

    private boolean hasNonEmptyInstructions(MethodAccessFlags output) {
        if (output != null && output.getMethodNode() != null) {
            MethodNode methodNode = output.getMethodNode();
            if (methodNode.instructions != null && methodNode.instructions.size() <= 160 && (methodNode.tryCatchBlocks == null || methodNode.tryCatchBlocks.isEmpty())) {
                Type text6 = Type.getReturnType(output.getMethodDescriptor());
                if (!this.isSupportedTypeShape(text6, true)) {
                    return false;
                }

                for (Type typeAlt : Type.getArgumentTypes(output.getMethodDescriptor())) {
                    if (!this.isSupportedTypeShape(typeAlt, false)) {
                        return false;
                    }
                }

                for (AbstractInsnNode idx = methodNode.instructions.getFirst(); idx != null; idx = idx.getNext()) {
                    int intOpcode = idx.getOpcode();
                    if (intOpcode >= 0) {
                        if (idx instanceof MethodInsnNode || idx instanceof InvokeDynamicInsnNode || idx instanceof TypeInsnNode) {
                            return false;
                        }

                        if (idx instanceof LdcInsnNode ldcInsn && !(ldcInsn.cst instanceof Number)) {
                            return false;
                        }

                        if (idx instanceof FieldInsnNode fieldInsn) {
                            Type type = Type.getType(fieldInsn.desc);
                            if (!this.isSupportedTypeShape(type, false)) {
                                return false;
                            }
                        }

                        switch (intOpcode) {
                            case 25:
                            case 50:
                            case 58:
                            case 83:
                            case 168:
                            case 169:
                            case 176:
                            case 191:
                            case 194:
                            case 195:
                            case 197:
                                return false;
                        }
                    }
                }

                return true;
            } else {
                return false;
            }
        } else {
            return false;
        }
    }

    private boolean computeMatchesTargetPattern(String text) {
        if (text != null && this.config != null) {
            String text5 = this.config.config$getEncryptionMasterName();
            String text6 = this.config.getEncryptionServiceInternalName();
            return text.equals(text5) || text.equals(text6) || text5 != null && !text5.isEmpty() && text.startsWith(text5 + Main.runtimeMemberNames[3]);
        } else {
            return false;
        }
    }

    public int getProcessedMethodCount() {
        return this.commonUtils.getPrimaryMethodCount();
    }

    private boolean isEligibleMethodOrInsnAlt(MethodAccessFlags output, Type type, Type[] typesArg, List<TryCatchBlockNode> items) {
        int count = type.getSort();
        if (count == 10 || count == 9 || count == 11) {
            return false;
        }

        if (items != null && !items.isEmpty()) {
            return false;
        }

        for (Type typeAlt : typesArg) {
            int intSort = typeAlt.getSort();
            if (intSort == 10 || intSort == 9 || intSort == 11) {
                return false;
            }
        }

        for (AbstractInsnNode idx = output.getMethodNode().instructions.getFirst(); idx != null; idx = idx.getNext()) {
            int intOpcode = idx.getOpcode();
            if (intOpcode >= 0) {
                if (idx instanceof MethodInsnNode methodInsn) {
                    if (!this.computeMatchesTargetPattern(idx, output)) {
                        return false;
                    }

                    Type[] types = Type.getArgumentTypes(methodInsn.desc);

                    for (Type typeNext : types) {
                        int intSort = typeNext.getSort();
                        if (intSort == 10 || intSort == 9 || intSort == 11) {
                            return false;
                        }
                    }
                } else {
                    if (idx instanceof FieldInsnNode || idx instanceof TypeInsnNode || idx instanceof LdcInsnNode) {
                        return false;
                    }

                    if (intOpcode == 25
                            || intOpcode == 58
                            || intOpcode == 176
                            || intOpcode == 1
                            || intOpcode == 178
                            || intOpcode == 179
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
                }
            }
        }

        return true;
    }

    private String usedByIsProbeClass(boolean flag) {
        StringBuilder out = new StringBuilder(4096);
        if (flag) {
            this.appendFormattedSection(out, "ref", "reflect=", "anno=16");
        }

        out.append("    const jint token_hash = aide_jhash_ascii(\"reflective-entry\");\n");
        out.append("    const jint annotation_score = aide_jhash_ascii(\"secret-box\") ^ 7;\n");
        out.append("    jint value = arg0;\n");
        out.append("    jint counter = 0;\n");
        out.append("    for (jint i = 0; i < 1500; i++) {\n");
        out.append("        counter += 17;\n");
        out.append("        jint mix_seed = value + i;\n");
        out.append("        jint mix_value = mix_seed ^ token_hash ^ counter;\n");
        out.append("        mix_value = aide_rotl32((uint32_t)mix_value, counter & 15);\n");
        out.append("        mix_value = (jint)((uint32_t)mix_value * 1103515245u + 12345u);\n");
        out.append("        value ^= mix_value;\n");
        out.append("        counter += 17;\n");
        out.append("        jint reveal_seed = arg0 ^ i;\n");
        out.append("        jint reveal_mix = reveal_seed ^ token_hash ^ counter;\n");
        out.append("        reveal_mix = aide_rotl32((uint32_t)reveal_mix, counter & 15);\n");
        out.append("        reveal_mix = (jint)((uint32_t)reveal_mix * 1103515245u + 12345u);\n");
        out.append("        char reveal_buf[48];\n");
        out.append("        snprintf(reveal_buf, sizeof(reveal_buf), \"reflective-entry:%x\", (uint32_t)reveal_mix);\n");
        out.append("        value += aide_jhash_ascii(reveal_buf);\n");
        out.append("    }\n");
        out.append(
                "    return aide_probe_result(env, probe_result_cls_ref, probe_result_ctor_ref, \"reflect=\", value, probe_detail_ref, value ^ annotation_score ^ token_hash);\n"
        );
        return out.toString();
    }

    private boolean isProbeResultDesc(String textAlt, String text2) {
        if (textAlt != null && "(I)Ldev/aide/jvmobf/core/ProbeResult;".equals(textAlt)) {
            return true;
        } else if (text2 != null && text2.startsWith("(I)L") && text2.endsWith(";")) {
            String text = "L" + this.internalToBinaryNameAlt("dev/aide/jvmobf/core/ProbeResult") + ";";
            return text2.substring(3).equals(text);
        } else {
            return false;
        }
    }

    private String describeDispatchClass(boolean flag) {
        StringBuilder out = new StringBuilder(4096);
        if (flag) {
            this.appendFormattedSection(out, "inh", "dispatch=", "types=2");
        }

        out.append("    const jint seed = arg0;\n");
        out.append("    const jint add_bias = 13;\n");
        out.append("    const jint xor_bias = 29;\n");
        out.append("    const jint anon_class_hash = aide_jhash_ascii(\"")
                .append(escapeJavaStringLiteral(this.internalToBinaryName("dev/aide/jvmobf/probes/InheritanceProbe$1")))
                .append("\");\n");
        out.append("    const jint add_class_hash = aide_jhash_ascii(\"").append(escapeJavaStringLiteral(this.internalToBinaryName("dev/aide/jvmobf/fixtures/AddWorker"))).append("\");\n");
        out.append("    const jint xor_class_hash = aide_jhash_ascii(\"").append(escapeJavaStringLiteral(this.internalToBinaryName("dev/aide/jvmobf/fixtures/XorWorker"))).append("\");\n");
        out.append("    jint acc = seed;\n");
        out.append("    for (jint i = 0; i < 6000; i++) {\n");
        out.append("        jboolean use_xor = (jboolean)(i & 1);\n");
        out.append("        jint bias = use_xor ? xor_bias : add_bias;\n");
        out.append("        jint dispatch_arg = acc + i;\n");
        out.append("        jint applied_dispatch = use_xor\n");
        out.append("            ? aide_rotr32((uint32_t)dispatch_arg, 5)\n");
        out.append("            : aide_rotl32((uint32_t)(dispatch_arg + bias + bias), 3);\n");
        out.append("        acc ^= (applied_dispatch ^ (use_xor ? xor_class_hash : add_class_hash));\n");
        out.append("        jint applied_iface = use_xor\n");
        out.append("            ? aide_rotr32((uint32_t)(acc ^ i ^ bias), 5)\n");
        out.append("            : aide_rotl32((uint32_t)(acc + i + bias), 3);\n");
        out.append("        acc += applied_iface;\n");
        out.append("        acc ^= (jint)aide_reverse32((uint32_t)(acc + i));\n");
        out.append("    }\n");
        out.append(
                "    return aide_probe_result(env, probe_result_cls_inh, probe_result_ctor_inh, \"dispatch=\", acc, probe_detail_inh, acc ^ anon_class_hash);\n"
        );
        return out.toString();
    }

    public DataFlowGraphEmitter getDfgEmitter() {
        return this.dfgEmitter;
    }

    public Map<NativeVmCommonUtils.MethodSignatureRef, NativeVmCommonUtils.LocalVarDescriptor> staticFieldCacheMap(ClassMetadataEntry text3, MethodAccessFlags text5) {
        if (text3 != null && text5 != null && text5.getMethodNode() != null && text5.getMethodNode().instructions != null) {
            LinkedHashMap text6 = new LinkedHashMap();
            int intCount = 0;

            for (AbstractInsnNode idx = text5.getMethodNode().instructions.getFirst(); idx != null; idx = idx.getNext()) {
                if (idx instanceof FieldInsnNode fieldInsn) {
                    int intOpcode = fieldInsn.getOpcode();
                    if ((intOpcode == 178 || intOpcode == 179) && text3.getName().equals(fieldInsn.owner)) {
                        FieldNode fieldNode = text3.resolveFieldNode(fieldInsn.name, fieldInsn.desc);
                        if (fieldNode != null && (fieldNode.access & 80) == 0) {
                            Type type = Type.getType(fieldInsn.desc);
                            if (this.isSupportedTypeShape(type)) {
                                NativeVmCommonUtils.MethodSignatureRef methodSignatureRef = NativeVmCommonUtils.createLocalDescriptor(fieldInsn.owner, fieldInsn.name, fieldInsn.desc);
                                if (!text6.containsKey(methodSignatureRef)) {
                                    text6.put(
                                            methodSignatureRef,
                                            new NativeVmCommonUtils.LocalVarDescriptor(
                                                    "sf_cache_" + Integer.toHexString((fieldInsn.owner + fieldInsn.name + fieldInsn.desc).hashCode()) + "_" + intCount++, voidTypeName(type), type
                                            )
                                    );
                                }
                            }
                        }
                    }
                }
            }

            return text6;
        } else {
            return Map.of();
        }
    }

    public boolean delegateTripleMatch(String text, String textAlt, String text2) {
        return this.methodRegistry.isRegistered(text, textAlt, text2);
    }

    private String internalToBinaryNameAlt(String text) {
        Map map = this.session.formatOutputText();
        if (map != null && !map.isEmpty()) {
            String text6 = (String) map.get(text);
            if (text6 == null) {
                text6 = (String) map.get(text.replace('/', '.'));
            }

            return text6 == null ? text : text6.replace('.', '/');
        } else {
            return text;
        }
    }

    private String formatOutputText(String text) {
        String text5 = this.internalToBinaryNameAlt(text);
        int text6 = text5.lastIndexOf(47);
        String outputArg = text6 >= 0 ? text5.substring(text6 + 1) : text5;
        int count = outputArg.lastIndexOf(36);
        return count >= 0 ? outputArg.substring(count + 1) : outputArg;
    }

    public boolean isVmFallbackEnabled() {
        return this.vmFallbackEnabled;
    }

    public String reportHandlerLookupFail(int text3, Type text5, List<TryCatchBlockNode> text6, Map<LabelNode, Integer> outputArg) {
        String textAlt = !this.vmFallbackPermitted && this.preferRegisterVm ? "            (*env)->PopLocalFrame(env, NULL);\n" : "";
        if (text6 != null && !text6.isEmpty()) {
            StringBuilder out = new StringBuilder(1024);
            out.append("    if ((*env)->ExceptionCheck(env)) {\n");
            if (this.vmFallbackEnabled && !this.vmFallbackPermitted) {
                out.append("        aide_vm_shadow_sync_preserve_exception(env, aide_shadow_arrays, 16);\n");
            }

            out.append("        jthrowable ex = (*env)->ExceptionOccurred(env);\n");
            out.append("        if (ex == NULL) {\n");
            out.append(textAlt);
            out.append("            ").append(formatOutputText(text5)).append("\n");
            out.append("        }\n");
            out.append("        (*env)->ExceptionClear(env);\n");
            out.append("        jboolean handled = JNI_FALSE;\n");
            Map map = this.session.labelIndices;

            for (TryCatchBlockNode tryCatch : text6) {
                Integer integer = (Integer) outputArg.get(tryCatch.start);
                Integer integerAlt = (Integer) outputArg.get(tryCatch.end);
                Integer integerNext = (Integer) outputArg.get(tryCatch.handler);
                if (integer == null && map != null) {
                    integer = (Integer) map.get(tryCatch.start.getLabel());
                }

                if (integerAlt == null && map != null) {
                    integerAlt = (Integer) map.get(tryCatch.end.getLabel());
                }

                if (integerNext == null && map != null) {
                    integerNext = (Integer) map.get(tryCatch.handler.getLabel());
                }

                if ((integer == null || integerAlt == null || integerNext == null) && tryCatch.type != null) {
                    AideLogger.warn(
                            "Exception handler label lookup failed for "
                                    + tryCatch.type
                                    + " at index "
                                    + text3
                                    + ": start="
                                    + integer
                                    + " end="
                                    + integerAlt
                                    + " handler="
                                    + integerNext
                                    + " [method="
                                    + this.session.currentClassName
                                    + "."
                                    + this.session.currentMethodName
                                    + "]"
                    );
                }

                if (integer != null && integerAlt != null && integerNext != null && text3 >= integer && text3 < integerAlt) {
                    if (tryCatch.type == null) {
                        out.append("        (*env)->ExceptionClear(env);\n");
                        out.append("        stack[sp++].l = ex;\n");
                        out.append("        handled = JNI_TRUE;\n");
                        out.append("        goto ").append(descriptorNameFor(tryCatch.handler)).append(";\n");
                    } else {
                        out.append("        {\n");
                        String text = "tc_name_" + Integer.toHexString((tryCatch.type + text3 + tryCatch.handler.hashCode()).hashCode());
                        int count = computeMixedHashInt(tryCatch.type, text3 ^ tryCatch.handler.hashCode() ^ 21571);
                        out.append("            static const uint8_t ").append(text).append("_enc[] = ").append(lookupOrDefault(tryCatch.type, count)).append(";\n");
                        out.append("            char *").append(text).append(" = (char*)malloc(sizeof(").append(text).append("_enc));\n");
                        out.append("            if (").append(text).append(" == NULL) {\n");
                        out.append("                (*env)->Throw(env, ex);\n");
                        out.append("                (*env)->DeleteLocalRef(env, ex);\n");
                        out.append(textAlt);
                        out.append("                ").append(formatOutputText(text5)).append("\n");
                        out.append("            }\n");
                        out.append("            aide_dec_cstr(")
                                .append(text)
                                .append(", ")
                                .append(text)
                                .append("_enc, sizeof(")
                                .append(text)
                                .append("_enc), ")
                                .append(count)
                                .append("u);\n");
                        out.append("            jclass tc_cls = (*env)->FindClass(env, ").append(text).append(");\n");
                        appendFormattedSection(out, text, "            ");
                        out.append("            if (tc_cls == NULL) {\n");
                        out.append("                if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);\n");
                        out.append("            } else {\n");
                        out.append("                jboolean match = (*env)->IsInstanceOf(env, ex, tc_cls);\n");
                        out.append("                (*env)->DeleteLocalRef(env, tc_cls);\n");
                        out.append("                if (match) {\n");
                        out.append("                    (*env)->ExceptionClear(env);\n");
                        out.append("                    stack[sp++].l = ex;\n");
                        out.append("                    handled = JNI_TRUE;\n");
                        out.append("                    goto ").append(descriptorNameFor(tryCatch.handler)).append(";\n");
                        out.append("                }\n");
                        out.append("            }\n");
                        out.append("        }\n");
                    }
                }
            }

            out.append("        if (!handled) {\n");
            out.append("            if (ex != NULL) {\n");
            out.append("                (*env)->Throw(env, ex);\n");
            out.append("                (*env)->DeleteLocalRef(env, ex);\n");
            out.append("            }\n");
            out.append(textAlt);
            out.append("            ").append(formatOutputText(text5)).append("\n");
            out.append("        }\n");
            out.append("        (*env)->DeleteLocalRef(env, ex);\n");
            out.append("    }\n");
            return out.toString();
        } else {
            StringBuilder sb = new StringBuilder(512);
            sb.append("    if ((*env)->ExceptionCheck(env)) {\n");
            if (this.vmFallbackEnabled && !this.vmFallbackPermitted) {
                sb.append("        aide_vm_shadow_sync_preserve_exception(env, aide_shadow_arrays, 16);\n");
            }

            sb.append("        jthrowable ex = (*env)->ExceptionOccurred(env);\n");
            sb.append("        if (ex == NULL) {\n");
            sb.append(textAlt);
            sb.append("            ").append(formatOutputText(text5)).append("\n");
            sb.append("        }\n");
            sb.append("        (*env)->ExceptionClear(env);\n");
            sb.append("        (*env)->Throw(env, ex);\n");
            sb.append("        (*env)->DeleteLocalRef(env, ex);\n");
            sb.append(textAlt);
            sb.append("            ").append(formatOutputText(text5)).append("\n");
            sb.append("    }\n");
            return sb.toString();
        }
    }

    public Set<String> getEmittedMethodKeys() {
        return this.emittedMethodKeys;
    }

    private void decrementSaturating() {
        this.inlineProbeBudget.updateAndGet(text4 -> Math.max(0, text4 - 1));
    }

    private String emitSetStaticFieldCall(Type type, String text) {
        return "(*env)->SetStatic" + cTypeForVoid(type) + "Field(env, " + text + "_cls, " + text + "_fid, " + text + ");";
    }

    NativeCodegenSupport.VmTierCounters getTierCounters() {
        return this.tierCounters;
    }

    private boolean scanLabelNodes(MethodAccessFlags output) {
        MethodNode methodNode = output.getMethodNode();
        if (methodNode.tryCatchBlocks != null && !methodNode.tryCatchBlocks.isEmpty()) {
            return false;
        }

        if (methodNode.instructions != null && methodNode.instructions.size() <= 5000) {
            for (AbstractInsnNode text6 = methodNode.instructions.getFirst(); text6 != null; text6 = text6.getNext()) {
                int intOpcode = text6.getOpcode();
                if (intOpcode >= 0) {
                    switch (intOpcode) {
                        case 168:
                        case 169:
                        case 186:
                        case 191:
                        case 194:
                        case 195:
                        case 197:
                            return false;
                    }
                }
            }

            return true;
        } else {
            return false;
        }
    }

    public String joinWithSeparatorSecondary(String text, String textAlt, String text2) {
        return computeMemberSha256Hex("g", text, textAlt, text2);
    }

    public int readCachedCounter() {
        return this.fallbackCount.get();
    }

    private String internalToBinaryName(String text) {
        return this.internalToBinaryNameAlt(text).replace('/', '.');
    }

    public NativeMethodRegistry getMethodRegistry() {
        return this.methodRegistry;
    }

    private boolean isEligibleMethodOrInsnAlt(MethodAccessFlags output, boolean flag) {
        MethodNode methodNode = output.getMethodNode();
        if (methodNode.instructions == null) {
            return false;
        }

        int intSize = methodNode.instructions.size();
        int count = this.config != null ? this.config.data.nativeConfig.vm.maxBytecodeSize : 65536;
        int intBound = flag ? Math.min(240, Math.max(96, count / 384)) : Math.min(80, Math.max(40, count / 1536));
        if (intSize > intBound) {
            return false;
        }

        int intCount = 0;
        int countAlt = 0;
        int countNext = flag ? 10 : 4;
        int countCur = flag ? 18 : 6;

        for (AbstractInsnNode idx = methodNode.instructions.getFirst(); idx != null; idx = idx.getNext()) {
            if (idx instanceof MethodInsnNode || idx instanceof FieldInsnNode || idx instanceof TypeInsnNode || idx instanceof LdcInsnNode) {
                if (++intCount > countNext) {
                    return false;
                }
            }

            if (idx instanceof JumpInsnNode || idx instanceof LookupSwitchInsnNode || idx instanceof TableSwitchInsnNode) {
                if (++countAlt > countCur) {
                    return false;
                }
            }
        }

        return true;
    }

    private String classNameOrFallback(ClassMetadataEntry context) {
        Map map = this.session.formatOutputText();
        if (map != null && !map.isEmpty()) {
            String name = context.getName();
            String outputArg = name.replace('/', '.');

            for (java.util.Map.Entry entry : ((java.util.Map<?, ?>) map.entrySet()).entrySet()) {
                if (name.equals(entry.getValue())) {
                    return (String) entry.getKey();
                }

                if (outputArg.equals(entry.getValue())) {
                    return ((String) entry.getKey()).replace('.', '/');
                }
            }

            return context.getName();
        } else {
            return context.getName();
        }
    }

    private boolean isEligibleMethodOrInsn(MethodAccessFlags output, MethodInsnNode call) {
        if (output != null && output.getOwnerClass() != null && call != null && call.getOpcode() == 184 && output.getOwnerClass().getName().equals(call.owner)) {
            Type type = Type.getReturnType(call.desc);
            if (type.getSort() == 10 && "java/lang/String".equals(type.getInternalName())) {
                MethodNode methodNode = output.getOwnerClass().hasMethodWithName(call.name, call.desc);
                if (methodNode != null && methodNode.instructions != null && (methodNode.access & 8) != 0) {
                    for (AbstractInsnNode idx = methodNode.instructions.getFirst(); idx != null; idx = idx.getNext()) {
                        if (idx instanceof InvokeDynamicInsnNode invokeDynamicInsnNode && StringConcatAnalyzer.computeMatchesTargetPattern(invokeDynamicInsnNode)) {
                            return true;
                        }
                    }

                    return false;
                } else {
                    return this.lookupClassEntry(call.owner, call.name, call.desc) || this.delegateTripleMatch(call.owner, call.name, call.desc);
                }
            } else {
                return false;
            }
        } else {
            return false;
        }
    }

    public NativeCompilationSession getSession() {
        return this.session;
    }

    public NativeVmCommonUtils getCommonUtils() {
        return this.commonUtils;
    }

    private String usedByIsProbeClassAlt(boolean flag) {
        StringBuilder out = new StringBuilder(4096);
        if (flag) {
            this.appendFormattedSection(out, "vis", "visit=", "generic=String");
        }

        out.append("    const jint visitor_hash = aide_jhash_ascii(\"").append(escapeJavaStringLiteral(this.internalToBinaryName("dev/aide/jvmobf/probes/VisitorProbe$1"))).append("\");\n");
        out.append("    const jint alpha_hash = aide_jhash_ascii(\"alpha\");\n");
        out.append("    const jint beta_hash = aide_jhash_ascii(\"beta\");\n");
        out.append("    const jint gamma_hash = aide_jhash_ascii(\"gamma\");\n");
        out.append("    jint acc = arg0;\n");
        out.append("    for (jint i = 0; i < 5000; i++) {\n");
        out.append("        jint r_alpha = alpha_hash ^ aide_rotl32((uint32_t)(acc + i), 5);\n");
        out.append("        jint r_beta = beta_hash ^ aide_rotl32((uint32_t)(r_alpha + 13), 4);\n");
        out.append("        jint r_gamma = gamma_hash ^ aide_rotl32((uint32_t)(r_beta + 13), 5);\n");
        out.append("        acc ^= (r_alpha ^ (r_beta ^ r_gamma));\n");
        out.append("    }\n");
        out.append("    return aide_probe_result(env, probe_result_cls_vis, probe_result_ctor_vis, \"visit=\", acc, probe_detail_vis, acc ^ visitor_hash);\n");
        return out.toString();
    }

    private boolean isStringClass(MethodAccessFlags output, MethodInsnNode call) {
        if (call == null) {
            return false;
        } else {
            return call.getOpcode() == 182 && "java/lang/String".equals(call.owner) && "length".equals(call.name) && "()I".equals(call.desc)
                    ? true
                    : this.isEligibleMethodOrInsn(output, call);
        }
    }

    private boolean isEligibleMethodOrInsn(AbstractInsnNode instruction) {
        AbstractInsnNode abstractInsnNode = this.nextRealInstruction(instruction);
        if (abstractInsnNode == null) {
            return false;
        } else if (abstractInsnNode.getOpcode() == 177) {
            return true;
        } else if (abstractInsnNode.getOpcode() == 167 && abstractInsnNode instanceof JumpInsnNode text6) {
            AbstractInsnNode outputArg = this.nextRealInstruction(text6.label);
            return outputArg != null && outputArg.getOpcode() == 177;
        } else {
            return false;
        }
    }

    private boolean isEligibleMethodOrInsn(MethodAccessFlags output, int count) {
        if (count > 8) {
            return true;
        }

        int intCount = 0;
        HashMap map = new HashMap();
        int countAlt = 0;

        for (AbstractInsnNode idx = output.getMethodNode().instructions.getFirst(); idx != null; idx = idx.getNext()) {
            if (idx instanceof LabelNode label) {
                map.put(label, countAlt);
            }

            countAlt++;
        }

        countAlt = 0;

        for (AbstractInsnNode idxAlt = output.getMethodNode().instructions.getFirst(); idxAlt != null; idxAlt = idxAlt.getNext()) {
            int intOpcode = idxAlt.getOpcode();
            if (intOpcode >= 153 && intOpcode <= 167 || intOpcode == 198 || intOpcode == 199) {
                intCount++;
                if (idxAlt instanceof JumpInsnNode jumpInsn) {
                    Integer integer = (Integer) map.get(jumpInsn.label);
                    if (integer != null && integer <= countAlt) {
                        return true;
                    }
                }
            }

            countAlt++;
        }

        return intCount > 0;
    }

    private boolean isEligibleMethodOrInsn(MethodAccessFlags output, Type type, Type[] types, List<TryCatchBlockNode> items) {
        if (type.getSort() == 10 || type.getSort() == 9) {
            return true;
        }

        if (items != null && !items.isEmpty()) {
            return true;
        }

        if (!output.isStaticFlag()) {
            return true;
        }

        for (Type typeAlt : types) {
            int intSort = typeAlt.getSort();
            if (intSort == 10 || intSort == 9 || intSort == 11) {
                return true;
            }
        }

        for (AbstractInsnNode idx = output.getMethodNode().instructions.getFirst(); idx != null; idx = idx.getNext()) {
            int intOpcode = idx.getOpcode();
            if (intOpcode == 25
                    || intOpcode == 58
                    || intOpcode == 176
                    || intOpcode == 1
                    || intOpcode == 180
                    || intOpcode == 181
                    || intOpcode == 178
                    || intOpcode == 179
                    || intOpcode == 182
                    || intOpcode == 183
                    || intOpcode == 185
                    || intOpcode == 187
                    || intOpcode == 189
                    || intOpcode == 192
                    || intOpcode == 193
                    || intOpcode == 191
                    || intOpcode == 197
                    || intOpcode == 194
                    || intOpcode == 195) {
                return true;
            }

            if (idx instanceof LdcInsnNode ldcInsn && ldcInsn.cst instanceof String) {
                return true;
            }
        }

        return false;
    }

    private boolean usedByEmitAotCoreBody(MethodAccessFlags output, Type type, Type[] types) {
        int outputArg = type.getSort();
        if (outputArg != 10 && outputArg != 9 && outputArg != 11) {
            for (Type typeAlt : types) {
                int intSort = typeAlt.getSort();
                if (intSort == 10 || intSort == 9 || intSort == 11 || intSort == 0) {
                    return false;
                }
            }

            if (output.getMethodNode().tryCatchBlocks != null && !output.getMethodNode().tryCatchBlocks.isEmpty()) {
                return false;
            }

            for (AbstractInsnNode idx = output.getMethodNode().instructions.getFirst(); idx != null; idx = idx.getNext()) {
                int intOpcode = idx.getOpcode();
                if (intOpcode >= 0) {
                    if (idx instanceof MethodInsnNode || idx instanceof FieldInsnNode || idx instanceof TypeInsnNode) {
                        return false;
                    }

                    if (idx instanceof LdcInsnNode ldcInsn
                            && !(ldcInsn.cst instanceof Integer)
                            && !(ldcInsn.cst instanceof Long)
                            && !(ldcInsn.cst instanceof Float)
                            && !(ldcInsn.cst instanceof Double)) {
                        return false;
                    }

                    switch (intOpcode) {
                        case 1:
                        case 25:
                        case 46:
                        case 47:
                        case 48:
                        case 49:
                        case 50:
                        case 51:
                        case 52:
                        case 53:
                        case 58:
                        case 79:
                        case 80:
                        case 81:
                        case 82:
                        case 83:
                        case 84:
                        case 85:
                        case 86:
                        case 168:
                        case 169:
                        case 176:
                        case 186:
                        case 190:
                        case 191:
                        case 194:
                        case 195:
                        case 197:
                            return false;
                    }
                }
            }

            return true;
        } else {
            return false;
        }
    }

    private boolean hasNoObjectOrArrayType(MethodAccessFlags output, Type type, Type[] types) {
        int outputArg = type.getSort();
        if (outputArg != 10 && outputArg != 9 && outputArg != 11) {
            for (Type typeAlt : types) {
                int intSort = typeAlt.getSort();
                if (intSort == 10 || intSort == 9 || intSort == 11) {
                    return false;
                }
            }

            for (AbstractInsnNode idx = output.getMethodNode().instructions.getFirst(); idx != null; idx = idx.getNext()) {
                int intOpcode = idx.getOpcode();
                if (intOpcode >= 0) {
                    if (idx instanceof MethodInsnNode
                            || idx instanceof FieldInsnNode
                            || idx instanceof TypeInsnNode
                            || idx instanceof LdcInsnNode
                            || idx instanceof InvokeDynamicInsnNode) {
                        return false;
                    }

                    if (intOpcode == 176) {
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
                            || intOpcode == 188
                            || intOpcode == 189
                            || intOpcode == 197) {
                        return false;
                    }

                    if (intOpcode != 177
                            && intOpcode != 172
                            && intOpcode != 173
                            && intOpcode != 174
                            && intOpcode != 175
                            && intOpcode != 0
                            && (intOpcode < 2 || intOpcode > 15)
                            && intOpcode != 16
                            && intOpcode != 17
                            && (intOpcode < 21 || intOpcode > 24)
                            && (intOpcode < 54 || intOpcode > 57)
                            && (intOpcode < 96 || intOpcode > 115)
                            && (intOpcode < 116 || intOpcode > 119)
                            && (intOpcode < 120 || intOpcode > 131)
                            && intOpcode != 132
                            && (intOpcode < 133 || intOpcode > 147)
                            && (intOpcode < 148 || intOpcode > 152)
                            && (intOpcode < 153 || intOpcode > 167)) {
                        return false;
                    }
                }
            }

            return true;
        } else {
            return false;
        }
    }

    private void appendFormattedSection(StringBuilder builder, String text, String textAlt, String text2) {
        builder.append("    static jclass probe_result_cls_").append(text).append(" = NULL;\n");
        builder.append("    static jmethodID probe_result_ctor_").append(text).append(" = NULL;\n");
        builder.append("    if (probe_result_ctor_").append(text).append(" == NULL) {\n");
        deriveIndexFromHash(builder, "probe_result_owner_" + text, this.internalToBinaryNameAlt("dev/aide/jvmobf/core/ProbeResult"), text.hashCode() ^ 5263951, "        ");
        builder.append("        jclass tmp_probe_result_").append(text).append(" = (*env)->FindClass(env, probe_result_owner_").append(text).append(");\n");
        appendFormattedSection(builder, "probe_result_owner_" + text, "        ");
        builder.append("        if (tmp_probe_result_").append(text).append(" == NULL) { return NULL; }\n");
        builder.append("        probe_result_cls_").append(text).append(" = (jclass)(*env)->NewGlobalRef(env, tmp_probe_result_").append(text).append(");\n");
        builder.append("        (*env)->DeleteLocalRef(env, tmp_probe_result_").append(text).append(");\n");
        builder.append("        if (probe_result_cls_").append(text).append(" == NULL) { return NULL; }\n");
        builder.append("        probe_result_ctor_")
                .append(text)
                .append(" = (*env)->GetMethodID(env, probe_result_cls_")
                .append(text)
                .append(", \"<init>\", \"(Ljava/lang/String;Ljava/lang/String;I)V\");\n");
        builder.append("        if (probe_result_ctor_").append(text).append(" == NULL) { return NULL; }\n");
        builder.append("    }\n");
        builder.append("    static jstring probe_detail_").append(text).append(" = NULL;\n");
        builder.append("    if (probe_detail_").append(text).append(" == NULL) {\n");
        deriveIndexFromHash(builder, "probe_detail_chars_" + text, text2, text.hashCode() ^ 4474196, "        ");
        builder.append("        jstring tmp_detail_").append(text).append(" = (*env)->NewStringUTF(env, probe_detail_chars_").append(text).append(");\n");
        appendFormattedSection(builder, "probe_detail_chars_" + text, "        ");
        builder.append("        if (tmp_detail_").append(text).append(" == NULL) { return NULL; }\n");
        builder.append("        probe_detail_").append(text).append(" = (jstring)(*env)->NewGlobalRef(env, tmp_detail_").append(text).append(");\n");
        builder.append("        (*env)->DeleteLocalRef(env, tmp_detail_").append(text).append(");\n");
        builder.append("        if (probe_detail_").append(text).append(" == NULL) { return NULL; }\n");
        builder.append("    }\n");
    }

    private boolean isSimpleValueMethod(MethodAccessFlags output, Type typeArg, Type[] types, List<TryCatchBlockNode> items) {
        if (output == null || output.getMethodNode() == null || output.getMethodNode().instructions == null) {
            return false;
        }

        if (!output.isStaticFlag()) {
            return false;
        }

        int count = typeArg.getSort();
        if (count == 10 || count == 9 || count == 11) {
            return false;
        }

        if (items != null && !items.isEmpty()) {
            return false;
        }

        for (Type typeAlt : types) {
            int intSort = typeAlt.getSort();
            if (intSort == 10 || intSort == 9 || intSort == 11) {
                return false;
            }
        }

        boolean booleanFlag = false;

        for (AbstractInsnNode idx = output.getMethodNode().instructions.getFirst(); idx != null; idx = idx.getNext()) {
            int intOpcode = idx.getOpcode();
            if (intOpcode >= 0) {
                if (idx instanceof MethodInsnNode methodInsn) {
                    if (!this.computeMatchesTargetPattern(idx, output)) {
                        return false;
                    }

                    for (Type typeNext : Type.getArgumentTypes(methodInsn.desc)) {
                        int intSort = typeNext.getSort();
                        if (intSort == 10 || intSort == 9 || intSort == 11) {
                            return false;
                        }
                    }

                    booleanFlag = true;
                } else if (idx instanceof FieldInsnNode fieldInsn) {
                    if (intOpcode != 178 && intOpcode != 179) {
                        return false;
                    }

                    Type type = Type.getType(fieldInsn.desc);
                    int countAlt = type.getSort();
                    if (countAlt == 10 || countAlt == 9 || countAlt == 11) {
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
    }

    private boolean computeMatchesTargetPattern(AbstractInsnNode instruction, MethodAccessFlags output) {
        return instruction instanceof MethodInsnNode text6 && instruction.getOpcode() == 184
                ? text6.owner.equals(output.getOwnerClass().getName()) && text6.name.equals(output.getMethodNode().name) && text6.desc.equals(output.getMethodNode().desc) && this.isEligibleMethodOrInsn(instruction)
                : false;
    }

    public String formatOutputText(ClassMetadataEntry context, MethodAccessFlags output) {
        String text6 = context.getName();
        if (this.computeMatchesTargetPattern(text6)) {
            return "";
        }

        String outputArg = text6 + Main.runtimeMemberNames[4] + output.getMethodNode().name + output.getMethodNode().desc;
        if (!this.emittedMethodKeys.add(outputArg)) {
            AideLogger.warn("Duplicate method generation detected, skipping: " + outputArg);
            return "";
        }

        if (this.methodRegistry.isRegistered(text6, output.getMethodNode().name, output.getMethodNode().desc)) {
            return "";
        }

        int intSize = output.getMethodNode().instructions.size();
        Type typeAlt = Type.getReturnType(output.getMethodDescriptor());
        Type[] types = Type.getArgumentTypes(output.getMethodDescriptor());
        String text = this.classNameOrFallback(context);
        String textAlt = this.resolveProtectorOutput(text, output);
        String textNext = output.getMethodDescriptor();
        boolean flag = this.hasNoObjectOrArrayType(output, typeAlt, types) && this.isEligibleMethodOrInsnAlt(output, typeAlt, types, output.getMethodNode().tryCatchBlocks);
        if (flag) {
            this.fallbackCount.incrementAndGet();
        }

        ObfuscatorConfig configAlt = this.session.getConfig();
        boolean entryName = this.delegateTripleMatch(context.getName(), output.getMethodNode().name, output.getMethodNode().desc, textAlt);
        boolean flagAlt = this.isAideImplClass(text);
        boolean flagNext = !flagAlt && !flag && !entryName && configAlt.data.nativeConfig.vm.enable && configAlt.isVmMethodIncluded(text, textAlt, textNext);
        boolean flagCur = this.hasNoVoidReferenceType(typeAlt, types);
        boolean flagPrev = flagNext && flagCur;
        boolean flagExtra = configAlt.data.nativeConfig.vm.strictLift && !flagAlt;
        boolean flagWork = !entryName
                && !flagAlt
                && flagCur
                && configAlt.data.nativeConfig.vm.enable
                && configAlt.data.nativeConfig.vm.autoHotspots
                && !flagPrev
                && !flag
                && !this.hasNoObjectOrArrayType(output, typeAlt, types)
                && this.scoreSuspiciousName(text, textAlt, textNext, output);
        if (flagPrev || !flag && flagWork) {
            if (flagWork) {
                AideLogger.info("VM auto-hotspot: {}#{}{}", text, textAlt, textNext);
            }

            String textCur = this.emitAotCoreBody(context, output);
            if (textCur != null) {
                return textCur;
            }

            if (flagExtra) {
                String textPrev = this.stackVmEmitter != null ? this.stackVmEmitter.getLastFailureReason() : "VM generator unavailable";
                if (!isTooLarge(textPrev)) {
                    throw new IllegalStateException("VM lift failed for " + text + "#" + textAlt + textNext + ": " + textPrev);
                }

                AideLogger.warn("VM lift capacity limit reached for {}#{}{}; continuing as plain native.", text, textAlt, textNext);
            }

            AideLogger.debug("VM lift failed for {}#{} — falling back to plain native", context.getName(), output.getMethodName());
        }

        int count = Math.max(2048, intSize * 100);
        StringBuilder out = new StringBuilder(count);
        String entryNameAlt = computeMemberSha256Hex("f", context.getName(), output.getMethodNode().name, output.getMethodNode().desc);
        String entryNameNext = this.joinWithSeparatorSecondary(context.getName(), output.getMethodNode().name, output.getMethodNode().desc);
        int countAlt = Math.abs(entryNameAlt.hashCode()) % 9999 + 1;
        String textExtra = output.isStaticFlag() ? "jclass" : "jobject";
        out.append("__attribute__((visibility(\"hidden\"), used)) ")
                .append(voidTypeName(typeAlt))
                .append(" JNICALL ")
                .append(entryNameAlt)
                .append("(JNIEnv *env, ")
                .append(textExtra)
                .append(" thiz");

        for (int idx = 0; idx < types.length; idx++) {
            out.append(", ").append(voidTypeName(types[idx])).append(" arg").append(idx);
        }

        out.append(") {\n");
        out.append("    log_debug(\"n:e\\n\");\n");
        StringBuilder sb = new StringBuilder(256);
        sb.append("__attribute__((visibility(\"hidden\"), used)) ")
                .append(voidTypeName(typeAlt))
                .append(" JNICALL ")
                .append(entryNameAlt)
                .append("(JNIEnv *env, ")
                .append(textExtra)
                .append(" thiz");

        for (int idxAlt = 0; idxAlt < types.length; idxAlt++) {
            sb.append(", ").append(voidTypeName(types[idxAlt])).append(" arg").append(idxAlt);
        }

        sb.append(");\n");
        this.shardManager.appendForwardDeclaration(sb.toString());
        StringBuilder sbAlt = new StringBuilder(256);
        sbAlt.append("__attribute__((visibility(\"hidden\"), used)) ")
                .append(voidTypeName(typeAlt))
                .append(" ")
                .append(entryNameNext)
                .append("(JNIEnv *env, ")
                .append(textExtra)
                .append(" thiz");

        for (int idxNext = 0; idxNext < types.length; idxNext++) {
            sbAlt.append(", ").append(voidTypeName(types[idxNext])).append(" arg").append(idxNext);
        }

        sbAlt.append(");\n");
        this.shardManager.appendForwardDeclaration(sbAlt.toString());
        this.methodRegistry.registerMember(context.getName(), output.getMethodNode().name, output.getMethodNode().desc, entryNameAlt, output.isStaticFlag());
        out.append(this.antiDebugThresholdTable.renderConfigThresholdGuard(voidTypeName(typeAlt)));
        out.append("    const int aide_method_variant_id = ").append(countAlt).append(";\n");
        out.append("    (void)aide_method_variant_id;\n");
        int countNext = output.getMethodNode().maxStack;
        int countCur = output.getMethodNode().maxLocals;
        int countPrev = Math.max(countNext * 4 + 100, 256);
        int countExtra = Math.max(countCur, locateOperandIndex(output.isStaticFlag(), types));
        int countWork = Math.max(countCur * 3 + 100, Math.max(countExtra + 32, 128));
        countPrev = Math.min(countPrev, 8192);
        countWork = Math.min(Math.max(countWork, countExtra + 32), 65535);
        out.append("    // Stack/Locals bounds: maxStack=").append(countPrev).append(", maxLocals=").append(countWork).append("\n");
        InsnList insns = output.getMethodNode().instructions;
        List items = output.getMethodNode().tryCatchBlocks;
        boolean flagTemp = !flag && this.isEligibleMethodOrInsn(output, typeAlt, types, items);
        StringBuilder sbNext = new StringBuilder(512);
        if (!flag) {
            sbNext.append("    StackValue stack[").append(countPrev).append("];\n");
            sbNext.append("    StackValue locals[").append(countWork).append("];\n");
            sbNext.append("    aide_vm_shadow_array aide_shadow_arrays[16];\n");
            sbNext.append("    for (int _sai = 0; _sai < 16; _sai++) aide_vm_shadow_init(&aide_shadow_arrays[_sai]);\n");
            sbNext.append("    const int maxStack = ").append(countPrev).append(";\n");
            sbNext.append("    const int maxLocals = ").append(countWork).append(";\n");
            sbNext.append("    int sp = 0;\n");
        }

        if (flagTemp) {
            int intBound = Math.min(65535, Math.max(4096, intSize * 32 + 2048));
            sbNext.append("    if ((*env)->PushLocalFrame(env, ").append(intBound).append(") != JNI_OK) {\n");
            sbNext.append("        log_debug(\"n:f\\n\");\n");
            if (typeAlt.getSort() == 0) {
                sbNext.append("        return;\n");
            } else {
                sbNext.append("        return 0;\n");
            }

            sbNext.append("    }\n");
        }

        int intCount = 0;
        if (!output.isStaticFlag()) {
            sbNext.append("    if (thiz == NULL) {\n");
            sbNext.append("        log_debug(\"n:t\\n\");\n");
            if (flagTemp) {
                sbNext.append("        (*env)->PopLocalFrame(env, NULL);\n");
            }

            sbNext.append("        return").append(typeAlt.getSort() == 0 ? "" : " 0").append(";\n");
            sbNext.append("    }\n");
            if (!flag) {
                sbNext.append("    locals[").append(intCount++).append("].l = (*env)->NewLocalRef(env, thiz);\n");
            }
        }

        if (!flag) {
            for (int idxCur = 0; idxCur < types.length; idxCur++) {
                Type type = types[idxCur];
                String textWork = descriptorLetterForSort(type);
                if (type.getSort() != 10 && type.getSort() != 9) {
                    sbNext.append("    locals[").append(intCount).append("].").append(textWork).append(" = arg").append(idxCur).append(";\n");
                } else {
                    sbNext.append("    locals[")
                            .append(intCount)
                            .append("].l = arg")
                            .append(idxCur)
                            .append(" == NULL ? NULL : (*env)->NewLocalRef(env, arg")
                            .append(idxCur)
                            .append(");\n");
                }

                intCount += type.getSize();
                if (intCount >= countWork) {
                    AideLogger.error("Method local slot count exceeds native frame limit: " + outputArg);
                    return "";
                }
            }
        }

        sbNext.append("\n");
        out.append(sbNext);
        String entryNameCur = context.getName() + "#" + output.getMethodName() + "#" + output.getMethodDescriptor();

        Frame[] frameArray;
        try {
            frameArray = resolveBasicValue(entryNameCur, context.getName(), output.getMethodNode());
        } catch (AnalyzerException ex) {
            AideLogger.warn("Stack analysis failed for {}: {}. Skipping native compilation.", output.getMethodName(), ex.getMessage());
            return null;
        }

        this.session.currentFrames = frameArray;
        Map<LabelNode, Integer> map = new HashMap<>();
        HashMap mapAlt = new HashMap();
        int countTemp = 0;

        for (AbstractInsnNode insn : insns) {
            if (insn instanceof LabelNode label) {
                map.put(label, countTemp);
                Label labelAlt = label.getLabel();
                if (labelAlt != null) {
                    mapAlt.put(labelAlt, countTemp);
                }
            }

            countTemp++;
        }

        this.session.activeTryCatchBlocks = output.getMethodNode().tryCatchBlocks;
        this.session.labelNodeIndices = map;
        this.session.labelIndices = mapAlt;
        this.session.currentClassName = context.getName();
        this.session.currentMethodName = output.getMethodName();
        this.session.currentClassEntry = context;
        boolean flagSub = this.preferRegisterVm;
        boolean flagInner = this.vmFallbackEnabled;
        Map mapNext = this.commonUtils.getCachedClassRefs();
        String textTemp = this.commonUtils.getLastErrorMessage();
        this.preferRegisterVm = flagTemp;
        this.vmFallbackEnabled = !flag;
        this.commonUtils.setStrictModeEnabled(flagTemp);
        this.commonUtils.setAntiDebugEnabled(this.vmFallbackEnabled);
        boolean flagOuter = flag;
        boolean flagAux = !flagOuter && this.isSimpleValueMethod(output, typeAlt, types, items);
        Map mapCur = flagAux ? this.staticFieldCacheMap(context, output) : Map.of();
        String textSub = this.emitTextField(mapCur, typeAlt, "    ");
        String textInner = this.normalizeTextOrCheckBlank(mapCur, "    ");
        this.commonUtils.assignLocalMapNullSafe(mapCur);
        this.commonUtils.storeTextOrEmpty(textInner);
        StringBuilder sbCur = new StringBuilder(insns.size() * 50);
        int countSub = 0;
        HashSet seen = new HashSet();
        if (flagOuter) {
            sbCur.append("    ");
            if (typeAlt.getSort() != 0) {
                sbCur.append("return ");
            }

            sbCur.append(entryNameNext).append("(env, thiz");

            for (int idxPrev = 0; idxPrev < types.length; idxPrev++) {
                sbCur.append(", arg").append(idxPrev);
            }

            sbCur.append(");\n");
        } else {
            if (flagAux) {
                sbCur.append("CORE_START_:; \n");
            }

            for (AbstractInsnNode insnAlt : insns) {
                if (insnAlt instanceof LabelNode) {
                    String textOuter = descriptorNameFor((LabelNode) insnAlt);
                    if (!seen.contains(textOuter)) {
                        sbCur.append(textOuter).append(":; \n");
                        seen.add(textOuter);
                    }
                }

                for (Map.Entry<LabelNode, Integer> entry : map.entrySet()) {
                    if ((Integer) entry.getValue() == countSub && entry.getKey() != insnAlt) {
                        String textAux = descriptorNameFor((LabelNode) entry.getKey());
                        if (!seen.contains(textAux)) {
                            sbCur.append(textAux).append(":; \n");
                            seen.add(textAux);
                        }
                    }
                }

                if (flagAux && this.computeMatchesTargetPattern(insnAlt, output)) {
                    this.appendFormattedSection((MethodInsnNode) insnAlt, sbCur);
                    countSub++;
                } else {
                    String entryNamePrev = this.commonUtils.emitMethodDispatch(insnAlt, map, countSub, typeAlt, frameArray, items, context.getName(), output.getMethodNode().name, output.getMethodNode().desc);
                    sbCur.append(entryNamePrev);
                    countSub++;
                }
            }
        }

        int countInner = flagOuter ? Math.max(1, countNext) : countPrev;
        int countOuter = flagOuter ? Math.max(1, countCur) : countWork;
        String textFirst = this.formatOutputText(context, output, entryNameNext, entryNameAlt, typeAlt, types, countInner, countOuter, insns, map, frameArray, items, flagOuter);
        out.append(textSub);
        out.append(sbCur);
        if (flagTemp) {
            out.append("    if ((*env)->ExceptionCheck(env)) {\n");
            out.append("        log_debug(\"n:x\\n\");\n");
            if (!flag) {
                out.append("        aide_vm_shadow_sync_preserve_exception(env, aide_shadow_arrays, 16);\n");
            }

            out.append("        (*env)->PopLocalFrame(env, NULL);\n");
            if (typeAlt.getSort() == 0) {
                out.append("        return;\n");
            } else {
                out.append("        return 0;\n");
            }

            out.append("    }\n");
        }

        if (flagOuter) {
            if (flagTemp) {
                out.append("    (*env)->PopLocalFrame(env, NULL);\n");
            }

            out.append(textInner);
            if (typeAlt.getSort() == 0) {
                out.append("    return;\n");
            } else {
                out.append("    return 0;\n");
            }
        } else if (typeAlt.getSort() == 10 || typeAlt.getSort() == 9) {
            out.append("    jobject ret_val = NULL;\n");
            out.append("    if (sp > 0 && sp <= maxStack) {\n");
            out.append("        ret_val = stack[sp-1].l;\n");
            out.append("    }\n");
            out.append("    aide_vm_shadow_sync_preserve_exception(env, aide_shadow_arrays, 16);\n");
            out.append(textInner);
            out.append("    return (*env)->PopLocalFrame(env, ret_val);\n");
        } else if (typeAlt.getSort() == 0) {
            out.append("    aide_vm_shadow_sync_preserve_exception(env, aide_shadow_arrays, 16);\n");
            if (flagTemp) {
                out.append("    (*env)->PopLocalFrame(env, NULL);\n");
            }

            out.append(textInner);
            out.append("    return;\n");
        } else {
            String textSecond = descriptorLetterForSort(typeAlt);
            String textThird = voidTypeName(typeAlt);
            out.append("    ").append(textThird).append(" ret_val = 0;\n");
            out.append("    if (sp > 0 && sp <= maxStack) {\n");
            out.append("        ret_val = ").append(castToPrimitive(typeAlt, "stack[sp-1]." + textSecond)).append(";\n");
            out.append("    }\n");
            out.append("    aide_vm_shadow_sync_preserve_exception(env, aide_shadow_arrays, 16);\n");
            if (flagTemp) {
                out.append("    (*env)->PopLocalFrame(env, NULL);\n");
            }

            out.append(textInner);
            out.append("    return ret_val;\n");
        }

        out.append("}\n\n");
        this.preferRegisterVm = flagSub;
        this.vmFallbackEnabled = flagInner;
        this.commonUtils.setStrictModeEnabled(flagSub);
        this.commonUtils.setAntiDebugEnabled(flagInner);
        this.commonUtils.assignLocalMapNullSafe(mapNext);
        this.commonUtils.storeTextOrEmpty(textTemp);
        out.append(textFirst);
        String textFourth = out.toString();

        try {
            this.shardManager.writeMethodBodyToCurrentShard(textFourth);
        } catch (IOException ioEx) {
            throw new RuntimeException(
                    "Failed to write method to temp file for " + this.classNameOrFallback(context) + "#" + this.resolveProtectorOutput(this.classNameOrFallback(context), output) + output.getMethodDescriptor() + ": " + ioEx.getMessage(),
                    ioEx
            );
        }

        this.methodRegistry.registerMember(context.getName(), output.getMethodNode().name, output.getMethodNode().desc, entryNameAlt, output.isStaticFlag());
        return textFourth;
    }

    private String emitAotCoreBody(ClassMetadataEntry context, MethodAccessFlags output) {
        if (this.stackVmEmitter == null) {
            return null;
        }

        String text6 = computeMemberSha256Hex("f", context.getName(), output.getMethodNode().name, output.getMethodNode().desc);
        String outputArg = this.joinWithSeparatorSecondary(context.getName(), output.getMethodNode().name, output.getMethodNode().desc);
        String textAlt = text6 + "_aot_core";
        String entryName = context.getName() + "#" + output.getMethodName() + "#" + output.getMethodDescriptor();

        Frame[] frameArray;
        try {
            frameArray = resolveBasicValue(entryName, context.getName(), output.getMethodNode());
        } catch (AnalyzerException ex) {
            if (this.stackVmEmitter != null) {
                this.stackVmEmitter.setUnknownLabel("frame analysis failed: " + ex.getMessage());
            }

            return null;
        }

        this.session.currentFrames = frameArray;
        this.session.activeTryCatchBlocks = output.getMethodNode().tryCatchBlocks;
        this.session.labelNodeIndices = Collections.emptyMap();
        this.session.currentClassName = context.getName();
        this.session.currentMethodName = output.getMethodName();
        this.session.currentClassEntry = context;
        int count = this.usedByEmitAotCoreBody(text6);
        Type type = Type.getReturnType(output.getMethodDescriptor());
        Type[] types = Type.getArgumentTypes(output.getMethodDescriptor());
        boolean flag = this.usedByEmitAotCoreBody(output, type, types);
        boolean flagAlt = this.scanLabelNodes(output);
        boolean flagNext = this.isShortName(output);
        boolean flagCur = !flagNext && this.isEligibleMethodOrInsn(output, flag);
        boolean flagPrev = this.isEligibleMethodOrInsnAlt(output, flag);
        String textNext = null;
        String textCur = null;
        int[] intArray = this.emitNodeByKind(output, count, flag, flagAlt, flagPrev);
        int countAlt = -1;
        boolean flagExtra = false;

        for (int countNext : intArray) {
            boolean booleanFlag = false;
            boolean flagWork = false;

            try {
                switch (countNext) {
                    case 0:
                        if (this.stackVmEmitter != null) {
                            textNext = this.stackVmEmitter.usedByEmitAotCoreBody(context, output, this.session, this.shardManager, this.commonUtils, frameArray, text6);
                        }
                        break;
                    case 1:
                        if (this.dataFlowVmEmitter != null && flagCur && this.isOperationBudgetExhaustedAlt()) {
                            booleanFlag = true;
                            flagExtra = true;
                            textNext = this.dataFlowVmEmitter.inspectMethodNode(context, output, this.session, this.shardManager, this.commonUtils, frameArray, text6);
                            if (textNext == null) {
                                this.usedByEmitAotCoreBody();
                                booleanFlag = false;
                            }
                        }
                        break;
                    case 2:
                        if (this.registerVmEmitter != null) {
                            textNext = this.registerVmEmitter.usedByEmitAotCoreBody(context, output, this.session, this.shardManager, this.commonUtils, frameArray, text6);
                        }
                        break;
                    case 3:
                        if (this.dfgEmitter != null) {
                            textNext = this.dfgEmitter.usedByEmitAotCoreBody(context, output, this.session, this.shardManager, this.commonUtils, frameArray, text6);
                        }
                        break;
                    case 4:
                        if (this.vflagsVmEmitter != null && this.usedByEmitAotCoreBodySecondary()) {
                            flagWork = true;
                            textNext = this.vflagsVmEmitter.sampleMethodUnderGuard(context, output, this.session, this.shardManager, this.commonUtils, frameArray, text6);
                            if (textNext == null) {
                                this.decrementSaturating();
                                flagWork = false;
                            }
                        }
                }
            } catch (RuntimeException exAlt) {
                if (booleanFlag) {
                    this.usedByEmitAotCoreBody();
                }

                if (flagWork) {
                    this.decrementSaturating();
                }

                String entryNameAlt = "VM type "
                        + countNext
                        + " failed for "
                        + context.getName()
                        + "."
                        + output.getMethodName()
                        + output.getMethodDescriptor()
                        + ": "
                        + AideLogger.getThrowableDetail(exAlt);
                textCur = entryNameAlt;
                AideLogger.debug(entryNameAlt);
                textNext = null;
            }

            if (textNext != null) {
                countAlt = countNext;
                break;
            }
        }

        if (textNext == null && !flagExtra && flagAlt && !flagNext && this.dataFlowVmEmitter != null && this.isOperationBudgetExhausted()) {
            try {
                textNext = this.dataFlowVmEmitter.inspectMethodNode(context, output, this.session, this.shardManager, this.commonUtils, frameArray, text6);
                if (textNext != null) {
                    countAlt = 1;
                } else {
                    this.usedByEmitAotCoreBodyAlt();
                }
            } catch (RuntimeException exNext) {
                this.usedByEmitAotCoreBodyAlt();
                String text = "VM rescue StackVM-B failed for " + context.getName() + "." + output.getMethodName() + output.getMethodDescriptor() + ": " + AideLogger.getThrowableDetail(exNext);
                textCur = text;
                AideLogger.debug(text);
                textNext = null;
            }
        }

        if (textNext == null) {
            if (this.stackVmEmitter != null && "none".equals(this.stackVmEmitter.getLastFailureReason())) {
                this.stackVmEmitter.setUnknownLabel(textCur != null ? textCur : "all VM backends returned no code");
            }

            return null;
        } else {
            StringBuilder out = new StringBuilder(256);
            Type typeAlt = Type.getReturnType(output.getMethodDescriptor());
            Type[] typeArray = Type.getArgumentTypes(output.getMethodDescriptor());
            String textPrev = output.isStaticFlag() ? "jclass" : "jobject";
            out.append("__attribute__((visibility(\"hidden\"), used)) ")
                    .append(voidTypeName(typeAlt))
                    .append(" JNICALL ")
                    .append(text6)
                    .append("(JNIEnv *env, ")
                    .append(textPrev)
                    .append(" thiz");

            for (int idx = 0; idx < typeArray.length; idx++) {
                out.append(", ").append(voidTypeName(typeArray[idx])).append(" arg").append(idx);
            }

            out.append(");\n");
            this.shardManager.appendForwardDeclaration(out.toString());
            StringBuilder sb = new StringBuilder(256);
            sb.append("__attribute__((visibility(\"hidden\"), used)) ")
                    .append(voidTypeName(typeAlt))
                    .append(" ")
                    .append(outputArg)
                    .append("(JNIEnv *env, ")
                    .append(textPrev)
                    .append(" thiz");

            for (int idxAlt = 0; idxAlt < typeArray.length; idxAlt++) {
                sb.append(", ").append(voidTypeName(typeArray[idxAlt])).append(" arg").append(idxAlt);
            }

            sb.append(");\n");
            this.shardManager.appendForwardDeclaration(sb.toString());
            this.methodRegistry.registerMember(context.getName(), output.getMethodNode().name, output.getMethodNode().desc, text6, output.isStaticFlag());
            StringBuilder sbAlt = new StringBuilder(256);
            sbAlt.append("__attribute__((visibility(\"hidden\"), used)) ")
                    .append(voidTypeName(typeAlt))
                    .append(" ")
                    .append(outputArg)
                    .append("(JNIEnv *env, ")
                    .append(textPrev)
                    .append(" thiz");

            for (int idxNext = 0; idxNext < typeArray.length; idxNext++) {
                sbAlt.append(", ").append(voidTypeName(typeArray[idxNext])).append(" arg").append(idxNext);
            }

            sbAlt.append(") {\n");
            String textExtra = this.isProbeClass(this.classNameOrFallback(context), this.resolveProtectorOutput(this.classNameOrFallback(context), output), output.getMethodDescriptor(), output, typeAlt, true);
            if (textExtra != null) {
                sbAlt.append(textExtra);
            } else {
                sbAlt.append("    ");
                if (typeAlt.getSort() != 0) {
                    sbAlt.append("return ");
                }

                boolean flagTemp = countAlt == 0 && !this.isInvokePackage(output.getMethodNode());
                sbAlt.append(flagTemp ? textAlt : text6).append("(env, thiz");

                for (int idxCur = 0; idxCur < typeArray.length; idxCur++) {
                    sbAlt.append(", arg").append(idxCur);
                }

                sbAlt.append(");\n");
                if (typeAlt.getSort() == 0) {
                    sbAlt.append("    return;\n");
                }
            }

            sbAlt.append("}\n\n");
            textNext = textNext + sbAlt;

            try {
                this.shardManager.writeMethodBodyToCurrentShard(textNext);
            } catch (IOException ioEx) {
                throw new RuntimeException(
                        "Failed to write VM method to temp file for "
                                + this.classNameOrFallback(context)
                                + "#"
                                + this.resolveProtectorOutput(this.classNameOrFallback(context), output)
                                + output.getMethodDescriptor()
                                + ": "
                                + ioEx.getMessage(),
                        ioEx
                );
            }

            this.methodRegistry.registerMember(context.getName(), output.getMethodNode().name, output.getMethodNode().desc, text6, output.isStaticFlag());
            return textNext;
        }
    }

    public String normalizeTextOrCheckBlank(Map<NativeVmCommonUtils.MethodSignatureRef, NativeVmCommonUtils.LocalVarDescriptor> text3, String text5) {
        if (text3 != null && !text3.isEmpty()) {
            StringBuilder out = new StringBuilder(text3.size() * 128);

            for (NativeVmCommonUtils.LocalVarDescriptor localVarDescriptor : text3.values()) {
                out.append(text5).append(this.emitSetStaticFieldCall(localVarDescriptor.type(), localVarDescriptor.varName())).append("\n");
            }

            return out.toString();
        } else {
            return "";
        }
    }

    private String formatOutputText(boolean flag) {
        StringBuilder out = new StringBuilder(4096);
        String text6 = this.formatOutputText("dev/aide/jvmobf/fixtures/OuterFixture$StaticNested");
        if (flag) {
            this.appendFormattedSection(out, "inner", "inner=", "nested=" + text6);
        }

        out.append("    const jint base = arg0 & 255;\n");
        out.append("    const jint name_hash = aide_jhash_ascii(\"inner-probe\");\n");
        out.append("    const jint nested_name_len = ").append(text6.length()).append(";\n");
        out.append("    jint acc = arg0;\n");
        out.append("    for (jint i = 0; i < 6000; i++) {\n");
        out.append("        jint inner = (base * 31 + name_hash) ^ (jint)aide_reverse32((uint32_t)(acc + i));\n");
        out.append("        acc ^= inner;\n");
        out.append("        uint32_t bc = (uint32_t)(acc ^ i);\n");
        out.append("        bc = bc - ((bc >> 1) & 0x55555555u);\n");
        out.append("        bc = (bc & 0x33333333u) + ((bc >> 2) & 0x33333333u);\n");
        out.append("        jint bit_count = (jint)((((bc + (bc >> 4)) & 0x0F0F0F0Fu) * 0x01010101u) >> 24);\n");
        out.append("        acc += bit_count * 257 + nested_name_len;\n");
        out.append("    }\n");
        out.append("    return aide_probe_result(env, probe_result_cls_inner, probe_result_ctor_inner, \"inner=\", acc, probe_detail_inner, acc);\n");
        return out.toString();
    }

    private boolean scoreOrWalk(MethodAccessFlags output, Type type, Type[] types, int count, String text, String textArg, String text2) {
        return !this.scoreSuspiciousName(text, textArg, text2, output) ? true : this.isEligibleMethodOrInsn(output, count);
    }

    static final class VmTierCounters {
        final AtomicInteger counterQuaternary;
        final AtomicInteger counter;
        final Set<String> trackedKeys = ConcurrentHashMap.newKeySet();
        final AtomicInteger counterSecondary;
        final AtomicInteger counterBackup;
        final AtomicInteger counterAuxiliary;
        final Set<String> trackedKeysSecondary = ConcurrentHashMap.newKeySet();
        final AtomicInteger counterTertiary;

        VmTierCounters() {
            this.counterAuxiliary = new AtomicInteger();
            this.counterBackup = new AtomicInteger();
            this.counterSecondary = new AtomicInteger();
            this.counter = new AtomicInteger();
            this.counterQuaternary = new AtomicInteger();
            this.counterTertiary = new AtomicInteger();
        }
    }

}
