package dev.aide.vm;

import dev.aide.Main;
import dev.aide.ObfuscatorConfig;
import dev.aide.antirev.AntiDebugThresholdTable;
import dev.aide.model.ClassMetadataEntry;
import dev.aide.nativegen.NativeCodegenSupport;
import dev.aide.nativegen.NativeCompilationSession;
import dev.aide.nativegen.NativeStringObfuscator;
import org.jetbrains.annotations.NotNull;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.*;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.Frame;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

public class NativeVmCommonUtils {
    private final AntiDebugThresholdTable stateValue;
    private final AtomicInteger counter;
    private final ObfuscatorConfig config;
    private final NativeCodegenSupport stateValueSecondary;
    private final AtomicInteger counterSecondary;
    private final NativeCompilationSession session;
    private boolean antiDebugEnabled;
    private String lastErrorMessage;
    private boolean strictModeEnabled = true;
    private boolean exceptionCheckEnabled;
    private Map<NativeVmCommonUtils.MethodSignatureRef, NativeVmCommonUtils.LocalVarDescriptor> cachedClassRefs = Collections.emptyMap();

    public NativeVmCommonUtils(NativeCompilationSession nativeCompilationSession, ObfuscatorConfig configAlt, NativeCodegenSupport nativeCodegenSupport, AtomicInteger atomicInteger, AtomicInteger atomicIntegerAlt) {
        this.lastErrorMessage = "";
        this.session = nativeCompilationSession;
        this.config = configAlt;
        this.stateValueSecondary = nativeCodegenSupport;
        this.stateValue = nativeCodegenSupport.getAntiDebugThresholdTable();
        this.counterSecondary = atomicInteger == null ? new AtomicInteger() : atomicInteger;
        this.counter = atomicIntegerAlt == null ? new AtomicInteger() : atomicIntegerAlt;
    }

    public NativeVmCommonUtils(NativeCompilationSession nativeCompilationSession, ObfuscatorConfig configAlt, NativeCodegenSupport nativeCodegenSupport) {
        this(nativeCompilationSession, configAlt, nativeCodegenSupport, null, null);
    }

    private static String formatOutputText(Type type) {
        return switch (type.getSort()) {
            case 1 -> "z";
            case 2 -> "c";
            case 3 -> "b";
            case 4 -> "s";
            case 5 -> "i";
            case 6 -> "f";
            case 7 -> "j";
            case 8 -> "d";
            default -> "l";
        };
    }

    private static String foldRotatedIndex(int count, int countAlt, String... strings) {
        int countNext = Math.floorMod(Integer.rotateLeft(count * -1640531535, 7) ^ count >>> 11, countAlt);
        return strings[Math.min(countNext, strings.length - 1)];
    }

    private static String mbaExprForAdd(String text, String textAlt, String text2, int count) {
        String textNext = switch (text2) {
            case "iadd" -> foldRotatedIndex(
                    count,
                    5,
                    "(" + text + " + " + textAlt + ")",
                    "((" + text + " ^ " + textAlt + ") + ((" + text + " & " + textAlt + ") << 1))",
                    "((" + text + " | " + textAlt + ") + (" + text + " & " + textAlt + "))",
                    "(((" + text + " | " + textAlt + ") << 1) - (" + text + " ^ " + textAlt + "))",
                    "((" + text + " - (~" + textAlt + ")) - 1u)"
            );
            case "isub" -> foldRotatedIndex(
                    count,
                    3,
                    "(" + text + " - " + textAlt + ")",
                    "((" + text + " ^ " + textAlt + ") - ((~" + text + " & " + textAlt + ") << 1))",
                    "(" + text + " + (~" + textAlt + ") + 1u)"
            );
            case "iand" -> foldRotatedIndex(
                    count,
                    3,
                    "(" + text + " & " + textAlt + ")",
                    "((" + text + " + " + textAlt + ") - (" + text + " | " + textAlt + "))",
                    "((" + text + " | " + textAlt + ") - (" + text + " ^ " + textAlt + "))"
            );
            case "ior" -> foldRotatedIndex(
                    count,
                    4,
                    "(" + text + " | " + textAlt + ")",
                    "((" + text + " ^ " + textAlt + ") + (" + text + " & " + textAlt + "))",
                    "((" + text + " + " + textAlt + ") - (" + text + " & " + textAlt + "))",
                    "(" + text + " + (~" + text + " & " + textAlt + "))"
            );
            case "ixor" -> foldRotatedIndex(
                    count,
                    5,
                    "(" + text + " ^ " + textAlt + ")",
                    "((" + text + " | " + textAlt + ") - (" + text + " & " + textAlt + "))",
                    "((" + text + " | " + textAlt + ") & ~(" + text + " & " + textAlt + "))",
                    "((" + text + " & ~" + textAlt + ") | (~" + text + " & " + textAlt + "))",
                    "((" + text + " + " + textAlt + ") - 2u * (" + text + " & " + textAlt + "))"
            );
            case "imul" ->
                    foldRotatedIndex(count, 3, "(" + text + " * " + textAlt + ")", "(" + text + " * " + textAlt + ")", "(" + text + " * " + textAlt + ")");
            default -> "(" + text + " + " + textAlt + ")";
        };
        return emitMbaProductForm(textNext, text, textAlt, count);
    }

    private static String emitOpaqueZeroPredicate(String textAlt, String text2, String text3, int count) {
        String text = "(((" + text2 + " * (" + text2 + " + 1ULL)) & 1ULL) ^ ((" + text3 + " * (" + text3 + " + 1ULL)) & 1ULL))";

        return switch (Math.floorMod(count ^ count >>> 13, 4)) {
            case 0 -> "(uint64_t)((" + textAlt + ") + " + text + ")";
            case 1 ->
                    "(uint64_t)((((" + textAlt + ") * 0x9E3779B97F4A7C15ULL) * 0xF1DE83E19937733DULL) ^ " + text + ")";
            case 2 ->
                    "(uint64_t)((((" + textAlt + ") ^ 0xA5A5C3D1D6E8FEB8ULL) ^ 0xA5A5C3D1D6E8FEB8ULL) + " + text + ")";
            default ->
                    "(uint64_t)(((" + textAlt + ") + 0x13579BDF2468ACE0ULL) - (0x13579BDF2468ACE0ULL - " + text + "))";
        };
    }

    private static void emitNmbaInit(StringBuilder builder, int count, String textAlt) {
        String text = "nmbai_" + Integer.toHexString(count);
        builder.append("    {\n");
        builder.append("        sp--;\n");
        builder.append("        uint32_t ").append(text).append("_a = (uint32_t)stack[sp-1].i;\n");
        builder.append("        uint32_t ").append(text).append("_b = (uint32_t)stack[sp].i;\n");
        builder.append("        uint32_t ").append(text).append("_r = ").append(mbaExprForAdd(text + "_a", text + "_b", textAlt, count)).append(";\n");
        builder.append("        stack[sp-1].i = (jint)").append(text).append("_r;\n");
        builder.append("    }\n");
    }

    private static String mbaExprForLongAdd(String text, String textAlt, String text2, int count) {
        String textNext = switch (text2) {
            case "ladd" -> foldRotatedIndex(
                    count,
                    4,
                    "(" + text + " + " + textAlt + ")",
                    "((" + text + " ^ " + textAlt + ") + ((" + text + " & " + textAlt + ") << 1))",
                    "((" + text + " | " + textAlt + ") + (" + text + " & " + textAlt + "))",
                    "(((" + text + " | " + textAlt + ") << 1) - (" + text + " ^ " + textAlt + "))"
            );
            case "lsub" -> foldRotatedIndex(
                    count,
                    3,
                    "(" + text + " - " + textAlt + ")",
                    "((" + text + " ^ " + textAlt + ") - ((~" + text + " & " + textAlt + ") << 1))",
                    "(" + text + " + (~" + textAlt + ") + 1ULL)"
            );
            case "land" -> foldRotatedIndex(
                    count,
                    3,
                    "(" + text + " & " + textAlt + ")",
                    "((" + text + " + " + textAlt + ") - (" + text + " | " + textAlt + "))",
                    "((" + text + " | " + textAlt + ") - (" + text + " ^ " + textAlt + "))"
            );
            case "lor" -> foldRotatedIndex(
                    count,
                    4,
                    "(" + text + " | " + textAlt + ")",
                    "((" + text + " ^ " + textAlt + ") + (" + text + " & " + textAlt + "))",
                    "((" + text + " + " + textAlt + ") - (" + text + " & " + textAlt + "))",
                    "(" + text + " + (~" + text + " & " + textAlt + "))"
            );
            case "lxor" -> foldRotatedIndex(
                    count,
                    5,
                    "(" + text + " ^ " + textAlt + ")",
                    "((" + text + " | " + textAlt + ") - (" + text + " & " + textAlt + "))",
                    "((" + text + " | " + textAlt + ") & ~(" + text + " & " + textAlt + "))",
                    "((" + text + " & ~" + textAlt + ") | (~" + text + " & " + textAlt + "))",
                    "((" + text + " + " + textAlt + ") - 2ULL * (" + text + " & " + textAlt + "))"
            );
            case "lmul" ->
                    foldRotatedIndex(count, 3, "(" + text + " * " + textAlt + ")", "(" + text + " * " + textAlt + ")", "(" + text + " * " + textAlt + ")");
            default -> "(" + text + " + " + textAlt + ")";
        };
        return emitOpaqueZeroPredicate(textNext, text, textAlt, count);
    }

    private static void formatHex(StringBuilder builder, int count, String textAlt) {
        String text = "nmbal_" + Integer.toHexString(count);
        builder.append("    {\n");
        builder.append("        sp--;\n");
        builder.append("        uint64_t ").append(text).append("_a = (uint64_t)stack[sp-1].j;\n");
        builder.append("        uint64_t ").append(text).append("_b = (uint64_t)stack[sp].j;\n");
        builder.append("        uint64_t ").append(text).append("_r = ").append(mbaExprForLongAdd(text + "_a", text + "_b", textAlt, count)).append(";\n");
        builder.append("        stack[sp-1].j = (jlong)").append(text).append("_r;\n");
        builder.append("    }\n");
    }

    private static void emitEncBytecodeArray(StringBuilder builder, String text, String textAlt, int count, String text2) {
        int countAlt = computeMixedHashInt(textAlt, count);
        int countNext = computeMixedHashInt(text, textAlt, count);
        builder.append(text2).append("static const uint8_t ").append(text).append("_enc[] = ").append(lookupOrDefault(textAlt, countAlt ^ countNext)).append(";\n");
        builder.append(text2).append("char *").append(text).append(" = (char*)malloc(sizeof(").append(text).append("_enc));\n");
        builder.append(text2).append("if (").append(text).append(" == NULL) return;\n");
        builder.append(text2)
                .append("aide_dec_cstr_ctx(")
                .append(text)
                .append(", ")
                .append(text)
                .append("_enc, sizeof(")
                .append(text)
                .append("_enc), ")
                .append(Integer.toUnsignedString(countAlt))
                .append("u, ")
                .append(Integer.toUnsignedString(countNext))
                .append("u);\n");
    }

    private static String lookupOrDefault(String text, int count) {
        return NativeStringObfuscator.formatOutputText(text, count);
    }

    public static NativeVmCommonUtils.MethodSignatureRef createLocalDescriptor(String text, String textAlt, String text2) {
        return new NativeVmCommonUtils.MethodSignatureRef(text, textAlt, text2);
    }

    private static String emitMbaProductForm(String textAlt, String text2, String text3, int count) {
        String text = "(((" + text2 + " * (" + text2 + " + 1u)) & 1u) ^ ((" + text3 + " * (" + text3 + " + 1u)) & 1u))";

        return switch (Math.floorMod(count ^ count >>> 13, 4)) {
            case 0 -> "(uint32_t)((" + textAlt + ") + " + text + ")";
            case 1 -> "(uint32_t)((((" + textAlt + ") * 0x9E3779B1u) * 0x0E8B2F51u) ^ " + text + ")";
            case 2 -> "(uint32_t)((((" + textAlt + ") ^ 0xA5A5C3D1u) ^ 0xA5A5C3D1u) + " + text + ")";
            default -> "(uint32_t)(((" + textAlt + ") + 0x13579BDFu) - (0x13579BDFu - " + text + "))";
        };
    }

    private static String emitUnboxJniValueCast(Type type, String text) {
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

    private static String toSlashPath(String text) {
        return text == null ? "" : text.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t");
    }

    private static void emitNullPointerThrow(StringBuilder builder, String text, String textAlt, String text2, int count, String text3) {
        if ("java/lang/NullPointerException".equals(text)) {
            emitEncBytecodeArray(builder, text2 + "_msg", textAlt, count ^ 5067591, text3);
            builder.append(text3).append("throw_npe(env, ").append(text2).append("_msg);\n");
            emitConditionalBlock(builder, text2 + "_msg", text3);
        } else if ("java/lang/ArithmeticException".equals(text)) {
            emitEncBytecodeArray(builder, text2 + "_msg", textAlt, count ^ 5067591, text3);
            builder.append(text3).append("throw_arith(env, ").append(text2).append("_msg);\n");
            emitConditionalBlock(builder, text2 + "_msg", text3);
        } else {
            emitEncBytecodeArray(builder, text2 + "_cls", text, count ^ 4410451, text3);
            emitEncBytecodeArray(builder, text2 + "_msg", textAlt, count ^ 5067591, text3);
            builder.append(text3).append("jclass ").append(text2).append(" = (*env)->FindClass(env, ").append(text2).append("_cls);\n");
            builder.append(text3).append("if (").append(text2).append(" != NULL) {\n");
            builder.append(text3).append("    (*env)->ThrowNew(env, ").append(text2).append(", ").append(text2).append("_msg);\n");
            builder.append(text3).append("    (*env)->DeleteLocalRef(env, ").append(text2).append(");\n");
            builder.append(text3).append("}\n");
            emitConditionalBlock(builder, text2 + "_cls", text3);
            emitConditionalBlock(builder, text2 + "_msg", text3);
        }
    }

    private static String formatHexInt(int count) {
        return Integer.toHexString(count);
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

    private static void emitNmbaIncrement(StringBuilder builder, int count, int countAlt, int count2) {
        String text = "nmbainc_" + Integer.toHexString(count);
        builder.append("    {\n");
        builder.append("        uint32_t ").append(text).append("_a = (uint32_t)locals[").append(countAlt).append("].i;\n");
        builder.append("        uint32_t ").append(text).append("_b = (uint32_t)").append(count2).append("u;\n");
        builder.append("        locals[").append(countAlt).append("].i = (jint)").append(mbaExprForAdd(text + "_a", text + "_b", "iadd", count ^ 1229540931)).append(";\n");
        builder.append("    }\n");
    }

    @NotNull
    private static StringBuilder readBytesAndMore(String text) {
        byte[] utfBytes = text.getBytes(StandardCharsets.UTF_8);
        StringBuilder out = new StringBuilder(text.length() * 4 + 20);
        out.append("(const char*) \"");

        for (int idx = 0; idx < utfBytes.length; idx++) {
            out.append(String.format("\\x%02x", utfBytes[idx] & 255));
            if ((idx + 1) % 16 == 0 && idx < utfBytes.length - 1) {
                out.append("\"\n            \"");
            }
        }

        out.append("\"");
        return out;
    }

    private static void emitConditionalBlock(StringBuilder builder, String text, String textAlt) {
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

    private static int computeMixedHashInt(String text, String textAlt, int count) {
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

    private static int computeMixedHashInt(String text, int count) {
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

    boolean isAntiDebugEnabled() {
        return this.antiDebugEnabled;
    }

    public void setAntiDebugEnabled(boolean flag) {
        this.antiDebugEnabled = flag;
    }

    private void emitStackPopGuard(InvokeDynamicInsnNode invokeDynamicInsnNode, StringBuilder sb, Type type, int count) {
        String text = formatHexInt(invokeDynamicInsnNode.hashCode());
        String descriptor = invokeDynamicInsnNode.desc;
        Type[] types = Type.getArgumentTypes(descriptor);
        if (!this.usedByEmitStackPopGuard(invokeDynamicInsnNode, sb, type, count, text, types)) {
            for (int idx = types.length - 1; idx >= 0; idx--) {
                String textAlt = NativeCodegenSupport.descriptorLetterForSort(types[idx]);
                if (types[idx].getSort() != 10 && types[idx].getSort() != 9) {
                    sb.append("    (void)stack[--sp].").append(textAlt).append(";\n");
                } else {
                    sb.append("    (void)stack[--sp].l;\n");
                }
            }

            sb.append("    {\n");
            emitNullPointerThrow(
                    sb,
                    "java/lang/UnsupportedOperationException",
                    "INVOKEDYNAMIC not supported in native mode",
                    "uoe_indy_" + text,
                    invokeDynamicInsnNode.hashCode() ^ 4804164,
                    "        "
            );
            sb.append("    }\n");
            sb.append("    ").append(this.cTypeName(type)).append("\n");
        }
    }

    private boolean belongsToContext(ClassMetadataEntry context, String text) {
        if (context.getName().equals(text)) {
            return true;
        }

        if (context.getInterfaces() != null && context.getInterfaces().contains(text)) {
            return true;
        }

        if (context.getInterfaces() != null) {
            for (String textAlt : context.getInterfaces()) {
                ClassMetadataEntry classEntry = this.session.getPipeline().getMain().getClasses().get(textAlt);
                if (classEntry != null && this.belongsToContext(classEntry, text)) {
                    return true;
                }

                if (textAlt.equals(text)) {
                    return true;
                }
            }
        }

        for (ClassMetadataEntry classEntryAlt : context.getSuperClasses()) {
            if (classEntryAlt != null && this.belongsToContext(classEntryAlt, text)) {
                return true;
            }
        }

        String textNext = context.getSuperName();
        if (textNext != null) {
            if (textNext.equals(text)) {
                return true;
            }

            ClassMetadataEntry classEntryNext = this.session.getPipeline().getMain().getClasses().get(textNext);
            if (classEntryNext != null && this.belongsToContext(classEntryNext, text)) {
                return true;
            }
        }

        return false;
    }

    private String formatOutputTextAlt(Type type) {
        return switch (type.getSort()) {
            case 1 -> "Z";
            case 2 -> "C";
            case 3 -> "B";
            case 4 -> "S";
            case 5 -> "I";
            case 6 -> "F";
            case 7 -> "J";
            case 8 -> "D";
            default -> "Ljava/lang/Object;";
        };
    }

    boolean isExceptionCheckEnabled() {
        return this.exceptionCheckEnabled;
    }

    public void setExceptionCheckEnabled(boolean flag) {
        this.exceptionCheckEnabled = flag;
    }

    private void emitStringLocalLoad(String text, StringBuilder builder, Type type, int count) {
        builder.append("    jobject str_").append(text).append(" = stack[--sp].l;\n");
        builder.append("    if (str_").append(text).append(" == NULL) {\n");
        emitNullPointerThrow(builder, "java/lang/NullPointerException", "Null pointer access", "npe_strlen_" + text, count ^ 1398033477, "        ");
        builder.append("        ").append(this.cTypeName(type)).append("\n");
        builder.append("    }\n");
        builder.append("    stack[sp++].i = (*env)->GetStringLength(env, (jstring)str_").append(text).append(");\n");
    }

    private void renderTextOrThrow(int count, StringBuilder sb, Type type, int countAlt, List<TryCatchBlockNode> list, Map<LabelNode, Integer> map) {
        sb.append("    {\n");
        int countNext = count == 83 ? 3 : 3;
        sb.append("        if (sp < ").append(countNext).append(") {\n");
        sb.append("            log_debug(\"[JNI] ArrayStore underflow, sp=%d, need=%d\\n\", sp, ").append(countNext).append(");\n");
        sb.append("            ").append(this.cTypeName(type)).append("\n");
        sb.append("        }\n");
        if (count == 83) {
            String text = "aastore_safe_" + countAlt;
            sb.append("        jobject val = stack[--sp].l;\n");
            sb.append("        jint idx = stack[--sp].i;\n");
            sb.append("        jobjectArray arr = (jobjectArray)stack[--sp].l;\n");
            sb.append("        if (arr != NULL) goto ").append(text).append(";\n");
            emitNullPointerThrow(sb, "java/lang/NullPointerException", "Array is null", "npe_arr_" + countAlt, countAlt ^ 4280914, "        ");
            sb.append(this.stateValueSecondary.reportHandlerLookupFail(countAlt, type, list, map));
            sb.append("        ").append(text).append(":;\n");
            if (this.antiDebugEnabled) {
                sb.append("        aide_vm_shadow_sync_preserve_exception(env, aide_shadow_arrays, 16);\n");
                sb.append(this.stateValueSecondary.reportHandlerLookupFail(countAlt, type, list, map));
            }

            sb.append("        (*env)->SetObjectArrayElement(env, arr, idx, val);\n");
            sb.append("        if (val != NULL) (*env)->DeleteLocalRef(env, val);\n");
        } else {
            String textAlt = "arrstore_safe_" + countAlt;
            String[] strings = this.jintArrayType(count);
            sb.append("        ").append(strings[0]).append(" val = stack[--sp].").append(strings[1]).append(";\n");
            sb.append("        jint idx = stack[--sp].i;\n");
            sb.append("        jarray arr = (jarray)stack[--sp].l;\n");
            sb.append("        if (arr != NULL) goto ").append(textAlt).append(";\n");
            emitNullPointerThrow(sb, "java/lang/NullPointerException", "Array is null", "npe_arr_" + countAlt, countAlt ^ 4280914, "        ");
            sb.append(this.stateValueSecondary.reportHandlerLookupFail(countAlt, type, list, map));
            sb.append("        ").append(textAlt).append(":;\n");
            sb.append("        StackValue shadow_val; memset(&shadow_val, 0, sizeof(shadow_val));\n");
            sb.append("        shadow_val.").append(strings[1]).append(" = val;\n");
            if (count == 84) {
                sb.append("        uint8_t shadow_tag = aide_is_boolean_array(env, arr) ? 'Z' : 'B';\n");
                sb.append("        if (aide_vm_shadow_store(env, aide_shadow_arrays, 16, arr, shadow_tag, idx, shadow_val) != VM_STATE_OK) {\n");
            } else {
                sb.append("        if (aide_vm_shadow_store(env, aide_shadow_arrays, 16, arr, '")
                        .append(strings[2])
                        .append("', idx, shadow_val) != VM_STATE_OK) {\n");
            }

            sb.append(this.stateValueSecondary.reportHandlerLookupFail(countAlt, type, list, map));
            sb.append("        }\n");
        }

        sb.append(this.stateValueSecondary.reportHandlerLookupFail(countAlt, type, list, map));
        sb.append("    }\n");
    }

    private void emitJumpCondition(JumpInsnNode jumpInsn, StringBuilder sb, int count) {
        String text = NativeCodegenSupport.descriptorNameFor(jumpInsn.label);
        sb.append("    if (stack[--sp].i ");
        switch (count) {
            case 153:
                sb.append("== 0");
                break;
            case 154:
                sb.append("!= 0");
                break;
            case 155:
                sb.append("< 0");
                break;
            case 156:
                sb.append(">= 0");
                break;
            case 157:
                sb.append("> 0");
                break;
            case 158:
                sb.append("<= 0");
        }

        sb.append(") { goto ").append(text).append("; }\n");
    }

    public String getLastErrorMessage() {
        return this.lastErrorMessage;
    }

    private void emitCTypeDecl(Frame<BasicValue> frame, StringBuilder builder, Type type) {
        builder.append("    if (sp < 3) { ").append(this.popLocalFrameStmt()).append(" ").append(this.cTypeName(type)).append(" }\n");
        BasicValue basicValue = (BasicValue) frame.getStack(frame.getStackSize() - 1);
        BasicValue basicValueAlt = (BasicValue) frame.getStack(frame.getStackSize() - 2);
        if (basicValueAlt.getSize() == 2) {
            builder.append("    stack[sp] = stack[sp-1];\n");
            builder.append("    stack[sp-1] = stack[sp-2];\n");
            builder.append("    stack[sp-2] = stack[sp];\n");
            if (NativeCodegenSupport.isPrimitiveOrReferenceDescriptor(basicValue) && !this.exceptionCheckEnabled) {
                builder.append("    stack[sp].l = (*env)->NewLocalRef(env, stack[sp].l);\n");
            }

            builder.append("    sp++;\n");
        } else {
            builder.append("    stack[sp] = stack[sp-1];\n");
            builder.append("    stack[sp-1] = stack[sp-2];\n");
            builder.append("    stack[sp-2] = stack[sp-3];\n");
            builder.append("    stack[sp-3] = stack[sp];\n");
            if (NativeCodegenSupport.isPrimitiveOrReferenceDescriptor(basicValue) && !this.exceptionCheckEnabled) {
                builder.append("    stack[sp].l = (*env)->NewLocalRef(env, stack[sp].l);\n");
            }

            builder.append("    sp++;\n");
        }
    }

    private boolean usedByEmitStackPopGuard(InvokeDynamicInsnNode invokeDynamicInsnNode, StringBuilder sb, Type typeAlt, int count, String text, Type[] typeArray) {
        if ("makeConcatWithConstants".equals(invokeDynamicInsnNode.name)
                && "java/lang/invoke/StringConcatFactory".equals(invokeDynamicInsnNode.bsm.getOwner())
                && Type.getReturnType(invokeDynamicInsnNode.desc).getSort() == 10
                && "java/lang/String".equals(Type.getReturnType(invokeDynamicInsnNode.desc).getInternalName())
                && invokeDynamicInsnNode.bsmArgs != null
                && invokeDynamicInsnNode.bsmArgs.length != 0
                && invokeDynamicInsnNode.bsmArgs[0] instanceof String textAlt) {
            int intCount = 0;

            for (int idx = 0; idx < textAlt.length(); idx++) {
                if (textAlt.charAt(idx) == 1) {
                    intCount++;
                } else if (textAlt.charAt(idx) == 2) {
                    return false;
                }
            }

            if (intCount != typeArray.length) {
                return false;
            }

            for (Type typeNext : typeArray) {
                if (!this.isSupportedTypeShape(typeNext)) {
                    return false;
                }
            }

            if (!this.scanCharactersWithBudget(textAlt)) {
                return false;
            }

            if (this.isFastConcatCall(invokeDynamicInsnNode, sb, typeAlt, text, typeArray, textAlt)) {
                return true;
            }

            sb.append("    {\n");
            sb.append("        init_global_cache(env);\n");
            sb.append("        if (g_cls_StringBuilder == NULL || g_mid_StringBuilder_init == NULL || g_mid_StringBuilder_toString == NULL) {\n");
            emitNullPointerThrow(
                    sb,
                    "java/lang/UnsupportedOperationException",
                    "String concat runtime unavailable",
                    "uoe_concat_" + text,
                    invokeDynamicInsnNode.hashCode() ^ 5456719,
                    "            "
            );
            sb.append("            ").append(this.cTypeName(typeAlt)).append("\n");
            sb.append("        }\n");

            for (int idxAlt = typeArray.length - 1; idxAlt >= 0; idxAlt--) {
                Type type = typeArray[idxAlt];
                sb.append("        ").append(NativeCodegenSupport.voidTypeName(type)).append(" concat_arg_").append(text).append("_").append(idxAlt).append(" = ");
                if (type.getSort() == 10) {
                    sb.append("(").append(NativeCodegenSupport.voidTypeName(type)).append(")stack[--sp].l;\n");
                } else {
                    sb.append(emitUnboxJniValueCast(type, "stack[--sp]." + NativeCodegenSupport.descriptorLetterForSort(type))).append(";\n");
                }
            }

            int countAlt = 0;

            for (int idxNext = 0; idxNext < textAlt.length(); idxNext++) {
                char ch = textAlt.charAt(idxNext);
                if (ch != 1) {
                    countAlt++;
                }
            }

            sb.append("        jint concat_cap_").append(text).append(" = ").append(Math.max(0, countAlt)).append(";\n");

            for (int idxCur = 0; idxCur < typeArray.length; idxCur++) {
                this.appendFormattedSection(sb, text, idxCur, typeArray[idxCur]);
            }

            sb.append("        if (concat_cap_").append(text).append(" < 16) concat_cap_").append(text).append(" = 16;\n");
            sb.append("        jobject concat_sb_").append(text).append(" = NULL;\n");
            sb.append("        if (g_mid_StringBuilder_init_int != NULL) {\n");
            sb.append("            concat_sb_")
                    .append(text)
                    .append(" = (*env)->NewObject(env, g_cls_StringBuilder, g_mid_StringBuilder_init_int, concat_cap_")
                    .append(text)
                    .append(");\n");
            sb.append("        } else {\n");
            sb.append("            concat_sb_").append(text).append(" = (*env)->NewObject(env, g_cls_StringBuilder, g_mid_StringBuilder_init);\n");
            sb.append("        }\n");
            sb.append("        if (concat_sb_").append(text).append(" == NULL || (*env)->ExceptionCheck(env)) { ").append(this.cTypeName(typeAlt)).append(" }\n");
            int countNext = 0;
            StringBuilder out = new StringBuilder();
            int countCur = 0;

            for (int idxPrev = 0; idxPrev < textAlt.length(); idxPrev++) {
                char chAlt = textAlt.charAt(idxPrev);
                if (chAlt == 1) {
                    this.appendFormattedSection(sb, text, out, countCur++, typeAlt);
                    out.setLength(0);
                    this.emitStringBuilderAppendLong(sb, text, countNext, typeArray[countNext], typeAlt);
                    countNext++;
                } else {
                    out.append(chAlt);
                }
            }

            this.appendFormattedSection(sb, text, out, countCur, typeAlt);
            sb.append("        jstring concat_res_")
                    .append(text)
                    .append(" = (jstring)(*env)->CallObjectMethod(env, concat_sb_")
                    .append(text)
                    .append(", g_mid_StringBuilder_toString);\n");
            sb.append("        if (concat_res_").append(text).append(" == NULL || (*env)->ExceptionCheck(env)) { ").append(this.cTypeName(typeAlt)).append(" }\n");
            sb.append("        stack[sp++].l = concat_res_").append(text).append(";\n");
            sb.append("    }\n");
            return true;
        } else {
            return false;
        }
    }

    private String cTypeName(Type type) {
        StringBuilder out = new StringBuilder();
        if (this.antiDebugEnabled) {
            out.append("aide_vm_shadow_sync_preserve_exception(env, aide_shadow_arrays, 16);\n");
        }

        if (!this.exceptionCheckEnabled && this.strictModeEnabled) {
            out.append("(*env)->PopLocalFrame(env, NULL);\n");
        }

        if (type.getSort() == 0) {
            out.append("return;");
        } else if (type.getSort() == 10 || type.getSort() == 9) {
            out.append("return NULL;");
        } else if (type.getSort() == 6) {
            out.append("return 0.0f;");
        } else if (type.getSort() == 8) {
            out.append("return 0.0;");
        } else if (type.getSort() == 7) {
            out.append("return 0LL;");
        } else {
            out.append("return 0;");
        }

        return out.toString();
    }

    private boolean isSupportedTypeShape(Type type) {
        return switch (type.getSort()) {
            case 3, 4, 5, 7, 8, 10 -> true;
            default -> false;
        };
    }

    private void emitJintBufLoop(StringBuilder builder, String text, String textAlt, String text2, int count) {
        if (!textAlt.isEmpty()) {
            String textNext = text + "_" + text2;
            emitEncBytecodeArray(builder, textNext, textAlt, count, "        ");
            builder.append("        for (jint ")
                    .append(textNext)
                    .append("_i = 0; ")
                    .append(textNext)
                    .append("_i < ")
                    .append(textAlt.length())
                    .append("; ")
                    .append(textNext)
                    .append("_i++) {\n");
            builder.append("            ")
                    .append(text)
                    .append("_buf[")
                    .append(text)
                    .append("_pos + ")
                    .append(textNext)
                    .append("_i] = (jchar)(uint8_t)")
                    .append(textNext)
                    .append("[")
                    .append(textNext)
                    .append("_i];\n");
            builder.append("        }\n");
            builder.append("        ").append(text).append("_pos += ").append(textAlt.length()).append(";\n");
            emitConditionalBlock(builder, textNext, "        ");
        }
    }

    public Map<NativeVmCommonUtils.MethodSignatureRef, NativeVmCommonUtils.LocalVarDescriptor> getCachedClassRefs() {
        return this.cachedClassRefs;
    }

    private void openBraceBlock(TypeInsnNode typeInsn, StringBuilder sb) {
        String text = formatHexInt(typeInsn.hashCode());
        String descriptor = this.formatOutputText(typeInsn.desc);
        sb.append("    {\n");
        sb.append("        static jclass cls_").append(text).append(" = NULL;\n");
        sb.append("        if (cls_").append(text).append(" == NULL) {\n");
        emitEncBytecodeArray(sb, "instanceof_cls_name_" + text, descriptor, typeInsn.hashCode() ^ 4804179, "            ");
        sb.append("            cls_").append(text).append(" = aide_find_global_class(env, instanceof_cls_name_").append(text).append(");\n");
        emitConditionalBlock(sb, "instanceof_cls_name_" + text, "            ");
        sb.append("            if (cls_").append(text).append(" == NULL) return;\n");
        sb.append("        }\n");
        sb.append("        stack[sp-1].i = (*env)->IsInstanceOf(env, stack[sp-1].l, cls_").append(text).append(");\n");
        sb.append("    }\n");
    }

    private void emitJsizeArrayLen(IntInsnNode intInsn, StringBuilder sb, Type type, int count) {
        String text = formatHexInt(intInsn.hashCode());
        sb.append("    jsize len_").append(text).append(" = stack[--sp].i;\n");
        sb.append("    stack[sp++].l = (*env)->").append(this.emitNewPrimitiveArray(intInsn.operand)).append("(env, len_").append(text).append(");\n");
        sb.append(this.stateValueSecondary.reportHandlerLookupFail(count, type, null, null));
    }

    private void appendFormattedSection(NativeVmCommonUtils.MethodDispatchTarget methodDispatchTarget, String text, Type[] types, Type typeArg, Type type2, StringBuilder builder, int count) {
        for (int idx = types.length - 1; idx >= 0; idx--) {
            Type type = types[idx];
            String textAlt = NativeCodegenSupport.descriptorLetterForSort(type);
            builder.append("    ")
                    .append(NativeCodegenSupport.voidTypeName(type))
                    .append(" direct_arg_")
                    .append(text)
                    .append("_")
                    .append(idx)
                    .append(" = ")
                    .append(emitUnboxJniValueCast(type, "stack[--sp]." + textAlt))
                    .append(";\n");
        }

        if (methodDispatchTarget.flag) {
            builder.append("    static jclass direct_cls_").append(text).append(" = NULL;\n");
            builder.append("    if (direct_cls_").append(text).append(" == NULL) {\n");
            emitEncBytecodeArray(builder, "direct_owner_" + text, methodDispatchTarget.nameOrTagSecondary, count ^ 1145655877, "        ");
            builder.append("        jclass tmp_direct_cls_").append(text).append(" = (*env)->FindClass(env, direct_owner_").append(text).append(");\n");
            emitConditionalBlock(builder, "direct_owner_" + text, "        ");
            builder.append("        if (tmp_direct_cls_").append(text).append(" == NULL) {\n");
            builder.append("            ").append(this.cTypeName(type2)).append("\n");
            builder.append("        }\n");
            builder.append("        direct_cls_").append(text).append(" = (jclass)(*env)->NewGlobalRef(env, tmp_direct_cls_").append(text).append(");\n");
            builder.append("        (*env)->DeleteLocalRef(env, tmp_direct_cls_").append(text).append(");\n");
            builder.append("        if (direct_cls_").append(text).append(" == NULL) {\n");
            builder.append("            ").append(this.cTypeName(type2)).append("\n");
            builder.append("        }\n");
            builder.append("    }\n");
        } else {
            builder.append("    jobject direct_obj_").append(text).append(" = stack[--sp].l;\n");
            builder.append("    if (direct_obj_").append(text).append(" == NULL) {\n");
            emitNullPointerThrow(builder, "java/lang/NullPointerException", "Null pointer access", "npe_direct_" + text, count ^ 5132357, "        ");
            builder.append("        ").append(this.cTypeName(type2)).append("\n");
            builder.append("    }\n");
        }

        if (this.antiDebugEnabled) {
            builder.append("    aide_vm_shadow_sync_preserve_exception(env, aide_shadow_arrays, 16);\n");
            builder.append("    if ((*env)->ExceptionCheck(env)) {\n");
            builder.append("        ").append(this.cTypeName(type2)).append("\n");
            builder.append("    }\n");
        }

        builder.append("    ");
        if (typeArg.getSort() != 0) {
            builder.append(NativeCodegenSupport.voidTypeName(typeArg)).append(" direct_res_").append(text).append(" = ");
        }

        builder.append(methodDispatchTarget.nameOrTagTertiary).append("(env, ").append(methodDispatchTarget.flag ? "direct_cls_" : "direct_obj_").append(text);

        for (int idxAlt = 0; idxAlt < types.length; idxAlt++) {
            builder.append(", direct_arg_").append(text).append("_").append(idxAlt);
        }

        builder.append(");\n");
        if (typeArg.getSort() != 0) {
            builder.append("    stack[sp++].").append(NativeCodegenSupport.descriptorLetterForSort(typeArg)).append(" = direct_res_").append(text).append(";\n");
        }
    }

    private void emitJclassCache(TypeInsnNode typeInsn, StringBuilder sb, Type type, int count, List<TryCatchBlockNode> list, Map<LabelNode, Integer> map) {
        String text = formatHexInt(typeInsn.hashCode());
        String descriptor = this.formatOutputText(typeInsn.desc);
        sb.append("    if (stack[sp-1].l != NULL) {\n");
        sb.append("        static jclass cls_").append(text).append(" = NULL;\n");
        sb.append("        if (cls_").append(text).append(" == NULL) {\n");
        emitEncBytecodeArray(sb, "checkcast_cls_name_" + text, descriptor, typeInsn.hashCode() ^ 4407635, "            ");
        sb.append("            cls_").append(text).append(" = aide_find_global_class(env, checkcast_cls_name_").append(text).append(");\n");
        emitConditionalBlock(sb, "checkcast_cls_name_" + text, "            ");
        sb.append("            if (cls_").append(text).append(" == NULL) {\n");
        sb.append("                ").append(this.cTypeName(type)).append("\n");
        sb.append("            }\n");
        sb.append("        }\n");
        sb.append("        if (!(*env)->IsInstanceOf(env, stack[sp-1].l, cls_").append(text).append(")) {\n");
        emitNullPointerThrow(sb, "java/lang/ClassCastException", typeInsn.desc, "cce_" + text, typeInsn.hashCode() ^ 4408133, "            ");
        sb.append(this.stateValueSecondary.reportHandlerLookupFail(count, type, list, map));
        sb.append("        }\n");
        sb.append("    }\n");
    }

    /**
     * Native type tuple for a primitive array opcode: {jni array class, jni element,
     * JVM descriptor letter, C letter}.
     */

    private String formatOutputText(String text) {
        return text.startsWith("L") && text.endsWith(";") ? text.substring(1, text.length() - 1) : text;
    }

    public void storeTextOrEmpty(String text) {
        this.lastErrorMessage = text == null ? "" : text;
    }

    private void usedByEmitMethodDispatch(LdcInsnNode ldcInsn, StringBuilder sb, Type type) {
        if (ldcInsn.cst instanceof Integer) {
            int count = (Integer) ldcInsn.cst;
            if (count == Integer.MIN_VALUE) {
                sb.append("    stack[sp++].i = -2147483648;\n");
            } else {
                sb.append("    stack[sp++].i = ").append(count).append(";\n");
            }
        } else if (ldcInsn.cst instanceof Float) {
            float fVal = (Float) ldcInsn.cst;
            if (Float.isNaN(fVal)) {
                sb.append("    stack[sp++].f = NAN;\n");
            } else if (Float.isInfinite(fVal)) {
                if (fVal < 0.0F) {
                    sb.append("    stack[sp++].f = -INFINITY;\n");
                } else {
                    sb.append("    stack[sp++].f = INFINITY;\n");
                }
            } else if (fVal == 0.0F && Float.floatToIntBits(fVal) != 0) {
                sb.append("    stack[sp++].f = -0.0f;\n");
            } else {
                sb.append("    stack[sp++].f = ").append(fVal).append("f;\n");
            }
        } else if (ldcInsn.cst instanceof Long) {
            long seed = (Long) ldcInsn.cst;
            if (seed == Long.MIN_VALUE) {
                sb.append("    stack[sp++].j = 0x8000000000000000LL;\n");
            } else {
                sb.append("    stack[sp++].j = ").append(seed).append("LL;\n");
            }
        } else if (ldcInsn.cst instanceof Double) {
            double dVal = (Double) ldcInsn.cst;
            if (Double.isNaN(dVal)) {
                sb.append("    stack[sp++].d = NAN;\n");
            } else if (Double.isInfinite(dVal)) {
                if (dVal < 0.0) {
                    sb.append("    stack[sp++].d = -INFINITY;\n");
                } else {
                    sb.append("    stack[sp++].d = INFINITY;\n");
                }
            } else if (dVal == 0.0 && Double.doubleToLongBits(dVal) != 0L) {
                sb.append("    stack[sp++].d = -0.0;\n");
            } else {
                sb.append("    stack[sp++].d = ").append(dVal).append(";\n");
            }
        } else if (ldcInsn.cst instanceof String) {
            this.emitCachedJstring(ldcInsn, sb, type);
        } else if (ldcInsn.cst instanceof Type) {
            this.emitCachedJclassGuard(ldcInsn, sb, type);
        }
    }

    private void appendFormattedSection(JumpInsnNode jumpInsn, StringBuilder sb, int count) {
        String text = NativeCodegenSupport.descriptorNameFor(jumpInsn.label);
        String textAlt = formatHexInt(jumpInsn.hashCode());
        sb.append("    jobject v2_").append(textAlt).append(" = stack[--sp].l;\n");
        sb.append("    jobject v1_").append(textAlt).append(" = stack[--sp].l;\n");
        if (count == 165) {
            sb.append("    if ((*env)->IsSameObject(env, v1_").append(textAlt).append(", v2_").append(textAlt).append(")) { goto ").append(text).append("; }\n");
        } else {
            sb.append("    if (!(*env)->IsSameObject(env, v1_").append(textAlt).append(", v2_").append(textAlt).append(")) { goto ").append(text).append("; }\n");
        }

        if (!this.exceptionCheckEnabled) {
            sb.append("    if (v1_").append(textAlt).append(" != NULL) (*env)->DeleteLocalRef(env, v1_").append(textAlt).append(");\n");
            sb.append("    if (v2_").append(textAlt).append(" != NULL) (*env)->DeleteLocalRef(env, v2_").append(textAlt).append(");\n");
        }
    }

    private boolean scanCharactersWithBudget(String text) {
        for (int idx = 0; idx < text.length(); idx++) {
            char ch = text.charAt(idx);
            if (ch != 1 && (ch == 2 || ch == 0 || ch > 127)) {
                return false;
            }
        }

        return true;
    }

    private void emitDivSafe(StringBuilder sb, String textAlt, Type type, int count, List<TryCatchBlockNode> list, Map<LabelNode, Integer> map) {
        String text = "div_safe_" + count;
        sb.append("    if (sp < 2) { ").append(this.popLocalFrameStmt()).append(" ").append(this.cTypeName(type)).append(" }\n");
        sb.append("    sp--;\n");
        sb.append("    if (stack[sp].").append(textAlt).append(" != 0) goto ").append(text).append(";\n");
        emitNullPointerThrow(sb, "java/lang/ArithmeticException", "/ by zero", "arith_" + count, count ^ 4280905, "    ");
        sb.append(this.stateValueSecondary.reportHandlerLookupFail(count, type, list, map));
        sb.append("    ").append(text).append(":;\n");
        sb.append("    stack[sp-1].").append(textAlt).append(" = stack[sp-1].").append(textAlt).append(" / stack[sp].").append(textAlt).append(";\n");
    }

    private void emitStringLengthHelper(
            MethodInsnNode methodInsn,
            StringBuilder sb,
            Type typeAlt,
            int count,
            List<TryCatchBlockNode> list,
            Map<LabelNode, Integer> map,
            String textAlt,
            String textNext,
            String textCur
    ) {
        String textPrev = methodInsn.name;
        String descriptor = methodInsn.desc;
        String textExtra = this.usedByEmitNextLink(methodInsn.owner);
        Type typeNext = Type.getReturnType(descriptor);
        Type[] types = Type.getArgumentTypes(descriptor);
        int intOpcode = methodInsn.getOpcode();
        String textWork = Integer.toHexString(methodInsn.hashCode());
        String textTemp = this.usedByEmitStringLengthHelper(textExtra, textPrev, descriptor, textWork, typeAlt);
        if (textTemp != null) {
            sb.append(textTemp);
        } else {
            boolean flag = intOpcode == 184;
            boolean flagAlt = intOpcode == 183;
            if (intOpcode == 182 && "java/lang/String".equals(textExtra) && "length".equals(textPrev) && "()I".equals(descriptor)) {
                this.emitStringLocalLoad(textWork, sb, typeAlt, methodInsn.hashCode());
                sb.append(this.stateValueSecondary.reportHandlerLookupFail(count, typeAlt, list, map));
            } else {
                NativeVmCommonUtils.MethodDispatchTarget methodDispatchTarget = this.isInitMethod(intOpcode, textExtra, textPrev, descriptor, textAlt, textNext, textCur);
                if (methodDispatchTarget != null) {
                    this.counterSecondary.incrementAndGet();
                    this.counter.incrementAndGet();
                    this.appendFormattedSection(methodDispatchTarget, textWork, types, typeNext, typeAlt, sb, methodInsn.hashCode());
                    sb.append(this.stateValueSecondary.reportHandlerLookupFail(count, typeAlt, list, map));
                } else {
                    List items = this.filterByAccess(intOpcode, textExtra, textPrev, descriptor);
                    if (!items.isEmpty()) {
                        this.counterSecondary.addAndGet(items.size());
                        this.counter.addAndGet(items.size());
                        this.emitPolyArg(items, textWork, types, typeNext, typeAlt, sb, methodInsn.hashCode(), count, list, map, textExtra, textPrev, descriptor, flag, flagAlt);
                    } else {
                        String text = "args_" + textWork;
                        int intBound = Math.max(1, types.length);
                        sb.append("    jvalue *").append(text).append(" = (jvalue*)calloc(").append(intBound).append(", sizeof(jvalue));\n");
                        sb.append("    if (").append(text).append(" == NULL) {\n");
                        emitNullPointerThrow(sb, "java/lang/OutOfMemoryError", "JNI argument allocation failed", "oom_args_" + textWork, methodInsn.hashCode() ^ 4280903, "        ");
                        sb.append("        ").append(this.cTypeName(typeAlt)).append("\n");
                        sb.append("    }\n");

                        for (int idx = types.length - 1; idx >= 0; idx--) {
                            Type type = types[idx];
                            String textSub = NativeCodegenSupport.descriptorLetterForSort(type);
                            if (type.getSort() != 10 && type.getSort() != 9) {
                                sb.append("    ")
                                        .append(text)
                                        .append("[")
                                        .append(idx)
                                        .append("].")
                                        .append(formatOutputText(type))
                                        .append(" = ")
                                        .append(emitUnboxJniValueCast(type, "stack[--sp]." + textSub))
                                        .append(";\n");
                            } else {
                                sb.append("    {\n");
                                sb.append("        jobject tmp = stack[--sp].l;\n");
                                sb.append("        if (tmp != NULL) {\n");
                                sb.append("            ").append(text).append("[").append(idx).append("].l = tmp;\n");
                                sb.append("        } else {\n");
                                sb.append("            ").append(text).append("[").append(idx).append("].l = NULL;\n");
                                sb.append("        }\n");
                                sb.append("    }\n");
                            }
                        }

                        sb.append("    static jclass cls_").append(textWork).append(" = NULL;\n");
                        sb.append("    static jmethodID mid_").append(textWork).append(" = NULL;\n");
                        sb.append("    if (mid_").append(textWork).append(" == NULL) {\n");
                        emitEncBytecodeArray(sb, "method_owner_" + textWork, textExtra, methodInsn.hashCode() ^ 19791, "        ");
                        sb.append("        jclass tmp = (*env)->FindClass(env, method_owner_").append(textWork).append(");\n");
                        emitConditionalBlock(sb, "method_owner_" + textWork, "        ");
                        sb.append("        if (tmp == NULL) {\n");
                        sb.append("            ").append(this.cTypeName(typeAlt)).append("\n");
                        sb.append("        }\n");
                        sb.append("        if ((*env)->ExceptionCheck(env)) {\n");
                        sb.append("            jthrowable pending = (*env)->ExceptionOccurred(env);\n");
                        sb.append("            (*env)->ExceptionClear(env);\n");
                        sb.append("            (*env)->Throw(env, pending);\n");
                        sb.append("            (*env)->DeleteLocalRef(env, pending);\n");
                        sb.append("            (*env)->DeleteLocalRef(env, tmp);\n");
                        sb.append("            ").append(this.cTypeName(typeAlt)).append("\n");
                        sb.append("        }\n");
                        sb.append("        cls_").append(textWork).append(" = (*env)->NewGlobalRef(env, tmp);\n");
                        sb.append("        (*env)->DeleteLocalRef(env, tmp);\n");
                        sb.append("        if (cls_").append(textWork).append(" == NULL) {\n");
                        emitNullPointerThrow(sb, "java/lang/OutOfMemoryError", "NewGlobalRef failed", "oom_method_" + textWork, methodInsn.hashCode() ^ 5197645, "            ");
                        sb.append("            ").append(this.cTypeName(typeAlt)).append("\n");
                        sb.append("        }\n");
                        String textInner = flag ? "GetStaticMethodID" : "GetMethodID";
                        emitEncBytecodeArray(sb, "method_name_" + textWork, textPrev, methodInsn.hashCode() ^ 19790, "        ");
                        emitEncBytecodeArray(sb, "method_desc_" + textWork, descriptor, methodInsn.hashCode() ^ 19780, "        ");
                        sb.append("        mid_")
                                .append(textWork)
                                .append(" = (*env)->")
                                .append(textInner)
                                .append("(env, cls_")
                                .append(textWork)
                                .append(", method_name_")
                                .append(textWork)
                                .append(", method_desc_")
                                .append(textWork)
                                .append(");\n");
                        emitConditionalBlock(sb, "method_name_" + textWork, "        ");
                        emitConditionalBlock(sb, "method_desc_" + textWork, "        ");
                        sb.append("        if (mid_").append(textWork).append(" == NULL) {\n");
                        emitNullPointerThrow(sb, "java/lang/NoSuchMethodError", textExtra + Main.runtimeMemberNames[4] + textPrev + descriptor, "nsm_" + textWork, methodInsn.hashCode() ^ 5133133, "            ");
                        sb.append("            ").append(this.cTypeName(typeAlt)).append("\n");
                        sb.append("        }\n");
                        sb.append("    }\n");
                        if (!flag) {
                            sb.append("    jobject obj_").append(textWork).append(";\n");
                            sb.append("    {\n");
                            sb.append("        jobject tmp = stack[--sp].l;\n");
                            sb.append("        if (tmp != NULL) {\n");
                            sb.append("            obj_").append(textWork).append(" = tmp;\n");
                            sb.append("        } else {\n");
                            sb.append("            obj_").append(textWork).append(" = NULL;\n");
                            sb.append("        }\n");
                            sb.append("    }\n");
                            sb.append("    if (obj_").append(textWork).append(" == NULL) {\n");
                            emitNullPointerThrow(sb, "java/lang/NullPointerException", "Null pointer access", "npe_invoke_" + textWork, methodInsn.hashCode() ^ 5132357, "        ");
                            sb.append("        ").append(this.cTypeName(typeAlt)).append("\n");
                            sb.append("    }\n");
                        }

                        String textOuter = NativeCodegenSupport.cTypeForVoid(typeNext);
                        String textAux;
                        if (flag) {
                            textAux = "CallStatic" + textOuter + "MethodA";
                        } else if (flagAlt) {
                            textAux = "CallNonvirtual" + textOuter + "MethodA";
                        } else {
                            textAux = "Call" + textOuter + "MethodA";
                        }

                        if (typeNext.getSort() != 0) {
                            sb.append("    ");
                            sb.append(NativeCodegenSupport.voidTypeName(textOuter.equals("Object") ? Type.getObjectType(Main.runtimeMemberNames[7]) : typeNext))
                                    .append(" res_")
                                    .append(textWork)
                                    .append(" = 0;\n");
                        }

                        if (this.antiDebugEnabled) {
                            sb.append("    aide_vm_shadow_sync_preserve_exception(env, aide_shadow_arrays, 16);\n");
                        }

                        sb.append(this.stateValueSecondary.reportHandlerLookupFail(count, typeAlt, list, map));
                        sb.append("    ");
                        if (typeNext.getSort() != 0) {
                            sb.append("res_").append(textWork).append(" = ");
                        }

                        sb.append("(*env)->").append(textAux).append("(env, ");
                        if (flag) {
                            sb.append("cls_").append(textWork);
                        } else if (flagAlt) {
                            sb.append("obj_").append(textWork).append(", cls_").append(textWork);
                        } else {
                            sb.append("obj_").append(textWork);
                        }

                        sb.append(", mid_").append(textWork).append(", ").append(text).append(");\n");
                        sb.append("    free(").append(text).append(");\n");
                        if (typeNext.getSort() != 0) {
                            sb.append("    stack[sp++].").append(NativeCodegenSupport.descriptorLetterForSort(typeNext)).append(" = res_").append(textWork).append(";\n");
                        }

                        sb.append(this.stateValueSecondary.reportHandlerLookupFail(count, typeAlt, list, map));
                    }
                }
            }
        }
    }

    private void emitNextLink(FieldInsnNode fieldInsn, StringBuilder sb, Type typeAlt, int count, List<TryCatchBlockNode> list, Map<LabelNode, Integer> map) {
        String textAlt = fieldInsn.name;
        String descriptor = fieldInsn.desc;
        String textNext = this.usedByEmitNextLink(fieldInsn.owner);
        Type type = Type.getType(descriptor);
        int intOpcode = fieldInsn.getOpcode();
        boolean flag = intOpcode == 178 || intOpcode == 179;
        boolean flagAlt = intOpcode == 179 || intOpcode == 181;
        String textCur = Integer.toHexString(fieldInsn.hashCode());
        NativeVmCommonUtils.LocalVarDescriptor localVarDescriptor = this.cachedClassRefs.get(createLocalDescriptor(fieldInsn.owner, fieldInsn.name, fieldInsn.desc));
        if (localVarDescriptor != null && flag) {
            String textPrev = NativeCodegenSupport.descriptorLetterForSort(type);
            if (flagAlt) {
                sb.append("    ")
                        .append(localVarDescriptor.cType())
                        .append(" ")
                        .append(localVarDescriptor.varName())
                        .append("_next = ")
                        .append(emitUnboxJniValueCast(type, "stack[--sp]." + textPrev))
                        .append(";\n");
                sb.append("    ").append(localVarDescriptor.varName()).append(" = ").append(localVarDescriptor.varName()).append("_next;\n");
            } else {
                sb.append("    stack[sp++].").append(textPrev).append(" = ").append(localVarDescriptor.varName()).append(";\n");
            }
        } else {
            sb.append("    static jfieldID fid_").append(textCur).append(" = NULL;\n");
            if (flag) {
                sb.append("    static jclass fcls_").append(textCur).append(" = NULL;\n");
                sb.append("    if (fid_").append(textCur).append(" == NULL) {\n");
                emitEncBytecodeArray(sb, "field_owner_" + textCur, textNext, fieldInsn.hashCode() ^ 17999, "        ");
                sb.append("        jclass tmp = (*env)->FindClass(env, field_owner_").append(textCur).append(");\n");
                emitConditionalBlock(sb, "field_owner_" + textCur, "        ");
                sb.append("        if (tmp == NULL) {\n");
                sb.append("            ").append(this.cTypeName(typeAlt)).append("\n");
                sb.append("        }\n");
                sb.append("        if ((*env)->ExceptionCheck(env)) {\n");
                sb.append("            jthrowable pending = (*env)->ExceptionOccurred(env);\n");
                sb.append("            (*env)->ExceptionClear(env);\n");
                sb.append("            (*env)->Throw(env, pending);\n");
                sb.append("            (*env)->DeleteLocalRef(env, pending);\n");
                sb.append("            (*env)->DeleteLocalRef(env, tmp);\n");
                sb.append("            ").append(this.cTypeName(typeAlt)).append("\n");
                sb.append("        }\n");
                sb.append("        fcls_").append(textCur).append(" = (*env)->NewGlobalRef(env, tmp);\n");
                sb.append("        (*env)->DeleteLocalRef(env, tmp);\n");
                sb.append("        if (fcls_").append(textCur).append(" == NULL) {\n");
                emitNullPointerThrow(sb, "java/lang/OutOfMemoryError", "NewGlobalRef failed", "oom_ref_" + count, count ^ 5197645, "            ");
                sb.append("            ").append(this.cTypeName(typeAlt)).append("\n");
                sb.append("        }\n");
                emitEncBytecodeArray(sb, "field_name_" + textCur, textAlt, fieldInsn.hashCode() ^ 17998, "        ");
                emitEncBytecodeArray(sb, "field_desc_" + textCur, descriptor, fieldInsn.hashCode() ^ 17988, "        ");
                sb.append("        fid_")
                        .append(textCur)
                        .append(" = (*env)->GetStaticFieldID(env, fcls_")
                        .append(textCur)
                        .append(", field_name_")
                        .append(textCur)
                        .append(", field_desc_")
                        .append(textCur)
                        .append(");\n");
                emitConditionalBlock(sb, "field_name_" + textCur, "        ");
                emitConditionalBlock(sb, "field_desc_" + textCur, "        ");
            } else {
                sb.append("    if (fid_").append(textCur).append(" == NULL) {\n");
                emitEncBytecodeArray(sb, "field_owner_" + textCur, textNext, fieldInsn.hashCode() ^ 17999, "        ");
                sb.append("        jclass tmp = (*env)->FindClass(env, field_owner_").append(textCur).append(");\n");
                emitConditionalBlock(sb, "field_owner_" + textCur, "        ");
                sb.append("        if (tmp == NULL) {\n");
                sb.append("            ").append(this.cTypeName(typeAlt)).append("\n");
                sb.append("        }\n");
                sb.append("        if ((*env)->ExceptionCheck(env)) {\n");
                sb.append("            jthrowable pending = (*env)->ExceptionOccurred(env);\n");
                sb.append("            (*env)->ExceptionClear(env);\n");
                sb.append("            (*env)->Throw(env, pending);\n");
                sb.append("            (*env)->DeleteLocalRef(env, pending);\n");
                sb.append("            (*env)->DeleteLocalRef(env, tmp);\n");
                sb.append("            ").append(this.cTypeName(typeAlt)).append("\n");
                sb.append("        }\n");
                emitEncBytecodeArray(sb, "field_name_" + textCur, textAlt, fieldInsn.hashCode() ^ 17998, "        ");
                emitEncBytecodeArray(sb, "field_desc_" + textCur, descriptor, fieldInsn.hashCode() ^ 17988, "        ");
                sb.append("        fid_")
                        .append(textCur)
                        .append(" = (*env)->GetFieldID(env, tmp, field_name_")
                        .append(textCur)
                        .append(", field_desc_")
                        .append(textCur)
                        .append(");\n");
                emitConditionalBlock(sb, "field_name_" + textCur, "        ");
                emitConditionalBlock(sb, "field_desc_" + textCur, "        ");
                sb.append("        (*env)->DeleteLocalRef(env, tmp);\n");
            }

            sb.append("        if ((*env)->ExceptionCheck(env)) {\n");
            sb.append("            (*env)->ExceptionClear(env);\n");
            sb.append("        }\n");
            sb.append("    }\n");
            sb.append("    if (fid_").append(textCur).append(" == NULL) {\n");
            emitNullPointerThrow(sb, "java/lang/NoSuchFieldError", textNext + Main.runtimeMemberNames[4] + textAlt + " " + descriptor, "nsf_" + textCur, fieldInsn.hashCode() ^ 5133126, "        ");
            sb.append("        ").append(this.cTypeName(typeAlt)).append("\n");
            sb.append("    }\n");
            String textExtra = NativeCodegenSupport.cTypeForVoid(type);
            String textWork = NativeCodegenSupport.descriptorLetterForSort(type);
            if (flagAlt) {
                String text = "val_" + textCur;
                sb.append("    ").append(NativeCodegenSupport.voidTypeName(type)).append(" ").append(text).append(" = ").append(emitUnboxJniValueCast(type, "stack[--sp]." + textWork)).append(";\n");
                sb.append("    jobject obj_").append(textCur).append(" = ");
                sb.append(flag ? "NULL;\n" : "stack[--sp].l;\n");
                if (!flag) {
                    sb.append("    if (obj_").append(textCur).append(" == NULL) {\n");
                    emitNullPointerThrow(sb, "java/lang/NullPointerException", "Null pointer access", "npe_obj_" + count, count ^ 5132357, "        ");
                    sb.append("        ").append(this.cTypeName(typeAlt)).append("\n");
                    sb.append("    }\n");
                }

                if (this.antiDebugEnabled && (type.getSort() == 10 || type.getSort() == 9)) {
                    sb.append("    aide_vm_shadow_sync_preserve_exception(env, aide_shadow_arrays, 16);\n");
                    sb.append(this.stateValueSecondary.reportHandlerLookupFail(count, typeAlt, list, map));
                }

                String textTemp = flag ? "SetStatic" + textExtra + "Field" : "Set" + textExtra + "Field";
                sb.append("    (*env)->").append(textTemp).append("(env, ");
                sb.append(flag ? "fcls_" : "obj_").append(textCur);
                sb.append(", fid_").append(textCur).append(", ").append(text).append(");\n");
            } else {
                String textSub = flag ? "GetStatic" + textExtra + "Field" : "Get" + textExtra + "Field";
                sb.append("    jobject obj_").append(textCur).append(" = ");
                sb.append(flag ? "NULL;\n" : "stack[--sp].l;\n");
                if (!flag) {
                    sb.append("    if (obj_").append(textCur).append(" == NULL) {\n");
                    emitNullPointerThrow(sb, "java/lang/NullPointerException", "Null pointer access", "npe_obj_" + count, count ^ 5132357, "        ");
                    sb.append("        ").append(this.cTypeName(typeAlt)).append("\n");
                    sb.append("    }\n");
                }

                sb.append("    ").append(NativeCodegenSupport.voidTypeName(type)).append(" res_").append(textCur).append(" = (*env)->").append(textSub).append("(env, ");
                sb.append(flag ? "fcls_" : "obj_").append(textCur);
                sb.append(", fid_").append(textCur).append(");\n");
                sb.append("    stack[sp++].").append(textWork).append(" = res_").append(textCur).append(";\n");
            }

            sb.append(this.stateValueSecondary.reportHandlerLookupFail(count, typeAlt, list, map));
        }
    }

    private String[] jintArrayType(int count) {
        return switch (count) {
            case 79 -> new String[]{"jint", "i", "I", "jintArray"};
            case 80 -> new String[]{"jlong", "j", "J", "jlongArray"};
            case 81 -> new String[]{"jfloat", "f", "F", "jfloatArray"};
            case 82 -> new String[]{"jdouble", "d", "D", "jdoubleArray"};
            default -> new String[]{"jint", "i", "B", "jbyteArray"};
            case 85 -> new String[]{"jchar", "i", "C", "jcharArray"};
            case 86 -> new String[]{"jshort", "i", "S", "jshortArray"};
        };
    }

    private boolean usedByIsInitMethod(String text, String textAlt, String text2) {
        ClassMetadataEntry classEntry = this.session.getPipeline().getMain().getClasses().get(text);
        if (classEntry == null) {
            return false;
        }

        MethodNode methodNode = classEntry.hasMethodWithName(textAlt, text2);
        return this.hasStackTrace(methodNode);
    }

    public int getFallbackMethodCount() {
        return this.counterSecondary.get();
    }

    /**
     * Native type tuple for a primitive array opcode: {jni array class, jni element,
     * JVM descriptor letter, C letter}.
     */
    private String[] formatOutputText(int count) {
        return switch (count) {
            case 46 -> new String[]{"jintArray", "jint", "I", "i"};
            case 47 -> new String[]{"jlongArray", "jlong", "J", "j"};
            case 48 -> new String[]{"jfloatArray", "jfloat", "F", "f"};
            case 49 -> new String[]{"jdoubleArray", "jdouble", "D", "d"};
            case 52 -> new String[]{"jcharArray", "jchar", "C", "i"};
            case 53 -> new String[]{"jshortArray", "jshort", "S", "i"};
            default -> new String[]{"jbyteArray", "jint", "B", "i"};
        };
    }

    public int getPrimaryMethodCount() {
        return this.counter.get();
    }

    private String popLocalFrameStmt() {
        return this.strictModeEnabled ? "(*env)->PopLocalFrame(env, NULL);" : "";
    }

    private void emitNodeByKind(TableSwitchInsnNode tableSwitchInsnNode, StringBuilder sb) {
        String text = formatHexInt(tableSwitchInsnNode.hashCode());
        sb.append("    jint key_").append(text).append(" = stack[--sp].i;\n");
        sb.append("    switch (key_").append(text).append(") {\n");
        int count = tableSwitchInsnNode.min;

        for (int idx = 0; idx < tableSwitchInsnNode.labels.size(); idx++) {
            LabelNode labelNode = tableSwitchInsnNode.labels.get(idx);
            sb.append("        case ").append(count + idx).append(": goto ").append(NativeCodegenSupport.descriptorNameFor(labelNode)).append(";\n");
        }

        sb.append("        default: goto ").append(NativeCodegenSupport.descriptorNameFor(tableSwitchInsnNode.dflt)).append(";\n");
        sb.append("    }\n");
    }

    private void appendFormattedSectionAlt(JumpInsnNode jumpInsn, StringBuilder sb, int count) {
        String text = NativeCodegenSupport.descriptorNameFor(jumpInsn.label);
        String textAlt = formatHexInt(jumpInsn.hashCode());
        sb.append("    jint v2_").append(textAlt).append(" = stack[--sp].i;\n");
        sb.append("    jint v1_").append(textAlt).append(" = stack[--sp].i;\n");
        sb.append("    if (v1_").append(textAlt).append(" ");
        switch (count) {
            case 159:
                sb.append("==");
                break;
            case 160:
                sb.append("!=");
                break;
            case 161:
                sb.append("<");
                break;
            case 162:
                sb.append(">=");
                break;
            case 163:
                sb.append(">");
                break;
            case 164:
                sb.append("<=");
        }

        sb.append(" v2_").append(textAlt).append(") { goto ").append(text).append("; }\n");
    }

    private List<NativeVmCommonUtils.MethodDispatchTarget> filterByAccess(int count, String text, String textAlt, String text2) {
        if (count != 185 && count != 182) {
            return List.of();
        }

        ArrayList items = new ArrayList();

        for (ClassMetadataEntry classEntry : this.session.getPipeline().getMain().getClasses().values()) {
            if (classEntry != null && !classEntry.isInterfaceFlag() && !classEntry.isAbstractFlag()) {
                MethodNode methodNode = classEntry.hasMethodWithName(textAlt, text2);
                if (methodNode != null && (methodNode.access & 1280) == 0 && this.stateValueSecondary.delegateTripleMatch(classEntry.getName(), textAlt, text2) && !this.hasStackTrace(methodNode)) {
                    items.add(new NativeVmCommonUtils.MethodDispatchTarget(this.stateValueSecondary.joinWithSeparatorSecondary(classEntry.getName(), textAlt, text2), classEntry.getName(), textAlt, text2, false));
                }
            }
        }

        items.sort(java.util.Comparator.comparing((NativeVmCommonUtils.MethodDispatchTarget methodDispatchTarget) -> methodDispatchTarget.nameOrTagSecondary));
        return items.size() > 8 ? items.subList(0, 8) : items;
    }

    private void emitStackUnderflow(Frame<BasicValue> frame, StringBuilder builder, Type type) {
        builder.append("    if (sp < 1) { ").append(this.popLocalFrameStmt()).append(" ").append(this.cTypeName(type)).append(" }\n");
        BasicValue basicValue = (BasicValue) frame.getStack(frame.getStackSize() - 1);
        if (NativeCodegenSupport.isPrimitiveOrReferenceDescriptor(basicValue) && !this.exceptionCheckEnabled) {
            builder.append("    stack[sp].l = (*env)->NewLocalRef(env, stack[sp-1].l);\n");
            builder.append("    sp++;\n");
        } else {
            builder.append("    stack[sp] = stack[sp-1]; sp++;\n");
        }
    }

    private boolean computeHasAccessFlag(String text, String textAlt, String text2) {
        ClassMetadataEntry classEntry = this.session.getPipeline().getMain().getClasses().get(text);
        if (classEntry == null || classEntry.isInterfaceFlag()) {
            return false;
        }

        if (classEntry.isFinalFlag()) {
            return true;
        }

        MethodNode methodNode = classEntry.hasMethodWithName(textAlt, text2);
        return methodNode != null && (methodNode.access & 18) != 0;
    }

    private boolean isFastConcatCall(InvokeDynamicInsnNode invokeDynamicInsnNode, StringBuilder sb, Type type, String textAlt, Type[] typeArray, String textNext) {
        if (typeArray.length == 1 && typeArray[0].getSort() == 10 && "java/lang/String".equals(typeArray[0].getInternalName())) {
            int intSlot = textNext.indexOf(1);
            if (intSlot >= 0 && textNext.indexOf(1, intSlot + 1) < 0) {
                String textCur = textNext.substring(0, intSlot);
                String textPrev = textNext.substring(intSlot + 1);
                String text = "concat_fast_" + textAlt;
                sb.append("    {\n");
                sb.append("        jstring ").append(text).append("_arg = (jstring)stack[--sp].l;\n");
                sb.append("        const jchar ").append(text).append("_null_chars[] = { 'n', 'u', 'l', 'l' };\n");
                sb.append("        int ").append(text).append("_arg_is_null = (").append(text).append("_arg == NULL);\n");
                sb.append("        jint ")
                        .append(text)
                        .append("_src_len = ")
                        .append(text)
                        .append("_arg_is_null ? 4 : (*env)->GetStringLength(env, ")
                        .append(text)
                        .append("_arg);\n");
                sb.append("        if (").append(text).append("_arg != NULL) {\n");
                sb.append("            if ((*env)->ExceptionCheck(env)) { ").append(this.cTypeName(type)).append(" }\n");
                sb.append("        }\n");
                int len = textCur.length();
                int lenAlt = textPrev.length();
                sb.append("        jint ").append(text).append("_total = ").append(len + lenAlt).append(" + ").append(text).append("_src_len;\n");
                sb.append("        jchar ").append(text).append("_stack_buf[256];\n");
                sb.append("        jchar *").append(text).append("_buf = ").append(text).append("_stack_buf;\n");
                sb.append("        size_t ").append(text).append("_bytes = (size_t)").append(text).append("_total * sizeof(jchar);\n");
                sb.append("        if (").append(text).append("_total > 256) {\n");
                sb.append("            ").append(text).append("_buf = (jchar*)malloc(").append(text).append("_bytes);\n");
                sb.append("            if (").append(text).append("_buf == NULL) {\n");
                emitNullPointerThrow(sb, "java/lang/OutOfMemoryError", "String concat allocation failed", "oom_concat_" + textAlt, invokeDynamicInsnNode.hashCode() ^ 5197645, "                ");
                sb.append("                ").append(this.cTypeName(type)).append("\n");
                sb.append("            }\n");
                sb.append("        }\n");
                sb.append("        jint ").append(text).append("_pos = 0;\n");
                this.emitJintBufLoop(sb, text, textCur, "prefix", invokeDynamicInsnNode.hashCode() ^ 5263942);
                sb.append("        if (").append(text).append("_arg_is_null) {\n");
                sb.append("            memcpy(")
                        .append(text)
                        .append("_buf + ")
                        .append(text)
                        .append("_pos, ")
                        .append(text)
                        .append("_null_chars, sizeof(")
                        .append(text)
                        .append("_null_chars));\n");
                sb.append("        } else {\n");
                sb.append("            (*env)->GetStringRegion(env, ")
                        .append(text)
                        .append("_arg, 0, ")
                        .append(text)
                        .append("_src_len, ")
                        .append(text)
                        .append("_buf + ")
                        .append(text)
                        .append("_pos);\n");
                sb.append("            if ((*env)->ExceptionCheck(env)) {\n");
                sb.append("                aide_wipe(").append(text).append("_buf, ").append(text).append("_bytes);\n");
                sb.append("                if (").append(text).append("_buf != ").append(text).append("_stack_buf) free(").append(text).append("_buf);\n");
                sb.append("                ").append(this.cTypeName(type)).append("\n");
                sb.append("            }\n");
                sb.append("        }\n");
                sb.append("        ").append(text).append("_pos += ").append(text).append("_src_len;\n");
                this.emitJintBufLoop(sb, text, textPrev, "suffix", invokeDynamicInsnNode.hashCode() ^ 5461318);
                sb.append("        jstring ")
                        .append(text)
                        .append("_res = (*env)->NewString(env, ")
                        .append(text)
                        .append("_buf, ")
                        .append(text)
                        .append("_total);\n");
                sb.append("        aide_wipe(").append(text).append("_buf, ").append(text).append("_bytes);\n");
                sb.append("        if (").append(text).append("_buf != ").append(text).append("_stack_buf) free(").append(text).append("_buf);\n");
                sb.append("        if (").append(text).append("_res == NULL || (*env)->ExceptionCheck(env)) { ").append(this.cTypeName(type)).append(" }\n");
                sb.append("        stack[sp++].l = ").append(text).append("_res;\n");
                sb.append("    }\n");
                return true;
            } else {
                return false;
            }
        } else {
            return false;
        }
    }

    private void usedByEmitMethodDispatch(Frame<BasicValue> frame, StringBuilder builder, Type type) {
        builder.append("    if (sp <= 0) {\n");
        builder.append("        log_debug(\"[JNI] Stack underflow detected in POP at sp=%d\\n\", sp);\n");
        builder.append("        ").append(this.cTypeName(type)).append("\n");
        builder.append("    }\n");
        builder.append("    sp--;\n");
    }

    private void emitStackUnderflowAlt(Frame<BasicValue> frame, StringBuilder builder, Type type) {
        builder.append("    if (sp < 2) { ").append(this.popLocalFrameStmt()).append(" ").append(this.cTypeName(type)).append(" }\n");
        BasicValue basicValue = (BasicValue) frame.getStack(frame.getStackSize() - 1);
        builder.append("    stack[sp] = stack[sp-1];\n");
        builder.append("    stack[sp-1] = stack[sp-2];\n");
        builder.append("    stack[sp-2] = stack[sp];\n");
        if (NativeCodegenSupport.isPrimitiveOrReferenceDescriptor(basicValue) && !this.exceptionCheckEnabled) {
            builder.append("    stack[sp].l = (*env)->NewLocalRef(env, stack[sp].l);\n");
        }

        builder.append("    sp++;\n");
    }

    private void reportUnbalancedBraces(String text, int count, int countAlt) {
        int intCount = 0;
        boolean booleanFlag = false;
        boolean flag = false;

        for (char ch : text.toCharArray()) {
            if (flag) {
                flag = false;
            } else if (ch == '\\') {
                flag = true;
            } else if (ch == '"' && !booleanFlag) {
                booleanFlag = true;
            } else if (ch == '"') {
                booleanFlag = false;
            } else if (!booleanFlag) {
                if (ch == '{') {
                    intCount++;
                } else if (ch == '}') {
                    intCount--;
                }
            }
        }

        if (intCount != 0) {
            throw new RuntimeException("Unbalanced braces in instruction " + count + " opcode " + countAlt + ": " + intCount + "\nCode:\n" + text);
        }
    }

    private String usedByEmitNextLink(String text) {
        Map map = this.session.formatOutputText();
        if (map != null && !map.isEmpty()) {
            String textAlt = text.replace('/', '.');
            String textNext = (String) map.get(textAlt);
            return textNext != null ? textNext.replace('.', '/') : text;
        } else {
            return text;
        }
    }

    private void usedByEmitMethodDispatchAlt(Frame<BasicValue> frame, StringBuilder builder, Type type) {
        builder.append("    if (sp < 1) { ").append(this.popLocalFrameStmt()).append(" ").append(this.cTypeName(type)).append(" }\n");
        BasicValue basicValue = (BasicValue) frame.getStack(frame.getStackSize() - 1);
        if (basicValue.getSize() == 2) {
            builder.append("    sp--;\n");
        } else {
            builder.append("    if (sp < 2) { ").append(this.popLocalFrameStmt()).append(" ").append(this.cTypeName(type)).append(" }\n");
            builder.append("    sp -= 2;\n");
        }
    }

    private void declareJintKey(LookupSwitchInsnNode lookupSwitchInsnNode, StringBuilder sb) {
        String text = formatHexInt(lookupSwitchInsnNode.hashCode());
        sb.append("    jint key_").append(text).append(" = stack[--sp].i;\n");
        sb.append("    switch (key_").append(text).append(") {\n");

        for (int idx = 0; idx < lookupSwitchInsnNode.keys.size(); idx++) {
            Integer integer = lookupSwitchInsnNode.keys.get(idx);
            LabelNode labelNode = lookupSwitchInsnNode.labels.get(idx);
            sb.append("        case ").append(integer).append(": goto ").append(NativeCodegenSupport.descriptorNameFor(labelNode)).append(";\n");
        }

        sb.append("        default: goto ").append(NativeCodegenSupport.descriptorNameFor(lookupSwitchInsnNode.dflt)).append(";\n");
        sb.append("    }\n");
    }

    private void emitStringBuilderAppendLong(StringBuilder builder, String text, int count, Type type, Type typeAlt) {
        int intSort = type.getSort();
        String textAlt;
        if (intSort == 7) {
            textAlt = "g_mid_StringBuilder_append_long";
        } else if (intSort == 6 || intSort == 8) {
            textAlt = "g_mid_StringBuilder_append_double";
        } else if (intSort == 10) {
            if ("java/lang/String".equals(type.getInternalName())) {
                textAlt = "g_mid_StringBuilder_append_String";
            } else {
                textAlt = "g_mid_StringBuilder_append_Object";
            }
        } else {
            textAlt = "g_mid_StringBuilder_append_int";
        }

        builder.append("        if (").append(textAlt).append(" == NULL) { ").append(this.cTypeName(typeAlt)).append(" }\n");
        builder.append("        (*env)->CallObjectMethod(env, concat_sb_").append(text).append(", ").append(textAlt).append(", ");
        if (intSort == 6) {
            builder.append("(jdouble)concat_arg_").append(text).append("_").append(count);
        } else {
            builder.append("concat_arg_").append(text).append("_").append(count);
        }

        builder.append(");\n");
        builder.append("        if ((*env)->ExceptionCheck(env)) { ").append(this.cTypeName(typeAlt)).append(" }\n");
    }

    private void appendFormattedSection(StringBuilder builder, String textAlt, StringBuilder builderAlt, int count, Type type) {
        if (builderAlt.length() != 0) {
            String text = "concat_lit_" + textAlt + "_" + count;
            builder.append("        static jstring ").append(text).append("_cache = NULL;\n");
            builder.append("        if (").append(text).append("_cache == NULL) {\n");
            emitEncBytecodeArray(builder, text + "_chars", builderAlt.toString(), (textAlt + count).hashCode() ^ 4410441, "            ");
            builder.append("            jstring ").append(text).append("_local = (*env)->NewStringUTF(env, ").append(text).append("_chars);\n");
            emitConditionalBlock(builder, text + "_chars", "            ");
            builder.append("            if (").append(text).append("_local == NULL || (*env)->ExceptionCheck(env)) { ").append(this.cTypeName(type)).append(" }\n");
            builder.append("            ").append(text).append("_cache = (jstring)(*env)->NewGlobalRef(env, ").append(text).append("_local);\n");
            builder.append("            (*env)->DeleteLocalRef(env, ").append(text).append("_local);\n");
            builder.append("            if (").append(text).append("_cache == NULL || (*env)->ExceptionCheck(env)) { ").append(this.cTypeName(type)).append(" }\n");
            builder.append("        }\n");
            builder.append("        (*env)->CallObjectMethod(env, concat_sb_")
                    .append(textAlt)
                    .append(", g_mid_StringBuilder_append_String, ")
                    .append(text)
                    .append("_cache);\n");
            builder.append("        if ((*env)->ExceptionCheck(env)) { ").append(this.cTypeName(type)).append(" }\n");
        }
    }

    private String getDescriptorViaType(Type type) {
        return type.getDescriptor();
    }

    private void emitClassNameCache(TypeInsnNode typeInsn, StringBuilder sb, Type type) {
        String text = formatHexInt(typeInsn.hashCode());
        String descriptor = this.formatOutputText(typeInsn.desc);
        emitEncBytecodeArray(sb, "new_cls_name_" + text, descriptor, typeInsn.hashCode() ^ 5129559, "    ");
        sb.append("    jclass cls_").append(text).append(" = (*env)->FindClass(env, new_cls_name_").append(text).append(");\n");
        emitConditionalBlock(sb, "new_cls_name_" + text, "    ");
        sb.append("    if (cls_").append(text).append(" == NULL) {\n");
        sb.append("        if (!(*env)->ExceptionCheck(env)) {\n");
        emitNullPointerThrow(sb, "java/lang/NoClassDefFoundError", descriptor, "ncdfe_" + text, typeInsn.hashCode() ^ 5129028, "            ");
        sb.append("        }\n");
        sb.append("        ").append(this.cTypeName(type)).append("\n");
        sb.append("    }\n");
        sb.append("    jobject obj_").append(text).append(" = (*env)->AllocObject(env, cls_").append(text).append(");\n");
        sb.append("    if (obj_").append(text).append(" == NULL) {\n");
        emitNullPointerThrow(sb, "java/lang/OutOfMemoryError", "AllocObject failed", "oom_alloc_" + text, typeInsn.hashCode() ^ 5194314, "        ");
        sb.append("        ").append(this.cTypeName(type)).append("\n");
        sb.append("    }\n");
        sb.append("    stack[sp++].l = obj_").append(text).append(";\n");
    }

    private void usedByEmitPolyArg(
            String textAlt,
            Type[] typeArray,
            Type typeAlt,
            Type typeNext,
            StringBuilder sb,
            int count,
            int countAlt,
            List<TryCatchBlockNode> list,
            Map<LabelNode, Integer> map,
            String textNext,
            String textCur,
            String textPrev,
            boolean flag,
            boolean flagAlt
    ) {
        String text = "args_" + textAlt + "_fb";
        int intBound = Math.max(1, typeArray.length);
        sb.append("    jvalue *").append(text).append(" = (jvalue*)calloc(").append(intBound).append(", sizeof(jvalue));\n");
        sb.append("    if (").append(text).append(" == NULL) {\n");
        emitNullPointerThrow(sb, "java/lang/OutOfMemoryError", "JNI argument allocation failed", "oom_args_" + textAlt + "_fb", count ^ 4280903, "        ");
        sb.append("        ").append(this.cTypeName(typeNext)).append("\n");
        sb.append("    }\n");

        for (int idx = typeArray.length - 1; idx >= 0; idx--) {
            Type type = typeArray[idx];
            String textExtra = NativeCodegenSupport.descriptorLetterForSort(type);
            sb.append("    ")
                    .append(text)
                    .append("[")
                    .append(idx)
                    .append("].")
                    .append(formatOutputText(type))
                    .append(" = ")
                    .append(emitUnboxJniValueCast(type, "stack[--sp]." + textExtra))
                    .append(";\n");
        }

        sb.append("    static jclass cls_").append(textAlt).append("_fb = NULL;\n");
        sb.append("    static jmethodID mid_").append(textAlt).append("_fb = NULL;\n");
        sb.append("    if (mid_").append(textAlt).append("_fb == NULL) {\n");
        emitEncBytecodeArray(sb, "method_owner_" + textAlt + "_fb", textNext, count ^ 19791, "        ");
        sb.append("        jclass tmp_fb = (*env)->FindClass(env, method_owner_").append(textAlt).append("_fb);\n");
        emitConditionalBlock(sb, "method_owner_" + textAlt + "_fb", "        ");
        sb.append("        if (tmp_fb == NULL) { ").append(this.cTypeName(typeNext)).append(" }\n");
        sb.append("        cls_").append(textAlt).append("_fb = (*env)->NewGlobalRef(env, tmp_fb);\n");
        sb.append("        (*env)->DeleteLocalRef(env, tmp_fb);\n");
        sb.append("        if (cls_").append(textAlt).append("_fb == NULL) { ").append(this.cTypeName(typeNext)).append(" }\n");
        emitEncBytecodeArray(sb, "method_name_" + textAlt + "_fb", textCur, count ^ 19790, "        ");
        emitEncBytecodeArray(sb, "method_desc_" + textAlt + "_fb", textPrev, count ^ 19780, "        ");
        String textWork = flag ? "GetStaticMethodID" : "GetMethodID";
        sb.append("        mid_")
                .append(textAlt)
                .append("_fb = (*env)->")
                .append(textWork)
                .append("(env, cls_")
                .append(textAlt)
                .append("_fb, method_name_")
                .append(textAlt)
                .append("_fb, method_desc_")
                .append(textAlt)
                .append("_fb);\n");
        emitConditionalBlock(sb, "method_name_" + textAlt + "_fb", "        ");
        emitConditionalBlock(sb, "method_desc_" + textAlt + "_fb", "        ");
        sb.append("        if (mid_").append(textAlt).append("_fb == NULL) { ").append(this.cTypeName(typeNext)).append(" }\n");
        sb.append("    }\n");
        sb.append("    jobject obj_").append(textAlt).append("_fb = NULL;\n");
        if (!flag) {
            sb.append("    obj_").append(textAlt).append("_fb = stack[--sp].l;\n");
            sb.append("    if (obj_").append(textAlt).append("_fb == NULL) {\n");
            emitNullPointerThrow(sb, "java/lang/NullPointerException", "Null pointer access", "npe_fb_" + textAlt, count ^ 5132357, "        ");
            sb.append("        ").append(this.cTypeName(typeNext)).append("\n");
            sb.append("    }\n");
        }

        String textTemp = NativeCodegenSupport.cTypeForVoid(typeAlt);
        String textSub = flag ? "CallStatic" + textTemp + "MethodA" : (flagAlt ? "CallNonvirtual" + textTemp + "MethodA" : "Call" + textTemp + "MethodA");
        if (typeAlt.getSort() != 0) {
            sb.append("    ");
            sb.append(NativeCodegenSupport.voidTypeName(textTemp.equals("Object") ? Type.getObjectType(Main.runtimeMemberNames[7]) : typeAlt)).append(" res_").append(textAlt).append("_fb = 0;\n");
        }

        if (this.antiDebugEnabled) {
            sb.append("    aide_vm_shadow_sync_preserve_exception(env, aide_shadow_arrays, 16);\n");
            sb.append(this.stateValueSecondary.reportHandlerLookupFail(countAlt, typeNext, list, map));
        }

        sb.append("    ");
        if (typeAlt.getSort() != 0) {
            sb.append("res_").append(textAlt).append("_fb = ");
        }

        sb.append("(*env)->").append(textSub).append("(env, ");
        if (flag) {
            sb.append("cls_").append(textAlt).append("_fb");
        } else if (flagAlt) {
            sb.append("obj_").append(textAlt).append("_fb, cls_").append(textAlt).append("_fb");
        } else {
            sb.append("obj_").append(textAlt).append("_fb");
        }

        sb.append(", mid_").append(textAlt).append("_fb, ").append(text).append(");\n");
        sb.append("    free(").append(text).append(");\n");
        if (typeAlt.getSort() != 0) {
            sb.append("    stack[sp++].").append(NativeCodegenSupport.descriptorLetterForSort(typeAlt)).append(" = res_").append(textAlt).append("_fb;\n");
        }

        sb.append(this.stateValueSecondary.reportHandlerLookupFail(countAlt, typeNext, list, map));
    }

    private void emitPolyArg(
            List<NativeVmCommonUtils.MethodDispatchTarget> list,
            String textAlt,
            Type[] typeArray,
            Type typeAlt,
            Type typeNext,
            StringBuilder sb,
            int count,
            int countAlt,
            List<TryCatchBlockNode> listAlt,
            Map<LabelNode, Integer> map,
            String textNext,
            String textCur,
            String textPrev,
            boolean flag,
            boolean flagAlt
    ) {
        for (int idx = typeArray.length - 1; idx >= 0; idx--) {
            Type type = typeArray[idx];
            String textExtra = NativeCodegenSupport.descriptorLetterForSort(type);
            sb.append("    ")
                    .append(NativeCodegenSupport.voidTypeName(type))
                    .append(" poly_arg_")
                    .append(textAlt)
                    .append("_")
                    .append(idx)
                    .append(" = ")
                    .append(emitUnboxJniValueCast(type, "stack[--sp]." + textExtra))
                    .append(";\n");
        }

        sb.append("    jobject poly_obj_").append(textAlt).append(" = stack[--sp].l;\n");
        sb.append("    if (poly_obj_").append(textAlt).append(" == NULL) {\n");
        emitNullPointerThrow(sb, "java/lang/NullPointerException", "Null pointer access", "npe_poly_" + textAlt, count ^ 1347374169, "        ");
        sb.append("        ").append(this.cTypeName(typeNext)).append("\n");
        sb.append("    }\n");
        String text = "poly_done_" + textAlt;
        String textWork = "poly_fallback_" + textAlt;
        sb.append("    static jclass poly_cache_cls_").append(textAlt).append("[4] = { NULL, NULL, NULL, NULL };\n");
        sb.append("    static jint poly_cache_target_").append(textAlt).append("[4] = { -1, -1, -1, -1 };\n");
        sb.append("    static jint poly_cache_rr_").append(textAlt).append(" = 0;\n");
        sb.append("    jclass poly_obj_cls_").append(textAlt).append(" = (*env)->GetObjectClass(env, poly_obj_").append(textAlt).append(");\n");
        sb.append("    if (poly_obj_cls_").append(textAlt).append(" == NULL) { ").append(this.cTypeName(typeNext)).append(" }\n");

        for (int idxAlt = 0; idxAlt < 4; idxAlt++) {
            sb.append("    if (poly_cache_cls_")
                    .append(textAlt)
                    .append("[")
                    .append(idxAlt)
                    .append("] != NULL && (*env)->IsSameObject(env, poly_obj_cls_")
                    .append(textAlt)
                    .append(", poly_cache_cls_")
                    .append(textAlt)
                    .append("[")
                    .append(idxAlt)
                    .append("])) {\n");

            for (int idxNext = 0; idxNext < list.size(); idxNext++) {
                sb.append("        if (poly_cache_target_")
                        .append(textAlt)
                        .append("[")
                        .append(idxAlt)
                        .append("] == ")
                        .append(idxNext)
                        .append(") { (*env)->DeleteLocalRef(env, poly_obj_cls_")
                        .append(textAlt)
                        .append("); goto poly_hit_")
                        .append(textAlt)
                        .append("_")
                        .append(idxNext)
                        .append("; }\n");
            }

            sb.append("    }\n");
        }

        for (int idxCur = 0; idxCur < list.size(); idxCur++) {
            NativeVmCommonUtils.MethodDispatchTarget methodDispatchTarget = (NativeVmCommonUtils.MethodDispatchTarget) list.get(idxCur);
            String textTemp = textAlt + "_" + idxCur;
            sb.append("    static jclass poly_cls_").append(textTemp).append(" = NULL;\n");
            sb.append("    if (poly_cls_").append(textTemp).append(" == NULL) {\n");
            emitEncBytecodeArray(sb, "poly_owner_" + textTemp, methodDispatchTarget.nameOrTagSecondary, count ^ methodDispatchTarget.nameOrTagSecondary.hashCode(), "        ");
            sb.append("        jclass tmp_poly_cls_").append(textTemp).append(" = (*env)->FindClass(env, poly_owner_").append(textTemp).append(");\n");
            emitConditionalBlock(sb, "poly_owner_" + textTemp, "        ");
            sb.append("        if (tmp_poly_cls_").append(textTemp).append(" != NULL) {\n");
            sb.append("            poly_cls_").append(textTemp).append(" = (jclass)(*env)->NewGlobalRef(env, tmp_poly_cls_").append(textTemp).append(");\n");
            sb.append("            (*env)->DeleteLocalRef(env, tmp_poly_cls_").append(textTemp).append(");\n");
            sb.append("        } else if ((*env)->ExceptionCheck(env)) {\n");
            sb.append("            (*env)->ExceptionClear(env);\n");
            sb.append("        }\n");
            sb.append("    }\n");
            sb.append("    if (poly_cls_")
                    .append(textTemp)
                    .append(" != NULL && (*env)->IsInstanceOf(env, poly_obj_")
                    .append(textAlt)
                    .append(", poly_cls_")
                    .append(textTemp)
                    .append(")) {\n");
            sb.append("        jint poly_slot_").append(textTemp).append(" = poly_cache_rr_").append(textAlt).append(" & 3;\n");
            sb.append("        poly_cache_rr_").append(textAlt).append(" = (poly_cache_rr_").append(textAlt).append(" + 1) & 3;\n");
            sb.append("        if (poly_cache_cls_")
                    .append(textAlt)
                    .append("[poly_slot_")
                    .append(textTemp)
                    .append("] != NULL) (*env)->DeleteGlobalRef(env, poly_cache_cls_")
                    .append(textAlt)
                    .append("[poly_slot_")
                    .append(textTemp)
                    .append("]);\n");
            sb.append("        poly_cache_cls_")
                    .append(textAlt)
                    .append("[poly_slot_")
                    .append(textTemp)
                    .append("] = (jclass)(*env)->NewGlobalRef(env, poly_obj_cls_")
                    .append(textAlt)
                    .append(");\n");
            sb.append("        poly_cache_target_").append(textAlt).append("[poly_slot_").append(textTemp).append("] = ").append(idxCur).append(";\n");
            sb.append("        (*env)->DeleteLocalRef(env, poly_obj_cls_").append(textAlt).append(");\n");
            sb.append("        goto poly_hit_").append(textAlt).append("_").append(idxCur).append(";\n");
            sb.append("    }\n");
        }

        sb.append("    goto ").append(textWork).append(";\n");
        sb.append(textWork).append(":;\n");
        sb.append("    if (poly_obj_cls_").append(textAlt).append(" != NULL) (*env)->DeleteLocalRef(env, poly_obj_cls_").append(textAlt).append(");\n");
        sb.append("    stack[sp++].l = poly_obj_").append(textAlt).append(";\n");

        for (int idxPrev = 0; idxPrev < typeArray.length; idxPrev++) {
            sb.append("    stack[sp++].").append(NativeCodegenSupport.descriptorLetterForSort(typeArray[idxPrev])).append(" = poly_arg_").append(textAlt).append("_").append(idxPrev).append(";\n");
        }

        this.usedByEmitPolyArg(textAlt, typeArray, typeAlt, typeNext, sb, count, countAlt, listAlt, map, textNext, textCur, textPrev, flag, flagAlt);
        sb.append("    goto ").append(text).append(";\n");

        for (int idxExtra = 0; idxExtra < list.size(); idxExtra++) {
            NativeVmCommonUtils.MethodDispatchTarget methodDispatchTargetAlt = (NativeVmCommonUtils.MethodDispatchTarget) list.get(idxExtra);
            String textSub = textAlt + "_" + idxExtra;
            sb.append("poly_hit_").append(textAlt).append("_").append(idxExtra).append(":;\n");
            if (this.antiDebugEnabled) {
                sb.append("    aide_vm_shadow_sync_preserve_exception(env, aide_shadow_arrays, 16);\n");
                sb.append("    if ((*env)->ExceptionCheck(env)) {\n");
                sb.append("        ").append(this.cTypeName(typeNext)).append("\n");
                sb.append("    }\n");
            }

            sb.append("    ");
            if (typeAlt.getSort() != 0) {
                sb.append(NativeCodegenSupport.voidTypeName(typeAlt)).append(" poly_res_").append(textSub).append(" = ");
            }

            sb.append(methodDispatchTargetAlt.nameOrTagTertiary).append("(env, poly_obj_").append(textAlt);

            for (int idxWork = 0; idxWork < typeArray.length; idxWork++) {
                sb.append(", poly_arg_").append(textAlt).append("_").append(idxWork);
            }

            sb.append(");\n");
            if (typeAlt.getSort() != 0) {
                sb.append("    stack[sp++].").append(NativeCodegenSupport.descriptorLetterForSort(typeAlt)).append(" = poly_res_").append(textSub).append(";\n");
            }

            sb.append(this.stateValueSecondary.reportHandlerLookupFail(countAlt, typeNext, listAlt, map));
            sb.append("    goto ").append(text).append(";\n");
        }

        sb.append(text).append(":;\n");
    }

    private void emitNewClassCache(TypeInsnNode typeInsn, StringBuilder sb, Type type, int count) {
        String text = formatHexInt(typeInsn.hashCode());
        String descriptor = this.formatOutputText(typeInsn.desc);
        sb.append("    jsize len_").append(text).append(" = stack[--sp].i;\n");
        emitEncBytecodeArray(sb, "anew_cls_name_" + text, descriptor, typeInsn.hashCode() ^ 4279895, "    ");
        sb.append("    jclass cls_").append(text).append(" = (*env)->FindClass(env, anew_cls_name_").append(text).append(");\n");
        emitConditionalBlock(sb, "anew_cls_name_" + text, "    ");
        sb.append("    if (cls_").append(text).append(" == NULL) {\n");
        sb.append("        ").append(this.cTypeName(type)).append("\n");
        sb.append("    }\n");
        sb.append("    stack[sp++].l = (*env)->NewObjectArray(env, len_").append(text).append(", cls_").append(text).append(", NULL);\n");
        sb.append("    (*env)->ExceptionCheck(env);\n");
    }

    /** Name of the VM opcode that creates an array of the given element kind. */

    public void assignLocalMapNullSafe(Map<NativeVmCommonUtils.MethodSignatureRef, NativeVmCommonUtils.LocalVarDescriptor> map) {
        this.cachedClassRefs = map == null ? Collections.emptyMap() : map;
    }

    private void emitCachedJstring(LdcInsnNode ldcInsn, StringBuilder sb, Type type) {
        String text = (String) ldcInsn.cst;
        AntiDebugThresholdTable.GateThresholdConfig gateThresholdConfig = this.stateValue.getStateMachine().resolveGateThresholdConfig(text);
        String textAlt = formatHexInt(ldcInsn.hashCode());
        sb.append("    {\n");
        sb.append("        static jstring cached_").append(textAlt).append(" = NULL;\n");
        sb.append("        if (cached_").append(textAlt).append(" == NULL) {\n");
        int count = AntiDebugThresholdTable.AntiDebugStateMachine.computeHashGateName(text, ldcInsn.hashCode() ^ 5461074);
        int countAlt = AntiDebugThresholdTable.AntiDebugStateMachine.computeMixRegisterSelector(gateThresholdConfig.indexOrCount, count);
        sb.append("            jstring tmp = string_vault_get_bound(env, ")
                .append(Integer.toUnsignedString(countAlt))
                .append("u, ")
                .append(Integer.toUnsignedString(count))
                .append("u);\n");
        sb.append("            if (tmp == NULL) {\n");
        sb.append("                ").append(this.cTypeName(type)).append("\n");
        sb.append("            }\n");
        sb.append("            cached_").append(textAlt).append(" = (*env)->NewGlobalRef(env, tmp);\n");
        sb.append("            (*env)->DeleteLocalRef(env, tmp);\n");
        sb.append("            if (cached_").append(textAlt).append(" == NULL) {\n");
        sb.append("                ").append(this.cTypeName(type)).append("\n");
        sb.append("            }\n");
        sb.append("        }\n");
        sb.append("        stack[sp++].l = (*env)->NewLocalRef(env, cached_").append(textAlt).append(");\n");
        sb.append("    }\n");
    }

    private void emitLocalsDecl(VarInsnNode varAccess, StringBuilder builder, Type type) {
        int count = varAccess.var;
        builder.append("    if (sp <= 0) {\n");
        builder.append("        log_debug(\"[JNI] Stack underflow in ASTORE at sp=%d\\n\", sp);\n");
        builder.append("        ").append(this.cTypeName(type)).append("\n");
        builder.append("    }\n");
        builder.append("    if (").append(count).append(" < 0 || ").append(count).append(" >= maxLocals) {\n");
        builder.append("        log_debug(\"[JNI] Invalid local variable index %d\\n\", ").append(count).append(");\n");
        builder.append("        ").append(this.cTypeName(type)).append("\n");
        builder.append("    }\n");
        builder.append("    locals[").append(count).append("].l = stack[--sp].l;\n");
    }

    /**
     * Name of the VM opcode that creates an array of the given element kind.
     */
    private String emitNewPrimitiveArray(int count) {
        return switch (count) {
            case 4 -> "NewBooleanArray";
            case 5 -> "NewCharArray";
            case 6 -> "NewFloatArray";
            case 7 -> "NewDoubleArray";
            case 8 -> "NewByteArray";
            case 9 -> "NewShortArray";
            case 11 -> "NewLongArray";
            default -> "NewIntArray";
        };
    }

    private boolean hasStackTrace(MethodNode methodNode) {
        if (methodNode != null && methodNode.instructions != null) {
            for (AbstractInsnNode idx = methodNode.instructions.getFirst(); idx != null; idx = idx.getNext()) {
                if (idx instanceof MethodInsnNode methodInsn) {
                    String text = methodInsn.owner;
                    String textAlt = methodInsn.name;
                    if ("java/lang/Throwable".equals(text) && "getStackTrace".equals(textAlt)) {
                        return true;
                    }

                    if ("java/lang/Thread".equals(text) && ("getStackTrace".equals(textAlt) || "currentThread".equals(textAlt))) {
                        return true;
                    }

                    if ("java/lang/StackWalker".equals(text) || text.startsWith("java/lang/StackWalker$")) {
                        return true;
                    }

                    if ("java/lang/StackTraceElement".equals(text) && ("getMethodName".equals(textAlt) || "getClassName".equals(textAlt))) {
                        return true;
                    }
                }
            }

            return false;
        } else {
            return false;
        }
    }

    private String usedByEmitStringLengthHelper(String text, String textAlt, String text2, String text3, Type type) {
        StringBuilder out = new StringBuilder(512);
        if ("java/lang/String".equals(text)) {
            if ("equals".equals(textAlt) && "(Ljava/lang/Object;)Z".equals(text2)) {
                out.append("    jobject str_other_").append(text3).append(" = stack[--sp].l;\n");
                out.append("    jobject str_this_").append(text3).append(" = stack[--sp].l;\n");
                out.append("    if (str_this_").append(text3).append(" == NULL) {\n");
                emitEncBytecodeArray(out, "str_eq_npe_msg_" + text3, "String.equals on null", text3.hashCode() ^ 1398035013, "        ");
                out.append("        throw_npe(env, str_eq_npe_msg_").append(text3).append(");\n");
                emitConditionalBlock(out, "str_eq_npe_msg_" + text3, "        ");
                out.append("    } else { stack[sp++].i = inline_string_equals(env, str_this_").append(text3).append(", str_other_").append(text3).append("); }\n");
                return out.toString();
            }

            if ("length".equals(textAlt) && "()I".equals(text2)) {
                out.append("    jstring str_").append(text3).append(" = (jstring)stack[--sp].l;\n");
                out.append("    stack[sp++].i = inline_string_length(env, str_").append(text3).append(");\n");
                return out.toString();
            }

            if ("hashCode".equals(textAlt) && "()I".equals(text2)) {
                out.append("    jstring str_").append(text3).append(" = (jstring)stack[--sp].l;\n");
                out.append("    stack[sp++].i = inline_string_hashCode(env, str_").append(text3).append(");\n");
                return out.toString();
            }

            if ("charAt".equals(textAlt) && "(I)C".equals(text2)) {
                out.append("    jint idx_").append(text3).append(" = stack[--sp].i;\n");
                out.append("    jstring str_").append(text3).append(" = (jstring)stack[--sp].l;\n");
                out.append("    stack[sp++].i = inline_string_charAt(env, str_").append(text3).append(", idx_").append(text3).append(");\n");
                return out.toString();
            }
        }

        if (Main.runtimeMemberNames[7].equals(text) && "getClass".equals(textAlt) && "()Ljava/lang/Class;".equals(text2)) {
            out.append("    jobject obj_").append(text3).append(" = stack[--sp].l;\n");
            out.append("    stack[sp++].l = inline_object_getClass(env, obj_").append(text3).append(");\n");
            return out.toString();
        }

        if ("java/lang/Integer".equals(text)) {
            if ("rotateLeft".equals(textAlt) && "(II)I".equals(text2)) {
                out.append("    { jint dist_").append(text3).append(" = stack[--sp].i & 31;\n");
                out.append("      jint val_").append(text3).append(" = stack[--sp].i;\n");
                out.append("      uint32_t u_").append(text3).append(" = (uint32_t)val_").append(text3).append(";\n");
                out.append("      stack[sp++].i = (jint)((u_")
                        .append(text3)
                        .append(" << dist_")
                        .append(text3)
                        .append(") | (u_")
                        .append(text3)
                        .append(" >> ((32 - dist_")
                        .append(text3)
                        .append(") & 31)));\n");
                out.append("    }\n");
                return out.toString();
            }

            if ("rotateRight".equals(textAlt) && "(II)I".equals(text2)) {
                out.append("    { jint dist_").append(text3).append(" = stack[--sp].i & 31;\n");
                out.append("      jint val_").append(text3).append(" = stack[--sp].i;\n");
                out.append("      uint32_t u_").append(text3).append(" = (uint32_t)val_").append(text3).append(";\n");
                out.append("      stack[sp++].i = (jint)((u_")
                        .append(text3)
                        .append(" >> dist_")
                        .append(text3)
                        .append(") | (u_")
                        .append(text3)
                        .append(" << ((32 - dist_")
                        .append(text3)
                        .append(") & 31)));\n");
                out.append("    }\n");
                return out.toString();
            }

            if ("reverse".equals(textAlt) && "(I)I".equals(text2)) {
                out.append("    { uint32_t v_").append(text3).append(" = (uint32_t)stack[--sp].i;\n");
                out.append("      v_")
                        .append(text3)
                        .append(" = ((v_")
                        .append(text3)
                        .append(" & 0x55555555u) << 1) | ((v_")
                        .append(text3)
                        .append(" >> 1) & 0x55555555u);\n");
                out.append("      v_")
                        .append(text3)
                        .append(" = ((v_")
                        .append(text3)
                        .append(" & 0x33333333u) << 2) | ((v_")
                        .append(text3)
                        .append(" >> 2) & 0x33333333u);\n");
                out.append("      v_")
                        .append(text3)
                        .append(" = ((v_")
                        .append(text3)
                        .append(" & 0x0F0F0F0Fu) << 4) | ((v_")
                        .append(text3)
                        .append(" >> 4) & 0x0F0F0F0Fu);\n");
                out.append("      v_")
                        .append(text3)
                        .append(" = (v_")
                        .append(text3)
                        .append(" << 24) | ((v_")
                        .append(text3)
                        .append(" & 0xFF00u) << 8) | ((v_")
                        .append(text3)
                        .append(" >> 8) & 0xFF00u) | (v_")
                        .append(text3)
                        .append(" >> 24);\n");
                out.append("      stack[sp++].i = (jint)v_").append(text3).append(";\n");
                out.append("    }\n");
                return out.toString();
            }

            if ("bitCount".equals(textAlt) && "(I)I".equals(text2)) {
                out.append("    { uint32_t v_").append(text3).append(" = (uint32_t)stack[--sp].i;\n");
                out.append("      v_").append(text3).append(" = v_").append(text3).append(" - ((v_").append(text3).append(" >> 1) & 0x55555555u);\n");
                out.append("      v_").append(text3).append(" = (v_").append(text3).append(" & 0x33333333u) + ((v_").append(text3).append(" >> 2) & 0x33333333u);\n");
                out.append("      stack[sp++].i = (jint)((((v_")
                        .append(text3)
                        .append(" + (v_")
                        .append(text3)
                        .append(" >> 4)) & 0x0F0F0F0Fu) * 0x01010101u) >> 24);\n");
                out.append("    }\n");
                return out.toString();
            }
        }

        if ("java/lang/Long".equals(text)) {
            if ("rotateLeft".equals(textAlt) && "(JI)J".equals(text2)) {
                out.append("    { jint dist_").append(text3).append(" = stack[--sp].i & 63;\n");
                out.append("      uint64_t u_").append(text3).append(" = (uint64_t)stack[--sp].j;\n");
                out.append("      stack[sp++].j = (jlong)((u_")
                        .append(text3)
                        .append(" << dist_")
                        .append(text3)
                        .append(") | (u_")
                        .append(text3)
                        .append(" >> ((64 - dist_")
                        .append(text3)
                        .append(") & 63)));\n");
                out.append("    }\n");
                return out.toString();
            }

            if ("rotateRight".equals(textAlt) && "(JI)J".equals(text2)) {
                out.append("    { jint dist_").append(text3).append(" = stack[--sp].i & 63;\n");
                out.append("      uint64_t u_").append(text3).append(" = (uint64_t)stack[--sp].j;\n");
                out.append("      stack[sp++].j = (jlong)((u_")
                        .append(text3)
                        .append(" >> dist_")
                        .append(text3)
                        .append(") | (u_")
                        .append(text3)
                        .append(" << ((64 - dist_")
                        .append(text3)
                        .append(") & 63)));\n");
                out.append("    }\n");
                return out.toString();
            }
        }

        if ("java/lang/Enum".equals(text)) {
            if ("ordinal".equals(textAlt) && "()I".equals(text2)) {
                out.append("    { jobject enum_obj_").append(text3).append(" = stack[--sp].l;\n");
                out.append("      static jfieldID enum_ord_fid_").append(text3).append(" = NULL;\n");
                out.append("      if (enum_ord_fid_").append(text3).append(" == NULL) {\n");
                out.append("          jclass enum_cls_").append(text3).append(" = (*env)->FindClass(env, \"java/lang/Enum\");\n");
                out.append("          if (enum_cls_").append(text3).append(" == NULL) { ").append(this.cTypeName(type)).append(" }\n");
                out.append("          enum_ord_fid_").append(text3).append(" = (*env)->GetFieldID(env, enum_cls_").append(text3).append(", \"ordinal\", \"I\");\n");
                out.append("          (*env)->DeleteLocalRef(env, enum_cls_").append(text3).append(");\n");
                out.append("          if (enum_ord_fid_").append(text3).append(" == NULL) { ").append(this.cTypeName(type)).append(" }\n");
                out.append("      }\n");
                out.append("      stack[sp++].i = (*env)->GetIntField(env, enum_obj_").append(text3).append(", enum_ord_fid_").append(text3).append(");\n");
                out.append("    }\n");
                return out.toString();
            }

            if ("name".equals(textAlt) && "()Ljava/lang/String;".equals(text2)) {
                out.append("    { jobject enum_obj_").append(text3).append(" = stack[--sp].l;\n");
                out.append("      static jfieldID enum_name_fid_").append(text3).append(" = NULL;\n");
                out.append("      if (enum_name_fid_").append(text3).append(" == NULL) {\n");
                out.append("          jclass enum_cls_").append(text3).append(" = (*env)->FindClass(env, \"java/lang/Enum\");\n");
                out.append("          if (enum_cls_").append(text3).append(" == NULL) { ").append(this.cTypeName(type)).append(" }\n");
                out.append("          enum_name_fid_")
                        .append(text3)
                        .append(" = (*env)->GetFieldID(env, enum_cls_")
                        .append(text3)
                        .append(", \"name\", \"Ljava/lang/String;\");\n");
                out.append("          (*env)->DeleteLocalRef(env, enum_cls_").append(text3).append(");\n");
                out.append("          if (enum_name_fid_").append(text3).append(" == NULL) { ").append(this.cTypeName(type)).append(" }\n");
                out.append("      }\n");
                out.append("      stack[sp++].l = (*env)->GetObjectField(env, enum_obj_").append(text3).append(", enum_name_fid_").append(text3).append(");\n");
                out.append("    }\n");
                return out.toString();
            }
        }

        if ("java/lang/Math".equals(text)) {
            if ("abs".equals(textAlt)) {
                if ("(D)D".equals(text2)) {
                    out.append("    stack[sp-1].d = inline_math_abs_d(stack[sp-1].d);\n");
                    return out.toString();
                }

                if ("(F)F".equals(text2)) {
                    out.append("    stack[sp-1].f = inline_math_abs_f(stack[sp-1].f);\n");
                    return out.toString();
                }

                if ("(I)I".equals(text2)) {
                    out.append("    stack[sp-1].i = inline_math_abs_i(stack[sp-1].i);\n");
                    return out.toString();
                }

                if ("(J)J".equals(text2)) {
                    out.append("    stack[sp-1].j = inline_math_abs_l(stack[sp-1].j);\n");
                    return out.toString();
                }
            }

            if ("max".equals(textAlt)) {
                if ("(DD)D".equals(text2)) {
                    out.append("    sp--; stack[sp-1].d = inline_math_max_d(stack[sp-1].d, stack[sp].d);\n");
                    return out.toString();
                }

                if ("(II)I".equals(text2)) {
                    out.append("    sp--; stack[sp-1].i = inline_math_max_i(stack[sp-1].i, stack[sp].i);\n");
                    return out.toString();
                }
            }

            if ("min".equals(textAlt)) {
                if ("(DD)D".equals(text2)) {
                    out.append("    sp--; stack[sp-1].d = inline_math_min_d(stack[sp-1].d, stack[sp].d);\n");
                    return out.toString();
                }

                if ("(II)I".equals(text2)) {
                    out.append("    sp--; stack[sp-1].i = inline_math_min_i(stack[sp-1].i, stack[sp].i);\n");
                    return out.toString();
                }
            }

            if ("sin".equals(textAlt) && "(D)D".equals(text2)) {
                out.append("    stack[sp-1].d = inline_math_sin(stack[sp-1].d);\n");
                return out.toString();
            }

            if ("cos".equals(textAlt) && "(D)D".equals(text2)) {
                out.append("    stack[sp-1].d = inline_math_cos(stack[sp-1].d);\n");
                return out.toString();
            }

            if ("tan".equals(textAlt) && "(D)D".equals(text2)) {
                out.append("    stack[sp-1].d = inline_math_tan(stack[sp-1].d);\n");
                return out.toString();
            }

            if ("sqrt".equals(textAlt) && "(D)D".equals(text2)) {
                out.append("    stack[sp-1].d = inline_math_sqrt(stack[sp-1].d);\n");
                return out.toString();
            }

            if ("pow".equals(textAlt) && "(DD)D".equals(text2)) {
                out.append("    sp--; stack[sp-1].d = inline_math_pow(stack[sp-1].d, stack[sp].d);\n");
                return out.toString();
            }

            if ("log".equals(textAlt) && "(D)D".equals(text2)) {
                out.append("    stack[sp-1].d = inline_math_log(stack[sp-1].d);\n");
                return out.toString();
            }

            if ("exp".equals(textAlt) && "(D)D".equals(text2)) {
                out.append("    stack[sp-1].d = inline_math_exp(stack[sp-1].d);\n");
                return out.toString();
            }

            if ("floor".equals(textAlt) && "(D)D".equals(text2)) {
                out.append("    stack[sp-1].d = inline_math_floor(stack[sp-1].d);\n");
                return out.toString();
            }

            if ("ceil".equals(textAlt) && "(D)D".equals(text2)) {
                out.append("    stack[sp-1].d = inline_math_ceil(stack[sp-1].d);\n");
                return out.toString();
            }

            if ("round".equals(textAlt) && "(D)J".equals(text2)) {
                out.append("    stack[sp-1].j = (jlong)inline_math_round(stack[sp-1].d);\n");
                return out.toString();
            }
        }

        if ("java/lang/System".equals(text) && "arraycopy".equals(textAlt) && "(Ljava/lang/Object;ILjava/lang/Object;II)V".equals(text2)) {
            out.append("    jint len_").append(text3).append(" = stack[--sp].i;\n");
            out.append("    jint destPos_").append(text3).append(" = stack[--sp].i;\n");
            out.append("    jobject dest_").append(text3).append(" = stack[--sp].l;\n");
            out.append("    jint srcPos_").append(text3).append(" = stack[--sp].i;\n");
            out.append("    jobject src_").append(text3).append(" = stack[--sp].l;\n");
            if (this.antiDebugEnabled && !this.exceptionCheckEnabled) {
                out.append("    aide_vm_shadow_sync_preserve_exception(env, aide_shadow_arrays, 16);\n");
            }

            out.append("    inline_system_arraycopy(env, src_")
                    .append(text3)
                    .append(", srcPos_")
                    .append(text3)
                    .append(", dest_")
                    .append(text3)
                    .append(", destPos_")
                    .append(text3)
                    .append(", len_")
                    .append(text3)
                    .append(");\n");
            if (this.antiDebugEnabled && !this.exceptionCheckEnabled) {
                out.append("    aide_vm_shadow_sync_preserve_exception(env, aide_shadow_arrays, 16);\n");
            }

            return out.toString();
        } else {
            return null;
        }
    }

    private String resolvePrimitiveUnboxMethod(Type type) {
        return switch (type.getSort()) {
            case 1 -> "booleanValue";
            case 2 -> "charValue";
            case 3 -> "byteValue";
            case 4 -> "shortValue";
            case 5 -> "intValue";
            case 6 -> "floatValue";
            case 7 -> "longValue";
            case 8 -> "doubleValue";
            default -> "toString";
        };
    }

    private void renderStackGuard(StringBuilder sb, String textAlt, Type type, int count, List<TryCatchBlockNode> list, Map<LabelNode, Integer> map) {
        String text = "rem_safe_" + count;
        sb.append("    if (sp < 2) { ").append(this.popLocalFrameStmt()).append(" ").append(this.cTypeName(type)).append(" }\n");
        sb.append("    sp--;\n");
        sb.append("    if (stack[sp].").append(textAlt).append(" != 0) goto ").append(text).append(";\n");
        emitNullPointerThrow(sb, "java/lang/ArithmeticException", "/ by zero", "arith_" + count, count ^ 4280905, "    ");
        sb.append(this.stateValueSecondary.reportHandlerLookupFail(count, type, list, map));
        sb.append("    ").append(text).append(":;\n");
        sb.append("    stack[sp-1].").append(textAlt).append(" = stack[sp-1].").append(textAlt).append(" % stack[sp].").append(textAlt).append(";\n");
    }

    boolean isStrictModeEnabled() {
        return this.strictModeEnabled;
    }

    public void setStrictModeEnabled(boolean flag) {
        this.strictModeEnabled = flag;
    }

    private void renderStackGuard(Frame<BasicValue> frame, StringBuilder builder, Type type) {
        builder.append("    if (sp < 2) { ").append(this.popLocalFrameStmt()).append(" ").append(this.cTypeName(type)).append(" }\n");
        BasicValue basicValue = (BasicValue) frame.getStack(frame.getStackSize() - 1);
        if (basicValue.getSize() == 2) {
            builder.append("    stack[sp] = stack[sp-1];\n");
            builder.append("    sp++;\n");
        } else {
            BasicValue basicValueAlt = (BasicValue) frame.getStack(frame.getStackSize() - 2);
            builder.append("    stack[sp] = stack[sp-2];\n");
            if (NativeCodegenSupport.isPrimitiveOrReferenceDescriptor(basicValueAlt) && !this.exceptionCheckEnabled) {
                builder.append("    stack[sp].l = (*env)->NewLocalRef(env, stack[sp].l);\n");
            }

            builder.append("    stack[sp+1] = stack[sp-1];\n");
            if (NativeCodegenSupport.isPrimitiveOrReferenceDescriptor(basicValue) && !this.exceptionCheckEnabled) {
                builder.append("    stack[sp+1].l = (*env)->NewLocalRef(env, stack[sp+1].l);\n");
            }

            builder.append("    sp += 2;\n");
        }
    }

    private void emitAaloadSafe(int count, StringBuilder sb, Type type, int countAlt, List<TryCatchBlockNode> list, Map<LabelNode, Integer> map) {
        sb.append("    {\n");
        int countNext = count == 50 ? 2 : 2;
        sb.append("        if (sp < ").append(countNext).append(") {\n");
        sb.append("            log_debug(\"[JNI] ArrayLoad underflow, sp=%d, need=%d\\n\", sp, ").append(countNext).append(");\n");
        sb.append("            ").append(this.cTypeName(type)).append("\n");
        sb.append("        }\n");
        sb.append("        jint idx = stack[--sp].i;\n");
        if (count == 50) {
            String text = "aaload_safe_" + countAlt;
            sb.append("        jobjectArray arr = (jobjectArray)stack[--sp].l;\n");
            sb.append("        jobject val = NULL;\n");
            sb.append("        if (arr != NULL) goto ").append(text).append(";\n");
            emitNullPointerThrow(sb, "java/lang/NullPointerException", "Array is null", "npe_arr_" + countAlt, countAlt ^ 4280914, "        ");
            sb.append(this.stateValueSecondary.reportHandlerLookupFail(countAlt, type, list, map));
            sb.append("        ").append(text).append(":;\n");
            sb.append("        val = (*env)->GetObjectArrayElement(env, arr, idx);\n");
            sb.append("        stack[sp++].l = val;\n");
        } else {
            String textAlt = "arrload_safe_" + countAlt;
            String[] strings = this.formatOutputText(count);
            sb.append("        ").append(strings[0]).append(" arr = (").append(strings[0]).append(")stack[--sp].l;\n");
            sb.append("        ").append(strings[1]).append(" val = 0;\n");
            sb.append("        if (arr != NULL) goto ").append(textAlt).append(";\n");
            emitNullPointerThrow(sb, "java/lang/NullPointerException", "Array is null", "npe_arr_" + countAlt, countAlt ^ 4280914, "        ");
            sb.append(this.stateValueSecondary.reportHandlerLookupFail(countAlt, type, list, map));
            sb.append("        ").append(textAlt).append(":;\n");
            if (count == 51) {
                sb.append("        StackValue shadow_val; memset(&shadow_val, 0, sizeof(shadow_val));\n");
                sb.append("        uint8_t shadow_tag = aide_is_boolean_array(env, (jarray)arr) ? 'Z' : 'B';\n");
                sb.append("        if (aide_vm_shadow_load(env, aide_shadow_arrays, 16, (jarray)arr, shadow_tag, idx, &shadow_val) != VM_STATE_OK) {\n");
                sb.append(this.stateValueSecondary.reportHandlerLookupFail(countAlt, type, list, map));
                sb.append("        }\n");
                sb.append("        val = shadow_val.i;\n");
            } else {
                sb.append("        StackValue shadow_val; memset(&shadow_val, 0, sizeof(shadow_val));\n");
                sb.append("        if (aide_vm_shadow_load(env, aide_shadow_arrays, 16, (jarray)arr, '")
                        .append(strings[2])
                        .append("', idx, &shadow_val) != VM_STATE_OK) {\n");
                sb.append(this.stateValueSecondary.reportHandlerLookupFail(countAlt, type, list, map));
                sb.append("        }\n");
                sb.append("        val = shadow_val.").append(strings[3]).append(";\n");
            }

            sb.append("        stack[sp++].").append(strings[3]).append(" = val;\n");
        }

        sb.append(this.stateValueSecondary.reportHandlerLookupFail(countAlt, type, list, map));
        sb.append("    }\n");
    }

    private void emitCachedJclassGuard(LdcInsnNode ldcInsn, StringBuilder sb, Type typeAlt) {
        Type type = (Type) ldcInsn.cst;
        String text = formatHexInt(ldcInsn.hashCode());
        sb.append("    {\n");
        sb.append("        static jclass cached_").append(text).append(" = NULL;\n");
        sb.append("        if (cached_").append(text).append(" == NULL) {\n");
        emitEncBytecodeArray(sb, "cls_name_" + text, type.getInternalName(), ldcInsn.hashCode() ^ 4410451, "            ");
        sb.append("            cached_").append(text).append(" = aide_find_global_class(env, cls_name_").append(text).append(");\n");
        emitConditionalBlock(sb, "cls_name_" + text, "            ");
        sb.append("            if (cached_").append(text).append(" == NULL) {\n");
        sb.append("                ").append(this.cTypeName(typeAlt)).append("\n");
        sb.append("            }\n");
        sb.append("        }\n");
        sb.append("        stack[sp++].l = (*env)->NewLocalRef(env, cached_").append(text).append(");\n");
        sb.append("    }\n");
    }

    private void emitNullCheckGoto(JumpInsnNode jumpInsn, StringBuilder sb, int count) {
        String text = NativeCodegenSupport.descriptorNameFor(jumpInsn.label);
        String textAlt = formatHexInt(jumpInsn.hashCode());
        sb.append("    jobject vnull_").append(textAlt).append(" = stack[--sp].l;\n");
        sb.append("    if (vnull_").append(textAlt).append(count == 198 ? " == " : " != ").append("NULL) { goto ").append(text).append("; }\n");
        if (!this.exceptionCheckEnabled) {
            sb.append("    if (vnull_").append(textAlt).append(" != NULL) (*env)->DeleteLocalRef(env, vnull_").append(textAlt).append(");\n");
        }
    }

    public String emitMethodDispatch(
            AbstractInsnNode insn,
            Map<LabelNode, Integer> map,
            int count,
            Type type,
            Frame<BasicValue>[] frame,
            List<TryCatchBlockNode> list,
            String text,
            String textAlt,
            String textNext
    ) {
        if (!(insn instanceof FrameNode) && !(insn instanceof LabelNode) && !(insn instanceof LineNumberNode)) {
            Frame frameAlt = frame[count];
            if (frameAlt == null) {
                return "";
            }

            int countAlt = NativeCodegenSupport.countWideStackSlots(frameAlt);
            int intOpcode = insn.getOpcode();

            short sVal = switch (intOpcode) {
                case 18, 170, 171 -> 1024;
                case 178, 179, 180, 181 -> 1536;
                case 182, 183, 184, 185, 186 -> 2048;
                default -> 512;
            };
            StringBuilder sb = new StringBuilder(sVal);
            sb.append("    { \n");
            if (!this.exceptionCheckEnabled) {
                sb.append("        if (sp < 0 || sp > maxStack) {\n");
                sb.append("            log_debug(\"[CRITICAL] Stack pointer out of bounds: sp=%d, maxStack=%d at instruction ")
                        .append(count)
                        .append("\\n\", sp, maxStack);\n");
                sb.append("            ").append(this.cTypeName(type)).append("\n");
                sb.append("        }\n");
            }

            if (!this.exceptionCheckEnabled) {
                switch (intOpcode) {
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
                        sb.append("        if (sp >= maxStack) { log_debug(\"Stack overflow on const load\\n\"); ").append(this.cTypeName(type)).append(" }\n");
                    case 16:
                    case 17:
                    case 18:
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
                    default:
                        break;
                    case 21:
                    case 22:
                    case 23:
                    case 24:
                    case 25:
                        int countNext = ((VarInsnNode) insn).var;
                        sb.append("        if (").append(countNext).append(" < 0 || ").append(countNext).append(" >= maxLocals) {\n");
                        sb.append("            log_debug(\"[CRITICAL] Invalid local variable index: %d\\n\", ").append(countNext).append(");\n");
                        sb.append("            ").append(this.cTypeName(type)).append("\n");
                        sb.append("        }\n");
                        sb.append("        if (sp >= maxStack) { log_debug(\"Stack overflow on load\\n\"); ").append(this.cTypeName(type)).append(" }\n");
                        break;
                    case 54:
                    case 55:
                    case 56:
                    case 57:
                    case 58:
                        int countCur = ((VarInsnNode) insn).var;
                        sb.append("        if (sp <= 0) {\n");
                        sb.append("            log_debug(\"[CRITICAL] Stack underflow on store to local ").append(countCur).append("\\n\");\n");
                        sb.append("            ").append(this.cTypeName(type)).append("\n");
                        sb.append("        }\n");
                        sb.append("        if (").append(countCur).append(" < 0 || ").append(countCur).append(" >= maxLocals) {\n");
                        sb.append("            log_debug(\"[CRITICAL] Invalid local variable index on store: %d\\n\", ").append(countCur).append(");\n");
                        sb.append("            ").append(this.cTypeName(type)).append("\n");
                        sb.append("        }\n");
                }
            }

            switch (intOpcode) {
                case 0:
                    break;
                case 1:
                    sb.append("    stack[sp++].l = NULL;\n");
                    break;
                case 2:
                case 3:
                case 4:
                case 5:
                case 6:
                case 7:
                case 8:
                    sb.append("    stack[sp++].i = ").append(intOpcode - 3).append(";\n");
                    break;
                case 9:
                case 10:
                    sb.append("    stack[sp++].j = ").append(intOpcode - 9).append("LL;\n");
                    break;
                case 11:
                case 12:
                case 13:
                    sb.append("    stack[sp++].f = ").append(intOpcode - 11).append(".0f;\n");
                    break;
                case 14:
                case 15:
                    sb.append("    stack[sp++].d = ").append(intOpcode - 14).append(".0;\n");
                    break;
                case 16:
                case 17:
                    sb.append("    stack[sp++].i = ").append(((IntInsnNode) insn).operand).append(";\n");
                    break;
                case 18:
                    this.usedByEmitMethodDispatch((LdcInsnNode) insn, sb, type);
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
                case 93:
                case 94:
                case 168:
                case 169:
                case 196:
                case 197:
                default:
                    sb.append("    // Unhandled opcode: ").append(intOpcode).append("\n");
                    break;
                case 21:
                    sb.append("    stack[sp++].i = locals[").append(((VarInsnNode) insn).var).append("].i;\n");
                    break;
                case 22:
                    sb.append("    stack[sp++].j = locals[").append(((VarInsnNode) insn).var).append("].j;\n");
                    break;
                case 23:
                    sb.append("    stack[sp++].f = locals[").append(((VarInsnNode) insn).var).append("].f;\n");
                    break;
                case 24:
                    sb.append("    stack[sp++].d = locals[").append(((VarInsnNode) insn).var).append("].d;\n");
                    break;
                case 25:
                    int countPrev = ((VarInsnNode) insn).var;
                    String textCur = formatHexInt(insn.hashCode());
                    sb.append("    if (").append(countPrev).append(" < 0 || ").append(countPrev).append(" >= maxLocals) {\n");
                    sb.append("        log_debug(\"[JNI] ALOAD invalid index %d\\n\", ").append(countPrev).append(");\n");
                    sb.append("        ").append(this.cTypeName(type)).append("\n");
                    sb.append("    }\n");
                    if (this.exceptionCheckEnabled) {
                        sb.append("    stack[sp++].l = locals[").append(countPrev).append("].l;\n");
                    } else {
                        sb.append("    {\n");
                        sb.append("        jobject ref_").append(textCur).append(" = locals[").append(countPrev).append("].l;\n");
                        sb.append("        if (ref_").append(textCur).append(" != NULL) {\n");
                        sb.append("            stack[sp].l = (*env)->NewLocalRef(env, ref_").append(textCur).append(");\n");
                        sb.append("        } else {\n");
                        sb.append("            stack[sp].l = NULL;\n");
                        sb.append("        }\n");
                        sb.append("        sp++;\n");
                        sb.append("    }\n");
                    }
                    break;
                case 46:
                case 47:
                case 48:
                case 49:
                case 50:
                case 51:
                case 52:
                case 53:
                    this.emitAaloadSafe(intOpcode, sb, type, count, list, map);
                    break;
                case 54:
                    sb.append("    locals[").append(((VarInsnNode) insn).var).append("].i = stack[--sp].i;\n");
                    break;
                case 55:
                    sb.append("    locals[").append(((VarInsnNode) insn).var).append("].j = stack[--sp].j;\n");
                    break;
                case 56:
                    sb.append("    locals[").append(((VarInsnNode) insn).var).append("].f = stack[--sp].f;\n");
                    break;
                case 57:
                    sb.append("    locals[").append(((VarInsnNode) insn).var).append("].d = stack[--sp].d;\n");
                    break;
                case 58:
                    this.emitLocalsDecl((VarInsnNode) insn, sb, type);
                    break;
                case 79:
                case 80:
                case 81:
                case 82:
                case 83:
                case 84:
                case 85:
                case 86:
                    this.renderTextOrThrow(intOpcode, sb, type, count, list, map);
                    break;
                case 87:
                    this.usedByEmitMethodDispatch(frameAlt, sb, type);
                    break;
                case 88:
                    this.usedByEmitMethodDispatchAlt(frameAlt, sb, type);
                    break;
                case 89:
                    this.emitStackUnderflow(frameAlt, sb, type);
                    break;
                case 90:
                    this.emitStackUnderflowAlt(frameAlt, sb, type);
                    break;
                case 91:
                    this.emitCTypeDecl(frameAlt, sb, type);
                    break;
                case 92:
                    this.renderStackGuard(frameAlt, sb, type);
                    break;
                case 95:
                    String textPrev = formatHexInt(insn.hashCode());
                    sb.append("    StackValue tmp_").append(textPrev).append(" = stack[sp-1];\n");
                    sb.append("    stack[sp-1] = stack[sp-2];\n");
                    sb.append("    stack[sp-2] = tmp_").append(textPrev).append(";\n");
                    break;
                case 96:
                    sb.append("    sp--; stack[sp-1].i = stack[sp-1].i + stack[sp].i;\n");
                    break;
                case 97:
                    sb.append("    sp--; stack[sp-1].j = stack[sp-1].j + stack[sp].j;\n");
                    break;
                case 98:
                    sb.append("    sp--; stack[sp-1].f = stack[sp-1].f + stack[sp].f;\n");
                    break;
                case 99:
                    sb.append("    sp--; stack[sp-1].d = stack[sp-1].d + stack[sp].d;\n");
                    break;
                case 100:
                    sb.append("    sp--; stack[sp-1].i = stack[sp-1].i - stack[sp].i;\n");
                    break;
                case 101:
                    sb.append("    sp--; stack[sp-1].j = stack[sp-1].j - stack[sp].j;\n");
                    break;
                case 102:
                    sb.append("    sp--; stack[sp-1].f = stack[sp-1].f - stack[sp].f;\n");
                    break;
                case 103:
                    sb.append("    sp--; stack[sp-1].d = stack[sp-1].d - stack[sp].d;\n");
                    break;
                case 104:
                    sb.append("    sp--; stack[sp-1].i = stack[sp-1].i * stack[sp].i;\n");
                    break;
                case 105:
                    sb.append("    sp--; stack[sp-1].j = stack[sp-1].j * stack[sp].j;\n");
                    break;
                case 106:
                    sb.append("    sp--; stack[sp-1].f = stack[sp-1].f * stack[sp].f;\n");
                    break;
                case 107:
                    sb.append("    sp--; stack[sp-1].d = stack[sp-1].d * stack[sp].d;\n");
                    break;
                case 108:
                    this.emitDivSafe(sb, "i", type, count, list, map);
                    break;
                case 109:
                    this.emitDivSafe(sb, "j", type, count, list, map);
                    break;
                case 110:
                    sb.append("    sp--; stack[sp-1].f = stack[sp-1].f / stack[sp].f;\n");
                    break;
                case 111:
                    sb.append("    sp--; stack[sp-1].d = stack[sp-1].d / stack[sp].d;\n");
                    break;
                case 112:
                    this.renderStackGuard(sb, "i", type, count, list, map);
                    break;
                case 113:
                    this.renderStackGuard(sb, "j", type, count, list, map);
                    break;
                case 114:
                    sb.append("    sp--; stack[sp-1].f = (jfloat)fmod(stack[sp-1].f, stack[sp].f);\n");
                    break;
                case 115:
                    sb.append("    sp--; stack[sp-1].d = fmod(stack[sp-1].d, stack[sp].d);\n");
                    break;
                case 116:
                    sb.append("    stack[sp-1].i = -stack[sp-1].i;\n");
                    break;
                case 117:
                    sb.append("    stack[sp-1].j = -stack[sp-1].j;\n");
                    break;
                case 118:
                    sb.append("    stack[sp-1].f = -stack[sp-1].f;\n");
                    break;
                case 119:
                    sb.append("    stack[sp-1].d = -stack[sp-1].d;\n");
                    break;
                case 120:
                    sb.append("    sp--; stack[sp-1].i = stack[sp-1].i << stack[sp].i;\n");
                    break;
                case 121:
                    sb.append("    sp--; stack[sp-1].j = stack[sp-1].j << stack[sp].i;\n");
                    break;
                case 122:
                    sb.append("    sp--; stack[sp-1].i = stack[sp-1].i >> stack[sp].i;\n");
                    break;
                case 123:
                    sb.append("    sp--; stack[sp-1].j = stack[sp-1].j >> stack[sp].i;\n");
                    break;
                case 124:
                    sb.append("    sp--; stack[sp-1].i = (jint)((unsigned int)stack[sp-1].i >> stack[sp].i);\n");
                    break;
                case 125:
                    sb.append("    sp--; stack[sp-1].j = (jlong)((unsigned long long)stack[sp-1].j >> stack[sp].i);\n");
                    break;
                case 126:
                    sb.append("    sp--; stack[sp-1].i = stack[sp-1].i & stack[sp].i;\n");
                    break;
                case 127:
                    sb.append("    sp--; stack[sp-1].j = stack[sp-1].j & stack[sp].j;\n");
                    break;
                case 128:
                    sb.append("    sp--; stack[sp-1].i = stack[sp-1].i | stack[sp].i;\n");
                    break;
                case 129:
                    sb.append("    sp--; stack[sp-1].j = stack[sp-1].j | stack[sp].j;\n");
                    break;
                case 130:
                    sb.append("    sp--; stack[sp-1].i = stack[sp-1].i ^ stack[sp].i;\n");
                    break;
                case 131:
                    sb.append("    sp--; stack[sp-1].j = stack[sp-1].j ^ stack[sp].j;\n");
                    break;
                case 132:
                    IincInsnNode iincInsnNode = (IincInsnNode) insn;
                    sb.append("    locals[").append(iincInsnNode.var).append("].i += ").append(iincInsnNode.incr).append(";\n");
                    break;
                case 133:
                    sb.append("    stack[sp-1].j = (jlong)stack[sp-1].i;\n");
                    break;
                case 134:
                    sb.append("    stack[sp-1].f = (jfloat)stack[sp-1].i;\n");
                    break;
                case 135:
                    sb.append("    stack[sp-1].d = (jdouble)stack[sp-1].i;\n");
                    break;
                case 136:
                    sb.append("    stack[sp-1].i = (jint)stack[sp-1].j;\n");
                    break;
                case 137:
                    sb.append("    stack[sp-1].f = (jfloat)stack[sp-1].j;\n");
                    break;
                case 138:
                    sb.append("    stack[sp-1].d = (jdouble)stack[sp-1].j;\n");
                    break;
                case 139:
                    sb.append("    stack[sp-1].i = (jint)stack[sp-1].f;\n");
                    break;
                case 140:
                    sb.append("    stack[sp-1].j = (jlong)stack[sp-1].f;\n");
                    break;
                case 141:
                    sb.append("    stack[sp-1].d = (jdouble)stack[sp-1].f;\n");
                    break;
                case 142:
                    sb.append("    stack[sp-1].i = (jint)stack[sp-1].d;\n");
                    break;
                case 143:
                    sb.append("    stack[sp-1].j = (jlong)stack[sp-1].d;\n");
                    break;
                case 144:
                    sb.append("    stack[sp-1].f = (jfloat)stack[sp-1].d;\n");
                    break;
                case 145:
                    sb.append("    stack[sp-1].i = (jbyte)stack[sp-1].i;\n");
                    break;
                case 146:
                    sb.append("    stack[sp-1].i = (jchar)stack[sp-1].i;\n");
                    break;
                case 147:
                    sb.append("    stack[sp-1].i = (jshort)stack[sp-1].i;\n");
                    break;
                case 148:
                    sb.append("    sp--;\n");
                    sb.append("    if (stack[sp-1].j > stack[sp].j) stack[sp-1].i = 1;\n");
                    sb.append("    else if (stack[sp-1].j == stack[sp].j) stack[sp-1].i = 0;\n");
                    sb.append("    else stack[sp-1].i = -1;\n");
                    break;
                case 149:
                case 150:
                    sb.append("    sp--;\n");
                    sb.append("    if (stack[sp-1].f > stack[sp].f) stack[sp-1].i = 1;\n");
                    sb.append("    else if (stack[sp-1].f == stack[sp].f) stack[sp-1].i = 0;\n");
                    sb.append("    else if (stack[sp-1].f < stack[sp].f) stack[sp-1].i = -1;\n");
                    sb.append("    else stack[sp-1].i = ").append(intOpcode == 150 ? "1" : "-1").append(";\n");
                    break;
                case 151:
                case 152:
                    sb.append("    sp--;\n");
                    sb.append("    if (stack[sp-1].d > stack[sp].d) stack[sp-1].i = 1;\n");
                    sb.append("    else if (stack[sp-1].d == stack[sp].d) stack[sp-1].i = 0;\n");
                    sb.append("    else if (stack[sp-1].d < stack[sp].d) stack[sp-1].i = -1;\n");
                    sb.append("    else stack[sp-1].i = ").append(intOpcode == 152 ? "1" : "-1").append(";\n");
                    break;
                case 153:
                case 154:
                case 155:
                case 156:
                case 157:
                case 158:
                    this.emitJumpCondition((JumpInsnNode) insn, sb, intOpcode);
                    break;
                case 159:
                case 160:
                case 161:
                case 162:
                case 163:
                case 164:
                    this.appendFormattedSectionAlt((JumpInsnNode) insn, sb, intOpcode);
                    break;
                case 165:
                case 166:
                    this.appendFormattedSection((JumpInsnNode) insn, sb, intOpcode);
                    break;
                case 167:
                    sb.append("    goto ").append(NativeCodegenSupport.descriptorNameFor(((JumpInsnNode) insn).label)).append(";\n");
                    break;
                case 170:
                    this.emitNodeByKind((TableSwitchInsnNode) insn, sb);
                    break;
                case 171:
                    this.declareJintKey((LookupSwitchInsnNode) insn, sb);
                    break;
                case 172:
                    sb.append("    if (sp <= 0) { ").append(this.popLocalFrameStmt()).append(this.lastErrorMessage).append(" return 0; }\n");
                    sb.append("    jint ret_i = stack[--sp].i;\n");
                    if (this.antiDebugEnabled) {
                        sb.append("    aide_vm_shadow_sync_preserve_exception(env, aide_shadow_arrays, 16);\n");
                        sb.append("    if ((*env)->ExceptionCheck(env)) { ").append(this.popLocalFrameStmt()).append(this.lastErrorMessage).append(" return 0; }\n");
                    }

                    if (!this.exceptionCheckEnabled && this.strictModeEnabled) {
                        sb.append("    (*env)->PopLocalFrame(env, NULL);\n");
                    }

                    sb.append(this.lastErrorMessage);
                    sb.append("    return ").append(emitUnboxJniValueCast(type, "ret_i")).append(";\n");
                    break;
                case 173:
                    sb.append("    if (sp <= 0) { ").append(this.popLocalFrameStmt()).append(this.lastErrorMessage).append(" return 0LL; }\n");
                    sb.append("    jlong ret_j = stack[--sp].j;\n");
                    if (this.antiDebugEnabled) {
                        sb.append("    aide_vm_shadow_sync_preserve_exception(env, aide_shadow_arrays, 16);\n");
                        sb.append("    if ((*env)->ExceptionCheck(env)) { ").append(this.popLocalFrameStmt()).append(this.lastErrorMessage).append(" return 0LL; }\n");
                    }

                    if (!this.exceptionCheckEnabled && this.strictModeEnabled) {
                        sb.append("    (*env)->PopLocalFrame(env, NULL);\n");
                    }

                    sb.append(this.lastErrorMessage);
                    sb.append("    return ret_j;\n");
                    break;
                case 174:
                    sb.append("    if (sp <= 0) { ").append(this.popLocalFrameStmt()).append(this.lastErrorMessage).append(" return 0.0f; }\n");
                    sb.append("    jfloat ret_f = stack[--sp].f;\n");
                    if (this.antiDebugEnabled) {
                        sb.append("    aide_vm_shadow_sync_preserve_exception(env, aide_shadow_arrays, 16);\n");
                        sb.append("    if ((*env)->ExceptionCheck(env)) { ").append(this.popLocalFrameStmt()).append(this.lastErrorMessage).append(" return 0.0f; }\n");
                    }

                    if (!this.exceptionCheckEnabled && this.strictModeEnabled) {
                        sb.append("    (*env)->PopLocalFrame(env, NULL);\n");
                    }

                    sb.append(this.lastErrorMessage);
                    sb.append("    return ret_f;\n");
                    break;
                case 175:
                    sb.append("    if (sp <= 0) { ").append(this.popLocalFrameStmt()).append(this.lastErrorMessage).append(" return 0.0; }\n");
                    sb.append("    jdouble ret_d = stack[--sp].d;\n");
                    if (this.antiDebugEnabled) {
                        sb.append("    aide_vm_shadow_sync_preserve_exception(env, aide_shadow_arrays, 16);\n");
                        sb.append("    if ((*env)->ExceptionCheck(env)) { ").append(this.popLocalFrameStmt()).append(this.lastErrorMessage).append(" return 0.0; }\n");
                    }

                    if (!this.exceptionCheckEnabled && this.strictModeEnabled) {
                        sb.append("    (*env)->PopLocalFrame(env, NULL);\n");
                    }

                    sb.append(this.lastErrorMessage);
                    sb.append("    return ret_d;\n");
                    break;
                case 176:
                    if (!this.exceptionCheckEnabled && this.strictModeEnabled) {
                        sb.append("    if (sp <= 0) { (*env)->PopLocalFrame(env, NULL); ").append(this.lastErrorMessage).append(" return NULL; }\n");
                        sb.append("    jobject ret_l = stack[--sp].l;\n");
                        if (this.antiDebugEnabled) {
                            sb.append("    aide_vm_shadow_sync_preserve_exception(env, aide_shadow_arrays, 16);\n");
                            sb.append("    if ((*env)->ExceptionCheck(env)) { (*env)->PopLocalFrame(env, NULL); ").append(this.lastErrorMessage).append(" return NULL; }\n");
                        }

                        sb.append(this.lastErrorMessage);
                        sb.append("    return (*env)->PopLocalFrame(env, ret_l);\n");
                    } else {
                        sb.append("    if (sp <= 0) { ").append(this.lastErrorMessage).append(" return NULL; }\n");
                        sb.append("    jobject ret_l = stack[--sp].l;\n");
                        if (this.antiDebugEnabled) {
                            sb.append("    aide_vm_shadow_sync_preserve_exception(env, aide_shadow_arrays, 16);\n");
                            sb.append("    if ((*env)->ExceptionCheck(env)) { ").append(this.lastErrorMessage).append(" return NULL; }\n");
                        }

                        sb.append(this.lastErrorMessage);
                        sb.append("    return ret_l;\n");
                    }
                    break;
                case 177:
                    if (this.antiDebugEnabled) {
                        sb.append("    aide_vm_shadow_sync_preserve_exception(env, aide_shadow_arrays, 16);\n");
                        sb.append("    if ((*env)->ExceptionCheck(env)) {\n");
                        if (this.strictModeEnabled) {
                            sb.append("        (*env)->PopLocalFrame(env, NULL);\n");
                        }

                        sb.append("        return;\n");
                        sb.append("    }\n");
                    }

                    if (!this.exceptionCheckEnabled && this.strictModeEnabled) {
                        sb.append("    (*env)->PopLocalFrame(env, NULL);\n");
                    }

                    sb.append(this.lastErrorMessage);
                    sb.append("    return;\n");
                    break;
                case 178:
                case 179:
                case 180:
                case 181:
                    this.emitNextLink((FieldInsnNode) insn, sb, type, count, list, map);
                    break;
                case 182:
                case 183:
                case 184:
                case 185:
                    this.emitStringLengthHelper((MethodInsnNode) insn, sb, type, count, list, map, text, textAlt, textNext);
                    break;
                case 186:
                    this.emitStackPopGuard((InvokeDynamicInsnNode) insn, sb, type, count);
                    break;
                case 187:
                    this.emitClassNameCache((TypeInsnNode) insn, sb, type);
                    break;
                case 188:
                    this.emitJsizeArrayLen((IntInsnNode) insn, sb, type, count);
                    break;
                case 189:
                    this.emitNewClassCache((TypeInsnNode) insn, sb, type, count);
                    break;
                case 190:
                    this.emitArrlenSafe(sb, type, count, list, map);
                    break;
                case 191:
                    sb.append("    {\n");
                    sb.append("        jobject ex = stack[--sp].l;\n");
                    sb.append("        if (ex != NULL) {\n");
                    sb.append("            (*env)->Throw(env, (jthrowable)ex);\n");
                    sb.append("        } else {\n");
                    emitNullPointerThrow(sb, "java/lang/NullPointerException", "", "npe_athrow_" + count, count ^ 4281416, "            ");
                    sb.append("        }\n");
                    sb.append("    }\n");
                    sb.append(this.stateValueSecondary.reportHandlerLookupFail(count, type, list, map));
                    break;
                case 192:
                    this.emitJclassCache((TypeInsnNode) insn, sb, type, count, list, map);
                    break;
                case 193:
                    this.openBraceBlock((TypeInsnNode) insn, sb);
                    break;
                case 194:
                    sb.append("    (*env)->MonitorEnter(env, stack[--sp].l);\n");
                    break;
                case 195:
                    sb.append("    (*env)->MonitorExit(env, stack[--sp].l);\n");
                    break;
                case 198:
                case 199:
                    this.emitNullCheckGoto((JumpInsnNode) insn, sb, intOpcode);
            }

            sb.append(" }\n");
            String textExtra = sb.toString();
            this.reportUnbalancedBraces(textExtra, count, intOpcode);
            return textExtra;
        } else {
            return "";
        }
    }

    private NativeVmCommonUtils.MethodDispatchTarget isInitMethod(int count, String text, String textAlt, String text2, String text3, String text4, String text5) {
        if (!"<init>".equals(textAlt) && !"<clinit>".equals(textAlt)) {
            boolean flag = this.stateValueSecondary.delegateTripleMatch(text, textAlt, text2);
            boolean flagAlt = count == 184 && text.equals(text3) && this.stateValueSecondary.lookupClassEntry(text, textAlt, text2);
            if (!flag && !flagAlt) {
                return null;
            } else if (this.usedByIsInitMethod(text, textAlt, text2)) {
                return null;
            } else {
                boolean flagNext = count == 184;
                boolean flagCur = count == 183;
                if (flagNext || flagCur) {
                    return new NativeVmCommonUtils.MethodDispatchTarget(this.stateValueSecondary.joinWithSeparatorSecondary(text, textAlt, text2), text, textAlt, text2, flagNext);
                } else {
                    return count == 182 && this.computeHasAccessFlag(text, textAlt, text2) ? new NativeVmCommonUtils.MethodDispatchTarget(this.stateValueSecondary.joinWithSeparatorSecondary(text, textAlt, text2), text, textAlt, text2, false) : null;
                }
            }
        } else {
            return null;
        }
    }

    private void emitArrlenSafe(StringBuilder sb, Type type, int count, List<TryCatchBlockNode> list, Map<LabelNode, Integer> map) {
        String text = "arrlen_safe_" + count;
        sb.append("    if (sp < 1) {\n");
        sb.append("        log_debug(\"[JNI] ARRAYLENGTH: stack underflow, sp=%d\\n\", sp);\n");
        sb.append("        ").append(this.cTypeName(type)).append("\n");
        sb.append("    }\n");
        sb.append("    {\n");
        sb.append("        jobject _arr_").append(count).append(" = stack[sp-1].l;\n");
        sb.append("        if (_arr_").append(count).append(" != NULL) goto ").append(text).append(";\n");
        emitNullPointerThrow(sb, "java/lang/NullPointerException", "Array is null", "npe_arrlen_" + count, count ^ 4279365, "        ");
        sb.append(this.stateValueSecondary.reportHandlerLookupFail(count, type, list, map));
        sb.append("        ").append(text).append(":;\n");
        sb.append("        memset(&stack[sp-1], 0, sizeof(StackValue));\n");
        sb.append("        jint _len_").append(count).append(" = 0;\n");
        sb.append("        if (aide_vm_shadow_length(env, aide_shadow_arrays, 16, (jarray)_arr_")
                .append(count)
                .append(", &_len_")
                .append(count)
                .append(") != VM_STATE_OK) {\n");
        sb.append(this.stateValueSecondary.reportHandlerLookupFail(count, type, list, map));
        sb.append("        }\n");
        sb.append("        stack[sp-1].i = _len_").append(count).append(";\n");
        sb.append("    }\n");
    }

    private String emitBoxedTypeMapping(Type type) {
        return switch (type.getSort()) {
            case 1 -> "java/lang/Boolean";
            case 2 -> "java/lang/Character";
            case 3 -> "java/lang/Byte";
            case 4 -> "java/lang/Short";
            case 5 -> "java/lang/Integer";
            case 6 -> "java/lang/Float";
            case 7 -> "java/lang/Long";
            case 8 -> "java/lang/Double";
            default -> Main.runtimeMemberNames[7];
        };
    }

    private void appendFormattedSection(StringBuilder builder, String text, int count, Type type) {
        int intSort = type.getSort();
        if (intSort == 10 && "java/lang/String".equals(type.getInternalName())) {
            builder.append("        concat_cap_")
                    .append(text)
                    .append(" += concat_arg_")
                    .append(text)
                    .append("_")
                    .append(count)
                    .append(" != NULL ? (*env)->GetStringLength(env, concat_arg_")
                    .append(text)
                    .append("_")
                    .append(count)
                    .append(") : 4;\n");
        } else if (intSort == 7) {
            builder.append("        concat_cap_").append(text).append(" += 20;\n");
        } else if (intSort == 6 || intSort == 8) {
            builder.append("        concat_cap_").append(text).append(" += 32;\n");
        } else if (intSort != 10 && intSort != 9) {
            builder.append("        concat_cap_").append(text).append(" += 11;\n");
        } else {
            builder.append("        concat_cap_").append(text).append(" += 16;\n");
        }
    }

    public record LocalVarDescriptor(String varName, String cType, Type type) {

    }

    private static final class MethodDispatchTarget {
        final boolean flag;
        final String nameOrTagSecondary;
        final String nameOrTag;
        final String nameOrTagTertiary;
        final String nameOrTagQuaternary;

        MethodDispatchTarget(String text, String textAlt, String textNext, String textCur, boolean flagAlt) {
            this.nameOrTagTertiary = text;
            this.nameOrTagSecondary = textAlt;
            this.nameOrTag = textNext;
            this.nameOrTagQuaternary = textCur;
            this.flag = flagAlt;
        }
    }

    public record MethodSignatureRef(String owner, String name, String desc) {

        public MethodSignatureRef(String owner, String name, String desc) {
            this.owner = owner;
            this.name = name;
            this.desc = desc;
        }

        public String owner() {
            return this.owner;
        }

        public String desc() {
            return this.desc;
        }

        public String name() {
            return this.name;
        }

        /* Recovered signature: body stripped from the protected build. */
        /* Recovered signature: body stripped from the protected build. */
        /* Recovered signature: body stripped from the protected build. */
    }

    /* Recovered signature: body stripped from the protected build. */
}
