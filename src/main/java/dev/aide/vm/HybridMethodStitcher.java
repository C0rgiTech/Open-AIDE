package dev.aide.vm;

import dev.aide.nativegen.NativeCodegenSupport;
import org.objectweb.asm.Type;

import java.util.List;

public final class HybridMethodStitcher {
    public static final int CTX_SIZE_WORDS = 64;
    public static final int MAX_FRAGMENTS = 16;

    private HybridMethodStitcher() {
    }

    private static int[] resolveInt(int count, long value) {
        int[] intArray = new int[count];
        int intCount = 0;

        while (intCount < count) {
            intArray[intCount] = intCount++;
        }

        long seed = finalizeSplitMixWord(value);

        for (int idx = count - 1; idx > 0; idx--) {
            long seedAlt = seed ^ idx * -2960836687051489901L;
            seed = finalizeSplitMixWord(seedAlt);
            int countAlt = Math.floorMod(seed, idx + 1);
            int countNext = intArray[idx];
            intArray[idx] = intArray[countAlt];
            intArray[countAlt] = countNext;
        }

        return intArray;
    }

    public static String renderListing(List<HybridVmSplitter.MethodFragment> items, int count, Type type, Type[] types, boolean flag, String text, long value) {
        StringBuilder out = new StringBuilder(16384);
        out.append(emitCSnippet(count, value, items.size()));

        for (HybridVmSplitter.MethodFragment methodFragment : items) {
            out.append(emitFragmentSignature(methodFragment, count));
        }

        out.append("\n");
        out.append(emitFragmentFnTypedef(items, count, value));
        out.append(emitJniClassLookup(items, count, type, types, flag, text, value));
        return out.toString();
    }

    public static String renderMemberText(HybridVmSplitter.MethodFragment methodFragment, int count, String text, long seed) {
        StringBuilder out = new StringBuilder(1024);
        out.append(
                "// HMS fragment %d/%d (VM type: %s)\nstatic int hms_frag_%d_%d(JNIEnv *env, jobject thiz, hms_ctx_%d *ctx,\n                          StackValue *stack, int stack_cap,\n                          vmp_bridge_fn *bridges, int bridge_count,\n                          vmp_static_field_ref *static_fields, int static_field_count,\n                          StackValue *out_ret) {\n    // Extract locals from context\n    StackValue locals[%d];\n    hms_extract_locals_%d(ctx, locals, %d);\n    // Delegate to the VM dispatcher\n    int rc = %s(env, thiz, NULL, 0, locals, %d, stack, stack_cap,\n                bridges, bridge_count, static_fields, static_field_count, out_ret);\n    // Re-pack locals into context\n    hms_encrypt_ctx_%d(ctx, %d);\n    return rc;\n}\n"
                        .formatted(methodFragment.indexOrCount, methodFragment.stateValue, methodFragment.stateValue.name(), count, methodFragment.indexOrCount, count, 64, count, 64, text, 64, count, methodFragment.indexOrCount)
        );
        return out.toString();
    }

    private static long finalizeSplitMixWord(long value) {
        value ^= value >>> 30;
        value *= -4658895280553007687L;
        value ^= value >>> 27;
        value *= -7723592293110705685L;
        return value ^ value >>> 31;
    }

    private static String formatHex32(int count) {
        return "0x" + String.format("%08X", count);
    }

    private static String emitCSnippet(int count, long value, int countAlt) {
        long seed = finalizeSplitMixWord(value ^ count * -7046029254386353131L ^ -8269923230922756400L);
        return "// ===== ChimeraVM HMS context for method %d =====\ntypedef struct {\n    uint64_t state[%d];    // encrypted locals + stack snapshot\n    uint32_t version;       // monotonic counter for replay protection\n    uint32_t visit_count[%d]; // per-fragment visit counter\n    uint64_t noise;         // entropic noise\n    uint32_t vf;            // virtual flags\n} hms_ctx_%d;\n\nstatic void hms_init_%d(hms_ctx_%d *ctx, StackValue *locals, int local_count) {\n    memset(ctx, 0, sizeof(hms_ctx_%d));\n    ctx->version = 0x%08Xu;\n    ctx->noise = 0x%016XULL;\n    ctx->vf = 0xB4D82E1Cu;\n    // Scatter locals into state with noise\n    uint64_t *state = ctx->state;\n    for (int i = 0; i < local_count && i < %d; i++) {\n        state[i] = ((uint64_t)(uint32_t)locals[i].i << 32) ^ (uint64_t)(uint32_t)(i * 0x9E3779B1);\n        state[i] ^= ctx->noise ^ ((uint64_t)i << 17);\n    }\n    // Fill remaining state slots with keyed noise\n    for (int i = local_count; i < %d; i++) {\n        state[i] = ctx->noise ^ ((uint64_t)i * 0xD6E8FEB86659FD93ULL) ^ 0x%016XULL;\n        state[i] = (state[i] << 13) | (state[i] >> 51);\n    }\n}\n\nstatic void hms_extract_locals_%d(hms_ctx_%d *ctx, StackValue *locals, int local_count) {\n    uint64_t *state = ctx->state;\n    for (int i = 0; i < local_count && i < %d; i++) {\n        uint64_t raw = state[i] ^ ctx->noise ^ ((uint64_t)i << 17);\n        locals[i].i = (jint)(raw >> 32);\n    }\n}\n\nstatic void hms_encrypt_ctx_%d(hms_ctx_%d *ctx, int frag_id) {\n    uint64_t key = 0x%016XULL ^ ((uint64_t)frag_id * 0xC2B2AE3D27D4EB4FULL) ^ ctx->noise;\n    ctx->version++;\n    for (int i = 0; i < %d; i++) {\n        ctx->state[i] ^= key ^ ((uint64_t)(i + ctx->version) * 0x9E3779B185EBCA87ULL);\n        key = (key << 7) | (key >> 57);\n        ctx->state[i] = (ctx->state[i] << 11) | (ctx->state[i] >> 53);\n    }\n    ctx->noise ^= key;\n    ctx->vf ^= (uint32_t)(key >> 32);\n}\n\nstatic void hms_decrypt_ctx_%d(hms_ctx_%d *ctx, int frag_id) {\n    uint64_t key = 0x%016XULL ^ ((uint64_t)frag_id * 0xC2B2AE3D27D4EB4FULL) ^ ctx->noise ^ (uint64_t)ctx->version;\n    // Reverse the encryption: un-rotate then un-XOR\n    for (int i = 0; i < %d; i++) {\n        ctx->state[i] = (ctx->state[i] >> 11) | (ctx->state[i] << 53);\n        key = (key << 7) | (key >> 57);\n        ctx->state[i] ^= key ^ ((uint64_t)(i + ctx->version) * 0x9E3779B185EBCA87ULL);\n    }\n}\n\nstatic int hms_select_next_%d(hms_ctx_%d *ctx, int current_frag) {\n    // Dispatch table lookup with noise-based scrambling\n    uint64_t selector = ctx->noise ^ ((uint64_t)current_frag * 0xA24BAED4963EE407ULL);\n    selector = (selector >> 13) | (selector << 51);\n    int result = (int)(selector & 0xFu);\n    // Clamp to valid fragment range\n    if (result >= %d) result = result %% %d;\n    // Never select current fragment (anti-loop)\n    if (result == current_frag) result = (result + 1) %% %d;\n    return result;\n}\n\n"
                .formatted(
                        count,
                        64,
                        16,
                        count,
                        count,
                        count,
                        count,
                        seed & 4294967295L,
                        seed,
                        64,
                        64,
                        seed ^ -6510615555426900571L,
                        count,
                        count,
                        64,
                        seed ^ 6510615555426900570L,
                        count,
                        count,
                        64,
                        count,
                        count,
                        64,
                        seed,
                        count,
                        count,
                        64,
                        count,
                        count,
                        countAlt,
                        countAlt,
                        countAlt
                );
    }

    private static String emitFragmentFnTypedef(List<HybridVmSplitter.MethodFragment> items, int count, long value) {
        StringBuilder out = new StringBuilder(1024);
        out.append("// HMS dispatch table (scrambled order for confusion)\n");
        out.append("typedef int (*hms_frag_fn_")
                .append(count)
                .append(")(JNIEnv*, jobject, hms_ctx_")
                .append(count)
                .append("*, StackValue*, int, vmp_bridge_fn*, int, vmp_static_field_ref*, int, StackValue*);\n");
        out.append("static hms_frag_fn_").append(count).append(" hms_table_").append(count).append("[] = {\n");
        int[] len = resolveInt(items.size(), value ^ count);

        for (int idx = 0; idx < len.length; idx++) {
            out.append("    hms_frag_").append(count).append("_").append(len[idx]);
            if (idx < len.length - 1) {
                out.append(",");
            }

            out.append("\n");
        }

        out.append("};\n");
        out.append("static const int hms_table_").append(count).append("_len = ").append(items.size()).append(";\n\n");
        return out.toString();
    }

    private static String emitFragmentSignature(HybridVmSplitter.MethodFragment methodFragment, int count) {
        return "static int hms_frag_"
                + count
                + "_"
                + methodFragment.indexOrCount
                + "(JNIEnv *env, jobject thiz, hms_ctx_"
                + count
                + " *ctx, StackValue *stack, int stack_cap, vmp_bridge_fn *bridges, int bridge_count, vmp_static_field_ref *static_fields, int static_field_count, StackValue *out_ret);\n";
    }

    private static String emitJniClassLookup(List<HybridVmSplitter.MethodFragment> items, int count, Type type, Type[] types, boolean flag, String text, long valueArg) {
        StringBuilder out = new StringBuilder(4096);
        String textAlt = flag ? "jclass" : "jobject";
        int intSort = type.getSort();
        out.append(
                "// ===== ChimeraVM HMS scheduler for method %d =====\n__attribute__((visibility(\"hidden\"), noinline, used))\n%s JNICALL %s(JNIEnv *env, %s thiz"
                        .formatted(count, NativeCodegenSupport.voidTypeName(type), text, textAlt)
        );

        for (int idx = 0; idx < types.length; idx++) {
            out.append(", ").append(NativeCodegenSupport.voidTypeName(types[idx])).append(" arg").append(idx);
        }

        out.append(") {\n");
        int len = (int) finalizeSplitMixWord(valueArg ^ count * -2960836687051489901L ^ (long) items.size() << 17);
        out.append("    if (nbsp_antidebug_check() >= aide_entry_threshold_v(")
                .append(count)
                .append(", ")
                .append(formatHex32(len))
                .append("u)) { return")
                .append(intSort == 0 ? "" : " 0")
                .append("; }\n");
        out.append("    hms_ctx_").append(count).append(" ctx;\n");
        out.append("    StackValue locals[").append(Math.max(1, types.length + (flag ? 0 : 1) + 16)).append("];\n");
        out.append("    StackValue stack[256];\n");
        out.append("    StackValue ret; memset(&ret, 0, sizeof(ret));\n");
        int intCount = 0;
        if (!flag) {
            out.append("    locals[0].l = thiz;\n");
            intCount = 1;
        }

        for (int idxAlt = 0; idxAlt < types.length; idxAlt++) {
            String textNext = NativeCodegenSupport.descriptorLetterForSort(types[idxAlt]);
            out.append("    locals[").append(intCount).append("].").append(textNext).append(" = arg").append(idxAlt).append(";\n");
            intCount += types[idxAlt].getSize();
        }

        int countAlt = intCount;
        out.append("    hms_init_").append(count).append("(&ctx, locals, ").append(countAlt).append(");\n\n");
        out.append("    int next_frag = 0;  // start at fragment 0\n");
        out.append("    int visit_limit = ").append(items.size() * 3).append(";  // prevent infinite loops\n");
        out.append("    int frag_visits[").append(items.size()).append("] = {0};\n\n");
        out.append("    while (next_frag >= 0 && visit_limit-- > 0) {\n");
        out.append("        if (next_frag >= ").append(items.size()).append(" || frag_visits[next_frag]++ > 5) break;\n");
        out.append("        hms_decrypt_ctx_").append(count).append("(&ctx, next_frag);\n");
        out.append("        hms_extract_locals_").append(count).append("(&ctx, locals, ").append(countAlt).append(");\n");
        out.append("        int rc = hms_table_").append(count).append("[next_frag](env, thiz, &ctx, stack, 256, NULL, 0, NULL, 0, &ret);\n");
        out.append("        if (rc != 0) { ").append(intSort == 0 ? "return;" : (intSort == 10 ? "return NULL;" : "return 0;")).append(" }\n");
        out.append("        hms_encrypt_ctx_").append(count).append("(&ctx, next_frag);\n");
        out.append("        // Check if this fragment produced a return value\n");
        out.append("        if (rc == VM_STATE_OK && ret.l != 0) break;  // fragment returned\n");
        out.append("        next_frag = hms_select_next_").append(count).append("(&ctx, next_frag);\n");
        out.append("    }\n\n");
        switch (intSort) {
            case 0:
                out.append("    return;\n");
                break;
            case 1:
            case 2:
            case 3:
            case 4:
            case 5:
            default:
                out.append("    return ").append(NativeCodegenSupport.castToPrimitive(type, "ret.i")).append(";\n");
                break;
            case 6:
                out.append("    return ret.f;\n");
                break;
            case 7:
                out.append("    return ret.j;\n");
                break;
            case 8:
                out.append("    return ret.d;\n");
                break;
            case 9:
            case 10:
                out.append("    return ret.l;\n");
        }

        out.append("}\n\n");
        return out.toString();
    }
}
