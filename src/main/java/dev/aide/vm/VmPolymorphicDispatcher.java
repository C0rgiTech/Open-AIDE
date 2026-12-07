package dev.aide.vm;

import java.util.List;

public final class VmPolymorphicDispatcher {
    private VmPolymorphicDispatcher() {
    }

    private static String emitUnsignedNegate(int count, String text) {
        return "(0ull - " + text + ")";
    }

    private static String emitMbaXorMinusAndProduct(int count, String text, String textAlt, String text2) {
        return "((" + text + " ^ (" + text + " * " + text + ")) - ((~" + text + " & (" + text + " * " + text + ")) << 1))";
    }

    private static String emitSizedImmediatePushStmt(int count, long value, String text) {
        return "if (sp >= stack_cap) return VM_STATE_EXCEPTION; stack[sp++].i = " + text + "_decode_sized(bc, pc, w0); " + text + "_ADV(w0);";
    }

    private static String emitMbaAddHelper(int count, String text, String textAlt) {
        return "((" + text + " & 0xFFFFu) * " + text + " + ((" + text + " >> 16) * " + text + " << 16))";
    }

    private static String renderCiscOperandDecoder(String fn, long opSeed, int opMode) {
        String seedHex = String.format("0x%016XULL", opSeed);
        String body;
        switch (opMode & 3) {
            case 0:
                body = "    uint8_t x = (uint8_t)(*p - add);\n"
                        + "    x = (uint8_t)((x >> rot) | (x << (8u - rot)));\n"
                        + "    return (uint8_t)(x ^ mask);\n";
                break;
            case 1:
                body = "    uint8_t x = (uint8_t)((*p - add) ^ mask);\n"
                        + "    return (uint8_t)(x - salt);\n";
                break;
            case 2:
                body = "    uint8_t x = (uint8_t)((*p ^ mask) - add);\n"
                        + "    return (uint8_t)(x ^ salt);\n";
                break;
            default:
                body = "    uint8_t x = (uint8_t)(*p ^ mask);\n"
                        + "    x = (uint8_t)(x - add);\n"
                        + "    return (uint8_t)((x >> rot) | (x << (8u - rot)));\n";
                break;
        }
        return "static inline uint8_t " + fn + "_op_mask(uint64_t seed, uint32_t off, uint32_t index, uint32_t width) {\n"
                + "    uint64_t z = seed ^ ((uint64_t)off * 0x9E3779B185EBCA87ULL) ^ ((uint64_t)index * 0xC2B2AE3D27D4EB4FULL) ^ ((uint64_t)width * 0x165667B19E3779F9ULL);\n"
                + "    z ^= z >> 33; z *= 0xFF51AFD7ED558CCDULL; z ^= z >> 29;\n"
                + "    return (uint8_t)z;\n"
                + "}\n"
                + "static inline uint8_t " + fn + "_op_add(uint64_t seed, uint32_t off, uint32_t index, uint32_t width) {\n"
                + "    uint64_t z = seed + ((uint64_t)off * 0xD6E8FEB86659FD93ULL) + ((uint64_t)(index + 1u) * 0xA5A5A5A5A5A5A5A5ULL) + width;\n"
                + "    z ^= z >> 32; z *= 0x94D049BB133111EBULL; z ^= z >> 31;\n"
                + "    return (uint8_t)z;\n"
                + "}\n"
                + "static inline uint8_t " + fn + "_op_salt(uint64_t seed, uint32_t off, uint32_t index, uint32_t width) {\n"
                + "    uint64_t z = (seed << 7) ^ (seed >> 11) ^ ((uint64_t)off * 0xBF58476D1CE4E5B9ULL) ^ ((uint64_t)(index + width) * 0xD1342543DE82EF95ULL);\n"
                + "    z ^= z >> 30; z *= 0xBF58476D1CE4E5B9ULL; z ^= z >> 27;\n"
                + "    return (uint8_t)z;\n"
                + "}\n"
                + "static inline uint8_t " + fn + "_op_opcode(const uint8_t *bc, const uint8_t *p) {\n"
                + "    uint32_t off = (uint32_t)(p - bc);\n"
                + "    uint64_t seed = " + seedHex + ";\n"
                + "    uint32_t r = off & 63u;\n"
                + "    uint64_t rot = r == 0u ? seed : ((seed << r) | (seed >> (64u - r)));\n"
                + "    uint64_t z = seed ^ ((uint64_t)off * 0xA24BAED4963EE407ULL) ^ rot;\n"
                + "    z ^= z >> 30; z *= 0xBF58476D1CE4E5B9ULL; z ^= z >> 27;\n"
                + "    return (uint8_t)(*p ^ (uint8_t)z);\n"
                + "}\n"
                + "static inline uint8_t " + fn + "_decode_byte(const uint8_t *bc, const uint8_t *p, uint32_t index, uint32_t width) {\n"
                + "    uint32_t off = (uint32_t)(p - bc);\n"
                + "    uint32_t rot = ((off + index * 3u + width * 5u) & 7u) + 1u;\n"
                + "    uint8_t mask = " + fn + "_op_mask(" + seedHex + ", off, index, width);\n"
                + "    uint8_t add = " + fn + "_op_add(" + seedHex + ", off, index, width);\n"
                + "    uint8_t salt = " + fn + "_op_salt(" + seedHex + ", off, index, width);\n"
                + body
                + "}\n"
                + "static inline uint16_t " + fn + "_decode_u16(const uint8_t *bc, const uint8_t *p) {\n"
                + "    return ((uint16_t)" + fn + "_decode_byte(bc, p, 0u, 2u) << 8) | (uint16_t)" + fn + "_decode_byte(bc, p + 1, 1u, 2u);\n"
                + "}\n"
                + "static inline int32_t " + fn + "_decode_sized(const uint8_t *bc, const uint8_t *p, uint8_t w) {\n"
                + "    switch (w) {\n"
                + "        case 0u: return (int32_t)(int8_t)" + fn + "_decode_byte(bc, p, 0u, 1u);\n"
                + "        case 1u: return (int32_t)(int16_t)" + fn + "_decode_u16(bc, p);\n"
                + "        default: return (int32_t)(((uint32_t)" + fn + "_decode_byte(bc, p, 0u, 4u) << 24) | ((uint32_t)" + fn + "_decode_byte(bc, p + 1, 1u, 4u) << 16) | ((uint32_t)" + fn + "_decode_byte(bc, p + 2, 2u, 4u) << 8) | (uint32_t)" + fn + "_decode_byte(bc, p + 3, 3u, 4u));\n"
                + "    }\n"
                + "}\n"
                + "static inline int64_t " + fn + "_decode_i64(const uint8_t *bc, const uint8_t *p) {\n"
                + "    return (int64_t)(((uint64_t)" + fn + "_decode_byte(bc, p, 0u, 8u) << 56) | ((uint64_t)" + fn + "_decode_byte(bc, p + 1, 1u, 8u) << 48) | ((uint64_t)" + fn + "_decode_byte(bc, p + 2, 2u, 8u) << 40) | ((uint64_t)" + fn + "_decode_byte(bc, p + 3, 3u, 8u) << 32) | ((uint64_t)" + fn + "_decode_byte(bc, p + 4, 4u, 8u) << 24) | ((uint64_t)" + fn + "_decode_byte(bc, p + 5, 5u, 8u) << 16) | ((uint64_t)" + fn + "_decode_byte(bc, p + 6, 6u, 8u) << 8) | (uint64_t)" + fn + "_decode_byte(bc, p + 7, 7u, 8u));\n"
                + "}\n"
                + "static inline float " + fn + "_decode_f32(const uint8_t *bc, const uint8_t *p) { uint32_t u = (uint32_t)" + fn + "_decode_sized(bc, p, 2u); float f; memcpy(&f, &u, 4); return f; }\n"
                + "static inline double " + fn + "_decode_f64(const uint8_t *bc, const uint8_t *p) { uint64_t u = (uint64_t)" + fn + "_decode_i64(bc, p); double d; memcpy(&d, &u, 8); return d; }\n"
                + "#define " + fn + "_ADV(w) do { pc += ((w) == 0u ? 1u : (w) == 1u ? 2u : (w) == 2u ? 4u : 8u); } while(0)\n\n";
    }

    public static String renderPolymorphicDispatcher(String text, OpcodePermutationTable opcodePermutationTable, VmDispatcherSourceEmitter.MethodDispatchMetadata methodDispatchMetadata, boolean flag, long seed, int count) {
        long seedAlt = opcodePermutationTable.getPrimarySeed();
        long seedNext = opcodePermutationTable.getSecondarySeed();
        long s = seedAlt ^ seedNext;
        int style = (int) (finalizeSplitMixWord(s ^ 5584686838551290910L) & 3L);
        boolean hasBlob = (methodDispatchMetadata != null);
        StringBuilder sb = new StringBuilder(32768);
        sb.append("\n// ===== StackVM-B CISC polymorphic dispatcher : ").append(text).append(" =====\n");
        if (hasBlob) {
            sb.append(renderEncryptedBytecodeTable(methodDispatchMetadata));
        }
        sb.append(renderCiscOperandDecoder(text, seed, count));
        sb.append(emitFlagCmpI32Op(text));
        sb.append("__attribute__((noinline, hot)) static int ").append(text).append("(JNIEnv *env, jobject thiz,\n")
                .append("           const uint8_t *bc, uint32_t bc_len,\n")
                .append("           StackValue *locals, int local_count,\n")
                .append("           StackValue *stack, int stack_cap,\n")
                .append("           vmp_bridge_fn *bridges, int bridge_count,\n")
                .append("           vmp_static_field_ref *static_fields, int static_field_count,\n")
                .append("           vmp_static_field_ref *instance_fields, int instance_field_count,\n")
                .append("           vmp_method_ref *method_refs, int method_ref_count,\n")
                .append("           int method_variant_id,\n")
                .append("           StackValue *out_ret) {\n")
                .append("    void (*aide_svmb_bc_release)(void) = NULL;\n");
        if (hasBlob) {
            int blen = methodDispatchMetadata.rawBytes.length;
            sb.append("    (void)bc;\n")
                    .append("    aide_svmb_bc_release = ").append(methodDispatchMetadata.nameOrTagTertiary).append("_release;\n")
                    .append("    const uint8_t *aide_svmb_cached_bc = NULL;\n")
                    .append("    if (").append(methodDispatchMetadata.nameOrTagTertiary).append("_cached_ptr(&aide_svmb_cached_bc) != 0) {\n")
                    .append("        aide_vm_last_reason = 60u;\n")
                    .append("        aide_vm_last_mid = bc_len;\n")
                    .append("        aide_vm_last_argc = ").append(blen).append("u;\n")
                    .append("        aide_vm_last_pc = 0u;\n")
                    .append("        aide_vm_last_op = 0u;\n")
                    .append("        aide_vm_last_sp = 0u;\n")
                    .append("        aide_svmb_bc_release();\n")
                    .append("        return VM_STATE_EXCEPTION;\n")
                    .append("    }\n")
                    .append("    bc = aide_svmb_cached_bc;\n")
                    .append("    bc_len = ").append(blen).append(";\n");
        }
        long initNoise = finalizeSplitMixWord(s ^ -8420957182590340897L);
        sb.append("    const uint8_t *pc = bc;\n")
                .append("    int sp = 0;\n")
                .append("    int vm_state = VM_STATE_OK;\n")
                .append("    uint32_t vf = 0xB4D82E1Cu;\n")
                .append("    uint64_t aide_svmb_noise = ").append(String.format("0x%016XULL", initNoise)).append(";\n")
                .append("    uint32_t aide_svmb_tick = 0;\n");
        if (flag) {
            sb.append("    nbsp_perop_reset();\n");
        }
        sb.append("    (void)thiz;\n\n")
                .append("    while (1) {\n")
                .append("        if (pc < bc || (uint32_t)(pc - bc) >= bc_len) {\n")
                .append("            aide_vm_last_reason = 61u;\n")
                .append("            aide_vm_last_pc = (uint32_t)(pc - bc);\n")
                .append("            aide_vm_last_op = 0u;\n")
                .append("            aide_vm_last_sp = (uint32_t)sp;\n");
        if (hasBlob) {
            sb.append("            if (aide_svmb_bc_release != NULL) aide_svmb_bc_release(); \n");
        }
        sb.append("            return VM_STATE_EXCEPTION;\n")
                .append("        }\n")
                .append("        const uint8_t *op_pc = pc;\n")
                .append("        uint8_t op = ").append(text).append("_op_opcode(bc, op_pc);\n")
                .append("        pc++;\n")
                .append("        uint8_t sz = *pc++; /* size prefix */\n")
                .append("        uint8_t w0 = sz & 3u, w1 = (sz >> 2) & 3u;\n")
                .append("        vf ^= ((uint32_t)op * 0x45D9F3Bu) ^ ((uint32_t)(pc - bc) << 7);\n")
                .append("        vf = (vf << 5) | (vf >> 27);\n")
                .append("        aide_svmb_noise ^= ((uint64_t)(op ^ (uint8_t)vf) << ((aide_svmb_tick & 7u) * 8u)) + 0x9E3779B97F4A7C15ULL;\n")
                .append("        aide_svmb_noise = (aide_svmb_noise << 9) | (aide_svmb_noise >> 55);\n")
                .append("        aide_svmb_tick++;\n");
        if (flag) {
            sb.append("        if ((aide_svmb_tick & AIDE_VMP_PEROP_SAMPLE_MASK) == 0u && nbsp_perop_check_v(method_variant_id) != 0) {\n")
                    .append("            aide_vm_last_reason = 62u;\n")
                    .append("            aide_vm_last_mid = (uint32_t)method_variant_id;\n")
                    .append("            aide_vm_last_argc = aide_svmb_tick;\n")
                    .append("            aide_vm_last_pc = (uint32_t)(op_pc - bc);\n")
                    .append("            aide_vm_last_op = (uint32_t)op;\n")
                    .append("            aide_vm_last_sp = (uint32_t)sp;\n");
            if (hasBlob) {
                sb.append("            if (aide_svmb_bc_release != NULL) aide_svmb_bc_release(); \n");
            }
            sb.append("            return VM_STATE_EXCEPTION;\n")
                    .append("        }\n");
        }
        List<VmPolymorphicDispatcher.DispatcherHandlerEntry> cases = buildDispatcherHandlers(opcodePermutationTable, hasBlob, text);
        java.util.ArrayList<VmPolymorphicDispatcher.DispatcherHandlerEntry> ordered = new java.util.ArrayList<>(cases);
        if (style == 1 || style == 3) {
            ordered.sort(java.util.Comparator.comparingLong(c -> finalizeSplitMixWord(c.order() ^ seedNext ^ -1418883941946936970L)));
        } else if (style == 2) {
            java.util.Collections.reverse(ordered);
        }
        for (int i = 0; i < ordered.size(); i++) {
            VmPolymorphicDispatcher.DispatcherHandlerEntry c = ordered.get(i);
            String hex = String.format("%02X", c.opcode());
            sb.append(i == 0 ? "        if (op == 0x" : "        else if (op == 0x")
                    .append(hex).append("u) {\n");
            if (c.fragmented()) {
                sb.append("            goto ").append(text).append("_frag_entry_").append(hex).append(";\n");
            } else {
                sb.append("            aide_vm_last_pc = (uint32_t)(op_pc - bc); aide_vm_last_op = (uint32_t)op; aide_vm_last_sp = (uint32_t)sp;\n")
                        .append("            ").append(c.body()).append("\n");
            }
            sb.append("        }\n");
        }
        sb.append("        else {\n")
                .append("            aide_vm_last_reason = 63u;\n")
                .append("            aide_vm_last_pc = (uint32_t)(op_pc - bc);\n")
                .append("            aide_vm_last_op = (uint32_t)op;\n")
                .append("            aide_vm_last_sp = (uint32_t)sp;\n");
        if (hasBlob) {
            sb.append("            if (aide_svmb_bc_release != NULL) aide_svmb_bc_release(); \n");
        }
        sb.append("            return VM_STATE_EXCEPTION;\n")
                .append("        }\n")
                .append("        continue;\n");
        long fragSeed;
        switch (style) {
            case 0:
                fragSeed = -3191563178797241084L;
                break;
            case 1:
                fragSeed = -6502254344286311164L;
                break;
            case 2:
                fragSeed = -1744823681329180542L;
                break;
            default:
                fragSeed = -5487585445660309061L;
                break;
        }
        java.util.ArrayList<VmPolymorphicDispatcher.DispatcherHandlerEntry> fragCases = new java.util.ArrayList<>();
        for (VmPolymorphicDispatcher.DispatcherHandlerEntry c : ordered) {
            if (c.fragmented()) {
                fragCases.add(c);
            }
        }
        fragCases.sort(java.util.Comparator.comparingLong(c -> finalizeSplitMixWord(c.order() ^ seedNext ^ fragSeed)));
        int fi = 0;
        for (VmPolymorphicDispatcher.DispatcherHandlerEntry c : fragCases) {
            if (((fi + style) & 3) == 0) {
                sb.append("        ").append(text).append("_dead_").append(fi)
                        .append(": { vf ^= (uint32_t)aide_svmb_noise; aide_svmb_noise = (aide_svmb_noise << 17) | (aide_svmb_noise >> 47); if ((vf & 0x80000000u) == 0x24681357u) { ");
                if (hasBlob) {
                    sb.append("if (aide_svmb_bc_release != NULL) aide_svmb_bc_release(); ");
                }
                sb.append("return VM_STATE_EXCEPTION; } }\n");
            }
            String hex = String.format("%02X", c.opcode());
            long k1 = finalizeSplitMixWord(c.order() ^ seedAlt ^ -1744823681329180542L ^ ((long) style << 48));
            long k2 = finalizeSplitMixWord(k1);
            long k4 = finalizeSplitMixWord(k1 ^ -4982089500409860083L);
            long k5 = finalizeSplitMixWord(k1 ^ 5840696475078001361L);
            long s1 = k1 & 31L;
            long s2 = (k1 >>> 8) & 15L;
            boolean hasJoin = ((c.opcode() + style) & 1) == 0;
            long j3 = finalizeSplitMixWord(k1 ^ -7046029254386353131L) & 0xFFFFFFFFL;
            long s3 = k5 & 31L;
            long qk = k5 & 0xFFFFFFFFL;
            long qc = (k4 >>> 32) & 7L;
            long rk = k4 >>> 32;
            long rbit = (k4 >>> 7) & 0x80000000L;
            String entryTarget = hasJoin ? (text + "_frag_join_" + hex) : (text + "_frag_body_" + hex);
            sb.append("        ").append(text).append("_frag_entry_").append(hex)
                    .append(": { vf ^= (uint32_t)(aide_svmb_noise >> ").append(s1)
                    .append("); aide_svmb_noise ^= ((uint64_t)vf << ").append(s2)
                    .append(") + ").append(String.format("0x%016XULL", k1))
                    .append("; if ((((vf ^ (uint32_t)aide_svmb_noise) + aide_svmb_tick) & 0xFFFFFFFFu) == ")
                    .append(String.format("0x%08Xu", (int) k1))
                    .append(") { aide_svmb_noise ^= ").append(String.format("0x%016XULL", k2))
                    .append("; } goto ").append(entryTarget).append("; }\n");
            if (hasJoin) {
                sb.append("        ").append(text).append("_frag_join_").append(hex)
                        .append(": { vf ^= (uint32_t)(").append(String.format("0x%08Xu", (int) j3))
                        .append(" + aide_svmb_tick); goto ").append(text).append("_frag_body_").append(hex).append("; }\n");
            }
            sb.append("        ").append(text).append("_mirage_a_").append(hex)
                    .append(": { uint32_t q = (uint32_t)(aide_svmb_noise >> ").append(s3)
                    .append(") ^ vf ^ ").append(String.format("0x%08Xu", (int) qk))
                    .append("; if ((q & 7u) == ").append(qc).append("u) goto ").append(text).append("_mirage_b_").append(hex)
                    .append("; goto ").append(text).append("_frag_body_").append(hex).append("; }\n");
            sb.append("        ").append(text).append("_mirage_b_").append(hex)
                    .append(": { uint32_t r = (uint32_t)(").append(String.format("0x%08Xu", (int) rk))
                    .append(" + aide_svmb_tick) ^ (uint32_t)").append(String.format("0x%08Xu", (int) qk))
                    .append("; if ((r & 0x80000000u) == ").append(String.format("0x%08Xu", (int) rbit))
                    .append(") goto ").append(text).append("_frag_body_").append(hex)
                    .append("; goto ").append(text).append("_frag_body_").append(hex).append("; }\n");
            sb.append("        ").append(text).append("_frag_body_").append(hex)
                    .append(": { aide_vm_last_pc = (uint32_t)(op_pc - bc); aide_vm_last_op = (uint32_t)op; aide_vm_last_sp = (uint32_t)sp; ")
                    .append(c.body()).append(" } continue;\n");
            fi++;
        }
        sb.append("    }\n}\n");
        return sb.toString();
    }

    private static String emitMbaAddAlt(int count, String text, String textAlt, String text2) {
        return "((" + text + " ^ (" + text + " * " + text + ")) + 2 * (" + text + " & (" + text + " * " + text + ")))";
    }

    private static String renderEncryptedBytecodeTable(VmDispatcherSourceEmitter.MethodDispatchMetadata methodDispatchMetadata) {
        int len = methodDispatchMetadata.rawBytes.length;
        int kw = methodDispatchMetadata.seedWordsSecondary.length * 3;
        long salt = finalizeSplitMixWord(((long) methodDispatchMetadata.nameOrTagSecondary.hashCode() << 32) ^ (long) methodDispatchMetadata.nameOrTag.hashCode()
                ^ ((long) len << 17) ^ (long) kw);
        byte[] cipherA = new byte[len];
        byte[] cipherB = new byte[len];
        for (int i = 0; i < len; i++) {
            int mask = (int) (finalizeSplitMixWord(salt ^ ((long) (i + 1) * 0xA24BAED4963EE407L)) & 0xFFL);
            int v = methodDispatchMetadata.rawBytes[i] & 0xFF;
            cipherA[i] = (byte) (((v ^ mask) + ((i * 17 + 31) & 0xFF)) & 0xFF);
            cipherB[i] = (byte) ((mask ^ ((i * 29 + 7) & 0xFF)) & 0xFF);
        }
        long[] flat = new long[kw];
        for (int r = 0; r < methodDispatchMetadata.seedWordsSecondary.length; r++) {
            flat[r * 3] = methodDispatchMetadata.seedWordsSecondary[r][0];
            flat[r * 3 + 1] = methodDispatchMetadata.seedWordsSecondary[r][1];
            flat[r * 3 + 2] = methodDispatchMetadata.seedWordsSecondary[r][2];
        }
        long[] keyA = new long[kw];
        long[] keyB = new long[kw];
        for (int idx = 0; idx < kw; idx++) {
            long rawMask = finalizeSplitMixWord(salt ^ ((long) (idx + 1) * 0xD6E8FEB86659FD93L) ^ Long.rotateLeft(flat[idx], (idx & 31) + 1));
            int rot = 7 + (int) (((long) idx * 13L + 11L) % 57L);
            long add = finalizeSplitMixWord((((long) idx << 32) ^ 0xA24BAED4963EE407L) ^ salt);
            keyA[idx] = Long.rotateLeft(flat[idx] ^ rawMask, rot) + add;
            keyB[idx] = rawMask ^ finalizeSplitMixWord(((long) idx + 0x9E3779B97F4A7C15L) ^ salt);
        }
        long expectedMask = finalizeSplitMixWord(salt ^ methodDispatchMetadata.seedValue ^ 0x6A09E667F3BCC909L);
        long hashA = Long.rotateLeft(methodDispatchMetadata.seedValue ^ expectedMask, 17) + 0xD6E8FEB86659FD93L;
        long hashB = expectedMask ^ finalizeSplitMixWord(0xBB67AE8584CAA73BL ^ salt);
        long fold = salt ^ 0xA5A5D3C19E3779B9L;
        String text = methodDispatchMetadata.nameOrTagSecondary;
        String textAlt = methodDispatchMetadata.nameOrTag;
        String fn = methodDispatchMetadata.nameOrTagTertiary;
        StringBuilder sb = new StringBuilder();
        emitMbaBitAnd(sb, text + "_a", cipherA);
        emitMbaBitAnd(sb, text + "_b", cipherB);
        emitMbaBitAnd(sb, textAlt + "_a", keyA);
        emitMbaBitAnd(sb, textAlt + "_b", keyB);
        sb.append("__attribute__((noinline)) static int ").append(fn).append("(uint8_t *out) {\n");
        sb.append("    return aide_vmp_refill(out, ").append(text).append("_a, ").append(text).append("_b, ")
                .append(textAlt).append("_a, ").append(textAlt).append("_b, ").append(len).append("u, ")
                .append(String.format("0x%016XULL, 0x%016XULL, 0x%016XULL", salt, hashA, hashB)).append(");\n");
        sb.append("}\n");
        sb.append("static AIDE_TLS uint8_t ").append(fn).append("_cache[").append(len).append("];\n");
        sb.append("static AIDE_TLS uint8_t ").append(fn).append("_cache_ready = 0;\n");
        sb.append("static AIDE_TLS uint32_t ").append(fn).append("_cache_epoch = 0;\n");
        sb.append("static void ").append(fn).append("_release(void) {\n");
        sb.append("    ").append(fn).append("_cache_epoch ^= 0x9E3779B9u;\n");
        sb.append("}\n");
        sb.append("static inline uint8_t ").append(fn).append("_cache_mask_next(uint64_t *s) {\n");
        sb.append("    uint64_t x = *s;\n");
        sb.append("    x ^= x << 13; x ^= x >> 7; x ^= x << 17;\n");
        sb.append("    *s = x + 0x9E3779B97F4A7C15ULL;\n");
        sb.append("    return (uint8_t)(x ^ (x >> 23) ^ (x >> 41));\n");
        sb.append("}\n");
        sb.append("static int ").append(fn).append("_cached_ptr(const uint8_t **out) {\n");
        sb.append("    if (!").append(fn).append("_cache_ready) {\n");
        sb.append("        if (").append(fn).append("(").append(fn).append("_cache) != 0) {\n");
        sb.append("            memset(").append(fn).append("_cache, 0, ").append(len).append(");\n");
        sb.append("            return 1;\n");
        sb.append("        }\n");
        sb.append("        ").append(fn).append("_cache_ready = 1;\n");
        sb.append("    }\n");
        sb.append("    ").append(fn).append("_cache_epoch++;\n");
        sb.append("    if ((").append(fn).append("_cache_epoch & 1023u) == 0u) {\n");
        sb.append("        uint64_t fold = ").append(String.format("0x%016XULL", fold))
                .append(" ^ (uint64_t)").append(fn).append("_cache_epoch;\n");
        sb.append("        for (uint32_t i = 0; i < ").append(len).append("u; i += 257u) { fold ^= ((uint64_t)")
                .append(fn).append("_cache[i] << ((i & 7u) * 8u)); fold = (fold << 13) | (fold >> 51); }\n");
        sb.append("        if (fold == 0u) { ").append(fn).append("_release(); return 1; }\n");
        sb.append("    }\n");
        sb.append("    *out = ").append(fn).append("_cache;\n");
        sb.append("    return 0;\n");
        sb.append("}\n\n");
        return sb.toString();
    }

    private static String emitMbaAddExtended(int count, String text, String textAlt) {
        return "((" + text + " ^ " + text + ") - ((~" + text + " & " + text + ") << 1))";
    }

    private static String emitMbaXorMinusShiftedAnd(int count, String text, String textAlt) {
        return "((" + text + " ^ " + text + ") - ((~" + text + " & " + text + ") << 1))";
    }

    private static String emitMbaAdd(int count, String text, String textAlt, String text2) {
        return "((" + text + " ^ (" + text + " * " + text + ")) + ((" + text + " & (" + text + " * " + text + ")) << 1))";
    }

    private static String emitFlagCmpI32Op(String text) {
        return "static inline uint32_t " + text + "_vf_i32(jint v, uint32_t vf) {\n    uint32_t x = (uint32_t)v;\n    uint32_t z = (x == 0u) ? 1u : 0u;\n    uint32_t s = x >> 31;\n    vf ^= (x * 0x9E3779B1u) ^ ((x >> 3) | (x << 29));\n    return (vf & ~0xC0u) | (z << 6) | (s << 7);\n}\nstatic inline uint32_t " + text + "_vf_cmp_i32(jint a, jint b, uint32_t vf) {\n    int64_t d = (int64_t)a - (int64_t)b;\n    uint32_t z = (d == 0) ? 1u : 0u;\n    uint32_t s = (d < 0) ? 1u : 0u;\n    uint32_t x = (uint32_t)d;\n    vf ^= (x * 0x85EBCA6Bu) ^ ((x << 11) | (x >> 21));\n    return (vf & ~0xC0u) | (z << 6) | (s << 7);\n}\nstatic inline int " + text + "_vf_z(uint32_t vf) { return (int)((vf >> 6) & 1u); }\nstatic inline int " + text + "_vf_s(uint32_t vf) { return (int)((vf >> 7) & 1u); }\n\n";
    }

    private static String emitMbaAddSecondary(int count, String text, String textAlt) {
        return "((" + text + " & 0xFFFFFFFFull) * " + text + " + ((" + text + " >> 32) * " + text + " << 32))";
    }

    private static String emitMbaBitAndSecondary(int count, String text, String textAlt) {
        return "((" + text + " | " + text + ") - (" + text + " & " + text + "))";
    }

    private static String emitMbaAndInverted(int count, String text, String textAlt) {
        return "(~(~" + text + " & ~" + text + "))";
    }

    private static String emitMbaBitAndHelper(int count, String text, String textAlt) {
        return "((" + text + " | " + text + ") - (" + text + " & " + text + "))";
    }

    private static void emitMbaBitAnd(StringBuilder builder, String text, byte[] data) {
        builder.append("static __attribute__((used)) const uint8_t ").append(text).append("[] = {\n");
        for (int i = 0; i < data.length; i++) {
            if ((i & 15) == 0) {
                builder.append("    ");
            }
            builder.append(String.format("0x%02X", data[i] & 0xFF));
            if (i + 1 < data.length) {
                builder.append(", ");
            }
            if ((i & 15) == 15 || i + 1 == data.length) {
                builder.append('\n');
            }
        }
        builder.append("};\n");
    }

    private static String emitMbaAddAlt(int count, String text, String textAlt) {
        return "(" + text + " + " + text + ")";
    }

    private static String emitMbaBitAnd(int count, String text, String textAlt) {
        return "(~(~" + text + " | ~" + text + "))";
    }

    private static String emitMbaAddNotProduct(int count, String text, String textAlt, String text2) {
        return "(" + text + " + ~(" + text + " * " + text + ") + 1ull)";
    }

    private static String emitOpcodeMaskFunction(String text, long value, int count) {
        return "static inline uint8_t " + text + "_op_mask(uint64_t seed, uint32_t off, uint32_t index, uint32_t width) {\n    uint64_t z = seed ^ ((uint64_t)off * 0x9E3779B185EBCA87ULL) ^ ((uint64_t)index * 0xC2B2AE3D27D4EB4FULL) ^ ((uint64_t)width * 0x165667B19E3779F9ULL);\n    z ^= z >> 33; z *= 0xFF51AFD7ED558CCDULL; z ^= z >> 29;\n    return (uint8_t)z;\n}\nstatic inline uint8_t " + text + "_op_add(uint64_t seed, uint32_t off, uint32_t index, uint32_t width) {\n    uint64_t z = seed + ((uint64_t)off * 0xD6E8FEB86659FD93ULL) + ((uint64_t)(index + 1u) * 0xA5A5A5A5A5A5A5A5ULL) + width;\n    z ^= z >> 32; z *= 0x94D049BB133111EBULL; z ^= z >> 31;\n    return (uint8_t)z;\n}\nstatic inline uint8_t " + text + "_op_salt(uint64_t seed, uint32_t off, uint32_t index, uint32_t width) {\n    uint64_t z = (seed << 7) ^ (seed >> 11) ^ ((uint64_t)off * 0xBF58476D1CE4E5B9ULL) ^ ((uint64_t)(index + width) * 0xD1342543DE82EF95ULL);\n    z ^= z >> 30; z *= 0xBF58476D1CE4E5B9ULL; z ^= z >> 27;\n    return (uint8_t)z;\n}\nstatic inline uint8_t " + text + "_op_opcode(const uint8_t *bc, const uint8_t *p) {\n    uint32_t off = (uint32_t)(p - bc);\n    uint64_t seed = 0x0000000000000001ULL;\n    uint32_t r = off & 63u;\n    uint64_t rot = r == 0u ? seed : ((seed << r) | (seed >> (64u - r)));\n    uint64_t z = seed ^ ((uint64_t)off * 0xA24BAED4963EE407ULL) ^ rot;\n    z ^= z >> 30; z *= 0xBF58476D1CE4E5B9ULL; z ^= z >> 27;\n    return (uint8_t)(*p ^ (uint8_t)z);\n}\nstatic inline uint8_t " + text + "_decode_byte(const uint8_t *bc, const uint8_t *p, uint32_t index, uint32_t width) {\n    uint32_t off = (uint32_t)(p - bc);\n    uint32_t rot = ((off + index * 3u + width * 5u) & 7u) + 1u;\n    uint8_t mask = " + text + "_op_mask(0x0000000000000001ULL, off, index, width);\n    uint8_t add = " + text + "_op_add(0x0000000000000001ULL, off, index, width);\n    uint8_t salt = " + text + "_op_salt(0x0000000000000001ULL, off, index, width);\n    uint8_t x = (uint8_t)((*p - add) ^ mask);\n    return (uint8_t)(x - salt);\n}\nstatic inline uint16_t " + text + "_decode_u16(const uint8_t *bc, const uint8_t *p) {\n    return ((uint16_t)" + text + "_decode_byte(bc, p, 0u, 2u) << 8) | (uint16_t)" + text + "_decode_byte(bc, p + 1, 1u, 2u);\n}\nstatic inline int32_t " + text + "_decode_sized(const uint8_t *bc, const uint8_t *p, uint8_t w) {\n    switch (w) {\n        case 0u: return (int32_t)(int8_t)" + text + "_decode_byte(bc, p, 0u, 1u);\n        case 1u: return (int32_t)(int16_t)" + text + "_decode_u16(bc, p);\n        default: return (int32_t)(((uint32_t)" + text + "_decode_byte(bc, p, 0u, 4u) << 24) | ((uint32_t)" + text + "_decode_byte(bc, p + 1, 1u, 4u) << 16) | ((uint32_t)" + text + "_decode_byte(bc, p + 2, 2u, 4u) << 8) | (uint32_t)" + text + "_decode_byte(bc, p + 3, 3u, 4u));\n    }\n}\nstatic inline int64_t " + text + "_decode_i64(const uint8_t *bc, const uint8_t *p) {\n    return (int64_t)(((uint64_t)" + text + "_decode_byte(bc, p, 0u, 8u) << 56) | ((uint64_t)" + text + "_decode_byte(bc, p + 1, 1u, 8u) << 48) | ((uint64_t)" + text + "_decode_byte(bc, p + 2, 2u, 8u) << 40) | ((uint64_t)" + text + "_decode_byte(bc, p + 3, 3u, 8u) << 32) | ((uint64_t)" + text + "_decode_byte(bc, p + 4, 4u, 8u) << 24) | ((uint64_t)" + text + "_decode_byte(bc, p + 5, 5u, 8u) << 16) | ((uint64_t)" + text + "_decode_byte(bc, p + 6, 6u, 8u) << 8) | (uint64_t)" + text + "_decode_byte(bc, p + 7, 7u, 8u));\n}\nstatic inline float " + text + "_decode_f32(const uint8_t *bc, const uint8_t *p) { uint32_t u = (uint32_t)" + text + "_decode_sized(bc, p, 2u); float f; memcpy(&f, &u, 4); return f; }\nstatic inline double " + text + "_decode_f64(const uint8_t *bc, const uint8_t *p) { uint64_t u = (uint64_t)" + text + "_decode_i64(bc, p); double d; memcpy(&d, &u, 8); return d; }\n#define " + text + "_ADV(w) do { pc += ((w) == 0u ? 1u : (w) == 1u ? 2u : (w) == 2u ? 4u : 8u); } while(0)\n\n";
    }

    private static String emitMbaBitAndAlt(int count, String text, String textAlt) {
        return "(~(~" + text + " | ~" + text + "))";
    }

    private static String emitGetFieldDispatchBody(boolean flag, String text) {
        return "{ uint16_t fid=" + text + "(bc, pc); pc+=2; if ((int)fid>=instance_field_count) return VM_STATE_EXCEPTION; vmp_static_field_ref *_fr=&instance_fields[fid]; char _t=_fr->desc[0]; if (sp<1) return VM_STATE_EXCEPTION; jobject _o=stack[--sp].l; if (_o==NULL) { throw_npe(env, \"field null\"); return VM_STATE_EXCEPTION; } if (sp>=stack_cap) return VM_STATE_EXCEPTION; switch(_t){case 'Z': stack[sp++].i=(*env)->GetBooleanField(env,_o,_fr->fid); break; case 'B': stack[sp++].i=(*env)->GetByteField(env,_o,_fr->fid); break; case 'C': stack[sp++].i=(*env)->GetCharField(env,_o,_fr->fid); break; case 'S': stack[sp++].i=(*env)->GetShortField(env,_o,_fr->fid); break; case 'I': stack[sp++].i=(*env)->GetIntField(env,_o,_fr->fid); break; case 'J': stack[sp++].j=(*env)->GetLongField(env,_o,_fr->fid); break; case 'F': stack[sp++].f=(*env)->GetFloatField(env,_o,_fr->fid); break; case 'D': stack[sp++].d=(*env)->GetDoubleField(env,_o,_fr->fid); break; case 'L': case '[': stack[sp++].l=(*env)->GetObjectField(env,_o,_fr->fid); break; default: return VM_STATE_EXCEPTION;} if ((*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; }";
    }

    private static void emitMbaBitAnd(StringBuilder builder, String text, long[] numbers) {
        builder.append("static __attribute__((used)) const uint64_t ").append(text).append("[] = {\n");
        for (int i = 0; i < numbers.length; i++) {
            if ((i & 1) == 0) {
                builder.append("    ");
            }
            builder.append(String.format("0x%016XULL", numbers[i]));
            if (i + 1 < numbers.length) {
                builder.append(", ");
            }
            if ((i & 1) == 1 || i + 1 == numbers.length) {
                builder.append('\n');
            }
        }
        builder.append("};\n");
    }

    private static String emitMbaSubZero(int count, String text) {
        return "(0u - " + text + ")";
    }

    private static String renderCiscCanonicalBody(int canonical, int variant, String prefix) {
        switch (canonical) {
            case 0:
                return "/* nop */ ;";
            case 1:
                return "if (sp >= stack_cap) return VM_STATE_EXCEPTION; stack[sp++].i = " + prefix + "_decode_sized(bc, pc, w0); " + prefix + "_ADV(w0);";
            case 2:
                return "if (sp >= stack_cap) return VM_STATE_EXCEPTION; stack[sp++].j = " + prefix + "_decode_i64(bc, pc); pc += 8;";
            case 3:
                return "if (sp >= stack_cap) return VM_STATE_EXCEPTION; stack[sp++].f = " + prefix + "_decode_f32(bc, pc); pc += 4;";
            case 4:
                return "if (sp >= stack_cap) return VM_STATE_EXCEPTION; stack[sp++].d = " + prefix + "_decode_f64(bc, pc); pc += 8;";
            case 5:
                return "if (sp >= stack_cap) return VM_STATE_EXCEPTION; stack[sp++].l = NULL;";
            case 6:
                return "{ uint8_t r = " + prefix + "_decode_byte(bc, pc, 0u, 1u); pc++; if ((int)r >= local_count || sp >= stack_cap) return VM_STATE_EXCEPTION; stack[sp++] = locals[r]; }";
            case 7:
                return "{ uint8_t r = " + prefix + "_decode_byte(bc, pc, 0u, 1u); pc++; if ((int)r >= local_count || sp <= 0) return VM_STATE_EXCEPTION; locals[r] = stack[--sp]; }";
            case 8:
                return "{ uint8_t n = " + prefix + "_decode_byte(bc, pc, 0u, 1u); pc++; if (sp < (int)n) return VM_STATE_EXCEPTION; sp -= (int)n; }";
            case 9:
                return "{ uint32_t nb = (w0 == 0u ? 0u : (w0 == 1u ? 2u : (w0 == 2u ? 4u : 8u))); for (uint32_t _i = 0; _i < nb; _i++) { vf ^= (uint32_t)" + prefix + "_decode_byte(bc, pc + _i, _i, nb); } pc += nb; }";
            case 10:
                return "{ uint8_t n = " + prefix + "_decode_byte(bc, pc, 0u, 1u); pc++; if (n == 0u || sp < (int)n || sp + (int)n > stack_cap) return VM_STATE_EXCEPTION; for (int _d = 0; _d < (int)n; _d++) stack[sp + _d] = stack[sp - (int)n + _d]; sp += (int)n; }";
            case 11:
                return "{ uint8_t n = " + prefix + "_decode_byte(bc, pc, 0u, 1u); pc++; if (sp < 2 || (int)n >= sp) return VM_STATE_EXCEPTION; StackValue _t = stack[sp - 1]; stack[sp - 1] = stack[sp - 1 - (int)n]; stack[sp - 1 - (int)n] = _t; }";
            case 12:
                return "{ uint32_t k=(uint32_t)" + prefix + "_decode_sized(bc, pc, w0); " + prefix + "_ADV(w0); uint32_t r=(k ^ vf ^ (uint32_t)aide_svmb_noise ^ (aide_svmb_tick * 0x45D9F3Bu)); vf ^= (r << ((r & 7u) + 1u)) | (r >> (31u - (r & 7u))); aide_svmb_noise ^= ((uint64_t)r << ((k >> 29u) & 7u)) + 0xD6E8FEB86659FD93ULL; aide_svmb_noise = (aide_svmb_noise << 11) | (aide_svmb_noise >> 53); }";
            case 16:
                switch (variant & 3) {
                    case 0:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i; stack[sp-1].i = (jint)((a ^ b) + 2 * (a & b)); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    case 1:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i; stack[sp-1].i = (jint)(a + b); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    case 2:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i; stack[sp-1].i = (jint)((a | b) + (a & b)); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    default:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i; stack[sp-1].i = (jint)(a + b - (a & 0) + (b & 0)); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                }
            case 17:
                switch (variant & 3) {
                    case 0:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i; stack[sp-1].i = (jint)(a + ~b + 1u); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    case 1:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i; stack[sp-1].i = (jint)((a ^ b) - ((~a & b) << 1)); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    case 2:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i; stack[sp-1].i = (jint)(a - b); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    default:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i; stack[sp-1].i = (jint)((a ^ 0xFFFFFFFFu) + b + 1u + a + 1u); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                }
            case 18:
                switch (variant & 3) {
                    case 0:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i; stack[sp-1].i = (jint)((a * b)); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    case 1:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i; stack[sp-1].i = (jint)(((a & 0xFFFFu) * b + ((a >> 16) * b << 16))); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    case 2:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i; stack[sp-1].i = (jint)((b * a)); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    default:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i; stack[sp-1].i = (jint)(((a + (a & 0)) * b)); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                }
            case 19:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; if (stack[sp].i == 0) { vm_throw_arith(env, \"/ by zero\"); return VM_STATE_EXCEPTION; } stack[sp-1].i = stack[sp-1].i / stack[sp].i; vf=" + prefix + "_vf_i32(stack[sp-1].i, vf);";
            case 20:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; if (stack[sp].i == 0) { vm_throw_arith(env, \"/ by zero\"); return VM_STATE_EXCEPTION; } stack[sp-1].i = stack[sp-1].i % stack[sp].i; vf=" + prefix + "_vf_i32(stack[sp-1].i, vf);";
            case 21:
                switch (variant & 3) {
                    case 0:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i; stack[sp-1].i = (jint)(a & b); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    case 1:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i; stack[sp-1].i = (jint)(~(~a | ~b)); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    case 2:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i; stack[sp-1].i = (jint)((a | b) ^ (a ^ b)); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    default:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i; stack[sp-1].i = (jint)(a - (a & ~b)); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                }
            case 22:
                switch (variant & 3) {
                    case 0:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i; stack[sp-1].i = (jint)(a | b); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    case 1:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i; stack[sp-1].i = (jint)(~(~a & ~b)); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    case 2:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i; stack[sp-1].i = (jint)((a ^ b) | (a & b)); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    default:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i; stack[sp-1].i = (jint)((a + b) - (a & b)); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                }
            case 23:
                switch (variant & 3) {
                    case 0:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i; stack[sp-1].i = (jint)(a ^ b); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    case 1:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i; stack[sp-1].i = (jint)((a | b) - (a & b)); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    case 2:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i; stack[sp-1].i = (jint)(~(a & b) & (a | b)); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    default:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i; stack[sp-1].i = (jint)((a - b + ((a & b) << 1)) ^ (a | ~b)); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                }
            case 24:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].i = stack[sp-1].i << (stack[sp].i & 0x1F); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf);";
            case 25:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].i = stack[sp-1].i >> (stack[sp].i & 0x1F); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf);";
            case 26:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].i = (jint)((uint32_t)stack[sp-1].i >> (stack[sp].i & 0x1F)); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf);";
            case 27:
                switch (variant & 3) {
                    case 0:
                        return "if (sp < 1) return VM_STATE_EXCEPTION; { uint32_t a=(uint32_t)stack[sp-1].i; stack[sp-1].i = (jint)(~a + 1u); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    case 1:
                        return "if (sp < 1) return VM_STATE_EXCEPTION; { uint32_t a=(uint32_t)stack[sp-1].i; stack[sp-1].i = (jint)(0u - a); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    case 2:
                        return "if (sp < 1) return VM_STATE_EXCEPTION; { uint32_t a=(uint32_t)stack[sp-1].i; stack[sp-1].i = (jint)((a ^ 0xFFFFFFFFu) + 1u); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    default:
                        return "if (sp < 1) return VM_STATE_EXCEPTION; { uint32_t a=(uint32_t)stack[sp-1].i; stack[sp-1].i = (jint)(~(a - 1u)); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                }
            case 28:
                switch (variant & 3) {
                    case 0:
                        return "if (sp < 3) return VM_STATE_EXCEPTION; sp -= 2; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i, c=(uint32_t)stack[sp+1].i; stack[sp-1].i = (jint)((a + b * c)); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    case 1:
                        return "if (sp < 3) return VM_STATE_EXCEPTION; sp -= 2; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i, c=(uint32_t)stack[sp+1].i; stack[sp-1].i = (jint)(((a ^ (b * c)) + 2 * (a & (b * c)))); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    case 2:
                        return "if (sp < 3) return VM_STATE_EXCEPTION; sp -= 2; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i, c=(uint32_t)stack[sp+1].i; stack[sp-1].i = (jint)(((a + b * c + a) - a)); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    default:
                        return "if (sp < 3) return VM_STATE_EXCEPTION; sp -= 2; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i, c=(uint32_t)stack[sp+1].i; stack[sp-1].i = (jint)(((a - ~(b * c)) - 1u)); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                }
            case 29:
                switch (variant & 3) {
                    case 0:
                        return "if (sp < 3) return VM_STATE_EXCEPTION; sp -= 2; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i, c=(uint32_t)stack[sp+1].i; stack[sp-1].i = (jint)((a - b * c)); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    case 1:
                        return "if (sp < 3) return VM_STATE_EXCEPTION; sp -= 2; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i, c=(uint32_t)stack[sp+1].i; stack[sp-1].i = (jint)(((a ^ (b * c)) - ((~a & (b * c)) << 1))); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    case 2:
                        return "if (sp < 3) return VM_STATE_EXCEPTION; sp -= 2; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i, c=(uint32_t)stack[sp+1].i; stack[sp-1].i = (jint)(((a - b * c + a) - a)); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                    default:
                        return "if (sp < 3) return VM_STATE_EXCEPTION; sp -= 2; { uint32_t a=(uint32_t)stack[sp-1].i, b=(uint32_t)stack[sp].i, c=(uint32_t)stack[sp+1].i; stack[sp-1].i = (jint)(((a + ~(b * c)) + 1u)); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
                }
            case 30:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; if (" + prefix + "_vf_z(vf)) stack[sp-2].i = stack[sp-1].i; /* else no-op, value already consumed */";
            case 31:
                return "{ uint8_t r = " + prefix + "_decode_byte(bc, pc, 0u, 1u); pc++; int16_t inc = (int16_t)" + prefix + "_decode_u16(bc, pc); pc += 2; if ((int)r >= local_count) return VM_STATE_EXCEPTION; locals[r].i += (jint)inc; vf=" + prefix + "_vf_i32(locals[r].i, vf); }";
            case 32:
                switch (variant & 3) {
                    case 0:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)((a ^ b) + ((a & b) << 1)); vf=" + prefix + "_vf_i32((jint)((a+b) ^ ((a+b)>>32)), vf); }";
                    case 1:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)(a + b); vf=" + prefix + "_vf_i32((jint)((a+b) ^ ((a+b)>>32)), vf); }";
                    case 2:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)((a | b) + (a & b)); vf=" + prefix + "_vf_i32((jint)((a+b) ^ ((a+b)>>32)), vf); }";
                    default:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)((a + b - (a & 0ull)) + (b & 0ull)); vf=" + prefix + "_vf_i32((jint)((a+b) ^ ((a+b)>>32)), vf); }";
                }
            case 33:
                switch (variant & 3) {
                    case 0:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)(a + ~b + 1ull); vf=" + prefix + "_vf_i32((jint)((a-b) ^ ((a-b)>>32)), vf); }";
                    case 1:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)((a ^ b) - ((~a & b) << 1)); vf=" + prefix + "_vf_i32((jint)((a-b) ^ ((a-b)>>32)), vf); }";
                    case 2:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)(a - b); vf=" + prefix + "_vf_i32((jint)((a-b) ^ ((a-b)>>32)), vf); }";
                    default:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)((a ^ 0xFFFFFFFFFFFFFFFFull) + b + 1ull + a + 1ull); vf=" + prefix + "_vf_i32((jint)((a-b) ^ ((a-b)>>32)), vf); }";
                }
            case 34:
                switch (variant & 3) {
                    case 0:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)((a * b)); vf=" + prefix + "_vf_i32((jint)((a*b) ^ ((a*b)>>32)), vf); }";
                    case 1:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)(((a & 0xFFFFFFFFull) * b + ((a >> 32) * b << 32))); vf=" + prefix + "_vf_i32((jint)((a*b) ^ ((a*b)>>32)), vf); }";
                    case 2:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)((b * a)); vf=" + prefix + "_vf_i32((jint)((a*b) ^ ((a*b)>>32)), vf); }";
                    default:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)(((a + (a & 0ull)) * b)); vf=" + prefix + "_vf_i32((jint)((a*b) ^ ((a*b)>>32)), vf); }";
                }
            case 35:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; if (stack[sp].j == 0) { vm_throw_arith(env, \"/ by zero\"); return VM_STATE_EXCEPTION; } stack[sp-1].j = stack[sp-1].j / stack[sp].j; vf=" + prefix + "_vf_i32((jint)(stack[sp-1].j ^ (stack[sp-1].j>>32)), vf);";
            case 36:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; if (stack[sp].j == 0) { vm_throw_arith(env, \"/ by zero\"); return VM_STATE_EXCEPTION; } stack[sp-1].j = stack[sp-1].j % stack[sp].j;";
            case 37:
                switch (variant & 3) {
                    case 0:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)(a & b); }";
                    case 1:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)(~(~a | ~b)); }";
                    case 2:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)((a | b) ^ (a ^ b)); }";
                    default:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)(b & a); }";
                }
            case 38:
                switch (variant & 3) {
                    case 0:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)(a | b); }";
                    case 1:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)(~(~a & ~b)); }";
                    case 2:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)((a ^ b) | (a & b)); }";
                    default:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)(b | a); }";
                }
            case 39:
                switch (variant & 3) {
                    case 0:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)(a ^ b); }";
                    case 1:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)((a | b) - (a & b)); }";
                    case 2:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)(~(a & b) & (a | b)); }";
                    default:
                        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j; stack[sp-1].j = (jlong)(b ^ a); }";
                }
            case 40:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].j = stack[sp-1].j << (stack[sp].i & 0x3F);";
            case 41:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].j = stack[sp-1].j >> (stack[sp].i & 0x3F);";
            case 42:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].j = (jlong)((uint64_t)stack[sp-1].j >> (stack[sp].i & 0x3F));";
            case 43:
                switch (variant & 3) {
                    case 0:
                        return "if (sp < 1) return VM_STATE_EXCEPTION; { uint64_t a=(uint64_t)stack[sp-1].j; stack[sp-1].j = (jlong)(~a + 1ull); }";
                    case 1:
                        return "if (sp < 1) return VM_STATE_EXCEPTION; { uint64_t a=(uint64_t)stack[sp-1].j; stack[sp-1].j = (jlong)(0ull - a); }";
                    case 2:
                        return "if (sp < 1) return VM_STATE_EXCEPTION; { uint64_t a=(uint64_t)stack[sp-1].j; stack[sp-1].j = (jlong)((a ^ 0xFFFFFFFFFFFFFFFFull) + 1ull); }";
                    default:
                        return "if (sp < 1) return VM_STATE_EXCEPTION; { uint64_t a=(uint64_t)stack[sp-1].j; stack[sp-1].j = (jlong)(~(a - 1ull)); }";
                }
            case 44:
                switch (variant & 3) {
                    case 0:
                        return "if (sp < 3) return VM_STATE_EXCEPTION; sp -= 2; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j, c=(uint64_t)stack[sp+1].j; stack[sp-1].j = (jlong)((a + b * c)); }";
                    case 1:
                        return "if (sp < 3) return VM_STATE_EXCEPTION; sp -= 2; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j, c=(uint64_t)stack[sp+1].j; stack[sp-1].j = (jlong)(((a ^ (b * c)) + ((a & (b * c)) << 1))); }";
                    case 2:
                        return "if (sp < 3) return VM_STATE_EXCEPTION; sp -= 2; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j, c=(uint64_t)stack[sp+1].j; stack[sp-1].j = (jlong)((b * c + a)); }";
                    default:
                        return "if (sp < 3) return VM_STATE_EXCEPTION; sp -= 2; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j, c=(uint64_t)stack[sp+1].j; stack[sp-1].j = (jlong)((b * c + a)); }";
                }
            case 45:
                switch (variant & 3) {
                    case 0:
                        return "if (sp < 3) return VM_STATE_EXCEPTION; sp -= 2; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j, c=(uint64_t)stack[sp+1].j; stack[sp-1].j = (jlong)((a - b * c)); }";
                    case 1:
                        return "if (sp < 3) return VM_STATE_EXCEPTION; sp -= 2; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j, c=(uint64_t)stack[sp+1].j; stack[sp-1].j = (jlong)((a + ~(b * c) + 1ull)); }";
                    case 2:
                        return "if (sp < 3) return VM_STATE_EXCEPTION; sp -= 2; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j, c=(uint64_t)stack[sp+1].j; stack[sp-1].j = (jlong)(((a ^ (b * c)) - ((~a & (b * c)) << 1))); }";
                    default:
                        return "if (sp < 3) return VM_STATE_EXCEPTION; sp -= 2; { uint64_t a=(uint64_t)stack[sp-1].j, b=(uint64_t)stack[sp].j, c=(uint64_t)stack[sp+1].j; stack[sp-1].j = (jlong)(((a ^ (b * c)) - ((~a & (b * c)) << 1))); }";
                }
            case 46:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; if (" + prefix + "_vf_z(vf)) stack[sp-2].j = stack[sp-1].j;";
            case 48:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].f = stack[sp-1].f + stack[sp].f;";
            case 49:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].f = stack[sp-1].f - stack[sp].f;";
            case 50:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].f = stack[sp-1].f * stack[sp].f;";
            case 51:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].f = stack[sp-1].f / stack[sp].f;";
            case 52:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].f = (jfloat)fmod(stack[sp-1].f, stack[sp].f);";
            case 53:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].f = -stack[sp-1].f;";
            case 56:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].d = stack[sp-1].d + stack[sp].d;";
            case 57:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].d = stack[sp-1].d - stack[sp].d;";
            case 58:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].d = stack[sp-1].d * stack[sp].d;";
            case 59:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].d = stack[sp-1].d / stack[sp].d;";
            case 60:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].d = fmod(stack[sp-1].d, stack[sp].d);";
            case 61:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].d = -stack[sp-1].d;";
            case 64:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { jlong x=stack[sp-1].j,y=stack[sp].j; stack[sp-1].i = x>y?1:(x==y?0:-1); vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
            case 65:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { jfloat x=stack[sp-1].f,y=stack[sp].f; if (x>y) stack[sp-1].i=1; else if (x==y) stack[sp-1].i=0; else if (x<y) stack[sp-1].i=-1; else stack[sp-1].i=-1; vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
            case 66:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { jfloat x=stack[sp-1].f,y=stack[sp].f; if (x>y) stack[sp-1].i=1; else if (x==y) stack[sp-1].i=0; else if (x<y) stack[sp-1].i=-1; else stack[sp-1].i=1; vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
            case 67:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { jdouble x=stack[sp-1].d,y=stack[sp].d; if (x>y) stack[sp-1].i=1; else if (x==y) stack[sp-1].i=0; else if (x<y) stack[sp-1].i=-1; else stack[sp-1].i=-1; vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
            case 68:
                return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { jdouble x=stack[sp-1].d,y=stack[sp].d; if (x>y) stack[sp-1].i=1; else if (x==y) stack[sp-1].i=0; else if (x<y) stack[sp-1].i=-1; else stack[sp-1].i=1; vf=" + prefix + "_vf_i32(stack[sp-1].i, vf); }";
            case 80:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].j = (jlong)stack[sp-1].i;";
            case 81:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].f = (jfloat)stack[sp-1].i;";
            case 82:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].d = (jdouble)stack[sp-1].i;";
            case 83:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].i = (jint)stack[sp-1].j;";
            case 84:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].f = (jfloat)stack[sp-1].j;";
            case 85:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].d = (jdouble)stack[sp-1].j;";
            case 86:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].i = (jint)stack[sp-1].f;";
            case 87:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].j = (jlong)stack[sp-1].f;";
            case 88:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].d = (jdouble)stack[sp-1].f;";
            case 89:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].i = (jint)stack[sp-1].d;";
            case 90:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].j = (jlong)stack[sp-1].d;";
            case 91:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].f = (jfloat)stack[sp-1].d;";
            case 92:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].i = (jint)(jbyte)stack[sp-1].i;";
            case 93:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].i = (jint)(jchar)stack[sp-1].i;";
            case 94:
                return "if (sp < 1) return VM_STATE_EXCEPTION; stack[sp-1].i = (jint)(jshort)stack[sp-1].i;";
            case 96:
                return "{ uint16_t t=" + prefix + "_decode_u16(bc, pc); pc=bc+t; }";
            case 97:
                return "if (sp < 1) return VM_STATE_EXCEPTION; { jint v=stack[--sp].i; vf=" + prefix + "_vf_i32(v, vf); uint16_t t=" + prefix + "_decode_u16(bc, pc); pc+=2; if (" + prefix + "_vf_z(vf)) pc=bc+t; }";
            case 98:
                return "if (sp < 1) return VM_STATE_EXCEPTION; { jint v=stack[--sp].i; vf=" + prefix + "_vf_i32(v, vf); uint16_t t=" + prefix + "_decode_u16(bc, pc); pc+=2; if (!" + prefix + "_vf_z(vf)) pc=bc+t; }";
            case 99:
                return "if (sp < 1) return VM_STATE_EXCEPTION; { jint v=stack[--sp].i; vf=" + prefix + "_vf_i32(v, vf); uint16_t t=" + prefix + "_decode_u16(bc, pc); pc+=2; if (" + prefix + "_vf_s(vf)) pc=bc+t; }";
            case 100:
                return "if (sp < 1) return VM_STATE_EXCEPTION; { jint v=stack[--sp].i; vf=" + prefix + "_vf_i32(v, vf); uint16_t t=" + prefix + "_decode_u16(bc, pc); pc+=2; if (!" + prefix + "_vf_s(vf)) pc=bc+t; }";
            case 101:
                return "if (sp < 1) return VM_STATE_EXCEPTION; { jint v=stack[--sp].i; vf=" + prefix + "_vf_i32(v, vf); uint16_t t=" + prefix + "_decode_u16(bc, pc); pc+=2; if (!" + prefix + "_vf_z(vf) && !" + prefix + "_vf_s(vf)) pc=bc+t; }";
            case 102:
                return "if (sp < 1) return VM_STATE_EXCEPTION; { jint v=stack[--sp].i; vf=" + prefix + "_vf_i32(v, vf); uint16_t t=" + prefix + "_decode_u16(bc, pc); pc+=2; if (" + prefix + "_vf_z(vf) || " + prefix + "_vf_s(vf)) pc=bc+t; }";
            case 103:
                return "if (sp < 2) return VM_STATE_EXCEPTION; { jint b=stack[--sp].i,a=stack[--sp].i; vf=" + prefix + "_vf_cmp_i32(a,b,vf); uint16_t t=" + prefix + "_decode_u16(bc, pc); pc+=2; if (" + prefix + "_vf_z(vf)) pc=bc+t; }";
            case 104:
                return "if (sp < 2) return VM_STATE_EXCEPTION; { jint b=stack[--sp].i,a=stack[--sp].i; vf=" + prefix + "_vf_cmp_i32(a,b,vf); uint16_t t=" + prefix + "_decode_u16(bc, pc); pc+=2; if (!" + prefix + "_vf_z(vf)) pc=bc+t; }";
            case 105:
                return "if (sp < 2) return VM_STATE_EXCEPTION; { jint b=stack[--sp].i,a=stack[--sp].i; vf=" + prefix + "_vf_cmp_i32(a,b,vf); uint16_t t=" + prefix + "_decode_u16(bc, pc); pc+=2; if (" + prefix + "_vf_s(vf)) pc=bc+t; }";
            case 106:
                return "if (sp < 2) return VM_STATE_EXCEPTION; { jint b=stack[--sp].i,a=stack[--sp].i; vf=" + prefix + "_vf_cmp_i32(a,b,vf); uint16_t t=" + prefix + "_decode_u16(bc, pc); pc+=2; if (!" + prefix + "_vf_s(vf)) pc=bc+t; }";
            case 107:
                return "if (sp < 2) return VM_STATE_EXCEPTION; { jint b=stack[--sp].i,a=stack[--sp].i; vf=" + prefix + "_vf_cmp_i32(a,b,vf); uint16_t t=" + prefix + "_decode_u16(bc, pc); pc+=2; if (!" + prefix + "_vf_z(vf) && !" + prefix + "_vf_s(vf)) pc=bc+t; }";
            case 108:
                return "if (sp < 2) return VM_STATE_EXCEPTION; { jint b=stack[--sp].i,a=stack[--sp].i; vf=" + prefix + "_vf_cmp_i32(a,b,vf); uint16_t t=" + prefix + "_decode_u16(bc, pc); pc+=2; if (" + prefix + "_vf_z(vf) || " + prefix + "_vf_s(vf)) pc=bc+t; }";
            case 109:
                return "if (sp < 2) return VM_STATE_EXCEPTION; { jobject b=stack[--sp].l,a=stack[--sp].l; uint16_t t=" + prefix + "_decode_u16(bc, pc); pc+=2; if ((*env)->IsSameObject(env,a,b)) pc=bc+t; }";
            case 110:
                return "if (sp < 2) return VM_STATE_EXCEPTION; { jobject b=stack[--sp].l,a=stack[--sp].l; uint16_t t=" + prefix + "_decode_u16(bc, pc); pc+=2; if (!(*env)->IsSameObject(env,a,b)) pc=bc+t; }";
            case 111:
                return "if (sp < 1) return VM_STATE_EXCEPTION; { jobject v=stack[--sp].l; uint16_t t=" + prefix + "_decode_u16(bc, pc); pc+=2; if (v==NULL) pc=bc+t; }";
            case 112:
                return "if (sp < 1) return VM_STATE_EXCEPTION; { jobject v=stack[--sp].l; uint16_t t=" + prefix + "_decode_u16(bc, pc); pc+=2; if (v!=NULL) pc=bc+t; }";
            case 113:
                return "{ uint8_t r = " + prefix + "_decode_byte(bc, pc, 0u, 1u); pc++; uint16_t t=" + prefix + "_decode_u16(bc, pc); pc+=2; if ((int)r >= local_count) return VM_STATE_EXCEPTION; vf=" + prefix + "_vf_i32(locals[r].i, vf); if (" + prefix + "_vf_z(vf)) pc=bc+t; }";
            case 114:
                return "{ uint8_t r = " + prefix + "_decode_byte(bc, pc, 0u, 1u); pc++; uint16_t t=" + prefix + "_decode_u16(bc, pc); pc+=2; if ((int)r >= local_count) return VM_STATE_EXCEPTION; locals[r].i--; vf=" + prefix + "_vf_i32(locals[r].i, vf); if (!" + prefix + "_vf_z(vf)) pc=bc+t; }";
            case 115:
                return "if (sp < 1) return VM_STATE_EXCEPTION; { jint key=stack[--sp].i; uint16_t tableId=" + prefix + "_decode_u16(bc, pc); pc+=2; const uint8_t *tp=bc+tableId; uint16_t deflt=vm_read_u16(tp); tp+=2; int32_t low=vm_read_i32(tp); tp+=4; int32_t high=vm_read_i32(tp); tp+=4; if (key<low||key>high) pc=bc+deflt; else pc=bc+vm_read_u16(tp+(key-low)*2); }";
            case 116:
                return "if (sp < 1) return VM_STATE_EXCEPTION; { jint key=stack[--sp].i; uint16_t tableId=" + prefix + "_decode_u16(bc, pc); pc+=2; const uint8_t *tp=bc+tableId; uint16_t deflt=vm_read_u16(tp); tp+=2; uint16_t count=vm_read_u16(tp); tp+=2; uint16_t target=deflt; for (uint16_t i=0;i<count;i++) { int32_t k=vm_read_i32(tp); tp+=4; uint16_t t=vm_read_u16(tp); tp+=2; if (k==key) { target=t; break; } } pc=bc+target; }";
            case 122:
                return "{ uint16_t fid=" + prefix + "_decode_u16(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp>=stack_cap) return VM_STATE_EXCEPTION; vmp_static_field_ref *_fr=&static_fields[fid]; switch(_fr->desc[0]){case 'Z': stack[sp++].i=(jint)(*env)->GetStaticBooleanField(env,_fr->cls,_fr->fid); break; case 'B': stack[sp++].i=(jint)(*env)->GetStaticByteField(env,_fr->cls,_fr->fid); break; case 'C': stack[sp++].i=(jint)(*env)->GetStaticCharField(env,_fr->cls,_fr->fid); break; case 'S': stack[sp++].i=(jint)(*env)->GetStaticShortField(env,_fr->cls,_fr->fid); break; default: stack[sp++].i=(*env)->GetStaticIntField(env,_fr->cls,_fr->fid); break;} if ((*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; }";
            case 123:
                return "{ uint16_t fid=" + prefix + "_decode_u16(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp<1) return VM_STATE_EXCEPTION; vmp_static_field_ref *_fr=&static_fields[fid]; jint _v=stack[--sp].i; switch(_fr->desc[0]){case 'Z': (*env)->SetStaticBooleanField(env,_fr->cls,_fr->fid,(_v != 0 ? JNI_TRUE : JNI_FALSE)); break; case 'B': (*env)->SetStaticByteField(env,_fr->cls,_fr->fid,(jbyte)_v); break; case 'C': (*env)->SetStaticCharField(env,_fr->cls,_fr->fid,(jchar)_v); break; case 'S': (*env)->SetStaticShortField(env,_fr->cls,_fr->fid,(jshort)_v); break; default: (*env)->SetStaticIntField(env,_fr->cls,_fr->fid,_v); break;} if ((*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; }";
            case 128:
                return "{ uint16_t bid=" + prefix + "_decode_u16(bc, pc); pc+=2; if ((int)bid>=bridge_count) return VM_STATE_EXCEPTION; bridges[bid](env,thiz,locals,stack,&sp,local_count,stack_cap,&vm_state); if (vm_state!=VM_STATE_OK) return vm_state; }";
            case 129:
                return "{ uint16_t fid=" + prefix + "_decode_u16(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp>=stack_cap) return VM_STATE_EXCEPTION; stack[sp++].j=(*env)->GetStaticLongField(env,static_fields[fid].cls,static_fields[fid].fid); if ((*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; }";
            case 130:
                return "{ uint16_t fid=" + prefix + "_decode_u16(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp<1) return VM_STATE_EXCEPTION; (*env)->SetStaticLongField(env,static_fields[fid].cls,static_fields[fid].fid,stack[--sp].j); if ((*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; }";
            case 131:
                return "{ uint16_t fid=" + prefix + "_decode_u16(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp>=stack_cap) return VM_STATE_EXCEPTION; stack[sp++].f=(*env)->GetStaticFloatField(env,static_fields[fid].cls,static_fields[fid].fid); if ((*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; }";
            case 132:
                return "{ uint16_t fid=" + prefix + "_decode_u16(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp<1) return VM_STATE_EXCEPTION; (*env)->SetStaticFloatField(env,static_fields[fid].cls,static_fields[fid].fid,stack[--sp].f); if ((*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; }";
            case 133:
                return "{ uint16_t fid=" + prefix + "_decode_u16(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp>=stack_cap) return VM_STATE_EXCEPTION; stack[sp++].d=(*env)->GetStaticDoubleField(env,static_fields[fid].cls,static_fields[fid].fid); if ((*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; }";
            case 134:
                return "{ uint16_t fid=" + prefix + "_decode_u16(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp<1) return VM_STATE_EXCEPTION; (*env)->SetStaticDoubleField(env,static_fields[fid].cls,static_fields[fid].fid,stack[--sp].d); if ((*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; }";
            case 135:
                return "{ uint16_t fid=" + prefix + "_decode_u16(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp>=stack_cap) return VM_STATE_EXCEPTION; stack[sp++].l=(*env)->GetStaticObjectField(env,static_fields[fid].cls,static_fields[fid].fid); if ((*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; }";
            case 136:
                return "{ uint16_t fid=" + prefix + "_decode_u16(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp<1) return VM_STATE_EXCEPTION; (*env)->SetStaticObjectField(env,static_fields[fid].cls,static_fields[fid].fid,stack[--sp].l); if ((*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; }";
            case 137:
                return "{ uint16_t fid=" + prefix + "_decode_u16(bc, pc); pc+=2; if ((int)fid>=instance_field_count) return VM_STATE_EXCEPTION; vmp_static_field_ref *_fr=&instance_fields[fid]; char _t=_fr->desc[0]; if (sp<1) return VM_STATE_EXCEPTION; jobject _o=stack[--sp].l; if (_o==NULL) { throw_npe(env, \"field null\"); return VM_STATE_EXCEPTION; } if (sp>=stack_cap) return VM_STATE_EXCEPTION; switch(_t){case 'Z': stack[sp++].i=(*env)->GetBooleanField(env,_o,_fr->fid); break; case 'B': stack[sp++].i=(*env)->GetByteField(env,_o,_fr->fid); break; case 'C': stack[sp++].i=(*env)->GetCharField(env,_o,_fr->fid); break; case 'S': stack[sp++].i=(*env)->GetShortField(env,_o,_fr->fid); break; case 'I': stack[sp++].i=(*env)->GetIntField(env,_o,_fr->fid); break; case 'J': stack[sp++].j=(*env)->GetLongField(env,_o,_fr->fid); break; case 'F': stack[sp++].f=(*env)->GetFloatField(env,_o,_fr->fid); break; case 'D': stack[sp++].d=(*env)->GetDoubleField(env,_o,_fr->fid); break; case 'L': case '[': stack[sp++].l=(*env)->GetObjectField(env,_o,_fr->fid); break; default: return VM_STATE_EXCEPTION;} if ((*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; }";
            case 138:
                return "{ uint16_t fid=" + prefix + "_decode_u16(bc, pc); pc+=2; if ((int)fid>=instance_field_count) return VM_STATE_EXCEPTION; vmp_static_field_ref *_fr=&instance_fields[fid]; char _t=_fr->desc[0]; if (sp<2) return VM_STATE_EXCEPTION; StackValue _v=stack[--sp]; jobject _o=stack[--sp].l; if (_o==NULL) { throw_npe(env, \"field null\"); return VM_STATE_EXCEPTION; } switch(_t){case 'Z': (*env)->SetBooleanField(env,_o,_fr->fid,(_v.i != 0 ? JNI_TRUE : JNI_FALSE)); break; case 'B': (*env)->SetByteField(env,_o,_fr->fid,(jbyte)_v.i); break; case 'C': (*env)->SetCharField(env,_o,_fr->fid,(jchar)_v.i); break; case 'S': (*env)->SetShortField(env,_o,_fr->fid,(jshort)_v.i); break; case 'I': (*env)->SetIntField(env,_o,_fr->fid,_v.i); break; case 'J': (*env)->SetLongField(env,_o,_fr->fid,_v.j); break; case 'F': (*env)->SetFloatField(env,_o,_fr->fid,_v.f); break; case 'D': (*env)->SetDoubleField(env,_o,_fr->fid,_v.d); break; case 'L': case '[': (*env)->SetObjectField(env,_o,_fr->fid,_v.l); break; default: return VM_STATE_EXCEPTION;} if ((*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; }";
            case 139:
                return "{ uint16_t mid=" + prefix + "_decode_u16(bc, pc); pc+=2; if (vm_call_method(env, thiz, method_refs, method_ref_count, mid, stack, &sp, stack_cap) != VM_STATE_OK) return VM_STATE_EXCEPTION; }";
            case 140:
                return "{ uint16_t mid=" + prefix + "_decode_u16(bc, pc); pc+=2; if (vm_call_method(env, thiz, method_refs, method_ref_count, mid, stack, &sp, stack_cap) != VM_STATE_OK) return VM_STATE_EXCEPTION; }";
            case 141:
                return "{ uint16_t mid=" + prefix + "_decode_u16(bc, pc); pc+=2; if (vm_call_method(env, thiz, method_refs, method_ref_count, mid, stack, &sp, stack_cap) != VM_STATE_OK) return VM_STATE_EXCEPTION; }";
            case 142:
                return "{ uint32_t _site=(uint32_t)(op_pc-bc); uint8_t _sl=" + prefix + "_decode_byte(bc, pc, 0u, 1u); pc++; uint8_t _sk=" + prefix + "_decode_byte(bc, pc, 0u, 1u); pc++; if (_sl>240 || sp>=stack_cap) return VM_STATE_EXCEPTION; char _sv[241]; for (uint8_t _si=0; _si<_sl; _si++){uint8_t _eb=*pc++; uint8_t _mask=aide_svmb_lit_mask(_sk,(uint32_t)_si,(uint32_t)method_variant_id,_site,(uint32_t)_sl); _sv[_si]=(char)aide_vm_lit_xor8(_eb,_mask,_site^((uint32_t)_sl<<8)^(uint32_t)_si);} _sv[_sl]=0; jstring _js=(*env)->NewStringUTF(env,_sv); memset(_sv,0,sizeof(_sv)); if (_js==NULL || (*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; stack[sp++].l=(jobject)_js; }";
            case 144:
                return "return VM_STATE_OK;";
            case 145:
                return "if (sp < 1) return VM_STATE_EXCEPTION; out_ret->i = stack[--sp].i; return VM_STATE_OK;";
            case 146:
                return "if (sp < 1) return VM_STATE_EXCEPTION; out_ret->j = stack[--sp].j; return VM_STATE_OK;";
            case 147:
                return "if (sp < 1) return VM_STATE_EXCEPTION; out_ret->f = stack[--sp].f; return VM_STATE_OK;";
            case 148:
                return "if (sp < 1) return VM_STATE_EXCEPTION; out_ret->d = stack[--sp].d; return VM_STATE_OK;";
            case 149:
                return "if (sp < 1) return VM_STATE_EXCEPTION; out_ret->l = stack[--sp].l; return VM_STATE_OK;";
            default:
                throw new IllegalStateException("unknown StackVM-B opcode 0x" + Integer.toHexString(canonical));
        }
    }

    private static List<VmPolymorphicDispatcher.DispatcherHandlerEntry> buildDispatcherHandlers(OpcodePermutationTable opcodePermutationTable, boolean flag, String text) {
        long seed = opcodePermutationTable.getPrimarySeed();
        long seedAlt = opcodePermutationTable.getSecondarySeed();
        long s = seed ^ seedAlt;
        boolean[] used = new boolean[256];
        java.util.ArrayList<VmPolymorphicDispatcher.DispatcherHandlerEntry> list = new java.util.ArrayList<>();
        for (int canonical : opcodePermutationTable.getCanonicalOpcodes()) {
            int variant = (int) (finalizeSplitMixWord(seed ^ ((long) canonical << 32) ^ -5487585445660309061L) & 3L);
            String body = renderCiscCanonicalBody(canonical, variant, text);
            if (flag) {
                body = body
                        .replace("return VM_STATE_OK;", "{ if (aide_svmb_bc_release != NULL) aide_svmb_bc_release(); return VM_STATE_OK; }")
                        .replace("return VM_STATE_EXCEPTION;", "{ if (aide_svmb_bc_release != NULL) aide_svmb_bc_release(); return VM_STATE_EXCEPTION; }")
                        .replace("return vm_state;", "{ if (aide_svmb_bc_release != NULL) aide_svmb_bc_release(); return vm_state; }");
            }
            for (int wire : opcodePermutationTable.getEncodedAliases(canonical)) {
                used[wire & 255] = true;
                long order = finalizeSplitMixWord(seed ^ ((long) wire << 32) ^ (long) canonical);
                list.add(new VmPolymorphicDispatcher.DispatcherHandlerEntry(wire, canonical, order, body, true));
            }
        }
        int maxDecoys = 24 + (int) (finalizeSplitMixWord(s ^ -6502254344286311165L) & 15L);
        long rng = finalizeSplitMixWord(s ^ -1967496656430603118L);
        int dc = 0;
        for (int att = 0; att < 256 && dc < maxDecoys; att++) {
            rng = finalizeSplitMixWord(rng + -7046029254386353131L + (long) att);
            int w = (int) (rng & 255L);
            if (used[w] || opcodePermutationTable.decodeWireOpcode(w) != -1) {
                continue;
            }
            used[w] = true;
            int kind = (int) ((rng >>> 8) & 3L);
            String body;
            switch (kind) {
                case 0:
                    body = "aide_svmb_noise ^= ((uint64_t)sp << 32) ^ (uint64_t)local_count; if ((aide_svmb_noise & 0x4000000000000000ULL) == 0) { aide_svmb_noise++; }";
                    break;
                case 1:
                    body = "if (stack_cap > 0 && sp > stack_cap + 11) { stack[0].j ^= (jlong)aide_svmb_noise; } aide_svmb_noise += 0xE7C9241B36AF5082ULL;";
                    break;
                case 2:
                    body = "if (local_count < 0) { locals[0].i ^= (jint)aide_svmb_noise; } aide_svmb_noise = (aide_svmb_noise << 13) | (aide_svmb_noise >> 51);";
                    break;
                default:
                    body = "if (((aide_svmb_noise ^ bc_len) & 0x7FFFu) == 0x5678u) { "
                            + (flag ? "if (aide_svmb_bc_release != NULL) aide_svmb_bc_release(); " : "")
                            + "return VM_STATE_EXCEPTION; }";
                    break;
            }
            long order = finalizeSplitMixWord(rng ^ ((long) w << 24));
            list.add(new VmPolymorphicDispatcher.DispatcherHandlerEntry(w, -1, order, body, (dc & 1) == 0));
            dc++;
        }
        list.sort(java.util.Comparator.comparingLong(VmPolymorphicDispatcher.DispatcherHandlerEntry::order));
        return list;
    }

    private static String emitMbaBitOr(int count, String text, String textAlt) {
        return "(~(~" + text + " & ~" + text + "))";
    }

    public static String emitCSnippet() {
        return "\n// ==================== Aide StackVM-B (CISC) ====================\n#define SVMB_OP_IREM 0x14\n#define SVMB_OP_IXOR 0x17\n#define SVMB_OP_DREM 0x3C\n#define SVMB_OP_IMUL 0x12\n#define SVMB_OP_IFGT 0x65\n#define SVMB_OP_GETSTATIC_L 0x81\n#define SVMB_OP_LUSHR 0x2A\n#define SVMB_OP_RETURN 0x90\n#define SVMB_OP_LOAD_LOCAL 0x06\n#define SVMB_OP_CONST_F64 0x04\n#define SVMB_OP_LOR 0x26\n#define SVMB_OP_IOR 0x16\n#define SVMB_OP_LDIV 0x23\n#define SVMB_OP_F2D 0x58\n#define SVMB_OP_LNEG 0x2B\n#define SVMB_OP_L2I 0x53\n#define SVMB_OP_LSHL 0x28\n#define SVMB_OP_IFLE 0x66\n#define SVMB_OP_L2D 0x55\n#define SVMB_OP_D2I 0x59\n#define SVMB_OP_LADD 0x20\n#define SVMB_OP_ISUB 0x11\n#define SVMB_OP_FCMPL 0x41\n#define SVMB_OP_PUTSTATIC_A 0x88\n#define SVMB_OP_IF_ACMPEQ 0x6D\n#define SVMB_OP_CONST_NULL 0x05\n#define SVMB_OP_BZERO_LOCAL 0x71\n#define SVMB_OP_LRETURN 0x92\n#define SVMB_OP_ISHL 0x18\n#define SVMB_OP_F2I 0x56\n#define SVMB_OP_MADD_I 0x1C\n#define SVMB_OP_ISHR 0x19\n#define SVMB_OP_INEG 0x1B\n#define SVMB_OP_IUSHR 0x1A\n#define SVMB_OP_CALL_NATIVE 0x80\n#define SVMB_OP_IF_ICMPEQ 0x67\n#define SVMB_OP_INC_LOCAL 0x1F\n#define SVMB_OP_GETSTATIC_A 0x87\n#define SVMB_OP_TABLESWITCH 0x73\n#define SVMB_OP_NOP_EXT 0x09\n#define SVMB_OP_DCMPL 0x43\n#define SVMB_OP_IDIV 0x13\n#define SVMB_OP_DADD 0x38\n#define SVMB_OP_FCMPG 0x42\n#define SVMB_OP_DSUB 0x39\n#define SVMB_OP_IFNULL 0x6F\n#define SVMB_OP_CONST_F32 0x03\n#define SVMB_OP_GETSTATIC_F 0x83\n#define SVMB_OP_IFNE 0x62\n#define SVMB_OP_MSUB_I 0x1D\n#define SVMB_OP_IF_ICMPLT 0x69\n#define SVMB_OP_LOOP 0x72\n#define SVMB_OP_IFLT 0x63\n#define SVMB_OP_FRETURN 0x93\n#define SVMB_OP_LSUB 0x21\n#define SVMB_OP_LSHR 0x29\n#define SVMB_OP_IF_ICMPNE 0x68\n#define SVMB_OP_DDIV 0x3B\n#define SVMB_OP_LXOR 0x27\n#define SVMB_OP_L2F 0x54\n#define SVMB_OP_I2D 0x52\n#define SVMB_OP_DNEG 0x3D\n#define SVMB_OP_FREM 0x34\n#define SVMB_OP_FSUB 0x31\n#define SVMB_OP_SWAP_N 0x0B\n#define SVMB_OP_I2C 0x5D\n#define SVMB_OP_LAND 0x25\n#define SVMB_OP_D2F 0x5B\n#define SVMB_OP_PUTSTATIC_D 0x86\n#define SVMB_OP_CMOV_I 0x1E\n#define SVMB_OP_CMOV_L 0x2E\n#define SVMB_OP_I2B 0x5C\n#define SVMB_OP_POP_N 0x08\n#define SVMB_OP_FDIV 0x33\n#define SVMB_OP_GETSTATIC_D 0x85\n#define SVMB_OP_LOOKUPSWITCH 0x74\n#define SVMB_OP_I2F 0x51\n#define SVMB_OP_I2L 0x50\n#define SVMB_OP_CONST_I64 0x02\n#define SVMB_OP_IF_ICMPGE 0x6A\n#define SVMB_OP_CONST_I32 0x01\n#define SVMB_OP_MSUB_L 0x2D\n#define SVMB_OP_INVOKESTATIC 0x8D\n#define SVMB_OP_GOTO 0x60\n#define SVMB_OP_IAND 0x15\n#define SVMB_OP_IF_ACMPNE 0x6E\n#define SVMB_OP_LMUL 0x22\n#define SVMB_OP_IF_ICMPGT 0x6B\n#define SVMB_OP_KEY_MIX 0x0C\n#define SVMB_OP_FMUL 0x32\n#define SVMB_OP_FADD 0x30\n#define SVMB_OP_I2S 0x5E\n#define SVMB_OP_D2L 0x5A\n#define SVMB_OP_PUTSTATIC_F 0x84\n#define SVMB_OP_PUTFIELD 0x8A\n#define SVMB_OP_IFEQ 0x61\n#define SVMB_OP_LCMP 0x40\n#define SVMB_OP_F2L 0x57\n#define SVMB_OP_IRETURN 0x91\n#define SVMB_OP_LDC_STRING 0x8E\n#define SVMB_OP_IFGE 0x64\n#define SVMB_OP_LREM 0x24\n#define SVMB_OP_NOP 0x00\n#define SVMB_OP_GETSTATIC_I 0x7A\n#define SVMB_OP_STORE_LOCAL 0x07\n#define SVMB_OP_FNEG 0x35\n#define SVMB_OP_IFNONNULL 0x70\n#define SVMB_OP_DUP_N 0x0A\n#define SVMB_OP_IADD 0x10\n#define SVMB_OP_DMUL 0x3A\n#define SVMB_OP_MADD_L 0x2C\n#define SVMB_OP_ARETURN 0x95\n#define SVMB_OP_DRETURN 0x94\n#define SVMB_OP_PUTSTATIC_L 0x82\n#define SVMB_OP_DCMPG 0x44\n#define SVMB_OP_INVOKEVIRTUAL 0x8B\n#define SVMB_OP_INVOKESPECIAL 0x8C\n#define SVMB_OP_PUTSTATIC_I 0x7B\n#define SVMB_OP_IF_ICMPLE 0x6C\n#define SVMB_OP_GETFIELD 0x89\n\nint svmb_run(JNIEnv *env, jobject thiz,\n            const uint8_t *bc, uint32_t bc_len,\n            StackValue *locals, int local_count,\n            StackValue *stack, int stack_cap,\n            vmp_bridge_fn *bridges, int bridge_count,\n            vmp_static_field_ref *static_fields, int static_field_count,\n            vmp_static_field_ref *instance_fields, int instance_field_count,\n            vmp_method_ref *method_refs, int method_ref_count,\n            int method_variant_id,\n            StackValue *out_ret);\n";
    }

    private static String emitMbaAdd(int count, String text, String textAlt) {
        return "(" + text + " + " + text + ")";
    }

    static String emitInstanceFieldAccess(java.lang.String text67) {
        return "{ uint16_t fid=" + text67 + "(bc, pc); pc+=2; if ((int)fid>=instance_field_count) return VM_STATE_EXCEPTION; vmp_static_field_ref *_fr=&instance_fields[fid]; char _t=_fr->desc[0]; ";
    }

    static String emitMbaAdd(java.lang.String text) {
        return text + "if (sp<1) return VM_STATE_EXCEPTION; jobject _o=stack[--sp].l; if (";
    }

    static String emitMbaAddSecondary(java.lang.String text) {
        return text + "if (sp<2) return VM_STATE_EXCEPTION; StackValue _v=stack[--sp]; job";
    }

    static java.lang.String emitMbaNegateHelper(java.lang.String text) {
        return "(~" + text + " + 1ull)";
    }

    static java.lang.String emitMbaSubZero(java.lang.String text) {
        return "(0ull - " + text + ")";
    }

    static java.lang.String emitMbaNegateExtended(java.lang.String text) {
        return "((" + text + " ^ 0xFFFFFFFFFFFFFFFFull) + 1ull)";
    }

    static java.lang.String emitMbaNegateStrict(java.lang.String text) {
        return "(~(" + text + " - 1ull))";
    }

    static java.lang.String emitMbaNegateSecondary(java.lang.String text) {
        return "(~" + text + " + 1u)";
    }

    static java.lang.String emitMbaSubZeroAlt(java.lang.String text) {
        return "(0u - " + text + ")";
    }

    static java.lang.String emitMbaNegate(java.lang.String text) {
        return "((" + text + " ^ 0xFFFFFFFFu) + 1u)";
    }

    static java.lang.String emitMbaNegateAlt(java.lang.String text) {
        return "(~(" + text + " - 1u))";
    }

    static java.lang.String emitMbaMultiplyHelper(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        return "(" + text + " + Z * Z)";
    }

    static java.lang.String emitMbaAddHelper(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3, java.lang.String text4, java.lang.String text5) {
        return "((" + text + " ^ (Z * Z)) + ((Z & (Z * Z)) << 1))";
    }

    static java.lang.String emitProductPlus(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        return "(" + text + " * Z + Z)";
    }

    static java.lang.String emitMbaMultiplyAlt(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        return "(" + text + " - Z * Z)";
    }

    static java.lang.String emitMbaNegateAlt(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        return "(" + text + " + ~(Z * Z) + 1ull)";
    }

    static java.lang.String emitMbaAddSecondary(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3, java.lang.String text4, java.lang.String text5) {
        return "((" + text + " ^ (Z * Z)) - ((~Z & (Z * Z)) << 1))";
    }

    static java.lang.String emitMbaBitAndExtended(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " & Z)";
    }

    static java.lang.String emitMbaBitAndHelper(java.lang.String text, java.lang.String textAlt) {
        return "(~(~" + text + " | ~Z))";
    }

    static java.lang.String emitMbaBitOr(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "((" + text + " | Z) ^ (Z ^ Z))";
    }

    static java.lang.String emitMbaBitAndSecondary(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " & Z)";
    }

    static java.lang.String emitMbaBitOrAlt(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " | Z)";
    }

    static java.lang.String emitMbaBitOrSecondary(java.lang.String text, java.lang.String textAlt) {
        return "(~(~" + text + " & ~Z))";
    }

    static java.lang.String emitAndOrMix(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "((" + text + " ^ Z) | (Z & Z))";
    }

    static java.lang.String emitMbaBitOr(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " | Z)";
    }

    static java.lang.String emitProduct(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " * Z)";
    }

    static java.lang.String emitMbaAddAlt(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "((" + text + " & 0xFFFFu) * Z + ((Z >> 16) * Z << 16))";
    }

    static java.lang.String emitMbaMultiply(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " * Z)";
    }

    static java.lang.String emitMbaAddSecondary(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        return "((" + text + " + (Z & 0)) * Z)";
    }

    static java.lang.String emitMbaNegate(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " + ~Z + 1ull)";
    }

    static java.lang.String emitMbaAddScoped(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "((" + text + " ^ Z) - ((~Z & Z) << 1))";
    }

    static java.lang.String emitMbaSubtract(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " - Z)";
    }

    static java.lang.String emitMbaNegateHelper(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        return "((" + text + " ^ 0xFFFFFFFFFFFFFFFFull) + Z + 1ull + Z + 1ull)";
    }

    static java.lang.String emitMbaNegateAlt(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " + ~Z + 1u)";
    }

    static java.lang.String emitMbaAddStrict(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "((" + text + " ^ Z) - ((~Z & Z) << 1))";
    }

    static java.lang.String emitMbaSubtractAlt(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " - Z)";
    }

    static java.lang.String emitMbaAdd(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        return "((" + text + " ^ 0xFFFFFFFFu) + Z + 1u + Z + 1u)";
    }

    static java.lang.String emitMbaMultiplyAlt(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " * Z)";
    }

    static java.lang.String emitMbaAddSecondary(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "((" + text + " & 0xFFFFFFFFull) * Z + ((Z >> 32) * Z << 32))";
    }

    static java.lang.String emitMbaMultiplySecondary(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " * Z)";
    }

    static java.lang.String emitMbaAddAlt(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        return "((" + text + " + (Z & 0ull)) * Z)";
    }

    static java.lang.String emitAndZero(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " & Z)";
    }

    static java.lang.String emitMbaBitAndAlt(java.lang.String text, java.lang.String textAlt) {
        return "(~(~" + text + " | ~Z))";
    }

    static java.lang.String emitMbaBitOrAlt(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "((" + text + " | Z) ^ (Z ^ Z))";
    }

    static java.lang.String emitMbaAndComplement(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        return "(" + text + " - (Z & ~Z))";
    }

    static java.lang.String emitMbaXorAlt(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " ^ Z)";
    }

    static java.lang.String emitMbaXorSecondary(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "((" + text + " | Z) - (Z & Z))";
    }

    static java.lang.String emitMbaXor(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "(~(" + text + " & Z) & (Z | Z))";
    }

    static java.lang.String emitMbaXorSecondary(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " ^ Z)";
    }

    static java.lang.String emitOr(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " | Z)";
    }

    static java.lang.String emitMbaBitOrHelper(java.lang.String text, java.lang.String textAlt) {
        return "(~(~" + text + " & ~Z))";
    }

    static java.lang.String emitMbaBitAnd(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "((" + text + " ^ Z) | (Z & Z))";
    }

    static java.lang.String emitDifferenceAndMix(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "((" + text + " + Z) - (Z & Z))";
    }

    static java.lang.String emitMbaAddHelper(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "((" + text + " ^ Z) + 2 * (Z & Z))";
    }

    static java.lang.String emitSum(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " + Z)";
    }

    static java.lang.String emitMbaAdd(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "((" + text + " | Z) + (Z & Z))";
    }

    static java.lang.String emitMbaAddFast(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "(" + text + " + Z - (Z & 0) + (Z & 0))";
    }

    static java.lang.String emitMbaAddSafe(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "((" + text + " ^ Z) + ((Z & Z) << 1))";
    }

    static java.lang.String emitMbaAdd(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " + Z)";
    }

    static java.lang.String emitMbaAddExtended(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "((" + text + " | Z) + (Z & Z))";
    }

    static java.lang.String emitMbaAddDirect(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "((" + text + " + Z - (Z & 0ull)) + (Z & 0ull))";
    }

    static java.lang.String emitMbaXor(java.lang.String text, java.lang.String textAlt) {
        return "(" + text + " ^ Z)";
    }

    static java.lang.String emitMbaXorHelper(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "((" + text + " | Z) - (Z & Z))";
    }

    static java.lang.String emitMbaXorAlt(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "(~(" + text + " & Z) & (Z | Z))";
    }

    static java.lang.String emitMbaAdd(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3, java.lang.String text4, java.lang.String text5) {
        return "((" + text + " - Z + ((Z & Z) << 1)) ^ (Z | ~Z))";
    }

    static java.lang.String emitMbaMultiplySecondary(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        return "(" + text + " - Z * Z)";
    }

    static java.lang.String emitMbaAddExtended(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3, java.lang.String text4, java.lang.String text5) {
        return "((" + text + " ^ (Z * Z)) - ((~Z & (Z * Z)) << 1))";
    }

    static java.lang.String emitMbaMultiplyAlt(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3, java.lang.String text4) {
        return "((" + text + " - Z * Z + Z) - Z)";
    }

    static java.lang.String emitMbaNegateSecondary(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        return "((" + text + " + ~(Z * Z)) + 1u)";
    }

    static java.lang.String emitMbaMultiply(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        return "(" + text + " + Z * Z)";
    }

    static java.lang.String emitMbaAddAlt(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3, java.lang.String text4, java.lang.String text5) {
        return "((" + text + " ^ (Z * Z)) + 2 * (Z & (Z * Z)))";
    }

    static java.lang.String emitMbaMultiply(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3, java.lang.String text4) {
        return "((" + text + " + Z * Z + Z) - Z)";
    }

    static java.lang.String emitMbaNegate(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        return "((" + text + " - ~(Z * Z)) - 1u)";
    }

    static String appendLaneASuffixAlt(java.lang.String text) {
        return text + "_a";
    }

    static String appendLaneBSuffix(java.lang.String text) {
        return text + "_b";
    }

    static String appendLaneASuffix(java.lang.String text) {
        return text + "_a";
    }

    static String appendLaneBSuffixAlt(java.lang.String text) {
        return text + "_b";
    }

    static String appendDecodeByteSuffix(java.lang.String text) {
        return text + "_decode_byte";
    }

    static String appendDecodeSizedSuffix(java.lang.String text) {
        return text + "_decode_sized";
    }

    static String appendDecodeU16Suffix(java.lang.String text) {
        return text + "_decode_u16";
    }

    static String appendDecodeI64Suffix(java.lang.String text) {
        return text + "_decode_i64";
    }

    static String appendDecodeF32Suffix(java.lang.String text) {
        return text + "_decode_f32";
    }

    static String appendDecodeF64Suffix(java.lang.String text) {
        return text + "_decode_f64";
    }

    static String appendAdvanceSuffix(java.lang.String text) {
        return text + "_ADV";
    }

    static String appendFlagZeroSuffix(java.lang.String text) {
        return text + "_vf_z";
    }

    static String appendVfStringSuffix(java.lang.String text) {
        return text + "_vf_s";
    }

    static String emitFlagI32Op(java.lang.String text) {
        return text + "_vf_i32";
    }

    static String emitFlagCmpI32OpAlt(java.lang.String text) {
        return text + "_vf_cmp_i32";
    }

    static java.lang.String emitDecodeWidthHelper(java.lang.String text66) {
        return "{ uint32_t nb = (w0 == 0u ? 0u : (w0 == 1u ? 2u : (w0 == 2u ? 4u : 8u)";
    }

    static String emitMbaBitAnd(java.lang.String text, java.lang.String textAlt) {
        return "{ uint32_t k=(uint32_t)" + text + "(bc, pc, w0); " + text + "(w0); uint32_t r=(k ^ vf ^ (uint32_t)aide_svmb_noise ^ (aide_svmb_tick * 0x45D9F3Bu)); vf ^= (r << ((r & 7u) + 1u)) | (r >> (31u - (r & 7u))); aide_svmb_noise ^= ((uint64_t)r << ((k >> 29u) & 7u)) + 0xD6E8FEB86659FD93ULL; aide_svmb_noise = (aide_svmb_noise << 11) | (aide_svmb_noise >> 53); }";
    }

    static java.lang.String emitPushIntImmediate(java.lang.String text, java.lang.String textAlt) {
        return "if (sp >= stack_cap) return VM_STATE_EXCEPTION; stack[sp++].i = " + text + "(bc, pc, w0); Z(w0);";
    }

    static java.lang.String emitPushLongImmediate(java.lang.String text) {
        return "if (sp >= stack_cap) return VM_STATE_EXCEPTION; stack[sp++].j = " + text + "(bc, pc); pc += 8;";
    }

    static java.lang.String emitPushFloatImmediate(java.lang.String text) {
        return "if (sp >= stack_cap) return VM_STATE_EXCEPTION; stack[sp++].f = " + text + "(bc, pc); pc += 4;";
    }

    static java.lang.String emitPushDoubleImmediate(java.lang.String text) {
        return "if (sp >= stack_cap) return VM_STATE_EXCEPTION; stack[sp++].d = " + text + "(bc, pc); pc += 8;";
    }

    static java.lang.String emitLocalVarAccessHandler(java.lang.String text) {
        return "{ uint8_t r = " + text + "(bc, pc, 0u, 1u); pc++; if ((int)r >= local_count || sp >= stack_cap) return VM_STATE_EXCEPTION; stack[sp++] = locals[r]; }";
    }

    static java.lang.String emitRegisterIncrement(java.lang.String text) {
        return "{ uint8_t r = " + text + "(bc, pc, 0u, 1u); pc++; if ((int)r >= local_count || sp <= 0) return VM_STATE_EXCEPTION; locals[r] = stack[--sp]; }";
    }

    static java.lang.String emitPopCountCheck(java.lang.String text) {
        return "{ uint8_t n = " + text + "(bc, pc, 0u, 1u); pc++; if (sp < (int)n) return VM_STATE_EXCEPTION; sp -= (int)n; }";
    }

    static String emitMbaSubtract(java.lang.String text) {
        return "{ uint8_t n = " + text + "(bc, pc, 0u, 1u); pc++; if (n == 0u || sp < (int)n || sp + (int)n > stack_cap) return VM_STATE_EXCEPTION; for (int _d = 0; _d < (int)n; _d++) stack[sp + _d] = stack[sp - (int)n + _d]; sp += (int)n; }";
    }

    static String emitMbaSubtractAlt(java.lang.String text) {
        return "{ uint8_t n = " + text + "(bc, pc, 0u, 1u); pc++; if (sp < 2 || (int)n >= sp) return VM_STATE_EXCEPTION; StackValue _t = stack[sp - 1]; stack[sp - 1] = stack[sp - 1 - (int)n]; stack[sp - 1 - (int)n] = _t; }";
    }

    static java.lang.String emitStackDepthGuardSource(java.lang.String text64, java.lang.String text65) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)st";
    }

    static java.lang.String emitCSnippetFast(java.lang.String text62, java.lang.String text63) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)st";
    }

    static java.lang.String emitCSnippetSecondary(java.lang.String text60, java.lang.String text61) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)st";
    }

    static java.lang.String formatIfSpReturnHelper(java.lang.String text59) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; if (stack[sp].i == 0) { v";
    }

    static java.lang.String formatIfSpReturnSecondary(java.lang.String text58) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; if (stack[sp].i == 0) { v";
    }

    static java.lang.String emitCSnippetExtended(java.lang.String text56, java.lang.String text57) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)st";
    }

    static java.lang.String emitCSnippetHelper(java.lang.String text54, java.lang.String text55) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)st";
    }

    static java.lang.String emitCSnippet(java.lang.String text52, java.lang.String text53) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint32_t a=(uint32_t)st";
    }

    static java.lang.String emitStackIntBinaryOpSecondary(java.lang.String text) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].i = stack[sp-";
    }

    static java.lang.String emitStackIntBinaryOpAlt(java.lang.String text) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].i = stack[sp-";
    }

    static java.lang.String emitStackDepthGuard(java.lang.String text) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; stack[sp-1].i = (jint)((u";
    }

    static java.lang.String emitGuardLongNeeds(java.lang.String text50, java.lang.String text51) {
        return "if (sp < 1) return VM_STATE_EXCEPTION; { uint32_t a=(uint32_t)stack[sp";
    }

    static java.lang.String emitCSnippetScoped(java.lang.String text48, java.lang.String text49) {
        return "if (sp < 3) return VM_STATE_EXCEPTION; sp -= 2; { uint32_t a=(uint32_t";
    }

    static java.lang.String emitGuardLongNeedsAlt(java.lang.String text46, java.lang.String text47) {
        return "if (sp < 3) return VM_STATE_EXCEPTION; sp -= 2; { uint32_t a=(uint32_t";
    }

    static java.lang.String emitStackIntBinaryOp(java.lang.String text) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; if (" + text + "(vf)) stack[sp-2].i = stack[sp-1].i; /* else no-op, value already consumed */";
    }

    static String emitLocalVarAccessHandler(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        return "{ uint8_t r = " + text + "(bc, pc, 0u, 1u); pc++; int16_t inc = (int16_t)" + text + "(bc, pc); pc += 2; if ((int)r >= local_count) return VM_STATE_EXCEPTION; locals[r].i += (jint)inc; vf=" + text + "(locals[r].i, vf); }";
    }

    static java.lang.String emitCSnippetStrict(java.lang.String text44, java.lang.String text45) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)st";
    }

    static java.lang.String emitCSnippetAlt(java.lang.String text42, java.lang.String text43) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)st";
    }

    static java.lang.String emitCSnippetDirect(java.lang.String text40, java.lang.String text41) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)st";
    }

    static java.lang.String formatIfSpReturn(java.lang.String text39) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; if (stack[sp].j == 0) { v";
    }

    static java.lang.String emitCSnippet(java.lang.String text38) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)st";
    }

    static java.lang.String emitCSnippetAlt(java.lang.String text37) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)st";
    }

    static java.lang.String emitCSnippetSecondary(java.lang.String text36) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { uint64_t a=(uint64_t)st";
    }

    static java.lang.String emitCSnippetHelper(java.lang.String text35) {
        return "if (sp < 1) return VM_STATE_EXCEPTION; { uint64_t a=(uint64_t)stack[sp";
    }

    static java.lang.String emitCSnippetExtended(java.lang.String text34) {
        return "if (sp < 3) return VM_STATE_EXCEPTION; sp -= 2; { uint64_t a=(uint64_t";
    }

    static java.lang.String emitCSnippetStrict(java.lang.String text33) {
        return "if (sp < 3) return VM_STATE_EXCEPTION; sp -= 2; { uint64_t a=(uint64_t";
    }

    static java.lang.String emitStackLongBinaryOp(java.lang.String text) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; if (" + text + "(vf)) stack[sp-2].j = stack[sp-1].j;";
    }

    static java.lang.String emitLongCompareHandler(java.lang.String text32) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { jlong x=stack[sp-1].j,y";
    }

    static java.lang.String emitFloatCompareHandler(java.lang.String text31) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { jfloat x=stack[sp-1].f,";
    }

    static java.lang.String emitFloatCompareHandlerAlt(java.lang.String text30) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { jfloat x=stack[sp-1].f,";
    }

    static java.lang.String emitDoubleCompareHandler(java.lang.String text29) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { jdouble x=stack[sp-1].d";
    }

    static java.lang.String emitDoubleCompareHandlerAlt(java.lang.String text28) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; sp--; { jdouble x=stack[sp-1].d";
    }

    static java.lang.String emitGotoJumpHandler(java.lang.String text) {
        return "{ uint16_t t=" + text + "(bc, pc); pc=bc+t; }";
    }

    static java.lang.String emitGotoJumpHandler(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        return "if (sp < 1) return VM_STATE_EXCEPTION; { jint v=stack[--sp].i; vf=" + text + "(v, vf); uint16_t t=Z(bc, pc); pc+=2; if (Z(vf)) pc=bc+t; }";
    }

    static java.lang.String emitGotoJumpHandlerSecondary(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        return "if (sp < 1) return VM_STATE_EXCEPTION; { jint v=stack[--sp].i; vf=" + text + "(v, vf); uint16_t t=Z(bc, pc); pc+=2; if (!Z(vf)) pc=bc+t; }";
    }

    static java.lang.String emitGotoJumpHandlerAlt(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        return "if (sp < 1) return VM_STATE_EXCEPTION; { jint v=stack[--sp].i; vf=" + text + "(v, vf); uint16_t t=Z(bc, pc); pc+=2; if (Z(vf)) pc=bc+t; }";
    }

    static java.lang.String emitGotoJumpHandlerHelper(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        return "if (sp < 1) return VM_STATE_EXCEPTION; { jint v=stack[--sp].i; vf=" + text + "(v, vf); uint16_t t=Z(bc, pc); pc+=2; if (!Z(vf)) pc=bc+t; }";
    }

    static java.lang.String emitGotoJumpHandler(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "if (sp < 1) return VM_STATE_EXCEPTION; { jint v=stack[--sp].i; vf=" + text + "(v, vf); uint16_t t=Z(bc, pc); pc+=2; if (!Z(vf) && !Z(vf)) pc=bc+t; }";
    }

    static java.lang.String emitGotoJumpHandlerAlt(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "if (sp < 1) return VM_STATE_EXCEPTION; { jint v=stack[--sp].i; vf=" + text + "(v, vf); uint16_t t=Z(bc, pc); pc+=2; if (Z(vf) || Z(vf)) pc=bc+t; }";
    }

    static java.lang.String formatIfSpReturnAlt(java.lang.String text25, java.lang.String text26, java.lang.String text27) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; { jint b=stack[--sp].i,a=stack[";
    }

    static java.lang.String formatIfSpReturnHelper(java.lang.String text22, java.lang.String text23, java.lang.String text24) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; { jint b=stack[--sp].i,a=stack[";
    }

    static java.lang.String formatIfSpReturn(java.lang.String text19, java.lang.String text20, java.lang.String text21) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; { jint b=stack[--sp].i,a=stack[";
    }

    static java.lang.String formatIfSpReturnSecondary(java.lang.String text16, java.lang.String text17, java.lang.String text18) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; { jint b=stack[--sp].i,a=stack[";
    }

    static java.lang.String formatIfSpReturn(java.lang.String text12, java.lang.String text13, java.lang.String text14, java.lang.String text15) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; { jint b=stack[--sp].i,a=stack[";
    }

    static java.lang.String formatIfSpReturnAlt(java.lang.String text8, java.lang.String text9, java.lang.String text10, java.lang.String text11) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; { jint b=stack[--sp].i,a=stack[";
    }

    static java.lang.String formatIfSpReturnExtended(java.lang.String text7) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; { jobject b=stack[--sp].l,a=sta";
    }

    static java.lang.String formatIfSpReturnAlt(java.lang.String text6) {
        return "if (sp < 2) return VM_STATE_EXCEPTION; { jobject b=stack[--sp].l,a=sta";
    }

    static java.lang.String emitCSnippetDirect(java.lang.String text5) {
        return "if (sp < 1) return VM_STATE_EXCEPTION; { jobject v=stack[--sp].l; uint";
    }

    static java.lang.String emitCSnippetScoped(java.lang.String text4) {
        return "if (sp < 1) return VM_STATE_EXCEPTION; { jobject v=stack[--sp].l; uint";
    }

    static String emitLocalVarAccessHandler(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "{ uint8_t r = " + text + "(bc, pc, 0u, 1u); pc++; uint16_t t=" + text + "(bc, pc); pc+=2; if ((int)r >= local_count) return VM_STATE_EXCEPTION; vf=" + text + "(locals[r].i, vf); if (" + text + "(vf)) pc=bc+t; }";
    }

    static String emitLocalVarAccessHandlerAlt(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "{ uint8_t r = " + text + "(bc, pc, 0u, 1u); pc++; uint16_t t=" + text + "(bc, pc); pc+=2; if ((int)r >= local_count) return VM_STATE_EXCEPTION; locals[r].i--; vf=" + text + "(locals[r].i, vf); if (!" + text + "(vf)) pc=bc+t; }";
    }

    static java.lang.String emitGuardIntNeeds(java.lang.String text3) {
        return "if (sp < 1) return VM_STATE_EXCEPTION; { jint key=stack[--sp].i; uint1";
    }

    static java.lang.String emitCSnippetFast(java.lang.String text2) {
        return "if (sp < 1) return VM_STATE_EXCEPTION; { jint key=stack[--sp].i; uint1";
    }

    static String emitFieldIdDecode(java.lang.String text) {
        return "{ uint16_t fid=" + text + "(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp>=stack_cap) return VM_STATE_EXCEPTION; vmp_static_field_ref *_fr=&static_fields[fid]; switch(_fr->desc[0]){case 'Z': stack[sp++].i=(jint)(*env)->GetStaticBooleanField(env,_fr->cls,_fr->fid); break; case 'B': stack[sp++].i=(jint)(*env)->GetStaticByteField(env,_fr->cls,_fr->fid); break; case 'C': stack[sp++].i=(jint)(*env)->GetStaticCharField(env,_fr->cls,_fr->fid); break; case 'S': stack[sp++].i=(jint)(*env)->GetStaticShortField(env,_fr->cls,_fr->fid); break; default: stack[sp++].i=(*env)->GetStaticIntField(env,_fr->cls,_fr->fid); break;} if ((*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; }";
    }

    static String emitVmFieldAccessHandler(java.lang.String text) {
        return "{ uint16_t fid=" + text + "(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp<1) return VM_STATE_EXCEPTION; vmp_static_field_ref *_fr=&static_fields[fid]; jint _v=stack[--sp].i; switch(_fr->desc[0]){case 'Z': (*env)->SetStaticBooleanField(env,_fr->cls,_fr->fid,(_v != 0 ? JNI_TRUE : JNI_FALSE)); break; case 'B': (*env)->SetStaticByteField(env,_fr->cls,_fr->fid,(jbyte)_v); break; case 'C': (*env)->SetStaticCharField(env,_fr->cls,_fr->fid,(jchar)_v); break; case 'S': (*env)->SetStaticShortField(env,_fr->cls,_fr->fid,(jshort)_v); break; default: (*env)->SetStaticIntField(env,_fr->cls,_fr->fid,_v); break;} if ((*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; }";
    }

    static String emitVmFieldAccessHandlerFast(java.lang.String text) {
        return "{ uint16_t fid=" + text + "(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp>=stack_cap) return VM_STATE_EXCEPTION; stack[sp++].j=(*env)->GetStaticLongField(env,static_fields[fid].cls,static_fields[fid].fid); if ((*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; }";
    }

    static String emitVmFieldAccessHandlerAlt(java.lang.String text) {
        return "{ uint16_t fid=" + text + "(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp<1) return VM_STATE_EXCEPTION; (*env)->SetStaticLongField(env,static_fields[fid].cls,static_fields[fid].fid,stack[--sp].j); if ((*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; }";
    }

    static String emitVmFieldAccessHandlerSecondary(java.lang.String text) {
        return "{ uint16_t fid=" + text + "(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp>=stack_cap) return VM_STATE_EXCEPTION; stack[sp++].f=(*env)->GetStaticFloatField(env,static_fields[fid].cls,static_fields[fid].fid); if ((*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; }";
    }

    static String emitVmFieldAccessHandlerScoped(java.lang.String text) {
        return "{ uint16_t fid=" + text + "(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp<1) return VM_STATE_EXCEPTION; (*env)->SetStaticFloatField(env,static_fields[fid].cls,static_fields[fid].fid,stack[--sp].f); if ((*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; }";
    }

    static String emitVmFieldAccessHandlerStrict(java.lang.String text) {
        return "{ uint16_t fid=" + text + "(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp>=stack_cap) return VM_STATE_EXCEPTION; stack[sp++].d=(*env)->GetStaticDoubleField(env,static_fields[fid].cls,static_fields[fid].fid); if ((*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; }";
    }

    static String emitVmFieldAccessHandlerHelper(java.lang.String text) {
        return "{ uint16_t fid=" + text + "(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp<1) return VM_STATE_EXCEPTION; (*env)->SetStaticDoubleField(env,static_fields[fid].cls,static_fields[fid].fid,stack[--sp].d); if ((*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; }";
    }

    static String emitVmFieldAccessHandlerExtended(java.lang.String text) {
        return "{ uint16_t fid=" + text + "(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp>=stack_cap) return VM_STATE_EXCEPTION; stack[sp++].l=(*env)->GetStaticObjectField(env,static_fields[fid].cls,static_fields[fid].fid); if ((*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; }";
    }

    static String emitVmFieldAccessHandlerDirect(java.lang.String text) {
        return "{ uint16_t fid=" + text + "(bc, pc); pc+=2; if ((int)fid>=static_field_count || sp<1) return VM_STATE_EXCEPTION; (*env)->SetStaticObjectField(env,static_fields[fid].cls,static_fields[fid].fid,stack[--sp].l); if ((*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; }";
    }

    static String emitVmMethodCallHandler(java.lang.String text) {
        return "{ uint16_t mid=" + text + "(bc, pc); pc+=2; if (vm_call_method(env, thiz, method_refs, method_ref_count, mid, stack, &sp, stack_cap) != VM_STATE_OK) return VM_STATE_EXCEPTION; }";
    }

    static String emitMbaAddAlt(java.lang.String text, java.lang.String textAlt) {
        return "{ uint32_t _site=(uint32_t)(op_pc-bc); uint8_t _sl=" + text + "(bc, pc, 0u, 1u); pc++; uint8_t _sk=" + text + "(bc, pc, 0u, 1u); pc++; if (_sl>240 || sp>=stack_cap) return VM_STATE_EXCEPTION; char _sv[241]; for (uint8_t _si=0; _si<_sl; _si++){uint8_t _eb=*pc++; uint8_t _mask=aide_svmb_lit_mask(_sk,(uint32_t)_si,(uint32_t)method_variant_id,_site,(uint32_t)_sl); _sv[_si]=(char)aide_vm_lit_xor8(_eb,_mask,_site^((uint32_t)_sl<<8)^(uint32_t)_si);} _sv[_sl]=0; jstring _js=(*env)->NewStringUTF(env,_sv); memset(_sv,0,sizeof(_sv)); if (_js==NULL || (*env)->ExceptionCheck(env)) return VM_STATE_EXCEPTION; stack[sp++].l=(jobject)_js; }";
    }

    static String emitVmBridgeCallHandler(java.lang.String text) {
        return "{ uint16_t bid=" + text + "(bc, pc); pc+=2; if ((int)bid>=bridge_count) return VM_STATE_EXCEPTION; bridges[bid](env,thiz,locals,stack,&sp,local_count,stack_cap,&vm_state); if (vm_state!=VM_STATE_OK) return vm_state; }";
    }

    static String emitMbaAddAlt(java.lang.String text) {
        return "unknown StackVM-B opcode 0x" + text;
    }

    /* Restored from BootstrapMethods #0 of aide/ILi/L10 -> lambda$buildCiscCases$2: getfield ioi.Io1OL, lreturn. */
    static java.util.function.ToLongFunction createEntryHashKeyExtractor() {
        return variantObj -> ((VmPolymorphicDispatcher.DispatcherHandlerEntry) variantObj).order();
    }

    /* Recovered signature: body restored from original bytecode with constants inlined. */
    static java.util.function.ToLongFunction createEntryHashKeyExtractor(OpcodePermutationTable text2) {
        // lambda$getPolymorphicDispatcher$0: variant id ^ run salt ^ inlined constant.
        return (java.lang.Object variantObj) -> {
            VmPolymorphicDispatcher.DispatcherHandlerEntry variant = (VmPolymorphicDispatcher.DispatcherHandlerEntry) variantObj;
            return variant.order() ^ text2.getSecondarySeed() ^ -1418883941946936970L;
        };
    }

    /* Recovered signature: body stripped from the protected build. */
    static java.util.function.ToLongFunction createEntryHashKeyExtractor(OpcodePermutationTable text2, long value) {
        // lambda$getPolymorphicDispatcher$1: same mix plus the captured seed, folded by o01IO.
        return (java.lang.Object variantObj) -> {
            VmPolymorphicDispatcher.DispatcherHandlerEntry variant = (VmPolymorphicDispatcher.DispatcherHandlerEntry) variantObj;
            return finalizeSplitMixWord(variant.order() ^ text2.getSecondarySeed() ^ value);
        };
    }

    /**
     * Native mixer: final fold of the dispatcher variant id.
     */
    static long finalizeSplitMixWord(long value) {
        long z = value;
        z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
        z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
        return z ^ (z >>> 31);
    }

    long emitMbaXor(long value) {
        long z = value;
        z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
        z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
        return z ^ (z >>> 31);
    }

    private record DispatcherHandlerEntry(int opcode, int canonicalOpcode, long order, String body,
                                          boolean fragmented) {


        /* Native helper from the protected build; body lives in the native image. */
        /* Native helper from the protected build; body lives in the native image. */
        /* Native helper from the protected build; body lives in the native image. */
        /* Native helper from the protected build; body lives in the native image. */
        /* Native helper from the protected build; body lives in the native image. */
        /* Recovered signature: body stripped from the protected build. */
        static int recordHashCode(VmPolymorphicDispatcher.DispatcherHandlerEntry dispatcherHandlerEntry) {
            return dispatcherHandlerEntry.hashCode();
        }

        /* Recovered signature: body stripped from the protected build. */
        static java.lang.String formatRecordString(VmPolymorphicDispatcher.DispatcherHandlerEntry dispatcherHandlerEntry) {
            return dispatcherHandlerEntry.toString();
        }

        /* Recovered signature: body stripped from the protected build. */
        static boolean checkRecordEquals(VmPolymorphicDispatcher.DispatcherHandlerEntry dispatcherHandlerEntry, java.lang.Object obj) {
            return dispatcherHandlerEntry.equals(obj);
        }
    }
}
