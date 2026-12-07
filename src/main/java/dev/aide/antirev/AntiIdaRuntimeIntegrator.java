package dev.aide.antirev;

import java.security.SecureRandom;

public class AntiIdaRuntimeIntegrator {
    private final AntiIdaProtectionTemplates.HandlerDuplicator stateValueSecondary;
    private final PolymorphicStringEmitter nameOrTag;
    private final CryptoDispatcherEmitter stateValue;
    private final SecureRandom secureRandom;
    private final long seedValue;

    public AntiIdaRuntimeIntegrator(long value) {
        this.seedValue = value;
        this.secureRandom = new SecureRandom(encodeLittleEndianLong(value));
        this.stateValue = new CryptoDispatcherEmitter(value, 256);
        this.nameOrTag = new PolymorphicStringEmitter(value ^ 81985529216486895L);
        this.stateValueSecondary = new AntiIdaProtectionTemplates.HandlerDuplicator(value, 4);
        this.noOpSeedHook(value);
    }

    static String emitMbaAdd(java.lang.String text) {
        return "vm_" + text;
    }

    /* Restored from BootstrapMethods #0 of aide/ILi/I1i: Integer.intValue:()I. */
    static java.util.function.ToIntFunction createUnboxIntFunction() {
        return (java.util.function.ToIntFunction<Integer>) Integer::intValue;
    }

    private String emitMainVmEntryPoint(String text) {
        StringBuilder sb = new StringBuilder();
        sb.append("// Main VM Entry Point\n");
        sb.append("void ").append(text).append("_vm_execute(\n");
        sb.append("    uint8_t *bytecode,\n");
        sb.append("    uint32_t bytecode_len,\n");
        sb.append("    int64_t *args,\n");
        sb.append("    uint32_t arg_count\n");
        sb.append(") {\n");
        sb.append("    // Initialize VM context\n");
        sb.append("    VFVMContext ctx = {0};\n");
        sb.append("    ctx.cookie = 0x").append(Long.toHexString(this.secureRandom.nextLong())).append("ULL;\n");
        sb.append("    ctx.path_hash = ctx.cookie;\n");
        sb.append("    ctx.reg_shadow = ctx.cookie ^ 0x").append(Long.toHexString(this.secureRandom.nextLong())).append("ULL;\n");
        sb.append("    \n");
        sb.append("    // Load arguments onto stack\n");
        sb.append("    for (uint32_t i = 0; i < arg_count && i < 512; i++) {\n");
        sb.append("        ctx.stack[ctx.sp++] = args[i];\n");
        sb.append("    }\n");
        sb.append("    \n");
        sb.append("    // Start dispatch loop\n");
        sb.append("    ").append(text).append("_dispatch_loop(\n");
        sb.append("        &ctx, bytecode, bytecode_len, NULL\n");
        sb.append("    );\n");
        sb.append("}\n\n");
        return sb.toString();
    }

    byte[] encodeLittleEndianLong(long value) {
        return java.nio.ByteBuffer.allocate(8)
                .order(java.nio.ByteOrder.LITTLE_ENDIAN).putLong(value).array();
    }

    private String emitMbaSubtract(String text) {
        StringBuilder sb = new StringBuilder();
        sb.append("// Opcode decoder - depends on VM state (flags, path, cookie)\n");
        sb.append("static inline uint8_t ").append(text).append("_decode_opcode(\n");
        sb.append("    uint8_t encrypted,\n");
        sb.append("    uint32_t vf,\n");
        sb.append("    uint64_t cookie,\n");
        sb.append("    uint16_t pc,\n");
        sb.append("    uint64_t path_hash\n");
        sb.append(") {\n");
        sb.append("    uint8_t op = encrypted;\n");
        sb.append("    \n");
        sb.append("    // Round 1: Mix virtual flags\n");
        sb.append("    op ^= (uint8_t)(vf & 0xFF);\n");
        sb.append("    \n");
        sb.append("    // Round 2: Position-dependent rotation\n");
        sb.append("    uint8_t rot = (uint8_t)(pc & 0x7);\n");
        sb.append("    op = (op >> rot) | (op << (8 - rot));\n");
        sb.append("    \n");
        sb.append("    // Round 3: Cookie mixing\n");
        sb.append("    op ^= (uint8_t)((cookie >> (pc % 64)) & 0xFF);\n");
        sb.append("    \n");
        sb.append("    // Round 4: Path hash influence\n");
        sb.append("    op ^= (uint8_t)(path_hash & 0xFF);\n");
        sb.append("    \n");
        long finalKey = this.secureRandom.nextInt(256);
        sb.append("    // Round 5: Final transformation\n");
        sb.append("    op -= 0x").append(Long.toHexString(finalKey)).append(";\n");
        sb.append("    \n");
        sb.append("    return op;\n");
        sb.append("}\n\n");
        return sb.toString();
    }

    private String emitDeadCodeHandlerForest(String text) {
        StringBuilder sb = new StringBuilder();
        sb.append("// Dead Code Forest - plausible but unreachable handlers\n");
        sb.append("// Ratio of real:dead = 1:3\n\n");
        for (int i = 0; i < 30; i++) {
            sb.append("static void __attribute__((unused)) ").append(text).append("_dead_").append(i).append("(VFVMContext *ctx, uint8_t *bc) {\n");
            switch (this.secureRandom.nextInt(5)) {
                case 0:
                    sb.append("    int64_t a = ctx->stack[ctx->sp - 2];\n");
                    sb.append("    int64_t b = ctx->stack[ctx->sp - 1];\n");
                    sb.append("    ctx->stack[ctx->sp - 2] = ((a * 0x").append(Long.toHexString(this.secureRandom.nextLong())).append("ULL) ^ (b >> ").append(this.secureRandom.nextInt(32)).append("));\n");
                    sb.append("    ctx->sp--;\n");
                    break;
                case 1:
                    sb.append("    uint16_t target = *(uint16_t*)&bc[ctx->pc];\n");
                    sb.append("    if (ctx->vf & 0x").append(Integer.toHexString(this.secureRandom.nextInt(4095))).append(") {\n");
                    sb.append("        ctx->pc = target;\n");
                    sb.append("    }\n");
                    break;
                case 2:
                    sb.append("    for (int i = 0; i < 8; i++) {\n");
                    sb.append("        ctx->stack[ctx->sp - 1] ^= (ctx->cookie >> (i * 8));\n");
                    sb.append("        ctx->stack[ctx->sp - 1] = (ctx->stack[ctx->sp - 1] << 7) | ((uint64_t)ctx->stack[ctx->sp - 1] >> 57);\n");
                    sb.append("    }\n");
                    break;
                case 3:
                    sb.append("    uint8_t r1 = bc[ctx->pc++];\n");
                    sb.append("    uint8_t r2 = bc[ctx->pc++];\n");
                    sb.append("    int64_t tmp = ctx->regs[r1];\n");
                    sb.append("    ctx->regs[r1] = ctx->regs[r2] ^ 0x").append(Long.toHexString(this.secureRandom.nextLong())).append("ULL;\n");
                    sb.append("    ctx->regs[r2] = tmp;\n");
                    break;
                case 4:
                    sb.append("    uint32_t nv = ctx->vf;\n");
                    sb.append("    nv ^= (uint32_t)(ctx->stack[ctx->sp - 1] & 0xFF);\n");
                    sb.append("    nv = (nv << 3) | (nv >> 29);\n");
                    sb.append("    ctx->vf = nv & 0x8D5;\n");
                    break;
            }
            sb.append("}\n\n");
        }
        return sb.toString();
    }

    private byte[] emitMbaBitAnd(byte[] bytes, long seed) {
        byte[] out = new byte[bytes.length];
        long key = seed;
        for (int i = 0; i < bytes.length; i++) {
            out[i] = (byte) (bytes[i] ^ (key & 0xFFL));
            key = (key * 0x5DEECE66DL + 11L) ^ (long) bytes[i];
        }
        return out;
    }

    public String emitMbaBitAnd(String text, byte[] bytes, String[] strings) {
        long methodKey = this.seedValue ^ (long) text.hashCode();
        String prefix = emitMbaAdd(Integer.toHexString(text.hashCode() & 0xFFFFFF));
        StringBuilder sb = new StringBuilder();
        java.util.Map<String, String> encryptedStrings = new java.util.HashMap<>();
        for (String s : strings) {
            encryptedStrings.put(s, this.nameOrTag.formatOutputText(s, methodKey ^ (long) s.hashCode()));
        }
        byte[] encryptedBytecode = this.emitMbaBitAnd(bytes, methodKey);
        int[] opcodes = this.emitMbaBitAnd(bytes);
        sb.append(this.emitMbaSubtract(prefix, opcodes));
        return sb.toString();
    }

    public String emitMbaSubtract(String text, int[] intArray) {
        StringBuilder sb = new StringBuilder();
        sb.append("// =======================================================================\n");
        sb.append("// Anti-IDA Protected VM Runtime for ").append(text).append("\n");
        sb.append("// Generated with ChimeraVMP 3.0 - Fight Against IDA Pro\n");
        sb.append("// =======================================================================\n\n");
        sb.append("#include <stdint.h>\n");
        sb.append("#include <string.h>\n");
        sb.append("#include <stdlib.h>\n\n");
        sb.append(this.emitRandomizedVmContextStruct(text)).append("\n");
        sb.append(this.emitMbaSubtract(text)).append("\n");
        sb.append(this.stateValue.emitCSnippet(text)).append("\n");
        sb.append(this.renderSemanticallyHandler(text, intArray)).append("\n");
        sb.append(this.nameOrTag.renderHashedStringVFVMContext()).append("\n");
        sb.append(this.nameOrTag.emitCSnippet(text)).append("\n");
        sb.append(this.nameOrTag.renderVerificationBecomes(text)).append("\n");
        sb.append(this.emitDeadCodeHandlerForest(text)).append("\n");
        sb.append(this.stateValue.emitDecoyHandlerTable(text)).append("\n");
        sb.append(this.emitMainVmEntryPoint(text));
        return sb.toString();
    }

    private String emitRandomizedVmContextStruct(String textAlt) {
        StringBuilder sb = new StringBuilder();
        sb.append("// VM Context - randomized layout per compilation\n");
        sb.append("typedef struct {\n");
        String[][] specs = new String[][]{
                {"uint32_t", "vf", "虚拟标志位"},
                {"int32_t", "sp", "栈指针"},
                {"uint16_t", "pc", "程序计数器"},
                {"uint64_t", "cookie", "方法cookie"},
                {"uint64_t", "path_hash", "路径哈希"},
                {"uint64_t", "reg_shadow", "寄存器影子"},
                {"int64_t", "stack[512]", "虚拟栈"},
                {"int64_t", "regs[256]", "虚拟寄存器"},
                {"uint8_t", "pollution_active", "污染模式"},
                {"uint64_t", "pollution_seed", "污染种子"},
                {"uint8_t", "exit_flag", "退出标志"}
        };
        java.util.List<String[]> fields = new java.util.ArrayList<>(java.util.Arrays.asList(specs));
        java.util.Collections.shuffle(fields, this.secureRandom);
        for (String[] field : fields) {
            if (this.secureRandom.nextInt(3) == 0) {
                int padSize = 8 + this.secureRandom.nextInt(24);
                sb.append("    uint8_t _pad").append(this.secureRandom.nextInt(1000)).append("[").append(padSize).append("];\n");
            }
            sb.append("    ").append(field[0]).append(" ").append(field[1]).append(";  // ").append(field[2]).append("\n");
        }
        sb.append("} VFVMContext;\n\n");
        return sb.toString();
    }

    private int[] emitMbaBitAnd(byte[] textAlt) {
        java.util.Set<Integer> set = new java.util.HashSet<>();
        for (byte b : textAlt) {
            set.add(b & 0xFF);
        }
        return set.stream().mapToInt(Integer::intValue).toArray();
    }

    private String renderSemanticallyHandler(String text, int[] values) {
        StringBuilder sb = new StringBuilder();
        sb.append("// Polymorphic Handler Region\n");
        sb.append("// Each opcode has 4 semantically equivalent variants\n");
        sb.append("// Variant selected at runtime based on VM state\n\n");
        sb.append(this.stateValueSecondary.emitSelectVariant(text, values.length)).append("\n");
        java.util.Map<Integer, java.util.List<String>> variantsMap = this.stateValueSecondary.formatOutputText("ctx", values);
        for (java.util.Map.Entry<Integer, java.util.List<String>> entry : variantsMap.entrySet()) {
            int op = entry.getKey();
            java.util.List<String> variants = entry.getValue();
            sb.append("// Opcode 0x").append(Integer.toHexString(op)).append(" - ").append(variants.size()).append(" variants\n");
            for (int i = 0; i < variants.size(); i++) {
                sb.append("static void ").append(text).append("_h_").append(Integer.toHexString(op)).append("_v").append(i).append("(VFVMContext *ctx, uint8_t *bc, uint32_t bc_len) {\n");
                sb.append(variants.get(i));
                sb.append("    // Update path hash\n");
                sb.append("    ctx->path_hash ^= 0x").append(Long.toHexString(this.secureRandom.nextLong())).append("ULL;\n");
                sb.append("    ctx->path_hash = (ctx->path_hash << 13) | (ctx->path_hash >> 51);\n");
                sb.append("}\n\n");
            }
        }
        sb.append("static void* ").append(text).append("_select_handler(\n");
        sb.append("    uint8_t opcode,\n");
        sb.append("    VFVMContext *ctx\n");
        sb.append(") {\n");
        sb.append("    uint8_t variant = ").append(text).append("_select_variant(\n");
        sb.append("        ctx->vf, ctx->pc, ctx->cookie, ctx->path_hash\n");
        sb.append("    );\n");
        sb.append("    \n");
        sb.append("    // Map opcode + variant to handler\n");
        sb.append("    // This is still a table, but it's small and variant adds complexity\n");
        sb.append("    static void* handlers[256][4] = { /* handler addresses */ };\n");
        sb.append("    \n");
        sb.append("    return handlers[opcode][variant];\n");
        sb.append("}\n\n");
        return sb.toString();
    }

    /**
     * 原版是 {@code ACC_NATIVE|SYNTHETIC} 的空壳方法：函数体只有
     * {@code inc dword [rip+全局计数器]} → 相位命中时调 DLL 内部反调试探针，**不读接收者、不调用任何 JNI**。
     *
     * <p>实测（{@code work/reports/noop-audit.md}）：快照宇宙覆盖 345 个 {@code aide/ILi} 类 / 1,163 个静态字段，
     * 每方法 366 次直接调用后 S0..S4 四段快照逐字段全等、异常 0、接收者字段变化 0，零状态接收者（{@code Unsafe}
     * 分配、未跑构造器）也一致；三组负控制（{@code L0.i1oo} 递增 {@code L0.Ii0}、反射改静态与 {@code final} 实例字段、
     * 推进接收者 {@code SecureRandom}）全部被同一套装置检出 —— 所以"没变化"不是装置失灵。
     *
     * <p>边界：原生侧每次调用仍会改模块内全局计数器、并按相位跑反调试检查，这两项在 JVM 堆外；本还原按设计丢弃，
     * 属于去混淆的预期效果，不是行为遗漏。
     */
    private void noOpSeedHook(long value) {
        // 无可观测副作用（见 javadoc）
    }
}
