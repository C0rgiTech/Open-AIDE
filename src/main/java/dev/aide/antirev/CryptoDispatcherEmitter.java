package dev.aide.antirev;

import java.security.SecureRandom;
import java.util.List;
import java.util.Map;

public class CryptoDispatcherEmitter {
    private final int indexOrCountSecondary;
    private final int indexOrCount;
    private final SecureRandom secureRandom;
    private final long seedValue;

    public CryptoDispatcherEmitter(long value, int count) {
        this.seedValue = value;
        this.secureRandom = new SecureRandom(encodeLittleEndianLong(value));
        this.indexOrCount = count;
        this.indexOrCountSecondary = 256 + this.secureRandom.nextInt(512);
        this.noOpSeedHook(value, count);
    }

    public String emitCSnippet(String text) {
        StringBuilder sb = new StringBuilder();
        sb.append("// Cryptographic Dispatcher - No handler table\n");
        sb.append("// Handler addresses computed at runtime via cryptographic mixing\n\n");
        sb.append("typedef struct {\n");
        sb.append("    uint64_t dispatch_key;      // 当前调度密钥\n");
        sb.append("    uint64_t key_chain;         // 密钥链状态\n");
        sb.append("    uint64_t handler_base;      // Handler代码段基址\n");
        sb.append("    uint32_t handler_stride;    // Handler间距\n");
        sb.append("    uint32_t handler_count;     // Handler总数\n");
        sb.append("} DispatchState_").append(text).append(";\n\n");
        sb.append(this.emitUpdateKeyChainInline(text));
        sb.append(this.emitComputeHandlerInline(text));
        sb.append(this.emitVfVmDispatchLoop(text));
        return sb.toString();
    }

    public String emitDecoyHandlerTable(String text) {
        StringBuilder sb = new StringBuilder();
        sb.append("// Anti-IDA Enhancements\n\n");
        sb.append("// Decoy: Fake handler table (never actually used)\n");
        sb.append("static void* ").append(text).append("_fake_table[256] = {\n");
        for (int i = 0; i < 256; i++) {
            sb.append("    (void*)0x").append(Long.toHexString(this.secureRandom.nextLong() & 281474976710655L));
            if (i < 255) {
                sb.append(",");
            }
            if (i % 4 == 3) {
                sb.append("\n");
            }
        }
        sb.append("};\n\n");
        sb.append("// Decoy: Fake switch dispatcher (dead code)\n");
        sb.append("static void __attribute__((unused)) ").append(text).append("_fake_dispatcher(uint8_t op) {\n");
        sb.append("    switch(op) {\n");
        for (int i = 0; i < 10; i++) {
            sb.append("        case 0x").append(Integer.toHexString(this.secureRandom.nextInt(256))).append(":\n");
            sb.append("            // Fake handler\n");
            sb.append("            break;\n");
        }
        sb.append("        default: break;\n");
        sb.append("    }\n");
        sb.append("}\n\n");
        sb.append("// Decoy: Multiple fake handler computation functions\n");
        for (int i = 0; i < 3; i++) {
            sb.append("static void* __attribute__((unused)) ").append(text).append("_fake_compute_").append(i).append("(uint8_t op, uint64_t key) {\n");
            sb.append("    uint64_t h = key ^ (op * 0x").append(Long.toHexString(this.secureRandom.nextLong())).append("ULL);\n");
            sb.append("    h ^= h >> 31;\n");
            sb.append("    return (void*)h;\n");
            sb.append("}\n\n");
        }
        return sb.toString();
    }

    byte[] encodeLittleEndianLong(long value) {
        return java.nio.ByteBuffer.allocate(8)
                .order(java.nio.ByteOrder.LITTLE_ENDIAN).putLong(value).array();
    }

    private String emitComputeHandlerInline(String text) {
        StringBuilder sb = new StringBuilder();
        sb.append("static inline void* ").append(text).append("_compute_handler(\n");
        sb.append("    DispatchState_").append(text).append(" *ds,\n");
        sb.append("    uint8_t opcode,\n");
        sb.append("    uint32_t vflags,\n");
        sb.append("    uint16_t pc,\n");
        sb.append("    uint64_t cookie\n");
        sb.append(") {\n");
        sb.append("    // Update key chain first\n");
        sb.append("    ").append(text).append("_update_key_chain(ds, opcode, vflags, pc, cookie);\n");
        sb.append("    \n");
        sb.append("    // Compute handler index via multi-stage mixing\n");
        sb.append("    uint64_t mix = ds->dispatch_key;\n");
        sb.append("    \n");
        sb.append("    // Stage 1: Opcode expansion with key dependency\n");
        long k1 = this.computeLongResult();
        sb.append("    uint64_t expanded = (uint64_t)opcode * 0x").append(Long.toHexString(k1)).append("ULL;\n");
        sb.append("    expanded ^= (ds->key_chain >> ((opcode & 0x3F)));\n");
        sb.append("    mix ^= expanded;\n");
        sb.append("    \n");
        sb.append("    // Stage 2: Virtual flags influence\n");
        sb.append("    uint64_t vf_contrib = (uint64_t)vflags;\n");
        sb.append("    vf_contrib ^= (vf_contrib << 15) | (vf_contrib >> 49);\n");
        sb.append("    vf_contrib *= 0x").append(Long.toHexString(this.computeLongResult())).append("ULL;\n");
        sb.append("    mix ^= vf_contrib;\n");
        sb.append("    \n");
        sb.append("    // Stage 3: Position-dependent scrambling\n");
        sb.append("    uint64_t pos_mix = ((uint64_t)pc * 0x").append(Long.toHexString(this.secureRandom.nextLong() | 1L)).append("ULL);\n");
        sb.append("    pos_mix ^= cookie;\n");
        sb.append("    mix = (mix + pos_mix) ^ (mix * pos_mix);\n");
        sb.append("    \n");
        sb.append("    // Stage 4: Final avalanche\n");
        sb.append("    mix ^= mix >> 33;\n");
        sb.append("    mix *= 0x").append(Long.toHexString(this.computeLongResult())).append("ULL;\n");
        sb.append("    mix ^= mix >> 29;\n");
        sb.append("    mix *= 0x").append(Long.toHexString(this.computeLongResult())).append("ULL;\n");
        sb.append("    mix ^= mix >> 32;\n");
        sb.append("    \n");
        sb.append("    // Map to valid handler index\n");
        sb.append("    uint32_t handler_idx = (uint32_t)(mix % ds->handler_count);\n");
        sb.append("    \n");
        sb.append("    // Non-linear address calculation\n");
        sb.append("    uint64_t addr = ds->handler_base;\n");
        sb.append("    addr += (uint64_t)handler_idx * ds->handler_stride;\n");
        sb.append("    \n");
        sb.append("    // Low-bit scrambling while maintaining alignment\n");
        sb.append("    uint64_t scramble = (mix >> 32) & 0xFF0ULL;  // Keep 4-byte aligned\n");
        sb.append("    addr ^= scramble;\n");
        sb.append("    addr &= ~0xFULL;  // Ensure 16-byte alignment\n");
        sb.append("    \n");
        sb.append("    return (void*)addr;\n");
        sb.append("}\n\n");
        return sb.toString();
    }

    long computeLongResult() {
        return this.secureRandom.nextLong() | 0x8000000000000001L;
    }

    private String emitUpdateKeyChainInline(String text) {
        StringBuilder sb = new StringBuilder();
        sb.append("static inline void ").append(text).append("_update_key_chain(\n");
        sb.append("    DispatchState_").append(text).append(" *ds, \n");
        sb.append("    uint8_t opcode, \n");
        sb.append("    uint32_t vflags, \n");
        sb.append("    uint16_t pc,\n");
        sb.append("    uint64_t cookie\n");
        sb.append(") {\n");
        long k1 = this.computeLongResult();
        long k2 = this.computeLongResult();
        long k3 = this.computeLongResult();
        long k4 = this.computeLongResult();
        sb.append("    // Round 1: Mix opcode\n");
        sb.append("    uint64_t h = ds->dispatch_key;\n");
        sb.append("    h ^= (uint64_t)opcode * 0x").append(Long.toHexString(k1)).append("ULL;\n");
        sb.append("    h = (h << 31) | (h >> 33);\n");
        sb.append("    h *= 0x").append(Long.toHexString(k2)).append("ULL;\n");
        sb.append("    \n");
        sb.append("    // Round 2: Mix virtual flags\n");
        sb.append("    h ^= ((uint64_t)vflags << 16) ^ 0x").append(Long.toHexString(k3)).append("ULL;\n");
        sb.append("    h ^= h >> 29;\n");
        sb.append("    h *= 0x").append(Long.toHexString(this.computeLongResult())).append("ULL;\n");
        sb.append("    \n");
        sb.append("    // Round 3: Mix PC and cookie\n");
        sb.append("    h ^= ((uint64_t)pc * 0x9E3779B97F4A7C15ULL) ^ cookie;\n");
        sb.append("    h ^= h >> 27;\n");
        sb.append("    h *= 0x").append(Long.toHexString(k4)).append("ULL;\n");
        sb.append("    \n");
        sb.append("    // Update chain state\n");
        sb.append("    ds->key_chain = (ds->key_chain << 13) ^ (ds->key_chain >> 51) ^ h;\n");
        sb.append("    ds->dispatch_key = h;\n");
        sb.append("}\n\n");
        return sb.toString();
    }

    private String emitVfVmDispatchLoop(String text) {
        StringBuilder sb = new StringBuilder();
        sb.append("static void ").append(text).append("_dispatch_loop(\n");
        sb.append("    VFVMContext *ctx,\n");
        sb.append("    uint8_t *bytecode,\n");
        sb.append("    uint32_t bytecode_len,\n");
        sb.append("    void *handler_region_start\n");
        sb.append(") {\n");
        sb.append("    // Initialize dispatch state\n");
        sb.append("    DispatchState_").append(text).append(" ds;\n");
        sb.append("    ds.dispatch_key = ctx->cookie ^ 0x").append(Long.toHexString(this.secureRandom.nextLong())).append("ULL;\n");
        sb.append("    ds.key_chain = ds.dispatch_key;\n");
        sb.append("    ds.handler_base = (uint64_t)handler_region_start;\n");
        sb.append("    ds.handler_stride = ").append(this.indexOrCountSecondary).append(";\n");
        sb.append("    ds.handler_count = ").append(this.indexOrCount).append(";\n");
        sb.append("    \n");
        sb.append("    // Dispatch loop - no switch, no table lookup\n");
        sb.append("    while (ctx->pc < bytecode_len) {\n");
        sb.append("        // Decode opcode (may involve flags-dependent decryption)\n");
        sb.append("        uint8_t encrypted_op = bytecode[ctx->pc];\n");
        sb.append("        uint8_t opcode = ").append(text).append("_decode_opcode(\n");
        sb.append("            encrypted_op, ctx->vf, ctx->cookie, ctx->pc, ctx->path_hash\n");
        sb.append("        );\n");
        sb.append("        \n");
        sb.append("        // Compute handler address cryptographically\n");
        sb.append("        void *handler = ").append(text).append("_compute_handler(\n");
        sb.append("            &ds, opcode, ctx->vf, ctx->pc, ctx->cookie\n");
        sb.append("        );\n");
        sb.append("        \n");
        sb.append("        // Execute handler via function pointer\n");
        sb.append("        typedef void (*handler_fn_t)(VFVMContext*, uint8_t*, uint32_t);\n");
        sb.append("        ((handler_fn_t)handler)(ctx, bytecode, bytecode_len);\n");
        sb.append("        \n");
        sb.append("        // Check for VM exit condition\n");
        sb.append("        if (ctx->exit_flag) break;\n");
        sb.append("    }\n");
        sb.append("}\n\n");
        return sb.toString();
    }

    public String emitCSnippet(String text, List<String> list) {
        StringBuilder sb = new StringBuilder();
        sb.append("// Threaded Interpreter - handlers chain directly\n");
        sb.append("#ifdef __GNUC__\n\n");
        sb.append("static void ").append(text).append("_threaded_dispatch(\n");
        sb.append("    VFVMContext *ctx,\n");
        sb.append("    uint8_t *bytecode,\n");
        sb.append("    uint32_t bytecode_len\n");
        sb.append(") {\n");
        sb.append("    DispatchState_").append(text).append(" ds;\n");
        sb.append("    ds.dispatch_key = ctx->cookie;\n");
        sb.append("    ds.key_chain = ds.dispatch_key;\n");
        sb.append("    \n");
        sb.append("    uint8_t op = ").append(text).append("_decode_opcode(\n");
        sb.append("        bytecode[ctx->pc], ctx->vf, ctx->cookie, ctx->pc, ctx->path_hash\n");
        sb.append("    );\n");
        sb.append("    void *target = ").append(text).append("_compute_handler(\n");
        sb.append("        &ds, op, ctx->vf, ctx->pc, ctx->cookie\n");
        sb.append("    );\n");
        sb.append("    goto *target;\n");
        sb.append("    \n");
        sb.append("    // Handler implementations with direct threading\n");
        sb.append("    // Each handler ends with: goto *next_handler;\n");
        sb.append("    \n");
        for (String h : list) {
            sb.append("    ").append(h).append(":\n");
            sb.append("        // Handler implementation for ").append(h).append("\n");
            sb.append("        // ...\n");
            sb.append("        ctx->pc++;\n");
            sb.append("        if (ctx->pc >= bytecode_len) return;\n");
            sb.append("        op = ").append(text).append("_decode_opcode(\n");
            sb.append("            bytecode[ctx->pc], ctx->vf, ctx->cookie, ctx->pc, ctx->path_hash\n");
            sb.append("        );\n");
            sb.append("        target = ").append(text).append("_compute_handler(\n");
            sb.append("            &ds, op, ctx->vf, ctx->pc, ctx->cookie\n");
            sb.append("        );\n");
            sb.append("        goto *target;\n");
            sb.append("    \n");
        }
        sb.append("}\n\n");
        sb.append("#endif // __GNUC__\n");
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
    private void noOpSeedHook(long value, int count) {
        // 无可观测副作用（见 javadoc）
    }

    public static class DispatcherConfig {
        private final Map<Integer, String> mappings;
        private final long seedValue;

        public DispatcherConfig(Map<Integer, String> map, long seed) {
            this.mappings = map;
            this.seedValue = seed;
        }

        public Map<String, Integer> formatOutputText() {
            Map<String, Integer> result = new java.util.LinkedHashMap<>();
            List<String> names = new java.util.ArrayList<>(new java.util.HashSet<>(this.mappings.values()));
            java.util.Collections.sort(names);
            int offset = 0;
            for (String name : names) {
                result.put(name, offset);
                offset += 256 + (name.hashCode() & 511);
            }
            return result;
        }


    }
}
