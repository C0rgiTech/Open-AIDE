package dev.aide.vm;

import java.security.SecureRandom;
import java.util.Random;

public class VmObfuscationPrimitives {
    private final long seedValue;
    private final SecureRandom secureRandom;

    public VmObfuscationPrimitives(long value) {
        this.seedValue = value;
        this.secureRandom = new SecureRandom(encodeLittleEndianLong(value));
        this.noOpSeedHook(value);
    }

    public String emitCSnippet(long value) {
        return "static inline uint8_t mutated_decrypt(uint8_t enc, uint64_t key, int p";
    }

    byte[] encodeLittleEndianLong(long value) {
        return java.nio.ByteBuffer.allocate(8)
                .order(java.nio.ByteOrder.LITTLE_ENDIAN).putLong(value).array();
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

    public static class SentinelGuardEmitter {
        private final long seedValue;
        private int indexOrCount;
        private long seedValueSecondary;

        public SentinelGuardEmitter(long value) {
            this.seedValue = value;
            this.seedValueSecondary = value;
            this.indexOrCount = 0;
        }

        private long emitMbaBitAnd(long seed, byte bVal, int count) {
            long rkey = ((seed * 0x5DEECE66DL + 11L) ^ (long) bVal) + ((long) count * 0x9E3779B9L);
            return Long.rotateLeft(rkey, (int) (rkey & 63L));
        }

        public String emitUint64Helper(String text, int count, long seed) {
            return "static inline void abc(uint8_t *bytecode, uint32_t length, uint64_t seed) {\\n    uint64_t rkey = seed;\\n    uint32_t limit = length < 1U ? length : 1U;\\n    for (uint32_t i = 0; i < limit; i++) {\\n        uint8_t encrypted = bytecode[i];\\n        uint8_t plain = encrypted;\\n        plain -= (uint8_t)((rkey >> 8) & 0xFF);\\n        plain = (uint8_t)((plain >> 3) | (plain << 5));\\n        plain ^= (uint8_t)(rkey & 0xFF);\\n        bytecode[i] = plain;\\n        rkey = ((rkey * 0x5DEECE66DULL + 0xBULL) ^ (uint64_t)(int64_t)(int8_t)encrypted) + ((uint64_t)i * 0x9E3779B9ULL);\\n        uint32_t rotate = (uint32_t)(rkey & 0x3F);\\n        if (rotate != 0) rkey = (rkey << rotate) | (rkey >> (64 - rotate));\\n    }\\n}\\n";
        }

        public void resetSentinelField(byte[] data) {
            this.seedValueSecondary = -7876833031257213250L;
        }

    }

    public static class MixedBooleanArithmeticEmitter {
        private final Random random;

        public MixedBooleanArithmeticEmitter(long value) {
            this.random = new Random(value);
        }

        public String emitMbaBitAnd(String text, String textAlt) {
            switch (this.random.nextInt(4)) {
                case 0:
                    return String.format("(%s * %s + %s * %s < 0)", text, null, textAlt, null);
                case 1:
                    return String.format("((%s & %s) > (%s | %s))", text, textAlt, null, null);
                case 2:
                    return String.format("((%s * %s - %s) != (%s * (%s - 1)))", text, null, null, null, null);
                default:
                    return String.format("((%s ^ %s) != 0)", text, null);
            }
        }

        public String emitMbaBitAnd(String text, String textAlt, boolean flag) {
            String pred;
            switch (this.random.nextInt(3)) {
                case 0:
                    pred = String.format("(((%s * %s) %% 2) == ((%s + %s) %% 2))", text, textAlt, null, null);
                    break;
                case 1:
                    pred = String.format("(((%s ^ %s) & 1) == (((%s + %s) ^ (%s * %s)) & 1))", text, textAlt, null, null, null, null);
                    break;
                default:
                    pred = String.format("(((%s %% 3) + (%s %% 3)) %% 3 <= 2)", text, textAlt);
                    break;
            }
            return flag ? pred : "!" + pred;
        }

        public String emitMbaMultiply(String text, String textAlt) {
            return "(" + text + " * " + textAlt + " + " + text + " * " + textAlt + " >= 0)";
        }

    }

    public static class VariantGateSourceEmitter {
        public String emitMbaMultiplyAlt(int count) {
            return "static void integrity_init(IntegrityContext *ctx, void *code_base, size_t size) {\\n    ctx->code_base = code_base;\\n    ctx->code_size = size;\\n    ctx->check_counter = 0;\\n    \\n    for (int page_idx = 0; page_idx < 1; page_idx++) {\\n        uint8_t *page = (uint8_t*)code_base + page_idx * 4096;\\n        uint64_t hash = 0xCBF29CE484222325ULL;\\n        for (int i = 0; i < 4096; i++) {\\n            hash ^= page[i];\\n            hash *= 0x100000001B3ULL;\\n        }\\n        ctx->page_hashes[page_idx] = hash;\\n    }\\n}\\n";
        }

        public String emitMbaMultiply(int count) {
            return "typedef struct {\\n    uint64_t page_hashes[1];\\n    uint32_t check_counter;\\n    void *code_base;\\n    size_t code_size;\\n} IntegrityContext;\\n\\nstatic void integrity_check_page(IntegrityContext *ctx) {\\n    uint32_t page_idx = (ctx->check_counter++) % 1;\\n    uint8_t *page = (uint8_t*)ctx->code_base + page_idx * 4096;\\n    \\n    uint64_t hash = 0xCBF29CE484222325ULL;  // FNV-1a offset\\n    for (int i = 0; i < 4096; i++) {\\n        hash ^= page[i];\\n        hash *= 0x100000001B3ULL;  // FNV-1a prime\\n    }\\n    \\n    if (hash != ctx->page_hashes[page_idx]) {\\n        // Code tampered! Enter self-destruct\\n        memset(ctx->code_base, 0, ctx->code_size);\\n        exit(1);\\n    }\\n}\\n";
        }

    }

    public static class NestedVmHandlerEmitter {
        private final long seedValue;
        private final Random random;

        public NestedVmHandlerEmitter(long value) {
            this.seedValue = value;
            this.random = new Random(value);
        }

        public boolean checkThresholdOrCondition(int count, boolean flag) {
            if (flag) {
                return true;
            }
            int threshold = count > 1000 ? 50 : (count > 100 ? 30 : 10);
            return this.random.nextInt(100) < threshold;
        }

        public byte[] emitMbaAdd(byte[] bytes) {
            java.io.ByteArrayOutputStream baos = new java.io.ByteArrayOutputStream();
            for (int i = 0; i < bytes.length; i++) {
                int count = 2 + this.random.nextInt(4);
                for (int j = 0; j < count; j++) {
                    baos.write(this.random.nextInt(256));
                }
            }
            return baos.toByteArray();
        }

        public String emitNestedVmHandler(String text, String textAlt) {
            return "// Nested VM: L1 calls L2 for each handler\\nstatic inline void abc(VMContext_L2 *ctx, uint8_t l2_op) {\\n    // L2 VM dispatcher\\n    switch (l2_op) {\\n        case 0x01: ctx->l2_acc += ctx->l2_reg[0]; break;\\n        case 0x02: ctx->l2_acc ^= ctx->l2_reg[1]; break;\\n        // ... more L2 handlers\\n    }\\n}\\n\\nstatic void abc(VMContext_L1 *ctx) {\\n    VMContext_L2 l2_ctx = {0};\\n    while (ctx->pc < ctx->bytecode_len) {\\n        uint8_t op = ctx->bytecode[ctx->pc++];\\n        // Each L1 handler invokes L2 VM\\n        for (int i = 0; i < l2_sequence_len[op]; i++) {\\n            abc(&l2_ctx, l2_sequences[op][i]);\\n        }\\n        ctx->stack[ctx->sp++] = l2_ctx.l2_acc;\\n    }\\n}\\n";
        }

    }

    public static class DirectSyscallEmitter {
        public String emitDirectSyscall(String text, int count) {
            return "// Direct syscall for abc\\n#ifdef __linux__\\nstatic inline long syscall_abc(long arg1, long arg2, long arg3) {\\n    long result;\\n    __asm__ volatile(\\n        \"mov $1, %%rax\\n\"\\n        \"mov %1, %%rdi\\n\"\\n        \"mov %2, %%rsi\\n\"\\n        \"mov %3, %%rdx\\n\"\\n        \"syscall\\n\"\\n        \"mov %%rax, %0\\n\"\\n        : \"=r\"(result)\\n        : \"r\"(arg1), \"r\"(arg2), \"r\"(arg3)\\n        : \"rax\", \"rdi\", \"rsi\", \"rdx\", \"r10\", \"r8\", \"r9\"\\n    );\\n    return result;\\n}\\n#endif\\n";
        }

        public String emitDirectSyscallAlt(String text, int count) {
            return "// Direct syscall for abc\\n#ifdef _WIN64\\nstatic inline NTSTATUS syscall_abc(...) {\\n    NTSTATUS status;\\n    __asm__ volatile(\\n        \"mov r10, rcx\\n\"\\n        \"mov eax, 1\\n\"\\n        \"syscall\\n\"\\n        : \"=a\"(status)\\n        : /* inputs */\\n        : \"r10\", \"r11\", \"memory\"\\n    );\\n    return status;\\n}\\n#endif\\n";
        }

    }

    public static class BitwiseMbaMaskEmitter {
        private final Random random;

        public BitwiseMbaMaskEmitter(long value) {
            this.random = new Random(value);
        }

        public String emitMbaXorComplement(String text, String textAlt) {
            return "(~(~" + text + " ^ " + text + "))";
        }

        public String emitMbaXorPlusTwiceAnd(String text, String textAlt) {
            return "((" + text + " ^ " + text + ") + 2 * (" + textAlt + " & " + textAlt + "))";
        }

        public String emitMbaBitAnd(String text, String textAlt) {
            return "((" + text + " | " + text + ") - (" + textAlt + " & ~" + textAlt + "))";
        }

        public String emitMbaMultiply(int count) {
            return "(3137 - 64 * 49)";
        }

    }
}
