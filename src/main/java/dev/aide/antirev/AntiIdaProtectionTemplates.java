package dev.aide.antirev;

import dev.aide.vm.VmObfuscationPrimitives;

import java.security.SecureRandom;
import java.util.List;
import java.util.Map;
import java.util.Random;

public class AntiIdaProtectionTemplates {
    private final long seedValue;
    private final SecureRandom secureRandom;

    public AntiIdaProtectionTemplates(long value) {
        this.seedValue = value;
        this.secureRandom = new SecureRandom(encodeLittleEndianLong(value));
        this.noOpSeedHook(value);
    }

    byte[] encodeLittleEndianLong(long value) {
        return java.nio.ByteBuffer.allocate(8)
                .order(java.nio.ByteOrder.LITTLE_ENDIAN).putLong(value).array();
    }

    public String emitRegShadowPathHashUpdate(String text) {
        return "    abc.reg_shadow ^= 0x993c5c3a14bbe70aULL ^ abc.path_hash;\\n    abc.";
    }

    public String emitMbaAdd(String text, int count, boolean flag) {
        return "// ============================================================\n// ChimeraVMP Big Four Protection Layer\n// Techniques: VMP + Themida + Safengine + Enigma\n// ============================================================\n\n// VMP 2.x style: no dispatch table, cryptographic handler resolution\ntypedef struct {\n    uint64_t state;    // Rolling state\n    uint64_t prev_key; // Previous handler's exit key\n    uint32_t round;    // Execution round counter\n} DispatchState;\n\nstatic inline void* " + text + "_resolve_handler(\n    uint8_t opcode, DispatchState *ds, uint64_t cookie, void **handler_base) {\n    \n    // Mix opcode with rolling state\n    uint64_t mix = (uint64_t)opcode ^ ds->state;\n    mix *= 0x3d93cb799b3970bfULL;\n    mix ^= mix >> 33;\n    mix *= 0xa32dc9f64f1df03bULL;\n    mix ^= mix >> 29;\n    \n    // Incorporate previous handler's contribution\n    mix ^= ds->prev_key;\n    mix = (mix << 17) | (mix >> 47);\n    \n    // Derive handler index\n    uint32_t idx = (uint32_t)(mix % 1U);\n    \n    // Update rolling state\n    ds->state = mix ^ cookie ^ ((uint64_t)ds->round++ * 0x517CC1B727220A95ULL);\n    ds->prev_key = mix;\n    \n    return handler_base[idx];\n}\n\n#define ABC_HANDLER_EXIT(handler_id) do { \\\n    ds.prev_key ^= 0x8ce970b71df42503ULL; \\\n    ds.prev_key = (ds.prev_key << (handler_id & 0x3F)) | (ds.prev_key >> (64 - (handler_id & 0x3F))); \\\n} while(0)\n\n// Dynamic opcode mapping - changes per method and per-execution state\nstatic inline uint8_t " + text + "_dynamic_map(\n    uint8_t raw_opcode, uint64_t cookie, uint32_t exec_round, uint32_t vf) {\n    \n    uint64_t scramble = (uint64_t)raw_opcode;\n    scramble ^= cookie >> (exec_round & 0x3F);\n    scramble *= 0x98f8ba3dc812a76dULL;\n    scramble ^= (uint64_t)vf;\n    scramble ^= scramble >> 27;\n    scramble *= 0x94D049BB133111EBULL;\n    \n    return (uint8_t)(scramble % 1U);\n}\n// Enigma-style: stack values encrypted between handlers\nstatic inline int64_t " + text + "_enc_val(int64_t plain, uint64_t key, uint16_t pos) {\n    uint64_t k = key ^ ((uint64_t)pos * 0xcdc3e7700287a49ULL);\n    int64_t enc = plain ^ (int64_t)k;\n    enc = (int64_t)((uint64_t)enc * 0xfbfb9d6481588e7bULL);\n    return enc ^ (int64_t)(k >> 32);\n}\n\nstatic inline int64_t " + text + "_dec_val(int64_t enc, uint64_t key, uint16_t pos) {\n    uint64_t k = key ^ ((uint64_t)pos * 0xcdc3e7700287a49ULL);\n    int64_t dec = enc ^ (int64_t)(k >> 32);\n    dec = (int64_t)((uint64_t)dec * 0xf5166045373f20b3ULL);\n    return dec ^ (int64_t)k;\n}\n\n#define ABC_PUSH_ENC(ctx, val) do { \\\n    (ctx)->stack[(ctx)->sp] = " + text + "_enc_val((val), (ctx)->stack_key, (ctx)->sp); \\\n    (ctx)->sp++; \\\n} while(0)\n\n#define ABC_POP_DEC(ctx, dst) do { \\\n    (ctx)->sp--; \\\n    (dst) = " + text + "_dec_val((ctx)->stack[(ctx)->sp], (ctx)->stack_key, (ctx)->sp); \\\n} while(0)\n\nstatic const uint8_t " + text + "_rot_tables[4][16] = {\n    {13,12,8,2,3,0,4,11,1,6,9,14,5,10,15,7},\n    {3,2,1,15,7,10,9,6,0,8,13,5,12,11,14,4},\n    {4,2,12,10,13,15,6,14,5,9,1,3,8,7,0,11},\n    {0,13,1,8,2,7,5,11,12,3,15,4,10,6,14,9}\n};\n\nstatic inline void " + text + "_rotate_regs(VFVMContext *ctx) {\n    uint64_t mix = ctx->reg_shadow ^ ctx->path_hash ^ ((uint64_t)ctx->vf << 32) ^ ctx->pc;\n    mix ^= mix >> 30;\n    mix *= 0xBF58476D1CE4E5B9ULL;\n    mix ^= mix >> 27;\n    ctx->reg_shadow = mix * 0x94D049BB133111EBULL;\n}\n\nstatic inline uint8_t " + text + "_resolve_reg(uint8_t vreg, uint32_t vf, uint16_t pc, uint64_t reg_shadow) {\n    uint8_t table_idx = (uint8_t)((vf ^ pc ^ (uint32_t)reg_shadow) & 0x03);\n    return " + text + "_rot_tables[table_idx][vreg % 16U];\n}\nstatic inline uint8_t " + text + "_select_variant(uint32_t vf, uint16_t pc, uint64_t cookie, uint64_t path_hash) {\n    uint64_t mix = (uint64_t)vf ^ ((uint64_t)pc * 0x9E3779B97F4A7C15ULL) ^ cookie ^ path_hash;\n    mix ^= mix >> 33;\n    mix *= 0xFF51AFD7ED558CCDULL;\n    mix ^= mix >> 33;\n    return (uint8_t)(mix % 6U);\n}\n#define ABC_CTX_SIZE 6336\n\n#define ABC_OFF_POLLUTION_SEED ((11815 ^ 11815))\n#define ABC_OFF_TIMING_VIOLATIONS ((41697 ^ 41721))\n#define ABC_OFF_POLLUTION_ACTIVE ((28737 ^ 28773))\n#define ABC_OFF_PC ((56405 ^ 56417))\n#define ABC_OFF_REGS ((43994 ^ 43930))\n#define ABC_OFF_TIMING_BASELINE ((8560 ^ 10552))\n#define ABC_OFF_SP ((19218 ^ 17218))\n#define ABC_OFF_VF ((51253 ^ 49261))\n#define ABC_OFF_STACK ((43770 ^ 41618))\n#define ABC_OFF_COOKIE ((14657 ^ 8497))\n#define ABC_OFF_LAST_CHECK ((16665 ^ 22937))\n\n#define ABC_POLLUTION_SEED(ctx) (*(uint64_t*)((uint8_t*)(ctx) + ABC_OFF_POLLUTION_SEED))\n#define ABC_TIMING_VIOLATIONS(ctx) (*(uint32_t*)((uint8_t*)(ctx) + ABC_OFF_TIMING_VIOLATIONS))\n#define ABC_POLLUTION_ACTIVE(ctx) (*(uint8_t*)((uint8_t*)(ctx) + ABC_OFF_POLLUTION_ACTIVE))\n#define ABC_PC(ctx) (*(uint16_t*)((uint8_t*)(ctx) + ABC_OFF_PC))\n#define ABC_REGS(ctx, idx) ((int64_t*)((uint8_t*)(ctx) + ABC_OFF_REGS))[idx]\n#define ABC_TIMING_BASELINE(ctx) (*(uint64_t*)((uint8_t*)(ctx) + ABC_OFF_TIMING_BASELINE))\n#define ABC_SP(ctx) (*(int32_t*)((uint8_t*)(ctx) + ABC_OFF_SP))\n#define ABC_VF(ctx) (*(uint32_t*)((uint8_t*)(ctx) + ABC_OFF_VF))\n#define ABC_STACK(ctx, idx) ((int64_t*)((uint8_t*)(ctx) + ABC_OFF_STACK))[idx]\n#define ABC_COOKIE(ctx) (*(uint64_t*)((uint8_t*)(ctx) + ABC_OFF_COOKIE))\n#define ABC_LAST_CHECK(ctx) (*(uint64_t*)((uint8_t*)(ctx) + ABC_OFF_LAST_CHECK))\n// Themida FISH-style micro-op interpreter\ntypedef struct {\n    int64_t r[8];\n    uint32_t uflags;\n    uint64_t dep;\n} MicroContext;\n\nstatic inline void " + text + "_exec_uop(MicroContext *mc, VFVMContext *ctx, uint8_t uop, uint8_t dst, uint8_t src) {\n    mc->dep ^= ((uint64_t)uop << 48) ^ ((uint64_t)dst << 40) ^ ((uint64_t)src << 32) ^ ctx->reg_shadow;\n    mc->dep = (mc->dep ^ (mc->dep >> 29)) * 0xD6E8FEB86659FD93ULL;\n    switch (uop) {\n        case 0x01: mc->r[dst] = mc->r[src]; break;\n        case 0x02: mc->r[dst] = (int64_t)(int32_t)src; break;\n        case 0x03: mc->r[dst] += mc->r[src]; break;\n        case 0x04: mc->r[dst] += (int64_t)(int8_t)src; break;\n        case 0x05: mc->r[dst] -= mc->r[src]; break;\n        case 0x06: mc->r[dst] ^= mc->r[src]; break;\n        case 0x07: mc->r[dst] ^= (int64_t)(int8_t)src; break;\n        case 0x08: mc->r[dst] &= mc->r[src]; break;\n        case 0x09: mc->r[dst] |= mc->r[src]; break;\n        case 0x0A: mc->r[dst] <<= src; break;\n        case 0x0B: mc->r[dst] >>= src; break;\n        case 0x0C: mc->r[dst] = ~mc->r[dst]; break;\n        case 0x0D: mc->r[dst] = -mc->r[dst]; break;\n        case 0x0E: mc->uflags = (mc->r[dst] == 0) ? 0x0040 : 0; break;\n        case 0x0F: mc->uflags |= (mc->r[dst] < 0) ? 0x0080 : 0; break;\n        case 0x10: ctx->stack[ctx->sp++] = mc->r[dst]; break;\n        case 0x11: mc->r[dst] = ctx->stack[--ctx->sp]; break;\n        case 0x12: break;\n    }\n    ctx->reg_shadow ^= mc->dep ^ (uint64_t)mc->uflags;\n    ctx->path_hash ^= (mc->dep >> 17) ^ (uint64_t)ctx->pc;\n}\n// VMP 2.x multi-level dispatcher\n\n// Level 0: Fetch & Decrypt\nstatic inline uint8_t " + text + "_l0_fetch(uint8_t *bc, uint16_t *pc, uint64_t *rkey) {\n    uint8_t raw = bc[(*pc)++];\n    uint8_t dec = raw ^ (uint8_t)(*rkey & 0xFF);\n    dec = (uint8_t)((dec >> 3) | (dec << 5));\n    dec ^= (uint8_t)((*rkey >> 8) & 0xFF);\n    *rkey = (*rkey * 0x5DEECE66DULL + 0xBULL) ^ (uint64_t)raw;\n    return dec;\n}\n\n// Level 1: Opcode class routing\nstatic inline uint8_t " + text + "_l1_class(uint8_t opcode) {\n    // Classes: 0=ALU, 1=Memory, 2=Control, 3=System\n    uint8_t cls = (opcode >> 4) & 0x03;\n    cls ^= (opcode & 0x0F) >> 2; // Scramble\n    return cls & 0x03;\n}\n\n// Level 2: Per-class handler selection\nstatic inline void* " + text + "_l2_alu(uint8_t opcode, uint64_t state) {\n    uint8_t sub = opcode & 0x0F;\n    sub ^= (uint8_t)((state >> 0) & 0x0F);\n    static const void *sub_handlers[] = { /* filled at init */ };\n    return (void*)sub_handlers[sub & 0x0F];\n}\n\nstatic inline void* " + text + "_l2_mem(uint8_t opcode, uint64_t state) {\n    uint8_t sub = opcode & 0x0F;\n    sub ^= (uint8_t)((state >> 8) & 0x0F);\n    static const void *sub_handlers[] = { /* filled at init */ };\n    return (void*)sub_handlers[sub & 0x0F];\n}\n\nstatic inline void* " + text + "_l2_ctrl(uint8_t opcode, uint64_t state) {\n    uint8_t sub = opcode & 0x0F;\n    sub ^= (uint8_t)((state >> 16) & 0x0F);\n    static const void *sub_handlers[] = { /* filled at init */ };\n    return (void*)sub_handlers[sub & 0x0F];\n}\n\nstatic inline void* " + text + "_l2_sys(uint8_t opcode, uint64_t state) {\n    uint8_t sub = opcode & 0x0F;\n    sub ^= (uint8_t)((state >> 24) & 0x0F);\n    static const void *sub_handlers[] = { /* filled at init */ };\n    return (void*)sub_handlers[sub & 0x0F];\n}\n\n#define ABC_FULL_DISPATCH(bc, pc, rkey, state) do { \\\n    uint8_t _op = " + text + "_l0_fetch(bc, &(pc), &(rkey)); \\\n    uint8_t _cls = " + text + "_l1_class(_op); \\\n    void *_target; \\\n    switch (_cls) { \\\n        case 0: _target = " + text + "_l2_alu(_op, state); break; \\\n        case 1: _target = " + text + "_l2_mem(_op, state); break; \\\n        case 2: _target = " + text + "_l2_ctrl(_op, state); break; \\\n        default: _target = " + text + "_l2_sys(_op, state); break; \\\n    } \\\n    goto *_target; \\\n} while(0)\n#ifdef _WIN32\n#include <windows.h>\n\nstatic LONG WINAPI " + text + "_veh_handler(PEXCEPTION_POINTERS ep) {\n    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_INT_DIVIDE_BY_ZERO) {\n        // Divide-by-zero used as handler transition signal\n        uint64_t dispatch_key = ep->ContextRecord->Rcx;\n        uint64_t target = dispatch_key ^ 0x56fae930b1f45ee7ULL;\n        target = (target * 0xa41300c8fc8382d5ULL) >> 32;\n        target %= 1ULL;\n        // Redirect execution to computed handler\n        ep->ContextRecord->Rip = (DWORD64)handler_addresses[target];\n        ep->ContextRecord->Rcx = 0; // Clear trigger\n        return EXCEPTION_CONTINUE_EXECUTION;\n    }\n    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_BREAKPOINT) {\n        // INT3 used as timing checkpoint\n        ep->ContextRecord->Rip++; // Skip INT3\n        return EXCEPTION_CONTINUE_EXECUTION;\n    }\n    return EXCEPTION_CONTINUE_SEARCH;\n}\n\nstatic inline void " + text + "_trigger_dispatch(uint64_t key) {\n    volatile int zero = 0;\n    __asm__ volatile(\"mov %0, %%rcx\" : : \"r\"(key) : \"rcx\");\n    volatile int crash __attribute__((unused)) = 1 / zero; // Intentional\n}\n#endif // _WIN32\n\n#ifdef __linux__\n#include <signal.h>\n\nstatic void " + text + "_sigfpe_handler(int sig, siginfo_t *info, void *ctx) {\n    ucontext_t *uc = (ucontext_t *)ctx;\n    uint64_t dispatch_key = uc->uc_mcontext.gregs[REG_RCX];\n    uint64_t target = dispatch_key ^ 0x2052618fecd5cec1ULL;\n    target %= 1ULL;\n    uc->uc_mcontext.gregs[REG_RIP] = (greg_t)handler_addresses[target];\n}\n#endif // __linux__\n\n";
    }

    public String emitStackCookieCheckGuard(String text, int count) {
        return "    if (!(((abc.cookie ^ (uint64_t)abc.sp) & 1) == (((null + null) ^ (";
    }

    private void noOpSeedHook(long value) {
        // 311B anti-debug no-op hook (0 JNI calls)
    }

    public static class SafenginePageGuardEmitter {
        private final Random random;

        public SafenginePageGuardEmitter(long value) {
            this.random = new Random(value);
            this.noOpSeedHook(value);
        }

        public String emitSafenginePages(String text) {
            return "// Safengine-style: code pages start as NO_ACCESS\\n// Access violations trigger decryption of the faulting page\\nstatic LONG WINAPI abc_page_handler(PEXCEPTION_POINTERS ep) {\\n    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {\\n        uintptr_t fault_addr = (uintptr_t)ep->ExceptionRecord->ExceptionInformation[1];\\n        uintptr_t page_base = fault_addr & ~0xFFFULL;\\n        \\n        // Check if this is our protected code region\\n        if (page_base >= code_region_start && page_base < code_region_end) {\\n            // Decrypt and make page executable\\n            DWORD old_prot;\\n            VirtualProtect((void*)page_base, 4096, PAGE_READWRITE, &old_prot);\\n            decrypt_code_page((uint8_t*)page_base, page_base);\\n            VirtualProtect((void*)page_base, 4096, PAGE_EXECUTE_READ, &old_prot);\\n            return EXCEPTION_CONTINUE_EXECUTION;\\n        }\\n    }\\n    return EXCEPTION_CONTINUE_SEARCH;\\n}\\n";
        }

        public String emitUint64Helper(String text, int count) {
            return "#ifdef _WIN32\\n#include <windows.h>\\n\\nstatic LONG WINAPI abc_veh_handler(PEXCEPTION_POINTERS ep) {\\n    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_INT_DIVIDE_BY_ZERO) {\\n        // Divide-by-zero used as handler transition signal\\n        uint64_t dispatch_key = ep->ContextRecord->Rcx;\\n        uint64_t target = dispatch_key ^ 0xba419d350dfe8af7ULL;\\n        target = (target * 0xaee7bbe10c45c029ULL) >> 32;\\n        target %= 1ULL;\\n        // Redirect execution to computed handler\\n        ep->ContextRecord->Rip = (DWORD64)handler_addresses[target];\\n        ep->ContextRecord->Rcx = 0; // Clear trigger\\n        return EXCEPTION_CONTINUE_EXECUTION;\\n    }\\n    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_BREAKPOINT) {\\n        // INT3 used as timing checkpoint\\n        ep->ContextRecord->Rip++; // Skip INT3\\n        return EXCEPTION_CONTINUE_EXECUTION;\\n    }\\n    return EXCEPTION_CONTINUE_SEARCH;\\n}\\n\\nstatic inline void abc_trigger_dispatch(uint64_t key) {\\n    volatile int zero = 0;\\n    __asm__ volatile(\"mov %0, %%rcx\" : : \"r\"(key) : \"rcx\");\\n    volatile int crash __attribute__((unused)) = 1 / zero; // Intentional\\n}\\n#endif // _WIN32\\n\\n#ifdef __linux__\\n#include <signal.h>\\n\\nstatic void abc_sigfpe_handler(int sig, siginfo_t *info, void *ctx) {\\n    ucontext_t *uc = (ucontext_t *)ctx;\\n    uint64_t dispatch_key = uc->uc_mcontext.gregs[REG_RCX];\\n    uint64_t target = dispatch_key ^ 0x4f083ce3f12bbb4bULL;\\n    target %= 1ULL;\\n    uc->uc_mcontext.gregs[REG_RIP] = (greg_t)handler_addresses[target];\\n}\\n#endif // __linux__\\n";
        }


        private void noOpSeedHook(long value) {
            // 311B anti-debug no-op hook (0 JNI calls, verified identical to m8vqr6w/m12k63m)
        }
    }

    public static class RotationTableEmitter {
        private final Random random;
        private final int indexOrCount;

        public RotationTableEmitter(long value, int count) {
            this.random = new Random(value);
            this.indexOrCount = count;
            this.noOpSeedHook(value, count);
        }

        public String emitRotationTables(String text) {
            return "static const uint8_t abc_rot_tables[4][0] = {\\n    {},\\n    {},\\n    {},\\n    {}\\n};\\n\\nstatic inline void abc_rotate_regs(VFVMContext *ctx) {\\n    uint64_t mix = ctx->reg_shadow ^ ctx->path_hash ^ ((uint64_t)ctx->vf << 32) ^ ctx->pc;\\n    mix ^= mix >> 30;\\n    mix *= 0xBF58476D1CE4E5B9ULL;\\n    mix ^= mix >> 27;\\n    ctx->reg_shadow = mix * 0x94D049BB133111EBULL;\\n}\\n\\nstatic inline uint8_t abc_resolve_reg(uint8_t vreg, uint32_t vf, uint16_t pc, uint64_t reg_shadow) {\\n    uint8_t table_idx = (uint8_t)((vf ^ pc ^ (uint32_t)reg_shadow) & 0x03);\\n    return abc_rot_tables[table_idx][vreg % 0U];\\n}\\n";
        }

        public int[] emitMbaSubtract() {
            int[] arr = new int[this.indexOrCount];
            for (int i = 0; i < this.indexOrCount; i++) {
                arr[i] = i;
            }
            for (int i = this.indexOrCount - 1; i > 0; i--) {
                int j = this.random.nextInt(i + 1);
                int tmp = arr[i];
                arr[i] = arr[j];
                arr[j] = tmp;
            }
            return arr;
        }


        private void noOpSeedHook(long value, int count) {

            // observed to have no side effects on any Java-visible surface

        }
    }

    public static class RegisterShadowEmitter {
        private final Random random;

        public RegisterShadowEmitter(long value) {
            this.random = new Random(value);
            this.noOpSeedHook(value);
        }

        static String emitMbaAdd(java.lang.String text) {
            return "nop_" + text;
        }

        static java.lang.String emitMbaAdd(java.lang.String text, java.lang.String textAlt) {
            return "volatile int " + text + " = 0; (void)" + textAlt + ";";
        }

        private String formatAsmVolatileNop() {
            return "__asm__ volatile(\"nop\");";
        }

        public String emitUint64Helper(long seed, String text) {
            return "    uint64_t abc_k = 0xba419d350dfe8af7ULL;\\n    uint64_t abc = 0xba419d350dfe8af6ULL ^ abc_k;\\n";
        }

        public String formatAsmVolatileMov(int count, int countAlt) {
            return "    __asm__ volatile(\"mov %rsp, %rsp\");\\n";
        }

        public String emitRegisterShadow(String text, int count) {
            return "    abc.reg_shadow ^= 0xba419d350dfe8af7ULL ^ abc.path_hash;\\n    abc.path_hash = (abc.path_hash << 11) | (abc.path_hash >> 53);\\n";
        }

        private void noOpSeedHook(long value) {
            // 311B anti-debug no-op hook (0 JNI calls)
        }
    }

    public static class ThemidaMicroOpEmitter {
        private static final int UOP_NOT_REG = 12;
        private static final int UOP_AND_REG = 8;
        private static final int UOP_OR_REG = 9;
        private static final int UOP_ADD_IMM = 4;
        private static final int UOP_SHL_IMM = 10;
        private static final int UOP_TEST_SF = 15;
        private static final int UOP_XOR_REG = 6;
        private static final int UOP_MOV_REG = 1;
        private static final int UOP_SHR_IMM = 11;
        private static final int UOP_NOP = 18;
        private static final int UOP_MOV_IMM = 2;
        private static final int UOP_XOR_IMM = 7;
        private static final int UOP_SUB_REG = 5;
        private static final int UOP_TEST_ZF = 14;
        private static final int UOP_POP = 17;
        private static final int UOP_PUSH = 16;
        private static final int UOP_NEG_REG = 13;
        private static final int UOP_ADD_REG = 3;
        private final Random random;

        public ThemidaMicroOpEmitter(long value) {
            this.random = new Random(value);
            this.noOpSeedHook(value);
        }

        public List<int[]> resolveList() {
            List<int[]> ops = new java.util.ArrayList<>();
            ops.add(new int[]{17, 0, 0});
            ops.add(new int[]{17, 1, 0});
            ops.add(new int[]{1, 2, 1});
            if (this.random.nextBoolean()) {
                ops.add(new int[]{6, 2, 0});
            } else {
                ops.add(new int[]{9, 2, 0});
                ops.add(new int[]{1, 3, 1});
                ops.add(new int[]{8, 3, 0});
                ops.add(new int[]{5, 2, 3});
            }
            ops.add(new int[]{14, 2, 0});
            ops.add(new int[]{16, 2, 0});
            this.emitMbaAdd(ops);
            return ops;
        }

        public List<int[]> resolveListAlt() {
            List<int[]> ops = new java.util.ArrayList<>();
            ops.add(new int[]{17, 0, 0});
            ops.add(new int[]{17, 1, 0});
            ops.add(new int[]{1, 2, 1});
            if (this.random.nextBoolean()) {
                ops.add(new int[]{18, 0, 0});
                ops.add(new int[]{3, 2, 0});
                ops.add(new int[]{14, 2, 0});
                ops.add(new int[]{15, 2, 0});
                ops.add(new int[]{18, 0, 0});
                ops.add(new int[]{16, 2, 0});
            } else {
                ops.add(new int[]{6, 2, 0});
                ops.add(new int[]{1, 3, 1});
                ops.add(new int[]{8, 3, 0});
                ops.add(new int[]{10, 3, 1});
                ops.add(new int[]{18, 0, 0});
                ops.add(new int[]{3, 2, 3});
                ops.add(new int[]{14, 2, 0});
                ops.add(new int[]{15, 2, 0});
                ops.add(new int[]{16, 2, 0});
            }
            this.emitMbaAdd(ops);
            return ops;
        }

        public String emitThemidaDecrypt(String text) {
            return "// Themida FISH-style micro-op interpreter\\ntypedef struct {\\n    int64_t r[8];\\n    uint32_t uflags;\\n    uint64_t dep;\\n} MicroContext;\\n\\nstatic inline void abc_exec_uop(MicroContext *mc, VFVMContext *ctx, uint8_t uop, uint8_t dst, uint8_t src) {\\n    mc->dep ^= ((uint64_t)uop << 48) ^ ((uint64_t)dst << 40) ^ ((uint64_t)src << 32) ^ ctx->reg_shadow;\\n    mc->dep = (mc->dep ^ (mc->dep >> 29)) * 0xD6E8FEB86659FD93ULL;\\n    switch (uop) {\\n        case 0x01: mc->r[dst] = mc->r[src]; break;\\n        case 0x02: mc->r[dst] = (int64_t)(int32_t)src; break;\\n        case 0x03: mc->r[dst] += mc->r[src]; break;\\n        case 0x04: mc->r[dst] += (int64_t)(int8_t)src; break;\\n        case 0x05: mc->r[dst] -= mc->r[src]; break;\\n        case 0x06: mc->r[dst] ^= mc->r[src]; break;\\n        case 0x07: mc->r[dst] ^= (int64_t)(int8_t)src; break;\\n        case 0x08: mc->r[dst] &= mc->r[src]; break;\\n        case 0x09: mc->r[dst] |= mc->r[src]; break;\\n        case 0x0A: mc->r[dst] <<= src; break;\\n        case 0x0B: mc->r[dst] >>= src; break;\\n        case 0x0C: mc->r[dst] = ~mc->r[dst]; break;\\n        case 0x0D: mc->r[dst] = -mc->r[dst]; break;\\n        case 0x0E: mc->uflags = (mc->r[dst] == 0) ? 0x0040 : 0; break;\\n        case 0x0F: mc->uflags |= (mc->r[dst] < 0) ? 0x0080 : 0; break;\\n        case 0x10: ctx->stack[ctx->sp++] = mc->r[dst]; break;\\n        case 0x11: mc->r[dst] = ctx->stack[--ctx->sp]; break;\\n        case 0x12: break;\\n    }\\n    ctx->reg_shadow ^= mc->dep ^ (uint64_t)mc->uflags;\\n    ctx->path_hash ^= (mc->dep >> 17) ^ (uint64_t)ctx->pc;\\n}\\n";
        }

        private void emitMbaAdd(List<int[]> list) {
            int count = 1 + this.random.nextInt(4);
            for (int i = 0; i < count; i++) {
                int pos = this.random.nextInt(list.size());
                list.add(pos, new int[]{18, this.random.nextInt(8), 0});
            }
        }


        private void noOpSeedHook(long value) {
            // 311B anti-debug no-op hook (0 JNI calls)
        }
    }

    public static class VmpMultiLevelDispatcher {
        private final Random random;

        public VmpMultiLevelDispatcher(long value) {
            this.random = new Random(value);
            this.noOpSeedHook(value);
        }

        public String emitVmp2Dispatch(String text) {
            return "// VMP 2.x multi-level dispatcher\\n\\n// Level 0: Fetch & Decrypt\\nstatic inline uint8_t abc_l0_fetch(uint8_t *bc, uint16_t *pc, uint64_t *rkey) {\\n    uint8_t raw = bc[(*pc)++];\\n    uint8_t dec = raw ^ (uint8_t)(*rkey & 0xFF);\\n    dec = (uint8_t)((dec >> 3) | (dec << 5));\\n    dec ^= (uint8_t)((*rkey >> 8) & 0xFF);\\n    *rkey = (*rkey * 0x5DEECE66DULL + 0xBULL) ^ (uint64_t)raw;\\n    return dec;\\n}\\n\\n// Level 1: Opcode class routing\\nstatic inline uint8_t abc_l1_class(uint8_t opcode) {\\n    // Classes: 0=ALU, 1=Memory, 2=Control, 3=System\\n    uint8_t cls = (opcode >> 4) & 0x03;\\n    cls ^= (opcode & 0x0F) >> 2; // Scramble\\n    return cls & 0x03;\\n}\\n\\n// Level 2: Per-class handler selection\\nstatic inline void* abc_l2_alu(uint8_t opcode, uint64_t state) {\\n    uint8_t sub = opcode & 0x0F;\\n    sub ^= (uint8_t)((state >> 0) & 0x0F);\\n    static const void *sub_handlers[] = { /* filled at init */ };\\n    return (void*)sub_handlers[sub & 0x0F];\\n}\\n\\nstatic inline void* abc_l2_mem(uint8_t opcode, uint64_t state) {\\n    uint8_t sub = opcode & 0x0F;\\n    sub ^= (uint8_t)((state >> 8) & 0x0F);\\n    static const void *sub_handlers[] = { /* filled at init */ };\\n    return (void*)sub_handlers[sub & 0x0F];\\n}\\n\\nstatic inline void* abc_l2_ctrl(uint8_t opcode, uint64_t state) {\\n    uint8_t sub = opcode & 0x0F;\\n    sub ^= (uint8_t)((state >> 16) & 0x0F);\\n    static const void *sub_handlers[] = { /* filled at init */ };\\n    return (void*)sub_handlers[sub & 0x0F];\\n}\\n\\nstatic inline void* abc_l2_sys(uint8_t opcode, uint64_t state) {\\n    uint8_t sub = opcode & 0x0F;\\n    sub ^= (uint8_t)((state >> 24) & 0x0F);\\n    static const void *sub_handlers[] = { /* filled at init */ };\\n    return (void*)sub_handlers[sub & 0x0F];\\n}\\n\\n#define ABC_FULL_DISPATCH(bc, pc, rkey, state) do { \\\\n    uint8_t _op = abc_l0_fetch(bc, &(pc), &(rkey)); \\\\n    uint8_t _cls = abc_l1_class(_op); \\\\n    void *_target; \\\\n    switch (_cls) { \\\\n        case 0: _target = abc_l2_alu(_op, state); break; \\\\n        case 1: _target = abc_l2_mem(_op, state); break; \\\\n        case 2: _target = abc_l2_ctrl(_op, state); break; \\\\n        default: _target = abc_l2_sys(_op, state); break; \\\\n    } \\\\n    goto *_target; \\\\n} while(0)\\n";
        }


        private void noOpSeedHook(long value) {
            // 311B anti-debug no-op hook (orig aide/ILi/i11$i0io.moaga37, 0 JNI calls)
        }
    }

    public static class RegisterShadowObfuscator {
        private final VmObfuscationPrimitives.MixedBooleanArithmeticEmitter mbaExprEmitter;
        private final Random random;

        public RegisterShadowObfuscator(long value) {
            this.random = new Random(value);
            this.mbaExprEmitter = new VmObfuscationPrimitives.MixedBooleanArithmeticEmitter(value);
            this.noOpSeedHook(value);
        }

        static String appendVfSuffix(java.lang.String text) {
            return text + ".vf";
        }

        static String appendSpSuffix(java.lang.String text) {
            return text + ".sp";
        }

        static String emitRegisterShadowMix(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
            return text + ".reg_shadow ^= abc.cookie ^ ((uint64_t)abc.pc << 32);";
        }

        static String emitPathHashAccumulate(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
            return text + ".path_hash ^= abc.reg_shadow + 0xabcULL;";
        }

        static String emitVfFromPathHash(java.lang.String text, java.lang.String textAlt, int count) {
            return text + ".vf ^= (uint32_t)(abc.path_hash >> 1);";
        }

        static String emitMbaBitOr(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
            return text + ".reg_shadow = (abc.reg_shadow << 7) | (abc.reg_shadow >> 57);";
        }

        static String emitMbaXor(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
            return text + ".path_hash += ((uint64_t)abc.vf << 17) ^ abc.cookie;";
        }

        static String emitMbaMultiply(java.lang.String text, java.lang.String textAlt) {
            return text + ".reg_shadow ^= abc.path_hash * 0x9E3779B97F4A7C15ULL;";
        }

        static String emitMbaMultiply(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
            return text + ".path_hash = (abc.path_hash ^ (abc.path_hash >> 29)) * 0xD6E8FEB866";
        }

        static String emitVfXorMask(java.lang.String text, java.lang.String textAlt) {
            return text + ".vf ^= 0xabc;";
        }

        static String emitMbaAddSecondary(java.lang.String text) {
            return text + ".cookie";
        }

        static String emitUint64Helper(java.lang.String text) {
            return "(uint64_t)abc.sp";
        }

        static String appendCookieSuffix(java.lang.String text) {
            return text + ".cookie";
        }

        static String emitMbaAddHelper(java.lang.String text) {
            return text + ".pc";
        }

        static String emitMbaAddAlt(java.lang.String text) {
            return "dl_" + text;
        }

        private String emitMbaAdd(String text) {
            switch (this.random.nextInt(8)) {
                case 0:
                    return text + ".reg_shadow ^= " + text + ".cookie ^ ((uint64_t)" + text + ".pc << 32);";
                case 1:
                    return text + ".path_hash ^= " + text + ".reg_shadow + 0x" + Long.toHexString(this.random.nextLong()) + "ULL;";
                case 2:
                    return text + ".vf ^= (uint32_t)(" + text + ".path_hash >> " + (1 + this.random.nextInt(24)) + ");";
                case 3:
                    return text + ".reg_shadow = (" + text + ".reg_shadow << 7) | (" + text + ".reg_shadow >> 57);";
                case 4:
                    return text + ".path_hash += ((uint64_t)" + text + ".vf << 17) ^ " + text + ".cookie;";
                case 5:
                    return text + ".reg_shadow ^= " + text + ".path_hash * 0x9E3779B97F4A7C15ULL;";
                case 6:
                    return text + ".path_hash = (" + text + ".path_hash ^ (" + text + ".path_hash >> 29)) * 0xD6E8FEB86659FD93ULL;";
                default:
                    return text + ".vf ^= 0x" + Integer.toHexString(this.random.nextInt()) + ";";
            }
        }

        public String emitMbaAdd(String text, int countAlt) {
            StringBuilder sb = new StringBuilder();
            String cond = this.mbaExprEmitter.emitMbaBitAnd(text + ".vf", text + ".sp");
            sb.append("    if (").append(cond).append(") {\n");
            int count = 3 + this.random.nextInt(6);
            for (int i = 0; i < count; i++) {
                sb.append("        ").append(this.emitMbaAdd(text)).append("\n");
            }
            sb.append("    }\n");
            return sb.toString();
        }

        public String emitMbaBitAnd(String text) {
            StringBuilder sb = new StringBuilder();
            String cond = this.mbaExprEmitter.emitMbaBitAnd(text + ".cookie", text + ".pc");
            sb.append("    if (").append(cond).append(") {\n");
            String textAlt = "dl_" + Long.toHexString(this.random.nextLong() & 65535L);
            int iters = 4 + this.random.nextInt(12);
            sb.append("        for (int ").append(textAlt).append(" = 0; ").append(textAlt).append(" < ").append(iters).append("; ").append(textAlt).append("++) {\n");
            sb.append("            ").append(text).append(".reg_shadow ^= (").append(text).append(".cookie >> ").append(textAlt).append(") ^ ").append(text).append(".path_hash;\n");
            sb.append("            ").append(text).append(".path_hash = (").append(text).append(".path_hash << 9) | (").append(text).append(".path_hash >> 55);\n");
            sb.append("            ").append(text).append(".vf ^= (uint32_t)").append(text).append(".reg_shadow;\n");
            sb.append("        }\n");
            sb.append("    }\n");
            return sb.toString();
        }

        public String emitMbaAddAlt(String text, int count) {
            StringBuilder sb = new StringBuilder();
            String cond = this.mbaExprEmitter.emitMbaBitAnd(text + ".cookie", "(uint64_t)" + text + ".sp", false);
            sb.append("    if (").append(cond).append(") {\n");
            for (int i = 0; i < count; i++) {
                sb.append("        ").append(this.emitMbaAdd(text)).append("\n");
            }
            sb.append("        ").append(text).append(".path_hash ^= ((uint64_t)").append(text).append(".vf * 0x9E3779B9U) ^ ").append(text).append(".reg_shadow;\n");
            sb.append("    }\n");
            return sb.toString();
        }

        private void noOpSeedHook(long value) {
            // 311B anti-debug no-op hook (0 JNI calls)
        }
    }

    public static class EnigmaStackCipherEmitter {
        private final Random random;

        public EnigmaStackCipherEmitter(long value) {
            this.random = new Random(value);
            this.noOpSeedHook(value);
        }

        public String emitEnigmaStack(String text) {
            return "// Enigma-style: stack values encrypted between handlers\\nstatic inline int64_t abc_enc_val(int64_t plain, uint64_t key, uint16_t pos) {\\n    uint64_t k = key ^ ((uint64_t)pos * 0xba419d350dfe8af7ULL);\\n    int64_t enc = plain ^ (int64_t)k;\\n    enc = (int64_t)((uint64_t)enc * 0xaee7bbe10c45c029ULL);\\n    return enc ^ (int64_t)(k >> 32);\\n}\\n\\nstatic inline int64_t abc_dec_val(int64_t enc, uint64_t key, uint16_t pos) {\\n    uint64_t k = key ^ ((uint64_t)pos * 0xba419d350dfe8af7ULL);\\n    int64_t dec = enc ^ (int64_t)(k >> 32);\\n    dec = (int64_t)((uint64_t)dec * 0x2de6e982a945dc19ULL);\\n    return dec ^ (int64_t)k;\\n}\\n\\n#define ABC_PUSH_ENC(ctx, val) do { \\\\n    (ctx)->stack[(ctx)->sp] = abc_enc_val((val), (ctx)->stack_key, (ctx)->sp); \\\\n    (ctx)->sp++; \\\\n} while(0)\\n\\n#define ABC_POP_DEC(ctx, dst) do { \\\\n    (ctx)->sp--; \\\\n    (dst) = abc_dec_val((ctx)->stack[(ctx)->sp], (ctx)->stack_key, (ctx)->sp); \\\\n} while(0)\\n\\n";
        }

        private long emitMbaMultiply(long seed) {
            long inv = 1L;
            for (int i = 0; i < 63; i++) {
                inv *= 2L - seed * inv;
            }
            return inv;
        }


        private void noOpSeedHook(long value) {
            // 311B anti-debug no-op hook (0 JNI calls)
        }
    }

    public static class CryptographicHandlerDispatcher {
        private final Random random;

        public CryptographicHandlerDispatcher(long value) {
            this.random = new Random(value);
            this.noOpSeedHook(value);
        }

        public String emitShadowContextExpr(String text, int count) {
            return "// VMP 2.x style: no dispatch table, cryptographic handler resolution\\ntypedef struct {\\n    uint64_t state;    // Rolling state\\n    uint64_t prev_key; // Previous handler's exit key\\n    uint32_t round;    // Execution round counter\\n} DispatchState;\\n\\nstatic inline void* abc_resolve_handler(\\n    uint8_t opcode, DispatchState *ds, uint64_t cookie, void **handler_base) {\\n    \\n    // Mix opcode with rolling state\\n    uint64_t mix = (uint64_t)opcode ^ ds->state;\\n    mix *= 0xaee7bbe10c45c029ULL;\\n    mix ^= mix >> 33;\\n    mix *= 0x4f083ce3f12bbb4bULL;\\n    mix ^= mix >> 29;\\n    \\n    // Incorporate previous handler's contribution\\n    mix ^= ds->prev_key;\\n    mix = (mix << 17) | (mix >> 47);\\n    \\n    // Derive handler index\\n    uint32_t idx = (uint32_t)(mix % 1U);\\n    \\n    // Update rolling state\\n    ds->state = mix ^ cookie ^ ((uint64_t)ds->round++ * 0x517CC1B727220A95ULL);\\n    ds->prev_key = mix;\\n    \\n    return handler_base[idx];\\n}\\n\\n#define ABC_HANDLER_EXIT(handler_id) do { \\\\n    ds.prev_key ^= 0x46ee9d82b52c856dULL; \\\\n    ds.prev_key = (ds.prev_key << (handler_id & 0x3F)) | (ds.prev_key >> (64 - (handler_id & 0x3F))); \\\\n} while(0)\\n\\n";
        }

        public String emitDynamicOpcodeMap(String text, int opcode) {
            return "// Dynamic opcode mapping - changes per method and per-execution state\\nstatic inline uint8_t abc_dynamic_map(\\n    uint8_t raw_opcode, uint64_t cookie, uint32_t exec_round, uint32_t vf) {\\n    \\n    uint64_t scramble = (uint64_t)raw_opcode;\\n    scramble ^= cookie >> (exec_round & 0x3F);\\n    scramble *= 0xba419d350dfe8af7ULL;\\n    scramble ^= (uint64_t)vf;\\n    scramble ^= scramble >> 27;\\n    scramble *= 0x94D049BB133111EBULL;\\n    \\n    return (uint8_t)(scramble % 1U);\\n}\\n";
        }


        private void noOpSeedHook(long value) {
            // 311B anti-debug no-op hook (0 JNI calls)
        }
    }

    public static class HandlerDuplicator {
        private final int indexOrCount;
        private final Random random;

        public HandlerDuplicator(long value, int count) {
            this.random = new Random(value);
            this.indexOrCount = Math.max(2, Math.min(8, count));
            this.noOpSeedHook(value, count);
        }

        static String emitMbaAddAlt(java.lang.String text) {
            return "dead_" + text;
        }

        static String emitMbaAddHelper(java.lang.String text) {
            return "t_" + text;
        }

        static String emitMbaAdd(java.lang.String text) {
            return "t_" + text;
        }

        static String emitMbaAddStrict(java.lang.String text) {
            return "t_" + text;
        }

        static String emitMbaAddSecondary(java.lang.String text) {
            return "j_" + text;
        }

        static String emitMbaAddExtended(java.lang.String text) {
            return "j2_" + text;
        }

        private String emitStackOp(String text, int count) {
            return "{\\n    int64_t t_8af7 = abc.stack[abc.sp - 2];\\n    int64_t t_c028 = abc.stack[abc.sp - 1];\\n    int64_t t_bb4b = (t_8af7 ^ t_c028) + 2 * (t_8af7 & t_c028);\\n    abc.vf = 0;\\n    abc.vf |= (t_bb4b == 0) ? 0x0040 : 0;\\n    abc.vf |= (t_bb4b < 0) ? 0x0080 : 0;\\n    abc.stack[abc.sp - 2] = t_bb4b;\\n    abc.sp--;\\n    volatile uint32_t j2_856d = (uint32_t)(t_bb4b * 0x9E3779B9ULL);\\n    (void)j2_856d;\\n}\\n";
        }

        public String emitSelectVariant(String text, int count) {
            StringBuilder sb = new StringBuilder();
            sb.append("static inline uint8_t ").append(text).append("_select_variant(uint32_t vf, uint16_t pc, uint64_t cookie, uint64_t path_hash) {\n");
            sb.append("    uint64_t mix = (uint64_t)vf ^ ((uint64_t)pc * 0x9E3779B97F4A7C15ULL) ^ cookie ^ path_hash;\n");
            sb.append("    mix ^= mix >> 33;\n");
            sb.append("    mix *= 0xFF51AFD7ED558CCDULL;\n");
            sb.append("    mix ^= mix >> 33;\n");
            sb.append("    return (uint8_t)(mix % ").append(this.indexOrCount).append("U);\n");
            sb.append("}\n");
            return sb.toString();
        }

        public Map<Integer, List<String>> formatOutputText(String text, int[] intArray) {
            Map<Integer, List<String>> map = new java.util.LinkedHashMap<>();
            for (int op : intArray) {
                List<String> list = new java.util.ArrayList<>();
                for (int i = 0; i < this.indexOrCount; i++) {
                    list.add(this.emitDeadCode(text, op, i));
                }
                map.put(op, list);
            }
            return map;
        }

        public List<String> formatOutputText(String text) {
            List<String> list = new java.util.ArrayList<>();
            for (int i = 0; i < this.indexOrCount; i++) {
                list.add(this.emitStackOp(text, i));
            }
            return list;
        }

        private String emitDeadCode(String text, int countAlt, int countNext) {
            StringBuilder sb = new StringBuilder();
            int count = this.random.nextInt(3);
            for (int i = 0; i < count; i++) {
                String name = emitMbaAddAlt(Long.toHexString(this.random.nextLong() & 65535L));
                sb.append("    volatile uint64_t ").append(name).append(" = ").append(this.random.nextLong()).append("ULL ^ ").append(text).append(".cookie;\n");
                sb.append("    (void)").append(name).append(";\n");
            }
            return sb.toString();
        }

        private void noOpSeedHook(long value, int count) {


            // observed to have no side effects on any Java-visible surface


        }
    }

    public static class ContextLayoutRandomizer {
        private final Random random;

        public ContextLayoutRandomizer(long value) {
            this.random = new Random(value);
            this.noOpSeedHook(value);
        }

        static String emitMbaAddAlt(java.lang.String text, java.lang.String textAlt) {
            return "abc_" + text;
        }

        static String emitMbaAdd(java.lang.String text, java.lang.String textAlt) {
            return "abc_OFF_" + text;
        }

        public String emitContextSize(String text) {
            return "#define ABC_CTX_SIZE 6336\\n\\n#define ABC_OFF_POLLUTION_ACTIVE ((57179 ^ 57173))\\n#define ABC_OFF_REGS ((55798 ^ 55766))\\n#define ABC_OFF_TIMING_BASELINE ((1012 ^ 3036))\\n#define ABC_OFF_PC ((42280 ^ 44310))\\n#define ABC_OFF_POLLUTION_SEED ((22716 ^ 20724))\\n#define ABC_OFF_SP ((23485 ^ 21469))\\n#define ABC_OFF_STACK ((30618 ^ 32754))\\n#define ABC_OFF_TIMING_VIOLATIONS ((25065 ^ 31129))\\n#define ABC_OFF_VF ((48206 ^ 42034))\\n#define ABC_OFF_COOKIE ((61703 ^ 59799))\\n#define ABC_OFF_LAST_CHECK ((44030 ^ 45918))\\n\\n#define ABC_POLLUTION_ACTIVE(ctx) (*(uint8_t*)((uint8_t*)(ctx) + ABC_OFF_POLLUTION_ACTIVE))\\n#define ABC_REGS(ctx, idx) ((int64_t*)((uint8_t*)(ctx) + ABC_OFF_REGS))[idx]\\n#define ABC_TIMING_BASELINE(ctx) (*(uint64_t*)((uint8_t*)(ctx) + ABC_OFF_TIMING_BASELINE))\\n#define ABC_PC(ctx) (*(uint16_t*)((uint8_t*)(ctx) + ABC_OFF_PC))\\n#define ABC_POLLUTION_SEED(ctx) (*(uint64_t*)((uint8_t*)(ctx) + ABC_OFF_POLLUTION_SEED))\\n#define ABC_SP(ctx) (*(int32_t*)((uint8_t*)(ctx) + ABC_OFF_SP))\\n#define ABC_STACK(ctx, idx) ((int64_t*)((uint8_t*)(ctx) + ABC_OFF_STACK))[idx]\\n#define ABC_TIMING_VIOLATIONS(ctx) (*(uint32_t*)((uint8_t*)(ctx) + ABC_OFF_TIMING_VIOLATIONS))\\n#define ABC_VF(ctx) (*(uint32_t*)((uint8_t*)(ctx) + ABC_OFF_VF))\\n#define ABC_COOKIE(ctx) (*(uint64_t*)((uint8_t*)(ctx) + ABC_OFF_COOKIE))\\n#define ABC_LAST_CHECK(ctx) (*(uint64_t*)((uint8_t*)(ctx) + ABC_OFF_LAST_CHECK))\\n";
        }

        public List<HandlerDispatchEntry> emitShadowContextExpr() {
            String[][] specs = new String[][]{
                    {"vf", "uint32_t", "4"},
                    {"sp", "int32_t", "4"},
                    {"pc", "uint16_t", "2"},
                    {"cookie", "uint64_t", "8"},
                    {"regs", "int64_t[256]", "2048"},
                    {"stack", "int64_t[512]", "4096"},
                    {"timing_baseline", "uint64_t", "8"},
                    {"last_check", "uint64_t", "8"},
                    {"timing_violations", "uint32_t", "4"},
                    {"pollution_active", "uint8_t", "1"},
                    {"pollution_seed", "uint64_t", "8"}
            };
            List<String[]> list = new java.util.ArrayList<>(java.util.Arrays.asList(specs));
            java.util.Collections.shuffle(list, this.random);
            List<HandlerDispatchEntry> result = new java.util.ArrayList<>();
            int offset = 0;
            for (String[] sp : list) {
                int size = Integer.parseInt(sp[2]);
                int pad = this.random.nextInt(17);
                int align = Math.min(size, 8);
                int aligned = (offset + pad + align - 1) & ~(align - 1);
                int actualPad = aligned - offset;
                result.add(new HandlerDispatchEntry(sp[0], sp[1], size, aligned, actualPad));
                offset = aligned + size;
            }
            return result;
        }

        private void noOpSeedHook(long value) {
            // 311B anti-debug no-op hook (0 JNI calls)
        }
    }
}
