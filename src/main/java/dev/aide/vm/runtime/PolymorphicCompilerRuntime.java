package dev.aide.vm.runtime;

public final class PolymorphicCompilerRuntime {
    public static final long VB_SVMB_ACTIVE = 2L;
    public static final long VB_REGVM_ACTIVE = 1L;
    public static final long VB_MORPH_ACTIVE = 16L;
    public static final long VB_JNI_OBFS_ACTIVE = 128L;
    public static final long VB_MBA_DEEP = 2048L;
    public static final int OLLVM_TARGETS = 16;
    public static final long VB_INST_SUB_ACTIVE = 32768L;
    public static final long VB_POLLUTION_ACTIVE = 32L;
    public static final long VB_ANTI_DEBUG_SPARSE = 1024L;
    public static final long VB_MBA_SHALLOW = 4096L;
    public static final long VB_CFLATTEN_ACTIVE = 8192L;
    public static final long VB_ANTI_DUMP_ACTIVE = 256L;
    public static final long VB_BOGUS_CF_ACTIVE = 16384L;
    public static final long VB_DFVM_ACTIVE = 8L;
    public static final long VB_RVM8_ACTIVE = 4L;
    public static final int VARIANT_BITS = 64;
    public static final long VB_ANTI_DEBUG_DENSE = 512L;
    public static final int DECOY_FUNCTIONS = 8;
    public static final long VB_STE_ACTIVE = 64L;

    private PolymorphicCompilerRuntime() {
    }

    private static String emitCSnippetAlt(long value, long valueAlt) {
        return "// Dead-code decoy functions — never called, exist only to bloat\n// binary hash diversity and provide false targets for RE tools.\n// Each build generates different decoy bodies.\n\n__attribute__((noinline, used)) static uint64_t chimera_decoy_0(uint64_t x) {\n    uint64_t r = x ^ 0xDC1C505E432111F5ULL;\n    r = ((r << 13) | (r >> 51)) ^ (r * 0xC723F601FA9E2031ULL);\n    r = r + r - (r ^ (r >> 13)) + 0x0000000000002FB6ULL;\n    r = (r & ~(r >> 11)) | ((r << 5) ^ (r >> 23));\n    r = ((r << 3) | (r >> 61)) ^ ((r << 7) | (r >> 57)) + (r >> 2);\n    r = r - ((r >> 7) & 0x0000000000000002ULL) + (r >> 3);\n    return r ^ 0xE945233BD929F21FULL;\n}\n\n__attribute__((noinline, used)) static uint64_t chimera_decoy_1(uint64_t x) {\n    uint64_t r = x ^ 0x2D86E25269839F9BULL;\n    r = (r * 0x58D0A7B4FBA37C3DULL) ^ (r >> 31);\n    r = (r & ~(r >> 11)) | ((r << 5) ^ (r >> 23));\n    r = ((r << 3) | (r >> 61)) ^ ((r << 7) | (r >> 57)) + (r >> 2);\n    r = ((r << 3) | (r >> 61)) ^ ((r << 7) | (r >> 57)) + (r >> 2);\n    r = ((r << 3) | (r >> 61)) ^ ((r << 7) | (r >> 57)) + (r >> 2);\n    r = ((r << 3) | (r >> 61)) ^ ((r << 7) | (r >> 57)) + (r >> 2);\n    return r ^ 0x60FF0C05F4073840ULL;\n}\n\n__attribute__((noinline, used)) static uint64_t chimera_decoy_2(uint64_t x) {\n    uint64_t r = x ^ 0x61AF264B280D8860ULL;\n    r = r + r - (r ^ (r >> 13)) + 0x0000000000005326ULL;\n    r = (r ^ (r >> 17)) + (r & 0x0000000000001E68ULL);\n    r = ((r << 13) | (r >> 51)) ^ (r * 0x8F2BAC9A994CF1E9ULL);\n    r = (r ^ (r >> 17)) + (r & 0x0000000000003518ULL);\n    return r ^ 0x0EF2EE496180767BULL;\n}\n\n__attribute__((noinline, used)) static uint64_t chimera_decoy_3(uint64_t x) {\n    uint64_t r = x ^ 0x78BD545787610ED6ULL;\n    r = (r * 0x06A50389EEEE5FDDULL) ^ (r >> 31);\n    r = (r ^ (r >> 17)) + (r & 0x0000000000002408ULL);\n    r = (r ^ (r >> 17)) + (r & 0x0000000000006AD0ULL);\n    return r ^ 0xB38FED50EAD507ABULL;\n}\n\n__attribute__((noinline, used)) static uint64_t chimera_decoy_4(uint64_t x) {\n    uint64_t r = x ^ 0xB2408EB84970E319ULL;\n    r = (r & ~(r >> 11)) | ((r << 5) ^ (r >> 23));\n    r = r - ((r >> 7) & 0x0000000000000042ULL) + (r >> 3);\n    r = (r & ~(r >> 11)) | ((r << 5) ^ (r >> 23));\n    r = (r ^ (r >> 17)) + (r & 0x00000000000000A0ULL);\n    return r ^ 0x7A87FDA5AAE668EBULL;\n}\n\n__attribute__((noinline, used)) static uint64_t chimera_decoy_5(uint64_t x) {\n    uint64_t r = x ^ 0xA2FCBA598EC7A86FULL;\n    r = (r ^ (r >> 17)) + (r & 0x0000000000003E08ULL);\n    r = (r ^ (r >> 17)) + (r & 0x000000000000A708ULL);\n    r = ((r << 13) | (r >> 51)) ^ (r * 0xD0CDBF133F8CC579ULL);\n    r = (r & ~(r >> 11)) | ((r << 5) ^ (r >> 23));\n    r = (r & ~(r >> 11)) | ((r << 5) ^ (r >> 23));\n    r ^= (r + 0x6DD485D0E8BE0C6CULL) >> 19;\n    return r ^ 0xC6631A23CCAA91E0ULL;\n}\n\n__attribute__((noinline, used)) static uint64_t chimera_decoy_6(uint64_t x) {\n    uint64_t r = x ^ 0x9F1F9EC969496F11ULL;\n    r ^= (r + 0xF822E4803EA8B39CULL) >> 19;\n    r = ((r << 13) | (r >> 51)) ^ (r * 0x3F2D9F73920159F1ULL);\n    r = (r & ~(r >> 11)) | ((r << 5) ^ (r >> 23));\n    r = (r ^ (r >> 17)) + (r & 0x00000000000041A0ULL);\n    return r ^ 0x580066C7D360C4B9ULL;\n}\n\n__attribute__((noinline, used)) static uint64_t chimera_decoy_7(uint64_t x) {\n    uint64_t r = x ^ 0xC88E63BBC9AD38F1ULL;\n    r = ((r << 13) | (r >> 51)) ^ (r * 0x8E0F136083592C71ULL);\n    r = (r & ~(r >> 11)) | ((r << 5) ^ (r >> 23));\n    r = (r * 0x6DB0A602467D8335ULL) ^ (r >> 31);\n    r = (r * 0x0C6DD4EE230FCE45ULL) ^ (r >> 31);\n    return r ^ 0x33FA66EF652FF242ULL;\n}\n\n__attribute__((noinline)) void chimera_poly_decoy_dispatch(uint32_t idx) {\n    uint64_t v = (uint64_t)idx ^ chimera_poly_build_id;\n    switch (idx % 8) {\n        case 0: chimera_decoy_0(v); break;\n        case 1: chimera_decoy_1(v); break;\n        case 2: chimera_decoy_2(v); break;\n        case 3: chimera_decoy_3(v); break;\n        case 4: chimera_decoy_4(v); break;\n        case 5: chimera_decoy_5(v); break;\n        case 6: chimera_decoy_6(v); break;\n        case 7: chimera_decoy_7(v); break;\n    }\n}\n\n\n";
    }

    public static String emitCSnippet(long value) {
        return "// Polymorphic Compiler declares (build-unique)\n#define CHIMERA_BUILD_ID 0x7B1CF04177DC51D6ULL\n#define CHIMERA_VARIANT_MASK 0x000000000000B5F7ULL\n#define CHIMERA_POLY_VARIANT_BITS 64\n#define CHIMERA_POLY_DECOYS 8\n#define CHIMERA_POLY_OLLVM_TARGETS 16\n\ntypedef struct {\n    uint64_t buildId;\n    uint64_t variantMask;\n    uint64_t diversifiedKeys[8];\n    uint32_t schedulePerm[16];\n    uint32_t ollvmBogusProb;\n    uint32_t ollvmFlattenProb;\n    uint32_t ollvmSubProb;\n    uint64_t decoyAddrs[8];\n} chimera_poly_ctx;\n\nextern const chimera_poly_ctx chimera_poly_build;\nextern const uint64_t chimera_poly_build_id;\nextern const uint64_t chimera_poly_variant_mask;\n\nint  chimera_poly_is_active(uint64_t variantBit);\nuint64_t chimera_poly_derive_build_key(uint32_t slot);\nvoid chimera_poly_schedule_scramble(uint32_t* order, uint32_t count);\nvoid chimera_poly_decoy_dispatch(uint32_t idx);\nvoid chimera_poly_gate(void);\n\n\n";
    }

    private static String emitCSnippet(long value, long valueAlt) {
        return "// Variant gate — build-specific polymorphic dispatch orchestrator\n\nvoid chimera_poly_schedule_scramble(uint32_t* order, uint32_t count) {\n    if (count > 16) count = 16;\n    uint64_t s = chimera_poly_build_id ^ (uint64_t)(uintptr_t)order;\n    // Fisher-Yates shuffle with build-keyed RNG\n    for (uint32_t i = 0; i < count; i++) order[i] = i;\n    for (uint32_t i = count - 1; i > 0; i--) {\n        s ^= s >> 12; s ^= s << 25; s ^= s >> 27;\n        s *= 0x2545F4914F6CDD1DULL;\n        uint32_t j = (uint32_t)(s % (uint64_t)(i + 1));\n        uint32_t t = order[i];\n        order[i] = order[j];\n        order[j] = t;\n    }\n}\n\nvoid chimera_poly_gate(void) {\n    // Gate called at VM dispatch boundaries.\n    // Periodically invoke a random decoy to perturb timing and memory access patterns.\n    static AIDE_TLS uint64_t poly_counter = 0;\n    poly_counter++;\n    if ((poly_counter & 0x1Fu) == 0) {\n        uint64_t s = poly_counter ^ chimera_poly_build_id;\n        s ^= s >> 12; s ^= s << 25; s ^= s >> 27;\n        s *= 0x2545F4914F6CDD1DULL;\n        chimera_poly_decoy_dispatch((uint32_t)(s & 0x7u));\n    }\n}\n\n\n";
    }

    public static String emitPolymorphicCompilerRuntime(long value) {
        return "// === Polymorphic Compiler runtime ===\n// Build Identity: 0x5ECCF6BA7FF16EBF\n// Variant Mask:   0x00000000000035FF\n\nconst uint64_t chimera_poly_build_id = 0x5ECCF6BA7FF16EBFULL;\nconst uint64_t chimera_poly_variant_mask = 0x00000000000035FFULL;\n\nconst chimera_poly_ctx chimera_poly_build = {\n    .buildId = 0x5ECCF6BA7FF16EBFULL,\n    .variantMask = 0x00000000000035FFULL,\n    .diversifiedKeys = {\n        0x7A92975250E2A350ULL,\n        0x1D046CE6AD12C489ULL,\n        0xC2BD5D2F021DE10DULL,\n        0xBC94029011DE91C4ULL,\n        0x6F60D34AA4053056ULL,\n        0x6C54713462807B99ULL,\n        0x68A3722D46CC11ECULL,\n        0x3C2C769553288255ULL\n    },\n    .schedulePerm = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},\n    .ollvmBogusProb = 129,\n    .ollvmFlattenProb = 278,\n    .ollvmSubProb = 185,\n    .decoyAddrs = {0}\n};\n\n// Key diversification — all crypto keys derived from build identity\n\nint chimera_poly_is_active(uint64_t variantBit) {\n    return (chimera_poly_variant_mask & variantBit) ? 1 : 0;\n}\n\nuint64_t chimera_poly_derive_build_key(uint32_t slot) {\n    if (slot >= 8) slot &= 7;\n    // Mix the diversified key with the slot index and build identity\n    uint64_t k = chimera_poly_build.diversifiedKeys[slot];\n    k ^= chimera_poly_build_id;\n    k ^= (uint64_t)slot * 0x9E3779B97F4A7C15ULL;\n    k ^= k >> 33;\n    k *= 0xFF51AFD7ED558CCDULL;\n    k ^= k >> 29;\n    return k;\n}\n\n// OLLVM annotation emission — compiler hints for zig/Clang OLLVM passes\n// These are emitted as function attributes and pragmas that OLLVM\n// recognizes during the zig build step.\n\n#ifdef __clang__\n// OLLVM bogus control flow annotation\n#define CHIMERA_OLLVM_BOGUS_CF __attribute__((__annotate__((\"boguscf\"))))\n// OLLVM control flow flattening annotation\n#define CHIMERA_OLLVM_FLATTEN __attribute__((__annotate__((\"flatten\"))))\n// OLLVM instruction substitution annotation\n#define CHIMERA_OLLVM_SUBSTITUTE __attribute__((__annotate__((\"sub\"))))\n// OLLVM string encryption annotation\n#define CHIMERA_OLLVM_STRCRYPT __attribute__((__annotate__((\"strcrypt\"))))\n#else\n#define CHIMERA_OLLVM_BOGUS_CF\n#define CHIMERA_OLLVM_FLATTEN\n#define CHIMERA_OLLVM_SUBSTITUTE\n#define CHIMERA_OLLVM_STRCRYPT\n#endif\n\n// Per-build OLLVM randomization parameters (embedded in .rodata)\nstatic const uint32_t chimera_ollvm_bogus_prob = 287;\nstatic const uint32_t chimera_ollvm_flatten_prob = 294;\nstatic const uint32_t chimera_ollvm_sub_prob = 35;\n\n// Per-function OLLVM annotations — the zig compile step reads these\n// and applies the corresponding OLLVM pass with per-build parameters.\n#define CHIMERA_ANNOTATE_VM_DISPATCH CHIMERA_OLLVM_FLATTEN\n\n#define CHIMERA_ANNOTATE_CRYPTO\n\n#define CHIMERA_ANNOTATE_ANTI_DEBUG CHIMERA_OLLVM_FLATTEN\n\n// Dead-code decoy functions — never called, exist only to bloat\n// binary hash diversity and provide false targets for RE tools.\n// Each build generates different decoy bodies.\n\n__attribute__((noinline, used)) static uint64_t chimera_decoy_0(uint64_t x) {\n    uint64_t r = x ^ 0x75DC6E9B68344474ULL;\n    r = r + r - (r ^ (r >> 13)) + 0x000000000000C82EULL;\n    r = ((r << 3) | (r >> 61)) ^ ((r << 7) | (r >> 57)) + (r >> 2);\n    r = (r ^ (r >> 17)) + (r & 0x0000000000006850ULL);\n    return r ^ 0x6528AE1547DFBEA9ULL;\n}\n\n__attribute__((noinline, used)) static uint64_t chimera_decoy_1(uint64_t x) {\n    uint64_t r = x ^ 0xAA220EA7E20E5D70ULL;\n    r = (r ^ (r >> 17)) + (r & 0x000000000000AD80ULL);\n    r = ((r << 13) | (r >> 51)) ^ (r * 0xA27643894D8D8BA9ULL);\n    r = (r ^ (r >> 17)) + (r & 0x000000000000EC00ULL);\n    return r ^ 0xE6CAAD73BCED8B9AULL;\n}\n\n__attribute__((noinline, used)) static uint64_t chimera_decoy_2(uint64_t x) {\n    uint64_t r = x ^ 0xFA6A35B25E815776ULL;\n    r = (r & ~(r >> 11)) | ((r << 5) ^ (r >> 23));\n    r = (r * 0x49A7B239928FC3F5ULL) ^ (r >> 31);\n    r = (r & ~(r >> 11)) | ((r << 5) ^ (r >> 23));\n    r ^= (r + 0x374FAAD629E713E4ULL) >> 19;\n    return r ^ 0xD9A69B3D0D22B4EEULL;\n}\n\n__attribute__((noinline, used)) static uint64_t chimera_decoy_3(uint64_t x) {\n    uint64_t r = x ^ 0x1CFE1BBC4995B6C2ULL;\n    r ^= (r + 0xF74D2EFBD983A3CCULL) >> 19;\n    r = (r ^ (r >> 17)) + (r & 0x000000000000E9B8ULL);\n    r = r + r - (r ^ (r >> 13)) + 0x0000000000005CF6ULL;\n    r = (r & ~(r >> 11)) | ((r << 5) ^ (r >> 23));\n    r ^= (r + 0x6070469539FD24DCULL) >> 19;\n    return r ^ 0xAFC3B539FF9FEA18ULL;\n}\n\n__attribute__((noinline, used)) static uint64_t chimera_decoy_4(uint64_t x) {\n    uint64_t r = x ^ 0xD5EF782C611EF4EAULL;\n    r ^= (r + 0xABA8B7308234316CULL) >> 19;\n    r = (r * 0x9FC9CC3FD1488C7DULL) ^ (r >> 31);\n    r = (r * 0xE88B6AA2EFF5959DULL) ^ (r >> 31);\n    r = (r ^ (r >> 17)) + (r & 0x000000000000C4A0ULL);\n    return r ^ 0xFEE6D8ED384CC4E3ULL;\n}\n\n__attribute__((noinline, used)) static uint64_t chimera_decoy_5(uint64_t x) {\n    uint64_t r = x ^ 0x0BB841782D6BDE83ULL;\n    r = r - ((r >> 7) & 0x000000000000007AULL) + (r >> 3);\n    r = (r ^ (r >> 17)) + (r & 0x000000000000B910ULL);\n    r ^= (r + 0xCCC52488750E257CULL) >> 19;\n    return r ^ 0xD13300D4C84B0056ULL;\n}\n\n__attribute__((noinline, used)) static uint64_t chimera_decoy_6(uint64_t x) {\n    uint64_t r = x ^ 0xDAA96CF606BA029EULL;\n    r = r + r - (r ^ (r >> 13)) + 0x0000000000005F4EULL;\n    r = r - ((r >> 7) & 0x000000000000002AULL) + (r >> 3);\n    r = ((r << 3) | (r >> 61)) ^ ((r << 7) | (r >> 57)) + (r >> 2);\n    r ^= (r + 0xC3F270FDD0AF80ACULL) >> 19;\n    return r ^ 0xE3D803FAA04692FEULL;\n}\n\n__attribute__((noinline, used)) static uint64_t chimera_decoy_7(uint64_t x) {\n    uint64_t r = x ^ 0xEDCE1F8C68E0165EULL;\n    r ^= (r + 0xDD4069A7C5BC9844ULL) >> 19;\n    r = (r ^ (r >> 17)) + (r & 0x0000000000001DB8ULL);\n    r = r - ((r >> 7) & 0x0000000000000032ULL) + (r >> 3);\n    r = ((r << 3) | (r >> 61)) ^ ((r << 7) | (r >> 57)) + (r >> 2);\n    r = ((r << 13) | (r >> 51)) ^ (r * 0xCCAF0109C34268A9ULL);\n    return r ^ 0xED381F38EB50064BULL;\n}\n\n__attribute__((noinline)) void chimera_poly_decoy_dispatch(uint32_t idx) {\n    uint64_t v = (uint64_t)idx ^ chimera_poly_build_id;\n    switch (idx % 8) {\n        case 0: chimera_decoy_0(v); break;\n        case 1: chimera_decoy_1(v); break;\n        case 2: chimera_decoy_2(v); break;\n        case 3: chimera_decoy_3(v); break;\n        case 4: chimera_decoy_4(v); break;\n        case 5: chimera_decoy_5(v); break;\n        case 6: chimera_decoy_6(v); break;\n        case 7: chimera_decoy_7(v); break;\n    }\n}\n\n// Variant gate — build-specific polymorphic dispatch orchestrator\n\nvoid chimera_poly_schedule_scramble(uint32_t* order, uint32_t count) {\n    if (count > 16) count = 16;\n    uint64_t s = chimera_poly_build_id ^ (uint64_t)(uintptr_t)order;\n    // Fisher-Yates shuffle with build-keyed RNG\n    for (uint32_t i = 0; i < count; i++) order[i] = i;\n    for (uint32_t i = count - 1; i > 0; i--) {\n        s ^= s >> 12; s ^= s << 25; s ^= s >> 27;\n        s *= 0x2545F4914F6CDD1DULL;\n        uint32_t j = (uint32_t)(s % (uint64_t)(i + 1));\n        uint32_t t = order[i];\n        order[i] = order[j];\n        order[j] = t;\n    }\n}\n\nvoid chimera_poly_gate(void) {\n    // Gate called at VM dispatch boundaries.\n    // Periodically invoke a random decoy to perturb timing and memory access patterns.\n    static AIDE_TLS uint64_t poly_counter = 0;\n    poly_counter++;\n    if ((poly_counter & 0x1Fu) == 0) {\n        uint64_t s = poly_counter ^ chimera_poly_build_id;\n        s ^= s >> 12; s ^= s << 25; s ^= s >> 27;\n        s *= 0x2545F4914F6CDD1DULL;\n        chimera_poly_decoy_dispatch((uint32_t)(s & 0x7u));\n    }\n}\n\n\n";
    }

    private static long splitMix64(long value) {
        long z = value;
        z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
        z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
        return z ^ (z >>> 31);
    }

    /**
     * Reconstructed from {@code aide.ILi.I0.OioiO()J}: generates a per-build random 64-bit identity
     * by mixing 8 bytes from {@link java.security.SecureRandom}, {@link System#nanoTime()}, and
     * {@link System#currentTimeMillis()} through splitmix64.
     */
    static long computeLongResult() {
        byte[] bytes = new byte[8];
        new java.security.SecureRandom().nextBytes(bytes);
        long v = 0L;
        for (int i = 0; i < 8; i++) {
            v = (v << 8) | (bytes[i] & 0xFFL);
        }
        return splitMix64(v ^ System.nanoTime() ^ System.currentTimeMillis());
    }

    private static String formatOutputText(long value, long valueAlt) {
        return "// OLLVM annotation emission — compiler hints for zig/Clang OLLVM passes\n// These are emitted as function attributes and pragmas that OLLVM\n// recognizes during the zig build step.\n\n#ifdef __clang__\n// OLLVM bogus control flow annotation\n#define CHIMERA_OLLVM_BOGUS_CF __attribute__((__annotate__((\"boguscf\"))))\n// OLLVM control flow flattening annotation\n#define CHIMERA_OLLVM_FLATTEN __attribute__((__annotate__((\"flatten\"))))\n// OLLVM instruction substitution annotation\n#define CHIMERA_OLLVM_SUBSTITUTE __attribute__((__annotate__((\"sub\"))))\n// OLLVM string encryption annotation\n#define CHIMERA_OLLVM_STRCRYPT __attribute__((__annotate__((\"strcrypt\"))))\n#else\n#define CHIMERA_OLLVM_BOGUS_CF\n#define CHIMERA_OLLVM_FLATTEN\n#define CHIMERA_OLLVM_SUBSTITUTE\n#define CHIMERA_OLLVM_STRCRYPT\n#endif\n\n// Per-build OLLVM randomization parameters (embedded in .rodata)\nstatic const uint32_t chimera_ollvm_bogus_prob = 165;\nstatic const uint32_t chimera_ollvm_flatten_prob = 154;\nstatic const uint32_t chimera_ollvm_sub_prob = 219;\n\n// Per-function OLLVM annotations — the zig compile step reads these\n// and applies the corresponding OLLVM pass with per-build parameters.\n#define CHIMERA_ANNOTATE_VM_DISPATCH\n\n#define CHIMERA_ANNOTATE_CRYPTO\n\n#define CHIMERA_ANNOTATE_ANTI_DEBUG\n\n\n";
    }

    /**
     * Reconstructed from {@code aide.ILi.I0.iL1Oi(J)J}: derives the polymorphic variant bitmask from
     * {@code splitMix64(var0 ^ 6215339435329737811L)}.
     */
    public static long computeLongResult(long seed) {
        long sm = splitMix64(seed ^ 6215339435329737811L);
        long mask = VB_REGVM_ACTIVE | VB_SVMB_ACTIVE | VB_MORPH_ACTIVE | VB_POLLUTION_ACTIVE
                | VB_STE_ACTIVE | VB_JNI_OBFS_ACTIVE | VB_ANTI_DUMP_ACTIVE;
        if ((sm & 1L) != 0L) {
            mask |= VB_RVM8_ACTIVE;
        }
        if ((sm & 2L) != 0L) {
            mask |= VB_DFVM_ACTIVE;
        }
        mask |= ((sm & 4L) != 0L) ? VB_ANTI_DEBUG_DENSE : VB_ANTI_DEBUG_SPARSE;
        mask |= ((sm & 8L) != 0L) ? VB_MBA_DEEP : VB_MBA_SHALLOW;
        if ((sm & 16L) != 0L) {
            mask |= VB_CFLATTEN_ACTIVE;
        }
        if ((sm & 32L) != 0L) {
            mask |= VB_BOGUS_CF_ACTIVE;
        }
        if ((sm & 64L) != 0L) {
            mask |= VB_INST_SUB_ACTIVE;
        }
        return mask;
    }

    private static String emitCSnippetHelper(long value, long valueAlt) {
        return "// === Polymorphic Compiler runtime ===\n// Build Identity: 0x0000000000000001\n// Variant Mask:   0x0000000000000001\n\nconst uint64_t chimera_poly_build_id = 0x0000000000000001ULL;\nconst uint64_t chimera_poly_variant_mask = 0x0000000000000001ULL;\n\nconst chimera_poly_ctx chimera_poly_build = {\n    .buildId = 0x0000000000000001ULL,\n    .variantMask = 0x0000000000000001ULL,\n    .diversifiedKeys = {\n        0xE4D971771B652C20ULL,\n        0xBEEB8DA1658EEC67ULL,\n        0x382FF84CB27281E9ULL,\n        0x71C18690EE42C90BULL,\n        0xB4A0472E578069AEULL,\n        0xC34D0BFF90150280ULL,\n        0xF14F2CF802083FA5ULL,\n        0x85E7BB0F12278575ULL\n    },\n    .schedulePerm = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},\n    .ollvmBogusProb = 113,\n    .ollvmFlattenProb = 272,\n    .ollvmSubProb = 208,\n    .decoyAddrs = {0}\n};\n\n\n";
    }

    private static String emitCSnippetSecondary(long value, long valueAlt) {
        return "// Key diversification — all crypto keys derived from build identity\n\nint chimera_poly_is_active(uint64_t variantBit) {\n    return (chimera_poly_variant_mask & variantBit) ? 1 : 0;\n}\n\nuint64_t chimera_poly_derive_build_key(uint32_t slot) {\n    if (slot >= 8) slot &= 7;\n    // Mix the diversified key with the slot index and build identity\n    uint64_t k = chimera_poly_build.diversifiedKeys[slot];\n    k ^= chimera_poly_build_id;\n    k ^= (uint64_t)slot * 0x9E3779B97F4A7C15ULL;\n    k ^= k >> 33;\n    k *= 0xFF51AFD7ED558CCDULL;\n    k ^= k >> 29;\n    return k;\n}\n\n\n";
    }

    long finalizeSplitMixWord(long value) {
        long z = value;
        z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
        z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
        return z ^ (z >>> 31);
    }

}
