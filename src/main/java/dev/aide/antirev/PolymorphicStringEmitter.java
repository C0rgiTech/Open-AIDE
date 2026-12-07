package dev.aide.antirev;

import java.security.SecureRandom;
import java.util.List;
import java.util.Random;

public class PolymorphicStringEmitter {
    private final SecureRandom secureRandom;
    private final long seedValue;

    public PolymorphicStringEmitter(long value) {
        this.seedValue = value;
        this.secureRandom = new SecureRandom(encodeLittleEndianLong(value));
        this.noOpHook(value);
    }

    public String emitLocalKeyBufferPrologue(String textAlt, String text2, String text3) {
        return "    char abc[2];\\n    {\\n        // Derive decryption key from VM stat";
    }

    public String renderVerificationBecomes(String text) {
        StringBuilder sb = new StringBuilder();
        sb.append("// Staged Verification - input becomes part of VM state\n\n");
        sb.append("static void ").append(text).append("_process_input(\n");
        sb.append("    VFVMContext *ctx,\n");
        sb.append("    const char *user_input\n");
        sb.append(") {\n");
        sb.append("    // Hash user input into VM state (no direct comparison)\n");
        sb.append("    uint64_t input_hash = 0xCBF29CE484222325ULL;  // FNV-1a\n");
        sb.append("    for (const char *p = user_input; *p; p++) {\n");
        sb.append("        input_hash ^= (uint8_t)*p;\n");
        sb.append("        input_hash *= 0x100000001B3ULL;\n");
        sb.append("    }\n");
        sb.append("    \n");
        sb.append("    // Mix into VM cookie (affects all subsequent decryption)\n");
        sb.append("    ctx->cookie ^= input_hash;\n");
        sb.append("    ctx->vf ^= (uint32_t)(input_hash >> 32);\n");
        sb.append("    \n");
        sb.append("    // If input is correct, cookie will have specific value\n");
        sb.append("    // If wrong, all subsequent decryption will produce garbage\n");
        sb.append("    // No explicit error message - silent pollution\n");
        sb.append("}\n\n");
        sb.append("static int ").append(text).append("_decrypt_stage2(\n");
        sb.append("    VFVMContext *ctx,\n");
        sb.append("    const uint8_t *encrypted,\n");
        sb.append("    uint32_t len,\n");
        sb.append("    char *output\n");
        sb.append(") {\n");
        sb.append("    // Decryption depends on cookie (which depends on user input)\n");
        sb.append("    uint64_t key = ctx->cookie;\n");
        sb.append("    for (uint32_t i = 0; i < len; i++) {\n");
        sb.append("        uint8_t b = encrypted[i];\n");
        sb.append("        b ^= (uint8_t)(key & 0xFF);\n");
        sb.append("        b -= (uint8_t)((key >> 8) & 0xFF);\n");
        sb.append("        b = (b >> 3) | (b << 5);\n");
        sb.append("        output[i] = (char)b;\n");
        sb.append("        key = (key * 0x5DEECE66DULL + 0xBULL) ^ (uint64_t)b;\n");
        sb.append("    }\n");
        sb.append("    output[len] = 0;\n");
        sb.append("    \n");
        sb.append("    // Check if decrypted data looks valid (magic header)\n");
        sb.append("    // If user input was wrong, this check will fail silently\n");
        sb.append("    uint32_t magic = *(uint32_t*)output;\n");
        long expectedMagic = this.secureRandom.nextInt() & 0xFFFFFFFFL;
        sb.append("    if (magic != 0x").append(Long.toHexString(expectedMagic)).append("U) {\n");
        sb.append("        // Silent failure - enter pollution mode\n");
        sb.append("        ctx->pollution_active = 1;\n");
        sb.append("        memset(output, 0, len);\n");
        sb.append("        return 0;\n");
        sb.append("    }\n");
        sb.append("    \n");
        sb.append("    return 1;\n");
        sb.append("}\n\n");
        return sb.toString();
    }

    public String renderHashedStringVFVMContext() {
        return "// String hash lookup - no plaintext strings in binary\n\ntypedef struct {\n    uint32_t hash;\n    uint8_t encrypted[256];\n    uint32_t length;\n    uint64_t decrypt_key;\n} HashedString;\n\nstatic void decrypt_string_from_hash(\n    char *output,\n    uint32_t hash,\n    VFVMContext *ctx\n) {\n    // Find hashed string entry\n    extern HashedString hashed_strings[];\n    extern uint32_t hashed_strings_count;\n    \n    for (uint32_t i = 0; i < hashed_strings_count; i++) {\n        if (hashed_strings[i].hash == hash) {\n            // Decrypt on-the-fly\n            uint64_t key = hashed_strings[i].decrypt_key ^ ctx->cookie;\n            uint32_t len = hashed_strings[i].length;\n            for (uint32_t j = 0; j < len; j++) {\n                uint8_t b = hashed_strings[i].encrypted[j];\n                b ^= (uint8_t)(key & 0xFF);\n                b = (b >> 3) | (b << 5);\n                output[j] = (char)b;\n                key = (key >> 8) | (key << 56);\n            }\n            output[len] = 0;\n            return;\n        }\n    }\n    output[0] = 0;  // Not found\n}\n\n";
    }

    public String emitCSnippet(String text) {
        return "// Hidden JNI Registration - scattered and delayed\n\nstatic void* get_register_natives_ptr(JNIEnv *env) {\n    // Get function pointer via JNINativeInterface offset\n    void **vtable = *(void***)env;\n    // RegisterNatives is at offset 215 in JNINativeInterface\n    return vtable[215];\n}\n\ntypedef struct {\n    uint32_t class_hash;      // 类名hash（不保存明文）\n    uint32_t method_hash;     // 方法名hash\n    uint32_t sig_hash;        // 签名hash\n    void *real_fn;            // 真实函数指针（加密）\n    uint64_t decrypt_key;     // 解密密钥\n    uint8_t registered;       // 是否已注册\n} DelayedNativeEntry;\n\nstatic void register_native_delayed(\n    JNIEnv *env,\n    DelayedNativeEntry *entry,\n    VFVMContext *ctx\n) {\n    if (entry->registered) return;\n    \n    // Decrypt class/method/signature on-the-fly\n    char class_name[256];\n    char method_name[128];\n    char signature[128];\n    \n    decrypt_string_from_hash(class_name, entry->class_hash, ctx);\n    decrypt_string_from_hash(method_name, entry->method_hash, ctx);\n    decrypt_string_from_hash(signature, entry->sig_hash, ctx);\n    \n    jclass cls = (*env)->FindClass(env, class_name);\n    if (!cls) return;\n    \n    // Decrypt real function pointer\n    void *real_fn = (void*)((uint64_t)entry->real_fn ^ entry->decrypt_key ^ ctx->cookie);\n    \n    JNINativeMethod method = {method_name, signature, real_fn};\n    \n    // Call RegisterNatives via function pointer\n    typedef jint (*RegisterNativesFn)(JNIEnv*, jclass, const JNINativeMethod*, jint);\n    RegisterNativesFn reg_fn = (RegisterNativesFn)get_register_natives_ptr(env);\n    reg_fn(env, cls, &method, 1);\n    \n    // Wipe decrypted strings immediately\n    memset(class_name, 0, 256);\n    memset(method_name, 0, 128);\n    memset(signature, 0, 128);\n    \n    entry->registered = 1;\n}\n\n";
    }

    byte[] encodeLittleEndianLong(long value) {
        return java.nio.ByteBuffer.allocate(8)
                .order(java.nio.ByteOrder.LITTLE_ENDIAN).putLong(value).array();
    }

    public String formatOutputText(String text, long value) {
        byte[] bytes = text.getBytes();
        byte[] out = new byte[bytes.length];
        long key = value;
        for (int i = 0; i < bytes.length; i++) {
            byte b = (byte) (bytes[i] ^ i);
            b = (byte) (~b);
            b = (byte) (((b & 0xFF) >>> 3) | ((b & 0xFF) << 5));
            b = (byte) (b + ((key >>> 16) & 0xFFL));
            b = (byte) (b - ((key >>> 8) & 0xFFL));
            b = (byte) (b ^ (key & 0xFFL));
            out[i] = b;
            key = (key * 0x5DEECE66DL + 11L) ^ ((long) b << (i & 31));
        }
        StringBuilder sb = new StringBuilder();
        for (byte b : out) {
            sb.append(String.format("%02x", b & 0xFF));
        }
        return sb.toString();
    }

    private List<PolymorphicStringEmitter.StringTransformOp> resolveStringTransformOp(long textAlt) {
        Random rnd = new Random(textAlt);
        int count = 3 + rnd.nextInt(5);
        List<PolymorphicStringEmitter.StringTransformOp> ops = new java.util.ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            ops.add(PolymorphicStringEmitter.StringTransformOp.resolveStringTransformOp(rnd));
        }
        return ops;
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
    private void noOpHook(long value) {
        // 无可观测副作用（见 javadoc）
    }

    private enum StringTransformOp {
        XOR_KEY,
        ADD_KEY,
        SUB_KEY,
        XOR_POSITION,
        ROL_3,
        NOT,
        ROR_5;

        static PolymorphicStringEmitter.StringTransformOp resolveStringTransformOp(Random random) {
            PolymorphicStringEmitter.StringTransformOp[] vals = getEnumValues();
            return vals[random.nextInt(vals.length)];
        }

        private static PolymorphicStringEmitter.StringTransformOp[] getEnumValues() {
            return new PolymorphicStringEmitter.StringTransformOp[]{
                    XOR_KEY, SUB_KEY, ADD_KEY, ROL_3, ROR_5, NOT, XOR_POSITION
            };
        }

        String generateCode() {
            return "b ^= (uint8_t)(rkey & 0xFF);";
        }
    }
}
