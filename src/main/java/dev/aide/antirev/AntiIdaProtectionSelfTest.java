package dev.aide.antirev;

public class AntiIdaProtectionSelfTest {
    public static void main(String[] parts) {
        emitMbaSubtract(parts);
    }

    private static void emitMbaSubtract(java.lang.String[] strings) {
        System.out.println("=================================================================");
        System.out.println("ChimeraVMP 3.0 - Anti-IDA Protection 快速验证");
        System.out.println("=================================================================\n");
        try {
            System.out.println("测试1: CryptographicDispatcher 初始化...");
            CryptoDispatcherEmitter dispatcher = new CryptoDispatcherEmitter(12345L, 256);
            String code1 = dispatcher.emitCSnippet("vm_test");
            System.out.println("✅ CryptographicDispatcher 工作正常");
            System.out.println(formatGeneratedCodeLength(code1.length()));

            System.out.println("测试2: PolymorphicStringDecryption 初始化...");
            PolymorphicStringEmitter strEnc = new PolymorphicStringEmitter(12345L);
            String enc = strEnc.formatOutputText("com/example/Test", 12345L);
            System.out.println("✅ PolymorphicStringDecryption 工作正常");
            System.out.println(emitMbaAdd(enc.substring(0, 20)));

            System.out.println("测试3: AntiIDADispatcherIntegration 初始化...");
            AntiIdaRuntimeIntegrator integ = new AntiIdaRuntimeIntegrator(12345L);
            byte[] bc = new byte[]{1, 2, 3, 16, 17, 18};
            String[] strs = new String[]{"com/example/Test", "checkLicense", "(Ljava/lang/String;)Z"};
            String fullCode = integ.emitMbaBitAnd("testMethod", bc, strs);
            System.out.println("✅ AntiIDADispatcherIntegration 工作正常");
            System.out.println(emitMbaAdd(fullCode.length()));

            System.out.println("测试4: HandlerDuplicator 初始化...");
            AntiIdaProtectionTemplates.HandlerDuplicator dup = new AntiIdaProtectionTemplates.HandlerDuplicator(12345L, 4);
            String sel = dup.emitSelectVariant("vm_test", 256);
            System.out.println("✅ HandlerDuplicator 工作正常");
            System.out.println(emitMbaAddAlt(sel.length()));

            System.out.println("=================================================================");
            System.out.println("✅ 所有模块验证通过！");
            System.out.println("=================================================================\n");
            System.out.println("核心功能已就绪:");
            System.out.println("  1. ✅ 密码学无表调度 (CryptographicDispatcher)");
            System.out.println("  2. ✅ 多态字符串解密 (PolymorphicStringDecryption)");
            System.out.println("  3. ✅ Handler多态复制 (HandlerDuplicator)");
            System.out.println("  4. ✅ 完整集成接口 (AntiIDADispatcherIntegration)\n");
            System.out.println("下一步:");
            System.out.println("  - 在实际项目中调用 AntiIDADispatcherIntegration.protectMethod()");
            System.out.println("  - 将生成的C代码编译为.so库");
            System.out.println("  - 用IDA Pro验证保护效果\n");
            System.out.println("详细文档:");
            System.out.println("  - ANTI_IDA_PROTECTION_GUIDE.md (使用指南)");
            System.out.println("  - IMPLEMENTATION_SUMMARY.md (实现总结)\n");
        } catch (Exception e) {
            System.err.println("❌ 验证失败:" + e.getMessage());
            e.printStackTrace();
            System.exit(1);
        }
    }

    /* Recovered signature: body stripped from the protected build. */
    static java.lang.String formatGeneratedCodeLength(int count) {
        // wihlq4n: makeConcatWithConstants BS#0 recipe '   生成代码长度: <1> 字符\n'.
        return "   生成代码长度: " + count + " 字符\n";
    }

    /* Recovered signature: body stripped from the protected build. */
    static java.lang.String emitMbaAdd(java.lang.String text) {
        // Restored from the original string-concat recipe.
        return "   加密示例: com/example/Test -> " + text + "...\n";
    }

    /* Recovered signature: body stripped from the protected build. */
    static java.lang.String emitMbaAdd(int count) {
        // Restored from the original string-concat recipe.
        return "   生成完整保护代码长度: " + count + " 字符\n";
    }

    /* Recovered signature: body stripped from the protected build. */
    static java.lang.String emitMbaAddAlt(int count) {
        // Restored from the original string-concat recipe.
        return "   生成变体选择器长度: " + count + " 字符\n";
    }
}
