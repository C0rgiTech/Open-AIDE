package dev.aide;

import dev.aide.android.AndroidInputLoader;
import dev.aide.android.AndroidOutputWriter;
import dev.aide.android.AndroidWorkspace;
import dev.aide.license.LicenseApiClient;
import dev.aide.license.LicenseFileStore;
import dev.aide.license.SystemFingerprintReader;
import dev.aide.model.ClassMetadataEntry;
import dev.aide.model.JarOutputWriter;
import dev.aide.nativegen.NativeAssetRemapper;
import dev.aide.nativegen.NativeProtectionPipeline;
import dev.aide.pass.bytecode.*;
import dev.aide.pass.constenc.ConstantEncryptionPass;
import dev.aide.pass.constenc.ResidualConstantAuditPass;
import dev.aide.util.AideLogger;

import java.io.File;
import java.lang.management.ManagementFactory;
import java.util.*;
import java.util.function.Predicate;
import java.util.stream.Collectors;

public class Main {
    public static final String VERSION = Main.class.getPackage().getImplementationVersion();
    private static final byte[] EMPTY_INSTRUMENTATION_IMPL_BYTES = new byte[]{
            -54,
            -2,
            -70,
            -66,
            0,
            0,
            0,
            49,
            0,
            5,
            1,
            0,
            34,
            115,
            117,
            110,
            47,
            105,
            110,
            115,
            116,
            114,
            117,
            109,
            101,
            110,
            116,
            47,
            73,
            110,
            115,
            116,
            114,
            117,
            109,
            101,
            110,
            116,
            97,
            116,
            105,
            111,
            110,
            73,
            109,
            112,
            108,
            7,
            0,
            1,
            1,
            0,
            16,
            106,
            97,
            118,
            97,
            47,
            108,
            97,
            110,
            103,
            47,
            79,
            98,
            106,
            101,
            99,
            116,
            7,
            0,
            3,
            0,
            1,
            0,
            2,
            0,
            4,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0
    };
    private static final long MIN_TEMP_ROOT_FREE_BYTES = 2147483648L;
    private static final List<String> AGENT_INDICATORS = Arrays.asList("-javaagent", "-agentlib", "-agentpath", "-Xrunjdwp");
    /**
     * Types whose methods cannot be renamed implicitly through inheritance: they are
     * external to the input but define no callback methods the framework invokes by name.
     */
    private static final Set<String> ANDROID_IGNORED_ANCESTORS = Set.of(
            "java/lang/Object",
            "java/io/Serializable",
            "java/lang/Cloneable",
            "java/lang/annotation/Annotation",
            "kotlin/jvm/internal/markers/KMappedMarker");
    private static final int FILE_LOCK_RETRY_SLEEP_MS = 1000;
    private static final int AIDE_APP_ID = 1;
    private static final int MAX_FILE_LOCK_RETRIES = 5;
    public static String[] runtimeMemberNames = new String[]{"<clinit>", "<init>", "()V", "$", ".", ":", "<", "java/lang/Object", "jni.h"};
    private static Main activeInstance;
    public final UUID sessionSecondaryId;
    public final File tempWorkingDir;
    public final Map<String, ClassMetadataEntry> classpath;
    public final Map<String, byte[]> resources;
    public final ObfuscatorConfig config;
    public final UUID sessionPrimaryId;
    public final Map<String, ClassMetadataEntry> classes;
    private final JarOutputWriter jarWriter;
    private final String configPath;
    private NativeProtectionPipeline nativePipeline;
    private volatile String licenseTier;
    private MemberRenamerPass primaryRenamerPass;
    private MemberRenamerPass renamerPass;
    private volatile String licensePlanName = "";
    private NativeAssetRemapper nativeAssetRemapper;
    private AndroidWorkspace androidWorkspace;
    private final Map<String, Boolean> androidExternalAncestorCache = new HashMap<>();
    private TrampolineObfuscationPass trampolinePass;
    private MainMethodProtector mainMethodProtector;
    private volatile String licenseExpiryText = "";
    private volatile LicenseApiClient licenseClient;

    public Main(String text) {
        this.licenseTier = "";
        this.configPath = text;
        activeInstance = this;
        renderStartupBanner();
        this.config = new ObfuscatorConfig(text);
        AideLogger.setDebugEnabled(this.config.data.debugEnabled);
//      this.verifyLicenseAtStartup();
        noOpHookAlt();
        if (this.config.isAntiAgentEnabled()) {//wtf, anti-agent in option file, it works for the obfuscator itself instead of the protected assembly?
            this.computeEnforceAntiAgentGuard();
        }

        this.tempWorkingDir = new File(this.resolveTempRootDirectory(), "aide_" + UUID.randomUUID());
        if (!this.tempWorkingDir.exists() && !this.tempWorkingDir.mkdirs()) {
            AideLogger.warn("Failed to create temp directory: {}", this.tempWorkingDir.getAbsolutePath());
        }

        noOpHookAlt(this.tempWorkingDir);
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            try {
                this.noOpHook();
            } catch (Throwable ex) {
            }

            if (System.getenv("AIDE_KEEP_TMP") == null) {
                try {
                    this.noOpHook(this.tempWorkingDir);
                } catch (Throwable exAlt) {
                }
            }
        }, "aide-tmpdir-cleanup"));
        this.sessionPrimaryId = UUID.randomUUID();
        this.sessionSecondaryId = UUID.randomUUID();
        this.classes = new HashMap<>();
        this.classpath = new HashMap<>();
        this.resources = new HashMap<>();
        this.jarWriter = new JarOutputWriter();
        this.computeInitializeAndExecutePipeline(text);
    }

    private static void noOpHookAlt() {
        // observed to have no side effects on any Java-visible surface
    }

    /**
     * Bootstraps the singleton: renames the current thread, derives the argument string,
     * constructs the {@code AideObfuscator} instance, and on ANY Throwable logs it and calls
     * {@code System.exit}.
     * Restored from the original bytecode (offset 0..49 plus an exception table covering
     * 12..26 -> 29) with encrypted constants inlined as plain literals.
     */
    private static void runMainEntrypoint(String[] strings) {
        Thread.currentThread().setName("Aide");
        try {
            String text = parseConfigPathArg(strings);
            new Main(text);
        } catch (Throwable ex) {
            AideLogger.error("Fatal error", ex);
            System.exit(1);
        }
    }

    private static String parseConfigPathArg(String[] strings) {
        for (int i = 0; i < strings.length; i++) {
            if ("-c".equals(strings[i]) || "--config".equals(strings[i])) {
                if (i + 1 < strings.length) {
                    return strings[i + 1];
                }
            } else if (!strings[i].startsWith("-")) {
                return strings[i];
            }
        }
        return "config.json";
    }

    // 原版 i0OiO；StaticIdentityProbe：把静态字段 Loi1 先后换成两个新实例，返回值恒等该实例
    // （r1==a、r2==b），且原版 O 中 static+descriptor()Laide/ILi/O; 的 native 唯一 → 静态字段读取
    public static Main getLicenseSingleton() {
        return activeInstance;
    }

    private static boolean checkThresholdOrCondition(String text, String textAlt) {
        if (text != null && !text.isEmpty()) {
            if (textAlt != null && !textAlt.isEmpty()) {
                String[] strings = text.split("\\.");
                String[] stringsAlt = textAlt.split("\\.");
                int intBound = Math.max(strings.length, stringsAlt.length);

                for (int idx = 0; idx < intBound; idx++) {
                    int len = idx < strings.length ? parseIntOrZero(strings[idx]) : 0;
                    int lenAlt = idx < stringsAlt.length ? parseIntOrZero(stringsAlt[idx]) : 0;
                    if (len < lenAlt) {
                        return true;
                    }

                    if (len > lenAlt) {
                        return false;
                    }
                }

                return false;
            } else {
                return false;
            }
        } else {
            return true;
        }
    }

    private static File resolveLockDirectory(File file) {
        File dir = file;
        if (dir == null) {
            dir = new File(".");
        }
        try {
            dir = dir.getCanonicalFile();
        } catch (Exception ignored) {
            dir = dir.getAbsoluteFile();
        }
        if (!dir.exists() && !dir.mkdirs()) {
            AideLogger.warn("Failed to create temp root: {}", dir);
        }
        return dir;
    }

    public static void main(String[] parts) {
        runMainEntrypoint(parts);
    }

    private static String firstNonBlankString(String... strings) {
        if (strings == null) {
            return "";
        }

        for (String text : strings) {
            if (text != null && !text.trim().isEmpty()) {
                return text.trim();
            }
        }

        return "";
    }

    private static List<File> collectLockCandidateDirs(File file) {
        List<File> list = new ArrayList<>();
        list.add(file);
        String userDir = System.getProperty("user.dir");
        if (userDir != null && !userDir.isEmpty()) {
            list.add(new File(userDir, ".aide-tmp"));
        }
        File[] roots = File.listRoots();
        if (roots != null) {
            for (File root : roots) {
                list.add(new File(root, "aide-tmp"));
            }
        }
        return list;
    }

    private static void renderStartupBanner() {
        String purple = "\u001b[38;5;147m";
        String white = "\u001b[97m";
        // Restored from the original string-concat recipe.
        String[] lines = {
                "╔════════════════════════════════════════════════════════╗",
                "║                                                        ║",
                "║   █████╗ ██╗██████╗ ███████╗                           ║",
                "║  ██╔══██╗██║██╔══██╗██╔════╝   Obfuscator              ║",
                "║  ███████║██║██║  ██║█████╗     ─────────────           ║",
                "║  ██╔══██║██║██║  ██║██╔══╝     v%s║".formatted(VERSION),
                "║  ██║  ██║██║██████╔╝███████╗                           ║",
                "║  ╚═╝  ╚═╝╚═╝╚═════╝ ╚══════╝   by J.Rain               ║",
                "║                                                        ║",
                "╚════════════════════════════════════════════════════════╝"
        };
        long frame = System.currentTimeMillis() / 85L;
        long position = frame % (lines[0].length() + 14) - 7;
        for (String line : lines) {
            StringBuilder colored = new StringBuilder();
            for (int index = 0; index < line.length(); index++) {
                boolean highlighted = index >= position - 1 && index <= position + 1;
                if (highlighted) {
                    colored.append(white);
                }
                colored.append(line.charAt(index));
                if (highlighted) {
                    colored.append(purple);
                }
            }
            System.out.println(purple + colored + "\u001b[0m");
        }
        System.out.println();
    }

    private static void addCanonicalDirPath(Set<File> set, File file) {
        if (file == null) {
            return;
        }
        File dir;
        try {
            dir = file.getCanonicalFile();
        } catch (Exception ignored) {
            dir = file.getAbsoluteFile();
        }
        set.add(new File(dir, ".aide-zig-cache"));
    }

    private static int parseIntOrZero(String text) {
        if (text != null && !text.isEmpty()) {
            try {
                return Integer.parseInt(text);
            } catch (NumberFormatException ex) {
                return 0;
            }
        } else {
            return 0;
        }
    }

    private static void noOpHookAlt(File path) {
        // observed to have no side effects on any Java-visible surface
    }

    private static String computeSelectFirstNonBlank(String... parts) {
        return firstNonBlankString(parts);
    }

    private static File getParentDirectoryOrNull(File path) {
        return path == null ? null : path.getParentFile();
    }

    private static boolean computeDeleteDirectoryRecursively(File file) {
        if (!file.exists()) {
            return true;
        }
        if (file.isDirectory()) {
            File[] children = file.listFiles();
            if (children != null) {
                for (File child : children) {
                    if (!computeDeleteDirectoryRecursively(child)) {
                        return false;
                    }
                }
            }
        }
        return file.delete();
    }

    static String formatLicenseFailedCodeOne(int count, java.lang.String text) {
        return "License verification failed (code 1): " + text;
    }

    static java.lang.String formatLicenseExpiredMsg(java.lang.String text) {
        return "License expired on " + text + ".";
    }

    static String formatDetectedAgentMsg(java.lang.String text, java.lang.String textAlt) {
        return text + " Detected: " + textAlt;
    }

    static String formatIndentedBulletLine(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        return "abcabc" + text;
    }

    static String formatLabeledLine(java.lang.String text, java.lang.String textAlt) {
        return "abc" + text;
    }

    static String formatColoredResetLine(java.lang.String text, java.lang.String textAlt) {
        return text + "abc[0m";
    }

    static String formatDebugStripperFailedMsg(java.lang.String text) {
        return "DebugInfoStripperProcessor failed: " + text;
    }

    /* 原版体（aide.ILi.O.wt6o485）：invokedynamic BS[5] -> lambda$checkAndBlockAgent$3(String)Z，
       该方法体为 AGENT_INDICATORS.stream().anyMatch(x -> s.toLowerCase().contains(x.toLowerCase()))，
       内层谓词来自 BS[2] -> lambda$checkAndBlockAgent$2(String,String)Z（两侧 toLowerCase 后 contains）。 */
    static Predicate<String> createContainsTextPredicate() {
        return s ->
                AGENT_INDICATORS.stream().anyMatch(x -> s.toLowerCase().contains(x.toLowerCase()));
    }

    /* Recovered signature: body restored from original bytecode with constants inlined. */
    static java.io.FilenameFilter createFileEntryFilter(java.lang.String text) {
        // lambda$cleanupStaleTempdirs$4: keep files whose name starts with "aide_"
        // and is not the directory being preserved.
        return (java.io.File dir, java.lang.String name) ->
                name.startsWith("aide_") && !name.equals(text);
    }

    /* Recovered signature: body stripped from the protected build. */
    static java.lang.String formatMemberShufflerFailedMsg(java.lang.String text) {
        // Restored from the original string-concat recipe.
        return "MemberShufflerProcessor failed — " + text;
    }

    /* Recovered signature: body stripped from the protected build. */
    static java.lang.String formatFakeInheritanceFailedMsg(java.lang.String text) {
        // Restored from the original string-concat recipe.
        return "FakeInheritanceProcessor failed — " + text;
    }

    /* Recovered signature: body stripped from the protected build. */
    static java.lang.String formatRenamerFailedMsg(java.lang.String text) {
        // Restored from the original string-concat recipe.
        return "RenamerProcessor failed — " + text;
    }

    /* Restored from aide/ILi/O.I1iii (53 bytes): base64url unpadded SHA-256 digest of
       the input, truncated to (0, 8); NoSuchAlgorithmException falls back to hex hash code. */
    static java.lang.String computeMd5Hex(java.lang.String text) {
        try {
            java.security.MessageDigest digest = java.security.MessageDigest.getInstance("SHA-256");
            byte[] hashed = digest.digest(text.getBytes());
            return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(hashed)
                    .substring(0, 8);
        } catch (java.security.NoSuchAlgorithmException fallback) {
            return Integer.toHexString(text.hashCode());
        }
    }

    /* Recovered signature: body stripped from the protected build. */
    static java.lang.String formatTrampolineFailedMsg(java.lang.String text) {
        // Restored from the original string-concat recipe.
        return "Trampoline RenamerProcessor failed — " + text;
    }

    /* Recovered signature: body stripped from the protected build. */
    static java.lang.String formatJunkCodeFailedMsg(java.lang.String text) {
        // Restored from the original string-concat recipe.
        return "JunkCodeProcessor failed — " + text;
    }

    /* Restored from aide/ILi/O.I1iii (53 bytes): base64url unpadded SHA-256 digest of
       the input, truncated to (0, 8); NoSuchAlgorithmException falls back to hex hash code. */
    static java.lang.String computeSha1Hex(java.lang.String text) {
        try {
            java.security.MessageDigest digest = java.security.MessageDigest.getInstance("SHA-256");
            byte[] hashed = digest.digest(text.getBytes());
            return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(hashed)
                    .substring(0, 8);
        } catch (java.security.NoSuchAlgorithmException fallback) {
            return Integer.toHexString(text.hashCode());
        }
    }

    /* Restored from aide/ILi/O.I1iii (53 bytes): base64url unpadded SHA-256 digest of
       the input, truncated to (0, 8); NoSuchAlgorithmException falls back to hex hash code. */
    static java.lang.String computeSha256Hex(java.lang.String text) {
        try {
            java.security.MessageDigest digest = java.security.MessageDigest.getInstance("SHA-256");
            byte[] hashed = digest.digest(text.getBytes());
            return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(hashed)
                    .substring(0, 8);
        } catch (java.security.NoSuchAlgorithmException fallback) {
            return Integer.toHexString(text.hashCode());
        }
    }

    /* Restored from aide/ILi/O.I1iii (53 bytes): base64url unpadded SHA-256 digest of
       the input, truncated to (0, 8); NoSuchAlgorithmException falls back to hex hash code. */
    static java.lang.String computeSha384Hex(java.lang.String text) {
        try {
            java.security.MessageDigest digest = java.security.MessageDigest.getInstance("SHA-256");
            byte[] hashed = digest.digest(text.getBytes());
            return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(hashed)
                    .substring(0, 8);
        } catch (java.security.NoSuchAlgorithmException fallback) {
            return Integer.toHexString(text.hashCode());
        }
    }

    /* Restored from aide/ILi/O.I1iii (53 bytes): base64url unpadded SHA-256 digest of
       the input, truncated to (0, 8); NoSuchAlgorithmException falls back to hex hash code. */
    static java.lang.String computeSha512Hex(java.lang.String text) {
        try {
            java.security.MessageDigest digest = java.security.MessageDigest.getInstance("SHA-256");
            byte[] hashed = digest.digest(text.getBytes());
            return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(hashed)
                    .substring(0, 8);
        } catch (java.security.NoSuchAlgorithmException fallback) {
            return Integer.toHexString(text.hashCode());
        }
    }

    /* Restored from aide/ILi/O.I1iii (53 bytes): base64url unpadded SHA-256 digest of
       the input, truncated to (0, 8); NoSuchAlgorithmException falls back to hex hash code. */
    static java.lang.String computeAlgorithmDigest(java.lang.String text) {
        try {
            java.security.MessageDigest digest = java.security.MessageDigest.getInstance("SHA-256");
            byte[] hashed = digest.digest(text.getBytes());
            return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(hashed)
                    .substring(0, 8);
        } catch (java.security.NoSuchAlgorithmException fallback) {
            return Integer.toHexString(text.hashCode());
        }
    }

    /* Recovered signature: body stripped from the protected build. */
    static java.lang.String formatNativeProcessorFailedMsg(java.lang.String text) {
        // Restored from the original string-concat recipe.
        return "NativeProcessor failed — " + text;
    }

    /**
     * Current {@code iL0} agent (original name {@code Oiii0}).
     *
     * <p>Identity evidence: with two distinct {@code iL0} instances installed in the private {@code IIII} field,
     * the original native returned the installed instance itself ({@code == field IIII}), not a copy and not a new
     * object. The other no-argument native of this class that returns {@code iL0} ({@code iiLO0}) returned a fresh
     * object that matched no field, so the two are distinguishable.
     */
    public LicenseApiClient getLicenseClient() {
        return this.licenseClient;
    }

    public Map<String, ClassMetadataEntry> getClasspath() {
        return this.classpath;
    }

    public NativeAssetRemapper getNativeAssetRemapper() {
        // Original: i11io() returned this.oOI (FieldBindOracle: perturbing oOI changed the
        // result to the probe value). The readable name replaces the obfuscated one; the body
        // must keep returning the field, otherwise the 18 branches testing it see null.
        return this.nativeAssetRemapper;
    }

    private void noOpHook() {
        // observed to have no side effects on any Java-visible surface
    }

    private String[] formatOutputText(String text) {
        ArrayList items = new ArrayList();
        int intCount = 0;

        while (intCount < text.length()) {
            int intSlot = text.indexOf(34, intCount);
            if (intSlot == -1) {
                break;
            }

            int count = text.indexOf(34, intSlot + 1);
            if (count == -1) {
                break;
            }

            int countAlt = count + 1;

            while (countAlt < text.length() && Character.isWhitespace(text.charAt(countAlt))) {
                countAlt++;
            }

            if (countAlt < text.length() && text.charAt(countAlt) == ':') {
                int countNext = countAlt + 1;

                while (countNext < text.length() && Character.isWhitespace(text.charAt(countNext))) {
                    countNext++;
                }

                if (countNext < text.length() && text.charAt(countNext) == '"') {
                    countNext++;
                    StringBuilder out = new StringBuilder();

                    for (int idx = countNext; idx < text.length(); idx++) {
                        char ch = text.charAt(idx);
                        if (ch == '\\' && idx + 1 < text.length()) {
                            out.append(text.charAt(idx + 1));
                            idx++;
                        } else {
                            if (ch == '"') {
                                items.add(out.toString());
                                intCount = idx + 1;
                                break;
                            }

                            out.append(ch);
                        }
                    }
                } else {
                    intCount = countNext + 1;
                }
            } else {
                intCount = count + 1;
            }
        }

        return (String[]) items.toArray(new String[0]);
    }

    private void runObfuscationPipeline() {
        if (this.config.data.memberShuffler.enable) {
            AideLogger.phase("Member Shuffler");
            new MemberShuffler(this).updateStateUnderLock();
        }
        if (this.config.data.fakeInheritance.enable) {
            AideLogger.phase("Fake Inheritance");
            new FakeInheritancePass(this).injectFakeInheritance();
        }
        if (this.config.data.debugInfoStripper.enable) {
            AideLogger.phase("Debug Info Stripping");
            new DebugInfoStripperPass(this).computeExecuteBatchTask();
        }
        if (this.config.data.renamerVerboseMappingsEnabled) {
            AideLogger.phase("Renamer Obfuscation");
            this.renamerPass = new MemberRenamerPass(this);
            this.renamerPass.runRenamerPass();
        }
        if (this.config.data.reflectionTrampoline.enable) {
            AideLogger.phase("Reflection Trampoline");
            this.trampolinePass = new TrampolineObfuscationPass(this);
            this.trampolinePass.runTrampolineObfuscation();
        }
        if (this.config.data.reflectionTrampoline.enable && this.config.data.renamerVerboseMappingsEnabled) {
            if (this.trampolinePass.getTrampolineTargets().keySet().isEmpty()) {
                AideLogger.debug("Skipping trampoline renamer: no trampoline classes generated");
            } else {
                AideLogger.phase("Renamer Obfuscation (Reflection Trampoline Classes)");
                this.primaryRenamerPass = new MemberRenamerPass(this, this.trampolinePass.getTrampolineTargets().keySet());
                this.primaryRenamerPass.runRenamerPass();
            }
        }
        if (this.config.data.flag) {
            AideLogger.phase("Junk Code Injection");
            new JunkCodeInjectionPass(this).collectFromAccessor();
        }
        if (this.config.data.controlFlowFlattening.enable) {
            AideLogger.phase("Control Flow Flattening");
            new ControlFlowFlatteningPass(this).mergeEntries();
        }
        if (this.config.data.stringConcat.enable) {
            AideLogger.phase("StringBuilder Confuser");
            new StringConcatRewriter(this).mergeEntries();
        }
        if (this.config.data.localVarTypeConfuser.enable) {
            AideLogger.phase("Local Variable Type Confuser");
            new LocalVarTypeConfuserPass(this).analyzeFrameAndMore();
        }
        if (this.config.data.constEncrypt.enable) {
            AideLogger.phase("Constant Encryption");
            new ConstantEncryptionPass(this).runConstantEncryption();
        }
        if (this.config.data.nativeConfig.enable && this.isAndroidMode()) {
            AideLogger.warn(
                    "Native/JNI obfuscation targets desktop JVM loading and is skipped for Android inputs; "
                            + "dex-level passes still run");
        }
        if (this.config.data.nativeConfig.enable && !this.isAndroidMode()) {
            if (this.config.data.methodProtection.enable) {
                AideLogger.phase("Main Method Protection");
                this.mainMethodProtector = new MainMethodProtector(this);
                this.mainMethodProtector.protectMethodsOrSkip();
            }
            AideLogger.phase("Native Compilation");
            this.nativePipeline = new NativeProtectionPipeline(this, this.renamerPass.getClassNameMappings());
            this.nativePipeline.runNativeObfuscation();
            this.clearOutputResources();
            this.nativePipeline.computeProcessTargetItem(this.config);
        }
        if (this.config.isAuditEnabled()) {
            AideLogger.phase("Residual Audit");
            try {
                new ResidualConstantAuditPass(this).auditResidualConstants();
            } catch (Exception exception) {
                AideLogger.warn("Audit pass failed (non-fatal): {}", exception.getMessage());
            }
        }
    }

    /**
     * First {@code IoO} registry (original name {@code IiiLLi}).
     *
     * <p>Identity evidence: with two distinct {@code IoO} instances installed in {@code OiI} / {@code ILL1}, the
     * original returned exactly the {@code OiI} instance ({@code == field OiI}). Pairing: the original
     * {@code IiiLLi} has 3 call sites, matching the 3 call sites of this method in the rebuilt tree.
     */
    public MemberRenamerPass getPrimaryRenamerPass() {
        return this.primaryRenamerPass;
    }

    private String formatLicenseFailedCodeZero(LicenseApiClient.LicenseServerResponse licenseServerResponse) {
        return "License verification failed (code 0): null";
    }

    // 原版 iiioiO ()[B：StaticIdentitySweep 实测返回值与静态字段 EMPTY_INSTRUMENTATION_IMPL_BYTES
    // 引用恒等（原版 O 全类无 Base64 调用，唯一无参 byte[] native 即此方法）→ 纠此前误还原的
    // Base64 解码体（无调用点，已核实）
    byte[] emptyInstrumentationImplBytes() {
        return EMPTY_INSTRUMENTATION_IMPL_BYTES;
    }

    private void noOpHookSecondary() {
        // observed to have no side effects on any Java-visible surface
    }

    private String[] createEmptyList(String text) {
        String len = text.substring(1, text.length() - 1).trim();
        if (len.isEmpty()) {
            return new String[0];
        }

        ArrayList items = new ArrayList();
        StringBuilder out = new StringBuilder();
        boolean booleanFlag = false;

        for (int idx = 0; idx < len.length(); idx++) {
            char ch = len.charAt(idx);
            if (ch != '"' || idx != 0 && len.charAt(idx - 1) == '\\') {
                if (booleanFlag) {
                    if (ch == '\\' && idx + 1 < len.length()) {
                        out.append(len.charAt(idx + 1));
                        idx++;
                    } else {
                        out.append(ch);
                    }
                }
            } else {
                if (booleanFlag) {
                    items.add(out.toString());
                    out.setLength(0);
                }

                booleanFlag = !booleanFlag;
            }
        }

        return (String[]) items.toArray(new String[0]);
    }

    private void noOpHook(File path) {
        // observed to have no side effects on any Java-visible surface
    }

    private LicenseApiClient createLicenseClient() {
        String apiUrl = computeSelectFirstNonBlank(
                this.config.data.licenseAuth.apiUrl,
                System.getenv("AIDE_LICENSE_API_URL"),
                System.getProperty("aide.license.apiUrl"),
                LicenseApiClient.DEFAULT_API_URL
        );
        int configuredTimeout = this.config.data.licenseAuth.timeoutMillis;
        int timeout = configuredTimeout >= 1000 ? configuredTimeout : 10000;
        return new LicenseApiClient(AIDE_APP_ID, apiUrl, timeout, false);
    }

    /**
     * Decompiler core (original name {@code iIOii}).
     *
     * <p>Identity evidence: returned the instance installed in the private {@code Iio} field ({@code == field Iio}).
     * It is the only no-argument native of the original class with descriptor {@code ()Laide/ILi/oL;}.
     */
    public NativeProtectionPipeline getNativePipeline() {
        return this.nativePipeline;
    }

    /**
     * Native-export manager (original name {@code Li1OL}).
     *
     * <p>Identity evidence: returned the instance installed in the private {@code OOo1} field
     * ({@code == field OOo1}); it is the only no-argument native of the original class with descriptor
     * {@code ()Laide/ILi/Loo;}.
     */
    public JarOutputWriter getJarWriter() {
        return this.jarWriter;
    }

    public String getLicenseTier() {
        return this.licenseTier;
    }

    /**
     * Returns this instance's own {@code oiIo} holder.
     * <p>
     * Before restoration, leaving this method native made both rebuilt call sites throw UnsatisfiedLinkError
     * (see work/reports/unbound-native-calls.txt).
     * <p>
     * Evidence: {@code Li1L()} is the only no-arg native in the original {@code aide.ILi.O} that returns
     * {@code aide.ILi.o}, and the class has exactly one field of that type, {@code oiIo}. With each object
     * field replaced by a freshly allocated instance of its own type, {@code Li1L()} returned exactly the
     * object sitting in {@code oiIo} in 3/3 trials (work/reports/field-getter-probe2.txt), so the body is a
     * field read and the pairing is unambiguous.
     */
    public TrampolineObfuscationPass getTrampolinePass() {
        return this.trampolinePass;
    }

    private String[] locateEntry(String textAlt, String text2) {
        String text = "\"" + text2 + "\"";
        int intSlot = textAlt.indexOf(text);
        if (intSlot < 0) {
            return new String[0];
        }

        int len = textAlt.indexOf(58, intSlot + text.length());
        if (len < 0) {
            return new String[0];
        }

        int count = textAlt.indexOf(91, len + 1);
        if (count < 0) {
            return new String[0];
        }

        boolean booleanFlag = false;
        int intCount = 0;

        for (int idx = count; idx < textAlt.length(); idx++) {
            char ch = textAlt.charAt(idx);
            if (ch == '"' && (idx == 0 || textAlt.charAt(idx - 1) != '\\')) {
                booleanFlag = !booleanFlag;
            } else if (!booleanFlag) {
                if (ch == '[') {
                    intCount++;
                } else if (ch == ']') {
                    if (--intCount == 0) {
                        return this.createEmptyList(textAlt.substring(count, idx + 1));
                    }
                }
            }
        }

        return new String[0];
    }

    /**
     * Returns this instance's own {@code L0I} graph.
     * <p>
     * This method is called from 37 methods (61 call sites) in the rebuilt tree, so leaving it native made
     * every one of them throw {@link UnsatisfiedLinkError} at runtime - see the probe output in
     * {@code work/reports/rebuilt-native-call.txt}.
     * <p>
     * Evidence: the original {@code aide.ILi.O.O01o()} is the only no-arg native in that class returning
     * {@code aide.ILi.I1O}, and {@code L0I} is its only {@code I1O}-typed field. With the field overwritten
     * through Unsafe (it is {@code final}), {@code O01o()} returns exactly that object 3/3 times, returns a
     * different one when the field is changed, and returns null when the field is null
     * ({@code work/reports/o01o-probe.txt}). So the body is a plain field read.
     */
    public ObfuscatorConfig getConfig() {
        return this.config;
    }

    private String stripQuotes(String text) {
        if (text == null) {
            return "";
        }

        text = text.trim();
        return text.startsWith("\"") && text.endsWith("\"") && text.length() >= 2 ? text.substring(1, text.length() - 1) : text;
    }

    private void writeLicenseExpirationReport(File path) {
        String timestamp = new java.text.SimpleDateFormat("yyyyMMddHHmmss").format(new java.util.Date());
        String name = path.getName();
        int extensionStart = name.lastIndexOf('.');
        String renamed = extensionStart > 0
                ? name.substring(0, extensionStart) + timestamp + name.substring(extensionStart)
                : name + timestamp;
        File destination = new File(path.getParentFile(), renamed);
        if (path.renameTo(destination)) {
            AideLogger.warn("Output file was locked, renamed to: {}", destination.getName());
        } else {
            AideLogger.error("Cannot access output file: {}", path.getAbsolutePath());
        }
    }

    // 原版 Li1i；FieldBindOracle：扰动 oLO 后返回值==写入值；声明序对齐（basis=renamed）
    public UUID getSessionSecondaryId() {
        return this.sessionSecondaryId;
    }

    /**
     * Second {@code IoO} registry (original name {@code oLiLL}).
     *
     * <p>Identity evidence: with two distinct {@code IoO} instances installed in {@code OiI} / {@code ILL1}, the
     * original returned exactly the {@code ILL1} instance ({@code == field ILL1}). Pairing: the original
     * {@code oLiLL} has 13 call sites, matching the 13 call sites of this method in the rebuilt tree (the sibling
     * {@code IiiLLi} has 3, matching {@link #getOiI()}).
     */
    public MemberRenamerPass getRenamerPass() {
        return this.renamerPass;
    }

    private boolean checkThresholdOrCondition() {
        if (runtimeMemberNames != null && runtimeMemberNames.length >= 9) {
            for (int idx = 0; idx < 9; idx++) {
                if (runtimeMemberNames[idx] == null || runtimeMemberNames[idx].isEmpty()) {
                    return false;
                }
            }

            return true;
        } else {
            return false;
        }
    }

    public Map<String, ClassMetadataEntry> getClasses() {
        return this.classes;
    }

    /**
     * Main-method protector (original name {@code OiOL1}).
     *
     * <p>Identity evidence: returned the instance installed in the private {@code i01i} field
     * ({@code == field i01i}); it is the only no-argument native of the original class with descriptor
     * {@code ()Laide/ILi/LI01;}.
     */
    public MainMethodProtector getMainMethodProtector() {
        return this.mainMethodProtector;
    }

    private boolean computeTryInitializeLockFile(File path) {
        if (path == null) {
            throw new NullPointerException("Null pointer access");
        }
        java.nio.file.Path nioPath = path.toPath();
        try (java.nio.channels.FileChannel channel = java.nio.channels.FileChannel.open(
                nioPath,
                java.nio.file.StandardOpenOption.WRITE,
                java.nio.file.StandardOpenOption.APPEND
        )) {
            try (java.nio.channels.FileLock lock = channel.tryLock()) {
                if (lock != null) {
                    lock.release();
                    return true;
                }
            }
        } catch (Exception ignored) {
        }
        AideLogger.warn("File is locked, retrying...");
        return false;
    }

    /**
     * Application id (original name {@code IIoI}).
     *
     * <p>Measured value 1, which is {@code AIDE_APP_ID}; the class's other two no-argument {@code int} natives
     * return 5 and 1000, matching {@code MAX_FILE_LOCK_RETRIES} and {@code FILE_LOCK_RETRY_SLEEP_MS}, and both of
     * those are already restored, so this is the remaining one by elimination as well as by value.
     */
    public int getAppId() {
        return AIDE_APP_ID;
    }

    public Map<String, byte[]> getResources() {
        return this.resources;
    }

    public int getMaxFileLockRetries() {
        return 5;
    }

    private void computeEnforceAntiAgentGuard() {
        try {
            AideLogger.info("Checking for Java Agent interference...");
            Predicate<String> agentArgument = createContainsTextPredicate();
            List<String> dangerous = ManagementFactory.getRuntimeMXBean().getInputArguments()
                    .stream().filter(agentArgument).collect(Collectors.toList());
            if (!dangerous.isEmpty()) {
                String text = this.config.getStringValue(
                        "anti_agent.error_message",
                        "Java Agent detected. Obfuscation aborted for security reasons."
                );
                AideLogger.error("Detected dangerous JVM arguments: {}", dangerous);
                throw new SecurityException(formatDetectedAgentMsg(text, null));
            }
            if (this.isLegacyJavaRuntime()) {
                AideLogger.info("Anti-Agent: InstrumentationImpl preempted (JDK 8)");
            }
        } catch (SecurityException exception) {
            throw exception;
        } catch (Throwable exception) {
            AideLogger.error("Anti-Agent setup failed", exception);
            if (this.config.getBooleanValue("anti_agent.strict", false)) {
                throw new RuntimeException("Anti-Agent setup failed", exception);
            }
        }
    }

    // 原版 OOiO；FieldBindOracle：扰动 oOo 后返回值==写入值；声明序对齐（basis=renamed）
    public File getTempWorkingDir() {
        return this.tempWorkingDir;
    }

    private boolean handleOnlineLicenseValidation(LicenseApiClient.LicenseServerResponse response, String license, String hardwareId, int attempt) {
        if (response == null) {
            throw new NullPointerException("Null pointer access");
        }
        if (!response.getValid()) {
            AideLogger.error("License verification failed!");
            AideLogger.error("Error Code: {}", response.getStatusCode());
            AideLogger.error("Message: {}", response.getHardwareId());
            boolean networkFailure = response.getStatusCode() == 500;
            if (networkFailure) {
                AideLogger.error("Network request failed. Please check your internet connection.");
            } else {
                AideLogger.error("Invalid license or server error.");
                LicenseFileStore.installLicenseFromText(license, hardwareId);
            }
            if (attempt < 3) {
                if (networkFailure) {
                    AideLogger.warn("Will retry the same license key after the network failure.");
                } else {
                    AideLogger.warn("Will prompt for a different license key on next attempt.");
                }
            }
            return false;
        }
        if (response.isLegacyClassVersionAlt()) {
            AideLogger.error("License has expired on: {}", response.describeValidity());
            LicenseFileStore.installLicenseFromText(license, hardwareId);
            return false;
        }
        if (!response.getPermanent()) {
            AideLogger.error("License verification response signature is invalid.");
            LicenseFileStore.installLicenseFromText(license, hardwareId);
            return false;
        }
        if (response.isLegacyClassVersion()) {
            AideLogger.success("√ License verified — Permanent authorization");
        } else {
            AideLogger.success(String.format(
                    "√ License verified — Expires: %s (%d days remaining)",
                    response.describeValidity(),
                    response.countHotEntries()
            ));
        }
        String requiredVersion = response.getPlanNameAlt();
        if (!requiredVersion.isEmpty()) {
            AideLogger.info("Required app version: {}", requiredVersion);
        }
        if (response.getBoundDevice() && checkThresholdOrCondition(VERSION, requiredVersion)) {
            AideLogger.error("Force update required! Please upgrade to version {}", requiredVersion);
            System.exit(1);
        }
        String appData = response.getSignatureToken();
        if (appData == null || appData.isEmpty() || appData.equals("{}")) {
            AideLogger.error("License verification did not return required cloud data.");
            return false;
        }
        this.computeProcessTargetItem(appData);
        if (!this.checkThresholdOrCondition()) {
            AideLogger.error("License verification returned invalid cloud data.");
            LicenseFileStore.installLicenseFromText(license, hardwareId);
            return false;
        }
        String sessionToken = response.getTier();
        if (sessionToken == null || sessionToken.isEmpty()) {
            AideLogger.warn("License verification did not return a session token; stats upload may be unavailable.");
        } else {
            AideLogger.info("Session token acquired.");
        }
        return true;
    }

    // 原版 Ooi0I；StaticIdentitySweep：返回值与静态字段 AGENT_INDICATORS 引用恒等，该字段 final 且
    // 全类无二次赋值 → 直接读取（方法名与描述符均与原版一致，无需改名配对）
    public List<String> getAgentIndicators() {
        return AGENT_INDICATORS;
    }

    private void computeProcessTargetItem(String text) {
        if (1 == 1) {
            return;
        }
        if (text != null && !text.isEmpty() && !text.equals("{}") && !text.equals("[]")) {
            text = text.trim();
            if (text.startsWith("[") && text.endsWith("]")) {
                runtimeMemberNames = this.createEmptyList(text);
            } else if (text.startsWith("{") && text.endsWith("}")) {
                String[] strings = this.locateEntry(text, "parts");
                runtimeMemberNames = strings.length > 0 ? strings : this.formatOutputText(text);
            } else {
                runtimeMemberNames = text.split(",");

                for (int idx = 0; idx < runtimeMemberNames.length; idx++) {
                    runtimeMemberNames[idx] = this.stripQuotes(runtimeMemberNames[idx].trim());
                }
            }
        } else {
            runtimeMemberNames = new String[0];
        }
    }

    // 原版 Oo0o1；FieldBindOracle：扰动 I0o 后返回值==写入值；声明序对齐（basis=renamed）
    public UUID getSessionPrimaryId() {
        return this.sessionPrimaryId;
    }

    private void computeProcessTargetItem() {
        String text = this.licensePlanName;
        String textAlt = this.licenseExpiryText;
        String textNext = this.licenseTier;
        LicenseApiClient licenseApiClient = this.licenseClient;
        if (licenseApiClient != null && text != null && !text.isEmpty() && textAlt != null && !textAlt.isEmpty()) {
            int intSize = this.classes.size();
            if (intSize != 0) {
                new Thread(() -> {
                    try {
                        LicenseApiClient.LicenseStatusResult licenseStatusResult = licenseApiClient.validateAccountKeyOnline(text, textAlt, intSize, textNext);
                        if (!licenseStatusResult.getActive()) {
                            AideLogger.debug("Stats upload skipped/failed: code={}, message={}", licenseStatusResult.getStatusCode(), licenseStatusResult.getStatusMessage());
                        }
                    } catch (Throwable ex) {
                    }
                }, "Aide-Stats-Upload").start();
            }
        }
    }

    private void clearOutputResources() {
        try {
            java.lang.reflect.Field field = JarOutputWriter.class.getDeclaredField("resources");
            field.setAccessible(true);
            @SuppressWarnings("unchecked")
            Map<String, byte[]> loaderResources = (Map<String, byte[]>) field.get(this.jarWriter);
            if (loaderResources != this.resources) {
                AideLogger.info("Syncing resources to SkyJarLoader...");
                loaderResources.clear();
                loaderResources.putAll(this.resources);
                AideLogger.info("Synced {} resources to loader", loaderResources.size());
            }
        } catch (NoSuchFieldException ignored) {
            AideLogger.warn("SkyJarLoader does not have 'resources' field...");
        } catch (Exception exception) {
            AideLogger.error("Failed to sync resources to loader", exception);
        }
    }
    /* Recovered signature: body stripped from the protected build. */

    private void noOpHookSecondary(File path) {
        // observed to have no side effects on any Java-visible surface
    }

    public String getLicenseExpiryText() {
        return this.licenseExpiryText;
    }

    private void verifyLicenseAtStartup() {
        AideLogger.phase("License Verification");
        String textAlt = SystemFingerprintReader.readMachineFingerprint();
        AideLogger.info("Hardware ID: {}", textAlt);
        String text = "";

        for (int idx = 1; idx <= 3; idx++) {
            String textNext;
            try {
                textNext = idx == 1 ? LicenseFileStore.readLicenseFromEnv(textAlt) : LicenseFileStore.composeHardwareId(textAlt, text);
            } catch (IllegalStateException ex) {
                AideLogger.error(ex.getMessage());
                System.exit(1);
                return;
            }

            this.config.data.licenseKey = textNext;
            LicenseApiClient licenseApiClient = this.createLicenseClient();
            AideLogger.info("Verifying license key... (attempt {}/3)", idx);
            LicenseApiClient.LicenseServerResponse licenseServerResponse = licenseApiClient.resolveLicenseServerResponse(textNext, textAlt, 3);
            if (this.handleOnlineLicenseValidation(licenseServerResponse, textNext, textAlt, idx)) {
                this.licenseClient = licenseApiClient;
                this.licensePlanName = textNext;
                this.licenseExpiryText = textAlt;
                this.licenseTier = licenseServerResponse.getTier();
                return;
            }

            text = this.formatLicenseFailedCodeZero(licenseServerResponse);
        }

        AideLogger.error("License verification failed after 3 attempts. Aborting.");
        System.exit(1);
    }

    public String getConfigPath() {
        return this.configPath;
    }

    public byte[] computeExportClassBytes(String text) {
        ClassMetadataEntry cls = this.classes.get(text);
        return cls != null ? cls.toByteArray() : null;
    }

    private void pauseForMillis(long value) {
        try {
            Thread.sleep(value);
        } catch (InterruptedException interruptEx) {
            Thread.currentThread().interrupt();
        }
    }

    public int getFileLockRetrySleepMs() {
        return 1000;
    }

    public String getLicensePlanName() {
        return this.licensePlanName;
    }

    private boolean isLegacyJavaRuntime() {
        try {
            String version = System.getProperty("java.version");
            int major;
            if (version.startsWith("1.")) {//wtf
                major = 8;
            } else {
                major = Integer.parseInt(version.split("\\.")[0].split("-")[0]);
            }
            if (major >= 9) {
                return false;
            }
            return true;
        } catch (Throwable exception) {
            AideLogger.warn("InstrumentationImpl blocking failed: {}", exception.getMessage());
            return false;
        }
    }

    private File resolveTempRootDirectory() {
        String configured = computeSelectFirstNonBlank(System.getProperty("aide.tmpdir"), System.getenv("AIDE_TMPDIR"));
        try {
            File root = new File(configured);
            if (!root.exists() && !root.mkdirs()) {
                AideLogger.warn("Failed to create temp root: {}", root.getAbsolutePath());
            }
            File canonical = root.getCanonicalFile();
            AideLogger.info("Using AIDE temp root: {}", canonical.getAbsolutePath());
            return canonical;
        } catch (java.io.IOException ignored) {
        }
        File defaultRoot = resolveLockDirectory(new File(System.getProperty("java.io.tmpdir")));
        long defaultFree = defaultRoot.getUsableSpace();
        if (defaultFree < 0 || defaultFree >= MIN_TEMP_ROOT_FREE_BYTES) {
            return defaultRoot;
        }
        File bestRoot = defaultRoot;
        long bestFree = defaultFree;
        for (File candidate : collectLockCandidateDirs(defaultRoot)) {
            File normalized = resolveLockDirectory(candidate);
            long free = normalized.getUsableSpace();
            if (free > bestFree) {
                bestRoot = normalized;
                bestFree = free;
            }
            if (bestFree >= MIN_TEMP_ROOT_FREE_BYTES) {
                break;
            }
        }
        if (bestRoot != defaultRoot) {
            AideLogger.info(
                    "Default temp root {} has only {} MB free; using {} with {} MB free.",
                    defaultRoot.getAbsolutePath(),
                    defaultFree / 1048576L,
                    bestRoot.getAbsolutePath(),
                    bestFree / 1048576L
            );
        }
        return bestRoot;
    }

    private void prepareOutputDirectory() {
        File output = new File(this.config.data.outputJarPath);
        if (!output.exists()) {
            return;
        }
        for (int attempt = 0; attempt < MAX_FILE_LOCK_RETRIES; attempt++) {
            if (this.computeTryInitializeLockFile(output)) {
                return;
            }
            this.pauseForMillis(FILE_LOCK_RETRY_SLEEP_MS);
        }
        this.writeLicenseExpirationReport(output);
    }

    private void computeInitializeAndExecutePipeline(String configPath) {
        this.renamerPass = null;
        this.nativePipeline = null;
        this.nativeAssetRemapper = null;
        AideLogger.info("Loading Aide Obfuscator...");
        AideLogger.info("Using config file: {}", configPath);
        AideLogger.startSpinner();
        AideLogger.setCurrentTask("Loading input...");
        if (AndroidInputLoader.isAndroidArtifact(this.config.data.inputJarPath)) {
            AideLogger.phase("Android Input");
            this.androidWorkspace = AndroidInputLoader.load(this);
            AideLogger.info("Loaded {} Android classes from input", this.classes.size());
        } else {
            AideLogger.setCurrentTask("Loading input JAR...");
            this.jarWriter.refreshManifestFromFile();
            this.jarWriter.warnMissingLibraries();
            AideLogger.info("Loaded {} classes from input", this.classes.size());
        }
        AideLogger.stopSpinnerInternal();
        if (this.config.data.preInjection.enable && !this.isAndroidMode()) {
            AideLogger.phase("Pre-Injection");
            this.nativeAssetRemapper = new NativeAssetRemapper(this);
            this.nativeAssetRemapper.preinjectSupportClasses();
        }
        this.runObfuscationPipeline();
        this.computeProcessTargetItem();
        if (this.isAndroidMode()) {
            AideLogger.setCurrentTask("Saving output APK/DEX...");
            AndroidOutputWriter.write(this);
        } else {
            if (new File(this.config.data.outputJarPath).exists()) {
                this.prepareOutputDirectory();
            }
            AideLogger.setCurrentTask("Saving output JAR...");
            this.jarWriter.runWithFailurePath();
        }
        if (this.config.data.renamer.printMappings) {
            AideLogger.info("Writing enhanced mappings...");
            this.renamerPass.writeOutput(this.nativePipeline, this.jarWriter);
        }
        AideLogger.info("Output saved. Total resources in map: {}", this.resources.size());
        AideLogger.success("Obfuscation completed successfully!");
        AideLogger.stopSpinner();
        this.noOpHook();
        if (System.getenv("AIDE_KEEP_TMP") == null) {
            this.noOpHook(this.tempWorkingDir);
        }
    }

    /** True when the current input was read through the Android (apk/dex) path. */
    public boolean isAndroidMode() {
        return this.androidWorkspace != null;
    }

    public AndroidWorkspace getAndroidWorkspace() {
        return this.androidWorkspace;
    }

    /**
     * Class names referenced by {@code AndroidManifest.xml}, resources or configuration;
     * the Android runtime resolves them by name, so they must not be renamed.
     */
    public boolean isPreservedAndroidClass(String internalName) {
        return this.androidWorkspace != null
                && internalName != null
                && this.androidWorkspace.preservedClasses.contains(internalName);
    }

    /**
     * True when the class inherits from a type that is not part of the input.
     *
     * <p>Those types live in the Android framework, so their method names are fixed by
     * the platform. Renaming an override (for example {@code Activity.onCreate}) would
     * silently break framework callbacks, so all instance methods of such classes keep
     * their original names on Android inputs.
     */
    public boolean hasExternalAndroidAncestor(ClassMetadataEntry entry) {
        if (this.androidWorkspace == null || entry == null) {
            return false;
        }
        String name = entry.getName();
        Boolean cached = this.androidExternalAncestorCache.get(name);
        if (cached != null) {
            return cached;
        }
        boolean external = false;
        Deque<String> queue = new ArrayDeque<>();
        Set<String> seen = new HashSet<>();
        collectAncestors(entry, queue);
        while (!queue.isEmpty()) {
            String current = queue.poll();
            if (!seen.add(current) || ANDROID_IGNORED_ANCESTORS.contains(current)) {
                continue;
            }
            ClassMetadataEntry parent = this.classes.get(current);
            if (parent == null) {
                external = true;
                break;
            }
            collectAncestors(parent, queue);
        }
        this.androidExternalAncestorCache.put(name, external);
        return external;
    }

    private static void collectAncestors(ClassMetadataEntry entry, Deque<String> queue) {
        if (entry.getClassNode() == null) {
            return;
        }
        if (entry.getClassNode().superName != null) {
            queue.add(entry.getClassNode().superName);
        }
        if (entry.getClassNode().interfaces != null) {
            queue.addAll(entry.getClassNode().interfaces);
        }
    }
}
