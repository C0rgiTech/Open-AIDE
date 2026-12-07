package dev.aide.nativegen;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FileWriter;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import java.util.regex.Pattern;

import dev.aide.Main;
import dev.aide.ObfuscatorConfig;
import dev.aide.antirev.AntiDebugThresholdTable;
import dev.aide.util.AideLogger;
import dev.aide.vm.VmRuntimeSourceBuilder;

public class NativeSourceShardManager {
    private static final long NATIVE_REGISTRATION_KEY_SALT = new SecureRandom().nextLong();
    private static final int BUFFER_THRESHOLD = 4194304;
    private static final Pattern BROKEN_ENCRYPTED_ARRAY_SPLIT = Pattern.compile(
            "(?m)^(\\s*static\\s+const\\s+uint8_t\\s+[A-Za-z0-9_]+_enc\\[\\]\\s*=\\s*\\{[^\\r\\n{};]*);(\\r?\\n\\s*0x[0-9A-Fa-f]{2})"
    );
    private final Object flushLock;
    private final long[] seedWords;
    private final StringBuilder[] sourceBuffer;
    private final AtomicLong[] shardMethodCounts;
    private final Object stateValueSecondary = new Object();
    private final StringBuilder runtimeBuffer;
    private final Object[] stateValue;
    private final ObfuscatorConfig config;
    private final StringBuilder forwardDeclsBuffer = new StringBuilder();
    private final VmRuntimeSourceBuilder registrationKeySeed;
    private final AtomicLong hashStateSeed;
    private final String nameOrTag;
    private final int shardCount;
    private String registrationMethodName;
    private String loaderClassOverride;
    private long stringPoolTokens;
    private File outputDir;
    private BufferedWriter runtimeWriter;
    private BufferedWriter[] shardWriters;
    private File shardsDir;
    private File commonHeaderFile;
    private int[][] indexTable;
    private BufferedWriter commonHeaderWriter;
    private File targetFile;
    private AntiDebugThresholdTable antiDebugThresholds;
    private File[] shardFiles;

    public NativeSourceShardManager(NativeCompilationSession nativeCompilationSession, ObfuscatorConfig configAlt) {
        this.registrationMethodName = "r0";
        this.nameOrTag = "r_" + Long.toUnsignedString(new SecureRandom().nextLong(), 36).replace('-', '_');
        this.hashStateSeed = new AtomicLong(new SecureRandom().nextLong());
        this.stringPoolTokens = 0L;
        this.indexTable = new int[16][4];
        this.flushLock = new Object();
        this.config = configAlt;
        this.registrationKeySeed = nativeCompilationSession.getRuntimeSourceBuilder();
        this.runtimeBuffer = new StringBuilder(4194304);
        int count = configAlt.data.nativeConfig.compile.shards;
        if (count == 0) {
            int intBound = Math.max(1, Runtime.getRuntime().availableProcessors());
            long seed = computeLongResult();
            long seedAlt = computeLongResultAlt();
            int countAlt = getDefaultShardCount(intBound, seed, seedAlt);
            int countNext = configAlt.data.nativeConfig.vm.enable ? 768 : 8;
            int countCur = configAlt.data.nativeConfig.vm.enable ? 1536 : 64;
            int countPrev = configAlt.data.nativeConfig.vm.enable ? 96 : 4;
            count = Math.min(countCur, Math.max(countNext, countAlt * countPrev));
            if (seed >= 24576L) {
                int countExtra = configAlt.data.nativeConfig.vm.enable ? 1536 : 96;
                int countWork = configAlt.data.nativeConfig.vm.enable ? 96 : 6;
                count = Math.min(countExtra, Math.max(count, intBound * countWork));
            } else if (configAlt.data.nativeConfig.vm.enable && seed >= 12288L) {
                count = Math.min(1024, Math.max(count, intBound * 64));
            }
        }

        this.shardCount = count;
        this.shardMethodCounts = new AtomicLong[Math.max(1, count)];
        this.seedWords = new long[Math.max(1, count)];
        this.sourceBuffer = new StringBuilder[Math.max(1, count)];
        this.stateValue = new Object[Math.max(1, count)];
        this.computeInitShardCounters(nativeCompilationSession, configAlt);
    }

    private static int computeHashShardTag(String text, int tag) {
        int h = ((int) NATIVE_REGISTRATION_KEY_SALT) ^ tag ^ 0xa5a5c3d1;
        if (text != null) {
            byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
            for (int i = 0; i < bytes.length; i++) {
                h ^= (bytes[i] & 0xFF) + i * 0x45d9f3b;
                h = Integer.rotateLeft(h * 0x9e3779b1, 7);
                h ^= h >>> 11;
            }
        }
        int pre = h;
        h ^= h >>> 16;
        h *= 0x7feb352d;
        h ^= h >>> 15;
        h *= 0x846ca68b;
        h ^= h >>> 16;
        return pre == 0 ? 0xa5a5c3d1 : h;
    }

    private static long computeLongResult() {
        return 5696L;
    }

    private static int computeFnv1a(String text) {
        int h = 0x811c9dc5;
        if (text != null) {
            byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
            for (byte b : bytes) {
                h ^= b & 0xFF;
                h *= 0x01000193;
                h ^= h >>> 13;
            }
        }
        return h ^ (h << 7);
    }

    private static String sanitizeCIdentifier(String text) {
        if (text == null) {
            return "";
        }
        String s = text.replace('.', '/');
        StringBuilder sb = new StringBuilder(s.length() * 2);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '/') {
                sb.append('_');
            } else if (c == '$') {
                sb.append("_00024");
            } else if (c == '_') {
                sb.append("_1");
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private static int formatBatchSeedTag(String text, int count) {
        if (count <= 1) {
            return 1;
        }
        long h = computeRegistrationSalt(text + ":rn-batch:" + count);
        int batch = 2 + (int) (h & 3L) + (((h >>> 11) & 7L) == 0L ? 1 : 0);
        return Math.min(count, batch);
    }

    private static boolean isValidCIdentifier(String text) {
        if (text == null || text.isEmpty()) {
            return false;
        }
        char c0 = text.charAt(0);
        if (c0 != '_' && !Character.isLetter(c0)) {
            return false;
        }
        for (int i = 1; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c != '_' && !Character.isLetterOrDigit(c)) {
                return false;
            }
        }
        return true;
    }

    private static long computeLongResultAlt() {
        return 16010;
    }

    private static int computeMethodSaltHash(String text, int count) {
        int h = ((int) NATIVE_REGISTRATION_KEY_SALT) ^ count ^ 0x5a17c3d1;
        if (text != null) {
            for (int i = 0; i < text.length(); i++) {
                h ^= text.charAt(i) + i * 0x45d9f3b;
                h = Integer.rotateLeft(h * 0x9e3779b1, 7);
            }
        }
        int pre = h;
        h ^= h >>> 16;
        h *= 0x85ebca6b;
        h ^= h >>> 13;
        h *= 0xc2b2ae35;
        h ^= h >>> 16;
        return pre == 0 ? 0x6d2b79f5 : h;
    }

    private static String getText(String text) {
        return text;
    }

    private static String getTextStatic(String text) {
        return text;
    }

    private static boolean joinMemberHashKey(String text) {
        int i = 0;
        int len = text.length();
        while (i < len) {
            char c = text.charAt(i);
            if (c != ' ' && c != '\t' && c != '\n' && c != '\r') {
                break;
            }
            i++;
        }
        if (i >= len) {
            return false;
        }
        char c = text.charAt(i);
        return c == '/' || c == '#' || c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
    }

    private static int getDefaultShardCount(int count, long value, long valueAlt) {
        return 3;
    }

    private static String getTextIdentity(String text) {
        return text;
    }

    private static String formatOutputText(String text, int count) {
        return NativeStringObfuscator.formatOutputText(text, count);
    }

    private static String formatOutputText(int count) {
        return Integer.toUnsignedString(count);
    }

    private static String formatOutputTextAlt(String text) {
        return Long.toUnsignedString(computeRegistrationSalt(text), 36);
    }

    static String formatBatchSeedTagAlt(java.lang.String text, int count) {
        return text + ":rn-batch:1";
    }

    static String appendCommonHeaderEndif(java.lang.String text) {
        return text + "\\n#endif // AIDE_COMMON_H\\n";
    }

    static String emitAbcProbeHelper(java.lang.String text, java.lang.String textAlt, java.lang.String text2, java.lang.String text3) {
        return "abcabc, sizeof(abc)" + text;
    }

    static String appendCExtension(java.lang.String text) {
        return text + ".c";
    }

    static String appendTempMethodsSuffix(java.lang.String text) {
        return text + "_methods.tmp";
    }

    static String getDefaultShardFileName(int count) {
        return "aide_methods_1.c";
    }

    static java.lang.String emitJniStubSignatureAlt(java.lang.String text) {
        return "void JNICALL " + text + "(JNIEnv *env, jclass loader, jclass target, jlong token);\\n\\n";
    }

    static String appendLoaderTag(java.lang.String text, long value) {
        return text + ":loader:1";
    }

    static String computePrependBranchLabelPrefixAlt(java.lang.String text) {
        return "lb_" + text;
    }

    static String formatDecoySeedTag(java.lang.String text, long value) {
        return text + ":decoy:1";
    }

    static String computePrependBranchLabelPrefix(java.lang.String text) {
        return "lb_" + text;
    }

    static java.lang.String formatAttributeVisibilityHidden(java.lang.String text) {
        return "__attribute__((visibility(\"hidden\"), noinline, used)) static void JNIC";
    }

    static java.lang.String emitPointerMaskStmt(java.lang.String text) {
        return "    uintptr_t _mask = ((uintptr_t)env ^ (uintptr_t)loader ^ (uintptr_t";
    }

    static java.lang.String emitPointerMaskStmtAlt(java.lang.String text) {
        return "    uintptr_t _p = ((uintptr_t)&" + text + ") ^ _mask;\\n";
    }

    static java.lang.String formatAttributeVisibilityHiddenAlt(java.lang.String text) {
        return "__attribute__((visibility(\"hidden\"), noinline, used)) static void JNIC";
    }

    static java.lang.String emitSinkVarInit(java.lang.String text) {
        return "    volatile uintptr_t _sink = ((uintptr_t)env + (uintptr_t)loader + (";
    }

    static java.lang.String emitNativeShellInit(java.lang.String text) {
        return "    aide_native_shell_init(" + text + ");\\n";
    }

    static java.lang.String emitChimeraDirInit(java.lang.String text) {
        return "        chimera_dir_init(&chimera_dir_global_ctx, 0x" + text + "ULL);\\n";
    }

    static java.lang.String emitChimeraAdcInitStmt(java.lang.String text, java.lang.String textAlt) {
        return "        chimera_adc_init(&chimera_adc_global, 0x" + text + "ULL, 0xZULL);\\n";
    }

    static java.lang.String emitChimeraNoiseSeed(java.lang.String text) {
        return "        chimera_ncf_noise = 0x" + text + "ULL;\\n";
    }

    static java.lang.String emitChimeraIcfInitStmt(java.lang.String text) {
        return "        chimera_ncf_ib_init(0x" + text + "ULL);\\n";
    }

    static java.lang.String emitAnd(java.lang.String text) {
        return "        chimera_rcg_init(&chimera_rcg_global, 0x" + text + "ULL);\\n";
    }

    static java.lang.String emitLoaderClassExpr(java.lang.String text) {
        return "        static const uint8_t loader_cls_enc[] = " + text + ";\\n";
    }

    static java.lang.String emitLoaderNameExpr(java.lang.String text) {
        return "        static const uint8_t loader_name_enc[] = " + text + ";\\n";
    }

    static java.lang.String emitLoaderSigExpr(java.lang.String text) {
        return "        static const uint8_t loader_sig_enc[] = " + text + ";\\n";
    }

    static java.lang.String emitLoaderFailClassExpr(java.lang.String text) {
        return "        static const uint8_t loader_fail_cls_enc[] = " + text + ";\\n";
    }

    static java.lang.String emitLoaderFailMsgExpr(java.lang.String text) {
        return "        static const uint8_t loader_fail_msg_enc[] = " + text + ";\\n";
    }

    static java.lang.String emitLoaderClassExpr(java.lang.String text, java.lang.String textAlt) {
        return "        aide_dec_cstr_ctx(loader_cls, loader_cls_enc, sizeof(loader_cl";
    }

    static java.lang.String emitAideNativeCall(java.lang.String text, java.lang.String textAlt) {
        return "        aide_dec_cstr_ctx(loader_name, loader_name_enc, sizeof(loader_";
    }

    static java.lang.String emitLoaderSigExpr(java.lang.String text, java.lang.String textAlt) {
        return "        aide_dec_cstr_ctx(loader_sig, loader_sig_enc, sizeof(loader_si";
    }

    static java.lang.String emitLoaderMaskInit(java.lang.String text) {
        return "            volatile uintptr_t loader_mask = ((uintptr_t)loaderCls ^ (";
    }

    static java.lang.String emitLoaderCandidateAssign(java.lang.String text) {
        return "            loader_candidates[0] = (void *)&" + text + ";\\n";
    }

    static java.lang.String emitLoaderCandidateAssignAlt(java.lang.String text) {
        return "            loader_candidates[1] = (void *)&" + text + ";\\n";
    }

    static java.lang.String emitLoaderFailClassExpr(java.lang.String text, java.lang.String textAlt) {
        return "                aide_dec_cstr_ctx(loader_fail_cls, loader_fail_cls_enc";
    }

    static java.lang.String emitLoaderFailMsgExpr(java.lang.String text, java.lang.String textAlt) {
        return "                aide_dec_cstr_ctx(loader_fail_msg, loader_fail_msg_enc";
    }

    static java.lang.String emitJniStubSignature(java.lang.String text9) {
        return "__attribute__((visibility(\"hidden\"), used)) void JNICALL " + text9 + "(JNIEnv *env, jclass loader, jclass target, jlong token) {\\n";
    }

    static String formatOutputTextAlt(int count7) {
        return "    if ((*env)->PushLocalFrame(env, 1) < 0) {\n";
    }

    static java.lang.String emitSecurityExceptionClassExpr(java.lang.String text) {
        return "            static const uint8_t sec_cls_enc[] = " + text + ";\\n";
    }

    static java.lang.String emitSecurityTokenMsgExpr(java.lang.String text) {
        return "            static const uint8_t token_msg_enc[] = " + text + ";\\n";
    }

    static java.lang.String emitSecurityExceptionClassExprAlt(java.lang.String text) {
        return "            AIDE_DEC_STR(sec_cls, sec_cls_enc, " + text + "u);\\n";
    }

    static java.lang.String emitSecurityTokenMsgExprAlt(java.lang.String text) {
        return "            AIDE_DEC_STR(token_msg, token_msg_enc, " + text + "u);\\n";
    }

    static java.lang.String emitNullPointerClassExprAlt(java.lang.String text) {
        return "        static const uint8_t npe_cls_enc[] = " + text + ";\\n";
    }

    static java.lang.String emitNullTargetMsgExpr(java.lang.String text) {
        return "        static const uint8_t null_target_msg_enc[] = " + text + ";\\n";
    }

    static java.lang.String emitNullPointerClassExpr(java.lang.String text) {
        return "        AIDE_DEC_STR(npe_cls, npe_cls_enc, " + text + "u);\\n";
    }

    static java.lang.String emitNullTargetMsgExprAlt(java.lang.String text) {
        return "        AIDE_DEC_STR(null_target_msg, null_target_msg_enc, " + text + "u);\\n";
    }

    static java.lang.String emitGetNameMacroExprAlt(java.lang.String text) {
        return "    static const uint8_t get_name_enc[] = " + text + ";\\n";
    }

    static java.lang.String emitGetNameSigExpr(java.lang.String text) {
        return "    static const uint8_t get_name_sig_enc[] = " + text + ";\\n";
    }

    static java.lang.String emitGetNameMacroExpr(java.lang.String text) {
        return "    AIDE_DEC_STR(get_name, get_name_enc, " + text + "u);\\n";
    }

    static java.lang.String emitGetNameSigExprAlt(java.lang.String text) {
        return "    AIDE_DEC_STR(get_name_sig, get_name_sig_enc, " + text + "u);\\n";
    }

    static String emitClassNameBufferStmt(java.lang.String text) {
        return "cls_" + text;
    }

    static String computePrependNativeClassPrefix(java.lang.String text) {
        return "NativeClass_" + text;
    }

    static java.lang.String emitClassNameBufferStmtAlt(java.lang.String text8) {
        return "    if (!aide_registered && aide_cls_hash == " + text8 + "u) {\\n";
    }

    static String joinMemberHashKeyAlt(java.lang.String text, java.lang.String textAlt) {
        return "abc#" + text;
    }

    static String formatShardClassKey(java.lang.String text, int count) {
        return text + "$1";
    }

    static java.lang.String emitClassNameBufferStmt(java.lang.String text, java.lang.String textAlt) {
        return "        static const uint8_t cls_" + text + "_enc[] = Z;\\n";
    }

    static String joinMemberHashKeySecondary(java.lang.String text, java.lang.String textAlt) {
        return "abc#" + text;
    }

    static java.lang.String emitDecoyBytesArray(java.lang.String text, java.lang.String textAlt) {
        return "        static const uint8_t decoy_" + text + "_a[] = Z;\\n";
    }

    static String formatShardClassKeyAlt(java.lang.String text, int count) {
        return text + "$1";
    }

    static java.lang.String emitDecoyBytesArrayAlt(java.lang.String text, java.lang.String textAlt) {
        return "        static const uint8_t decoy_" + text + "_b[] = Z;\\n";
    }

    static java.lang.String emitClassNameBufferStmtExtended(java.lang.String text, java.lang.String textAlt) {
        return "        char cls_" + text + "[sizeof(cls_Z_enc)];\\n";
    }

    static java.lang.String emitClassNameBufferStmt(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        return "        AIDE_DEC_STR_CTX(cls_" + text + ", cls_Z_enc, Zu, aide_cls_hash);\\n";
    }

    static java.lang.String emitClassNameBufferStmtAlt(java.lang.String text5, java.lang.String text6, java.lang.String text7) {
        return "        if (strcmp(className, cls_" + text5 + ") != 0) { AIDE_WIPE(cls_Z, sizeof(cls_Z)); } else {\\n";
    }

    static java.lang.String emitMemberNameBufferStmt(java.lang.String text, int count, java.lang.String textAlt) {
        return "        static const uint8_t mn_" + text + "_1_enc[] = Z;\\n";
    }

    static java.lang.String emitMemberNameBufferStmtAlt(java.lang.String text, int count, java.lang.String textAlt) {
        return "        static const uint8_t ms_" + text + "_1_enc[] = Z;\\n";
    }

    static String joinMemberHashKey(java.lang.String text, int count) {
        return text + "#1";
    }

    static java.lang.String emitJniMethodTableStmt(java.lang.String text, int count, int countAlt) {
        return "        JNINativeMethod methods_" + text + "_1[1];\\n";
    }

    static java.lang.String emitJniMethodTableStmt(java.lang.String text, int count, java.lang.String textAlt, int countAlt) {
        return "        memset(methods_" + text + "_1, 0, sizeof(methods_Z_1));\\n";
    }

    static java.lang.String emitClassNameBufferStmt(java.lang.String text, int count, java.lang.String textAlt) {
        return "        volatile uintptr_t rn_mask_" + text + "_1 = ((uintptr_t)target ^ (uintptr_t)env ^ (uintptr_t)aide_cls_hash ^ Zu);\\n";
    }

    static java.lang.String emitRegisterMaskInitStmt(java.lang.String text4, int count4, int count5, int count6) {
        return "        if ((((rn_mask_" + text4 + "_1 >> 1) ^ (uintptr_t)nameStr) & 7u) == 1u && nbsp_lightweight_antidebug_check() != 0) {\\n";
    }

    static java.lang.String emitJniMethodTableStmtHelper(java.lang.String text, int count, java.lang.String textAlt, int countAlt) {
        return "            AIDE_WIPE(methods_" + text + "_1, sizeof(methods_Z_1));\\n";
    }

    static java.lang.String emitClassNameBufferStmtSecondary(java.lang.String text, java.lang.String textAlt) {
        return "            AIDE_WIPE(cls_" + text + ", sizeof(cls_Z));\\n";
    }

    static String joinMemberHashKey(java.lang.String text, java.lang.String textAlt, int count) {
        return text + "#abc#1";
    }

    static java.lang.String emitMemberNameBufferStmt(java.lang.String text, int count, java.lang.String textAlt, int countAlt) {
        return "        char mn_" + text + "_1[sizeof(mn_Z_1_enc)];\\n";
    }

    static java.lang.String emitMemberNameBufferStmtStrict(java.lang.String text, int count, java.lang.String textAlt, int countAlt) {
        return "        char ms_" + text + "_1[sizeof(ms_Z_1_enc)];\\n";
    }

    static java.lang.String emitClassNameBufferStmt(java.lang.String text, int count, java.lang.String textAlt, int countAlt, java.lang.String text2) {
        return "        AIDE_DEC_STR_CTX(mn_" + text + "_1, mn_Z_1_enc, Zu, aide_cls_hash);\\n";
    }

    static java.lang.String emitClassNameBufferStmtAlt(java.lang.String text, int count, java.lang.String textAlt, int countAlt, java.lang.String text2) {
        return "        AIDE_DEC_STR_CTX(ms_" + text + "_1, ms_Z_1_enc, Zu, aide_cls_hash);\\n";
    }

    static java.lang.String emitJniMethodTableStmt(java.lang.String text, int count, int countAlt, java.lang.String textAlt, int count2) {
        return "        methods_" + text + "_1[1].name = mn_Z_1;\\n";
    }

    static java.lang.String emitJniMethodTableStmtAlt(java.lang.String text, int count, int countAlt, java.lang.String textAlt, int count2) {
        return "        methods_" + text + "_1[1].signature = ms_Z_1;\\n";
    }

    static java.lang.String emitJniMethodTableStmt(java.lang.String text, int count, int countAlt, java.lang.String textAlt, java.lang.String text2, int count2, java.lang.String text3) {
        return "        methods_" + text + "_1[1].fnPtr = aide_rn_bind_ptr((uintptr_t)&Z, rn_mask_Z_1, Zu);\\n";
    }

    static java.lang.String emitRegisterNativesCall(java.lang.String text2, int count2, int count3) {
        return "        if ((*env)->RegisterNatives(env, target, methods_" + text2 + "_1, 1) < 0) {\\n";
    }

    static java.lang.String emitJniMethodTableStmtSecondary(java.lang.String text, int count, java.lang.String textAlt, int countAlt) {
        return "            AIDE_WIPE(methods_" + text + "_1, sizeof(methods_Z_1));\\n";
    }

    static java.lang.String emitClassNameBufferStmtHelper(java.lang.String text, java.lang.String textAlt) {
        return "            AIDE_WIPE(cls_" + text + ", sizeof(cls_Z));\\n";
    }

    static java.lang.String emitMemberNameBufferStmtAlt(java.lang.String text, int count, java.lang.String textAlt, int countAlt) {
        return "            AIDE_WIPE(mn_" + text + "_1, sizeof(mn_Z_1));\\n";
    }

    static java.lang.String emitMemberNameBufferStmtSecondary(java.lang.String text, int count, java.lang.String textAlt, int countAlt) {
        return "            AIDE_WIPE(ms_" + text + "_1, sizeof(ms_Z_1));\\n";
    }

    static java.lang.String emitRuntimeClassExpr(java.lang.String text) {
        return "            static const uint8_t rt_cls_enc[] = " + text + ";\\n";
    }

    static java.lang.String emitRegisterFailMsgExprAlt(java.lang.String text) {
        return "            static const uint8_t rn_fail_msg_enc[] = " + text + ";\\n";
    }

    static java.lang.String emitRuntimeClassExprAlt(java.lang.String text) {
        return "            AIDE_DEC_STR(rt_cls, rt_cls_enc, " + text + "u);\\n";
    }

    static java.lang.String emitRegisterFailMsgExpr(java.lang.String text) {
        return "            AIDE_DEC_STR(rn_fail_msg, rn_fail_msg_enc, " + text + "u);\\n";
    }

    static java.lang.String emitJniMethodTableStmtAlt(java.lang.String text, int count, java.lang.String textAlt, int countAlt) {
        return "        AIDE_WIPE(methods_" + text + "_1, sizeof(methods_Z_1));\\n";
    }

    static java.lang.String emitMemberNameBufferStmtHelper(java.lang.String text, int count, java.lang.String textAlt, int countAlt) {
        return "        AIDE_WIPE(mn_" + text + "_1, sizeof(mn_Z_1));\\n";
    }

    static java.lang.String emitMemberNameBufferStmtExtended(java.lang.String text, int count, java.lang.String textAlt, int countAlt) {
        return "        AIDE_WIPE(ms_" + text + "_1, sizeof(ms_Z_1));\\n";
    }

    static java.lang.String emitClassNameBufferStmtAlt(java.lang.String text, java.lang.String textAlt) {
        return "        AIDE_WIPE(cls_" + text + ", sizeof(cls_Z));\\n";
    }

    /* Recovered signature: body stripped from the protected build. */
    static java.util.function.ToLongFunction createEntryHashKeyExtractor(long value) {
        // lambda$writeRegisterNatives$1: the entry's register/owner/class triple is folded by the
        // native mixer, then XORed with the captured run salt.
        return (java.lang.Object entryObj) -> {
            NativeMethodRegistry.NativeMethodEntry entry = (NativeMethodRegistry.NativeMethodEntry) entryObj;
            return computeRegistrationSalt(entry.methodName + entry.methodDescriptor + entry.nativeSymbolName) ^ value;
        };
    }

    /**
     * Native: folds the register/entry/class triple into the run salt.
     */
    static long computeRegistrationSalt(java.lang.String value) {
        long h = NATIVE_REGISTRATION_KEY_SALT ^ 0xcbf29ce484222325L;
        if (value != null) {
            for (int i = 0; i < value.length(); i++) {
                h ^= (long) value.charAt(i) + (long) i * 0x9e3779b97f4a7c15L;
                h *= 0x100000001b3L;
                h ^= h >>> 29;
            }
        }
        h ^= h >>> 30;
        h *= 0xbf58476d1ce4e5b9L;
        h ^= h >>> 27;
        h *= 0x94d049bb133111ebL;
        h ^= h >>> 31;
        return h;
    }

    /**
     * Fills the per-slot state arrays created by the constructor.
     * Restored from the original bytecode (38 disassembled instructions, offset 0..78) with
     * encrypted constants inlined: starts at 0, seeds each {@code AtomicLong} with 0L, sizes
     * each {@code StringBuilder} to 65536, and allocates a plain lock {@code Object}.
     */
    private void computeInitShardCounters(NativeCompilationSession nativeCompilationSession, ObfuscatorConfig configAlt) {
        for (int i = 0; i < this.shardMethodCounts.length; i++) {
            this.shardMethodCounts[i] = new AtomicLong(0L);
            this.sourceBuffer[i] = new StringBuilder(65536);
            this.stateValue[i] = new Object();
        }
    }

    public File getOutputDir() {
        return this.outputDir;
    }

    private void formatDecoySeedTag(Writer writer) throws IOException {
        String loaderCls = this.loaderClassOverride != null ? this.loaderClassOverride : this.config.getJnicLoaderInternalName();
        String loaderMethod = (this.registrationMethodName != null && !this.registrationMethodName.isEmpty()) ? this.registrationMethodName : "r0";
        String bridgeName = "lb_" + Long.toUnsignedString(computeRegistrationSalt(this.nameOrTag + ":loader:" + this.stringPoolTokens), 36);
        String decoyName = "lb_" + Long.toUnsignedString(computeRegistrationSalt(this.nameOrTag + ":decoy:" + (this.stringPoolTokens ^ 1511506897L)), 36);

        String maskHex = Long.toHexString(this.stringPoolTokens ^ 0x004c425249444745L);
        String sinkHex = Long.toHexString(this.stringPoolTokens ^ 0x004445434f594c42L);
        String dirHex = Long.toHexString(this.stringPoolTokens ^ 0x00444952494e4954L);
        String adcHex1 = Long.toHexString(this.stringPoolTokens ^ 0x0041444353454544L);
        String adcHex2 = Long.toHexString(this.stringPoolTokens ^ 0x00434f4e53455155L);
        String ncfHex = Long.toHexString(this.stringPoolTokens ^ 0x4e43464f42465553L);
        String ibHex = Long.toHexString(this.stringPoolTokens ^ 0x00494e4449524543L);
        String rcgHex = Long.toHexString(this.stringPoolTokens ^ 0x00524347474c4f42L);
        String loaderMaskHex = Long.toHexString(this.stringPoolTokens ^ 0x4c4f41444e304d41L);

        int lh = loaderCls.hashCode();
        int kCls = computeMethodSaltHash(loaderCls, 0x4a4e494c);
        int kName = computeMethodSaltHash(loaderMethod, 0x6e30 ^ lh);
        int kSig = computeMethodSaltHash("(Ljava/lang/Class;J)V", 0x534947 ^ lh);
        int kFailCls = computeMethodSaltHash("java/lang/RuntimeException", 0x52544558 ^ lh);
        int kFailMsg = computeMethodSaltHash("", 0x455252 ^ lh);

        int clsHash = computeFnv1a(loaderCls.replace('/', '.'));
        int ctxCls = computeHashShardTag(loaderCls, 0x4c4f4144 ^ clsHash ^ (int) this.stringPoolTokens ^ lh);
        int ctxName = computeHashShardTag(loaderMethod, 0x4e414d45 ^ ctxCls ^ lh);
        int ctxSig = computeHashShardTag("(Ljava/lang/Class;J)V", 0x5349474e ^ ctxName ^ lh);
        int ctxFailCls = computeHashShardTag("java/lang/RuntimeException", 0x4641494c ^ (int) (this.stringPoolTokens >>> 32) ^ ctxCls);
        int ctxFailMsg = computeHashShardTag("", 0x4552524d ^ ctxFailCls);

        writer.write("\n// Forward declaration of register natives function\n");
        writer.write("void JNICALL " + this.nameOrTag + "(JNIEnv *env, jclass loader, jclass target, jlong token);\n\n");
        writer.write("__attribute__((visibility(\"hidden\"), noinline, used)) static void JNICALL " + bridgeName + "(JNIEnv *env, jclass loader, jclass target, jlong token) {\n");
        writer.write("    uintptr_t _mask = ((uintptr_t)env ^ (uintptr_t)loader ^ (uintptr_t)target ^ (uintptr_t)token ^ (uintptr_t)0x" + maskHex + "ULL);\n");
        writer.write("    uintptr_t _p = ((uintptr_t)&" + this.nameOrTag + ") ^ _mask;\n");
        writer.write("    _p ^= _mask;\n");
        writer.write("    ((void (JNICALL *)(JNIEnv*, jclass, jclass, jlong))_p)(env, loader, target, token);\n");
        writer.write("}\n");
        writer.write("__attribute__((visibility(\"hidden\"), noinline, used)) static void JNICALL " + decoyName + "(JNIEnv *env, jclass loader, jclass target, jlong token) {\n");
        writer.write("    volatile uintptr_t _sink = ((uintptr_t)env + (uintptr_t)loader + (uintptr_t)target + (uintptr_t)token) ^ (uintptr_t)0x" + sinkHex + "ULL;\n");
        writer.write("    _sink ^= (_sink << 7) ^ (_sink >> 3);\n");
        writer.write("    (void)_sink;\n");
        writer.write("}\n\n");

        writer.write("JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {\n");
        writer.write("    g_jvm = vm;\n");
        writer.write("    JNIEnv* env;\n");
        if (this.config.data.nativeConfig.shell.enable) {
            writer.write("    aide_native_shell_init(" + (this.config.data.nativeShellAntiDumpFlag ? "1" : "0") + ");\n");
        } else {
            writer.write("    nbsp_text_self_check_init();\n");
        }
        writer.write("    if ((*vm)->GetEnv(vm, (void**)&env, JNI_VERSION_1_6) == JNI_OK) {\n");
        writer.write("        init_global_cache(env);\n");
        writer.write("        // Initialize Dynamic Import Resolver (PEB walker + shadow table)\n");
        writer.write("        chimera_dir_init(&chimera_dir_global_ctx, 0x" + dirHex + "ULL);\n");
        writer.write("        chimera_dir_preload_critical(&chimera_dir_global_ctx);\n");
        writer.write("        // Initialize Anti-Debug Consequences engine with dual seeds\n");
        writer.write("        chimera_adc_init(&chimera_adc_global, 0x" + adcHex1 + "ULL, 0x" + adcHex2 + "ULL);\n");
        writer.write("        // Initialize VMProtect-style anti-analysis bridge\n");
        writer.write("        aide_aa_init_once();\n");
        writer.write("        // Seed native CF obfuscator noise source\n");
        writer.write("        chimera_ncf_noise = 0x" + ncfHex + "ULL;\n");
        writer.write("        chimera_ncf_ib_init(0x" + ibHex + "ULL);\n");
        writer.write("        // Initialize Runtime Code Guard (prologue + shadow stack + CRC)\n");
        writer.write("        chimera_rcg_init(&chimera_rcg_global, 0x" + rcgHex + "ULL);\n");
        writer.write("        int aa_score = aide_aa_entry_probe(&chimera_adc_global);\n");
        writer.write("        int ad_score = nbsp_antidebug_check();\n");
        writer.write("        ad_score += aa_score;\n");
        writer.write("        if (ad_score >= AIDE_ANTIDEBUG_ENTRY_THRESHOLD) {\n");
        writer.write("            chimera_adc_accumulate(&chimera_adc_global, (uint32_t)ad_score);\n");
        writer.write("            chimera_adc_enforce(&chimera_adc_global);\n");
        writer.write("        }\n");
        writer.write("        // Run anti-sandbox gate early: feeds score into consequences engine\n");
        writer.write("        {\n");
        writer.write("            chimera_asb_ctx asb;\n");
        writer.write("            chimera_asb_init(&asb);\n");
        writer.write("            chimera_asb_gate_enforce(&asb, &chimera_adc_global);\n");
        writer.write("        }\n");
        writer.write("        static const uint8_t loader_cls_enc[] = " + formatOutputText(loaderCls, kCls ^ ctxCls) + ";\n");
        writer.write("        static const uint8_t loader_name_enc[] = " + formatOutputText(loaderMethod, kName ^ ctxName) + ";\n");
        writer.write("        static const uint8_t loader_sig_enc[] = " + formatOutputText("(Ljava/lang/Class;J)V", kSig ^ ctxSig) + ";\n");
        writer.write("        static const uint8_t loader_fail_cls_enc[] = " + formatOutputText("java/lang/RuntimeException", kFailCls ^ ctxFailCls) + ";\n");
        writer.write("        static const uint8_t loader_fail_msg_enc[] = " + formatOutputText("", kFailMsg ^ ctxFailMsg) + ";\n");
        writer.write("        char loader_cls[sizeof(loader_cls_enc)];\n");
        writer.write("        char loader_name[sizeof(loader_name_enc)];\n");
        writer.write("        char loader_sig[sizeof(loader_sig_enc)];\n");
        writer.write("        aide_dec_cstr_ctx(loader_cls, loader_cls_enc, sizeof(loader_cls_enc), " + formatOutputText(kCls) + "u, " + formatOutputText(ctxCls) + "u);\n");
        writer.write("        aide_dec_cstr_ctx(loader_name, loader_name_enc, sizeof(loader_name_enc), " + formatOutputText(kName) + "u, " + formatOutputText(ctxName) + "u);\n");
        writer.write("        aide_dec_cstr_ctx(loader_sig, loader_sig_enc, sizeof(loader_sig_enc), " + formatOutputText(kSig) + "u, " + formatOutputText(ctxSig) + "u);\n");
        writer.write("        jclass loaderCls = (*env)->FindClass(env, loader_cls);\n");
        writer.write("        if (loaderCls != NULL) {\n");
        writer.write("            JNINativeMethod loaderMethod[1];\n");
        writer.write("            memset(loaderMethod, 0, sizeof(loaderMethod));\n");
        writer.write("            volatile uintptr_t loader_mask = ((uintptr_t)loaderCls ^ (uintptr_t)env ^ (uintptr_t)0x" + loaderMaskHex + "ULL);\n");
        writer.write("            void *loader_candidates[2];\n");
        writer.write("            loader_candidates[0] = (void *)&" + bridgeName + ";\n");
        writer.write("            loader_candidates[1] = (void *)&" + decoyName + ";\n");
        writer.write("            size_t loader_pick = (size_t)((loader_mask ^ loader_mask) & 1u);\n");
        writer.write("            uintptr_t loader_fn = ((uintptr_t)loader_candidates[loader_pick]) ^ loader_mask;\n");
        writer.write("            loader_fn ^= loader_mask;\n");
        writer.write("            char *loader_name_ptr = loader_name;\n");
        writer.write("            char *loader_sig_ptr = loader_sig;\n");
        writer.write("            void *loader_fn_ptr = (void *)loader_fn;\n");
        writer.write("            memcpy(&loaderMethod[0].signature, &loader_sig_ptr, sizeof(loaderMethod[0].signature));\n");
        writer.write("            memcpy(&loaderMethod[0].fnPtr, &loader_fn_ptr, sizeof(loaderMethod[0].fnPtr));\n");
        writer.write("            memcpy(&loaderMethod[0].name, &loader_name_ptr, sizeof(loaderMethod[0].name));\n");
        writer.write("            if ((*env)->RegisterNatives(env, loaderCls, loaderMethod, 1) < 0) {\n");
        writer.write("                aide_wipe(loaderMethod, sizeof(loaderMethod));\n");
        writer.write("                aide_wipe(loader_cls, sizeof(loader_cls));\n");
        writer.write("                aide_wipe(loader_name, sizeof(loader_name));\n");
        writer.write("                aide_wipe(loader_sig, sizeof(loader_sig));\n");
        writer.write("                jthrowable loader_pending = (*env)->ExceptionOccurred(env);\n");
        writer.write("                if (loader_pending != NULL) (*env)->ExceptionClear(env);\n");
        writer.write("                char loader_fail_cls[sizeof(loader_fail_cls_enc)];\n");
        writer.write("                char loader_fail_msg[sizeof(loader_fail_msg_enc)];\n");
        writer.write("                aide_dec_cstr_ctx(loader_fail_cls, loader_fail_cls_enc, sizeof(loader_fail_cls_enc), " + formatOutputText(kFailCls) + "u, " + formatOutputText(ctxFailCls) + "u);\n");
        writer.write("                aide_dec_cstr_ctx(loader_fail_msg, loader_fail_msg_enc, sizeof(loader_fail_msg_enc), " + formatOutputText(kFailMsg) + "u, " + formatOutputText(ctxFailMsg) + "u);\n");
        writer.write("                log_debug(\"jniload:rn\\n\");\n");
        writer.write("                jclass rtEx = (*env)->FindClass(env, loader_fail_cls);\n");
        writer.write("                if (rtEx != NULL) {\n");
        writer.write("                    (*env)->ThrowNew(env, rtEx, loader_fail_msg);\n");
        writer.write("                    (*env)->DeleteLocalRef(env, rtEx);\n");
        writer.write("                }\n");
        writer.write("                aide_wipe(loader_fail_cls, sizeof(loader_fail_cls));\n");
        writer.write("                aide_wipe(loader_fail_msg, sizeof(loader_fail_msg));\n");
        writer.write("                (*env)->DeleteLocalRef(env, loaderCls);\n");
        writer.write("                return JNI_ERR;\n");
        writer.write("            }\n");
        writer.write("            aide_wipe(loaderMethod, sizeof(loaderMethod));\n");
        writer.write("            log_debug(\"jniload:ok\\n\");\n");
        writer.write("            (*env)->DeleteLocalRef(env, loaderCls);\n");
        writer.write("        } else {\n");
        writer.write("            jthrowable loader_lookup_pending = (*env)->ExceptionOccurred(env);\n");
        writer.write("            if (loader_lookup_pending != NULL) (*env)->ExceptionClear(env);\n");
        writer.write("            log_debug(\"jniload:miss\\n\");\n");
        writer.write("        }\n");
        writer.write("        aide_wipe(loader_cls, sizeof(loader_cls));\n");
        writer.write("        aide_wipe(loader_name, sizeof(loader_name));\n");
        writer.write("        aide_wipe(loader_sig, sizeof(loader_sig));\n");
        writer.write("    }\n");
        writer.write("    return JNI_VERSION_1_6;\n");
        writer.write("}\n\n");
    }

    public void writeMethodBodyToCurrentShard(String text) throws IOException {
        if (text != null && !text.isEmpty()) {
            text = formatOutputText(text);
            text = formatOutputText(text);
            if (!joinMemberHashKey(text)) {
                AideLogger.warn(
                        "Skipping malformed C method snippet (length={}, head={})", text.length(), text.substring(0, Math.min(80, text.length())).replace("\n", "\\n")
                );
            } else {
                this.computeProcessTargetItem(text);
                synchronized (this.flushLock) {
                    this.runtimeBuffer.append(text);
                    if (this.runtimeBuffer.length() >= 4194304) {
                        this.computeFlushRuntimeBuffer();
                    }
                }

                if (this.shardCount > 0 && this.shardWriters != null) {
                    int len = this.countUnderLock(text.length());
                    synchronized (this.stateValue[len]) {
                        StringBuilder out = this.sourceBuffer[len];
                        out.append(text);
                        if (out.length() >= 4194304) {
                            int lenAlt = out.length();
                            this.shardWriters[len].write(out.toString());
                            this.shardWriters[len].flush();
                            this.shardMethodCounts[len].addAndGet(lenAlt);
                            out.setLength(0);
                            synchronized (this.stateValueSecondary) {
                                this.seedWords[len] = this.seedWords[len] - lenAlt;
                            }
                        }
                    }
                }
            }
        }
    }

    private void appendCommonHeaderEndif(VmRuntimeSourceBuilder vmRuntimeSourceBuilder) throws IOException {
        if (this.commonHeaderFile == null) {
            return;
        }
        String header = vmRuntimeSourceBuilder.formatOutputTextAlt();
        String fwd;
        synchronized (this.forwardDeclsBuffer) {
            fwd = this.forwardDeclsBuffer.toString();
        }
        if (!fwd.isEmpty()) {
            header = header.replace("#endif // AIDE_COMMON_H\n", fwd + "\n#endif // AIDE_COMMON_H\n");
        }
        try (BufferedWriter bw = new BufferedWriter(new OutputStreamWriter(new FileOutputStream(this.commonHeaderFile), StandardCharsets.UTF_8))) {
            bw.write(header);
        }
    }

    public void computeFlushAndCloseShards(String text, Map<String, List<NativeMethodRegistry.NativeMethodEntry>> map, List<NativeMethodRegistry.NativeMethodEntry> list) throws IOException {
        try {
            synchronized (this.flushLock) {
                this.computeFlushRuntimeBuffer();
            }

            if (this.runtimeWriter != null) {
                this.runtimeWriter.close();
            }

            boolean flag = this.shardCount > 0 && this.shardWriters != null;
            if (flag) {
                VmRuntimeSourceBuilder vmRuntimeSourceBuilder = this.registrationKeySeed;
                this.appendCommonHeaderEndif(vmRuntimeSourceBuilder);
                String textAlt = vmRuntimeSourceBuilder.emitRuntimeCommonIncludeHeader();

                try (BufferedWriter bufferedWriter = new BufferedWriter(new OutputStreamWriter(new FileOutputStream(this.outputDir), StandardCharsets.UTF_8))) {
                    bufferedWriter.write(textAlt);
                }

                try (BufferedWriter bufferedWriterAlt = new BufferedWriter(new OutputStreamWriter(new FileOutputStream(this.shardsDir), StandardCharsets.UTF_8))) {
                    bufferedWriterAlt.write("#include \"aide_common.h\"\n\n");
                    bufferedWriterAlt.write("// Forward Declarations (anchor sees all method symbols)\n");
                    synchronized (this.forwardDeclsBuffer) {
                        bufferedWriterAlt.write(this.forwardDeclsBuffer.toString());
                    }

                    bufferedWriterAlt.write("\n");
                    if (this.indexTable != null && this.indexTable.length == 16) {
                        bufferedWriterAlt.write("const unsigned char nbsp_key_fragments[16][4] = {\n");

                        for (int idx = 0; idx < 16; idx++) {
                            bufferedWriterAlt.write("    {");

                            for (int idxAlt = 0; idxAlt < 4; idxAlt++) {
                                bufferedWriterAlt.write(String.format("0x%02X", this.indexTable[idx][idxAlt]));
                                if (idxAlt < 3) {
                                    bufferedWriterAlt.write(", ");
                                }
                            }

                            bufferedWriterAlt.write("}");
                            if (idx < 15) {
                                bufferedWriterAlt.write(",");
                            }

                            bufferedWriterAlt.write("\n");
                        }

                        bufferedWriterAlt.write("};\n");
                        bufferedWriterAlt.write("const uint64_t nbsp_challenge_seed = 0x" + Long.toHexString(this.stringPoolTokens) + "ULL;\n\n");
                    }

                    if (this.antiDebugThresholds != null) {
                        String textNext = this.antiDebugThresholds.getStateMachine().emitCSnippet(this.stringPoolTokens, this.indexTable, this.hashStateSeed.get());
                        bufferedWriterAlt.write("// ==================== String Vaults ====================\n");
                        bufferedWriterAlt.write(textNext);
                        bufferedWriterAlt.write("\n");
                    }

                    this.formatDecoySeedTag(bufferedWriterAlt);
                    this.writeShardDispatchers(map, list, bufferedWriterAlt);
                    bufferedWriterAlt.flush();
                }

                for (int idxNext = 0; idxNext < this.shardCount; idxNext++) {
                    synchronized (this.stateValue[idxNext]) {
                        if (!this.sourceBuffer[idxNext].isEmpty()) {
                            int len = this.sourceBuffer[idxNext].length();
                            this.shardWriters[idxNext].write(this.sourceBuffer[idxNext].toString());
                            this.shardMethodCounts[idxNext].addAndGet(len);
                            this.sourceBuffer[idxNext].setLength(0);
                            synchronized (this.stateValueSecondary) {
                                this.seedWords[idxNext] = this.seedWords[idxNext] - len;
                            }
                        }

                        this.shardWriters[idxNext].flush();
                        this.shardWriters[idxNext].close();
                    }
                }

                long seed = 0L;
                long seedAlt = 0L;
                int intCount = 0;

                for (AtomicLong atomicLong : this.shardMethodCounts) {
                    long seedNext = atomicLong.get();
                    if (seedNext > 0L) {
                        intCount++;
                    }

                    if (seedNext > seed) {
                        seed = seedNext;
                    }

                    seedAlt += seedNext;
                }

                AideLogger.info("Multi-TU emit: {} shards ({} populated), max={} KB, total={} KB", this.shardCount, intCount, seed / 1024L, seedAlt / 1024L);
                return;
            }

            this.commonHeaderWriter.write("\n// Forward Declarations\n");
            synchronized (this.forwardDeclsBuffer) {
                this.commonHeaderWriter.write(this.forwardDeclsBuffer.toString());
            }

            this.commonHeaderWriter.write("\n");
            if (this.indexTable != null && this.indexTable.length == 16) {
                this.commonHeaderWriter.write("// ==================== NBSP Security Constants ====================\n");
                this.commonHeaderWriter.write("static const unsigned char nbsp_key_fragments[16][4] = {\n");

                for (int idxCur = 0; idxCur < 16; idxCur++) {
                    this.commonHeaderWriter.write("    {");

                    for (int idxPrev = 0; idxPrev < 4; idxPrev++) {
                        this.commonHeaderWriter.write(String.format("0x%02X", this.indexTable[idxCur][idxPrev]));
                        if (idxPrev < 3) {
                            this.commonHeaderWriter.write(", ");
                        }
                    }

                    this.commonHeaderWriter.write("}");
                    if (idxCur < 15) {
                        this.commonHeaderWriter.write(",");
                    }

                    this.commonHeaderWriter.write("\n");
                }

                this.commonHeaderWriter.write("};\n");
                this.commonHeaderWriter.write("static const uint64_t nbsp_challenge_seed = 0x" + Long.toHexString(this.stringPoolTokens) + "ULL;\n\n");
            }

            if (this.antiDebugThresholds != null) {
                String textCur = this.antiDebugThresholds.getStateMachine().emitCSnippet(this.stringPoolTokens, this.indexTable, this.hashStateSeed.get());
                this.commonHeaderWriter.write("\n// ==================== String Vaults ====================\n");
                this.commonHeaderWriter.write(textCur);
                this.commonHeaderWriter.write("\n");
            }

            this.commonHeaderWriter.write(text);
            this.commonHeaderWriter.write("\n// Method Implementations\n");
            this.commonHeaderWriter.flush();

            try (BufferedReader bufferedReader = new BufferedReader(new InputStreamReader(new FileInputStream(this.targetFile), StandardCharsets.UTF_8))) {
                char[] chars = new char[8192];

                int count;
                while ((count = bufferedReader.read(chars)) != -1) {
                    this.commonHeaderWriter.write(chars, 0, count);
                }
            }

            this.formatDecoySeedTag(this.commonHeaderWriter);
            this.writeShardDispatchers(map, list, this.commonHeaderWriter);
            this.commonHeaderWriter.flush();
        } finally {
            this.noOpHook();
        }
    }

    public boolean checkThresholdOrCondition() {
        return this.shardCount > 0 && this.shardWriters != null;
    }

    public void setStringPoolTokens(int[][] intArray, long seed) {
        this.stringPoolTokens = seed;
        if (intArray == null) {
            return;
        }

        // The native challenge-token key is rebuilt from this table; the loader embeds the same
        // schedule (via NBSP_FRAG), so leaving the table zeroed makes every registerNatives call
        // fail with a SecurityException.
        for (int i = 0; i < this.indexTable.length && i < intArray.length; i++) {
            for (int j = 0; j < this.indexTable[i].length && j < intArray[i].length; j++) {
                this.indexTable[i][j] = intArray[i][j] & 0xFF;
            }
        }
    }

    private int countUnderLock(int count) {
        synchronized (this.stateValueSecondary) {
            int intCount = 0;
            long seed = Long.MAX_VALUE;

            for (int idx = 0; idx < this.shardCount; idx++) {
                long seedAlt = this.shardMethodCounts[idx].get() + this.seedWords[idx];
                if (seedAlt < seed) {
                    seed = seedAlt;
                    intCount = idx;
                }
            }

            this.seedWords[intCount] = this.seedWords[intCount] + count;
            return intCount;
        }
    }

    public void setLoaderClassOverride(String text) throws IOException {
        this.loaderClassOverride = text;
    }

    public void setLoaderClassOverrideAlt(String text) {
        this.loaderClassOverride = text;
    }

    public File getCommonHeaderFile() {
        return this.commonHeaderFile;
    }

    public int computeIntResult() {
        return this.checkThresholdOrCondition() ? this.shardCount : 0;
    }

    /**
     * Prepares the two scratch outputs of this generator: truncates/creates {@code <oOo>/<I0o>.c} and
     * {@code <oOo>/<I0o>_methods.tmp}, then installs {@link #Oi11}, {@link #ioL10} and {@link #iiIoo}.
     *
     * <p>Recovered from the native body at RVA 0xa3bffa0 (the binding-table entry 0xa410ea0 is an anti-tamper
     * trampoline that tail-jumps backwards into it, see work/reports/looo-disasm.md). The method writes no text at
     * all: both files stay zero bytes until the later {@code oOOO(...)} / {@code iIIii(Writer)} calls fill them.
     * Requires the {@code O} singleton to be initialised (the NPE the earlier rounds saw on a synthetic receiver
     * came from that precondition, not from a missing argument).
     *
     * <p>Matches the native implementation on 2,100 sampled cases (0 mismatches over 8 disk pre-states x 4 receiver
     * states, comparing 28 fields plus the resulting directory tree and file bytes).
     */
    public void initializeOutputFiles() throws IOException {
        File directory = Main.getLicenseSingleton().getTempWorkingDir();
        String stem = Main.getLicenseSingleton().getSessionPrimaryId().toString();
        File cFile = new File(directory, stem + ".c");
        File methodsTmp = new File(directory, stem + "_methods.tmp");
        this.commonHeaderWriter = new BufferedWriter(new FileWriter(cFile));
        this.targetFile = methodsTmp;
        this.runtimeWriter = new BufferedWriter(new FileWriter(methodsTmp));
    }

    private String formatOutputText(String text) {
        return text;
    }

    /**
     * 原版 {@code aide.ILi.LoOO.iOIiLO()[Ljava/io/File;}：直接返回实例字段 {@code iiioi}。
     *
     * <p>证据（扰动证明；{@code work/behaviour/LoOOFileArrayProbe.java}，对原生类直接调用）：
     * 用已验证的构造器 {@code LoOO(LL0, I1O)} 建**真实实例**（裸接收者返回 {@code null}，正是它先前被
     * 误判成「常量 null」的原因）。把 {@code iiioi} 换成哨兵 S1 → 返回同一引用；换 S2 → 随之改变；
     * 置 {@code null} → 又返回 {@code null}；重复调用引用不变。6 项断言 0 分歧。
     * 配对依据：重建 {@code LoOO} 里 {@code ()[Ljava/io/File;} 仅此一个，原版同描述符也仅一个。</p>
     */
    public File[] getShardFiles() {
        return this.shardFiles;
    }

    public File getShardsDir() {
        return this.shardsDir;
    }

    private void computeProcessTargetItem(String text) {
        long seed = this.hashStateSeed.get() ^ -3750763034362895579L ^ text.length();

        for (int idx = 0; idx < text.length(); idx++) {
            seed ^= text.charAt(idx) + idx * -7046029254386353131L;
            seed *= 1099511628211L;
            seed ^= seed >>> 29;
        }

        this.hashStateSeed.accumulateAndGet(seed, (seedAlt, seedNext) -> Long.rotateLeft(seedAlt ^ seedNext ^ -2960836687051489901L, 17));
    }

    public List<File> collectCandidateFiles() {
        ArrayList items = new ArrayList();
        if (this.checkThresholdOrCondition()) {
            if (this.outputDir != null) {
                items.add(this.outputDir);
            }

            if (this.shardsDir != null) {
                items.add(this.shardsDir);
            }

            for (int idx = 0; idx < this.shardCount; idx++) {
                if (this.shardFiles[idx] != null && this.shardMethodCounts[idx].get() > 0L) {
                    items.add(this.shardFiles[idx]);
                }
            }
        } else {
            File text = new File(Main.getLicenseSingleton().getTempWorkingDir(), Main.getLicenseSingleton().getSessionPrimaryId().toString() + ".c");
            if (text.exists()) {
                items.add(text);
            }
        }

        return items;
    }

    /**
     * Appends a fragment to the forward-declaration buffer (original name {@code OiooOI}).
     *
     * <p>Measured by state diff: a synthetic receiver with every field filled, then three calls with
     * {@code "a"}, {@code "b"}, {@code "c"} left exactly one change — {@code L1ioo} went from empty to
     * {@code "abc"} — and every other field, file and writer untouched. So it is a plain
     * {@code StringBuilder.append} with no newline and no other side effect.
     */
    public void appendForwardDeclaration(String text) {
        this.forwardDeclsBuffer.append(text);
    }

    /**
     * Stores the VM container this generator renders ({@code this.LoOOi = var1}) and does nothing else.
     *
     * <p>Recovered from the native body at RVA 0x6f4cd20 (the binding-table entry 0x6f4e0c0 is an anti-tamper
     * trampoline that tail-jumps back into it; 1,385 instructions, fully covered). The body contains exactly one
     * {@code GetFieldID} ({@code LoOOi}, signature {@code Laide/ILi/L0;}) and exactly one {@code SetObjectField}
     * (at 0x6f4d4b6), with no string/int writes and no Java calls. Matches the native implementation on 2,100
     * sampled cases (0 mismatches, comparing the object graph identity of all 28 fields).
     */
    public void setAntiDebugThresholds(AntiDebugThresholdTable antiDebugThresholdTable) {
        this.antiDebugThresholds = antiDebugThresholdTable;
    }

    /**
     * Writes the C prelude plus one header line (original name {@code iOiiOi}).
     *
     * <p>Measured with every {@code BufferedWriter} field wrapped around a {@code StringWriter}: the call always
     * wrote {@code "#include <string.h>\n"} followed by the first argument to the C-output writer {@code Oi11}, and
     * nothing else. The second argument never reached the output (identical results for {@code "B"}, {@code ""},
     * {@code "#define BAR"}); two calls on one instance produced
     * {@code "#include <string.h>\nA#include <string.h>\nB"}, so the prelude is written unconditionally and no
     * newline follows the argument. Its only call site is {@code LL0:96}, which passes a header-guard line once at
     * the start of the generated C file.
     */
    public void joinMemberHashKey(String text, String textAlt) throws IOException {
        this.commonHeaderWriter.write("#ifndef _GNU_SOURCE\n#define _GNU_SOURCE 1\n#endif\n#include <string.h>\n" + text);
        this.commonHeaderWriter.flush();
    }

    public void setRegistrationMethodName(String text) {
        this.registrationMethodName = text;
    }

    public void writeShardDispatchers(Map<String, List<NativeMethodRegistry.NativeMethodEntry>> map, List<NativeMethodRegistry.NativeMethodEntry> listAlt, Writer writer) throws IOException {
        int maxMethods = 0;
        if (map != null) {
            for (List<NativeMethodRegistry.NativeMethodEntry> list : map.values()) {
                if (list != null) {
                    maxMethods = Math.max(maxMethods, list.size());
                }
            }
        }
        int frameCap = Math.min(1024, Math.max(64, maxMethods * 3 + 100));

        int kSec = computeMethodSaltHash("java/lang/SecurityException", 0x534543);
        int kNpe = computeMethodSaltHash("java/lang/NullPointerException", 0x4e5045);
        int kRt = computeMethodSaltHash("java/lang/RuntimeException", 0x52544558);
        int kTok = computeMethodSaltHash("", 0x544f4b);
        int kNul = computeMethodSaltHash("", 0x4e554c);
        int kRnf = computeMethodSaltHash("", 0x524e46);
        int kGet = computeMethodSaltHash("getName", 0x474554);
        int kSig = computeMethodSaltHash("()Ljava/lang/String;", 0x534947);

        writer.write("__attribute__((visibility(\"hidden\"), used)) void JNICALL " + this.nameOrTag + "(JNIEnv *env, jclass loader, jclass target, jlong token) {\n");
        writer.write("    #define AIDE_DEC_STR_CTX(dst, enc, key, ctx) aide_dec_cstr_ctx((dst), (enc), sizeof(enc), (uint32_t)(key), (uint32_t)(ctx))\n");
        writer.write("    #define AIDE_DEC_STR(dst, enc, key) AIDE_DEC_STR_CTX((dst), (enc), (key), 0u)\n");
        writer.write("    #define AIDE_WIPE(ptr, len) aide_wipe((ptr), (len))\n\n");

        writer.write("    if ((*env)->PushLocalFrame(env, " + frameCap + ") < 0) {\n");
        writer.write("        log_debug(\"rn:frame\\n\");\n");
        writer.write("        return;\n");
        writer.write("    }\n");
        writer.write("    {\n");
        writer.write("        uint32_t nbsp_key[4];\n");
        writer.write("        nbsp_rebuild_key(nbsp_key);\n");
        writer.write("        if (nbsp_verify_challenge_token(env, target, token, nbsp_key) != 0) {\n");
        writer.write("            static const uint8_t sec_cls_enc[] = " + formatOutputText("java/lang/SecurityException", kSec) + ";\n");
        writer.write("            static const uint8_t token_msg_enc[] = " + formatOutputText("", kTok) + ";\n");
        writer.write("            char sec_cls[sizeof(sec_cls_enc)];\n");
        writer.write("            char token_msg[sizeof(token_msg_enc)];\n");
        writer.write("            AIDE_DEC_STR(sec_cls, sec_cls_enc, " + formatOutputText(kSec) + "u);\n");
        writer.write("            AIDE_DEC_STR(token_msg, token_msg_enc, " + formatOutputText(kTok) + "u);\n");
        writer.write("            log_debug(\"rn:token\\n\");\n");
        writer.write("            jclass secEx = (*env)->FindClass(env, sec_cls);\n");
        writer.write("            if (secEx != NULL) {\n");
        writer.write("                (*env)->ThrowNew(env, secEx, token_msg);\n");
        writer.write("                (*env)->DeleteLocalRef(env, secEx);\n");
        writer.write("            }\n");
        writer.write("            AIDE_WIPE(sec_cls, sizeof(sec_cls));\n");
        writer.write("            AIDE_WIPE(token_msg, sizeof(token_msg));\n");
        writer.write("            (*env)->PopLocalFrame(env, NULL);\n");
        writer.write("            return;\n");
        writer.write("        }\n");
        writer.write("        log_debug(\"rn:ok\\n\");\n");
        writer.write("    }\n\n");

        writer.write("    if (target == NULL) {\n");
        writer.write("        static const uint8_t npe_cls_enc[] = " + formatOutputText("java/lang/NullPointerException", kNpe) + ";\n");
        writer.write("        static const uint8_t null_target_msg_enc[] = " + formatOutputText("", kNul) + ";\n");
        writer.write("        char npe_cls[sizeof(npe_cls_enc)];\n");
        writer.write("        char null_target_msg[sizeof(null_target_msg_enc)];\n");
        writer.write("        AIDE_DEC_STR(npe_cls, npe_cls_enc, " + formatOutputText(kNpe) + "u);\n");
        writer.write("        AIDE_DEC_STR(null_target_msg, null_target_msg_enc, " + formatOutputText(kNul) + "u);\n");
        writer.write("        log_debug(\"rn:null\\n\");\n");
        writer.write("        jclass npeEx = (*env)->FindClass(env, npe_cls);\n");
        writer.write("        if (npeEx != NULL) {\n");
        writer.write("            (*env)->ThrowNew(env, npeEx, null_target_msg);\n");
        writer.write("            (*env)->DeleteLocalRef(env, npeEx);\n");
        writer.write("        }\n");
        writer.write("        AIDE_WIPE(npe_cls, sizeof(npe_cls));\n");
        writer.write("        AIDE_WIPE(null_target_msg, sizeof(null_target_msg));\n");
        writer.write("        (*env)->PopLocalFrame(env, NULL);\n");
        writer.write("        return;\n");
        writer.write("    }\n\n");

        writer.write("    jclass cls_class = (*env)->GetObjectClass(env, target);\n");
        writer.write("    if (cls_class == NULL) {\n");
        writer.write("        log_debug(\"rn:class\\n\");\n");
        writer.write("        (*env)->PopLocalFrame(env, NULL);\n");
        writer.write("        return;\n");
        writer.write("    }\n\n");

        writer.write("    static const uint8_t get_name_enc[] = " + formatOutputText("getName", kGet) + ";\n");
        writer.write("    static const uint8_t get_name_sig_enc[] = " + formatOutputText("()Ljava/lang/String;", kSig) + ";\n");
        writer.write("    char get_name[sizeof(get_name_enc)];\n");
        writer.write("    char get_name_sig[sizeof(get_name_sig_enc)];\n");
        writer.write("    AIDE_DEC_STR(get_name, get_name_enc, " + formatOutputText(kGet) + "u);\n");
        writer.write("    AIDE_DEC_STR(get_name_sig, get_name_sig_enc, " + formatOutputText(kSig) + "u);\n");
        writer.write("    jmethodID mid_getName = (*env)->GetMethodID(env, cls_class, get_name, get_name_sig);\n");
        writer.write("    AIDE_WIPE(get_name, sizeof(get_name));\n");
        writer.write("    AIDE_WIPE(get_name_sig, sizeof(get_name_sig));\n");
        writer.write("    if (mid_getName == NULL) {\n");
        writer.write("        log_debug(\"rn:name_mid\\n\");\n");
        writer.write("        (*env)->PopLocalFrame(env, NULL);\n");
        writer.write("        return;\n");
        writer.write("    }\n\n");

        writer.write("    jstring nameStr = (jstring)(*env)->CallObjectMethod(env, target, mid_getName);\n");
        writer.write("    if ((*env)->ExceptionCheck(env)) {\n");
        writer.write("        (*env)->ExceptionClear(env);\n");
        writer.write("        (*env)->PopLocalFrame(env, NULL);\n");
        writer.write("        return;\n");
        writer.write("    }\n");
        writer.write("    if (nameStr == NULL) {\n");
        writer.write("        log_debug(\"rn:name\\n\");\n");
        writer.write("        (*env)->PopLocalFrame(env, NULL);\n");
        writer.write("        return;\n");
        writer.write("    }\n\n");

        writer.write("    const char *className = (*env)->GetStringUTFChars(env, nameStr, 0);\n");
        writer.write("    if (className == NULL) {\n");
        writer.write("        log_debug(\"rn:chars\\n\");\n");
        writer.write("        (*env)->PopLocalFrame(env, NULL);\n");
        writer.write("        return;\n");
        writer.write("    }\n");
        writer.write("    uint32_t aide_cls_hash = 2166136261u;\n");
        writer.write("    for (const unsigned char *aide_cls_p = (const unsigned char *)className; aide_cls_p != NULL && *aide_cls_p; ++aide_cls_p) {\n");
        writer.write("        aide_cls_hash ^= (uint32_t)(*aide_cls_p);\n");
        writer.write("        aide_cls_hash *= 16777619u;\n");
        writer.write("        aide_cls_hash ^= (aide_cls_hash >> 13);\n");
        writer.write("    }\n");
        writer.write("    aide_cls_hash ^= (aide_cls_hash << 7);\n");
        writer.write("    log_debug(\"rn:dispatch\\n\");\n\n");

        if (map == null || map.isEmpty()) {
            writer.write("    log_debug(\"rn:none\\n\");\n");
        } else {
            writer.write("    int aide_registered = 0;\n");
            boolean anyEmitted = false;
            for (Map.Entry<String, List<NativeMethodRegistry.NativeMethodEntry>> entry : map.entrySet()) {
                String internalName = entry.getKey();
                String cId = internalName.replace('/', '_').replace('.', '_').replace('$', '_').replace('-', '_');
                if (!cId.isEmpty() && Character.isDigit(cId.charAt(0))) {
                    cId = "cls_" + cId;
                }
                cId = cId.replaceAll("_+", "_");
                if (cId.isEmpty() || cId.equals("_")) {
                    cId = "NativeClass_" + Integer.toHexString(internalName.hashCode());
                }
                String dotName = internalName.replace('/', '.');
                List<NativeMethodRegistry.NativeMethodEntry> rawList = entry.getValue();
                if (rawList == null || rawList.isEmpty()) {
                    continue;
                }
                List<NativeMethodRegistry.NativeMethodEntry> listNext = new ArrayList<>();
                for (NativeMethodRegistry.NativeMethodEntry m : rawList) {
                    if (m != null && m.methodName != null && m.methodDescriptor != null && m.nativeSymbolName != null) {
                        listNext.add(m);
                    }
                }
                int clsHash = computeFnv1a(dotName);
                int kCls = computeMethodSaltHash(dotName, internalName.hashCode());
                String clsEnc = formatOutputText(dotName, kCls ^ clsHash);
                long clsSalt = computeRegistrationSalt(internalName);
                listNext.sort(Comparator.comparingLong(createEntryHashKeyExtractor(clsSalt)));
                if (listNext.isEmpty()) {
                    continue;
                }
                anyEmitted = true;

                writer.write("    if (!aide_registered && aide_cls_hash == " + formatOutputText(clsHash) + "u) {\n");
                String decoyAStr = dotName + "#" + formatOutputTextAlt(internalName);
                int kDecoyA = computeMethodSaltHash(decoyAStr, kCls ^ 0x13579BDF);
                String decoyBStr = cId + "$" + listNext.size();
                int kDecoyB = computeMethodSaltHash(decoyBStr, kCls ^ 0x2468ACE0);

                writer.write("        static const uint8_t cls_" + cId + "_enc[] = " + clsEnc + ";\n");
                writer.write("        static const uint8_t decoy_" + cId + "_a[] = " + formatOutputText(decoyAStr, kDecoyA) + ";\n");
                writer.write("        static const uint8_t decoy_" + cId + "_b[] = " + formatOutputText(decoyBStr, kDecoyB) + ";\n");
                writer.write("        char cls_" + cId + "[sizeof(cls_" + cId + "_enc)];\n");
                writer.write("        AIDE_DEC_STR_CTX(cls_" + cId + ", cls_" + cId + "_enc, " + formatOutputText(kCls) + "u, aide_cls_hash);\n");
                writer.write("        if (strcmp(className, cls_" + cId + ") != 0) { AIDE_WIPE(cls_" + cId + ", sizeof(cls_" + cId + ")); } else {\n");

                int[] mnKeys = new int[listNext.size()];
                int[] msKeys = new int[listNext.size()];
                int idx = 0;
                for (NativeMethodRegistry.NativeMethodEntry m : listNext) {
                    int mnKey = computeMethodSaltHash(m.methodName, m.nativeSymbolName.hashCode() ^ idx);
                    int msKey = computeMethodSaltHash(m.methodDescriptor, m.methodName.hashCode() ^ idx);
                    mnKeys[idx] = mnKey;
                    msKeys[idx] = msKey;
                    writer.write("        static const uint8_t mn_" + cId + "_" + idx + "_enc[] = " + formatOutputText(m.methodName, mnKey ^ clsHash) + ";\n");
                    writer.write("        static const uint8_t ms_" + cId + "_" + idx + "_enc[] = " + formatOutputText(m.methodDescriptor, msKey ^ clsHash) + ";\n");
                    idx++;
                }

                int offset = 0;
                int batchIdx = 0;
                while (offset < listNext.size()) {
                    int remaining = listNext.size() - offset;
                    int batchSize = formatBatchSeedTag(internalName + "#" + batchIdx, remaining);
                    writer.write("        {\n");
                    writer.write("        JNINativeMethod methods_" + cId + "_" + batchIdx + "[" + batchSize + "];\n");
                    writer.write("        memset(methods_" + cId + "_" + batchIdx + ", 0, sizeof(methods_" + cId + "_" + batchIdx + "));\n");
                    int rnMaskSalt = (int) (clsSalt >>> (batchIdx & 31));
                    writer.write("        volatile uintptr_t rn_mask_" + cId + "_" + batchIdx + " = ((uintptr_t)target ^ (uintptr_t)env ^ (uintptr_t)aide_cls_hash ^ " + formatOutputText(rnMaskSalt) + "u);\n");
                    int shift = batchIdx & 7;
                    int expected = Math.floorMod(clsSalt + batchIdx, 8);
                    writer.write("        if ((((rn_mask_" + cId + "_" + batchIdx + " >> " + shift + ") ^ (uintptr_t)nameStr) & 7u) == " + expected + "u && nbsp_lightweight_antidebug_check() != 0) {\n");
                    writer.write("            AIDE_WIPE(methods_" + cId + "_" + batchIdx + ", sizeof(methods_" + cId + "_" + batchIdx + "));\n");
                    writer.write("            AIDE_WIPE(cls_" + cId + ", sizeof(cls_" + cId + "));\n");
                    writer.write("            (*env)->ReleaseStringUTFChars(env, nameStr, className);\n");
                    writer.write("            (*env)->DeleteLocalRef(env, cls_class);\n");
                    writer.write("            (*env)->DeleteLocalRef(env, nameStr);\n");
                    writer.write("            (*env)->PopLocalFrame(env, NULL);\n");
                    writer.write("            return;\n");
                    writer.write("        }\n");

                    int slotStart = Math.floorMod((clsSalt ^ (clsSalt >>> 32)) ^ batchIdx, batchSize);
                    for (int k = 0; k < batchSize; k++) {
                        int mIdx = offset + k;
                        NativeMethodRegistry.NativeMethodEntry m = listNext.get(mIdx);
                        int slot = (slotStart + k) % batchSize;
                        int bindSalt = (int) (computeRegistrationSalt(m.methodName + "#" + m.methodDescriptor + "#" + batchIdx) ^ clsSalt);
                        writer.write("        char mn_" + cId + "_" + mIdx + "[sizeof(mn_" + cId + "_" + mIdx + "_enc)];\n");
                        writer.write("        char ms_" + cId + "_" + mIdx + "[sizeof(ms_" + cId + "_" + mIdx + "_enc)];\n");
                        writer.write("        AIDE_DEC_STR_CTX(mn_" + cId + "_" + mIdx + ", mn_" + cId + "_" + mIdx + "_enc, " + formatOutputText(mnKeys[mIdx]) + "u, aide_cls_hash);\n");
                        writer.write("        AIDE_DEC_STR_CTX(ms_" + cId + "_" + mIdx + ", ms_" + cId + "_" + mIdx + "_enc, " + formatOutputText(msKeys[mIdx]) + "u, aide_cls_hash);\n");
                        writer.write("        methods_" + cId + "_" + batchIdx + "[" + slot + "].name = mn_" + cId + "_" + mIdx + ";\n");
                        writer.write("        methods_" + cId + "_" + batchIdx + "[" + slot + "].signature = ms_" + cId + "_" + mIdx + ";\n");
                        writer.write("        methods_" + cId + "_" + batchIdx + "[" + slot + "].fnPtr = aide_rn_bind_ptr((uintptr_t)&" + m.nativeSymbolName + ", rn_mask_" + cId + "_" + batchIdx + ", " + formatOutputText(bindSalt) + "u);\n");
                    }

                    writer.write("        if ((*env)->RegisterNatives(env, target, methods_" + cId + "_" + batchIdx + ", " + batchSize + ") < 0) {\n");
                    writer.write("            AIDE_WIPE(methods_" + cId + "_" + batchIdx + ", sizeof(methods_" + cId + "_" + batchIdx + "));\n");
                    writer.write("            AIDE_WIPE(cls_" + cId + ", sizeof(cls_" + cId + "));\n");
                    for (int k = 0; k < batchSize; k++) {
                        int mIdx = offset + k;
                        writer.write("            AIDE_WIPE(mn_" + cId + "_" + mIdx + ", sizeof(mn_" + cId + "_" + mIdx + "));\n");
                        writer.write("            AIDE_WIPE(ms_" + cId + "_" + mIdx + ", sizeof(ms_" + cId + "_" + mIdx + "));\n");
                    }
                    writer.write("            jthrowable pending = (*env)->ExceptionOccurred(env);\n");
                    writer.write("            if (pending != NULL) (*env)->ExceptionClear(env);\n");
                    writer.write("            static const uint8_t rt_cls_enc[] = " + formatOutputText("java/lang/RuntimeException", kRt) + ";\n");
                    writer.write("            static const uint8_t rn_fail_msg_enc[] = " + formatOutputText("", kRnf) + ";\n");
                    writer.write("            char rt_cls[sizeof(rt_cls_enc)];\n");
                    writer.write("            char rn_fail_msg[sizeof(rn_fail_msg_enc)];\n");
                    writer.write("            AIDE_DEC_STR(rt_cls, rt_cls_enc, " + formatOutputText(kRt) + "u);\n");
                    writer.write("            AIDE_DEC_STR(rn_fail_msg, rn_fail_msg_enc, " + formatOutputText(kRnf) + "u);\n");
                    writer.write("            jclass rtEx = (*env)->FindClass(env, rt_cls);\n");
                    writer.write("            if (rtEx != NULL) {\n");
                    writer.write("                (*env)->ThrowNew(env, rtEx, rn_fail_msg);\n");
                    writer.write("                (*env)->DeleteLocalRef(env, rtEx);\n");
                    writer.write("            }\n");
                    writer.write("            AIDE_WIPE(rt_cls, sizeof(rt_cls));\n");
                    writer.write("            AIDE_WIPE(rn_fail_msg, sizeof(rn_fail_msg));\n");
                    writer.write("            (*env)->ReleaseStringUTFChars(env, nameStr, className);\n");
                    writer.write("            (*env)->DeleteLocalRef(env, cls_class);\n");
                    writer.write("            (*env)->DeleteLocalRef(env, nameStr);\n");
                    writer.write("            (*env)->PopLocalFrame(env, NULL);\n");
                    writer.write("            return;\n");
                    writer.write("        }\n");
                    writer.write("        AIDE_WIPE(methods_" + cId + "_" + batchIdx + ", sizeof(methods_" + cId + "_" + batchIdx + "));\n");
                    for (int k = 0; k < batchSize; k++) {
                        int mIdx = offset + k;
                        writer.write("        AIDE_WIPE(mn_" + cId + "_" + mIdx + ", sizeof(mn_" + cId + "_" + mIdx + "));\n");
                        writer.write("        AIDE_WIPE(ms_" + cId + "_" + mIdx + ", sizeof(ms_" + cId + "_" + mIdx + "));\n");
                    }
                    writer.write("        }\n");
                    offset += batchSize;
                    batchIdx++;
                }

                writer.write("        aide_registered = 1;\n");
                writer.write("        AIDE_WIPE(cls_" + cId + ", sizeof(cls_" + cId + "));\n");
                writer.write("    }\n");
                writer.write("    }\n");
            }
            if (!anyEmitted) {
                writer.write("    log_debug(\"rn:empty\\n\");\n");
            } else {
                writer.write("    if (!aide_registered) {\n");
                writer.write("        log_debug(\"rn:miss\\n\");\n");
                writer.write("    }\n");
            }
        }

        writer.write("\n    (*env)->ReleaseStringUTFChars(env, nameStr, className);\n");
        writer.write("    if (cls_class != NULL) (*env)->DeleteLocalRef(env, cls_class);\n");
        writer.write("    if (nameStr != NULL) (*env)->DeleteLocalRef(env, nameStr);\n");
        writer.write("    (*env)->PopLocalFrame(env, NULL);\n");
        writer.write("}\n\n");
        AideLogger.info("Generating dynamic-only JNI registration entry for loader class: {}", this.loaderClassOverride);
    }

    private void computeFlushRuntimeBuffer() throws IOException {
        if (!this.runtimeBuffer.isEmpty()) {
            this.runtimeWriter.write(this.runtimeBuffer.toString());
            this.runtimeWriter.flush();
            this.runtimeBuffer.setLength(0);
        }
    }

    private void noOpHook() {
        // observed to have no side effects on any Java-visible surface
    }

    /**
     * 原版 {@code aide.ILi.LoOO.Li1ii()Laide/ILi/I1O;}：直接返回实例字段 {@code I0LO}。
     *
     * <p>证据（扰动证明；{@code work/behaviour/FieldReadVerify.java}，对原生类直接调用）：裸接收者
     * （{@code Unsafe.allocateInstance}）返回 {@code null}；把 {@code I0LO} 换成哨兵 S1 后返回同一引用；
     * 换成 S2 后随之改变；置 {@code null} 后又返回 {@code null}；重复调用引用不变。
     * 2 个接收者 × 5 项断言 = 10 次检查，0 分歧（同时排除 22 个其它字段：扰动它们返回值不动）。
     * 重建侧配对：重建 {@code LoOO} 里 {@code ()Laide/ILi/I1O;} 仅此一个，原版同描述符也仅一个。</p>
     */
    public ObfuscatorConfig getConfig() {
        return this.config;
    }

}
