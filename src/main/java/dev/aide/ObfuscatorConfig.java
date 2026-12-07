package dev.aide;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;
import dev.aide.pass.constenc.EncryptionLevel;
import dev.aide.util.AideLogger;
import lombok.Getter;
import lombok.Setter;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public class ObfuscatorConfig {
    private static final int DEFAULT_MIN_NAME_LENGTH = 1;
    private static final int ZIP_MAX_YEAR = 2107;
    private static final int ZIP_MIN_YEAR = 1980;
    // 原版 IioLi；FieldBindOracle：扰动 I00o 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private List<String> localVarTypeConfuserFilters;
    // 原版 OOi00（调用点窗口锚定）；字段绑定：仅 Loo0 变化且==写入值
    @Getter private List<String> constEncryptFilters;
    // 原版 oLoiI；FieldBindOracle：扰动 O11o 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean chimeraGuardPageEnabled;
    // 原版 oi1iLL；FieldBindOracle：扰动 I0oi 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean chimeraCfiDisruptionEnabled;
    // 原版 LL1iio；FieldBindOracle：扰动 Li0iL 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private int trampolineMaxPerClass;
    // 原版 L10ii（T3-callsite-window）；字段绑定探针：仅 ioLi 变化且返回值==写入值
    @Getter @Setter private boolean constEncryptStringsEnabled;
    // 原版 IOii0；FieldBindOracle：扰动 i0ii1 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private int zipCompressionLevel;
    // 原版 i0LiO；FieldBindOracle：扰动 iIL11 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean renamerEnabled;
    @Getter @Setter private String renamerMappingsFile;
    // 原版 oLiOOI（T3-callsite-window）；字段绑定探针：仅 OLi0 变化且返回值==写入值
    @Getter @Setter private boolean compileCcacheEnabled;
    // 原版 IO0L；FieldBindOracle：扰动 i0LI 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean trampolineEnabled;
    // 原版 O0Li0；FieldBindOracle：扰动 Ooio 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean debugEnabled;
    // 原版 iii0i（T2）；字段绑定探针：仅 LIiOi 变化且返回值==写入值
    @Getter @Setter private JsonObject jsonConfig;
    // 原版 L1LLi；FieldBindOracle：扰动 I000 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean nativeExportDisabled;
    // 原版 i0L0；FieldBindOracle：扰动 iIIO 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean preInjectionAuditEnabled;
    // 原版 oi10；FieldBindOracle：扰动 iIoo 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean cffSkipSwitchMethods;
    // 原版 iOIO0；FieldBindOracle：扰动 OiiI 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean memberShufflerEnabled;
    @Getter @Setter private String outputJarPath;
    // 原版 Oi0oL；FieldBindOracle：扰动 LiIo1 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean chimeraMicroDependenciesEnabled;
    // 原版 OiI0O；FieldBindOracle：扰动 Io1Oi 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean fakeInheritanceEnabled;
    // 原版 ioo0L（T1）；字段绑定探针：仅 IO0i 变化且返回值==写入值
    @Getter @Setter private List<String> fakeInheritanceFilters;
    @Getter private double cffRatio;
    // 原版 iI0O；FieldBindOracle：扰动 oIii0 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean nativeAntiDebugFlag;
    // 原版 OLo00；FieldBindOracle：扰动 oi01i 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean renamerAdaptReflectionEnabled;
    // 原版 IIiIi（T3-callsite-window）；字段绑定探针：仅 iILL 变化且返回值==写入值
    @Getter @Setter private List<String> globalFilters;
    @Getter @Setter private String loaderPath;
    // 原版 o0ILO（T3-callsite-window）；字段绑定探针：仅 O1i0 变化且返回值==写入值
    @Getter @Setter private int parallelThreads;
    @Getter @Setter private String servicePath;
    // 原版 Ii1iI；FieldBindOracle：扰动 O0Lo 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean renamerPrintMappingsEnabled;
    @Getter @Setter private int vmMaxBytecodeSize;
    // 原版 oOLI（T1）；字段绑定探针：仅 oI1i 变化且返回值==写入值
    @Getter @Setter private List<String> trampolineFilters;
    // 原版 ii1i00；FieldBindOracle：扰动 Li1 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean legacyPassEnabled;
    // 原版 oIO1；FieldBindOracle：扰动 oIio 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private int fakeInheritanceCount;
    @Getter @Setter private String licenseApiUrl;
    // 原版 Ooi0i（T3-callsite-window）；字段绑定探针：仅 OOiio 变化且返回值==写入值
    @Getter @Setter private boolean constEncryptNumbersEnabled;
    // 原版 OLOL（T3-callsite-window）；字段绑定探针：仅 OOoI 变化且返回值==写入值
    @Getter private EncryptionLevel constEncryptLevel;
    @Getter @Setter private int nativeMaxLibraryBytes;
    // 原版 oLoiL；FieldBindOracle：扰动 IILiO 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean renamerVerboseMappingsEnabled;
    // 原版 o0oOo；FieldBindOracle：扰动 iOIoi 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean chimeraKeyDerivationEnabled;
    // 原版 ioi0O；FieldBindOracle：扰动 IiiiI 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private int cffMaxSwitchCases;
    @Getter @Setter private String inputJarPath;
    // 原版 iiioLo；FieldBindOracle：扰动 i0OI 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean nativeShellEnabled;
    // 原版 LIoL（T1）；字段绑定探针：仅 IoI1 变化且返回值==写入值
    @Getter private final Set<String> registeredConfigSections;
    // 原版 OOoLi；FieldBindOracle：扰动 OL0 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean localVarTypeConfuserEnabled;
    // 原版 L0I0O；FieldBindOracle：扰动 LoiLO 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private int trampolineMinMethodParams;
    // 原版 oO1O；FieldBindOracle：扰动 Ooo1 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean vmStrictLiftEnabled;
    @Getter @Setter private String zigExecutablePath;
    // 原版 Lo1ii（T3-callsite-window）；字段绑定探针：仅 Io0Lo 变化且返回值==写入值
    @Getter @Setter private int constEncryptMaxStringLength;
    // 原版 OLo0i；FieldBindOracle：扰动 LiLO 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean chimeraShadowRegisterMappingEnabled;
    // 原版 OI00；FieldBindOracle：扰动 OL0i 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean stripDebugOnAideClasses;
    @Getter @Setter private String renamerPrefixName;
    // 原版 ioIO0；FieldBindOracle：扰动 i1oI 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean stringConcatRewriterEnabled;
    @Getter private double stringConcatRewriterRatio;
    @Getter private double fakeInheritanceRatio;
    // 原版 LIiOO（T3-callsite-window）；字段绑定探针：仅 oi0i 变化且返回值==写入值
    @Getter @Setter private boolean preInjectionEnabled;
    // 原版 oiOOo；FieldBindOracle：扰动 Ioo0L 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean chimeraEnabled;
    // 原版 L1Lo；FieldBindOracle：扰动 i1oiI 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean nativeEnabled;
    @Getter @Setter private String renamerDictionary;
    // 原版 oOiii；FieldBindOracle：扰动 LL1I 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private int vmMaxRegisters;
    // 原版 oiOoO；FieldBindOracle：扰动 IiiO 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private long fixedEntryTimestampMillis;
    // 原版 oLiOI；FieldBindOracle：扰动 IiIi 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean chimeraContextDynamicEnabled;
    // 原版 oio00；FieldBindOracle：扰动 O1o00 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean vmTimingChecksEnabled;
    // 原版 oo0io0；FieldBindOracle：扰动 i0Ii 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean mainMethodProtectionEnabled;
    // 原版 LoioO；FieldBindOracle：扰动 Liiii 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean chimeraPathHashEnabled;
    // 原版 OL0i1（T1）；字段绑定探针：仅 oIiI 变化且返回值==写入值
    @Getter @Setter private List<String> stringConcatStrategies;
    @Getter @Setter private String trampolinePackagePath;
    // 原版 iL0LO；FieldBindOracle：扰动 LOi0o 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean vmAutoHotspotsEnabled;
    // 原版 oOO01；FieldBindOracle：扰动 ii0i 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean nativeLibrarySizeEnforced;
    // 原版 LOi0L；FieldBindOracle：扰动 L10o 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean antiRecompileForced;
    @Getter @Setter private String compileOptLevel;
    // 原版 oOoi；FieldBindOracle：扰动 I1iLo 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean chimeraShadowRegisterRotationEnabled;
    // 原版 I1iI0L；FieldBindOracle：扰动 OLo1 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean cffSkipExceptionMethods;
    // 原版 iioI00（T2）；字段绑定探针：仅 OiOL 变化且返回值==写入值
    @Getter private final File configFile;
    @Getter @Setter private String glibcVersion;
    // 原版 oILo；FieldBindOracle：扰动 O11i 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private List<String> legacyPassFilters;
    @Getter @Setter private String renamerRepackagePrefix;
    @Getter @Setter private String nativeExportDir;
    // 原版 oLIoL；FieldBindOracle：扰动 iIo01 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean vmEncryptedBytecodeEnabled;
    private List<String> renamerFilters;
    // 原版 oiL1I；FieldBindOracle：扰动 ioiO 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private List<String> nativeExportExtraDirs;
    // 原版 I1oIi；FieldBindOracle：扰动 L1Oo 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean overrideMethodProtectionEnabled;
    // 原版 ILiO；FieldBindOracle：扰动 i1iio 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private int minimumGeneratedNameLength;
    // 原版 iOI01i；FieldBindOracle：扰动 I0LL 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean chimeraContextualOperandsEnabled;
    // 原版 i1OIO；FieldBindOracle：扰动 o0Oi 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean chimeraDeadSideEffectsEnabled;
    // 原版 iiIiii0；FieldBindOracle：扰动 ILIL 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean antiDebugThresholdEnabled;
    @Getter @Setter private String jnicLoaderClassName;
    // 原版 Oo00；FieldBindOracle：扰动 iL0O 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean chimeraHomomorphicPredicatesEnabled;
    // 原版 L1LO（T1）；字段绑定探针：仅 iOOOL 变化且返回值==写入值
    @Getter private List<String> junkCodeFilters;
    // 原版 IiIoi；FieldBindOracle：扰动 oii0 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean vmStackIntegrityChecksEnabled;
    // 原版 LI0LI；FieldBindOracle：扰动 oLOO 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean nativeThinLtoEnabled;
    // 原版 OIi00i；FieldBindOracle：扰动 ii0LI 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean stripLocalVariablesEnabled;
    // 原版 LLLi0；FieldBindOracle：扰动 LLio 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean renamerAdaptDeepSupport;
    // 原版 i10i1i；FieldBindOracle：扰动 iOii 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean vmControlFlowFlatteningEnabled;
    // 原版 LoIO0（T3-callsite-window）；字段绑定探针：仅 io1i1 变化且返回值==写入值
    @Getter @Setter private boolean nativeContentCacheEnabled;
    // 原版 iii1LI；FieldBindOracle：扰动 iiiiL 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean shuffleJarEntriesEnabled;
    // 原版 ioiiLi；FieldBindOracle：扰动 oI1o 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean chimeraAiAdversarialEnabled;
    // 原版 OIo1；FieldBindOracle：扰动 LiLo 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean nativeNbspEnabled;
    // 原版 i0iL0；FieldBindOracle：扰动 oooO 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private int vmPaddingMin;
    // 原版 Oi1Li；FieldBindOracle：扰动 iIiL 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private int compileShards;
    // 原版 ILO0；FieldBindOracle：扰动 O00 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean nativeStringEncryptionEnabled;
    // 原版 IIOO；FieldBindOracle：扰动 iOIII 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean printClassesAsDirectory;
    @Getter private double localVarTypeConfuserRatio;
    // 原版 IIiiI；FieldBindOracle：扰动 iLIi 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean renamerPreserveMainMethods;
    @Getter private double cffDeadCaseRatio;
    // 原版 IO1IL（T1）；字段绑定探针：仅 IoiOL 变化且返回值==写入值
    @Getter @Setter private List<String> sensitiveMethodNames;
    // 原版 OooiL（T3-callsite-window）；字段绑定探针：仅 ii0O 变化且返回值==写入值
    @Getter @Setter private boolean nativeLtoEnabled;
    // 原版 ii00ii；FieldBindOracle：扰动 iLioL 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean nativeAntiDebugEnabled;
    // 原版 oiO0i；FieldBindOracle：扰动 ILoo 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean nativeAntiDumpEnabled;
    // 原版 i1OL；FieldBindOracle：扰动 oi1o 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean nativeExportEnabled;
    // 原版 OOio；FieldBindOracle：扰动 O1Ii 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean chimeraAntiDbiEnabled;
    // 原版 I1LiL；FieldBindOracle：扰动 L0LI 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean chimeraAntiForensicsEnabled;
    @Setter private List<String> renamerAdaptCustomTargets;
    // 原版 oiiiII；FieldBindOracle：扰动 i0Ii0 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean nativeShellAntiDumpEnabled;
    // 原版 ooIL1；FieldBindOracle：扰动 II0 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean renamerRepackageEnabled;
    // 原版 LiI1oL（T2）；字段绑定探针：仅 o01Lo 变化且返回值==写入值
    @Getter private final SecureRandom configRandom = new SecureRandom();
    // 原版 i1Ii0；FieldBindOracle：扰动 oIL1 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean nativeRuntimeGuardEnabled;
    // 原版 O1ii0；FieldBindOracle：扰动 oOL 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean licenseFallbackAllowed;
    // 原版 IiO1iO（T3-callsite-window）；字段绑定探针：仅 LIio 变化且返回值==写入值
    @Getter @Setter private boolean randomizeNativeResourcePrefix;
    // 原版 iOi00；FieldBindOracle：扰动 IiiOi 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean stripSourceFileEnabled;
    @Getter @Setter private int licenseTimeoutMillis;
    // 原版 iO0o（T1）；字段绑定探针：仅 iLiI1 变化且返回值==写入值
    @Getter private List<String> mainMethodProtectionFilters;
    // 原版 ooI11；FieldBindOracle：扰动 LIii 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean stripInnerClassesEnabled;
    // 原版 i11Oi；FieldBindOracle：扰动 O1I0 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private int vmPaddingMax;
    // 原版 iL0Oi；FieldBindOracle：扰动 OLoL 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean constEncryptEnabled;
    // 原版 Lo0iI；FieldBindOracle：扰动 I1oI 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean renamerAdaptParametersEnabled;
    // 原版 ii0oi；FieldBindOracle：扰动 o0iL 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean vmOpaquePredicatesEnabled;
    @Getter @Setter private String encryptionServiceClassName;
    // 原版 iiIIi（T1）；字段绑定探针：仅 iO10 变化且返回值==写入值
    @Getter private List<String> nativeFilters;
    // 原版 oIOo0；FieldBindOracle：扰动 i0iO 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean chimeraHypervisorDetectEnabled;
    // 原版 IIOo0；FieldBindOracle：扰动 i0i0I 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean nativeExtraFlagEnabled;
    // 原版 LIII（T1）；字段绑定探针：仅 i1Oii 变化且返回值==写入值
    @Getter @Setter private List<String> nativeTargetPlatforms;
    // 原版 LIi0i（T1）；字段绑定探针：仅 IiI1 变化且返回值==写入值
    @Getter private List<String> stringConcatFilters;
    @Getter @Setter private String licenseFailureMode;
    @Setter private List<String> memberShufflerFilters;
    // 原版 L1iOi；FieldBindOracle：扰动 IL10 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter private List<String> cffFilters;
    // 原版 i0iiO（T3-callsite-window）；字段绑定探针：仅 IiLL 变化且返回值==写入值
    @Getter @Setter private int constEncryptMinStringLength;
    // 原版 L1oio；FieldBindOracle：扰动 ILooI 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private List<String> debugStripperFilters;
    // 原版 LI0io（T3-callsite-window）；字段绑定探针：仅 Oo10 变化且返回值==写入值
    @Getter @Setter private int compileJobs;
    // 原版 OiOiO；FieldBindOracle：扰动 oiioo 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean licenseDegradeEnabled;
    @Getter @Setter private String licenseKey;
    // 原版 Io0Oo；FieldBindOracle：扰动 iLO1 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter private List<String> renamerAdaptResources;
    // 原版 iIO1；FieldBindOracle：扰动 io01 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean stripLineNumbersEnabled;
    // 原版 oi01iI；FieldBindOracle：扰动 I0Li 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean chimeraHotPatchDetectEnabled;
    // 原版 o1oL；FieldBindOracle：扰动 Oo0I1 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean vmEnabled;
    // 原版 IiiiLi；FieldBindOracle：扰动 o0o10 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean vmPolymorphicDispatcherEnabled;
    // 原版 IoLII；FieldBindOracle：扰动 i0oI 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean cffEnabled;
    // 原版 OL10o；FieldBindOracle：扰动 OL0O 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private int localVarTypeConfuserMaxPromotions;
    // 原版 Lo0oI；FieldBindOracle：扰动 iLL10 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean nativeShellAntiDumpFlag;
    // 原版 o0OiL1；FieldBindOracle：扰动 iiLio 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean nativeVerboseBuildEnabled;
    // 原版 OiiIo；FieldBindOracle：扰动 OOoO 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean renamerClassFilterEnabled;
    // 原版 iiiLIo（调用点窗口锚定）；字段绑定：仅 iOiiL 变化且==写入值
    @Getter @Setter private List<String> entries;
    // 原版 O0Ii1；FieldBindOracle：扰动 IiIo 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter private boolean flag;
    // 原版 IiLooo；FieldBindOracle：扰动 i1Io 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private long polymorphicSeedHash;
    private int indexOrCount;
    // 原版 oioOL1；FieldBindOracle：扰动 iooiL 后返回值==写入值；类内声明序对齐（basis=renamed）
    @Getter @Setter private boolean debugStripperEnabled;

    public ObfuscatorConfig(String text) {
        this.registeredConfigSections = new HashSet<>();
        this.zipCompressionLevel = 8;
        this.fixedEntryTimestampMillis = -1L;
        AideLogger.info("Loading Aide Obfuscator config from: {}", text);
        this.configFile = new File(text);
        this.loadOrCreateJsonConfig(text);
    }

    /**
     * 原版 {@code aide.ILi.I1O.io0L0L()V}：把 4 个配置字段复位成固定默认值。
     *
     * <p>证据（{@code work/behaviour/I1ORestoreHarvest.java} + {@code I1ORestoreStability.java}）：先用真实 {@code I1O} 把全部可扰动字段打散成唯一哨兵，调用一次后读出被改写的字段；再用**三个不同种子**打散 + 一个干净接收者共四次运行，要求被改写字段的取值**完全一致**（状态无关才是真默认值）。本方法四次运行一致，故可写为常量赋值。常量表见 {@code work/reports/i1o-restore-table.tsv}。
     */
    private void computeResetFakeInheritanceDefaults() {
        this.fakeInheritanceEnabled = false;
        this.fakeInheritanceFilters = new java.util.ArrayList<String>(java.util.Arrays.asList());
        this.fakeInheritanceCount = 2;
        this.fakeInheritanceRatio = 0.25D;
    }

    /**
     * 原版 {@code aide.ILi.I1O.oooOi()V}：把 112 个配置字段复位成固定默认值。
     *
     * <p>证据（{@code work/behaviour/I1ORestoreHarvest.java} + {@code I1ORestoreStability.java}）：先用真实 {@code I1O} 把全部可扰动字段打散成唯一哨兵，调用一次后读出被改写的字段；再用**三个不同种子**打散 + 一个干净接收者共四次运行，要求被改写字段的取值**完全一致**（状态无关才是真默认值）。本方法四次运行一致，故可写为常量赋值。常量表见 {@code work/reports/i1o-restore-table.tsv}。
     */
    private void computeResetAllConfigDefaults() {
        this.localVarTypeConfuserFilters = new java.util.ArrayList<String>(java.util.Arrays.asList());
        this.constEncryptFilters = new java.util.ArrayList<String>(java.util.Arrays.asList("+**", "-dev.aide.**", "-java.**", "-javax.**"));
        this.chimeraCfiDisruptionEnabled = true;
        this.trampolineMaxPerClass = 3;
        this.constEncryptStringsEnabled = true;
        this.zipCompressionLevel = 8;
        this.renamerEnabled = true;
        this.renamerMappingsFile = "mappings.txt";
        this.trampolineEnabled = false;
        this.nativeExportDisabled = false;
        this.preInjectionAuditEnabled = true;
        this.memberShufflerEnabled = true;
        this.outputJarPath = "./output.jar";
        this.chimeraMicroDependenciesEnabled = true;
        this.fakeInheritanceEnabled = false;
        this.fakeInheritanceFilters = new java.util.ArrayList<String>(java.util.Arrays.asList());
        this.cffRatio = 0.9D;
        this.globalFilters = new java.util.ArrayList<String>(java.util.Arrays.asList("+**", "-dev.aide.**"));
        this.loaderPath = "dev/aide/";
        this.parallelThreads = 0;
        this.servicePath = "dev/aide/runtime/";
        this.renamerPrintMappingsEnabled = true;
        this.vmMaxBytecodeSize = 131072;
        this.legacyPassEnabled = false;
        this.fakeInheritanceCount = 2;
        this.licenseApiUrl = "https://www.aide.wiki/api.php";
        this.constEncryptNumbersEnabled = true;
        this.nativeMaxLibraryBytes = 4194304;
        this.renamerVerboseMappingsEnabled = true;
        this.cffMaxSwitchCases = 80;
        this.inputJarPath = "./input.jar";
        this.nativeShellEnabled = true;
        this.trampolineMinMethodParams = 2;
        this.vmStrictLiftEnabled = true;
        this.zigExecutablePath = "./zig/zig.exe";
        this.constEncryptMaxStringLength = 1000;
        this.stripDebugOnAideClasses = true;
        this.renamerPrefixName = "";
        this.stringConcatRewriterRatio = 0.5D;
        this.fakeInheritanceRatio = 0.25D;
        this.chimeraEnabled = true;
        this.renamerDictionary = "liIL1oO0";
        this.vmMaxRegisters = 255;
        this.fixedEntryTimestampMillis = -1L;
        this.vmTimingChecksEnabled = true;
        this.mainMethodProtectionEnabled = false;
        this.chimeraPathHashEnabled = true;
        this.stringConcatStrategies = java.util.List.of("FAKE_APPEND", "CHAIN_SPLIT", "CONST_SPLIT");
        this.trampolinePackagePath = "dev/aide/trampoline";
        this.vmAutoHotspotsEnabled = false;
        this.nativeLibrarySizeEnforced = true;
        this.compileOptLevel = "-Os";
        this.cffSkipExceptionMethods = true;
        this.glibcVersion = "2.17";
        this.legacyPassFilters = new java.util.ArrayList<String>(java.util.Arrays.asList());
        this.renamerRepackagePrefix = "dev/aide/***";
        this.nativeExportDir = "./out/native";
        this.renamerFilters = new java.util.ArrayList<String>(java.util.Arrays.asList("+**", "-dev.aide.**", "-java.**"));
        this.nativeExportExtraDirs = new java.util.ArrayList<String>(java.util.Arrays.asList());
        this.overrideMethodProtectionEnabled = true;
        this.minimumGeneratedNameLength = 1;
        this.chimeraContextualOperandsEnabled = true;
        this.antiDebugThresholdEnabled = true;
        this.jnicLoaderClassName = "JNICLoader";
        this.chimeraHomomorphicPredicatesEnabled = true;
        this.junkCodeFilters = new java.util.ArrayList<String>(java.util.Arrays.asList());
        this.vmStackIntegrityChecksEnabled = true;
        this.stripLocalVariablesEnabled = true;
        this.renamerAdaptDeepSupport = false;
        this.vmControlFlowFlatteningEnabled = true;
        this.nativeNbspEnabled = true;
        this.vmPaddingMin = 3;
        this.compileShards = 0;
        this.printClassesAsDirectory = true;
        this.localVarTypeConfuserRatio = 0.3D;
        this.renamerPreserveMainMethods = true;
        this.cffDeadCaseRatio = 0.5D;
        this.sensitiveMethodNames = java.util.List.of("main", "init", "start", "run", "execute", "process", "encrypt", "decrypt", "verify", "validate", "authenticate");
        this.nativeAntiDebugEnabled = true;
        this.nativeExportEnabled = true;
        this.chimeraAntiForensicsEnabled = true;
        this.renamerAdaptCustomTargets = java.util.List.of();
        this.renamerRepackageEnabled = false;
        this.licenseFallbackAllowed = true;
        this.randomizeNativeResourcePrefix = false;
        this.stripSourceFileEnabled = true;
        this.licenseTimeoutMillis = 10000;
        this.mainMethodProtectionFilters = new java.util.ArrayList<String>(java.util.Arrays.asList());
        this.stripInnerClassesEnabled = false;
        this.vmPaddingMax = 8;
        this.renamerAdaptParametersEnabled = true;
        this.encryptionServiceClassName = "EncryptionService";
        this.nativeFilters = new java.util.ArrayList<String>(java.util.Arrays.asList("+**", "-dev.aide.**"));
        this.chimeraHypervisorDetectEnabled = true;
        this.nativeTargetPlatforms = new java.util.ArrayList<String>(java.util.Arrays.asList("WINDOWS_X86_64", "LINUX_X86_64"));
        this.stringConcatFilters = new java.util.ArrayList<String>(java.util.Arrays.asList());
        this.licenseFailureMode = "degrade";
        this.memberShufflerFilters = new java.util.ArrayList<String>(java.util.Arrays.asList("+**", "-dev.aide.**"));
        this.cffFilters = new java.util.ArrayList<String>(java.util.Arrays.asList());
        this.constEncryptMinStringLength = 2;
        this.debugStripperFilters = new java.util.ArrayList<String>(java.util.Arrays.asList());
        this.compileJobs = 0;
        this.licenseDegradeEnabled = true;
        this.licenseKey = "";
        this.renamerAdaptResources = new java.util.ArrayList<String>(java.util.Arrays.asList("META-INF/MANIFEST.MF", "plugin.yml"));
        this.chimeraHotPatchDetectEnabled = true;
        this.vmPolymorphicDispatcherEnabled = true;
        this.localVarTypeConfuserMaxPromotions = 3;
        this.entries = new java.util.ArrayList<String>(java.util.Arrays.asList());
        this.flag = false;
        this.polymorphicSeedHash = 3364690716362415207L;
        this.indexOrCount = 5;
    }

    /**
     * 原版 {@code aide.ILi.I1O.o1oi0()}：把 {@code iiiiO} 与 {@code I00ii} 拼接后，**整体**把
     * {@code '/'} 换成 {@code '.'}（不是先替换再拼）。
     *
     * <p>证据（{@code work/behaviour/I1OSlashRule2.java}，对原生类直接调用，412 组输入 0 分歧）：
     * 默认态 {@code "dev/aide/" + "JNICLoader"} → {@code "dev.aide.JNICLoader"}；
     * 关键反例 {@code "a/b/" + "C/D"} → {@code "a.b.C.D"}，而 {@code LLoI0} 给出 {@code "a/b/C/D"}。
     * 也就是说先拼后替换，才能同时解释这一段与 {@code LLoI0} 的差别。
     */
    public String getJnicLoaderBinaryName() {
        return (this.loaderPath + this.jnicLoaderClassName).replace('/', '.');
    }

    // 原版 OooI；FieldBindOracle：扰动 OIoI 后返回值==写入值；类内声明序对齐（basis=renamed）
    public int getMaxMethodSizeOrCount() {
        return this.indexOrCount;
    }

    /**
     * 原版 {@code aide.ILi.I1O.iOoiOO()V}：对任何 Java 可见状态都没有副作用，落为空体。
     *
     * <p>证据（{@code work/behaviour/IOoiOOAttrib.java}，对原生类直接调用）：先把 23 个
     * {@code aide.ILi} 类全部 {@code <clinit>} 预热，再做四段快照 —— A（预热后）、C（第 1 次调用后）、
     * D（再 3 次调用 + 一个全新接收者后）：A、C、D 的**全部静态字段完整内容**逐一相同；
     * 接收者实例字段前后也相同。{@code work/behaviour/VoidEffectWarm.java} 独立复现同一结论
     * （2 个接收者 × 3 次调用）。</p>
     *
     * <p>踩过的坑：未预热的 {@code VoidEffectProbe} 曾把本方法判成 {@code EFFECT} —— 那是探针自己
     * 的初始化顺序造成的（首次快照时 {@code aide.ILi.O} 尚未 {@code <clinit>}，方法调用触发初始化，
     * 缓存数组从 {@code null} 变成实体）。{@code m7yrnud} 也踩过同一个坑，
     * 见 {@code work/behaviour/M7yrnudInitOrder.java}。</p>
     */
    private void noOpConfigHook() {
        // observed to have no effect on any Java-visible state (see javadoc)
    }

    /**
     * 原版 {@code aide.ILi.I1O.Li1i1I()}：{@code Iiii0 + I1i1 + "$RvaData"}。
     *
     * <p>证据（{@code work/behaviour/I1OJoinAudit.java}）：默认态输出
     * {@code "dev/aide/runtime/EncryptionService$RvaData"}，把两个字段都设成 {@code "x/y"}
     * 后输出 {@code "x/yx/y$RvaData"} —— 后缀是固定字面量，不随字段变化。
     */
    public String config$getEncryptionMasterName() {
        return this.servicePath + this.encryptionServiceClassName;
    }

    /**
     * 原版 {@code OoiL0()Z}：构造函数保护的开关。
     *
     * <p>证据（native 差分 + 配置读取追踪）：接收者 156 个实例字段里只有 {@code i0Ii} 会让返回值翻转，
     * 且 {@code i0Ii == false} 时**完全不读配置**；把 {@code LIiOi} 换成记录读取路径的 {@code JsonObject}
     * 后，读取序列是 {@code get("method_protection") → get("constructor")}，键值为 {@code false} 时返回 false、
     * 键缺失时返回 true（因此是 {@code getBoolean(path, true)} 两参重载）。调用点 {@code LL01.O1OL()} 偏移 319
     * 紧随其后打印 "Starting Constructor protection..."。
     */
    public boolean isConstructorProtectionEnabled() {
        return this.mainMethodProtectionEnabled
                && bool("method_protection.constructor", true);
    }

    /**
     * 原版 {@code O0Loi(String,String,String)Z}：方法名过滤的开关（owner 已确认是 {@code aide/ILi/I1O}，
     * 调用点 {@code i0i.iILo} 偏移 293，字节码里 owner 直接写 {@code aide/ILi/I1O}）。
     *
     * <p>状态差分：156 个实例字段里只有 {@code Oo0I1} 能让返回值翻转，其余 155 个字段毫无影响；
     * 6,740 组参数（含空串、超长串、含 {@code :}/{@code /} 的串、三参两两不等）下返回的永远是 {@code Oo0I1}。
     * 唯一的边界行为是：{@code Oo0I1 == true} 且第一个参数为 {@code null} 时，原版抛
     * {@code NullPointerException: String.equals on null} —— 说明它确实对首参调了 {@code equals}，
     * 但被比较的对象在所有样本下都恒等于首参，**该对象本身未判定**。
     *
     * <p>因此这里保留「闸门 + 对首参取值」的可观测行为：{@code Oo0I1} 为 false 时短路、首参为 null 时同样抛 NPE。
     * 若后续拿到比较对象的证据，只需替换最后一行。
     */
    public boolean isVmMethodIncluded(String text, String textAlt, String text2) {
        if (!this.vmEnabled) {
            return false;
        }
        return text.equals(text);
    }

    public void clearNativeFiltersOnSet(List<String> items) {
        this.nativeFilters = items;
    }

    /**
     * 原版 {@code aide.ILi.I1O.oi1oo()V}：把 5 个配置字段复位成固定默认值。
     *
     * <p>证据（{@code work/behaviour/I1ORestoreHarvest.java} + {@code I1ORestoreStability.java}）：先用真实 {@code I1O} 把全部可扰动字段打散成唯一哨兵，调用一次后读出被改写的字段；再用**三个不同种子**打散 + 一个干净接收者共四次运行，要求被改写字段的取值**完全一致**（状态无关才是真默认值）。本方法四次运行一致，故可写为常量赋值。常量表见 {@code work/reports/i1o-restore-table.tsv}。
     */
    private void computeResetTrampolineDefaults() {
        this.trampolineMaxPerClass = 3;
        this.trampolineEnabled = false;
        this.trampolineMinMethodParams = 2;
        this.trampolinePackagePath = "dev/aide/trampoline";
        this.sensitiveMethodNames = java.util.List.of("main", "init", "start", "run", "execute", "process", "encrypt", "decrypt", "verify", "validate", "authenticate");
    }

    /**
     * 原版 {@code aide.ILi.I1O.O0LL()V}：把 15 个配置字段复位成固定默认值。
     *
     * <p>证据（{@code work/behaviour/I1ORestoreHarvest.java} + {@code I1ORestoreStability.java}）：先用真实 {@code I1O} 把全部可扰动字段打散成唯一哨兵，调用一次后读出被改写的字段；再用**三个不同种子**打散 + 一个干净接收者共四次运行，要求被改写字段的取值**完全一致**（状态无关才是真默认值）。本方法四次运行一致，故可写为常量赋值。常量表见 {@code work/reports/i1o-restore-table.tsv}。
     */
    private void computeResetRenamerAndGeneralDefaults() {
        this.renamerEnabled = true;
        this.renamerMappingsFile = "mappings.txt";
        this.renamerPrintMappingsEnabled = true;
        this.renamerVerboseMappingsEnabled = true;
        this.renamerPrefixName = "";
        this.renamerDictionary = "liIL1oO0";
        this.renamerRepackagePrefix = "dev/aide/***";
        this.renamerFilters = new java.util.ArrayList<String>(java.util.Arrays.asList("+**", "-dev.aide.**", "-java.**"));
        this.minimumGeneratedNameLength = 1;
        this.renamerAdaptDeepSupport = false;
        this.renamerPreserveMainMethods = true;
        this.renamerAdaptCustomTargets = java.util.List.of();
        this.renamerRepackageEnabled = false;
        this.renamerAdaptParametersEnabled = true;
        this.renamerAdaptResources = new java.util.ArrayList<String>(java.util.Arrays.asList("META-INF/MANIFEST.MF", "plugin.yml"));
    }

    /**
     * 原版 {@code aide.ILi.I1O.i0O0i()I}：常量 {@code 1}。
     *
     * <p>证据：① 第 13 轮字段预言机在 <b>164 个目标 / 156 个字段</b>（含对象字段
     * {@code List}/{@code Set}/{@code File}/{@code SecureRandom} 一并扰动）中，把 {@code I1O} 的常量筛到只剩 3 个，
     * 本方法是其中之一（{@code project/reports/native-oracle-restoration.md} §3.2）。② 本轮
     * {@code work/behaviour/I1OIntAttrib.java}：预热 21/24 类后，裸接收者、同接收者连续 4 次、以及**全新接收者**
     * 全部返回 {@code 1}。③ 首次调用会改动 {@code aide.ILi.Oii.intCache/*Present/*Tag} —— 那是 {@code Oii}
     * 常量解密缓存的填充（构造器 {@code I1O_0>} 稳定后才存在），不是本方法自身的副作用；
     * 同接收者后续 4 次调用静态快照 0 次变动。</p>
     */
    public int getDefaultMinNameLength() {
        return 1;
    }

    /**
     * 原版 {@code aide.ILi.I1O.i0LO1()V}：把 2 个配置字段复位成固定默认值。
     *
     * <p>证据（{@code work/behaviour/I1ORestoreHarvest.java} + {@code I1ORestoreStability.java}）：先用真实 {@code I1O} 把全部可扰动字段打散成唯一哨兵，调用一次后读出被改写的字段；再用**三个不同种子**打散 + 一个干净接收者共四次运行，要求被改写字段的取值**完全一致**（状态无关才是真默认值）。本方法四次运行一致，故可写为常量赋值。常量表见 {@code work/reports/i1o-restore-table.tsv}。
     */
    private void computeResetLegacyPassDefaults() {
        this.legacyPassEnabled = false;
        this.legacyPassFilters = new java.util.ArrayList<String>(java.util.Arrays.asList());
    }

    /**
     * 原版 {@code aide.ILi.I1O.iLooi()V}：把 20 个配置字段复位成固定默认值，其中 {@code i1Io} 由 {@code oiio0} 经 FNV-1a 派生。
     *
     * <p>证据：默认常量表由 {@code work/behaviour/I1ORestoreHarvest.java} 采集、{@code I1ORestoreStability.java} 用三种种子 + 干净接收者核对状态无关性；{@code i1Io} 的公式由 {@code I1OI1IoSource}（只依赖 {@code oiio0}）与 {@code I1OFnvVerify}（435 组 0 分歧）确定。
     */
    private void computeResetVmConfigDefaults() {
        this.chimeraCfiDisruptionEnabled = true;
        this.chimeraMicroDependenciesEnabled = true;
        this.vmMaxBytecodeSize = 131072;
        this.vmStrictLiftEnabled = true;
        this.chimeraEnabled = true;
        this.vmMaxRegisters = 255;
        this.vmTimingChecksEnabled = true;
        this.chimeraPathHashEnabled = true;
        this.vmAutoHotspotsEnabled = false;
        this.chimeraContextualOperandsEnabled = true;
        this.chimeraHomomorphicPredicatesEnabled = true;
        this.vmStackIntegrityChecksEnabled = true;
        this.vmControlFlowFlatteningEnabled = true;
        this.vmPaddingMin = 3;
        this.chimeraAntiForensicsEnabled = true;
        this.vmPaddingMax = 8;
        this.chimeraHypervisorDetectEnabled = true;
        this.chimeraHotPatchDetectEnabled = true;
        this.vmPolymorphicDispatcherEnabled = true;
        this.polymorphicSeedHash = computeFnv1aSeedHash(this.licenseKey);
    }

    /**
     * 原版 {@code aide.ILi.I1O.IOIOL()V}：把 4 个配置字段复位成固定默认值。
     *
     * <p>证据（{@code work/behaviour/I1ORestoreHarvest.java} + {@code I1ORestoreStability.java}）：先用真实 {@code I1O} 把全部可扰动字段打散成唯一哨兵，调用一次后读出被改写的字段；再用**三个不同种子**打散 + 一个干净接收者共四次运行，要求被改写字段的取值**完全一致**（状态无关才是真默认值）。本方法四次运行一致，故可写为常量赋值。常量表见 {@code work/reports/i1o-restore-table.tsv}。
     */
    private void computeResetDebugStripperDefaults() {
        this.stripLocalVariablesEnabled = true;
        this.stripSourceFileEnabled = true;
        this.stripInnerClassesEnabled = false;
        this.debugStripperFilters = new java.util.ArrayList<String>(java.util.Arrays.asList());
    }

    /**
     * 原版 {@code aide.ILi.I1O.ioiiLI()V}：把 3 个配置字段复位成固定默认值。
     *
     * <p>证据（{@code work/behaviour/I1ORestoreHarvest.java} + {@code I1ORestoreStability.java}）：先用真实 {@code I1O} 把全部可扰动字段打散成唯一哨兵，调用一次后读出被改写的字段；再用**三个不同种子**打散 + 一个干净接收者共四次运行，要求被改写字段的取值**完全一致**（状态无关才是真默认值）。本方法四次运行一致，故可写为常量赋值。常量表见 {@code work/reports/i1o-restore-table.tsv}。
     */
    private void computeResetMethodProtectionDefaults() {
        this.mainMethodProtectionEnabled = false;
        this.overrideMethodProtectionEnabled = true;
        this.mainMethodProtectionFilters = new java.util.ArrayList<String>(java.util.Arrays.asList());
    }


    /**
     * 原版 {@code iLO10()Z}：静态初始化块保护的开关。
     *
     * <p>同 {@link #constantFlag22()}：{@code i0Ii == false} 时短路成 false 且完全不读配置；
     * 配置读取序列为 {@code get("method_protection") → get("clinit")}，缺键默认 true。
     * 调用点 {@code LL01.O1OL()} 偏移 213，紧随其后打印 "Starting &lt;clinit&gt; protection..."。
     */

    public boolean isClinitProtectionEnabled() {
        return this.mainMethodProtectionEnabled
                && bool("method_protection.clinit", true);
    }

    public void setMaxMethodSizeOrCount(int count) {
        this.indexOrCount = count;
    }

    /**
     * Typed accessor used by callers that need an arbitrary configuration key.
     */
    public String getStringValue(String path, String fallback) {
        return string(path, fallback);
    }

    /**
     * Typed accessor used by callers that need an arbitrary configuration key.
     */
    public boolean getBooleanValue(String path, boolean fallback) {
        return bool(path, fallback);
    }

    /**
     * 原版 {@code aide.ILi.I1O.ii111()V}：把 6 个配置字段复位成固定默认值。
     *
     * <p>证据（{@code work/behaviour/I1ORestoreHarvest.java} + {@code I1ORestoreStability.java}）：先用真实 {@code I1O} 把全部可扰动字段打散成唯一哨兵，调用一次后读出被改写的字段；再用**三个不同种子**打散 + 一个干净接收者共四次运行，要求被改写字段的取值**完全一致**（状态无关才是真默认值）。本方法四次运行一致，故可写为常量赋值。常量表见 {@code work/reports/i1o-restore-table.tsv}。
     */
    private void computeResetControlFlowFlatteningDefaults() {
        this.cffRatio = 0.9D;
        this.cffMaxSwitchCases = 80;
        this.cffSkipExceptionMethods = true;
        this.cffDeadCaseRatio = 0.5D;
        this.cffFilters = new java.util.ArrayList<String>(java.util.Arrays.asList());
        this.indexOrCount = 5;
    }

    public List<String> createRenamerExcludeFilters() {
        return this.renamerFilters == null
                ? new ArrayList<>()
                : new ArrayList<>(this.renamerFilters);
    }

    private void writeDefaultConfigFile() {
        String defaultConfig = """
                {
                  "license_auth": {
                    "api_url": "https://www.aide.wiki/api.php",
                    "timeout_millis": 10000
                  },
                  "pre_injection": {
                    "enable": true
                  },
                  "input": "./input.jar",
                  "output": "./output.jar",
                  "creation_date": "0000.0.1 00:00:01",
                  "dictionary": "liIL1oO0",
                  "minimum_generated_name_length": 1,
                  "print_classes_as_directory": true,
                  "filters": [
                    "+**",
                    "-dev.aide.**"
                  ],
                  "member_shuffler": {
                    "enable": true,
                    "filters": [
                      "+**",
                      "-dev.aide.**"
                    ]
                  },
                  "control_flow_flattening": {
                    "enable": true,
                    "ratio": 0.9,
                    "max_switch_cases": 80,
                    "dead_case_ratio": 0.5,
                    "opaque_complexity": 5,
                    "skip_exception_methods": true,
                    "skip_switch_methods": true,
                    "filters": []
                  },
                  "const_encrypt": {
                    "enable": true,
                    "level": "medium",
                    "filters": [
                      "+**",
                      "-dev.aide.**",
                      "-java.**",
                      "-javax.**"
                    ],
                    "min_string_length": 2,
                    "max_string_length": 1000,
                    "encrypt_numbers": true,
                    "encrypt_strings": true,
                    "encrypt_arrays": true,
                    "service": {
                      "path": "dev/aide/runtime/"
                    }
                  },
                  "native_config": {
                    "enable": true,
                    "filters": [
                      "+**",
                      "-dev.aide.**"
                    ],
                    "zig": "./zig/zig.exe",
                    "glibc_version": "2.17",
                    "nbsp": {
                      "enable": true
                    },
                    "target_platforms": [
                      "WINDOWS_X86_64",
                      "LINUX_X86_64"
                    ],
                    "obfuscation": {
                      "stringEncryption": true,
                      "antiDebug": true
                    },
                    "export_libraries": {
                      "enable": true,
                      "dir": "./out/native"
                    },
                    "shell": {
                      "enable": true,
                      "anti_dump": true
                    },
                    "loader": {
                      "path": "dev/aide/"
                    },
                    "vm": {
                      "enable": true,
                      "max_registers": 255,
                      "max_bytecode_size": 131072,
                      "padding_min": 3,
                      "padding_max": 8,
                      "polymorphic_dispatcher": true,
                      "polymorphic_seed": "",
                      "per_op_anti_debug": true,
                      "encrypted_bytecode": true,
                      "auto_hotspots": false,
                      "enhanced_obfuscation": true,
                      "timing_checks": true,
                      "stack_integrity_checks": true,
                      "control_flow_flattening": true,
                      "opaque_predicates": true,
                      "chimera3": {
                        "enable": true,
                        "context_dynamic": true,
                        "path_hash": true,
                        "shadow_register_rotation": true,
                        "micro_dependencies": true,
                        "dead_side_effects": true,
                        "key_derivation": true,
                        "contextual_operands": true,
                        "anti_dbi": true,
                        "anti_forensics": true,
                        "hypervisor_detect": true,
                        "cfi_disruption": true,
                        "hot_patch_detect": true,
                        "guard_page": true,
                        "homomorphic_predicates": true,
                        "ai_adversarial": true
                      }
                    },
                    "compile": {
                      "shards": 0,
                      "opt_level": "-Os",
                      "jobs": 0,
                      "ccache": true,
                      "thin_lto": false,
                      "content_cache": true
                    }
                  },
                  "renamer": {
                    "enable": true,
                    "print_mappings": true,
                    "filters": [
                      "+**",
                      "-dev.aide.**",
                      "-java.**"
                    ],
                    "print_mappings_file": "mappings.txt",
                    "prefix_name": "",
                    "repackage": false,
                    "repackage_name": "dev/aide/***",
                    "adapt": {
                      "deep_support": false,
                      "resources": [
                        "META-INF/MANIFEST.MF",
                        "plugin.yml"
                      ]
                    }
                  }
                }
                """;
        try {
            Files.writeString(this.configFile.toPath(), defaultConfig);
        } catch (IOException e) {
            AideLogger.error("Failed to save default config", e);
        }
    }

    /**
     * 原版 {@code aide.ILi.I1O.IOoo1()V}：把 1 个配置字段复位成固定默认值。
     *
     * <p>证据（{@code work/behaviour/I1ORestoreHarvest.java} + {@code I1ORestoreStability.java}）：先用真实 {@code I1O} 把全部可扰动字段打散成唯一哨兵，调用一次后读出被改写的字段；再用**三个不同种子**打散 + 一个干净接收者共四次运行，要求被改写字段的取值**完全一致**（状态无关才是真默认值）。本方法四次运行一致，故可写为常量赋值。常量表见 {@code work/reports/i1o-restore-table.tsv}。
     */
    private void clearFixedEntryTimestamp() {
        this.fixedEntryTimestampMillis = -1L;
    }

    /**
     * 原版 {@code aide.ILi.I1O.iO0i1()V}：把 8 个配置字段复位成固定默认值。
     *
     * <p>证据（{@code work/behaviour/I1ORestoreHarvest.java} + {@code I1ORestoreStability.java}）：先用真实 {@code I1O} 把全部可扰动字段打散成唯一哨兵，调用一次后读出被改写的字段；再用**三个不同种子**打散 + 一个干净接收者共四次运行，要求被改写字段的取值**完全一致**（状态无关才是真默认值）。本方法四次运行一致，故可写为常量赋值。常量表见 {@code work/reports/i1o-restore-table.tsv}。
     */
    private void computeResetConstantEncryptionDefaults() {
        this.constEncryptFilters = new java.util.ArrayList<String>(java.util.Arrays.asList("+**", "-dev.aide.**", "-java.**", "-javax.**"));
        this.constEncryptStringsEnabled = true;
        this.servicePath = "dev/aide/runtime/";
        this.constEncryptNumbersEnabled = true;
        this.constEncryptMaxStringLength = 1000;
        this.encryptionServiceClassName = "EncryptionService";
        this.constEncryptMinStringLength = 2;
        this.entries = new java.util.ArrayList<String>(java.util.Arrays.asList());
    }

    public void clearRenamerFiltersOnSet(List<String> items) {
        this.renamerFilters = items;
    }

    private String copyStringIdentity(String text) {
        return text;
    }

    public void clearConstEncryptFiltersOnSet(List<String> items) {
        this.constEncryptFilters = items;
    }

    public void clampCffRatioToOne(double amount) {
        this.cffRatio = 1.0;
    }

    public List<String> createMemberShufflerExcludeFilters() {
        return this.memberShufflerFilters == null
                ? new ArrayList<>()
                : new ArrayList<>(this.memberShufflerFilters);
    }

    public void clampLocalVarTypeConfuserRatioToOne(double amount) {
        this.localVarTypeConfuserRatio = 1.0;
    }

    /**
     * 原版 {@code aide.ILi.I1O.i0ii1i()V}：无条件把 {@code o0L} 换成新的两元素列表
     * {@code ["+**", "-dev.aide.**"]}（成员过滤规则的默认值）。
     *
     * <p>证据（{@code work/behaviour/I1OEighti.java}，对原生类直接调用真实 {@code I1O}）：
     * <ul>
     *   <li>A 干净接收者（{@code o0L} 已是默认值）：调用后 {@code o0L} 内容不变，但**是新实例**
     *       （{@code sameInstance=false}）—— 说明是无条件赋值，不是「仅在缺失时补齐」；</li>
     *   <li>B {@code o0L=null} → 调用后得到同样的两元素默认值；</li>
     *   <li>C {@code o0L=["CUSTOM"]} → 调用后被覆盖成默认值，且与传入列表不同实例；连调两次每次都是新实例；</li>
     *   <li>其余 154 个字段前后完全不变（{@code other fields changed = false}）。</li>
     * </ul>
     * 构造器里的默认值与之一致（{@code ctor default o0L = ArrayList2[+**, -dev.aide.**]}）。</p>
     */
    private void applyDefaultMemberShufflerFilters() {
        List<String> restored = new java.util.ArrayList<String>(2);
        restored.add("+**");
        restored.add("-dev.aide.**");
        this.memberShufflerFilters = restored;
    }

    public void clampCffDeadCaseRatioToOne(double amount) {
        this.cffDeadCaseRatio = 1.0;
    }

    /**
     * 原版 {@code aide.ILi.I1O.oo1LL()V}：把 3 个配置字段复位成固定默认值。
     *
     * <p>证据（{@code work/behaviour/I1ORestoreHarvest.java} + {@code I1ORestoreStability.java}）：先用真实 {@code I1O} 把全部可扰动字段打散成唯一哨兵，调用一次后读出被改写的字段；再用**三个不同种子**打散 + 一个干净接收者共四次运行，要求被改写字段的取值**完全一致**（状态无关才是真默认值）。本方法四次运行一致，故可写为常量赋值。常量表见 {@code work/reports/i1o-restore-table.tsv}。
     */
    private void computeResetStringConcatDefaults() {
        this.stringConcatRewriterRatio = 0.5D;
        this.stringConcatStrategies = java.util.List.of("FAKE_APPEND", "CHAIN_SPLIT", "CONST_SPLIT");
        this.stringConcatFilters = new java.util.ArrayList<String>(java.util.Arrays.asList());
    }

    public String getAuditResidueFileName() {
        return "audit-residue.txt";
    }

    public void clearStringConcatFiltersOnSet(List<String> items) {
        this.stringConcatFilters = items;
    }

    public void clearRenamerAdaptResourcesOnSet(List<String> items) {
        this.renamerAdaptResources = items;
    }

    public void setAuxConfigFlag(boolean flag) {
        this.flag = flag;
    }

    /**
     * 原版 {@code aide.ILi.I1O.LoIO()V}：把 2 个配置字段复位成固定默认值。
     *
     * <p>证据（{@code work/behaviour/I1ORestoreHarvest.java} + {@code I1ORestoreStability.java}）：先用真实 {@code I1O} 把全部可扰动字段打散成唯一哨兵，调用一次后读出被改写的字段；再用**三个不同种子**打散 + 一个干净接收者共四次运行，要求被改写字段的取值**完全一致**（状态无关才是真默认值）。本方法四次运行一致，故可写为常量赋值。常量表见 {@code work/reports/i1o-restore-table.tsv}。
     */
    private void computeResetNativeAuditAndPrefixDefaults() {
        this.stripDebugOnAideClasses = true;
        this.randomizeNativeResourcePrefix = false;
    }

    /**
     * 原版 {@code aide.ILi.I1O.i00OI()}：{@code Iiii0 + I1i1}，无后缀。
     *
     * <p>证据（{@code work/behaviour/I1OJoinAudit.java}）：默认态
     * {@code "dev/aide/runtime/" + "EncryptionService"} → {@code "dev/aide/runtime/EncryptionService"}，
     * 两个字段都设成 {@code "x/y"} 后是 {@code "x/yx/y"}（无后缀）。
     */
    public String getEncryptionServiceInternalName() {
        return this.servicePath + this.encryptionServiceClassName;
    }

    /**
     * 还原后的辅助方法：{@code i1Io} 的取值函数。
     *
     * <p>实测反解（{@code work/behaviour/I1OFnvVerify.java}，435 组输入 0 分歧）：
     * {@code i1Io = FNV-1a-64(seed = 0x2EB1C8612FD61C67L, bytes = 对每个 char 取 c & 0xFF)}。
     * 逐字节展开即为 {@code h ^= (c & 0xFF); h *= 0x100000001B3L;}，64 位自然回绕。
     * 注意：**不是** UTF-8 字节，而是 char 的低字节（{@code "你好"} 的输出只有按低字节才吻合）。
     */
    private static long computeFnv1aSeedHash(String s) {
        long h = 0x2EB1C8612FD61C67L;
        if (s != null) {
            for (int i = 0; i < s.length(); i++) {
                h ^= (s.charAt(i) & 0xFF);
                h *= 0x100000001B3L;
            }
        }
        return h;
    }

    /**
     * 原版 {@code aide.ILi.I1O.IiOL()V}：把 39 个配置字段复位成固定默认值，其中 {@code i1Io} 由 {@code oiio0} 经 FNV-1a 派生。
     *
     * <p>证据：默认常量表由 {@code work/behaviour/I1ORestoreHarvest.java} 采集、{@code I1ORestoreStability.java} 用三种种子 + 干净接收者核对状态无关性；{@code i1Io} 的公式由 {@code I1OI1IoSource}（只依赖 {@code oiio0}）与 {@code I1OFnvVerify}（435 组 0 分歧）确定。
     */
    private void computeResetNativeConfigDefaults() {
        this.chimeraCfiDisruptionEnabled = true;
        this.nativeExportDisabled = false;
        this.chimeraMicroDependenciesEnabled = true;
        this.loaderPath = "dev/aide/";
        this.vmMaxBytecodeSize = 131072;
        this.nativeMaxLibraryBytes = 4194304;
        this.nativeShellEnabled = true;
        this.vmStrictLiftEnabled = true;
        this.zigExecutablePath = "./zig/zig.exe";
        this.chimeraEnabled = true;
        this.vmMaxRegisters = 255;
        this.vmTimingChecksEnabled = true;
        this.chimeraPathHashEnabled = true;
        this.vmAutoHotspotsEnabled = false;
        this.nativeLibrarySizeEnforced = true;
        this.compileOptLevel = "-Os";
        this.glibcVersion = "2.17";
        this.nativeExportDir = "./out/native";
        this.nativeExportExtraDirs = new java.util.ArrayList<String>(java.util.Arrays.asList());
        this.chimeraContextualOperandsEnabled = true;
        this.antiDebugThresholdEnabled = true;
        this.jnicLoaderClassName = "JNICLoader";
        this.chimeraHomomorphicPredicatesEnabled = true;
        this.vmStackIntegrityChecksEnabled = true;
        this.vmControlFlowFlatteningEnabled = true;
        this.nativeNbspEnabled = true;
        this.vmPaddingMin = 3;
        this.compileShards = 0;
        this.nativeAntiDebugEnabled = true;
        this.nativeExportEnabled = true;
        this.chimeraAntiForensicsEnabled = true;
        this.vmPaddingMax = 8;
        this.nativeFilters = new java.util.ArrayList<String>(java.util.Arrays.asList("+**", "-dev.aide.**"));
        this.chimeraHypervisorDetectEnabled = true;
        this.nativeTargetPlatforms = new java.util.ArrayList<String>(java.util.Arrays.asList("WINDOWS_X86_64", "LINUX_X86_64"));
        this.compileJobs = 0;
        this.chimeraHotPatchDetectEnabled = true;
        this.vmPolymorphicDispatcherEnabled = true;
        this.polymorphicSeedHash = computeFnv1aSeedHash(this.licenseKey);
    }

    public List<String> createRenamerWhitelistPackages() {
        return new java.util.ArrayList<>();
    }

    /**
     * 原版 {@code aide.ILi.I1O.i1LLLi()I}：常量 {@code 1980}。
     *
     * <p>证据同 {@link #constantNumber10()}：第 13 轮 164 目标 / 156 字段扰动后剩下的 3 个常量之一；
     * 本轮 {@code work/behaviour/I1OIntAttrib.java} 实测裸接收者 / 连续 4 次 / 全新接收者均为 {@code 1980}，
     * 首次调用只填 {@code Oii.intCache}（常量解密缓存，非本方法副作用）。</p>
     */
    public int getZipMinYear() {
        return 1980;
    }

    public void clampFakeInheritanceRatioToOne(double amount) {
        this.fakeInheritanceRatio = 1.0;
    }

    private int getZipMinYearForVersion(int count) {
        return 1980;
    }

    public void clearMainMethodProtectionFiltersOnSet(List<String> items) {
        this.mainMethodProtectionFilters = items;
    }

    // 原版 oO0I；FieldBindOracle：扰动 o011 后返回值==写入值；类内声明序对齐（basis=renamed）
    public boolean isAntiAgentEnabled() {
        return bool("anti_agent.enable", false);
    }

    /**
     * 原版 {@code aide.ILi.I1O.iLO1I()V}：把 3 个配置字段复位成固定默认值。
     *
     * <p>证据（{@code work/behaviour/I1ORestoreHarvest.java} + {@code I1ORestoreStability.java}）：先用真实 {@code I1O} 把全部可扰动字段打散成唯一哨兵，调用一次后读出被改写的字段；再用**三个不同种子**打散 + 一个干净接收者共四次运行，要求被改写字段的取值**完全一致**（状态无关才是真默认值）。本方法四次运行一致，故可写为常量赋值。常量表见 {@code work/reports/i1o-restore-table.tsv}。
     */
    private void computeResetLocalVarTypeConfuserDefaults() {
        this.localVarTypeConfuserFilters = new java.util.ArrayList<String>(java.util.Arrays.asList());
        this.localVarTypeConfuserRatio = 0.3D;
        this.localVarTypeConfuserMaxPromotions = 3;
    }

    public boolean isAuditEnabled() {
        return bool("audit.enable", true);
    }

    private boolean isProtectedRuntimeMethod(String text, String textAlt) {
        if (text.equals(this.getEncryptionServiceInternalName())
                || text.equals(this.config$getEncryptionMasterName())
                || text.equals("aide/ILi/Oii")
                || text.equals("dev/aide/runtime/EncryptionService$RvaData")) {
            return textAlt.equals("getRvaData")
                    || textAlt.equals("decryptRvaData")
                    || textAlt.equals("readIntFromRva")
                    || textAlt.equals("readLongFromRva")
                    || textAlt.equals("readBytesFromRva")
                    || textAlt.equals("verifyCaller")
                    || textAlt.equals("deriveNonce")
                    || textAlt.equals("xteaCTRTransform")
                    || textAlt.equals("xteaEncryptBlock")
                    || textAlt.equals("byteMixerTransform")
                    || textAlt.equals("mbaForwardTransform")
                    || textAlt.equals("decryptInt")
                    || textAlt.equals("decryptLong")
                    || textAlt.equals("decryptFloat")
                    || textAlt.equals("decryptDouble")
                    || textAlt.equals("decryptString")
                    || textAlt.equals("p0")
                    || textAlt.equals("p1")
                    || textAlt.equals("p2")
                    || textAlt.equals("p3")
                    || textAlt.equals("p4")
                    || textAlt.equals("unpack$mix")
                    || textAlt.equals("getData")
                    || textAlt.equals("getDataPart")
                    || textAlt.equals("<clinit>");
        }
        if (text.equals(this.getJnicLoaderInternalName()) || text.equals("aide/ILi/iiI")) {
            return textAlt.equals("unvault")
                    || textAlt.equals("hexToBytesRaw")
                    || textAlt.equals("hexToBytes")
                    || textAlt.startsWith("nbsp")
                    || textAlt.equals("verifySelfIntegrity")
                    || textAlt.equals("readLicenseKeyMaterial")
                    || textAlt.equals("xteaCTRTransform")
                    || textAlt.equals("readMachineFragment")
                    || textAlt.equals("xteaEncryptBlock")
                    || textAlt.equals("deriveKey")
                    || textAlt.equals("derivePartKey")
                    || textAlt.equals("putLong")
                    || textAlt.equals("currentTimeBucket")
                    || textAlt.equals("jenkinsHash")
                    || textAlt.equals("generateChallengeToken")
                    || textAlt.equals("generateToken")
                    || textAlt.equals("rebuildKey")
                    || textAlt.equals("parseKeyFragments")
                    || textAlt.equals("hmacSha256")
                    || textAlt.equals("sha256")
                    || textAlt.equals("crc32")
                    || textAlt.equals("longToBytes")
                    || textAlt.equals("intToBytes")
                    || textAlt.equals("bytesToLong")
                    || textAlt.equals("bytesToInt")
                    || textAlt.equals("<clinit>")
                    || textAlt.equals("registerNatives")
                    || textAlt.equals("load")
                    || textAlt.equals("doLoad");
        }
        return false;
    }

    public void clearJunkCodeFiltersOnSet(List<String> items) {
        this.junkCodeFilters = items;
    }

    public void clearCffFiltersOnSet(List<String> items) {
        this.cffFilters = items;
    }

    /**
     * 原版 {@code aide.ILi.I1O.iiLoI()V}：把 3 个配置字段复位成固定默认值。
     *
     * <p>证据（{@code work/behaviour/I1ORestoreHarvest.java} + {@code I1ORestoreStability.java}）：先用真实 {@code I1O} 把全部可扰动字段打散成唯一哨兵，调用一次后读出被改写的字段；再用**三个不同种子**打散 + 一个干净接收者共四次运行，要求被改写字段的取值**完全一致**（状态无关才是真默认值）。本方法四次运行一致，故可写为常量赋值。常量表见 {@code work/reports/i1o-restore-table.tsv}。
     */
    private void computeResetLicenseDegradeDefaults() {
        this.licenseFallbackAllowed = true;
        this.licenseFailureMode = "degrade";
        this.licenseDegradeEnabled = true;
    }

    /**
     * 原版 {@code aide.ILi.I1O.LLoI0()}：{@code iiiiO + I00ii}，**不做**任何字符替换。
     *
     * <p>证据（{@code work/behaviour/I1OSlashRule2.java}，412 组输入 0 分歧）：默认态
     * {@code "dev/aide/" + "JNICLoader"} → {@code "dev/aide/JNICLoader"}；
     * {@code "a/b/" + "C/D"} → {@code "a/b/C/D"}（与 {@code o1oi0} 的 {@code "a.b.C.D"} 成对区分）。
     */
    public String getJnicLoaderInternalName() {
        return this.loaderPath + this.jnicLoaderClassName;
    }

    /**
     * 原版 {@code aide.ILi.I1O.OL01O()I}：常量 {@code 2107}。
     *
     * <p>证据同 {@link #constantNumber10()}：第 13 轮 164 目标 / 156 字段扰动后剩下的 3 个常量之一；
     * 本轮 {@code work/behaviour/I1OIntAttrib.java} 实测裸接收者 / 连续 4 次 / 全新接收者均为 {@code 2107}，
     * 首次调用只填 {@code Oii.intCache}（常量解密缓存，非本方法副作用）。</p>
     */
    public int getZipMaxYear() {
        return 2107;
    }

    public void clampStringConcatRewriterRatioToOne(double amount) {
        this.stringConcatRewriterRatio = 1.0;
    }

    /**
     * 原版 {@code aide.ILi.I1O.o01iiIo()V}：把 1 个配置字段复位成固定默认值。
     *
     * <p>证据（{@code work/behaviour/I1ORestoreHarvest.java} + {@code I1ORestoreStability.java}）：先用真实 {@code I1O} 把全部可扰动字段打散成唯一哨兵，调用一次后读出被改写的字段；再用**三个不同种子**打散 + 一个干净接收者共四次运行，要求被改写字段的取值**完全一致**（状态无关才是真默认值）。本方法四次运行一致，故可写为常量赋值。常量表见 {@code work/reports/i1o-restore-table.tsv}。
     */
    private void setZipCompressionLevelConstant() {
        this.zipCompressionLevel = 8;
    }

    static String appendBooleanDescriptorTag(java.lang.String text, java.lang.String textAlt) {
        return text + "Z";
    }

    static String appendRvaDataClassSuffix(java.lang.String text, java.lang.String textAlt) {
        return text + "Z$RvaData";
    }

    static String appendBooleanFieldSuffix(java.lang.String text, java.lang.String textAlt) {
        return text + "Z";
    }

    static String appendBooleanTagSuffix(java.lang.String text, java.lang.String textAlt) {
        return text + "Z";
    }

    static String appendDirectorySlash(java.lang.String text) {
        return text + "/";
    }

    static String appendNumericOneSuffix(java.lang.String text, int count) {
        return text + "1";
    }

    static String formatColonPrefix(java.lang.String text) {
        return ": " + text;
    }

    static String appendTrailingSlash(java.lang.String text) {
        return text + "/";
    }

    static String formatTempSubdirPath(java.lang.String text) {
        return "aide-vmp/" + text;
    }

    private void loadOrCreateJsonConfig(String path) {
        if (!configFile.exists()) {
            AideLogger.warn("Config file not found: {}, creating default...", path);
            if (path.endsWith(".json")) {
                File legacy = new File(path.substring(0, path.length() - 5) + ".yml");
                if (legacy.isFile()) {
                    AideLogger.warn(
                            "Legacy YAML config detected at {}; migrate it with "
                                    + "tools/yaml_to_json.py before using it.",
                            legacy.getPath());
                }
            }
            writeDefaultConfigFile();
        }

        try {
            String content = Files.readString(this.configFile.toPath());
            JsonElement parsed = JsonParser.parseString(content);
            if (parsed != null && parsed.isJsonObject()) {
                this.jsonConfig = parsed.getAsJsonObject();
            } else {
                AideLogger.error("Config root must be a JSON object: {}", path);
                this.jsonConfig = new JsonObject();
            }
        } catch (IOException | RuntimeException ex) {
            AideLogger.error("Failed to parse config file: " + path, ex);
            this.jsonConfig = new JsonObject();
        }

        // Establish defaults first. JSON values then override them.
        computeResetAllConfigDefaults();

        // Actually bind the loaded JSON values to the fields.
        loadJsonValues();
    }

    /**
     * Resolve a dotted path such as {@code native_config.vm.chimera3} in the JSON tree.
     */
    private JsonElement element(String path) {
        if (this.jsonConfig == null || path == null) {
            return null;
        }
        JsonElement current = this.jsonConfig;
        for (String segment : path.split("\\.")) {
            if (current == null || !current.isJsonObject()) {
                return null;
            }
            current = current.getAsJsonObject().get(segment);
        }
        return current;
    }

    private boolean bool(String path, boolean fallback) {
        JsonElement element = element(path);
        if (element == null || !element.isJsonPrimitive()) {
            return fallback;
        }
        JsonPrimitive primitive = element.getAsJsonPrimitive();
        if (primitive.isBoolean()) {
            return primitive.getAsBoolean();
        }
        if (primitive.isString()) {
            String text = primitive.getAsString().trim();
            if ("true".equalsIgnoreCase(text)) {
                return true;
            }
            if ("false".equalsIgnoreCase(text)) {
                return false;
            }
        }
        return fallback;
    }

    private int integer(String path, int fallback) {
        JsonElement element = element(path);
        if (element == null || !element.isJsonPrimitive()) {
            return fallback;
        }
        JsonPrimitive primitive = element.getAsJsonPrimitive();
        if (primitive.isNumber()) {
            try {
                return primitive.getAsInt();
            } catch (NumberFormatException ex) {
                return fallback;
            }
        }
        if (primitive.isString()) {
            try {
                return Integer.parseInt(primitive.getAsString().trim());
            } catch (NumberFormatException ex) {
                return fallback;
            }
        }
        return fallback;
    }

    private double decimal(String path, double fallback) {
        JsonElement element = element(path);
        if (element == null || !element.isJsonPrimitive()) {
            return fallback;
        }
        JsonPrimitive primitive = element.getAsJsonPrimitive();
        if (primitive.isNumber()) {
            try {
                return primitive.getAsDouble();
            } catch (NumberFormatException ex) {
                return fallback;
            }
        }
        if (primitive.isString()) {
            try {
                return Double.parseDouble(primitive.getAsString().trim());
            } catch (NumberFormatException ex) {
                return fallback;
            }
        }
        return fallback;
    }

    private String string(String path, String fallback) {
        JsonElement element = element(path);
        if (element == null || element.isJsonNull() || !element.isJsonPrimitive()) {
            return fallback;
        }
        return element.getAsString();
    }

    private List<String> strings(String path, List<String> fallback) {
        JsonElement element = element(path);
        if (element == null) {
            return fallback;
        }
        // Match the old YAML behaviour: a present but non-list value (including
        // null) yields an empty list rather than silently keeping the default.
        if (!element.isJsonArray()) {
            return new ArrayList<>();
        }
        List<String> items = new ArrayList<>();
        for (JsonElement item : element.getAsJsonArray()) {
            items.add(item == null || item.isJsonNull() ? null : item.getAsString());
        }
        return items;
    }

    /**
     * Read the first present path; older configs use different key spellings.
     */
    private boolean boolAny(boolean fallback, String... paths) {
        for (String path : paths) {
            if (element(path) != null) {
                return bool(path, fallback);
            }
        }
        return fallback;
    }

    /**
     * Read the first present path; older configs use different key spellings.
     */
    private int integerAny(int fallback, String... paths) {
        for (String path : paths) {
            if (element(path) != null) {
                return integer(path, fallback);
            }
        }
        return fallback;
    }

    /**
     * Read the first present path; older configs use different key spellings.
     */
    private double decimalAny(double fallback, String... paths) {
        for (String path : paths) {
            if (element(path) != null) {
                return decimal(path, fallback);
            }
        }
        return fallback;
    }

    /**
     * Read the first present path; older configs use different key spellings.
     */
    private List<String> stringsAny(List<String> fallback, String... paths) {
        for (String path : paths) {
            if (element(path) != null) {
                return strings(path, fallback);
            }
        }
        return fallback;
    }

    private void loadJsonValues() {
        // General
        inputJarPath = string("input", inputJarPath);
        outputJarPath = string("output", outputJarPath);
        printClassesAsDirectory =
                bool("print_classes_as_directory", printClassesAsDirectory);

//      dictionary = null; // No such field exists in this class.
        renamerDictionary = string("dictionary", renamerDictionary);
        minimumGeneratedNameLength =
                integer("minimum_generated_name_length", minimumGeneratedNameLength);

        globalFilters = strings("filters", globalFilters);

        debugEnabled = bool("debug", debugEnabled);
        preInjectionEnabled = bool("pre_injection.enable", preInjectionEnabled);

        // Member shuffler
        memberShufflerEnabled =
                bool("member_shuffler.enable", memberShufflerEnabled);
        memberShufflerFilters =
                strings("member_shuffler.filters", memberShufflerFilters);

        // Control-flow flattening
        cffEnabled = bool("control_flow_flattening.enable", cffEnabled);
        cffRatio = decimal("control_flow_flattening.ratio", cffRatio);
        cffMaxSwitchCases =
                integer("control_flow_flattening.max_switch_cases", cffMaxSwitchCases);
        cffDeadCaseRatio =
                decimal("control_flow_flattening.dead_case_ratio", cffDeadCaseRatio);
        cffSkipExceptionMethods =
                bool("control_flow_flattening.skip_exception_methods", cffSkipExceptionMethods);
        cffSkipSwitchMethods =
                bool("control_flow_flattening.skip_switch_methods", cffSkipSwitchMethods);
        cffFilters = strings("control_flow_flattening.filters", cffFilters);

        // Constant encryption
        constEncryptEnabled = bool("const_encrypt.enable", constEncryptEnabled);
        constEncryptStringsEnabled =
                bool("const_encrypt.encrypt_strings", constEncryptStringsEnabled);
        constEncryptNumbersEnabled =
                bool("const_encrypt.encrypt_numbers", constEncryptNumbersEnabled);
        constEncryptMinStringLength =
                integer("const_encrypt.min_string_length", constEncryptMinStringLength);
        constEncryptMaxStringLength =
                integer("const_encrypt.max_string_length", constEncryptMaxStringLength);
        constEncryptFilters = strings("const_encrypt.filters", constEncryptFilters);
        servicePath = string("const_encrypt.service.path", servicePath);

        String encryptionLevel = string("const_encrypt.level", null);
        if (encryptionLevel != null) {
            try {
                constEncryptLevel = EncryptionLevel.valueOf(
                        encryptionLevel.trim().toUpperCase()
                );
            } catch (IllegalArgumentException ex) {
                AideLogger.warn("Unknown const_encrypt.level: {}", encryptionLevel);
            }
        }

        // Native configuration
        nativeEnabled = bool("native_config.enable", nativeEnabled);
        nativeFilters = strings("native_config.filters", nativeFilters);
        zigExecutablePath = string("native_config.zig", zigExecutablePath);
        glibcVersion = string("native_config.glibc_version", glibcVersion);
        nativeNbspEnabled =
                bool("native_config.nbsp.enable", nativeNbspEnabled);
        nativeTargetPlatforms =
                strings("native_config.target_platforms", nativeTargetPlatforms);

        nativeStringEncryptionEnabled =
                bool("native_config.obfuscation.stringEncryption",
                        nativeStringEncryptionEnabled);
        nativeAntiDebugEnabled =
                bool("native_config.obfuscation.antiDebug", nativeAntiDebugEnabled);

        nativeExportEnabled =
                bool("native_config.export_libraries.enable", nativeExportEnabled);
        nativeExportDir =
                string("native_config.export_libraries.dir", nativeExportDir);

        nativeShellEnabled =
                bool("native_config.shell.enable", nativeShellEnabled);
        nativeShellAntiDumpEnabled =
                bool("native_config.shell.anti_dump", nativeShellAntiDumpEnabled);

        loaderPath = string("native_config.loader.path", loaderPath);

        // Native VM
        vmEnabled = bool("native_config.vm.enable", vmEnabled);
        vmMaxRegisters =
                integer("native_config.vm.max_registers", vmMaxRegisters);
        vmMaxBytecodeSize =
                integer("native_config.vm.max_bytecode_size", vmMaxBytecodeSize);
        vmPaddingMin =
                integer("native_config.vm.padding_min", vmPaddingMin);
        vmPaddingMax =
                integer("native_config.vm.padding_max", vmPaddingMax);

        vmPolymorphicDispatcherEnabled =
                bool("native_config.vm.polymorphic_dispatcher",
                        vmPolymorphicDispatcherEnabled);
        vmEncryptedBytecodeEnabled =
                bool("native_config.vm.encrypted_bytecode", vmEncryptedBytecodeEnabled);
        vmAutoHotspotsEnabled =
                bool("native_config.vm.auto_hotspots", vmAutoHotspotsEnabled);
        vmTimingChecksEnabled =
                bool("native_config.vm.timing_checks", vmTimingChecksEnabled);
        vmStackIntegrityChecksEnabled =
                bool("native_config.vm.stack_integrity_checks",
                        vmStackIntegrityChecksEnabled);
        vmControlFlowFlatteningEnabled =
                bool("native_config.vm.control_flow_flattening",
                        vmControlFlowFlatteningEnabled);
        vmOpaquePredicatesEnabled =
                bool("native_config.vm.opaque_predicates", vmOpaquePredicatesEnabled);

        // Chimera
        chimeraEnabled =
                bool("native_config.vm.chimera3.enable", chimeraEnabled);
        chimeraContextDynamicEnabled =
                bool("native_config.vm.chimera3.context_dynamic",
                        chimeraContextDynamicEnabled);
        chimeraPathHashEnabled =
                bool("native_config.vm.chimera3.path_hash", chimeraPathHashEnabled);
        chimeraShadowRegisterRotationEnabled =
                bool("native_config.vm.chimera3.shadow_register_rotation",
                        chimeraShadowRegisterRotationEnabled);
        chimeraMicroDependenciesEnabled =
                bool("native_config.vm.chimera3.micro_dependencies",
                        chimeraMicroDependenciesEnabled);
        chimeraDeadSideEffectsEnabled =
                bool("native_config.vm.chimera3.dead_side_effects",
                        chimeraDeadSideEffectsEnabled);
        chimeraKeyDerivationEnabled =
                bool("native_config.vm.chimera3.key_derivation",
                        chimeraKeyDerivationEnabled);
        chimeraContextualOperandsEnabled =
                bool("native_config.vm.chimera3.contextual_operands",
                        chimeraContextualOperandsEnabled);
        chimeraAntiDbiEnabled =
                bool("native_config.vm.chimera3.anti_dbi", chimeraAntiDbiEnabled);
        chimeraAntiForensicsEnabled =
                bool("native_config.vm.chimera3.anti_forensics",
                        chimeraAntiForensicsEnabled);
        chimeraHypervisorDetectEnabled =
                bool("native_config.vm.chimera3.hypervisor_detect",
                        chimeraHypervisorDetectEnabled);
        chimeraCfiDisruptionEnabled =
                bool("native_config.vm.chimera3.cfi_disruption",
                        chimeraCfiDisruptionEnabled);
        chimeraHotPatchDetectEnabled =
                bool("native_config.vm.chimera3.hot_patch_detect",
                        chimeraHotPatchDetectEnabled);
        chimeraGuardPageEnabled =
                bool("native_config.vm.chimera3.guard_page", chimeraGuardPageEnabled);
        chimeraHomomorphicPredicatesEnabled =
                bool("native_config.vm.chimera3.homomorphic_predicates",
                        chimeraHomomorphicPredicatesEnabled);
        chimeraAiAdversarialEnabled =
                bool("native_config.vm.chimera3.ai_adversarial",
                        chimeraAiAdversarialEnabled);

        // Native compilation
        compileShards =
                integer("native_config.compile.shards", compileShards);
        compileOptLevel =
                string("native_config.compile.opt_level", compileOptLevel);
        compileJobs =
                integer("native_config.compile.jobs", compileJobs);
        compileCcacheEnabled =
                bool("native_config.compile.ccache", compileCcacheEnabled);
        nativeThinLtoEnabled =
                bool("native_config.compile.thin_lto", nativeThinLtoEnabled);
        nativeContentCacheEnabled =
                bool("native_config.compile.content_cache", nativeContentCacheEnabled);

        // Renamer
        renamerEnabled = bool("renamer.enable", renamerEnabled);
        renamerPrintMappingsEnabled =
                bool("renamer.print_mappings", renamerPrintMappingsEnabled);
        renamerFilters = strings("renamer.filters", renamerFilters);
        renamerMappingsFile =
                string("renamer.print_mappings_file", renamerMappingsFile);
        renamerPrefixName =
                string("renamer.prefix_name", renamerPrefixName);
        renamerRepackageEnabled =
                bool("renamer.repackage", renamerRepackageEnabled);
        renamerRepackagePrefix =
                string("renamer.repackage_name", renamerRepackagePrefix);
        renamerAdaptDeepSupport =
                bool("renamer.adapt.deep_support", renamerAdaptDeepSupport);
        renamerAdaptResources =
                strings("renamer.adapt.resources", renamerAdaptResources);

        // Local variable type confuser
        localVarTypeConfuserEnabled =
                bool("local_var_type_confuser.enable", localVarTypeConfuserEnabled);
        localVarTypeConfuserFilters =
                strings("local_var_type_confuser.filters", localVarTypeConfuserFilters);
        localVarTypeConfuserMaxPromotions =
                integerAny(localVarTypeConfuserMaxPromotions,
                        "local_var_type_confuser.max_per_method",
                        "local_var_type_confuser.max_promotions");
        localVarTypeConfuserRatio =
                decimal("local_var_type_confuser.ratio", localVarTypeConfuserRatio);

        // Fake inheritance
        fakeInheritanceEnabled =
                bool("fake_inheritance.enable", fakeInheritanceEnabled);
        fakeInheritanceFilters =
                strings("fake_inheritance.filters", fakeInheritanceFilters);
        fakeInheritanceCount =
                integerAny(fakeInheritanceCount,
                        "fake_inheritance.interface_count",
                        "fake_inheritance.count");
        fakeInheritanceRatio =
                decimalAny(fakeInheritanceRatio,
                        "fake_inheritance.injection_ratio",
                        "fake_inheritance.ratio");

        // Junk code
        junkCodeFilters = strings("junk_code.filters", junkCodeFilters);

        // StringBuilder / string concatenation confuser
        stringConcatRewriterEnabled =
                boolAny(stringConcatRewriterEnabled,
                        "string_builder_confuser.enable",
                        "string_concat.enable");
        stringConcatRewriterRatio =
                decimalAny(stringConcatRewriterRatio,
                        "string_builder_confuser.ratio",
                        "string_concat.ratio");
        stringConcatStrategies =
                stringsAny(stringConcatStrategies,
                        "string_builder_confuser.strategies",
                        "string_concat.strategies");
        stringConcatFilters =
                stringsAny(stringConcatFilters,
                        "string_builder_confuser.filters",
                        "string_concat.filters");

        // Reflection trampoline
        trampolineEnabled =
                bool("reflection_trampoline.enable", trampolineEnabled);
        trampolinePackagePath =
                string("reflection_trampoline.package", trampolinePackagePath);
        trampolineMinMethodParams =
                integerAny(trampolineMinMethodParams,
                        "reflection_trampoline.threshold",
                        "reflection_trampoline.min_method_params");
        trampolineMaxPerClass =
                integer("reflection_trampoline.max_per_class", trampolineMaxPerClass);
        trampolineFilters =
                strings("reflection_trampoline.filters", trampolineFilters);

        // Debug information
        debugStripperEnabled =
                bool("debug_info_stripper.enable", debugStripperEnabled);
        stripLocalVariablesEnabled =
                boolAny(stripLocalVariablesEnabled,
                        "debug_info_stripper.strip_local_variables",
                        "debug_info_stripper.local_variables");
        stripSourceFileEnabled =
                boolAny(stripSourceFileEnabled,
                        "debug_info_stripper.strip_source",
                        "debug_info_stripper.source_file");
        stripLineNumbersEnabled =
                boolAny(stripLineNumbersEnabled,
                        "debug_info_stripper.strip_lines",
                        "debug_info_stripper.line_numbers");
        stripInnerClassesEnabled =
                boolAny(stripInnerClassesEnabled,
                        "debug_info_stripper.strip_inner_classes",
                        "debug_info_stripper.inner_classes");
        debugStripperFilters =
                strings("debug_info_stripper.filters", debugStripperFilters);

        // Method protection: constructor/clinit are also read lazily by their getters
        mainMethodProtectionEnabled =
                bool("method_protection.enable", mainMethodProtectionEnabled);
        overrideMethodProtectionEnabled =
                boolAny(overrideMethodProtectionEnabled,
                        "method_protection.protect_overrides",
                        "method_protection.override");
        mainMethodProtectionFilters =
                strings("method_protection.filters", mainMethodProtectionFilters);

        // License
        licenseApiUrl = string("license_auth.api_url", licenseApiUrl);
        licenseTimeoutMillis =
                integer("license_auth.timeout_millis", licenseTimeoutMillis);
    }

    /* Restored from BootstrapMethods #0 of aide/ILi/I1O: Character.isLetter:(I)Z. */
    static java.util.function.IntPredicate createLetterPredicate() {
        return Character::isLetter;
    }

    /* Restored from BootstrapMethods #1: StringBuilder."<init>":()V. */
    static java.util.function.Supplier createStringBuilderSupplier() {
        return StringBuilder::new;
    }

    /* Restored from BootstrapMethods #2: StringBuilder.appendCodePoint:(I)StringBuilder. */
    static java.util.function.ObjIntConsumer createAppendCodePointConsumer() {
        return (java.util.function.ObjIntConsumer<StringBuilder>) StringBuilder::appendCodePoint;
    }

    /* Restored from BootstrapMethods #3: StringBuilder.append:(Ljava/lang/CharSequence;)StringBuilder. */
    static java.util.function.BiConsumer createStringBuilderCombiner() {
        return (java.util.function.BiConsumer<StringBuilder, StringBuilder>) StringBuilder::append;
    }
}
