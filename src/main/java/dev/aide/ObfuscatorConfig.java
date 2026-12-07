package dev.aide;

import com.google.gson.FieldNamingPolicy;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;
import com.google.gson.TypeAdapter;
import com.google.gson.TypeAdapterFactory;
import com.google.gson.annotations.SerializedName;
import com.google.gson.reflect.TypeToken;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonWriter;
import dev.aide.pass.constenc.EncryptionLevel;
import dev.aide.util.AideLogger;

import java.io.File;
import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.lang.reflect.Type;
import java.nio.file.Files;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Configuration for the obfuscator, loaded from a JSON document with Gson.
 *
 * <p>The JSON shape is described once by the {@link ConfigData} tree and its nested
 * section classes. Gson both reads user configuration and writes the default
 * {@code config.json}, so the example file can never drift from the fields the code
 * actually understands. Callers read values directly from {@link #data} instead of
 * going through generated getters and setters.
 */
public class ObfuscatorConfig {
    public static final int ZIP_MAX_YEAR = 2107;
    public static final int ZIP_MIN_YEAR = 1980;
    public static final int DEFAULT_MIN_NAME_LENGTH = 1;

    private static final long DEFAULT_POLYMORPHIC_SEED = 0x2EB1C8612FD61C67L;

    /**
     * Gson used for every configuration read and write.
     *
     * <p>The primitive/string adapters keep the historic tolerance for values written
     * as strings ({@code "true"}, {@code "42"}). Returning {@code null} for an
     * unreadable value leaves the field's initialized default in place.
     */
    public static final Gson GSON = new GsonBuilder()
            .setPrettyPrinting()
            .setFieldNamingPolicy(FieldNamingPolicy.LOWER_CASE_WITH_UNDERSCORES)
            .registerTypeAdapter(boolean.class, new LenientBooleanAdapter())
            .registerTypeAdapter(Boolean.class, new LenientBooleanAdapter())
            .registerTypeAdapter(int.class, new LenientIntegerAdapter())
            .registerTypeAdapter(Integer.class, new LenientIntegerAdapter())
            .registerTypeAdapter(long.class, new LenientLongAdapter())
            .registerTypeAdapter(Long.class, new LenientLongAdapter())
            .registerTypeAdapter(double.class, new LenientDoubleAdapter())
            .registerTypeAdapter(Double.class, new LenientDoubleAdapter())
            .registerTypeAdapter(String.class, new LenientStringAdapter())
            .registerTypeAdapterFactory(new StringListAdapterFactory())
            .registerTypeAdapterFactory(new SectionAdapterFactory())
            .create();

    /** The deserialized configuration tree. */
    public ConfigData data;

    public ObfuscatorConfig(String text) {
        AideLogger.info("Loading Aide Obfuscator config from: {}", text);
        this.data = new ConfigData();
        this.data.configFile = new File(text);
        this.loadOrCreateJsonConfig(text);
    }

    // ---------------------------------------------------------------------
    // Loading and writing
    // ---------------------------------------------------------------------

    private void loadOrCreateJsonConfig(String path) {
        if (!data.configFile.exists()) {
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

        String content;
        try {
            content = Files.readString(data.configFile.toPath());
        } catch (IOException ex) {
            AideLogger.error("Failed to read config file: " + path, ex);
            return;
        }

        try {
            JsonElement parsed = JsonParser.parseString(content);
            if (parsed != null && parsed.isJsonObject()) {
                data.jsonConfig = parsed.getAsJsonObject();
            } else {
                AideLogger.error("Config root must be a JSON object: {}", path);
                data.jsonConfig = new JsonObject();
            }

            ConfigData loaded = GSON.fromJson(parsed, ConfigData.class);
            if (loaded == null) {
                AideLogger.error("Config file is empty: {}", path);
                data.jsonConfig = new JsonObject();
                return;
            }
            repairNullFields(loaded);
            loaded.configFile = data.configFile;
            loaded.jsonConfig = data.jsonConfig;
            loaded.constEncryptLevel =
                    EncryptionLevel.warnUnknownLevel(loaded.constEncrypt.level, null);
            data = loaded;
        } catch (RuntimeException ex) {
            AideLogger.error("Failed to parse config file: " + path, ex);
            data.jsonConfig = new JsonObject();
        }
    }

    private void writeDefaultConfigFile() {
        try {
            Files.writeString(data.configFile.toPath(), GSON.toJson(ConfigData.defaults()));
        } catch (IOException ex) {
            AideLogger.error("Failed to save default config", ex);
        }
    }

    /**
     * Restore values that Gson overwrote with an explicit JSON {@code null}: a null object
     * section means "keep the defaults", a null list means "empty list", and a null string
     * means "keep the default string". This mirrors the historical permissive loader.
     */
    private static void repairNullFields(Object target) {
        if (target == null) {
            return;
        }
        Object fresh;
        try {
            fresh = target.getClass().getDeclaredConstructor().newInstance();
        } catch (ReflectiveOperationException ex) {
            return;
        }
        for (Field field : target.getClass().getFields()) {
            if (Modifier.isStatic(field.getModifiers()) || Modifier.isTransient(field.getModifiers())) {
                continue;
            }
            try {
                Object value = field.get(target);
                if (field.getType() == String.class) {
                    if (value == null) {
                        field.set(target, field.get(fresh));
                    }
                } else if (List.class.isAssignableFrom(field.getType())) {
                    if (value == null) {
                        field.set(target, new ArrayList<>());
                    }
                } else if (ConfigSection.class.isAssignableFrom(field.getType())) {
                    if (value == null) {
                        value = field.get(fresh);
                        field.set(target, value);
                    }
                    repairNullFields(value);
                }
            } catch (IllegalAccessException ignored) {
                // All fields in the data model are public; nothing to recover from.
            }
        }
    }

    // ---------------------------------------------------------------------
    // Typed helpers for arbitrary keys (used by the licence/anti-agent paths)
    // ---------------------------------------------------------------------

    /**
     * Resolve a dotted path such as {@code native_config.vm.chimera3} in the raw JSON tree.
     */
    private JsonElement element(String path) {
        if (data.jsonConfig == null || path == null) {
            return null;
        }
        JsonElement current = data.jsonConfig;
        for (String segment : path.split("\\.")) {
            if (current == null || !current.isJsonObject()) {
                return null;
            }
            current = current.getAsJsonObject().get(segment);
        }
        return current;
    }

    public String getStringValue(String path, String fallback) {
        JsonElement element = element(path);
        if (element == null || element.isJsonNull() || !element.isJsonPrimitive()) {
            return fallback;
        }
        return element.getAsString();
    }

    public boolean getBooleanValue(String path, boolean fallback) {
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

    // ---------------------------------------------------------------------
    // Behaviour that depends on more than one configured value
    // ---------------------------------------------------------------------

    public String getJnicLoaderBinaryName() {
        return (data.nativeConfig.loader.path + data.jnicLoaderClassName).replace('/', '.');
    }

    public String getJnicLoaderInternalName() {
        return data.nativeConfig.loader.path + data.jnicLoaderClassName;
    }

    public String config$getEncryptionMasterName() {
        return data.constEncrypt.service.path + data.encryptionServiceClassName;
    }

    public String getEncryptionServiceInternalName() {
        return data.constEncrypt.service.path + data.encryptionServiceClassName;
    }

    public boolean isConstructorProtectionEnabled() {
        return data.methodProtection.enable && data.methodProtection.constructor;
    }

    public boolean isClinitProtectionEnabled() {
        return data.methodProtection.enable && data.methodProtection.clinit;
    }

    public boolean isVmMethodIncluded(String text, String textAlt, String text2) {
        if (!data.nativeConfig.vm.enable) {
            return false;
        }
        return text.equals(text);
    }

    public boolean isAntiAgentEnabled() {
        return data.antiAgent.enable;
    }

    public boolean isAuditEnabled() {
        return data.audit.enable;
    }

    public int getMaxMethodSizeOrCount() {
        return data.controlFlowFlattening.opaqueComplexity;
    }

    public int getZipMinYear() {
        return ZIP_MIN_YEAR;
    }

    public int getZipMaxYear() {
        return ZIP_MAX_YEAR;
    }

    public int getDefaultMinNameLength() {
        return DEFAULT_MIN_NAME_LENGTH;
    }

    public String getAuditResidueFileName() {
        return "audit-residue.txt";
    }

    public List<String> createRenamerExcludeFilters() {
        return data.renamer.filters == null
                ? new ArrayList<>()
                : new ArrayList<>(data.renamer.filters);
    }

    public List<String> createMemberShufflerExcludeFilters() {
        return data.memberShuffler.filters == null
                ? new ArrayList<>()
                : new ArrayList<>(data.memberShuffler.filters);
    }

    public List<String> createRenamerWhitelistPackages() {
        return new ArrayList<>();
    }

    // ---------------------------------------------------------------------
    // Gson adapters
    // ---------------------------------------------------------------------

    private static final class LenientBooleanAdapter extends TypeAdapter<Boolean> {
        @Override
        public void write(JsonWriter out, Boolean value) throws IOException {
            if (value == null) {
                out.nullValue();
            } else {
                out.value(value);
            }
        }

        @Override
        public Boolean read(JsonReader in) throws IOException {
            JsonElement element = JsonParser.parseReader(in);
            if (element == null || !element.isJsonPrimitive()) {
                return null;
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
            return null;
        }
    }

    private static final class LenientIntegerAdapter extends TypeAdapter<Integer> {
        @Override
        public void write(JsonWriter out, Integer value) throws IOException {
            if (value == null) {
                out.nullValue();
            } else {
                out.value(value);
            }
        }

        @Override
        public Integer read(JsonReader in) throws IOException {
            JsonElement element = JsonParser.parseReader(in);
            if (element == null || !element.isJsonPrimitive()) {
                return null;
            }
            JsonPrimitive primitive = element.getAsJsonPrimitive();
            try {
                if (primitive.isNumber()) {
                    return primitive.getAsInt();
                }
                if (primitive.isString()) {
                    return Integer.parseInt(primitive.getAsString().trim());
                }
            } catch (NumberFormatException ex) {
                return null;
            }
            return null;
        }
    }

    private static final class LenientLongAdapter extends TypeAdapter<Long> {
        @Override
        public void write(JsonWriter out, Long value) throws IOException {
            if (value == null) {
                out.nullValue();
            } else {
                out.value(value);
            }
        }

        @Override
        public Long read(JsonReader in) throws IOException {
            JsonElement element = JsonParser.parseReader(in);
            if (element == null || !element.isJsonPrimitive()) {
                return null;
            }
            JsonPrimitive primitive = element.getAsJsonPrimitive();
            try {
                if (primitive.isNumber()) {
                    return primitive.getAsLong();
                }
                if (primitive.isString()) {
                    return Long.parseLong(primitive.getAsString().trim());
                }
            } catch (NumberFormatException ex) {
                return null;
            }
            return null;
        }
    }

    private static final class LenientDoubleAdapter extends TypeAdapter<Double> {
        @Override
        public void write(JsonWriter out, Double value) throws IOException {
            if (value == null) {
                out.nullValue();
            } else {
                out.value(value);
            }
        }

        @Override
        public Double read(JsonReader in) throws IOException {
            JsonElement element = JsonParser.parseReader(in);
            if (element == null || !element.isJsonPrimitive()) {
                return null;
            }
            JsonPrimitive primitive = element.getAsJsonPrimitive();
            try {
                if (primitive.isNumber()) {
                    return primitive.getAsDouble();
                }
                if (primitive.isString()) {
                    return Double.parseDouble(primitive.getAsString().trim());
                }
            } catch (NumberFormatException ex) {
                return null;
            }
            return null;
        }
    }

    private static final class LenientStringAdapter extends TypeAdapter<String> {
        @Override
        public void write(JsonWriter out, String value) throws IOException {
            if (value == null) {
                out.nullValue();
            } else {
                out.value(value);
            }
        }

        @Override
        public String read(JsonReader in) throws IOException {
            JsonElement element = JsonParser.parseReader(in);
            if (element == null || element.isJsonNull() || !element.isJsonPrimitive()) {
                return null;
            }
            return element.getAsString();
        }
    }

    /**
     * A list that is present but is not a JSON array becomes an empty list, matching the
     * previous permissive loader instead of failing the whole document.
     */
    private static final class StringListAdapterFactory implements TypeAdapterFactory {
        @Override
        @SuppressWarnings("unchecked")
        public <T> TypeAdapter<T> create(Gson gson, TypeToken<T> type) {
            if (type.getRawType() != List.class
                    || !(type.getType() instanceof java.lang.reflect.ParameterizedType)) {
                return null;
            }
            Type elementType = ((java.lang.reflect.ParameterizedType) type.getType())
                    .getActualTypeArguments()[0];
            if (elementType != String.class) {
                return null;
            }
            return (TypeAdapter<T>) new TypeAdapter<List<String>>() {
                @Override
                public void write(JsonWriter out, List<String> value) throws IOException {
                    out.beginArray();
                    if (value != null) {
                        for (String item : value) {
                            if (item == null) {
                                out.nullValue();
                            } else {
                                out.value(item);
                            }
                        }
                    }
                    out.endArray();
                }

                @Override
                public List<String> read(JsonReader in) throws IOException {
                    JsonElement element = JsonParser.parseReader(in);
                    if (element == null || !element.isJsonArray()) {
                        return new ArrayList<>();
                    }
                    List<String> items = new ArrayList<>();
                    for (JsonElement item : element.getAsJsonArray()) {
                        items.add(item == null || item.isJsonNull() ? null : item.getAsString());
                    }
                    return items;
                }
            };
        }
    }

    /**
     * A bad section value falls back to that section's initialized defaults rather than
     * aborting the whole configuration.
     */
    private static final class SectionAdapterFactory implements TypeAdapterFactory {
        @Override
        public <T> TypeAdapter<T> create(Gson gson, TypeToken<T> type) {
            Class<? super T> raw = type.getRawType();
            if (!ConfigSection.class.isAssignableFrom(raw)) {
                return null;
            }
            TypeAdapter<T> delegate = gson.getDelegateAdapter(this, type);
            return new TypeAdapter<T>() {
                @Override
                public void write(JsonWriter out, T value) throws IOException {
                    delegate.write(out, value);
                }

                @Override
                public T read(JsonReader in) throws IOException {
                    JsonElement element = JsonParser.parseReader(in);
                    try {
                        if (element == null || !element.isJsonObject()) {
                            return newSection(raw);
                        }
                        return delegate.fromJsonTree(element);
                    } catch (RuntimeException ex) {
                        AideLogger.warn(
                                "Invalid config section {}: {}",
                                raw.getSimpleName(),
                                ex.getMessage());
                        return newSection(raw);
                    }
                }
            };
        }

        @SuppressWarnings("unchecked")
        private static <T> T newSection(Class<? super T> raw) {
            try {
                return (T) raw.getDeclaredConstructor().newInstance();
            } catch (ReflectiveOperationException ex) {
                throw new IllegalStateException("Cannot instantiate config section " + raw, ex);
            }
        }
    }

    // ---------------------------------------------------------------------
    // Data model
    // ---------------------------------------------------------------------

    /** Marker used by {@link SectionAdapterFactory}; every JSON object node implements it. */
    public interface ConfigSection {
    }

    /**
     * The complete configuration document. Field initializers are the historical
     * "reset to defaults" values; {@link #defaults()} additionally applies the values
     * that the shipped {@code config.json} has always contained.
     */
    public static class ConfigData implements ConfigSection {
        public LicenseAuth licenseAuth = new LicenseAuth();
        public PreInjection preInjection = new PreInjection();
        @SerializedName("input")
        public String inputJarPath = "./input.jar";
        @SerializedName("output")
        public String outputJarPath = "./output.jar";
        public String creationDate = "0000.0.1 00:00:01";
        @SerializedName("dictionary")
        public String renamerDictionary = "liIL1oO0";
        public int minimumGeneratedNameLength = DEFAULT_MIN_NAME_LENGTH;
        public boolean printClassesAsDirectory = true;
        public List<String> filters = new ArrayList<>(List.of("+**", "-dev.aide.**"));
        @SerializedName("debug")
        public boolean debugEnabled;
        public int parallelThreads;
        public MemberShuffler memberShuffler = new MemberShuffler();
        public ControlFlowFlattening controlFlowFlattening = new ControlFlowFlattening();
        public ConstEncrypt constEncrypt = new ConstEncrypt();
        public NativeConfig nativeConfig = new NativeConfig();
        public Renamer renamer = new Renamer();
        public LocalVarTypeConfuser localVarTypeConfuser = new LocalVarTypeConfuser();
        public FakeInheritance fakeInheritance = new FakeInheritance();
        public JunkCode junkCode = new JunkCode();
        @SerializedName(value = "string_builder_confuser", alternate = "string_concat")
        public StringConcat stringConcat = new StringConcat();
        public ReflectionTrampoline reflectionTrampoline = new ReflectionTrampoline();
        public DebugInfoStripper debugInfoStripper = new DebugInfoStripper();
        public MethodProtection methodProtection = new MethodProtection();
        public Audit audit = new Audit();
        public AntiAgent antiAgent = new AntiAgent();
        public Android android = new Android();

        // Runtime state that is not part of the JSON document.
        public transient Set<String> registeredConfigSections = new HashSet<>();
        public transient File configFile;
        public transient SecureRandom configRandom = new SecureRandom();
        public transient JsonObject jsonConfig = new JsonObject();
        public transient EncryptionLevel constEncryptLevel;
        public transient String encryptionServiceClassName = "EncryptionService";
        public transient String jnicLoaderClassName = "JNICLoader";
        public transient int zipCompressionLevel = 8;
        public transient long fixedEntryTimestampMillis = -1L;
        public transient long polymorphicSeedHash = DEFAULT_POLYMORPHIC_SEED;
        public transient List<String> entries = new ArrayList<>();
        public transient boolean flag;
        public transient List<String> sensitiveMethodNames = new ArrayList<>(List.of(
                "main", "init", "start", "run", "execute", "process",
                "encrypt", "decrypt", "verify", "validate", "authenticate"));
        public transient List<String> nativeExportExtraDirs = new ArrayList<>();
        public transient boolean legacyPassEnabled;
        public transient List<String> legacyPassFilters = new ArrayList<>();
        public transient boolean nativeLtoEnabled;
        public transient boolean nativeVerboseBuildEnabled;
        public transient boolean nativeAntiDebugFlag;
        public transient boolean nativeShellAntiDumpFlag;
        public transient boolean nativeExtraFlagEnabled;
        public transient boolean nativeRuntimeGuardEnabled;
        public transient boolean nativeAntiDumpEnabled;
        public transient boolean antiRecompileForced;
        public transient boolean shuffleJarEntriesEnabled;
        public transient boolean chimeraShadowRegisterMappingEnabled;
        public transient boolean preInjectionAuditEnabled = true;
        public transient boolean stripDebugOnAideClasses = true;
        public transient boolean antiDebugThresholdEnabled = true;
        public transient boolean nativeLibrarySizeEnforced = true;
        public transient int nativeMaxLibraryBytes = 4194304;
        public transient boolean randomizeNativeResourcePrefix;
        public transient String licenseKey = "";
        public transient String licenseFailureMode = "degrade";
        public transient boolean licenseFallbackAllowed = true;
        public transient boolean licenseDegradeEnabled = true;
        public transient boolean renamerVerboseMappingsEnabled = true;
        public transient boolean renamerAdaptReflectionEnabled;
        public transient boolean renamerAdaptParametersEnabled = true;
        public transient boolean renamerPreserveMainMethods = true;
        public transient boolean renamerClassFilterEnabled;
        public transient List<String> renamerAdaptCustomTargets = new ArrayList<>();

        /** Defaults written to a fresh {@code config.json}. */
        public static ConfigData defaults() {
            ConfigData data = new ConfigData();
            data.preInjection.enable = true;
            data.memberShuffler.enable = true;
            data.controlFlowFlattening.enable = true;
            data.controlFlowFlattening.skipSwitchMethods = true;
            data.constEncrypt.enable = true;
            data.constEncrypt.level = "medium";
            data.constEncrypt.encryptArrays = true;
            data.nativeConfig.enable = true;
            data.nativeConfig.obfuscation.stringEncryption = true;
            data.nativeConfig.obfuscation.antiDebug = true;
            data.nativeConfig.shell.antiDump = true;
            data.nativeConfig.vm.enable = true;
            data.nativeConfig.vm.strictLift = true;
            data.nativeConfig.vm.perOpAntiDebug = true;
            data.nativeConfig.vm.encryptedBytecode = true;
            data.nativeConfig.vm.enhancedObfuscation = true;
            data.nativeConfig.vm.opaquePredicates = true;
            data.nativeConfig.vm.chimera3.enable = true;
            data.nativeConfig.vm.chimera3.contextDynamic = true;
            data.nativeConfig.vm.chimera3.shadowRegisterRotation = true;
            data.nativeConfig.vm.chimera3.deadSideEffects = true;
            data.nativeConfig.vm.chimera3.keyDerivation = true;
            data.nativeConfig.vm.chimera3.antiDbi = true;
            data.nativeConfig.vm.chimera3.guardPage = true;
            data.nativeConfig.vm.chimera3.aiAdversarial = true;
            data.nativeConfig.compile.ccache = true;
            data.nativeConfig.compile.contentCache = true;
            return data;
        }
    }

    public static class LicenseAuth implements ConfigSection {
        public String apiUrl = "https://www.aide.wiki/api.php";
        public int timeoutMillis = 10000;
    }

    public static class PreInjection implements ConfigSection {
        public boolean enable;
    }

    public static class MemberShuffler implements ConfigSection {
        public boolean enable = true;
        public List<String> filters = new ArrayList<>(List.of("+**", "-dev.aide.**"));
    }

    public static class ControlFlowFlattening implements ConfigSection {
        public boolean enable;
        public double ratio = 0.9D;
        public int maxSwitchCases = 80;
        public double deadCaseRatio = 0.5D;
        public int opaqueComplexity = 5;
        public boolean skipExceptionMethods = true;
        public boolean skipSwitchMethods;
        public List<String> filters = new ArrayList<>();
    }

    public static class ConstEncrypt implements ConfigSection {
        public boolean enable;
        public String level;
        public List<String> filters = new ArrayList<>(
                List.of("+**", "-dev.aide.**", "-java.**", "-javax.**"));
        public int minStringLength = 2;
        public int maxStringLength = 1000;
        public boolean encryptNumbers = true;
        public boolean encryptStrings = true;
        public boolean encryptArrays;
        public Service service = new Service();

        public static class Service implements ConfigSection {
            public String path = "dev/aide/runtime/";
        }
    }

    public static class NativeConfig implements ConfigSection {
        public boolean enable;
        public List<String> filters = new ArrayList<>(List.of("+**", "-dev.aide.**"));
        public String zig = "./zig/zig.exe";
        public String glibcVersion = "2.17";
        public Nbsp nbsp = new Nbsp();
        public List<String> targetPlatforms = new ArrayList<>(
                List.of("WINDOWS_X86_64", "LINUX_X86_64"));
        public Obfuscation obfuscation = new Obfuscation();
        public ExportLibraries exportLibraries = new ExportLibraries();
        public Shell shell = new Shell();
        public Loader loader = new Loader();
        public Vm vm = new Vm();
        public Compile compile = new Compile();

        public static class Nbsp implements ConfigSection {
            public boolean enable = true;
        }

        public static class Obfuscation implements ConfigSection {
            @SerializedName("stringEncryption")
            public boolean stringEncryption;
            @SerializedName("antiDebug")
            public boolean antiDebug = true;
        }

        public static class ExportLibraries implements ConfigSection {
            public boolean enable = true;
            public String dir = "./out/native";
        }

        public static class Shell implements ConfigSection {
            public boolean enable = true;
            @SerializedName("anti_dump")
            public boolean antiDump;
        }

        public static class Loader implements ConfigSection {
            public String path = "dev/aide/";
        }

        public static class Vm implements ConfigSection {
            public boolean enable;
            public int maxRegisters = 255;
            public int maxBytecodeSize = 131072;
            public int paddingMin = 3;
            public int paddingMax = 8;
            public boolean polymorphicDispatcher = true;
            public String polymorphicSeed = "";
            public boolean perOpAntiDebug;
            public boolean encryptedBytecode;
            public boolean autoHotspots;
            public boolean enhancedObfuscation;
            public boolean timingChecks = true;
            public boolean stackIntegrityChecks = true;
            public boolean controlFlowFlattening = true;
            public boolean opaquePredicates;
            public boolean strictLift = true;
            public Chimera3 chimera3 = new Chimera3();

            public static class Chimera3 implements ConfigSection {
                public boolean enable;
                public boolean contextDynamic;
                public boolean pathHash = true;
                public boolean shadowRegisterRotation;
                public boolean microDependencies = true;
                public boolean deadSideEffects;
                public boolean keyDerivation;
                public boolean contextualOperands = true;
                public boolean antiDbi;
                public boolean antiForensics = true;
                public boolean hypervisorDetect = true;
                public boolean cfiDisruption = true;
                public boolean hotPatchDetect = true;
                public boolean guardPage;
                public boolean homomorphicPredicates = true;
                public boolean aiAdversarial;
            }
        }

        public static class Compile implements ConfigSection {
            public int shards;
            public String optLevel = "-Os";
            public int jobs;
            public boolean ccache;
            public boolean thinLto;
            public boolean contentCache;
        }
    }

    public static class Renamer implements ConfigSection {
        public boolean enable = true;
        public boolean printMappings = true;
        public List<String> filters = new ArrayList<>(
                List.of("+**", "-dev.aide.**", "-java.**"));
        public String printMappingsFile = "mappings.txt";
        public String prefixName = "";
        public boolean repackage;
        public String repackageName = "dev/aide/***";
        public Adapt adapt = new Adapt();

        public static class Adapt implements ConfigSection {
            public boolean deepSupport;
            public List<String> resources = new ArrayList<>(
                    List.of("META-INF/MANIFEST.MF", "plugin.yml"));
        }
    }

    public static class LocalVarTypeConfuser implements ConfigSection {
        public boolean enable;
        public List<String> filters = new ArrayList<>();
        @SerializedName(value = "max_promotions", alternate = "max_per_method")
        public int maxPromotions = 3;
        public double ratio = 0.3D;
    }

    public static class FakeInheritance implements ConfigSection {
        public boolean enable;
        public List<String> filters = new ArrayList<>();
        @SerializedName(value = "count", alternate = "interface_count")
        public int count = 2;
        @SerializedName(value = "ratio", alternate = "injection_ratio")
        public double ratio = 0.25D;
    }

    public static class JunkCode implements ConfigSection {
        public List<String> filters = new ArrayList<>();
    }

    public static class StringConcat implements ConfigSection {
        public boolean enable;
        public double ratio = 0.5D;
        public List<String> strategies = new ArrayList<>(
                List.of("FAKE_APPEND", "CHAIN_SPLIT", "CONST_SPLIT"));
        public List<String> filters = new ArrayList<>();
    }

    public static class ReflectionTrampoline implements ConfigSection {
        public boolean enable;
        @SerializedName("package")
        public String packagePath = "dev/aide/trampoline";
        @SerializedName(value = "min_method_params", alternate = "threshold")
        public int minMethodParams = 2;
        public int maxPerClass = 3;
        public List<String> filters = new ArrayList<>();
    }

    public static class DebugInfoStripper implements ConfigSection {
        public boolean enable;
        @SerializedName(value = "strip_local_variables", alternate = "local_variables")
        public boolean stripLocalVariables = true;
        @SerializedName(value = "strip_source", alternate = "source_file")
        public boolean stripSourceFile = true;
        @SerializedName(value = "strip_lines", alternate = "line_numbers")
        public boolean stripLineNumbers;
        @SerializedName(value = "strip_inner_classes", alternate = "inner_classes")
        public boolean stripInnerClasses;
        public List<String> filters = new ArrayList<>();
    }

    public static class MethodProtection implements ConfigSection {
        public boolean enable;
        @SerializedName(value = "protect_overrides", alternate = "override")
        public boolean protectOverrides = true;
        public boolean constructor = true;
        public boolean clinit = true;
        public List<String> filters = new ArrayList<>();
    }

    public static class Audit implements ConfigSection {
        public boolean enable = true;
    }

    public static class AntiAgent implements ConfigSection {
        public boolean enable;
        public String errorMessage =
                "Java Agent detected. Obfuscation aborted for security reasons.";
        public boolean strict;
    }

    /**
     * Android input/output settings.
     *
     * <p>{@code .apk} and {@code .dex} inputs are converted to JVM class files with
     * dex2jar, obfuscated by the regular pipeline, and reassembled with the Android
     * SDK {@code d8} tool. {@code d8} and {@code android.jar} are discovered through
     * this section, {@code AIDE_D8}/{@code ANDROID_HOME} and the usual SDK locations.
     */
    public static class Android implements ConfigSection {
        /** Handle {@code .apk}/{@code .dex} inputs. */
        public boolean enable = true;
        /** Explicit path to {@code d8} (or {@code d8.bat}); empty means auto-detect. */
        public String d8Path = "";
        /** Explicit path to {@code android.jar}; empty means auto-detect. */
        public String androidJarPath = "";
        /** {@code d8 --min-api} value. */
        public int minApi = 21;
        /** Class names that must never be renamed (dot or slash form). */
        public List<String> preservedClasses = new ArrayList<>();
        /** Always keep the classes referenced from AndroidManifest/resources. */
        public boolean preserveManifestClasses = true;
        /** Signing settings applied to the rebuilt APK. */
        public Sign sign = new Sign();

        public static class Sign implements ConfigSection {
            public boolean enable;
            public String keystore = "";
            public String alias = "";
            /** Environment variable holding the keystore password. */
            public String storePasswordEnv = "AIDE_ANDROID_STORE_PASS";
            /** Environment variable holding the key password. */
            public String keyPasswordEnv = "AIDE_ANDROID_KEY_PASS";
        }
    }
}
