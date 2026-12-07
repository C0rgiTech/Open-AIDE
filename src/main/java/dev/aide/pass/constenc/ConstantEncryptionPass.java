package dev.aide.pass.constenc;

import dev.aide.Main;
import dev.aide.ObfuscatorConfig;
import dev.aide.model.ClassEntryConsumer;
import dev.aide.model.ClassMetadataEntry;
import dev.aide.model.HierarchyClassWriter;
import dev.aide.nativegen.NativeAssetRemapper;
import dev.aide.util.AideLogger;
import dev.aide.util.AntWildcardMatcher;
import dev.aide.util.TaskRetryExecutor;
import org.objectweb.asm.ClassReader;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Map.Entry;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

public class ConstantEncryptionPass {
    private final AtomicInteger counterTertiary;
    private final List<String> entriesSecondary;
    private final AtomicInteger counterSecondary;
    private final Map<String, String> mappingsTertiary;
    private final AntWildcardMatcher filterMatcher;
    private final Main main;
    private final AtomicInteger counter;
    private final ConstantPoolBuffer constantPool;
    private final List<Long> entries;
    private final long[] seedWords;
    private final AtomicInteger counterAuxiliary;
    private final Map<String, Integer> mappings;
    private final Map<String, Boolean> mappingsSecondary;
    private final SecureRandom secureRandom = new SecureRandom();
    private final AtomicInteger counterBackup;
    private final List<long[]> entriesTertiary;
    private final AtomicInteger counterQuaternary;
    private final ObfuscatorConfig config;
    private String nameOrTagSecondary;
    private String nameOrTag;

    public ConstantEncryptionPass(Main obfuscator) {
        this.constantPool = new ConstantPoolBuffer();
        this.mappingsTertiary = new HashMap<>();
        this.mappingsSecondary = new ConcurrentHashMap<>();
        this.seedWords = new long[4];
        this.mappings = new ConcurrentHashMap<>();
        this.entriesTertiary = new ArrayList<>();
        this.entries = new ArrayList<>();
        this.entriesSecondary = new ArrayList<>();
        this.counter = new AtomicInteger(0);
        this.counterBackup = new AtomicInteger(0);
        this.counterAuxiliary = new AtomicInteger(0);
        this.counterSecondary = new AtomicInteger(0);
        this.counterQuaternary = new AtomicInteger(0);
        this.counterTertiary = new AtomicInteger(0);
        this.main = obfuscator;
        this.config = obfuscator.getConfig();
        this.filterMatcher = AntWildcardMatcher.resolveAntWildcardMatcher(this.config.data.filters, this.config.data.constEncrypt.filters, true);

        for (int idx = 0; idx < 4; idx++) {
            this.seedWords[idx] = this.secureRandom.nextLong();
        }
    }

    public static boolean parseTypeMarkerSuffix(String text) {
        if (text != null && text.contains("/T_")) {
            int count = text.lastIndexOf("/T_");
            if (count > 0 && count + 3 < text.length()) {
                String textAlt = text.substring(count + 3);
                String[] strings = textAlt.split("_");
                if (strings.length >= 2) {
                    try {
                        Integer.parseInt(strings[0]);
                        return true;
                    } catch (NumberFormatException ex) {
                        return false;
                    }
                } else {
                    return false;
                }
            } else {
                return false;
            }
        } else {
            return false;
        }
    }

    private String ensureRvaDataLoaded() {
        if (this.nameOrTag == null) {
            this.isRvaDataClass();
        }

        return this.nameOrTag;
    }

    private String ensureRvaDataLoadedAlt() {
        if (this.nameOrTagSecondary == null) {
            this.isRvaDataClass();
        }

        return this.nameOrTagSecondary;
    }

    private synchronized void isRvaDataClass() {
        if (this.nameOrTag == null) {
            if (this.config.data.preInjection.enable && this.main.getNativeAssetRemapper() != null) {
                String text = this.main.getNativeAssetRemapper().getEncryptionMasterName();
                if (text != null && !text.isEmpty()) {
                    this.nameOrTag = text;
                    this.nameOrTagSecondary = text + "$RvaData";
                    AideLogger.info("Pre-injection: Using obfuscated EncryptionService: {}", this.nameOrTag);
                    return;
                }
            }

            this.nameOrTag = this.config.config$getEncryptionMasterName();
            this.nameOrTagSecondary = this.config.getEncryptionServiceInternalName();
        }
    }

    private void computeProcessTargetItem(String textAlt) {
        if (this.main.getClasses().containsKey(textAlt)) {
            this.main.getClasses().remove(textAlt);
            AideLogger.info("Removed pre-injected EncryptionService: {}", textAlt);
        }

        String text = "aide/ILi/Oii";
        if (this.main.getClasses().containsKey(text) && !text.equals(textAlt)) {
            this.main.getClasses().remove(text);
            AideLogger.info("Removed pre-injected EncryptionService (original name): {}", text);
        }
    }

    private boolean shouldProcess(ClassMetadataEntry context) {
        String name = context.getName();
        if (this.config.data.preInjection.enable && this.main.getNativeAssetRemapper() != null) {
            if (NativeAssetRemapper.isLegacyAideClass(name)) {
                return false;
            }

            if (this.main.getNativeAssetRemapper().computeMatchesTargetPattern(name)) {
                return false;
            }
        }

        String text = this.ensureRvaDataLoaded();
        String textAlt = this.ensureRvaDataLoadedAlt();
        if (name.equals(text) || name.equals(textAlt) || name.startsWith(text + Main.runtimeMemberNames[3])) {
            return false;
        }

        if (parseTypeMarkerSuffix(name)) {
            return true;
        }

        String textNext = this.lookupOrDefault(name);
        boolean isJavasClass;
        if (textNext.startsWith("java/") || textNext.startsWith("javax/") || textNext.startsWith("sun/") || textNext.startsWith("jdk/") || textNext.startsWith("com/sun/")) {
            isJavasClass = true;
        } else {
            isJavasClass = false;
        }
        return !isJavasClass
                /*&& this.filterMatcher.isOptionEnabled(textNext)*/
                //todo why
                ;
    }

    private ClassMetadataEntry analyzeClassBytes(ClassMetadataEntry classEntry, String text, int count, AtomicBoolean atomicBoolean) {
        byte[] rawBytes = classEntry.toByteArray();
        ClassReader cr = new ClassReader(rawBytes);
        HierarchyClassWriter rawBytesAlt = new HierarchyClassWriter(3, textAlt -> {
            ClassMetadataEntry classEntryAlt = this.main.getClasses().get(textAlt);
            return classEntryAlt != null ? classEntryAlt.toByteArray() : null;
        });
        AtomicBoolean flag = new AtomicBoolean(false);
        AtomicInteger counter = new AtomicInteger(0);
        String textNext = this.ensureRvaDataLoaded();
        String textCur = this.ensureRvaDataLoadedAlt();
        ConstantEncryptClassVisitor constantEncryptClassVisitor = new ConstantEncryptClassVisitor(
                rawBytesAlt,
                589824,
                classEntry,
                flag,
                this.secureRandom,
                textNext,
                new ConstantEncryptionConfig(
                        true,
                        textNext,
                        textCur,
                        this.config.data.constEncrypt.minStringLength,
                        this.config.data.constEncrypt.maxStringLength,
                        this.config.data.constEncrypt.encryptStrings,
                        this.config.data.constEncrypt.encryptNumbers,
                        this.config.data.filters,
                        this.config.data.constEncrypt.filters,
                        this.config.data.constEncryptLevel
                ),
                this.constantPool,
                this.filterMatcher,
                text,
                count,
                this.seedWords,
                counter
        );
        cr.accept(constantEncryptClassVisitor, 8);
        if (flag.get()) {
            atomicBoolean.set(true);
            return new ClassMetadataEntry(new ClassReader(rawBytesAlt.toByteArray()), false, rawBytesAlt.toByteArray());
        } else {
            return classEntry;
        }
    }

    private String lookupOrDefault(String text) {
        return this.mappingsTertiary.getOrDefault(text, text);
    }

    private void computeProcessTargetItem() {
        String text = this.ensureRvaDataLoaded();
        if (this.config.data.preInjection.enable && this.main.getNativeAssetRemapper() != null) {
            this.computeProcessTargetItem(text);
        }

        ClassEntryConsumer classEntryConsumer = (textAlt, classEntry) -> this.main.getClasses().put(textAlt, classEntry);
        EncryptionServiceGenerator encryptionServiceGenerator = new EncryptionServiceGenerator(text,
                classEntryConsumer,
                this.entriesTertiary,
                this.entries,
                this.entriesSecondary,
                this.seedWords,
                this.constantPool.readSharedNativeStateAlt(),
                this.config.data.constEncryptLevel,
                this.config.data.entries,
                main.isAndroidMode()
        );
        encryptionServiceGenerator.emitGeneratedClass();
        RvaDataClassGenerator rvaDataClassGenerator = new RvaDataClassGenerator(text, classEntryConsumer);

        try {
            byte[] bytes = this.constantPool.readSharedNativeState();
            if (bytes != null && bytes.length > 0) {
                rvaDataClassGenerator.finishNode(bytes);
            }
        } catch (Exception ex) {
            AideLogger.error("Failed to generate RVA data class: {}", ex.getMessage());
        }
    }

    public synchronized void runConstantEncryption() {
        if (this.config.data.constEncrypt.enable) {
            this.isRvaDataClass();
            AideLogger.info("Starting constant encryption...");
            AideLogger.info("EncryptionService class: {}", this.ensureRvaDataLoaded());
            this.counterAuxiliary.set(0);
            this.counterSecondary.set(0);
            this.counterQuaternary.set(0);
            this.counterTertiary.set(0);
            this.counter.set(0);
            this.counterBackup.set(0);
            this.mappings.clear();
            this.entriesTertiary.clear();
            this.entries.clear();
            this.entriesSecondary.clear();
            if (this.main.getRenamerPass() != null) {
                Map map = this.main.getRenamerPass().getClassNameMappings();
                if (map != null && !map.isEmpty()) {
                    for (Entry entry : ((Map<?, ?>) map).entrySet()) {
                        this.mappingsTertiary.put((String) entry.getValue(), (String) entry.getKey());
                    }

                    AideLogger.info("Loaded {} class mappings for Constant Encryption", map.size());
                }
            }
            this.mappingsSecondary.clear();
            ConcurrentHashMap<String, ClassMetadataEntry> mapAlt = new ConcurrentHashMap<>();
            AtomicBoolean flag = new AtomicBoolean(false);
            HashMap<String, ClassMetadataEntry> toProcess = new HashMap();
            int skipped = 0;

            for (Entry entryAlt : this.main.getClasses().entrySet()) {
                String text = (String) entryAlt.getKey();
                ClassMetadataEntry classEntry = (ClassMetadataEntry) entryAlt.getValue();
                if (!this.shouldProcess(classEntry)) {
                    skipped++;
                } else {
                    toProcess.put(text, classEntry);
                }
            }

            AideLogger.info("Constant Encryption: {} classes to process, {} skipped", toProcess.size(), skipped);

            for (String textAlt : toProcess.keySet()) {
                int count = this.counter.getAndIncrement();
                this.mappings.put(textAlt, count);
                String textNext = this.lookupOrDefault(textAlt);
                long[] longArray = XteaPayloadCipher.sha256Digest(textNext, this.seedWords[0], this.seedWords[1], this.seedWords[2], this.seedWords[3]);
                this.entriesTertiary.add(longArray);
                this.entries.add(XteaPayloadCipher.hashPayloadWithKey(textNext, this.seedWords[0], this.seedWords[1], this.seedWords[2], this.seedWords[3], count));
                this.entriesSecondary.add(textAlt);
            }

            TaskRetryExecutor.runTaskWithRetry(
                    toProcess.entrySet(),
                    this.config.data.parallelThreads,
                    "ConstEncrypt",
                    obj -> {
                        String textCur = obj.getKey();
                        ClassMetadataEntry classEntryAlt = obj.getValue();
                        if (this.mappingsSecondary.putIfAbsent(textCur, true) == null) {
                            String textPrev = this.lookupOrDefault(textCur);
                            Integer integer = this.mappings.get(textCur);
                            if (integer == null) {
                                this.counterQuaternary.incrementAndGet();
                                AideLogger.error("Constant Encryption: classIdMap missing entry for class: {} (original: {}). Skipping.", textCur, textPrev);
                                this.mappingsSecondary.remove(textCur);
                            } else {
                                int countAlt = integer;

                                try {
                                    ClassMetadataEntry classEntryNext = this.analyzeClassBytes(classEntryAlt, textPrev, countAlt, flag);
                                    if (classEntryNext != classEntryAlt) {
                                        mapAlt.put(textCur, classEntryNext);
                                        this.counterAuxiliary.incrementAndGet();
                                    }
                                } catch (Exception ex) {
                                    this.counterQuaternary.incrementAndGet();
                                    if (ex.getMessage() != null && ex.getMessage().contains("Method too large")) {
                                        AideLogger.warn("Skipping constant encryption for class {}: <clinit> too large", textCur);
                                    } else {
                                        String textExtra = AideLogger.getThrowableDetail(ex);
                                        AideLogger.error(
                                                "Failed to encrypt constants in class: {} (original: {}, classId: {}) — Detail: {}", textCur, textPrev, countAlt, textExtra, ex
                                        );
                                    }
                                } finally {
                                    this.mappingsSecondary.remove(textCur);
                                }
                            }
                        }
                    }
            );
            this.main.getClasses().putAll(mapAlt);
            if (this.constantPool.readSharedNativeStateSecondary()) {
                try {
                    this.computeProcessTargetItem();
                } catch (Exception exAlt) {
                    String textWork = AideLogger.getThrowableDetail(exAlt);
                    AideLogger.error(
                            "Failed to generate support classes. Detail: {}. Context: serviceName={}, classKeys={}, classNames={}, poolSize={}, hasData={}",
                            textWork,
                            this.ensureRvaDataLoaded(),
                            this.entriesTertiary.size(),
                            this.entriesSecondary.size(),
                            this.constantPool.countLoadedClasses(),
                            this.constantPool.readSharedNativeStateSecondary(),
                            exAlt
                    );
                    throw new IllegalStateException("Failed to generate constant encryption support classes", exAlt);
                }
            }

            AideLogger.info("Constant encryption completed. Processed {} classes, {} failed, {} constants.", this.counterAuxiliary.get(), this.counterQuaternary.get(), this.constantPool.countLoadedClasses());
            this.mappingsSecondary.clear();
        }
    }

}
