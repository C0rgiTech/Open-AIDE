package dev.aide.pass.bytecode;

import dev.aide.Main;
import dev.aide.ObfuscatorConfig;
import dev.aide.model.ClassMetadataEntry;
import dev.aide.model.JarOutputWriter;
import dev.aide.model.MethodAccessFlags;
import dev.aide.nativegen.NativeAssetRemapper;
import dev.aide.nativegen.NativeProtectionPipeline;
import dev.aide.util.AideLogger;
import dev.aide.util.AntWildcardMatcher;
import dev.aide.util.TaskRetryExecutor;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.commons.ClassRemapper;
import org.objectweb.asm.commons.Remapper;
import org.objectweb.asm.tree.*;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.*;
import java.util.Map.Entry;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentHashMap.KeySetView;

public class MemberRenamerPass {
    private static final Set<String> PRESERVED_METHODS = Set.of(
            "main", Main.runtimeMemberNames[1], Main.runtimeMemberNames[0], "toString", "equals", "hashCode", "clone", "finalize", "wait", "notify", "notifyAll", "getClass"
    );
    private static final Set<String> TEXT_EXTENSIONS = Set.of("txt", "xml", "json", "yml", "yaml", "properties", "mf", "html", "htm", "css", "js");
    private final Set<String> adaptedResourcePaths;
    private final int minGeneratedNameLength;
    private final Map<String, String[]> inheritanceRenameGroups;
    private final boolean repackageEnabled;
    private final AntWildcardMatcher filterMatcher;
    private final Set<String> targetClassNames;
    private final ObfuscatorConfig config;
    private final Map<String, String> methodMappings;
    private final Main main;
    private final String dictionaryAlphabet;
    private final Map<String, String> fieldMappings;
    private final Map<String, String> classNameMappings;
    private final SecureRandom random = new SecureRandom();
    private final Map<String, String> packageMappings;
    private final Set<String> preservedMembers;
    private final Set<String> allInputClassNames;
    private Map<String, MemberRenamerPass.ClassMappingNode> classMappings;
    private String repackagePrefix;

    public MemberRenamerPass(Main obfuscator, Set<String> keys) {
        this.classNameMappings = new HashMap<>();
        this.fieldMappings = new HashMap<>();
        this.methodMappings = new HashMap<>();
        this.packageMappings = new HashMap<>();
        this.inheritanceRenameGroups = new HashMap<>();
        this.adaptedResourcePaths = new HashSet<>();
        this.preservedMembers = ConcurrentHashMap.newKeySet();
        this.repackagePrefix = null;
        this.main = obfuscator;
        this.config = obfuscator.getConfig();
        this.dictionaryAlphabet = this.config.data.renamerDictionary;
        this.minGeneratedNameLength = this.config.data.minimumGeneratedNameLength;
        this.targetClassNames = keys;
        this.repackageEnabled = keys == null && this.config.data.renamer.repackage;
        if (keys != null) {
            this.allInputClassNames = new HashSet<>(obfuscator.classes.keySet());
            String text = this.config.data.renamer.prefixName;

            for (String textAlt : obfuscator.classes.keySet()) {
                int count = textAlt.lastIndexOf(47);
                String textNext = count == -1 ? textAlt : textAlt.substring(count + 1);
                if (!text.isEmpty() && textNext.startsWith(text)) {
                    textNext = textNext.substring(text.length());
                }

                this.adaptedResourcePaths.add(textNext);
            }

            AideLogger.info("Trampoline renamer: reserved {} existing class names to avoid collision", this.allInputClassNames.size());
        } else {
            this.allInputClassNames = null;
        }

        this.filterMatcher = AntWildcardMatcher.resolveAntWildcardMatcher(this.config.data.filters, this.config.createRenamerExcludeFilters(), true);
    }

    public MemberRenamerPass(Main obfuscator) {
        this(obfuscator, null);
    }

    public String getDictionaryAlphabet() {
        return this.dictionaryAlphabet;
    }

    private void destroyReflectionPool() {
        for (ClassMetadataEntry classEntry : this.main.classes.values()) {
            for (MethodAccessFlags methodEntry : classEntry.getMethods()) {
                MethodNode methodNode = methodEntry.getMethodNode();
                if (methodNode.instructions != null) {
                    boolean booleanFlag = false;

                    for (AbstractInsnNode insn : methodNode.instructions) {
                        if (insn instanceof MethodInsnNode methodInsn && "java/lang/Class".equals(methodInsn.owner)) {
                            String text = methodInsn.name;
                            if ("getDeclaredMethod".equals(text)
                                    || "getMethod".equals(text)
                                    || "getDeclaredField".equals(text)
                                    || "getField".equals(text)
                                    || "getDeclaredConstructor".equals(text)
                                    || "getConstructor".equals(text)) {
                                booleanFlag = true;
                                break;
                            }
                        }
                    }

                    if (booleanFlag) {
                        for (AbstractInsnNode insnAlt : methodNode.instructions) {
                            if (insnAlt instanceof LdcInsnNode ldcInsn
                                    && ldcInsn.cst instanceof String textAlt
                                    && !textAlt.isEmpty()
                                    && textAlt.length() < 100
                                    && !textAlt.contains("/")
                                    && !textAlt.contains(".")
                                    && !textAlt.contains("$")
                                    && Character.isJavaIdentifierStart(textAlt.charAt(0))) {
                                this.preservedMembers.add(textAlt);
                            }
                        }
                    }
                }
            }
        }

        if (!this.preservedMembers.isEmpty()) {
            AideLogger.info("Reflection analysis: preserving {} member names from renaming", this.preservedMembers.size());
        }
    }

    private String qualifiedName(String text, String textAlt, String text2) {
        return text + Main.runtimeMemberNames[4] + textAlt + text2;
    }

    private char randomLowercaseChar() {
        String text = this.dictionaryAlphabet
                .chars()
                .filter(count -> Character.isJavaIdentifierStart((char) count))
                .collect(StringBuilder::new, StringBuilder::appendCodePoint, StringBuilder::append)
                .toString();
        if (text.isEmpty()) {
            text = "abcdefghijklmnopqrstuvwxyz";
        }

        return text.charAt(this.random.nextInt(text.length()));
    }

    private boolean lookupClassEntry(String text, String textAlt, String text2) {
        ClassMetadataEntry classEntry = this.main.classes.get(text);
        if (classEntry == null) {
            return true;
        }

        for (MethodAccessFlags methodEntry : classEntry.getMethods()) {
            MethodNode methodNode = methodEntry.getMethodNode();
            if (methodNode.name.equals(textAlt) && methodNode.desc.equals(text2)) {
                return true;
            }
        }

        MemberRenamerPass.ClassMappingNode classMappingNode = this.classMappings.get(text);
        if (classMappingNode != null && classMappingNode.nameOrTag != null && !classMappingNode.nameOrTag.equals(Main.runtimeMemberNames[7]) && this.lookupClassEntry(classMappingNode.nameOrTag, textAlt, text2)) {
            return true;
        }

        if (classMappingNode != null) {
            for (String textNext : classMappingNode.entries) {
                if (this.lookupClassEntry(textNext, textAlt, text2)) {
                    return true;
                }
            }
        }

        return false;
    }

    private List<String> collectDistinct() {
        ArrayList items = new ArrayList();
        HashSet seen = new HashSet();
        HashSet set = new HashSet();

        for (String text : this.main.classes.keySet()) {
            if (!seen.contains(text)) {
                this.registerNameIfAbsent(text, seen, set, items);
            }
        }

        return items;
    }

    public Map<String, MemberRenamerPass.ClassMappingNode> getClassMappings() {
        return this.classMappings;
    }

    private void computeProcessTargetItem() {
        ArrayList<ClassMetadataEntry> items = new ArrayList<>();
        ArrayList<ClassMetadataEntry> list = new ArrayList<>();

        for (ClassMetadataEntry classEntry : this.main.classes.values()) {
            String entryName = classEntry.getName();
            if (entryName.contains(Main.runtimeMemberNames[3])) {
                list.add(classEntry);
            } else {
                items.add(classEntry);
            }
        }

        for (ClassMetadataEntry classEntryAlt : items) {
            String entryNameAlt = classEntryAlt.getName();
            if (this.hasPrefix(classEntryAlt)) {
                String text = this.formatOutputTextSecondary(entryNameAlt);
                this.classNameMappings.put(entryNameAlt, text);
                AideLogger.debug("Mapping outer class: {} -> {}", entryNameAlt, text);
            }
        }

        for (ClassMetadataEntry classEntryNext : list) {
            String entryNameNext = classEntryNext.getName();
            if (this.hasPrefix(classEntryNext)) {
                String textAlt = this.buildMappingSummary(entryNameNext);
                this.classNameMappings.put(entryNameNext, textAlt);
                AideLogger.debug("Mapping inner class: {} -> {}", entryNameNext, textAlt);
            }
        }

        if (this.config.data.renamer.enable) {
            for (ClassMetadataEntry classEntryCur : this.main.classes.values()) {
                if ((classEntryCur.getClassNode().access & 8192) == 0) {
                    for (FieldNode fieldNode : classEntryCur.getClassNode().fields) {
                        if (this.shouldRename(classEntryCur, fieldNode)) {
                            String entryNameCur = classEntryCur.getName() + Main.runtimeMemberNames[4] + fieldNode.name + Main.runtimeMemberNames[5] + fieldNode.desc;
                            String report = this.buildMappingReport();
                            this.methodMappings.put(entryNameCur, report);
                        }
                    }
                }
            }
        }

        List listAlt = this.collectDistinct();
        if (this.config.data.renamerAdaptReflectionEnabled) {
            for (String textNext : ((java.util.List<String>) listAlt)) {
                ClassMetadataEntry classEntryPrev = this.main.classes.get(textNext);
                if (classEntryPrev != null && this.filterMatcher.isOptionEnabled(classEntryPrev)) {
                    for (MethodAccessFlags methodEntry : classEntryPrev.getMethods()) {
                        MethodNode methodNode = methodEntry.getMethodNode();
                        if (!this.shouldPreserveName(classEntryPrev, methodNode)) {
                            String textCur = this.qualifiedName(textNext, methodNode.name, methodNode.desc);
                            String textPrev = this.formatOutputText(textNext, methodNode.name, methodNode.desc);
                            if (textPrev != null && !textPrev.equals(methodNode.name)) {
                                this.packageMappings.put(textCur, textPrev);
                                AideLogger.debug("Syncing method name for inheritance: {}.{} -> {}", textNext, methodNode.name, textPrev);
                            } else {
                                this.packageMappings.put(textCur, methodNode.name);
                            }
                        } else {
                            String textExtra = this.qualifiedName(textNext, methodNode.name, methodNode.desc);
                            String textWork = this.formatOutputText(textNext, methodNode.name, methodNode.desc);
                            String textTemp;
                            if (textWork != null) {
                                textTemp = textWork;
                            } else {
                                textTemp = this.buildMappingReport();
                            }

                            this.packageMappings.put(textExtra, textTemp);
                        }
                    }
                }
            }

            this.renameMethodRefsInClass(listAlt);
        }

        if (this.config.data.renamerAdaptParametersEnabled) {
            this.transformInstructions(listAlt);
        }
    }

    public Set<String> getTargetClassNames() {
        return this.targetClassNames;
    }

    private void lookupClassRecord(String text, Set<String> keys) {
        MemberRenamerPass.ClassMappingNode classMappingNode = this.classMappings.get(text);
        if (classMappingNode != null) {
            for (String textAlt : classMappingNode.entries) {
                if (keys.add(textAlt)) {
                    this.lookupClassRecord(textAlt, keys);
                }
            }
        }
    }

    private boolean isEligibleMethodOrInsn(ClassMetadataEntry context, MethodNode methodNode) {
        MemberRenamerPass.ClassMappingNode entryName = this.classMappings.get(context.getName());
        if (entryName == null) {
            return true;
        }

        if (entryName.nameOrTag != null && !entryName.nameOrTag.equals(Main.runtimeMemberNames[7]) && this.lookupClassEntry(entryName.nameOrTag, methodNode.name, methodNode.desc)) {
            if (!this.main.classes.containsKey(entryName.nameOrTag)) {
                return true;
            }

            String text = this.qualifiedName(entryName.nameOrTag, methodNode.name, methodNode.desc);
            if (this.packageMappings.containsKey(text)) {
                String textAlt = this.packageMappings.get(text);
                if (!textAlt.equals(methodNode.name)) {
                    String entryNameAlt = this.qualifiedName(context.getName(), methodNode.name, methodNode.desc);
                    this.packageMappings.put(entryNameAlt, textAlt);
                }
            }
        }

        for (String textNext : entryName.entries) {
            if (this.lookupClassEntry(textNext, methodNode.name, methodNode.desc)) {
                if (!this.main.classes.containsKey(textNext)) {
                    return true;
                }

                String textCur = this.qualifiedName(textNext, methodNode.name, methodNode.desc);
                if (this.packageMappings.containsKey(textCur)) {
                    String textPrev = this.packageMappings.get(textCur);
                    if (!textPrev.equals(methodNode.name)) {
                        String entryNameNext = this.qualifiedName(context.getName(), methodNode.name, methodNode.desc);
                        this.packageMappings.put(entryNameNext, textPrev);
                    }
                }
            }
        }

        return false;
    }

    private void mergeEntries() {
        ConcurrentHashMap map = new ConcurrentHashMap();
        KeySetView seen = ConcurrentHashMap.newKeySet();
        KeySetView keySetView = ConcurrentHashMap.newKeySet();
        TaskRetryExecutor.runTaskWithRetry(new ArrayList<>(this.main.classes.values()), this.config.data.parallelThreads, "Renamer", classEntry -> {
            String entryName = classEntry.getName();
            boolean flag = this.targetClassNames != null && this.targetClassNames.contains(entryName);
            boolean flagAlt = this.targetClassNames == null ? this.filterMatcher.isOptionEnabled(classEntry) : this.targetClassNames.contains(entryName);

            try {
                ClassNode classNode = classEntry.getClassNode();
                if ((this.config.data.renamerPreserveMainMethods || this.config.data.renamerAdaptParametersEnabled) && (this.targetClassNames == null || flag)) {
                    this.stripThisSyntheticParams(classNode, entryName);
                }

                ClassNode classNodeAlt = new ClassNode();
                Remapper remapper = this.createRemapper();
                ClassRemapper classRemapper = new ClassRemapper(classNodeAlt, remapper);
                classNode.accept(classRemapper);
                this.loadClassForName(classNodeAlt);
                this.remapReflectionStringTargets(classNodeAlt, entryName);
                if (this.config.data.renamer.adapt.deepSupport) {
                    this.remapAdaptedClassNameConstants(classNodeAlt);
                }

                boolean flagNext = this.hasTryCatchBlocks(classNodeAlt);
                byte[] bytes;
                if (!flagAlt) {
                    ClassWriter cw = new ClassWriter(0);
                    classNodeAlt.accept(cw);
                    bytes = cw.toByteArray();
                } else if (flagNext) {
                    ClassWriter classWriter = new ClassWriter(1) {
                        @Override
                        protected String getCommonSuperClass(String map, String text) {
                            return MemberRenamerPass.this.formatOutputText(map, text);
                        }
                    };
                    classNodeAlt.accept(classWriter);
                    bytes = classWriter.toByteArray();
                } else {
                    ClassWriter classWriterAlt = new ClassWriter(3) {
                        @Override
                        protected String getCommonSuperClass(String map, String seen) {
                            return MemberRenamerPass.this.formatOutputText(map, seen);
                        }
                    };
                    classNodeAlt.accept(classWriterAlt);
                    bytes = classWriterAlt.toByteArray();
                }

                ClassReader cr = new ClassReader(bytes);
                ClassMetadataEntry classEntryAlt = ClassMetadataEntry.createClassAnalyzer(cr, bytes);
                classEntryAlt.getClassNode().version = classEntry.getClassNode().version;
                String textAlt = this.classNameMappings.getOrDefault(entryName, entryName);
                if (this.targetClassNames != null && !seen.add(textAlt) && map.containsKey(textAlt)) {
                    ClassMetadataEntry classEntryNext = (ClassMetadataEntry) map.get(textAlt);
                    if (classEntryNext != classEntryAlt) {
                        AideLogger.error("Class name collision detected in trampoline renamer: {} already exists, skipping trampoline class {}", textAlt, entryName);
                        map.put(entryName, classEntry);
                        return;
                    }
                }

                map.put(textAlt, classEntryAlt);
                if (!entryName.equals(textAlt)) {
                    keySetView.add(entryName);
                }
            } catch (Exception ex) {
                AideLogger.error("Failed to rename class: {}", entryName, ex);
                map.put(entryName, classEntry);
            }
        });

        for (String textNext : ((java.util.Collection<String>) keySetView)) {
            this.main.classes.remove(textNext);
        }

        this.main.classes.putAll(map);
    }

    private boolean isFieldDescriptorLetter(String text) {
        return text.length() == 1 && "BCDFIJSZV".indexOf(text.charAt(0)) != -1;
    }

    private String describeEntryName(String text, String textAlt, String text2) {
        if (textAlt.isEmpty()) {
            return text;
        }

        StringBuilder out = new StringBuilder();
        int intCount = 0;

        int count;
        while ((count = text.indexOf(textAlt, intCount)) != -1) {
            char ch = count > 0 ? text.charAt(count - 1) : '\u0000';
            char len = count + textAlt.length() < text.length() ? text.charAt(count + textAlt.length()) : '\u0000';
            if (!this.isJavaIdentifierPartStrict(ch) && !this.isJavaIdentifierPartStrict(len)) {
                out.append(text, intCount, count);
                out.append(text2);
            } else {
                out.append(text, intCount, count + textAlt.length());
            }

            intCount = count + textAlt.length();
        }

        out.append(text, intCount, text.length());
        return out.toString();
    }

    private boolean registerCandidateOnce(MemberRenamerPass.ClassMappingNode classMappingNode, String text, Set<String> set) {
        if (classMappingNode != null && set.add(classMappingNode.nameOrTagSecondary)) {
            if (classMappingNode.entries != null) {
                for (String textAlt : classMappingNode.entries) {
                    if (textAlt.equals(text)) {
                        return true;
                    }

                    MemberRenamerPass.ClassMappingNode classMappingNodeAlt = this.classMappings.get(textAlt);
                    if (classMappingNodeAlt != null && this.registerCandidateOnce(classMappingNodeAlt, text, set)) {
                        return true;
                    }
                }
            }

            if (classMappingNode.nameOrTag != null && !classMappingNode.nameOrTag.equals(Main.runtimeMemberNames[7])) {
                MemberRenamerPass.ClassMappingNode classMappingNodeNext = this.classMappings.get(classMappingNode.nameOrTag);
                if (classMappingNodeNext != null && this.registerCandidateOnce(classMappingNodeNext, text, set)) {
                    return true;
                }
            }

            return false;
        } else {
            return false;
        }
    }

    private boolean shouldPreserveName(ClassMetadataEntry context, MethodNode methodNode) {
        if (this.targetClassNames != null && !this.targetClassNames.contains(context.getName())) {
            return false;
        }

        // On Android the framework calls overrides by their original name. Classes that
        // inherit from types outside the input keep all overridable instance methods.
        if (this.main.isAndroidMode()
                && (methodNode.access & (Opcodes.ACC_STATIC | Opcodes.ACC_PRIVATE)) == 0
                && this.main.hasExternalAndroidAncestor(context)) {
            return true;
        }

        if (PRESERVED_METHODS.contains(methodNode.name)) {
            return false;
        }

        if (this.preservedMembers.contains(methodNode.name)) {
            AideLogger.debug("Preserving method name {} due to reflection usage", methodNode.name);
            return false;
        }

        if (methodNode.name.startsWith(Main.runtimeMemberNames[6])) {
            return false;
        }

        if (methodNode.name.startsWith("lambda$")) {
            return false;
        }

        if (methodNode.name.startsWith("access$")) {
            return false;
        }

        if ((methodNode.access & 256) != 0) {
            return false;
        }

        if (methodNode.name.equals("main") && methodNode.desc.equals("([Ljava/lang/String;)V")) {
            return false;
        }

        if ((context.getClassNode().access & 8192) != 0) {
            return false;
        }

        if ((context.getClassNode().access & 16384) != 0) {
            String text = "L" + context.getName() + ";";
            if (methodNode.name.equals("values") && methodNode.desc.equals("()[" + text)) {
                return false;
            }

            if (methodNode.name.equals("valueOf") && methodNode.desc.equals("(Ljava/lang/String;)" + text)) {
                return false;
            }
        }

        if (this.collectClassInterfaces(context, methodNode)) {
            return false;
        } else {
            return this.hasOverrideAnnotation(context, methodNode) ? false : this.filterMatcher.isEligibleMethodOrInsn(context, methodNode);
        }
    }

    public Set<String> getAdaptedResourcePaths() {
        return this.adaptedResourcePaths;
    }

    private String formatOutputTextAlt(String text) {
        StringBuilder out = new StringBuilder();

        for (String textAlt : text.split("\r?\n")) {
            if (textAlt.startsWith(" ")) {
                out.append(this.formatOutputTextHelper(textAlt)).append("\n");
            } else {
                int intSlot = textAlt.indexOf(58);
                if (intSlot == -1) {
                    out.append(textAlt).append("\n");
                } else {
                    out.append(textAlt, 0, intSlot + 1).append(this.formatOutputTextHelper(textAlt.substring(intSlot + 1))).append("\n");
                }
            }
        }

        return out.toString();
    }

    private void loadClassForName(ClassNode classNode) {
        if (!this.classNameMappings.isEmpty()) {
            for (MethodNode methodNode : classNode.methods) {
                if (methodNode.instructions != null) {
                    AbstractInsnNode[] insn = methodNode.instructions.toArray();

                    for (int idx = 0; idx < insn.length; idx++) {
                        if (insn[idx] instanceof MethodInsnNode methodInsn
                                && "java/lang/Class".equals(methodInsn.owner)
                                && "forName".equals(methodInsn.name)
                                && methodInsn.desc.startsWith("(Ljava/lang/String;")
                                && methodInsn.desc.endsWith(")Ljava/lang/Class;")) {
                            LdcInsnNode ldcInsnNode = this.transformInstructions(insn, idx, 20);
                            if (ldcInsnNode != null) {
                                String text = (String) ldcInsnNode.cst;
                                String textAlt = this.locateEntry(text);
                                if (textAlt != null && !textAlt.equals(text)) {
                                    ldcInsnNode.cst = textAlt;
                                    AideLogger.debug("Adapted Class.forName constant in {}: {} -> {}", classNode.name, text, textAlt);
                                }
                            }
                        }
                    }
                }
            }

            this.transformInstructions(classNode);
        }
    }

    private boolean hasOverrideAnnotation(ClassMetadataEntry context, MethodNode methodNode) {
        if (methodNode.visibleAnnotations != null) {
            for (AnnotationNode annotationNode : methodNode.visibleAnnotations) {
                if (annotationNode.desc.equals("Ljava/lang/Override;")) {
                    return this.isEligibleMethodOrInsn(context, methodNode);
                }
            }
        }

        if ((methodNode.access & 8) != 0) {
            return false;
        }

        if ((methodNode.access & 2) != 0) {
            return false;
        }

        MemberRenamerPass.ClassMappingNode entryName = this.classMappings.get(context.getName());
        if (entryName == null) {
            return false;
        }

        if (entryName.nameOrTag != null && !entryName.nameOrTag.equals(Main.runtimeMemberNames[7]) && this.lookupClassEntry(entryName.nameOrTag, methodNode.name, methodNode.desc)) {
            return true;
        }

        for (String text : entryName.entries) {
            if (this.lookupClassEntry(text, methodNode.name, methodNode.desc)) {
                return true;
            }
        }

        return this.isSwingPaintMethod(context, methodNode.name, methodNode.desc);
    }

    public Set<String> getPRESERVED_METHODS() {
        return PRESERVED_METHODS;
    }

    private void remapReflectionStringTargets(ClassNode classNode, String text) {
        String textAlt = this.binaryNameToPackage(text);

        for (MethodNode methodNode : classNode.methods) {
            if (methodNode.instructions != null) {
                AbstractInsnNode[] insn = methodNode.instructions.toArray();

                for (int idx = 0; idx < insn.length; idx++) {
                    if (insn[idx] instanceof MethodInsnNode methodInsn) {
                        boolean flag = "java/lang/Class".equals(methodInsn.owner)
                                && ("getResourceAsStream".equals(methodInsn.name) || "getResource".equals(methodInsn.name))
                                && (methodInsn.desc.equals("(Ljava/lang/String;)Ljava/io/InputStream;") || methodInsn.desc.equals("(Ljava/lang/String;)Ljava/net/URL;"));
                        boolean flagAlt = "java/lang/ClassLoader".equals(methodInsn.owner)
                                && ("getResourceAsStream".equals(methodInsn.name) || "getResource".equals(methodInsn.name) || "getResources".equals(methodInsn.name))
                                && (
                                methodInsn.desc.equals("(Ljava/lang/String;)Ljava/io/InputStream;")
                                        || methodInsn.desc.equals("(Ljava/lang/String;)Ljava/net/URL;")
                                        || methodInsn.desc.equals("(Ljava/lang/String;)Ljava/util/Enumeration;")
                        );
                        if (flag || flagAlt) {
                            String textNext = null;
                            int count = -1;

                            for (int idxAlt = idx - 1; idxAlt >= Math.max(0, idx - 10); idxAlt--) {
                                AbstractInsnNode abstractInsnNode = insn[idxAlt];
                                if (abstractInsnNode instanceof LdcInsnNode) {
                                    LdcInsnNode ldcInsnNode = (LdcInsnNode) abstractInsnNode;
                                    if (!(ldcInsnNode.cst instanceof String)) continue;
                                    textNext = (String) ldcInsnNode.cst;
                                    count = idxAlt;
                                    break;
                                }

                                int intOpcode = abstractInsnNode.getOpcode();
                                if (intOpcode != 0
                                        && !(abstractInsnNode instanceof LineNumberNode)
                                        && !(abstractInsnNode instanceof FrameNode)
                                        && intOpcode != 87
                                        && intOpcode != 89
                                        && intOpcode != 95
                                        && intOpcode != 18) {
                                    break;
                                }
                            }

                            if (textNext != null) {
                                String textCur = textNext;
                                if (flag && !textNext.startsWith("/")) {
                                    if (!textAlt.isEmpty()) {
                                        textCur = "/" + textAlt + "/" + textNext;
                                    } else {
                                        textCur = "/" + textNext;
                                    }
                                }

                                textCur = this.formatOutputTextHelper(textCur);
                                if (!textCur.equals(textNext) && count >= 0) {
                                    ((LdcInsnNode) insn[count]).cst = textCur;
                                    AideLogger.debug("Adapted resource path in {}: {} -> {}", classNode.name, textNext, textCur);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private boolean hasPrefix(ClassMetadataEntry context) {
        if (this.main.isPreservedAndroidClass(context.getName())) {
            AideLogger.debug("Preserving Android manifest/resource class {}", context.getName());
            return false;
        }

        if (!this.config.data.renamerClassFilterEnabled) {
            return false;
        }

        if (this.config.data.preInjection.enable && NativeAssetRemapper.isLegacyAideClass(context.getName())) {
            return true;
        }

        if (this.targetClassNames != null) {
            return this.targetClassNames.contains(context.getName());
        }

        String name = context.getName();

        for (String text : this.config.createRenamerWhitelistPackages()) {
            String textAlt = text.replace('.', '/');
            if (name.startsWith(textAlt)) {
                return false;
            }
        }

        return this.filterMatcher.isOptionEnabled(context);
    }

    public Map<String, String> getClassNameMappings() {
        return this.classNameMappings;
    }

    private String buildMappingReport() {
        StringBuilder out = new StringBuilder();
        int intBound = Math.max(this.minGeneratedNameLength, 1);
        out.append(this.randomLowercaseChar());

        for (int idx = 1; idx < intBound; idx++) {
            out.append(this.renderTextFromInput());
        }

        String text;
        for (text = out.toString(); this.adaptedResourcePaths.contains(text); text = out.toString()) {
            out.append(this.renderTextFromInput());
        }

        this.adaptedResourcePaths.add(text);
        return text;
    }

    private void logSizeSummary(BufferedWriter bufferedWriter, JarOutputWriter jarOutputWriter) throws IOException {
        File file = new File(this.main.getConfig().data.inputJarPath);
        File fileAlt = new File(this.main.getConfig().data.outputJarPath);
        long len = file.exists() ? file.length() : 0L;
        long lenAlt = fileAlt.exists() ? fileAlt.length() : 0L;
        String text = this.formatSizeKb(len);
        String textAlt = this.formatSizeKb(lenAlt);
        double dVal = len > 0L ? (double) lenAlt / len * 100.0 : 0.0;
        long seed = lenAlt - len;
        String textNext = (seed >= 0L ? "+" : "") + this.formatSizeKb(seed);
        String textCur = String.format("%.2f%%", dVal);
        int intSize = jarOutputWriter.getMissingLibraries().size();
        int lenNext = jarOutputWriter.getWarnings().size();
        int lenCur = this.main.classes.size();
        int intBound = Math.max(0, lenNext - lenCur);
        bufferedWriter.write("═══════════════════════════════════════════════════════════════\n");
        bufferedWriter.write("                     Obfuscation Statistics\n");
        bufferedWriter.write("═══════════════════════════════════════════════════════════════\n\n");
        bufferedWriter.write(String.format("Input File:  %s\n", this.main.getConfig().data.inputJarPath));
        bufferedWriter.write(String.format("Input Size:  %s\n", text));
        bufferedWriter.write(String.format("Output File: %s\n", this.main.getConfig().data.outputJarPath));
        bufferedWriter.write(String.format("Output Size: %s\n", textAlt));
        bufferedWriter.write(String.format("Size Change: %s (%s)\n", textNext, textCur));
        bufferedWriter.write("\n");
        bufferedWriter.write(String.format("Files Before: %d entries\n", intSize));
        bufferedWriter.write(String.format("Files After:  %d entries\n", lenNext));
        bufferedWriter.write(String.format("  Classes:    %d\n", lenCur));
        bufferedWriter.write(String.format("  Resources:  %d\n", intBound));
        bufferedWriter.write("\n");
    }

    private boolean isRunnableTask(String text, String textAlt, String text2) {
        return switch (text) {
            case "java/lang/Runnable" -> textAlt.equals("run") && text2.equals(Main.runtimeMemberNames[2]);
            case "java/util/concurrent/Callable" -> textAlt.equals("call") && text2.equals("()Ljava/lang/Object;");
            case "java/util/Comparator" ->
                    textAlt.equals("compare") && text2.equals("(Ljava/lang/Object;Ljava/lang/Object;)I");
            case "java/util/function/Function" ->
                    textAlt.equals("apply") && text2.equals("(Ljava/lang/Object;)Ljava/lang/Object;");
            case "java/util/function/BiFunction" ->
                    textAlt.equals("apply") && text2.equals("(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;");
            case "java/util/function/Consumer" -> textAlt.equals("accept") && text2.equals("(Ljava/lang/Object;)V");
            case "java/util/function/BiConsumer" ->
                    textAlt.equals("accept") && text2.equals("(Ljava/lang/Object;Ljava/lang/Object;)V");
            case "java/util/function/Supplier" -> textAlt.equals("get") && text2.equals("()Ljava/lang/Object;");
            case "java/util/function/Predicate" -> textAlt.equals("test") && text2.equals("(Ljava/lang/Object;)Z");
            case "java/util/function/BiPredicate" ->
                    textAlt.equals("test") && text2.equals("(Ljava/lang/Object;Ljava/lang/Object;)Z");
            case "java/lang/Iterable" -> textAlt.equals("iterator") && text2.equals("()Ljava/util/Iterator;");
            case "java/util/Iterator" ->
                    textAlt.equals("hasNext") && text2.equals("()Z") || textAlt.equals("next") && text2.equals("()Ljava/lang/Object;");
            case "java/io/Closeable", "java/lang/AutoCloseable" ->
                    textAlt.equals("close") && text2.equals(Main.runtimeMemberNames[2]);
            case "java/lang/Thread$UncaughtExceptionHandler" ->
                    textAlt.equals("uncaughtException") && text2.equals("(Ljava/lang/Thread;Ljava/lang/Throwable;)V");
            default -> false;
        };
    }

    private boolean usedByIsSwingPaintMethod(ClassMetadataEntry context, String text) {
        MemberRenamerPass.ClassMappingNode entryName = this.classMappings.get(context.getName());
        if (entryName == null) {
            return false;
        }

        HashSet seen = new HashSet();
        String textAlt = entryName.nameOrTag;

        while (textAlt != null && !textAlt.equals(Main.runtimeMemberNames[7]) && seen.add(textAlt)) {
            if (textAlt.equals(text)) {
                return true;
            }

            MemberRenamerPass.ClassMappingNode classMappingNode = this.classMappings.get(textAlt);
            textAlt = classMappingNode != null ? classMappingNode.nameOrTag : null;
        }

        return false;
    }

    private void registerNameIfAbsent(String text, Set<String> keys, Set<String> keysAlt, List<String> items) {
        if (!keysAlt.contains(text)) {
            if (!keys.contains(text)) {
                keysAlt.add(text);
                MemberRenamerPass.ClassMappingNode classMappingNode = this.classMappings.get(text);
                if (classMappingNode != null) {
                    if (classMappingNode.nameOrTag != null && !classMappingNode.nameOrTag.equals(Main.runtimeMemberNames[7])) {
                        this.registerNameIfAbsent(classMappingNode.nameOrTag, keys, keysAlt, items);
                    }

                    for (String textAlt : classMappingNode.entries) {
                        this.registerNameIfAbsent(textAlt, keys, keysAlt, items);
                    }
                }

                keysAlt.remove(text);
                keys.add(text);
                items.add(text);
            }
        }
    }

    private boolean isMethodEligibleForRewrite(MethodNode methodNode) {
        if ((methodNode.access & 8) != 0) {
            return false;
        } else if ((methodNode.access & 2) != 0) {
            return false;
        } else {
            return methodNode.name.startsWith(Main.runtimeMemberNames[6]) ? false : !PRESERVED_METHODS.contains(methodNode.name);
        }
    }

    public void runRenamerPass() {
        AideLogger.info("Starting Renamer obfuscation...");
        AideLogger.info("Dictionary: {}", this.dictionaryAlphabet);
        AideLogger.setCurrentTask("Building class hierarchy...");
        this.classMappings = this.isInterfaceFlag();
        if (this.config.data.renamer.enable || this.config.data.renamerAdaptReflectionEnabled) {
            AideLogger.setCurrentTask("Analyzing reflection targets...");
            this.destroyReflectionPool();
        }

        AideLogger.setCurrentTask("Building name mappings...");
        this.computeProcessTargetItem();
        this.logPackageMappings();
        AideLogger.setCurrentTask("Applying renaming...");
        this.mergeEntries();
        if (this.config.data.renamer.adapt.resources != null && !this.config.data.renamer.adapt.resources.isEmpty()) {
            this.readBytes();
        }

        if (this.config.data.renamer.printMappings) {
            AideLogger.debug("Mappings will be written after all processors complete.");
        }

        AideLogger.info(
                "Renaming completed. Classes: {}, Fields: {}, Methods: {}, MethodParams: {}", this.classNameMappings.size(), this.methodMappings.size(), this.packageMappings.size(), this.inheritanceRenameGroups.size()
        );
    }

    private boolean isPrivateFlag(MethodNode methodNode) {
        if ((methodNode.access & 2) != 0) {
            return false;
        } else if ((methodNode.access & 8) != 0) {
            return false;
        } else {
            return methodNode.name.startsWith(Main.runtimeMemberNames[6]) ? false : !PRESERVED_METHODS.contains(methodNode.name);
        }
    }

    private void stripThisSyntheticParams(ClassNode classNode, String text) {
        for (MethodNode methodNode : classNode.methods) {
            String textAlt = this.qualifiedName(text, methodNode.name, methodNode.desc);
            String[] strings = this.inheritanceRenameGroups.get(textAlt);
            boolean flag = (methodNode.access & 8) != 0;
            Type[] types = Type.getArgumentTypes(methodNode.desc);
            boolean flagAlt = methodNode.tryCatchBlocks != null && !methodNode.tryCatchBlocks.isEmpty();
            if (flagAlt) {
                if (this.config.data.renamerAdaptParametersEnabled && methodNode.parameters != null && !methodNode.parameters.isEmpty()) {
                    if (strings == null && types.length > 0) {
                        strings = new String[types.length];

                        for (int idx = 0; idx < types.length; idx++) {
                            strings[idx] = this.buildMappingReport();
                        }
                    }

                    if (strings != null && strings.length == methodNode.parameters.size()) {
                        for (int idxAlt = 0; idxAlt < strings.length; idxAlt++) {
                            ParameterNode parameterNode = methodNode.parameters.get(idxAlt);
                            if (parameterNode.name != null && !parameterNode.name.startsWith("this$")) {
                                parameterNode.name = strings[idxAlt];
                            }
                        }
                    }
                }
            } else {
                if (this.config.data.renamerAdaptParametersEnabled && methodNode.parameters != null && !methodNode.parameters.isEmpty()) {
                    if (strings == null && types.length > 0) {
                        strings = new String[types.length];

                        for (int idxNext = 0; idxNext < types.length; idxNext++) {
                            strings[idxNext] = this.buildMappingReport();
                        }
                    }

                    if (strings != null && strings.length == methodNode.parameters.size()) {
                        for (int idxCur = 0; idxCur < strings.length; idxCur++) {
                            ParameterNode parameterNode = methodNode.parameters.get(idxCur);
                            if (parameterNode.name != null && !parameterNode.name.startsWith("this$")) {
                                parameterNode.name = strings[idxCur];
                            }
                        }
                    }
                }

                if (methodNode.localVariables != null && !methodNode.localVariables.isEmpty()) {
                    HashSet seen = new HashSet();
                    int count = flag ? 0 : 1;

                    for (Type type : types) {
                        seen.add(count);
                        count += type.getSize();
                    }

                    ArrayList items = new ArrayList();

                    for (LocalVariableNode localVar : methodNode.localVariables) {
                        if (localVar.index == 0 && !flag) {
                            items.add(localVar);
                        } else if (localVar.name != null && !localVar.name.startsWith("this$") && !localVar.name.equals("-")) {
                            boolean booleanSlot = seen.contains(localVar.index);
                            String textNext = null;
                            if (booleanSlot && this.config.data.renamerAdaptParametersEnabled) {
                                int intSlot = this.locateOperandIndex(localVar.index, flag, types);
                                if (intSlot >= 0 && strings != null && intSlot < strings.length) {
                                    textNext = strings[intSlot];
                                } else if (intSlot >= 0) {
                                    textNext = this.buildMappingReport();
                                }
                            } else if (!booleanSlot && this.config.data.renamerPreserveMainMethods) {
                                textNext = this.buildMappingReport();
                            }

                            if (textNext != null && !textNext.equals(localVar.name)) {
                                items.add(new LocalVariableNode(textNext, localVar.desc, localVar.signature, localVar.start, localVar.end, localVar.index));
                            } else {
                                items.add(localVar);
                            }
                        } else {
                            items.add(localVar);
                        }
                    }

                    methodNode.localVariables = items;
                }
            }
        }
    }

    private void readBytes() {
        List items = this.config.data.renamer.adapt.resources;
        if (items != null && !items.isEmpty()) {
            for (String text : new java.util.ArrayList<String>(items)) {
                byte[] bytes = this.main.getResources().get(text);
                if (bytes != null && this.normaliseToLower(text, bytes)) {
                    try {
                        String textAlt = new String(bytes, StandardCharsets.UTF_8);
                        String textNext = text.equalsIgnoreCase("META-INF/MANIFEST.MF") ? this.formatOutputTextAlt(textAlt) : this.formatOutputTextHelper(textAlt);
                        if (!textAlt.equals(textNext)) {
                            this.main.getResources().put(text, textNext.getBytes(StandardCharsets.UTF_8));
                        }
                    } catch (Exception ex) {
                        AideLogger.error("Failed to adapt resource: {}", text, ex);
                    }
                }
            }
        }
    }

    private boolean collectClassInterfaces(ClassMetadataEntry context, MethodNode methodNode) {
        ClassNode classNode = context.getClassNode();
        HashSet seen = new HashSet();
        this.scanInterfaceEntries(classNode, seen);

        for (String text : ((java.util.Collection<java.lang.String>) seen)) {
            if (this.isRunnableTask(text, methodNode.name, methodNode.desc)) {
                return true;
            }
        }

        return false;
    }

    public int getMinGeneratedNameLength() {
        return this.minGeneratedNameLength;
    }

    private boolean isSwingPaintMethod(ClassMetadataEntry context, String text, String textArg) {
        if (text.equals("paintComponent") && textArg.equals("(Ljava/awt/Graphics;)V")) {
            return this.usedByIsSwingPaintMethod(context, "javax/swing/JComponent");
        } else if (text.equals("paint") && textArg.startsWith("(Ljava/awt/Graphics;")) {
            return this.usedByIsSwingPaintMethod(context, "java/awt/Component");
        } else if (text.equals("update") && textArg.equals("(Ljava/awt/Graphics;)V")) {
            return this.usedByIsSwingPaintMethod(context, "java/awt/Component");
        } else if (text.equals("actionPerformed") && textArg.equals("(Ljava/awt/event/ActionEvent;)V")) {
            return this.matchesInterfaceFilter(context, "java/awt/event/ActionListener");
        } else if (text.equals("keyPressed") && textArg.equals("(Ljava/awt/event/KeyEvent;)V")) {
            return this.matchesInterfaceFilter(context, "java/awt/event/KeyListener");
        } else if (text.equals("keyReleased") && textArg.equals("(Ljava/awt/event/KeyEvent;)V")) {
            return this.matchesInterfaceFilter(context, "java/awt/event/KeyListener");
        } else if (text.equals("keyTyped") && textArg.equals("(Ljava/awt/event/KeyEvent;)V")) {
            return this.matchesInterfaceFilter(context, "java/awt/event/KeyListener");
        } else if (text.equals("mouseClicked") && textArg.equals("(Ljava/awt/event/MouseEvent;)V")) {
            return this.matchesInterfaceFilter(context, "java/awt/event/MouseListener");
        } else if (text.equals("mousePressed") && textArg.equals("(Ljava/awt/event/MouseEvent;)V")) {
            return this.matchesInterfaceFilter(context, "java/awt/event/MouseListener");
        } else if (text.equals("mouseReleased") && textArg.equals("(Ljava/awt/event/MouseEvent;)V")) {
            return this.matchesInterfaceFilter(context, "java/awt/event/MouseListener");
        } else if (text.equals("mouseEntered") && textArg.equals("(Ljava/awt/event/MouseEvent;)V")) {
            return this.matchesInterfaceFilter(context, "java/awt/event/MouseListener");
        } else if (text.equals("mouseExited") && textArg.equals("(Ljava/awt/event/MouseEvent;)V")) {
            return this.matchesInterfaceFilter(context, "java/awt/event/MouseListener");
        } else if (text.equals("mouseMoved") && textArg.equals("(Ljava/awt/event/MouseEvent;)V")) {
            return this.matchesInterfaceFilter(context, "java/awt/event/MouseMotionListener");
        } else if (text.equals("mouseDragged") && textArg.equals("(Ljava/awt/event/MouseEvent;)V")) {
            return this.matchesInterfaceFilter(context, "java/awt/event/MouseMotionListener");
        } else if (text.equals("componentResized") && textArg.equals("(Ljava/awt/event/ComponentEvent;)V")) {
            return this.matchesInterfaceFilter(context, "java/awt/event/ComponentListener");
        } else if (text.equals("componentMoved") && textArg.equals("(Ljava/awt/event/ComponentEvent;)V")) {
            return this.matchesInterfaceFilter(context, "java/awt/event/ComponentListener");
        } else if (text.equals("componentShown") && textArg.equals("(Ljava/awt/event/ComponentEvent;)V")) {
            return this.matchesInterfaceFilter(context, "java/awt/event/ComponentListener");
        } else if (text.equals("componentHidden") && textArg.equals("(Ljava/awt/event/ComponentEvent;)V")) {
            return this.matchesInterfaceFilter(context, "java/awt/event/ComponentListener");
        } else if (text.equals("windowClosing") && textArg.equals("(Ljava/awt/event/WindowEvent;)V")) {
            return this.matchesInterfaceFilter(context, "java/awt/event/WindowListener");
        } else if (text.equals("windowClosed") && textArg.equals("(Ljava/awt/event/WindowEvent;)V")) {
            return this.matchesInterfaceFilter(context, "java/awt/event/WindowListener");
        } else if (text.equals("windowOpened") && textArg.equals("(Ljava/awt/event/WindowEvent;)V")) {
            return this.matchesInterfaceFilter(context, "java/awt/event/WindowListener");
        } else if (text.equals("windowIconified") && textArg.equals("(Ljava/awt/event/WindowEvent;)V")) {
            return this.matchesInterfaceFilter(context, "java/awt/event/WindowListener");
        } else if (text.equals("windowDeiconified") && textArg.equals("(Ljava/awt/event/WindowEvent;)V")) {
            return this.matchesInterfaceFilter(context, "java/awt/event/WindowListener");
        } else if (text.equals("windowActivated") && textArg.equals("(Ljava/awt/event/WindowEvent;)V")) {
            return this.matchesInterfaceFilter(context, "java/awt/event/WindowListener");
        } else if (text.equals("windowDeactivated") && textArg.equals("(Ljava/awt/event/WindowEvent;)V")) {
            return this.matchesInterfaceFilter(context, "java/awt/event/WindowListener");
        } else if (text.equals("run") && textArg.equals(Main.runtimeMemberNames[2])) {
            return this.matchesInterfaceFilter(context, "java/lang/Runnable");
        } else if (text.equals("iterator") && textArg.equals("()Ljava/util/Iterator;")) {
            return this.matchesInterfaceFilter(context, "java/lang/Iterable") || this.matchesInterfaceFilter(context, "java/util/Collection");
        } else if (text.equals("hasNext") && textArg.equals("()Z")) {
            return this.matchesInterfaceFilter(context, "java/util/Iterator");
        } else {
            return text.equals("next") && textArg.equals("()Ljava/lang/Object;") ? this.matchesInterfaceFilter(context, "java/util/Iterator") : false;
        }
    }

    private boolean lookupClassEntryAlt(String text, String textAlt, String text2) {
        ClassMetadataEntry classEntry = this.main.classes.get(text);
        if (classEntry == null) {
            return false;
        }

        for (MethodAccessFlags methodEntry : classEntry.getMethods()) {
            MethodNode methodNode = methodEntry.getMethodNode();
            if (methodNode.name.equals(textAlt) && methodNode.desc.equals(text2) && this.isMethodEligibleForRewrite(methodNode)) {
                return true;
            }
        }

        return false;
    }

    public Set<String> getTextExtensions() {
        return TEXT_EXTENSIONS;
    }

    private void transformInstructions(List<String> items) {
        for (String text : items) {
            ClassMetadataEntry classEntry = this.main.classes.get(text);
            if (classEntry != null && this.filterMatcher.isOptionEnabled(classEntry)) {
                for (MethodAccessFlags methodEntry : classEntry.getMethods()) {
                    MethodNode methodNode = methodEntry.getMethodNode();
                    if (this.shouldPreserveName(classEntry, methodNode) || this.isPrivateFlag(methodNode)) {
                        Type[] types = Type.getArgumentTypes(methodNode.desc);
                        if (types.length != 0) {
                            String textAlt = this.qualifiedName(text, methodNode.name, methodNode.desc);
                            String[] strings = this.hasEntry(text, methodNode.name, methodNode.desc);
                            if (strings != null) {
                                this.inheritanceRenameGroups.put(textAlt, strings);
                            } else {
                                String[] len = new String[types.length];

                                for (int idx = 0; idx < types.length; idx++) {
                                    len[idx] = this.buildMappingReport();
                                }

                                this.inheritanceRenameGroups.put(textAlt, len);
                            }
                        }
                    }
                }
            }
        }
    }

    public void writeOutput(NativeProtectionPipeline nativeProtectionPipeline, JarOutputWriter jarOutputWriter) {
        String text = this.config.data.renamer.printMappingsFile;

        try (BufferedWriter bufferedWriter = new BufferedWriter(new OutputStreamWriter(new FileOutputStream(text), StandardCharsets.UTF_8))) {
            bufferedWriter.write("═══════════════════════════════════════════════════════════════\n");
            bufferedWriter.write("                    Aide Obfuscator Mappings\n");
            bufferedWriter.write("═══════════════════════════════════════════════════════════════\n\n");
            this.logSizeSummary(bufferedWriter, jarOutputWriter);
            this.dumpFileTree(bufferedWriter, jarOutputWriter);
            if (nativeProtectionPipeline != null && !nativeProtectionPipeline.getClassFilterSet().isEmpty()) {
                bufferedWriter.write("═══════════════════════════════════════════════════════════════\n");
                bufferedWriter.write("                       Native Mappings\n");
                bufferedWriter.write("═══════════════════════════════════════════════════════════════\n");
                bufferedWriter.write("Loader Class: " + this.main.getConfig().getJnicLoaderInternalName() + "\n");
                bufferedWriter.write("Native Methods: " + nativeProtectionPipeline.getClassFilterSet().size() + "\n");
                bufferedWriter.write("─────────────────────────────────────────────────────────────\n");
                ArrayList items = new ArrayList<>(nativeProtectionPipeline.getClassFilterSet());
                Collections.sort(items);

                for (String textAlt : ((java.util.Collection<java.lang.String>) items)) {
                    bufferedWriter.write("  " + textAlt + "\n");
                }

                bufferedWriter.write("\n");
            }

            bufferedWriter.write("═══════════════════════════════════════════════════════════════\n");
            bufferedWriter.write("                       Class Mappings\n");
            bufferedWriter.write("═══════════════════════════════════════════════════════════════\n");
            this.classNameMappings.entrySet().stream().sorted(Entry.comparingByKey()).forEach(entry -> this.writeOutput(bufferedWriter, entry.getKey(), entry.getValue()));
            bufferedWriter.write("\n");
            bufferedWriter.write("═══════════════════════════════════════════════════════════════\n");
            bufferedWriter.write("                       Field Mappings\n");
            bufferedWriter.write("═══════════════════════════════════════════════════════════════\n");
            this.methodMappings.entrySet().stream().sorted(Entry.comparingByKey()).forEach(entryAlt -> this.writeOutput(bufferedWriter, entryAlt.getKey(), entryAlt.getValue()));
            bufferedWriter.write("\n");
            bufferedWriter.write("═══════════════════════════════════════════════════════════════\n");
            bufferedWriter.write("                       Method Mappings\n");
            bufferedWriter.write("═══════════════════════════════════════════════════════════════\n");
            this.packageMappings.entrySet().stream().sorted(Entry.comparingByKey()).forEach(entryNext -> this.writeOutput(bufferedWriter, entryNext.getKey(), entryNext.getValue()));
            bufferedWriter.write("\n");
            if (!this.inheritanceRenameGroups.isEmpty()) {
                bufferedWriter.write("═══════════════════════════════════════════════════════════════\n");
                bufferedWriter.write("                    Method Parameter Mappings\n");
                bufferedWriter.write("═══════════════════════════════════════════════════════════════\n");
                this.inheritanceRenameGroups
                        .entrySet()
                        .stream()
                        .sorted(Entry.comparingByKey())
                        .forEach(entryCur -> this.writeOutput(bufferedWriter, entryCur.getKey(), String.join(", ", entryCur.getValue())));
                bufferedWriter.write("\n");
            }

            AideLogger.info("Enhanced mappings saved to: {}", text);
        } catch (IOException ioEx) {
            AideLogger.error("Failed to write mappings", ioEx);
        }
    }

    public String getRepackagePrefix() {
        return this.repackagePrefix;
    }

    private String buildMappingSummary(String text) {
        String textAlt = this.config.data.renamer.prefixName;
        int intSlot = text.indexOf(36);
        String textNext = text.substring(0, intSlot);
        String textCur = this.classNameMappings.get(textNext);
        if (textCur == null) {
            textCur = textNext;
        }

        int intCount = 0;
        byte byteCount = 100;

        String textPrev;
        do {
            String report = textAlt + this.buildMappingReport();
            if (textCur.contains(Main.runtimeMemberNames[3])) {
                textPrev = textCur + Main.runtimeMemberNames[3] + report;
            } else if (this.repackageEnabled) {
                textPrev = textCur + Main.runtimeMemberNames[3] + report;
            } else {
                int count = text.lastIndexOf(47);
                if (count == -1) {
                    textPrev = textCur + Main.runtimeMemberNames[3] + report;
                } else {
                    String textExtra = text.substring(0, count);
                    String textWork = textCur.substring(textCur.lastIndexOf(47) + 1);
                    textPrev = textExtra + "/" + textWork + Main.runtimeMemberNames[3] + report;
                }
            }

            if (++intCount >= byteCount) {
                AideLogger.warn("Could not find non-colliding inner name for {} after {} attempts, using fallback", text, Integer.valueOf(byteCount));
                break;
            }
        } while (this.allInputClassNames != null && this.allInputClassNames.contains(textPrev));

        return textPrev;
    }

    private String formatOutputText(String text) {
        StringBuilder out = new StringBuilder();
        boolean booleanEnabled = true;

        for (char ch : text.toCharArray()) {
            if (ch == '?') {
                out.append(booleanEnabled ? this.randomLowercaseChar() : this.renderTextFromInput());
                booleanEnabled = false;
            } else {
                out.append(ch);
                booleanEnabled = ch == '/' || ch == '.';
            }
        }

        return out.toString();
    }

    private void dumpFileTree(BufferedWriter bufferedWriter, JarOutputWriter jarOutputWriter) throws IOException {
        bufferedWriter.write("═══════════════════════════════════════════════════════════════\n");
        bufferedWriter.write("                      File Tree (Before)\n");
        bufferedWriter.write("═══════════════════════════════════════════════════════════════\n");
        bufferedWriter.write("Input: " + this.main.getConfig().data.inputJarPath + "\n");
        bufferedWriter.write("─────────────────────────────────────────────────────────────\n");
        bufferedWriter.write(JarOutputWriter.normalizeTextOrCheckBlank(jarOutputWriter.getMissingLibraries()));
        bufferedWriter.write("\n\n");
        bufferedWriter.write("═══════════════════════════════════════════════════════════════\n");
        bufferedWriter.write("                      File Tree (After)\n");
        bufferedWriter.write("═══════════════════════════════════════════════════════════════\n");
        bufferedWriter.write("Output: " + this.main.getConfig().data.outputJarPath + "\n");
        bufferedWriter.write("─────────────────────────────────────────────────────────────\n");
        bufferedWriter.write(JarOutputWriter.normalizeTextOrCheckBlank(jarOutputWriter.getWarnings()));
        bufferedWriter.write("\n\n");
    }

    private String locateEntry(String text) {
        String textAlt = text.replace('.', '/');
        String textNext = this.classNameMappings.get(textAlt);
        if (textNext == null) {
            return null;
        } else {
            return text.indexOf(46) >= 0 ? textNext.replace('/', '.') : textNext;
        }
    }

    private void transformInstructions(ClassNode classNode) {
        for (MethodNode methodNode : classNode.methods) {
            if (methodNode.instructions != null) {
                for (AbstractInsnNode insn : methodNode.instructions) {
                    if (insn instanceof LdcInsnNode ldcInsn && ldcInsn.cst instanceof String text) {
                        String textAlt = this.locateEntry(text);
                        if (textAlt != null && !textAlt.equals(text)) {
                            ldcInsn.cst = textAlt;
                            AideLogger.debug("Adapted exact class-name constant in {}: {} -> {}", classNode.name, text, textAlt);
                        }
                    }
                }
            }
        }
    }

    private void registerClassNameOnce(String text, String textAlt, String text2, Set<String> keys, Set<String> keysAlt) {
        if (text != null && keysAlt.add(text)) {
            if (this.lookupClassEntryAlt(text, textAlt, text2)) {
                keys.add(text);
            }

            MemberRenamerPass.ClassMappingNode classMappingNode = this.classMappings.get(text);
            if (classMappingNode != null) {
                if (classMappingNode.nameOrTag != null && !classMappingNode.nameOrTag.equals(Main.runtimeMemberNames[7])) {
                    this.registerClassNameOnce(classMappingNode.nameOrTag, textAlt, text2, keys, keysAlt);
                }

                for (String textNext : classMappingNode.entries) {
                    this.registerClassNameOnce(textNext, textAlt, text2, keys, keysAlt);
                }
            }
        }
    }

    private void remapAdaptedClassNameConstants(ClassNode classNode) {
        if (!this.classNameMappings.isEmpty()) {
            for (MethodNode methodNode : classNode.methods) {
                if (methodNode.instructions != null) {
                    for (AbstractInsnNode insn : methodNode.instructions) {
                        if (insn instanceof LdcInsnNode ldcInsn && ldcInsn.cst instanceof String text && !this.preservedMembers.contains(text)) {
                            String textAlt = this.formatOutputTextHelper(text);
                            if (!textAlt.equals(text)) {
                                ldcInsn.cst = textAlt;
                                AideLogger.debug("Adapted string constant in {}: {} -> {}", classNode.name, text, textAlt);
                            }
                        }
                    }
                }
            }
        }
    }

    private boolean hasTryCatchBlocks(ClassNode classNode) {
        for (MethodNode methodNode : classNode.methods) {
            if (methodNode.tryCatchBlocks != null && !methodNode.tryCatchBlocks.isEmpty()) {
                HashMap map = new HashMap();

                for (TryCatchBlockNode tryCatch : methodNode.tryCatchBlocks) {
                    if (tryCatch.handler != null) {
                        map.merge(tryCatch.handler, Integer.valueOf(1), (a, b) -> Integer.valueOf(((Integer) a) + ((Integer) b)));
                    }
                }

                for (java.lang.Integer integer : ((java.util.Map<String, Integer>) map).values()) {
                    if (integer > 1) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    private String[] hasEntry(String text, String textAlt, String text2) {
        MemberRenamerPass.ClassMappingNode classMappingNode = this.classMappings.get(text);
        if (classMappingNode == null) {
            return null;
        }

        if (classMappingNode.nameOrTag != null && !classMappingNode.nameOrTag.equals(Main.runtimeMemberNames[7])) {
            String textNext = this.qualifiedName(classMappingNode.nameOrTag, textAlt, text2);
            if (this.inheritanceRenameGroups.containsKey(textNext)) {
                return this.inheritanceRenameGroups.get(textNext);
            }

            String[] strings = this.hasEntry(classMappingNode.nameOrTag, textAlt, text2);
            if (strings != null) {
                return strings;
            }
        }

        for (String textCur : classMappingNode.entries) {
            String textPrev = this.qualifiedName(textCur, textAlt, text2);
            if (this.inheritanceRenameGroups.containsKey(textPrev)) {
                return this.inheritanceRenameGroups.get(textPrev);
            }

            String[] stringsAlt = this.hasEntry(textCur, textAlt, text2);
            if (stringsAlt != null) {
                return stringsAlt;
            }
        }

        return null;
    }

    private String formatOutputText(String text, String textAlt) {
        if (!text.startsWith("[") && !textAlt.startsWith("[")) {
            if (!this.isFieldDescriptorLetter(text) && !this.isFieldDescriptorLetter(textAlt)) {
                if (text.equals(textAlt)) {
                    return text;
                }

                Set seen = this.collectClassNameChain(text);
                Set set = this.collectClassNameChain(textAlt);

                for (String textNext : ((java.util.Collection<java.lang.String>) seen)) {
                    if (set.contains(textNext)) {
                        return textNext;
                    }
                }

                return Main.runtimeMemberNames[7];
            } else {
                return Main.runtimeMemberNames[7];
            }
        } else if (text.startsWith("[") && textAlt.startsWith("[")) {
            String textCur = text.substring(1);
            String textPrev = textAlt.substring(1);
            String textExtra = this.formatOutputText(textCur, textPrev);
            return "[" + textExtra;
        } else {
            return Main.runtimeMemberNames[7];
        }
    }

    private char renderTextFromInput() {
        String text = this.dictionaryAlphabet
                .chars()
                .filter(count -> Character.isJavaIdentifierPart((char) count))
                .collect(StringBuilder::new, StringBuilder::appendCodePoint, StringBuilder::append)
                .toString();
        if (text.isEmpty()) {
            text = "abcdefghijklmnopqrstuvwxyz0123456789";
        }

        return text.charAt(this.random.nextInt(text.length()));
    }

    private void scanInterfaceEntries(ClassNode classNode, Set<String> keys) {
        if (classNode.interfaces != null) {
            for (String text : classNode.interfaces) {
                if (keys.add(text)) {
                    this.lookupClassRecord(text, keys);
                }
            }
        }

        if (classNode.superName != null && !classNode.superName.equals(Main.runtimeMemberNames[7])) {
            MemberRenamerPass.ClassMappingNode classMappingNode = this.classMappings.get(classNode.superName);
            if (classMappingNode != null) {
                ClassMetadataEntry classEntry = this.main.classes.get(classNode.superName);
                if (classEntry != null) {
                    this.scanInterfaceEntries(classEntry.getClassNode(), keys);
                }
            }
        }
    }

    private Set<String> collectClassNameChain(String text) {
        LinkedHashSet set = new LinkedHashSet();
        set.add(text);
        MemberRenamerPass.ClassMappingNode classMappingNode = this.classMappings.get(text);
        if (classMappingNode != null) {
            if (classMappingNode.nameOrTag != null) {
                set.addAll(this.collectClassNameChain(classMappingNode.nameOrTag));
            }

            for (String textAlt : classMappingNode.entries) {
                set.addAll(this.collectClassNameChain(textAlt));
            }
        } else if (!text.equals(Main.runtimeMemberNames[7])) {
            set.add(Main.runtimeMemberNames[7]);
        }

        return set;
    }

    private char getDummyMarkerChar() {
        return this.renderTextFromInput();
    }

    private String formatSizeKb(long value) {
        if (value < 0L) {
            value = 0L;
        }

        if (value < 1024L) {
            return value + " B";
        } else if (value < 1048576L) {
            return String.format("%.2f KB", value / 1024.0);
        } else {
            return value < 1073741824L ? String.format("%.2f MB", value / 1048576.0) : String.format("%.2f GB", value / 1.0737418E9F);
        }
    }

    private String formatOutputTextSecondary(String text) {
        String textAlt = this.config.data.renamer.prefixName;
        if (text.contains(Main.runtimeMemberNames[3])) {
            return this.buildMappingSummary(text);
        }

        int intCount = 0;
        byte byteCount = 100;

        String textNext;
        do {
            if (this.repackageEnabled) {
                if (this.repackagePrefix == null) {
                    String textCur = this.config.data.renamer.repackageName;
                    if (textCur.contains("?")) {
                        textCur = this.formatOutputText(textCur);
                    }

                    this.repackagePrefix = textCur.replace('.', '/');
                }

                textNext = this.repackagePrefix + "/" + textAlt + this.buildMappingReport();
            } else {
                int count = text.lastIndexOf(47);
                if (count == -1) {
                    textNext = textAlt + this.buildMappingReport();
                } else {
                    String textPrev = text.substring(0, count);
                    textNext = textPrev + "/" + textAlt + this.buildMappingReport();
                }
            }

            if (++intCount >= byteCount) {
                AideLogger.warn("Could not find non-colliding name for {} after {} attempts, using fallback", text, Integer.valueOf(byteCount));
                break;
            }
        } while (this.allInputClassNames != null && this.allInputClassNames.contains(textNext));

        return textNext;
    }

    public ObfuscatorConfig getConfig() {
        return this.config;
    }

    public AntWildcardMatcher getFilterMatcher() {
        return this.filterMatcher;
    }

    private boolean matchesInterfaceFilter(ClassMetadataEntry context, String text) {
        MemberRenamerPass.ClassMappingNode entryName = this.classMappings.get(context.getName());
        return entryName == null ? false : this.registerCandidateOnce(entryName, text, new HashSet<>());
    }

    private void writeOutput(BufferedWriter bufferedWriter, String text, String textAlt) {
        try {
            bufferedWriter.write(text + " -> " + textAlt + "\n");
        } catch (IOException ioEx) {
            AideLogger.error("Failed to write entry", ioEx);
        }
    }

    public Set<String> getAllInputClassNames() {
        return this.allInputClassNames;
    }

    private void renameMethodRefsInClass(List<String> items) {
        for (String text : items) {
            LinkedHashSet set = new LinkedHashSet();
            this.registerNameAndLookup(text, set, new HashSet<>());

            for (String textAlt : ((java.util.Collection<java.lang.String>) set)) {
                int intSlot = textAlt.indexOf(10);
                if (intSlot > 0) {
                    String textNext = textAlt.substring(0, intSlot);
                    String textCur = textAlt.substring(intSlot + 1);
                    LinkedHashSet setAlt = new LinkedHashSet();
                    this.registerClassNameOnce(text, textNext, textCur, setAlt, new HashSet<>());
                    if (setAlt.size() >= 2) {
                        String textPrev = null;

                        for (String textExtra : ((java.util.Collection<java.lang.String>) setAlt)) {
                            String textWork = this.packageMappings.get(this.qualifiedName(textExtra, textNext, textCur));
                            if (textWork != null && !textWork.equals(textNext)) {
                                textPrev = textWork;
                                break;
                            }
                        }

                        if (textPrev != null) {
                            for (String textTemp : ((java.util.Collection<java.lang.String>) setAlt)) {
                                String textSub = this.qualifiedName(textTemp, textNext, textCur);
                                if (this.packageMappings.containsKey(textSub)) {
                                    this.packageMappings.put(textSub, textPrev);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private Map<String, MemberRenamerPass.ClassMappingNode> isInterfaceFlag() {
        HashMap map = new HashMap();

        for (ClassMetadataEntry classEntry : this.main.classes.values()) {
            ClassNode classNode = classEntry.getClassNode();
            MemberRenamerPass.ClassMappingNode classMappingNode = new MemberRenamerPass.ClassMappingNode();
            classMappingNode.nameOrTagSecondary = classNode.name;
            classMappingNode.nameOrTag = classNode.superName;
            classMappingNode.entries = new ArrayList<>(classNode.interfaces);
            classMappingNode.flag = (classNode.access & 512) != 0;
            map.put(classNode.name, classMappingNode);
        }

        return map;
    }

    public Set<String> getPreservedMembers() {
        return this.preservedMembers;
    }

    private int locateOperandIndex(int count, boolean flag, Type[] types) {
        int countAlt = flag ? 0 : 1;

        for (int idx = 0; idx < types.length; idx++) {
            if (countAlt == count) {
                return idx;
            }

            countAlt += types[idx].getSize();
        }

        return -1;
    }

    public Main getMain() {
        return this.main;
    }

    public Map<String, String> getFieldMappings() {
        return this.fieldMappings;
    }

    public Map<String, String[]> getInheritanceRenameGroups() {
        return this.inheritanceRenameGroups;
    }

    private String binaryNameToPackage(String text) {
        int count = text.lastIndexOf(47);
        return count == -1 ? "" : text.substring(0, count);
    }

    private boolean normaliseToLower(String text, byte[] data) {
        String textAlt = text.toLowerCase();

        for (String textNext : TEXT_EXTENSIONS) {
            if (textAlt.endsWith(Main.runtimeMemberNames[4] + textNext)) {
                return true;
            }
        }

        if (textAlt.contains("meta-inf")) {
            return true;
        }

        for (byte bVal : data) {
            if (bVal == 0) {
                return false;
            }
        }

        return true;
    }

    private boolean isJavaIdentifierPartStrict(char ch) {
        if (ch == 0) {
            return false;
        } else {
            return ch != '/' && ch != '.' && ch != '$' ? Character.isJavaIdentifierPart(ch) : false;
        }
    }

    public boolean isRepackageEnabled() {
        return this.repackageEnabled;
    }

    public Map<String, String> getMethodMappings() {
        return this.methodMappings;
    }

    private LdcInsnNode transformInstructions(AbstractInsnNode[] insn, int opcode, int opcodeAlt) {
        int intCount = 0;

        for (int idx = opcode - 1; idx >= 0 && intCount < opcodeAlt; idx--) {
            AbstractInsnNode abstractInsnNode = insn[idx];
            if (!(abstractInsnNode instanceof LabelNode) && !(abstractInsnNode instanceof LineNumberNode) && !(abstractInsnNode instanceof FrameNode)) {
                if (abstractInsnNode instanceof LdcInsnNode ldcInsn && ldcInsn.cst instanceof String) {
                    return ldcInsn;
                }

                if (abstractInsnNode.getOpcode() >= 0) {
                    intCount++;
                }
            }
        }

        return null;
    }

    public SecureRandom getRandom() {
        return this.random;
    }

    public Map<String, String> getPackageMappings() {
        return this.packageMappings;
    }

    private void registerNameAndLookup(String text, Set<String> keys, Set<String> keysAlt) {
        if (text != null && keysAlt.add(text)) {
            ClassMetadataEntry classEntry = this.main.classes.get(text);
            if (classEntry != null) {
                for (MethodAccessFlags methodEntry : classEntry.getMethods()) {
                    MethodNode methodNode = methodEntry.getMethodNode();
                    if (this.isMethodEligibleForRewrite(methodNode)) {
                        keys.add(methodNode.name + "\n" + methodNode.desc);
                    }
                }
            }

            MemberRenamerPass.ClassMappingNode classMappingNode = this.classMappings.get(text);
            if (classMappingNode != null) {
                if (classMappingNode.nameOrTag != null && !classMappingNode.nameOrTag.equals(Main.runtimeMemberNames[7])) {
                    this.registerNameAndLookup(classMappingNode.nameOrTag, keys, keysAlt);
                }

                for (String textAlt : classMappingNode.entries) {
                    this.registerNameAndLookup(textAlt, keys, keysAlt);
                }
            }
        }
    }

    /**
     * Fields the Android framework looks up by their literal name
     * ({@code Parcelable.Creator} uses {@code CREATOR}).
     */
    private static boolean isAndroidReflectionField(String name) {
        return "CREATOR".equals(name) || "CREATOR_PROVIDER".equals(name) || "serialVersionUID".equals(name);
    }

    private boolean shouldRename(ClassMetadataEntry context, FieldNode fieldNode) {
        AideLogger.debug("ClassWrapper: " + context.getName() + ", fieldNode " + fieldNode.name + ":" + fieldNode.desc);
        if (this.main.isAndroidMode() && isAndroidReflectionField(fieldNode.name)) {
            return false;
        }
        if (fieldNode.name.equals("$assertionsDisabled")) {
            AideLogger.debug("FieldNode is $assertionsDisabled, it should not be renamed!");
            return false;
        }
        if (this.targetClassNames != null && !this.targetClassNames.contains(context.getName())) {
            return false;
        } else if ((fieldNode.access & 16) != 0 && (fieldNode.access & 8) != 0 && fieldNode.name.equals(fieldNode.name.toUpperCase())) {
            return false;
        } else if ((context.getClassNode().access & 16384) != 0 && fieldNode.name.equals("$VALUES")) {
            return false;
        } else if (this.preservedMembers.contains(fieldNode.name)) {
            AideLogger.debug("Preserving field name {} due to reflection usage", fieldNode.name);
            return false;
        } else {
            return this.filterMatcher.matchesFieldByName(context, fieldNode);
        }
    }

    private String formatOutputTextHelper(String text) {
        String textAlt = text;
        List<Entry<String, String>> items = new ArrayList<>(this.classNameMappings.entrySet());

        for (Map.Entry<String, String> entry : this.fieldMappings.entrySet()) {
            items.add(Map.entry(entry.getKey() + "/", entry.getValue() + "/"));
        }

        items.sort((a, b) -> Integer.compare(b.getKey().length(), a.getKey().length()));

        for (Map.Entry<String, String> entryAlt : items) {
            String textNext = entryAlt.getKey();
            String textCur = entryAlt.getValue();
            textAlt = this.describeEntryName(textAlt, textNext, textCur);
            textAlt = this.describeEntryName(textAlt, textNext.replace('/', '.'), textCur.replace('/', '.'));
        }

        return textAlt;
    }

    private Remapper createRemapper() {
        return new Remapper() {
            @Override
            public String mapFieldName(String text, String textAlt, String text2) {
                String textNext = text + Main.runtimeMemberNames[4] + textAlt + Main.runtimeMemberNames[5] + text2;
                String textCur = MemberRenamerPass.this.methodMappings.get(textNext);
                if (textCur != null) {
                    return textCur;
                }

                String textPrev = MemberRenamerPass.this.formatOutputTextAlt(text, textAlt, text2);
                return textPrev != null && !textPrev.equals(textAlt) ? textPrev : textAlt;
            }

            @Override
            public String map(String text) {
                if (!text.startsWith("[")) {
                    return MemberRenamerPass.this.classNameMappings.getOrDefault(text, text);
                }

                int intCount = 0;

                while (text.charAt(intCount) == '[') {
                    intCount++;
                }

                String textExtra = text.substring(intCount);
                String textWork = MemberRenamerPass.this.classNameMappings.getOrDefault(textExtra, textExtra);
                return "[".repeat(intCount) + textWork;
            }

            @Override
            public String mapInvokeDynamicMethodName(String text, String textAltAlt) {
                Type type = Type.getMethodType(textAltAlt);
                Type typeAlt = type.getReturnType();
                if (typeAlt.getSort() == 10) {
                    String textTemp = typeAlt.getInternalName();

                    for (Entry entry : MemberRenamerPass.this.packageMappings.entrySet()) {
                        if (((String) entry.getKey()).startsWith(textTemp + Main.runtimeMemberNames[4] + text)) {
                            return (String) entry.getValue();
                        }
                    }
                }

                return text;
            }

            @Override
            public String mapMethodName(String text, String textAltNext, String text2) {
                if (!MemberRenamerPass.PRESERVED_METHODS.contains(textAltNext) && !textAltNext.startsWith(Main.runtimeMemberNames[6])) {
                    String textSub = MemberRenamerPass.this.qualifiedName(text, textAltNext, text2);
                    String textInner = MemberRenamerPass.this.packageMappings.get(textSub);
                    if (textInner != null) {
                        return textInner;
                    }

                    String textOuter = MemberRenamerPass.this.formatOutputText(text, textAltNext, text2);
                    return textOuter != null && !textOuter.equals(textAltNext) ? textOuter : textAltNext;
                } else {
                    return textAltNext;
                }
            }
        };
    }

    private void logPackageMappings() {
        Map<String, Set<String>> map = new HashMap<>();

        for (Map.Entry<String, String> entry : this.classNameMappings.entrySet()) {
            String text = this.binaryNameToPackage(entry.getKey());
            String textAlt = this.binaryNameToPackage(entry.getValue());
            if (!text.isEmpty() && !text.equals(textAlt)) {
                map.computeIfAbsent(text, k -> new HashSet<>()).add(textAlt);
            }
        }

        for (Map.Entry<String, Set<String>> entryAlt : map.entrySet()) {
            if (entryAlt.getValue().size() == 1) {
                this.fieldMappings.put(entryAlt.getKey(), entryAlt.getValue().iterator().next());
            }
        }

        AideLogger.debug("Built {} package path mappings", this.fieldMappings.size());
    }

    private String formatOutputText(String text, String textAlt, String text2) {
        MemberRenamerPass.ClassMappingNode classMappingNode = this.classMappings.get(text);
        if (classMappingNode == null) {
            return null;
        }

        if (classMappingNode.nameOrTag != null && !classMappingNode.nameOrTag.equals(Main.runtimeMemberNames[7])) {
            String textNext = this.qualifiedName(classMappingNode.nameOrTag, textAlt, text2);
            if (this.packageMappings.containsKey(textNext)) {
                return this.packageMappings.get(textNext);
            }

            String textCur = this.formatOutputText(classMappingNode.nameOrTag, textAlt, text2);
            if (textCur != null) {
                return textCur;
            }
        }

        for (String textPrev : classMappingNode.entries) {
            String textExtra = this.qualifiedName(textPrev, textAlt, text2);
            if (this.packageMappings.containsKey(textExtra)) {
                return this.packageMappings.get(textExtra);
            }

            String textWork = this.formatOutputText(textPrev, textAlt, text2);
            if (textWork != null) {
                return textWork;
            }
        }

        return null;
    }

    private String formatOutputTextAlt(String text, String textAlt, String text2) {
        MemberRenamerPass.ClassMappingNode classMappingNode = this.classMappings.get(text);
        if (classMappingNode == null) {
            return null;
        }

        if (classMappingNode.nameOrTag != null && !classMappingNode.nameOrTag.equals(Main.runtimeMemberNames[7])) {
            String textNext = classMappingNode.nameOrTag + Main.runtimeMemberNames[4] + textAlt + Main.runtimeMemberNames[5] + text2;
            if (this.methodMappings.containsKey(textNext)) {
                return this.methodMappings.get(textNext);
            }

            String textCur = this.formatOutputTextAlt(classMappingNode.nameOrTag, textAlt, text2);
            if (textCur != null) {
                return textCur;
            }
        }

        for (String textPrev : classMappingNode.entries) {
            String textExtra = textPrev + Main.runtimeMemberNames[4] + textAlt + Main.runtimeMemberNames[5] + text2;
            if (this.methodMappings.containsKey(textExtra)) {
                return this.methodMappings.get(textExtra);
            }

            String textWork = this.formatOutputTextAlt(textPrev, textAlt, text2);
            if (textWork != null) {
                return textWork;
            }
        }

        return null;
    }

    private static class ClassMappingNode {
        List<String> entries;
        boolean flag;
        String nameOrTagSecondary;
        String nameOrTag;
    }

    /* Recovered signature: body stripped from the protected build. */
    /* Recovered signature: body stripped from the protected build. */
    /* Recovered signature: body stripped from the protected build. */
    /* Recovered signature: body stripped from the protected build. */
    /* Recovered signature: body stripped from the protected build. */
    /* Recovered signature: body stripped from the protected build. */
    /* Recovered signature: body stripped from the protected build. */
}
