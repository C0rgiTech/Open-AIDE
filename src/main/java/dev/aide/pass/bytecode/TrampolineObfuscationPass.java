package dev.aide.pass.bytecode;

import dev.aide.Main;
import dev.aide.ObfuscatorConfig;
import dev.aide.model.ClassMetadataEntry;
import dev.aide.model.HierarchyClassWriter;
import dev.aide.model.MethodAccessFlags;
import dev.aide.nativegen.NativeAssetRemapper;
import dev.aide.util.AideLogger;
import dev.aide.util.AntWildcardMatcher;
import dev.aide.util.TaskRetryExecutor;
import org.objectweb.asm.*;
import org.objectweb.asm.tree.*;
import org.objectweb.asm.util.CheckClassAdapter;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;
import java.util.Map.Entry;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

public class TrampolineObfuscationPass {
    private static final Set<String> SENSITIVE_PATTERNS = Set.of(
            "encrypt",
            "decrypt",
            "cipher",
            "aes",
            "rsa",
            "des",
            "hash",
            "md5",
            "sha",
            "digest",
            "auth",
            "login",
            "verify",
            "validate",
            "check",
            "license",
            "serial",
            "key",
            "token",
            "protect",
            "obfuscate",
            "hide",
            "mask"
    );
    private final Map<String, TrampolineObfuscationPass.TrampolineTargetEntry> mappingsTertiary;
    private final Map<String, TrampolineObfuscationPass.TrampolineTargetEntry> mappings;
    private final ObfuscatorConfig config;
    private final Set<String> trackedKeys;
    private final Main main;
    private final AtomicInteger counter;
    private final Map<String, ClassMetadataEntry> trampolineTargets;
    private final Map<String, Integer> mappingsSecondary;
    private final AntWildcardMatcher filterMatcher;
    private final Map<String, Set<String>> mappingsQuaternary = new ConcurrentHashMap<>();

    public TrampolineObfuscationPass(Main obfuscator) {
        this.mappingsSecondary = new ConcurrentHashMap<>();
        this.trackedKeys = ConcurrentHashMap.newKeySet();
        this.mappings = new ConcurrentHashMap<>();
        this.counter = new AtomicInteger(0);
        this.trampolineTargets = new ConcurrentHashMap<>();
        this.mappingsTertiary = new ConcurrentHashMap<>();
        this.main = obfuscator;
        this.config = obfuscator.getConfig();
        this.filterMatcher = AntWildcardMatcher.resolveAntWildcardMatcher(this.config.data.filters, this.config.data.reflectionTrampoline.filters, true);
    }

    private boolean computeMatchesTargetPattern(String text, String textAlt) {
        if (textAlt.equals(text)) {
            return true;
        } else if (textAlt.length() > 2 && textAlt.startsWith("*") && textAlt.endsWith("*")) {
            return text.contains(textAlt.substring(1, textAlt.length() - 1));
        } else {
            return textAlt.endsWith("*") && text.startsWith(textAlt.substring(0, textAlt.length() - 1)) ? true : textAlt.startsWith("*") && text.endsWith(textAlt.substring(1));
        }
    }

    private TrampolineObfuscationPass.TrampolineTargetEntry finishNodeAndMore(String textAlt, String text2) {
        int count = textAlt.lastIndexOf(46);
        int intSlot = textAlt.indexOf(40);
        String textNext = textAlt.substring(0, count);
        String textCur = textAlt.substring(count + 1, intSlot);
        String textPrev = textAlt.substring(intSlot);
        ClassMetadataEntry classEntry = this.main.classes.get(textNext);
        if (classEntry == null) {
            AideLogger.warn("Skipping trampoline for {}: target class {} not found", textAlt, textNext);
            return null;
        }

        boolean booleanFlag = false;
        boolean flag = false;
        boolean flagAlt = false;

        for (MethodAccessFlags methodEntry : classEntry.getMethods()) {
            if (methodEntry.getMethodNode().name.equals(textCur) && methodEntry.getMethodNode().desc.equals(textPrev)) {
                int countAlt = methodEntry.getMethodNode().access;
                flag = (countAlt & 8) != 0;
                flagAlt = (countAlt & 1) != 0;
                booleanFlag = true;
                break;
            }
        }

        if (!booleanFlag) {
            AideLogger.warn("Skipping trampoline for {}: method not found in target class", textAlt);
            return null;
        }

        if (!flagAlt) {
            AideLogger.debug("Skipping trampoline for {}: target method is not public", textAlt);
            return null;
        }

        Type[] types = Type.getArgumentTypes(textPrev);
        Type type = Type.getReturnType(textPrev);
        int countNext = this.counter.incrementAndGet();
        String text = "";
        int countCur = textNext.lastIndexOf(47);
        if (countCur != -1) {
            text = textNext.substring(0, countCur + 1);
        }

        String textExtra = text + "T_" + countNext + "_" + this.computeTrampolineSha(textAlt);
        String textWork = "invoke";
        int countPrev = (textAlt.hashCode() ^ -1640531527) & 0xFF;
        if (countPrev == 0) {
            countPrev = 90;
        }

        HierarchyClassWriter hierarchyClassWriter = new HierarchyClassWriter(3, this.main::computeExportClassBytes);
        hierarchyClassWriter.visit(52, 4113, textExtra, null, Main.runtimeMemberNames[7], null);
        FieldVisitor fv = hierarchyClassWriter.visitField(10, "targetHandle", "Ljava/lang/invoke/MethodHandle;", null, null);
        fv.visitEnd();
        FieldVisitor fvAlt = hierarchyClassWriter.visitField(10, "initialized", "Z", null, Boolean.FALSE);
        fvAlt.visitEnd();
        this.redirectStringIntCalls(hierarchyClassWriter, textExtra);
        this.ensureInitialized(hierarchyClassWriter, textExtra, textNext, textCur, types, countPrev);
        this.emitMethodBytecode(hierarchyClassWriter, textExtra, textPrev, types, type, flag);
        this.emitOpcodeAndMore(hierarchyClassWriter, textNext, textCur, textPrev);
        hierarchyClassWriter.visitEnd();
        byte[] rawBytes = hierarchyClassWriter.toByteArray();

        try {
            ClassReader cr = new ClassReader(rawBytes);
            ClassWriter cw = new ClassWriter(0);
            CheckClassAdapter checkClassAdapter = new CheckClassAdapter(cw);
            cr.accept(checkClassAdapter, 0);
        } catch (Exception ex) {
            AideLogger.debug("Trampoline verification warning for {}: {}", textExtra, ex.getMessage());
        }

        ClassMetadataEntry classReader = new ClassMetadataEntry(new ClassReader(rawBytes), false, rawBytes);
        this.trampolineTargets.put(textExtra, classReader);
        return new TrampolineObfuscationPass.TrampolineTargetEntry(textNext, textCur, textPrev, textExtra, textWork, flag, countNext);
    }

    public void runTrampolineObfuscation() {
        if (this.config.data.reflectionTrampoline.enable) {
            AideLogger.info("Starting Reflection Trampoline obfuscation (P1: Encrypted LDC + P2: MethodHandle)...");
            AideLogger.setCurrentTask("Trampoline: Analyzing call graph...");
            this.transformInstructions();
            AideLogger.setCurrentTask("Trampoline: Marking sensitive methods...");
            this.markSensitiveMethods();
            AideLogger.setCurrentTask("Trampoline: Generating trampoline classes...");
            this.computeExecuteBatchTask();
            AideLogger.setCurrentTask("Trampoline: Rewriting bytecode...");
            this.rewriteClassForTrampoline();
            AideLogger.setCurrentTask("Trampoline: Injecting trampoline classes...");
            this.injectTrampolineClasses();
            AideLogger.info("Reflection Trampoline completed. Generated {} trampolines for {} sensitive methods.", this.mappings.size(), this.trackedKeys.size());
        }
    }

    private String formatOutputText(String text, int count) {
        if (text == null) {
            return "";
        }

        StringBuilder out = new StringBuilder(text.length());

        for (int idx = 0; idx < text.length(); idx++) {
            out.append((char) (text.charAt(idx) ^ count + idx * 31 & 0xFF));
        }

        return out.toString();
    }

    private boolean isLegacyAideClassViaNativeAssetRemapper(String text) {
        return NativeAssetRemapper.isLegacyAideClass(text) ? true : this.main.getConfig().data.preInjection.enable && this.main.getNativeAssetRemapper() != null && this.main.getNativeAssetRemapper().computeMatchesTargetPattern(text);
    }

    private void emitOpcodeAndMore(MethodVisitor visitor, int count) {
        if (count >= -1 && count <= 5) {
            visitor.visitInsn(3 + count);
        } else if (count >= -128 && count <= 127) {
            visitor.visitIntInsn(16, count);
        } else if (count >= -32768 && count <= 32767) {
            visitor.visitIntInsn(17, count);
        } else {
            visitor.visitLdcInsn(count);
        }
    }

    private void ensureInitialized(ClassWriter writer, String text, String textArg, String text2, Type[] types, int count) {
        MethodVisitor mv = writer.visitMethod(42, "ensureInit", "()V", null, null);
        mv.visitCode();
        Label label = new Label();
        Label labelAlt = new Label();
        Label labelNext = new Label();
        Label labelCur = new Label();
        mv.visitFieldInsn(178, text, "initialized", "Z");
        mv.visitJumpInsn(154, label);
        mv.visitLabel(labelAlt);
        mv.visitLdcInsn(this.formatOutputText(textArg.replace('/', '.'), count));
        mv.visitLdcInsn(count);
        mv.visitMethodInsn(184, text, "d", "(Ljava/lang/String;I)Ljava/lang/String;", false);
        mv.visitMethodInsn(184, "java/lang/Class", "forName", "(Ljava/lang/String;)Ljava/lang/Class;", false);
        mv.visitVarInsn(58, 0);
        this.emitOpcodeAndMore(mv, types.length);
        mv.visitTypeInsn(189, "java/lang/Class");
        mv.visitVarInsn(58, 1);

        for (int idx = 0; idx < types.length; idx++) {
            mv.visitVarInsn(25, 1);
            this.emitOpcodeAndMore(mv, idx);
            this.wrapVoidType(mv, types[idx]);
            mv.visitInsn(83);
        }

        mv.visitVarInsn(25, 0);
        mv.visitLdcInsn(this.formatOutputText(text2, count));
        mv.visitLdcInsn(count);
        mv.visitMethodInsn(184, text, "d", "(Ljava/lang/String;I)Ljava/lang/String;", false);
        mv.visitVarInsn(25, 1);
        mv.visitMethodInsn(182, "java/lang/Class", "getMethod", "(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;", false);
        mv.visitVarInsn(58, 2);
        mv.visitMethodInsn(184, "java/lang/invoke/MethodHandles", "lookup", "()Ljava/lang/invoke/MethodHandles$Lookup;", false);
        mv.visitVarInsn(25, 2);
        mv.visitMethodInsn(182, "java/lang/invoke/MethodHandles$Lookup", "unreflect", "(Ljava/lang/reflect/Method;)Ljava/lang/invoke/MethodHandle;", false);
        mv.visitFieldInsn(179, text, "targetHandle", "Ljava/lang/invoke/MethodHandle;");
        mv.visitInsn(4);
        mv.visitFieldInsn(179, text, "initialized", "Z");
        mv.visitLabel(labelNext);
        mv.visitJumpInsn(167, label);
        mv.visitLabel(labelCur);
        mv.visitVarInsn(58, 3);
        mv.visitTypeInsn(187, "java/lang/RuntimeException");
        mv.visitInsn(89);
        mv.visitLdcInsn("Trampoline initialization failed for " + textArg + Main.runtimeMemberNames[4] + text2);
        mv.visitVarInsn(25, 3);
        mv.visitMethodInsn(183, "java/lang/RuntimeException", Main.runtimeMemberNames[1], "(Ljava/lang/String;Ljava/lang/Throwable;)V", false);
        mv.visitInsn(191);
        mv.visitLabel(label);
        mv.visitInsn(177);
        mv.visitTryCatchBlock(labelAlt, labelNext, labelCur, "java/lang/Exception");
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private void transformInstructions() {
        TaskRetryExecutor.runTaskWithRetry(new ArrayList<>(this.main.classes.values()), this.config.data.parallelThreads, "Trampoline-CG", classEntry -> {
            String entryName = classEntry.getName();
            if (!this.isLegacyAideClassViaNativeAssetRemapper(entryName)) {
                for (MethodAccessFlags methodEntry : classEntry.getMethods()) {
                    MethodNode methodNode = methodEntry.getMethodNode();
                    String text = entryName + Main.runtimeMemberNames[4] + methodNode.name + methodNode.desc;
                    HashSet seen = new HashSet();

                    for (AbstractInsnNode insn : methodNode.instructions) {
                        if (insn instanceof MethodInsnNode methodInsn) {
                            String textAlt = methodInsn.owner + Main.runtimeMemberNames[4] + methodInsn.name + methodInsn.desc;
                            seen.add(textAlt);
                            this.mappingsSecondary.merge(textAlt, 1, Integer::sum);
                        }
                    }

                    if (!seen.isEmpty()) {
                        this.mappingsQuaternary.put(text, seen);
                    }
                }
            }
        });
    }

    public TrampolineObfuscationPass.TrampolineTargetEntry lookupTrampolineTarget(String text) {
        return this.mappingsTertiary.get(text);
    }

    private void rewriteClassForTrampoline() {
        ConcurrentHashMap map = new ConcurrentHashMap();
        TaskRetryExecutor.runTaskWithRetry(new ArrayList<>(this.main.classes.values()), this.config.data.parallelThreads, "Trampoline-rw", classEntry -> {
            if (!this.isLegacyAideClassViaNativeAssetRemapper(classEntry.getName())) {
                if (this.filterMatcher.isOptionEnabled(classEntry)) {
                    boolean booleanFlag = false;
                    ClassNode classNode = classEntry.getClassNode();

                    for (MethodNode methodNode : classNode.methods) {
                        booleanFlag |= this.replaceCallSite(methodNode, classEntry.getName());
                    }

                    if (booleanFlag) {
                        HierarchyClassWriter rawBytes = new HierarchyClassWriter(3, text -> {
                            ClassMetadataEntry classEntryAlt = this.main.getClasses().get(text);
                            if (classEntryAlt != null) {
                                return classEntryAlt.toByteArray();
                            }

                            ClassMetadataEntry classEntryNext = this.trampolineTargets.get(text);
                            return classEntryNext != null ? classEntryNext.toByteArray() : null;
                        });

                        try {
                            classNode.accept(rawBytes);
                            byte[] rawBytesAlt = rawBytes.toByteArray();
                            ClassMetadataEntry classReader = new ClassMetadataEntry(new ClassReader(rawBytesAlt), false, rawBytesAlt);
                            map.put(classEntry.getName(), classReader);
                        } catch (Exception ex) {
                            AideLogger.error("Failed to rewrite class {}: {}", classEntry.getName(), ex.getMessage());
                            map.put(classEntry.getName(), classEntry);
                        }
                    }
                }
            }
        });
        this.main.classes.putAll(map);
        AideLogger.info("Rewrote {} classes to use trampolines", map.size());
    }

    private String computeTrampolineSha(String text) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] utfBytes = md.digest(text.getBytes());
            return Base64.getUrlEncoder().withoutPadding().encodeToString(utfBytes).substring(0, 8);
        } catch (NoSuchAlgorithmException algoEx) {
            return Integer.toHexString(text.hashCode());
        }
    }

    private void injectTrampolineClasses() {
        for (Entry entry : this.trampolineTargets.entrySet()) {
            this.main.classes.put((String) entry.getKey(), (ClassMetadataEntry) entry.getValue());
            AideLogger.debug("Injected trampoline class: {}", entry.getKey());
        }

        if (this.config.data.nativeConfig.enable) {
            AideLogger.info("Trampoline classes prepared for Native compilation");
        }
    }

    private void wrapBooleanReturns(MethodVisitor visitor, Type type) {
        switch (type.getSort()) {
            case 0:
                visitor.visitInsn(87);
                break;
            case 1:
                visitor.visitTypeInsn(192, "java/lang/Boolean");
                visitor.visitMethodInsn(182, "java/lang/Boolean", "booleanValue", "()Z", false);
                break;
            case 2:
                visitor.visitTypeInsn(192, "java/lang/Character");
                visitor.visitMethodInsn(182, "java/lang/Character", "charValue", "()C", false);
                break;
            case 3:
                visitor.visitTypeInsn(192, "java/lang/Byte");
                visitor.visitMethodInsn(182, "java/lang/Byte", "byteValue", "()B", false);
                break;
            case 4:
                visitor.visitTypeInsn(192, "java/lang/Short");
                visitor.visitMethodInsn(182, "java/lang/Short", "shortValue", "()S", false);
                break;
            case 5:
                visitor.visitTypeInsn(192, "java/lang/Integer");
                visitor.visitMethodInsn(182, "java/lang/Integer", "intValue", "()I", false);
                break;
            case 6:
                visitor.visitTypeInsn(192, "java/lang/Float");
                visitor.visitMethodInsn(182, "java/lang/Float", "floatValue", "()F", false);
                break;
            case 7:
                visitor.visitTypeInsn(192, "java/lang/Long");
                visitor.visitMethodInsn(182, "java/lang/Long", "longValue", "()J", false);
                break;
            case 8:
                visitor.visitTypeInsn(192, "java/lang/Double");
                visitor.visitMethodInsn(182, "java/lang/Double", "doubleValue", "()D", false);
                break;
            case 9:
            case 10:
                visitor.visitTypeInsn(192, type.getInternalName());
        }
    }

    private void markSensitiveMethods() {
        for (String text : this.config.data.sensitiveMethodNames) {
            this.main
                    .classes
                    .values()
                    .stream()
                    .filter(classEntry -> !this.isJdkInternalClass(classEntry.getName()))
                    .filter(classEntryAlt -> this.filterMatcher.isOptionEnabled(classEntryAlt))
                    .flatMap(classEntryNext -> classEntryNext.getMethods().stream().filter(methodEntry -> {
                        String textAlt = methodEntry.getMethodNode().name;
                        return !textAlt.equals(Main.runtimeMemberNames[1]) && !textAlt.equals(Main.runtimeMemberNames[0]) ? this.computeMatchesTargetPattern(textAlt, text) : false;
                    }).map(methodEntryAlt -> classEntryNext.getName() + Main.runtimeMemberNames[4] + methodEntryAlt.getMethodNode().name + methodEntryAlt.getMethodNode().desc))
                    .forEach(this.trackedKeys::add);
        }

        int count = this.config.data.reflectionTrampoline.maxPerClass;
        this.mappingsSecondary
                .entrySet()
                .stream()
                .filter(entry -> entry.getValue() >= count)
                .filter(entryAlt -> !this.isJdkInternalClass(entryAlt.getKey().substring(0, entryAlt.getKey().indexOf(Main.runtimeMemberNames[4]))))
                .filter(entryNext -> {
                    String textNext = entryNext.getKey();
                    int countAlt = textNext.lastIndexOf(Main.runtimeMemberNames[4]);
                    if (countAlt <= 0) {
                        return false;
                    }

                    String textCur = textNext.substring(0, countAlt);
                    return this.filterMatcher.checkThresholdOrConditionAlt(textCur);
                })
                .filter(entryCur -> {
                    String textPrev = entryCur.getKey();
                    int countNext = textPrev.lastIndexOf(Main.runtimeMemberNames[4]);
                    int countCur = textPrev.indexOf(40);
                    if (countNext > 0 && countCur > countNext) {
                        String textExtra = textPrev.substring(countNext + 1, countCur);
                        return !textExtra.equals(Main.runtimeMemberNames[1]) && !textExtra.equals(Main.runtimeMemberNames[0]);
                    } else {
                        return true;
                    }
                })
                .map(Entry::getKey)
                .forEach(this.trackedKeys::add);
        this.main.classes.values().forEach(classEntryCur -> {
            String entryName = classEntryCur.getName();
            if (!this.isJdkInternalClass(entryName)) {
                if (!this.isLegacyAideClassViaNativeAssetRemapper(entryName)) {
                    if (this.filterMatcher.isOptionEnabled(classEntryCur)) {
                        classEntryCur.getMethods().forEach(methodEntryNext -> {
                            String textWork = methodEntryNext.getMethodNode().name;
                            if (!textWork.equals(Main.runtimeMemberNames[1]) && !textWork.equals(Main.runtimeMemberNames[0])) {
                                if (SENSITIVE_PATTERNS.stream().anyMatch(textWork.toLowerCase()::contains)) {
                                    this.trackedKeys.add(entryName + Main.runtimeMemberNames[4] + textWork + methodEntryNext.getMethodNode().desc);
                                }
                            }
                        });
                    }
                }
            }
        });
        this.trackedKeys.removeIf(textTemp -> {
            int countPrev = textTemp.lastIndexOf(46);
            int countExtra = textTemp.indexOf(40);
            String textSub = textTemp.substring(0, countPrev);
            String textInner = textTemp.substring(countPrev + 1, countExtra);
            String textOuter = textTemp.substring(countExtra);
            MethodNode methodNode = new MethodNode(0, textInner, textOuter, null, null);
            return !this.filterMatcher.matchesMethodByName(textSub, methodNode);
        });
        AideLogger.info("Marked {} sensitive methods for trampoline protection", this.trackedKeys.size());
    }

    private void redirectStringIntCalls(ClassWriter writer, String text) {
        MethodVisitor mv = writer.visitMethod(4106, "d", "(Ljava/lang/String;I)Ljava/lang/String;", null, null);
        mv.visitCode();
        mv.visitVarInsn(25, 0);
        mv.visitMethodInsn(182, "java/lang/String", "toCharArray", "()[C", false);
        mv.visitVarInsn(58, 2);
        mv.visitVarInsn(25, 2);
        mv.visitInsn(190);
        mv.visitVarInsn(54, 3);
        mv.visitInsn(3);
        mv.visitVarInsn(54, 4);
        Label label = new Label();
        Label labelAlt = new Label();
        mv.visitLabel(label);
        mv.visitVarInsn(21, 4);
        mv.visitVarInsn(21, 3);
        mv.visitJumpInsn(162, labelAlt);
        mv.visitVarInsn(25, 2);
        mv.visitVarInsn(21, 4);
        mv.visitVarInsn(25, 2);
        mv.visitVarInsn(21, 4);
        mv.visitInsn(52);
        mv.visitVarInsn(21, 1);
        mv.visitVarInsn(21, 4);
        mv.visitIntInsn(16, 31);
        mv.visitInsn(104);
        mv.visitInsn(96);
        mv.visitIntInsn(17, 255);
        mv.visitInsn(126);
        mv.visitInsn(130);
        mv.visitInsn(146);
        mv.visitInsn(85);
        mv.visitIincInsn(4, 1);
        mv.visitJumpInsn(167, label);
        mv.visitLabel(labelAlt);
        mv.visitTypeInsn(187, "java/lang/String");
        mv.visitInsn(89);
        mv.visitVarInsn(25, 2);
        mv.visitMethodInsn(183, "java/lang/String", "<init>", "([C)V", false);
        mv.visitInsn(176);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private void wrapBooleanValueOf(MethodVisitor visitor, Type type) {
        switch (type.getSort()) {
            case 1:
                visitor.visitMethodInsn(184, "java/lang/Boolean", "valueOf", "(Z)Ljava/lang/Boolean;", false);
                break;
            case 2:
                visitor.visitMethodInsn(184, "java/lang/Character", "valueOf", "(C)Ljava/lang/Character;", false);
                break;
            case 3:
                visitor.visitMethodInsn(184, "java/lang/Byte", "valueOf", "(B)Ljava/lang/Byte;", false);
                break;
            case 4:
                visitor.visitMethodInsn(184, "java/lang/Short", "valueOf", "(S)Ljava/lang/Short;", false);
                break;
            case 5:
                visitor.visitMethodInsn(184, "java/lang/Integer", "valueOf", "(I)Ljava/lang/Integer;", false);
                break;
            case 6:
                visitor.visitMethodInsn(184, "java/lang/Float", "valueOf", "(F)Ljava/lang/Float;", false);
                break;
            case 7:
                visitor.visitMethodInsn(184, "java/lang/Long", "valueOf", "(J)Ljava/lang/Long;", false);
                break;
            case 8:
                visitor.visitMethodInsn(184, "java/lang/Double", "valueOf", "(D)Ljava/lang/Double;", false);
        }
    }

    public Map<String, ClassMetadataEntry> getTrampolineTargets() {
        return this.trampolineTargets;
    }

    private boolean replaceCallSite(MethodNode methodNode, String text) {
        boolean booleanFlag = false;
        InsnList insns = methodNode.instructions;
        ArrayList items = new ArrayList();

        for (AbstractInsnNode insn : insns) {
            if (insn instanceof MethodInsnNode methodInsnAlt && !methodInsnAlt.name.equals(Main.runtimeMemberNames[1]) && !methodInsnAlt.name.equals(Main.runtimeMemberNames[0])) {
                String textAlt = methodInsnAlt.owner + Main.runtimeMemberNames[4] + methodInsnAlt.name + methodInsnAlt.desc;
                TrampolineObfuscationPass.TrampolineTargetEntry trampolineTargetEntry = this.mappings.get(textAlt);
                if (trampolineTargetEntry != null) {
                    items.add(insn);
                }
            }
        }

        for (AbstractInsnNode insnAlt : ((java.util.Collection<AbstractInsnNode>) items)) {
            MethodInsnNode methodInsnNode = (MethodInsnNode) insnAlt;
            TrampolineObfuscationPass.TrampolineTargetEntry trampolineTargetEntryAlt = this.mappings.get(methodInsnNode.owner + Main.runtimeMemberNames[4] + methodInsnNode.name + methodInsnNode.desc);
            String descriptor = trampolineTargetEntryAlt.getStaticTarget() ? methodInsnNode.desc : "(Ljava/lang/Object;" + methodInsnNode.desc.substring(1);
            MethodInsnNode methodInsn = new MethodInsnNode(184, trampolineTargetEntryAlt.getOwnerInternalName(), trampolineTargetEntryAlt.getTargetDescriptor(), descriptor, false);
            insns.set(insnAlt, methodInsn);
            booleanFlag = true;
            AideLogger.debug(
                    "Replaced call in {}.{}: {}.{} -> {}.{} (static={})", text, methodNode.name, methodInsnNode.owner, methodInsnNode.name, trampolineTargetEntryAlt.getOwnerInternalName(), trampolineTargetEntryAlt.getTargetDescriptor(), trampolineTargetEntryAlt.getStaticTarget()
            );
        }

        return booleanFlag;
    }

    private void emitMethodBytecode(ClassWriter writer, String text, String textArg, Type[] types, Type type, boolean flag) {
        String textAlt = flag ? textArg : "(Ljava/lang/Object;" + textArg.substring(1);
        MethodVisitor mv = writer.visitMethod(9, "invoke", textAlt, null, null);
        mv.visitCode();
        int count = flag ? 0 : 1;

        for (Type typeAlt : types) {
            count += typeAlt.getSize();
        }

        mv.visitMethodInsn(184, text, "ensureInit", "()V", false);
        mv.visitFieldInsn(178, text, "targetHandle", "Ljava/lang/invoke/MethodHandle;");
        int len = types.length + (flag ? 0 : 1);
        this.emitOpcodeAndMore(mv, len);
        mv.visitTypeInsn(189, "java/lang/Object");
        int intCount = 0;
        int countAlt = flag ? 0 : 1;
        if (!flag) {
            mv.visitInsn(89);
            this.emitOpcodeAndMore(mv, intCount++);
            mv.visitVarInsn(25, 0);
            mv.visitInsn(83);
        }

        for (Type typeNext : types) {
            mv.visitInsn(89);
            this.emitOpcodeAndMore(mv, intCount++);
            mv.visitVarInsn(typeNext.getOpcode(21), countAlt);
            countAlt += typeNext.getSize();
            this.wrapBooleanValueOf(mv, typeNext);
            mv.visitInsn(83);
        }

        Label label = new Label();
        Label labelAlt = new Label();
        Label labelNext = new Label();
        mv.visitTryCatchBlock(label, labelAlt, labelNext, "java/lang/Throwable");
        mv.visitLabel(label);
        mv.visitMethodInsn(182, "java/lang/invoke/MethodHandle", "invokeWithArguments", "([Ljava/lang/Object;)Ljava/lang/Object;", false);
        mv.visitLabel(labelAlt);
        if (type.getSort() == 0) {
            mv.visitInsn(87);
            mv.visitInsn(177);
        } else if (type.getSort() != 10 && type.getSort() != 9) {
            this.wrapBooleanReturns(mv, type);
            mv.visitInsn(type.getOpcode(172));
        } else {
            mv.visitTypeInsn(192, type.getInternalName());
            mv.visitInsn(176);
        }

        mv.visitLabel(labelNext);
        mv.visitVarInsn(58, count);
        mv.visitVarInsn(25, count);
        mv.visitInsn(191);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private void computeExecuteBatchTask() {
        String text = this.config.data.reflectionTrampoline.packagePath;
        if (!text.endsWith("/")) {
            text = text + "/";
        }

        String textAlt = text;
        TaskRetryExecutor.runTaskWithRetry(new ArrayList<>(this.trackedKeys), this.config.data.parallelThreads, "Trampoline-gen", textNext -> {
            try {
                TrampolineObfuscationPass.TrampolineTargetEntry trampolineTargetEntry = this.finishNodeAndMore(textNext, textAlt);
                if (trampolineTargetEntry != null) {
                    this.mappings.put(textNext, trampolineTargetEntry);
                    this.mappingsTertiary.put(trampolineTargetEntry.getOwnerInternalName(), trampolineTargetEntry);
                }
            } catch (Exception ex) {
                AideLogger.error("Failed to create trampoline for {}", textNext, ex);
            }
        });
    }

    private boolean isJdkInternalClass(String text) {
        return text.startsWith("java/") || text.startsWith("javax/") || text.startsWith("sun/") || text.startsWith("jdk/") || text.startsWith("com/sun/");
    }

    private void wrapVoidType(MethodVisitor visitor, Type type) {
        switch (type.getSort()) {
            case 0:
                visitor.visitFieldInsn(178, "java/lang/Void", "TYPE", "Ljava/lang/Class;");
                break;
            case 1:
                visitor.visitFieldInsn(178, "java/lang/Boolean", "TYPE", "Ljava/lang/Class;");
                break;
            case 2:
                visitor.visitFieldInsn(178, "java/lang/Character", "TYPE", "Ljava/lang/Class;");
                break;
            case 3:
                visitor.visitFieldInsn(178, "java/lang/Byte", "TYPE", "Ljava/lang/Class;");
                break;
            case 4:
                visitor.visitFieldInsn(178, "java/lang/Short", "TYPE", "Ljava/lang/Class;");
                break;
            case 5:
                visitor.visitFieldInsn(178, "java/lang/Integer", "TYPE", "Ljava/lang/Class;");
                break;
            case 6:
                visitor.visitFieldInsn(178, "java/lang/Float", "TYPE", "Ljava/lang/Class;");
                break;
            case 7:
                visitor.visitFieldInsn(178, "java/lang/Long", "TYPE", "Ljava/lang/Class;");
                break;
            case 8:
                visitor.visitFieldInsn(178, "java/lang/Double", "TYPE", "Ljava/lang/Class;");
                break;
            case 9:
            case 10:
                visitor.visitLdcInsn(type);
        }
    }

    private void emitOpcodeAndMore(ClassWriter writer, String text, String textArg, String text2) {
        MethodVisitor mv = writer.visitMethod(9, "verify", "()Ljava/lang/String;", null, null);
        mv.visitCode();
        String textAlt = TrampolineObfuscationPass.TrampolineTargetEntry.computeTargetEntrySha(text, textArg, text2);
        mv.visitLdcInsn(textAlt);
        mv.visitInsn(176);
        mv.visitMaxs(1, 0);
        mv.visitEnd();
    }

    public static class TrampolineTargetEntry {
        final String targetMethodName;
        final String trampolineMethodName;
        final int argCount;
        final String keyToken;
        final String ownerInternalName;
        final String targetDescriptor;
        final boolean staticTarget;
        final String trampolineClassName;

        public TrampolineTargetEntry(String text, String textAlt, String text2, String text3, String text4, boolean flag, int count) {
            this.trampolineClassName = text;
            this.keyToken = textAlt;
            this.trampolineMethodName = text2;
            this.ownerInternalName = text3;
            this.targetDescriptor = text4;
            this.staticTarget = flag;
            this.argCount = count;
            this.targetMethodName = computeTargetEntrySha(text, textAlt, text2);
        }

        private static String computeTargetEntrySha(String text, String textAlt, String text2) {
            try {
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                String textNext = text + Main.runtimeMemberNames[4] + textAlt + text2;
                byte[] utfBytes = md.digest(textNext.getBytes());
                return Base64.getEncoder().encodeToString(utfBytes).substring(0, 16);
            } catch (NoSuchAlgorithmException algoEx) {
                return Integer.toHexString((text + Main.runtimeMemberNames[4] + textAlt + text2).hashCode());
            }
        }

        public String getOwnerInternalName() {
            return this.ownerInternalName;
        }

        public boolean getStaticTarget() {
            return this.staticTarget;
        }

        public String getTargetDescriptor() {
            return this.targetDescriptor;
        }

        public String getTargetMethodName() {
            return this.targetMethodName;
        }

        public String getTrampolineClassName() {
            return this.trampolineClassName;
        }

        public String getTrampolineMethodName() {
            return this.trampolineMethodName;
        }

        public String getKeyToken() {
            return this.keyToken;
        }

        public int getArgCount() {
            return this.argCount;
        }
    }

    /* Recovered signature: body stripped from the protected build. */
}
