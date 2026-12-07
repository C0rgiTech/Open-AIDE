package dev.aide.pass.bytecode;

import dev.aide.Main;
import dev.aide.ObfuscatorConfig;
import dev.aide.model.ClassMetadataEntry;
import dev.aide.model.MethodAccessFlags;
import dev.aide.model.ObfuscationMemberRegistry;
import dev.aide.util.AideLogger;
import dev.aide.util.AntWildcardMatcher;
import dev.aide.util.TaskRetryExecutor;
import org.objectweb.asm.tree.*;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.AnalyzerException;
import org.objectweb.asm.tree.analysis.BasicInterpreter;

import java.util.*;
import java.util.Map.Entry;
import java.util.concurrent.atomic.AtomicInteger;

public class MainMethodProtector {
    private final AtomicInteger overrideMethodsProtectedCount = new AtomicInteger(0);
    private final Main main;
    private final AtomicInteger clinitMethodsProtectedCount = new AtomicInteger(0);
    private final AtomicInteger initMethodsProtectedCount;
    private final AtomicInteger mainMethodsProtectedCount;
    private final ObfuscatorConfig config;
    private final Map<String, String> reverseClassMappings;
    private final AtomicInteger classesProtectedCount = new AtomicInteger(0);
    private final AntWildcardMatcher filterMatcher;
    private final Map<String, List<String>> failureReportsByReason = Collections.synchronizedMap(new LinkedHashMap<>());
    public MainMethodProtector(Main obfuscator) {
        this.mainMethodsProtectedCount = new AtomicInteger(0);
        this.initMethodsProtectedCount = new AtomicInteger(0);
        this.main = obfuscator;
        this.config = obfuscator.getConfig();
        this.reverseClassMappings = new HashMap<>();
        if (obfuscator.getRenamerPass() != null && obfuscator.getRenamerPass().getClassNameMappings() != null) {
            for (Entry entry : obfuscator.getRenamerPass().getClassNameMappings().entrySet()) {
                this.reverseClassMappings.put((String) entry.getValue(), (String) entry.getKey());
            }

            AideLogger.debug("MainMethodProtector loaded {} class mappings for filtering", this.reverseClassMappings.size());
        }

        this.filterMatcher = AntWildcardMatcher.resolveAntWildcardMatcher(obfuscator.getConfig().data.filters, obfuscator.getConfig().data.methodProtection.filters, true);
        this.noOpPassHook(obfuscator);
    }

    public static String formatOutputText(String text, String textAlt, String text2) {
        return "abc#abc" + text;
    }

    public static String formatOutputTextAlt(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        return text + "#" + textAlt + text2;
    }

    static String formatOutputTextSecondary(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        return text + "#" + textAlt + text2;
    }

    static String formatOutputText(java.lang.String text, int count) {
        return text + count;
    }

    static String emitMbaExpression(java.lang.String text) {
        return "Unable to allocate protected helper name for " + text;
    }

    /**
     * 原版 {@code aide.ILi.LI01.prependAbcLiteral3(String,String)}：返回 {@code arg1 + arg2}。
     *
     * <p>**此处曾是错的**：旧体返回 {@code "abc" + arg1}，既凭空加了前缀、又把第二个参数丢掉了。
     * 实测（{@code work/behaviour/PlatProtectorPair.java}，对原生类直接调用）：
     * {@code ("X","Y") -> "XY"}、{@code ("","Y") -> "Y"}、{@code ("X","") -> "X"}、
     * {@code ("a/b","c/d") -> "a/bc/d"}；且固定 arg1 只改 arg2 时结果随之变化
     * （{@code FIXA -> FIXB}，四个方法全部 {@code dependsOnArg2=true}）。
     */
    static String formatOutputText(java.lang.String text, java.lang.String textAlt) {
        return text + textAlt;
    }

    /**
     * 原版 {@code aide.ILi.LI01.prependAbcLiteral4(String,String)}：返回 {@code arg1 + arg2}。
     *
     * <p>**此处曾是错的**：旧体返回 {@code "abc" + arg1}，既凭空加了前缀、又把第二个参数丢掉了。
     * 实测（{@code work/behaviour/PlatProtectorPair.java}，对原生类直接调用）：
     * {@code ("X","Y") -> "XY"}、{@code ("","Y") -> "Y"}、{@code ("X","") -> "X"}、
     * {@code ("a/b","c/d") -> "a/bc/d"}；且固定 arg1 只改 arg2 时结果随之变化
     * （{@code FIXA -> FIXB}，四个方法全部 {@code dependsOnArg2=true}）。
     */
    static String formatOutputTextAlt(java.lang.String text, java.lang.String textAlt) {
        return text + textAlt;
    }

    /**
     * 原版 {@code aide.ILi.LI01.prependAbcLiteral5(String,String)}：返回 {@code arg1 + arg2}。
     *
     * <p>**此处曾是错的**：旧体返回 {@code "abc" + arg1}，既凭空加了前缀、又把第二个参数丢掉了。
     * 实测（{@code work/behaviour/PlatProtectorPair.java}，对原生类直接调用）：
     * {@code ("X","Y") -> "XY"}、{@code ("","Y") -> "Y"}、{@code ("X","") -> "X"}、
     * {@code ("a/b","c/d") -> "a/bc/d"}；且固定 arg1 只改 arg2 时结果随之变化
     * （{@code FIXA -> FIXB}，四个方法全部 {@code dependsOnArg2=true}）。
     */
    static String formatOutputTextSecondary(java.lang.String text, java.lang.String textAlt) {
        return text + textAlt;
    }

    /**
     * 原版 {@code aide.ILi.LI01.wzbhobc(String,String)}：返回 {@code arg1 + arg2}。
     *
     * <p>**此处曾是错的**：旧体返回 {@code "abc" + arg1}，既凭空加了前缀、又把第二个参数丢掉了。
     * 实测（{@code work/behaviour/PlatProtectorPair.java}，对原生类直接调用）：
     * {@code ("X","Y") -> "XY"}、{@code ("","Y") -> "Y"}、{@code ("X","") -> "X"}、
     * {@code ("a/b","c/d") -> "a/bc/d"}；且固定 arg1 只改 arg2 时结果随之变化
     * （{@code FIXA -> FIXB}，四个方法全部 {@code dependsOnArg2=true}）。
     */
    static String formatOutputTextHelper(java.lang.String text, java.lang.String textAlt) {
        return text + textAlt;
    }

    static String formatOutputTextAlt(java.lang.String text) {
        return text + "#<clinit>()V";
    }

    static String formatOutputTextAlt(java.lang.String text, int count) {
        return text + "#<clinit>()V (insns=" + count + ")";
    }

    static String formatOutputTextSecondary(java.lang.String text) {
        return text + "#<clinit>()V";
    }

    /* Restored from BootstrapMethods of aide/ILi/LI01 -> lambda$recordReport$4:
       Collections.synchronizedList(new ArrayList<>()). */
    static java.util.function.Function createSynchronizedListMapper() {
        return ignored -> java.util.Collections.synchronizedList(new java.util.ArrayList<>());
    }

    /* Recovered signature: body stripped from the protected build. */
    static java.lang.String formatConstructorDescriptor(java.lang.String text, java.lang.String textAlt, java.lang.String text2) {
        // wkt95mc: makeConcatWithConstants BS#7 recipe <1>#<init><2> — <3>.
        return text + "#<init>" + textAlt + " — " + text2;
    }

    /* Recovered signature: body stripped from the protected build. */
    static java.util.function.Predicate createContainsTextPredicateAlt(java.util.Set keys) {
        // lambda$replaceConstructorWithNativeCall$5: original returns decryptInt
        // (8474793206054644216)=1 (true) unless ALL of start/end/handler are contained,
        // then decryptInt(4994073644050918914)=0 (false).
        return (java.lang.Object handlerObj) -> {
            org.objectweb.asm.tree.TryCatchBlockNode handler =
                    (org.objectweb.asm.tree.TryCatchBlockNode) handlerObj;
            return !(keys.contains(handler.start) && keys.contains(handler.end)
                    && keys.contains(handler.handler));
        };
    }

    /* Recovered signature: body stripped from the protected build. */
    static java.util.function.Predicate createContainsTextPredicate(java.util.Set keys) {
        // lambda$replaceConstructorWithNativeCall$6: original returns 1 (true) unless both
        // start and end labels of the LocalVariableNode are contained, then 0 (false).
        return (java.lang.Object lvObj) -> {
            org.objectweb.asm.tree.LocalVariableNode lv =
                    (org.objectweb.asm.tree.LocalVariableNode) lvObj;
            return !(keys.contains(lv.start) && keys.contains(lv.end));
        };
    }

    private void noOpPassHook(Main obfuscator) {
        // observed to have no side effects on any Java-visible surface
    }

    private String formatOutputText(String text) {
        return this.reverseClassMappings.getOrDefault(text, text);
    }

    private void transformInstructions(MethodNode methodNode, String text, String textAlt, String textNext, MainMethodProtector.StartNodeHolder startNodeHolder) {
        AbstractInsnNode cur = startNodeHolder.startNode;
        while (cur != null) {
            AbstractInsnNode next = cur.getNext();
            methodNode.instructions.remove(cur);
            cur = next;
        }
        Set<LabelNode> keptLabels = new java.util.HashSet<>();
        for (AbstractInsnNode a = methodNode.instructions.getFirst(); a != null; a = a.getNext()) {
            if (a instanceof LabelNode) {
                keptLabels.add((LabelNode) a);
            }
        }
        if (methodNode.tryCatchBlocks != null) {
            methodNode.tryCatchBlocks.removeIf(createContainsTextPredicateAlt(keptLabels));
        }
        if (methodNode.localVariables != null) {
            methodNode.localVariables.removeIf(createContainsTextPredicate(keptLabels));
        }
        methodNode.instructions.add(new org.objectweb.asm.tree.VarInsnNode(25, 0));
        int slot = 1;
        for (org.objectweb.asm.Type argType : org.objectweb.asm.Type.getArgumentTypes(textNext)) {
            methodNode.instructions.add(new org.objectweb.asm.tree.VarInsnNode(argType.getOpcode(21), slot));
            slot += argType.getSize();
        }
        methodNode.instructions.add(new MethodInsnNode(183, text, textAlt, textNext, false));
        methodNode.instructions.add(new InsnNode(177));
        methodNode.maxStack = Math.max(methodNode.maxStack, slot + 1);
    }

    private MainMethodProtector.StartNodeHolder isFinalFlag(ClassMetadataEntry classEntry, MethodNode methodNode, MainMethodProtector.StartNodeHolder startNodeHolder) {
        Set<String> finalFields = new java.util.HashSet<>();
        if (classEntry.getClassNode().fields != null) {
            for (org.objectweb.asm.tree.FieldNode fn : classEntry.getClassNode().fields) {
                if ((fn.access & 16) != 0 && (fn.access & 8) == 0) {
                    finalFields.add(fn.name + ":" + fn.desc);
                }
            }
        }
        if (finalFields.isEmpty()) {
            return startNodeHolder;
        }
        String owner = classEntry.getName();
        AbstractInsnNode lastFinalPut = null;
        for (AbstractInsnNode cur = startNodeHolder.startNode; cur != null; cur = cur.getNext()) {
            if (cur.getOpcode() == 181 && cur instanceof org.objectweb.asm.tree.FieldInsnNode) {
                org.objectweb.asm.tree.FieldInsnNode fi = (org.objectweb.asm.tree.FieldInsnNode) cur;
                if (owner.equals(fi.owner) && finalFields.contains(fi.name + ":" + fi.desc)) {
                    lastFinalPut = cur;
                }
            }
        }
        if (lastFinalPut == null) {
            return startNodeHolder;
        }
        AbstractInsnNode next = lastFinalPut.getNext();
        while (next != null && next.getOpcode() == -1) {
            next = next.getNext();
        }
        return next != null ? new MainMethodProtector.StartNodeHolder(next) : null;
    }

    private String formatOutputText(ClassMetadataEntry classEntry, String text, String textAlt) {
        for (int i = 0; i < 128; i++) {
            String candidate = ObfuscationMemberRegistry.makeUniqueMemberName(classEntry.getName(), text, formatOutputText(textAlt, i));
            if (classEntry.hasMethodWithName(candidate, text) == null) {
                return candidate;
            }
        }
        throw new IllegalStateException(emitMbaExpression(classEntry.getName()));
    }

    private Set<String> transformInstructions(ClassMetadataEntry classEntry) {
        Set<String> set = new java.util.HashSet<>();
        MethodNode clinit = classEntry.hasMethodWithName(Main.runtimeMemberNames[0], Main.runtimeMemberNames[2]);
        if (clinit == null || clinit.instructions == null) {
            return set;
        }
        String owner = classEntry.getName();
        for (AbstractInsnNode insn = clinit.instructions.getFirst(); insn != null; insn = insn.getNext()) {
            if (insn.getOpcode() == 183 && insn instanceof MethodInsnNode) {
                MethodInsnNode mi = (MethodInsnNode) insn;
                if (owner.equals(mi.owner) && Main.runtimeMemberNames[1].equals(mi.name)) {
                    set.add(mi.desc);
                }
            }
        }
        return set;
    }

    private Map<ClassMetadataEntry, MethodAccessFlags> resolveMethodAccessFlagsAlt() {
        Map<ClassMetadataEntry, MethodAccessFlags> map = new HashMap<>();
        for (ClassMetadataEntry cls : this.main.classes.values()) {
            String origName = this.formatOutputText(cls.getName());
            if (this.main.getConfig().data.preInjection.enable && this.main.getNativeAssetRemapper() != null && this.main.getNativeAssetRemapper().computeMatchesTargetPattern(cls.getName())) {
                continue;
            }
            if (!this.filterMatcher.isOptionEnabled(origName)) {
                this.computeProcessTargetItem("clinit_filter_excluded_class", cls.getName());
                continue;
            }
            for (MethodAccessFlags methodEntry : cls.getMethods()) {
                if (Main.runtimeMemberNames[0].equals(methodEntry.getMethodName()) && Main.runtimeMemberNames[2].equals(methodEntry.getMethodNode().desc)) {
                    MethodNode mn = methodEntry.getMethodNode();
                    if (this.isEligibleMethodOrInsn(mn)) {
                        this.computeProcessTargetItem("clinit_already_protected", cls.getName());
                    } else if (!this.filterMatcher.matchesMethodByName(origName, mn)) {
                        this.computeProcessTargetItem("clinit_filter_excluded_method", formatOutputTextAlt(cls.getName()));
                    } else {
                        int cnt = this.transformInstructions(mn);
                        if (cnt < 2) {
                            this.computeProcessTargetItem("clinit_skipped_size", formatOutputTextAlt(cls.getName(), cnt));
                        } else if (this.isStaticFlag(cls, mn)) {
                            this.computeProcessTargetItem("clinit_static_final_write_skipped", formatOutputTextSecondary(cls.getName()));
                        } else {
                            map.put(cls, methodEntry);
                        }
                    }
                    break;
                }
            }
        }
        return map;
    }

    private void isInterfaceFlag(ClassMetadataEntry classEntry, MethodNode methodNode, String text, String textAlt, boolean flag) {
        boolean isInterface = (classEntry.getClassNode().access & 512) != 0;
        boolean oldVer = classEntry.getClassNode().version < 53;
        int acc = (isInterface && oldVer ? 1 : 2) | 4096 | (flag ? 8 : 0);
        MethodNode helper = new MethodNode(acc, text, textAlt, null, methodNode.exceptions != null ? methodNode.exceptions.toArray(new String[0]) : null);
        Map<LabelNode, LabelNode> labelMap = new HashMap<>();
        for (AbstractInsnNode a = methodNode.instructions.getFirst(); a != null; a = a.getNext()) {
            if (a instanceof LabelNode) {
                labelMap.put((LabelNode) a, new LabelNode());
            }
        }
        for (AbstractInsnNode a = methodNode.instructions.getFirst(); a != null; a = a.getNext()) {
            AbstractInsnNode cloned = this.resolveAbstractInsnNode(a, labelMap);
            if (cloned != null) {
                helper.instructions.add(cloned);
            }
        }
        if (methodNode.tryCatchBlocks != null) {
            for (TryCatchBlockNode tcb : methodNode.tryCatchBlocks) {
                LabelNode s = labelMap.get(tcb.start);
                LabelNode e = labelMap.get(tcb.end);
                LabelNode h = labelMap.get(tcb.handler);
                if (s != null && e != null && h != null) {
                    helper.tryCatchBlocks.add(new TryCatchBlockNode(s, e, h, tcb.type));
                }
            }
        }
        if (methodNode.localVariables != null) {
            for (LocalVariableNode lv : methodNode.localVariables) {
                LabelNode s = labelMap.get(lv.start);
                LabelNode e = labelMap.get(lv.end);
                if (s != null && e != null) {
                    helper.localVariables.add(new LocalVariableNode(lv.name, lv.desc, lv.signature, s, e, lv.index));
                }
            }
        }
        helper.maxStack = Math.max(methodNode.maxStack, 4);
        helper.maxLocals = methodNode.maxLocals;
        classEntry.registerFieldNode(helper);
        ObfuscationMemberRegistry.computeProcessTargetItem(classEntry.getName(), text, textAlt);
    }

    private int transformInstructions(MethodNode methodNode) {
        int count = 0;
        for (AbstractInsnNode insn = methodNode.instructions.getFirst(); insn != null; insn = insn.getNext()) {
            if (insn.getOpcode() >= 0) {
                count++;
            }
        }
        return count;
    }

    private Map<ClassMetadataEntry, List<MethodAccessFlags>> isInterfaceFlag() {
        Map<ClassMetadataEntry, List<MethodAccessFlags>> map = new HashMap<>();
        for (ClassMetadataEntry cls : this.main.classes.values()) {
            if ((cls.getClassNode().access & 512) != 0) {
                continue;
            }
            String origName = this.formatOutputText(cls.getName());
            if (this.main.getConfig().data.preInjection.enable && this.main.getNativeAssetRemapper() != null && this.main.getNativeAssetRemapper().computeMatchesTargetPattern(cls.getName())) {
                continue;
            }
            if (!this.filterMatcher.isOptionEnabled(origName)) {
                continue;
            }
            List<MethodAccessFlags> items = new ArrayList<>();
            for (MethodAccessFlags methodEntry : cls.getMethods()) {
                if (this.isEligibleMethodOrInsn(methodEntry) && this.isEligibleMethodOrInsn(cls, methodEntry) && this.filterMatcher.matchesMethodByName(origName, methodEntry.getMethodNode())) {
                    items.add(methodEntry);
                }
            }
            if (!items.isEmpty()) {
                map.put(cls, items);
            }
        }
        return map;
    }

    public void protectMethodsOrSkip() {
        if (!this.config.data.nativeConfig.enable) {
            AideLogger.warn("Method Protection requires native compilation. Skipping.");
        } else {
            AtomicInteger counter = new AtomicInteger(0);
            AtomicInteger atomicInteger = new AtomicInteger(0);
            AtomicInteger atomicIntegerAlt = new AtomicInteger(0);
            AtomicInteger atomicIntegerNext = new AtomicInteger(0);
            AtomicInteger atomicIntegerCur = new AtomicInteger(0);
            AtomicInteger atomicIntegerPrev = new AtomicInteger(0);
            AtomicInteger atomicIntegerExtra = new AtomicInteger(0);
            int count = this.config.data.parallelThreads;
            if (this.config.data.methodProtection.enable) {
                AideLogger.info("Starting Main Method protection...");
                List items = this.collectFromAccessor();
                TaskRetryExecutor.runTaskWithRetry(items, count, "MainProtect-main", (ClassMetadataEntry classEntry) -> {
                    try {
                        this.transformInstructionsAlt(classEntry);
                        counter.incrementAndGet();
                    } catch (Exception ex) {
                        AideLogger.warn("Failed to protect main method in {}: {}", classEntry.getName(), ex.getMessage());
                        this.computeProcessTargetItem("main_protect_failed", classEntry.getName() + "#main([Ljava/lang/String;)V — " + ex.getMessage());
                    }
                });
                AideLogger.info("Protected {} main method(s).", counter.get());
            }

            if (this.config.isClinitProtectionEnabled()) {
                AideLogger.info("Starting <clinit> protection...");
                Map map = this.resolveMethodAccessFlagsAlt();
                TaskRetryExecutor.runTaskWithRetry(new ArrayList<java.util.Map.Entry<ClassMetadataEntry, java.util.List<MethodAccessFlags>>>(map.entrySet()), count, "MainProtect-clinit", entry -> {
                    try {
                        this.protectClinit((ClassMetadataEntry) entry.getKey(), (MethodAccessFlags) entry.getValue());
                        atomicInteger.incrementAndGet();
                    } catch (Exception exAlt) {
                        AideLogger.debug("Skipping <clinit> in {}: {}", ((ClassMetadataEntry) entry.getKey()).getName(), exAlt.getMessage());
                        this.computeProcessTargetItem("clinit_protect_failed", ((ClassMetadataEntry) entry.getKey()).getName() + "#<clinit>()V — " + exAlt.getMessage());
                        atomicIntegerAlt.incrementAndGet();
                    }
                });
                AideLogger.info("Protected {} <clinit>(s), skipped {}.", atomicInteger.get(), atomicIntegerAlt.get());
            }

            if (this.config.isConstructorProtectionEnabled()) {
                AideLogger.info("Starting Constructor protection...");
                Map mapAlt = this.resolveMethodAccessFlags();
                TaskRetryExecutor.runTaskWithRetry(new ArrayList<java.util.Map.Entry<ClassMetadataEntry, java.util.List<MethodAccessFlags>>>(mapAlt.entrySet()), count, "MainProtect-ctor", entryAlt -> {
                    ClassMetadataEntry classEntryAlt = (ClassMetadataEntry) entryAlt.getKey();

                    for (MethodAccessFlags methodEntry : ((java.util.Collection<MethodAccessFlags>) (List) entryAlt.getValue())) {
                        try {
                            this.findInitCallOrThrow(classEntryAlt, methodEntry);
                            atomicIntegerNext.incrementAndGet();
                        } catch (IllegalStateException exNext) {
                            AideLogger.debug("Skipping constructor in {}: {}", classEntryAlt.getName(), exNext.getMessage());
                            atomicIntegerCur.incrementAndGet();
                        } catch (Exception exCur) {
                            AideLogger.debug("Skipping constructor in {}: {}", classEntryAlt.getName(), exCur.getMessage());
                            this.computeProcessTargetItem("ctor_protect_failed", classEntryAlt.getName() + "#<init>" + methodEntry.getMethodNode().desc + " — " + exCur.getMessage());
                            atomicIntegerCur.incrementAndGet();
                        }
                    }
                });
                AideLogger.info("Protected {} constructor(s), skipped {}.", atomicIntegerNext.get(), atomicIntegerCur.get());
            }

            if (this.config.data.methodProtection.protectOverrides) {
                AideLogger.info("Starting @Override Method protection...");
                Map mapNext = this.isInterfaceFlag();
                TaskRetryExecutor.runTaskWithRetry(new ArrayList<java.util.Map.Entry<ClassMetadataEntry, java.util.List<MethodAccessFlags>>>(mapNext.entrySet()), count, "MainProtect-ovr", entryNext -> {
                    ClassMetadataEntry classEntryNext = (ClassMetadataEntry) entryNext.getKey();

                    for (MethodAccessFlags methodEntryAlt : ((java.util.Collection<MethodAccessFlags>) (List) entryNext.getValue())) {
                        try {
                            this.logProtectedOverride(classEntryNext, methodEntryAlt);
                            atomicIntegerPrev.incrementAndGet();
                        } catch (Exception exPrev) {
                            AideLogger.debug("Skipping @Override method in {}: {}", classEntryNext.getName(), exPrev.getMessage());
                            this.computeProcessTargetItem("override_protect_failed", classEntryNext.getName() + "#" + methodEntryAlt.getMethodName() + methodEntryAlt.getMethodNode().desc + " — " + exPrev.getMessage());
                            atomicIntegerExtra.incrementAndGet();
                        }
                    }
                });
                AideLogger.info("Protected {} @Override method(s), skipped {}.", atomicIntegerPrev.get(), atomicIntegerExtra.get());
            }

            if (this.mainMethodsProtectedCount.get() > 0) {
                AideLogger.debug("MainMethodProtector: Skipped {} classes due to filter exclusion", this.mainMethodsProtectedCount.get());
            }

            if (this.initMethodsProtectedCount.get() > 0) {
                AideLogger.debug("MainMethodProtector: Skipped {} constructors/methods due to filter exclusion", this.initMethodsProtectedCount.get());
            }

            AideLogger.info("Protection summary: main={}, <clinit>={}, ctor={}, @Override={}", counter.get(), atomicInteger.get(), atomicIntegerNext.get(), atomicIntegerPrev.get());
            if (!this.failureReportsByReason.isEmpty()) {
                int intCount = 0;

                for (List list : this.failureReportsByReason.values()) {
                    intCount += list.size();
                }

                AideLogger.info("Protection report: {} entries across {} reasons (DEBUG for details)", intCount, this.failureReportsByReason.size());
                synchronized (this.failureReportsByReason) {
                    for (Entry entryCur : this.failureReportsByReason.entrySet()) {
                        AideLogger.debug("  [{}] x{}", entryCur.getKey(), ((List) entryCur.getValue()).size());

                        for (String text : ((java.util.Collection<java.lang.String>) (List) entryCur.getValue())) {
                            AideLogger.debug("      {}", text);
                        }
                    }
                }
            }
        }
    }

    private Map<ClassMetadataEntry, List<MethodAccessFlags>> resolveMethodAccessFlags() {
        HashMap map = new HashMap();

        for (ClassMetadataEntry classEntry : this.main.classes.values()) {
            String name = this.formatOutputText(classEntry.getName());
            if (!this.main.getConfig().data.preInjection.enable || this.main.getNativeAssetRemapper() == null || !this.main.getNativeAssetRemapper().computeMatchesTargetPattern(classEntry.getName())) {
                if (!this.filterMatcher.isOptionEnabled(name)) {
                    this.mainMethodsProtectedCount.incrementAndGet();
                } else {
                    ArrayList items = new ArrayList();

                    for (MethodAccessFlags methodEntry : classEntry.getMethods()) {
                        if (this.isStaticFlag(methodEntry) && this.isBridgeOrVolatileFlag(classEntry, methodEntry)) {
                            if (this.filterMatcher.matchesMethodByName(name, methodEntry.getMethodNode())) {
                                items.add(methodEntry);
                            } else {
                                this.initMethodsProtectedCount.incrementAndGet();
                            }
                        }
                    }

                    if (!items.isEmpty()) {
                        map.put(classEntry, items);
                    }
                }
            }
        }

        return map;
    }

    private void logProtectedOverride(ClassMetadataEntry context, MethodAccessFlags output) {
        MethodNode methodNode = output.getMethodNode();
        String descriptor = methodNode.desc;
        String text = this.formatOutputText(context, descriptor, "o" + this.classesProtectedCount.getAndIncrement());
        if (context.hasMethodWithName(text, descriptor) == null) {
            boolean flag = (methodNode.access & 8) != 0;
            boolean flagAlt = (context.getClassNode().access & 512) != 0;
            this.isInterfaceFlag(context, methodNode, text, descriptor, flag);
            this.rewriteBytecodeTarget(methodNode, context.getName(), text, descriptor, flag, flagAlt);
            AideLogger.debug("Protected @Override method in {}: {} {}", context.getName(), output.getMethodName(), descriptor);
        }
    }

    private boolean isEligibleMethodOrInsn(MethodNode methodNode, String text) {
        MainMethodProtector.StartNodeHolder split = this.transformInstructions(methodNode, text);
        if (split == null) {
            return false;
        }
        for (AbstractInsnNode cur = split.startNode; cur != null; cur = cur.getNext()) {
            int op = cur.getOpcode();
            if (op < 0 || op == 177) {
                continue;
            }
            if (op == 181 && cur instanceof org.objectweb.asm.tree.FieldInsnNode) {
                org.objectweb.asm.tree.FieldInsnNode fi = (org.objectweb.asm.tree.FieldInsnNode) cur;
                if (text.equals(fi.owner)) {
                    continue;
                }
            }
            if (!this.checkThresholdOrCondition(op)) {
                return false;
            }
        }
        return true;
    }

    private void transformInstructions(ClassMetadataEntry classEntry, MethodNode methodNode, String text, String textAlt) {
        MethodNode helper = new MethodNode(4106, text, textAlt, null, methodNode.exceptions != null ? methodNode.exceptions.toArray(new String[0]) : null);
        Map<LabelNode, LabelNode> labelMap = new HashMap<>();
        for (AbstractInsnNode a = methodNode.instructions.getFirst(); a != null; a = a.getNext()) {
            if (a instanceof LabelNode) {
                labelMap.put((LabelNode) a, new LabelNode());
            }
        }
        for (AbstractInsnNode a = methodNode.instructions.getFirst(); a != null; a = a.getNext()) {
            AbstractInsnNode cloned = this.resolveAbstractInsnNode(a, labelMap);
            if (cloned != null) {
                helper.instructions.add(cloned);
            }
        }
        if (methodNode.tryCatchBlocks != null) {
            for (TryCatchBlockNode tcb : methodNode.tryCatchBlocks) {
                LabelNode s = labelMap.get(tcb.start);
                LabelNode e = labelMap.get(tcb.end);
                LabelNode h = labelMap.get(tcb.handler);
                if (s != null && e != null && h != null) {
                    helper.tryCatchBlocks.add(new TryCatchBlockNode(s, e, h, tcb.type));
                }
            }
        }
        helper.maxStack = methodNode.maxStack;
        helper.maxLocals = methodNode.maxLocals;
        classEntry.registerFieldNode(helper);
        ObfuscationMemberRegistry.computeProcessTargetItem(classEntry.getName(), text, textAlt);
    }

    private int transformInstructions(AbstractInsnNode instruction, MethodNode methodNode) {
        int idx = 0;
        for (AbstractInsnNode cur = methodNode.instructions.getFirst(); cur != null; cur = cur.getNext()) {
            if (cur == instruction) {
                return idx;
            }
            if (cur.getOpcode() >= 0) {
                idx++;
            }
        }
        return -1;
    }

    private boolean checkThresholdOrCondition(int count) {
        return (count >= 0 && count <= 18)
                || (count >= 21 && count <= 25)
                || (count >= 46 && count <= 53)
                || (count >= 87 && count <= 131)
                || (count >= 133 && count <= 152)
                || count == 178
                || count == 180
                || count == 184
                || count == 192
                || count == 193;
    }

    private void computeProcessTargetItem(ClassMetadataEntry classEntry, MethodAccessFlags methodEntry, String text) {
        this.computeProcessTargetItem("init_split_failed_skipped", formatConstructorDescriptor(classEntry.getName(), methodEntry.getMethodNode().desc, text));
        AideLogger.debug("Skipping <init> in {}: {}", classEntry.getName(), text);
        throw new IllegalStateException();
    }

    private void computeProcessTargetItem(String text, String textAlt) {
        ((List<String>) this.failureReportsByReason.computeIfAbsent(text, createSynchronizedListMapper())).add(textAlt);
    }

    private void protectClinit(ClassMetadataEntry context, MethodAccessFlags output) {
        MethodNode methodNode = output.getMethodNode();
        String text = Main.runtimeMemberNames[2];
        String textAlt = this.formatOutputText(context, text, "s" + this.clinitMethodsProtectedCount.getAndIncrement());
        if (context.hasMethodWithName(textAlt, text) == null) {
            boolean flag = (context.getClassNode().access & 512) != 0;
            boolean flagAlt = context.getClassNode().version < 53;
            int count = flag && flagAlt ? 4105 : 4106;
            MethodNode methodNodeAlt = new MethodNode(count, textAlt, text, null, methodNode.exceptions != null ? methodNode.exceptions.toArray(new String[0]) : null);
            HashMap map = new HashMap();

            for (AbstractInsnNode idx = methodNode.instructions.getFirst(); idx != null; idx = idx.getNext()) {
                if (idx instanceof LabelNode) {
                    map.put((LabelNode) idx, new LabelNode());
                }
            }

            for (AbstractInsnNode idxAlt = methodNode.instructions.getFirst(); idxAlt != null; idxAlt = idxAlt.getNext()) {
                AbstractInsnNode abstractInsnNode = this.resolveAbstractInsnNode(idxAlt, map);
                if (abstractInsnNode != null) {
                    methodNodeAlt.instructions.add(abstractInsnNode);
                }
            }

            if (methodNode.tryCatchBlocks != null) {
                for (TryCatchBlockNode tryCatch : methodNode.tryCatchBlocks) {
                    LabelNode labelNode = (LabelNode) map.get(tryCatch.start);
                    LabelNode label = (LabelNode) map.get(tryCatch.end);
                    LabelNode labelAlt = (LabelNode) map.get(tryCatch.handler);
                    if (labelNode != null && label != null && labelAlt != null) {
                        methodNodeAlt.tryCatchBlocks.add(new TryCatchBlockNode(labelNode, label, labelAlt, tryCatch.type));
                    }
                }
            }

            if (methodNode.localVariables != null) {
                for (LocalVariableNode localVar : methodNode.localVariables) {
                    LabelNode labelNode = (LabelNode) map.get(localVar.start);
                    LabelNode label = (LabelNode) map.get(localVar.end);
                    if (labelNode != null && label != null) {
                        methodNodeAlt.localVariables.add(new LocalVariableNode(localVar.name, localVar.desc, localVar.signature, labelNode, label, localVar.index));
                    }
                }
            }

            methodNodeAlt.maxStack = Math.max(methodNode.maxStack, 4);
            methodNodeAlt.maxLocals = Math.max(methodNode.maxLocals, 1);
            context.registerFieldNode(methodNodeAlt);
            ObfuscationMemberRegistry.computeProcessTargetItem(context.getName(), textAlt, text);
            methodNode.instructions.clear();
            methodNode.tryCatchBlocks.clear();
            if (methodNode.localVariables != null) {
                methodNode.localVariables.clear();
            }

            methodNode.instructions.add(new MethodInsnNode(184, context.getName(), textAlt, text, flag));
            methodNode.instructions.add(new InsnNode(177));
            methodNode.maxStack = 0;
            methodNode.maxLocals = 0;
            AideLogger.debug("Protected <clinit> in {} -> {}", context.getName(), textAlt);
        }
    }

    private void rewriteBytecodeTarget(MethodNode methodNode, String text, String textAlt, String textNext) {
        methodNode.instructions.clear();
        methodNode.tryCatchBlocks.clear();
        if (methodNode.localVariables != null) {
            methodNode.localVariables.clear();
        }
        methodNode.instructions.add(new org.objectweb.asm.tree.VarInsnNode(25, 0));
        methodNode.instructions.add(new MethodInsnNode(184, text, textAlt, textNext, false));
        methodNode.instructions.add(new InsnNode(177));
        methodNode.maxStack = 1;
        methodNode.maxLocals = 1;
    }

    private boolean isEligibleMethodOrInsn(MethodNode methodNode) {
        if (methodNode.instructions == null) {
            return false;
        }
        for (AbstractInsnNode insn = methodNode.instructions.getFirst(); insn != null; insn = insn.getNext()) {
            if (insn.getOpcode() == 184 && insn instanceof MethodInsnNode && this.isOptionEnabled((MethodInsnNode) insn)) {
                return true;
            }
        }
        return false;
    }

    private boolean isEligibleMethodOrInsn(MethodAccessFlags methodEntry) {
        MethodNode mn = methodEntry.getMethodNode();
        if (mn.visibleAnnotations != null) {
            for (org.objectweb.asm.tree.AnnotationNode ann : mn.visibleAnnotations) {
                if ("Ljava/lang/Override;".equals(ann.desc)) {
                    return true;
                }
            }
        }
        return false;
    }

    private boolean isStaticFlag(ClassMetadataEntry classEntry, MethodNode methodNode) {
        Set<String> staticFinals = new java.util.HashSet<>();
        if (classEntry.getClassNode().fields != null) {
            for (org.objectweb.asm.tree.FieldNode fn : classEntry.getClassNode().fields) {
                if ((fn.access & 8) != 0 && (fn.access & 16) != 0) {
                    staticFinals.add(fn.name + ":" + fn.desc);
                }
            }
        }
        if (staticFinals.isEmpty()) {
            return false;
        }
        String owner = classEntry.getName();
        for (AbstractInsnNode insn = methodNode.instructions.getFirst(); insn != null; insn = insn.getNext()) {
            if (insn.getOpcode() == 179 && insn instanceof org.objectweb.asm.tree.FieldInsnNode) {
                org.objectweb.asm.tree.FieldInsnNode fi = (org.objectweb.asm.tree.FieldInsnNode) insn;
                if (owner.equals(fi.owner) && staticFinals.contains(fi.name + ":" + fi.desc)) {
                    return true;
                }
            }
        }
        return false;
    }

    private boolean isEligibleMethodOrInsnAlt(MethodNode methodNode) {
        int count = 0;
        for (AbstractInsnNode insn = methodNode.instructions.getFirst(); insn != null; insn = insn.getNext()) {
            int op = insn.getOpcode();
            if (op >= 0) {
                count++;
                if (op != 25 && op != 184 && op != 177) {
                    return false;
                }
                if (count > 3) {
                    return false;
                }
            }
        }
        return true;
    }

    private List<ClassMetadataEntry> collectFromAccessor() {
        ArrayList items = new ArrayList();

        for (ClassMetadataEntry classEntry : this.main.classes.values()) {
            String name = this.formatOutputText(classEntry.getName());
            if (!this.main.getConfig().data.preInjection.enable || this.main.getNativeAssetRemapper() == null || !this.main.getNativeAssetRemapper().computeMatchesTargetPattern(classEntry.getName())) {
                if (!this.filterMatcher.isOptionEnabled(name)) {
                    this.mainMethodsProtectedCount.incrementAndGet();
                } else {
                    for (MethodAccessFlags methodEntry : classEntry.getMethods()) {
                        if (this.isPublicFlag(methodEntry) && this.filterMatcher.matchesMethodByName(name, methodEntry.getMethodNode())) {
                            items.add(classEntry);
                            break;
                        }
                    }
                }
            }
        }

        return items;
    }

    private boolean isEligibleMethodOrInsn(TryCatchBlockNode tryBlock, AbstractInsnNode instruction, MethodNode methodNode) {
        boolean seenSplit = false;
        boolean seenStart = false;
        boolean seenEnd = false;
        boolean seenHandler = false;
        for (AbstractInsnNode cur = methodNode.instructions.getFirst(); cur != null; cur = cur.getNext()) {
            if (cur == instruction) {
                seenSplit = true;
            }
            if (seenSplit) {
                if (cur == tryBlock.start) {
                    seenStart = true;
                }
                if (cur == tryBlock.end) {
                    seenEnd = true;
                }
                if (cur == tryBlock.handler) {
                    seenHandler = true;
                }
            }
        }
        return seenStart && seenEnd && seenHandler;
    }

    private void transformInstructionsAlt(ClassMetadataEntry classEntry) {
        String desc = "([Ljava/lang/String;)V";
        for (MethodAccessFlags methodEntry : classEntry.getMethods()) {
            if (this.isPublicFlag(methodEntry)) {
                MethodNode mn = methodEntry.getMethodNode();
                if (this.isEligibleMethodOrInsnAlt(mn) || this.transformInstructions(mn) <= 3) {
                    return;
                }
                String helperName = this.formatOutputText(classEntry, desc, "m");
                if (classEntry.hasMethodWithName(helperName, desc) == null) {
                    this.transformInstructions(classEntry, mn, helperName, desc);
                    this.rewriteBytecodeTarget(mn, classEntry.getName(), helperName, desc);
                    AideLogger.info("Protected main method in class: {}", classEntry.getName());
                }
                return;
            }
        }
    }

    private boolean isOptionEnabled(MethodInsnNode methodInsn) {
        return ObfuscationMemberRegistry.computeMatchesTargetPattern(methodInsn.owner, methodInsn.name, methodInsn.desc);
    }

    private boolean isBridgeOrVolatileFlag(ClassMetadataEntry classEntry, MethodAccessFlags methodEntry) {
        MethodNode mn = methodEntry.getMethodNode();
        if ((mn.access & 64) != 0) {
            return false;
        }
        if (mn.instructions == null || this.transformInstructions(mn) <= 1) {
            return false;
        }
        if (this.isEligibleMethodOrInsn(mn)) {
            return false;
        }
        if (this.transformInstructions(classEntry).contains(mn.desc)) {
            return false;
        }
        return !this.isEligibleMethodOrInsn(mn, classEntry.getName());
    }

    private void findInitCallOrThrow(ClassMetadataEntry context, MethodAccessFlags output) {
        String descriptor = output.getMethodNode().desc;
        String text = this.formatOutputText(context, descriptor, "c" + this.overrideMethodsProtectedCount.getAndIncrement());
        if (context.hasMethodWithName(text, descriptor) == null) {
            MethodNode methodNode = output.getMethodNode();
            MainMethodProtector.StartNodeHolder entryName = this.transformInstructions(methodNode, context.getName());
            if (entryName == null) {
                this.computeProcessTargetItem(context, output, "no super()/this() call found");
            } else {
                entryName = this.isFinalFlag(context, methodNode, entryName);
                if (entryName == null) {
                    this.computeProcessTargetItem(context, output, "constructor body only contains final field writes");
                } else {
                    boolean booleanFlag = false;
                    int intCount = 0;
                    byte byteCount = 20;
                    MainMethodProtector.StartNodeHolder startNodeHolder = entryName;
                    MethodNode methodNodeAlt = null;

                    while (!booleanFlag && intCount < 20 && startNodeHolder != null) {
                        if (methodNodeAlt != null) {
                            context.getClassNode().methods.remove(methodNodeAlt);
                            methodNodeAlt = null;
                        }

                        try {
                            this.transformInstructions(context, methodNode, text, descriptor, startNodeHolder);
                            methodNodeAlt = context.hasMethodWithName(text, descriptor);
                            if (methodNodeAlt != null) {
                                Analyzer analyzer = new Analyzer<>(new BasicInterpreter());
                                analyzer.analyze(context.getName(), methodNodeAlt);
                                booleanFlag = true;
                                entryName = startNodeHolder;
                            }
                        } catch (AnalyzerException ex) {
                            intCount++;
                            AbstractInsnNode abstractInsnNode = startNodeHolder.startNode.getNext();

                            while (abstractInsnNode != null && abstractInsnNode.getOpcode() == -1) {
                                abstractInsnNode = abstractInsnNode.getNext();
                            }

                            startNodeHolder = abstractInsnNode != null ? new MainMethodProtector.StartNodeHolder(abstractInsnNode) : null;
                        }
                    }

                    if (!booleanFlag) {
                        if (methodNodeAlt != null) {
                            context.getClassNode().methods.remove(methodNodeAlt);
                        }

                        this.computeProcessTargetItem(context, output, "split-point search exhausted after " + intCount + " attempts");
                    } else {
                        this.transformInstructions(methodNode, context.getName(), text, descriptor, entryName);
                        AideLogger.debug("Protected constructor in {}: {}", context.getName(), descriptor);
                    }
                }
            }
        }
    }

    private AbstractInsnNode resolveAbstractInsnNode(AbstractInsnNode insn, Map<LabelNode, LabelNode> map) {
        if (insn instanceof LabelNode) {
            return map.get(insn);
        } else if (insn instanceof org.objectweb.asm.tree.FrameNode) {
            return null;
        } else if (insn instanceof org.objectweb.asm.tree.LineNumberNode) {
            org.objectweb.asm.tree.LineNumberNode ln = (org.objectweb.asm.tree.LineNumberNode) insn;
            return new org.objectweb.asm.tree.LineNumberNode(ln.line, map.get(ln.start));
        } else if (insn instanceof InsnNode) {
            return new InsnNode(insn.getOpcode());
        } else if (insn instanceof org.objectweb.asm.tree.IntInsnNode) {
            org.objectweb.asm.tree.IntInsnNode intInsn = (org.objectweb.asm.tree.IntInsnNode) insn;
            return new org.objectweb.asm.tree.IntInsnNode(intInsn.getOpcode(), intInsn.operand);
        } else if (insn instanceof org.objectweb.asm.tree.VarInsnNode) {
            org.objectweb.asm.tree.VarInsnNode vi = (org.objectweb.asm.tree.VarInsnNode) insn;
            return new org.objectweb.asm.tree.VarInsnNode(vi.getOpcode(), vi.var);
        } else if (insn instanceof org.objectweb.asm.tree.TypeInsnNode) {
            org.objectweb.asm.tree.TypeInsnNode ti = (org.objectweb.asm.tree.TypeInsnNode) insn;
            return new org.objectweb.asm.tree.TypeInsnNode(ti.getOpcode(), ti.desc);
        } else if (insn instanceof org.objectweb.asm.tree.FieldInsnNode) {
            org.objectweb.asm.tree.FieldInsnNode fi = (org.objectweb.asm.tree.FieldInsnNode) insn;
            return new org.objectweb.asm.tree.FieldInsnNode(fi.getOpcode(), fi.owner, fi.name, fi.desc);
        } else if (insn instanceof MethodInsnNode) {
            MethodInsnNode mi = (MethodInsnNode) insn;
            return new MethodInsnNode(mi.getOpcode(), mi.owner, mi.name, mi.desc, mi.itf);
        } else if (insn instanceof org.objectweb.asm.tree.InvokeDynamicInsnNode) {
            org.objectweb.asm.tree.InvokeDynamicInsnNode id = (org.objectweb.asm.tree.InvokeDynamicInsnNode) insn;
            return new org.objectweb.asm.tree.InvokeDynamicInsnNode(id.name, id.desc, id.bsm, id.bsmArgs);
        } else if (insn instanceof org.objectweb.asm.tree.JumpInsnNode) {
            org.objectweb.asm.tree.JumpInsnNode ji = (org.objectweb.asm.tree.JumpInsnNode) insn;
            return new org.objectweb.asm.tree.JumpInsnNode(ji.getOpcode(), map.getOrDefault(ji.label, new LabelNode()));
        } else if (insn instanceof org.objectweb.asm.tree.LdcInsnNode) {
            org.objectweb.asm.tree.LdcInsnNode ldcInsn = (org.objectweb.asm.tree.LdcInsnNode) insn;
            return new org.objectweb.asm.tree.LdcInsnNode(ldcInsn.cst);
        } else if (insn instanceof org.objectweb.asm.tree.IincInsnNode) {
            org.objectweb.asm.tree.IincInsnNode iincInsnNode = (org.objectweb.asm.tree.IincInsnNode) insn;
            return new org.objectweb.asm.tree.IincInsnNode(iincInsnNode.var, iincInsnNode.incr);
        } else if (insn instanceof org.objectweb.asm.tree.TableSwitchInsnNode) {
            org.objectweb.asm.tree.TableSwitchInsnNode ts = (org.objectweb.asm.tree.TableSwitchInsnNode) insn;
            LabelNode[] labels = new LabelNode[ts.labels.size()];
            for (int i = 0; i < ts.labels.size(); i++) {
                labels[i] = map.getOrDefault(ts.labels.get(i), new LabelNode());
            }
            return new org.objectweb.asm.tree.TableSwitchInsnNode(ts.min, ts.max, map.getOrDefault(ts.dflt, new LabelNode()), labels);
        } else if (insn instanceof org.objectweb.asm.tree.LookupSwitchInsnNode) {
            org.objectweb.asm.tree.LookupSwitchInsnNode ls = (org.objectweb.asm.tree.LookupSwitchInsnNode) insn;
            LabelNode[] labels = new LabelNode[ls.labels.size()];
            for (int i = 0; i < ls.labels.size(); i++) {
                labels[i] = map.getOrDefault(ls.labels.get(i), new LabelNode());
            }
            org.objectweb.asm.tree.LookupSwitchInsnNode copy = new org.objectweb.asm.tree.LookupSwitchInsnNode(
                    map.getOrDefault(ls.dflt, new LabelNode()),
                    new int[ls.keys.size()],
                    labels
            );
            copy.keys.addAll(ls.keys);
            return copy;
        } else if (insn instanceof org.objectweb.asm.tree.MultiANewArrayInsnNode) {
            org.objectweb.asm.tree.MultiANewArrayInsnNode ma = (org.objectweb.asm.tree.MultiANewArrayInsnNode) insn;
            return new org.objectweb.asm.tree.MultiANewArrayInsnNode(ma.desc, ma.dims);
        } else {
            return insn.clone(map);
        }
    }

    private boolean isEligibleMethodOrInsn(ClassMetadataEntry classEntry, MethodAccessFlags methodEntry) {
        MethodNode mn = methodEntry.getMethodNode();
        int acc = mn.access;
        if ((acc & 1024) != 0 || (acc & 256) != 0 || (acc & 4096) != 0 || (acc & 64) != 0) {
            return false;
        }
        String name = methodEntry.getMethodName();
        if (Main.runtimeMemberNames[1].equals(name) || Main.runtimeMemberNames[0].equals(name)) {
            return false;
        }
        if (this.transformInstructions(mn) <= 3) {
            return false;
        }
        return !this.isEligibleMethodOrInsnAlt(mn);
    }

    private MainMethodProtector.StartNodeHolder transformInstructions(MethodNode methodNode, String text) {
        int newDepth = 0;
        for (AbstractInsnNode cur = methodNode.instructions.getFirst(); cur != null; cur = cur.getNext()) {
            int op = cur.getOpcode();
            if (op == 187) {
                newDepth++;
            } else if (op == 183 && cur instanceof MethodInsnNode) {
                MethodInsnNode mi = (MethodInsnNode) cur;
                if (Main.runtimeMemberNames[1].equals(mi.name)) {
                    if (newDepth > 0) {
                        newDepth--;
                    } else {
                        AbstractInsnNode next = cur.getNext();
                        while (next != null && next.getOpcode() == -1) {
                            next = next.getNext();
                        }
                        return next != null ? new MainMethodProtector.StartNodeHolder(next) : null;
                    }
                }
            }
        }
        return null;
    }

    private boolean isPublicFlag(MethodAccessFlags output) {
        MethodNode mn = output.getMethodNode();
        return "main".equals(output.getMethodName())
                && "([Ljava/lang/String;)V".equals(mn.desc)
                && (mn.access & 1) != 0
                && (mn.access & 8) != 0;
    }

    private void rewriteBytecodeTarget(MethodNode methodNode, String text, String textAlt, String textNext, boolean flag, boolean flagAlt) {
        methodNode.instructions.clear();
        methodNode.tryCatchBlocks.clear();
        if (methodNode.localVariables != null) {
            methodNode.localVariables.clear();
        }
        int slot = 0;
        if (!flag) {
            methodNode.instructions.add(new org.objectweb.asm.tree.VarInsnNode(25, 0));
            slot = 1;
        }
        for (org.objectweb.asm.Type argType : org.objectweb.asm.Type.getArgumentTypes(textNext)) {
            methodNode.instructions.add(new org.objectweb.asm.tree.VarInsnNode(argType.getOpcode(21), slot));
            slot += argType.getSize();
        }
        methodNode.instructions.add(new MethodInsnNode(flag ? 184 : 183, text, textAlt, textNext, flagAlt));
        methodNode.instructions.add(new InsnNode(org.objectweb.asm.Type.getReturnType(textNext).getOpcode(172)));
        methodNode.maxStack = Math.max(slot + 1, 2);
        methodNode.maxLocals = slot;
    }

    private void transformInstructions(ClassMetadataEntry classEntry, MethodNode methodNode, String text, String textAlt, MainMethodProtector.StartNodeHolder startNodeHolder) {
        MethodNode helper = new MethodNode(4098, text, textAlt, null, methodNode.exceptions != null ? methodNode.exceptions.toArray(new String[0]) : null);
        Map<LabelNode, LabelNode> labelMap = new HashMap<>();
        for (AbstractInsnNode a = methodNode.instructions.getFirst(); a != null; a = a.getNext()) {
            if (a instanceof LabelNode) {
                labelMap.put((LabelNode) a, new LabelNode());
            }
        }
        int lastRealOp = -1;
        for (AbstractInsnNode a = startNodeHolder.startNode; a != null; a = a.getNext()) {
            AbstractInsnNode cloned = this.resolveAbstractInsnNode(a, labelMap);
            if (cloned != null) {
                helper.instructions.add(cloned);
                if (cloned.getOpcode() >= 0) {
                    lastRealOp = cloned.getOpcode();
                }
            }
        }
        if (lastRealOp < 172 || lastRealOp > 177) {
            helper.instructions.add(new InsnNode(177));
        }
        if (methodNode.tryCatchBlocks != null) {
            for (TryCatchBlockNode tcb : methodNode.tryCatchBlocks) {
                if (this.isEligibleMethodOrInsn(tcb, startNodeHolder.startNode, methodNode)) {
                    LabelNode s = labelMap.get(tcb.start);
                    LabelNode e = labelMap.get(tcb.end);
                    LabelNode h = labelMap.get(tcb.handler);
                    if (s != null && e != null && h != null) {
                        helper.tryCatchBlocks.add(new TryCatchBlockNode(s, e, h, tcb.type));
                    }
                }
            }
        }
        if (methodNode.localVariables != null) {
            for (LocalVariableNode lv : methodNode.localVariables) {
                LabelNode s = labelMap.get(lv.start);
                LabelNode e = labelMap.get(lv.end);
                if (s != null && e != null) {
                    helper.localVariables.add(new LocalVariableNode(lv.name, lv.desc, lv.signature, s, e, lv.index));
                }
            }
        }
        helper.maxStack = Math.max(methodNode.maxStack, 4);
        helper.maxLocals = methodNode.maxLocals;
        classEntry.registerFieldNode(helper);
        ObfuscationMemberRegistry.computeProcessTargetItem(classEntry.getName(), text, textAlt);
    }

    private boolean isStaticFlag(MethodAccessFlags methodEntry) {
        return Main.runtimeMemberNames[1].equals(methodEntry.getMethodName()) && (methodEntry.getMethodNode().access & 8) == 0;
    }

    private record StartNodeHolder(AbstractInsnNode startNode) {


        /* Recovered signature: body stripped from the protected build. */
        static java.lang.String formatRecordString(MainMethodProtector.StartNodeHolder startNodeHolder) {
            return startNodeHolder.toString();
        }

        /* Recovered signature: body stripped from the protected build. */
        static boolean checkRecordEquals(MainMethodProtector.StartNodeHolder startNodeHolder, java.lang.Object obj) {
            return startNodeHolder.equals(obj);
        }
    }
}
