package dev.aide.pass.bytecode;

import dev.aide.Main;
import dev.aide.ObfuscatorConfig;
import dev.aide.model.ClassMetadataEntry;
import dev.aide.model.HierarchyClassWriter;
import dev.aide.util.AideLogger;
import dev.aide.util.AntWildcardMatcher;
import dev.aide.util.TaskRetryExecutor;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.AnalyzerException;
import org.objectweb.asm.tree.analysis.BasicInterpreter;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

public class LocalVarTypeConfuserPass {
    private final ObfuscatorConfig config;
    private final AntWildcardMatcher filterMatcher;
    private final Main main;
    private final SecureRandom secureRandom = new SecureRandom();

    public LocalVarTypeConfuserPass(Main obfuscator) {
        this.main = obfuscator;
        this.config = obfuscator.getConfig();
        this.filterMatcher = AntWildcardMatcher.resolveAntWildcardMatcher(this.config.data.filters, this.config.data.localVarTypeConfuser.filters, true);
        this.noOpPassHook(obfuscator);
    }

    /* Restored from BootstrapMethods #2 of aide/ILi/OiL -> lambda$confuseMethod$2: new HashSet, areturn. */
    static java.util.function.Function createEmptySetMapper() {
        return ignored -> new java.util.HashSet<>();
    }

    /* Restored from BootstrapMethods #3: Integer.sum:(II)I. */
    static java.util.function.BiFunction getIntegerSum() {
        return (java.util.function.BiFunction<Integer, Integer, Integer>) Integer::sum;
    }

    private int computeIntResult(MethodNode methodNode) {
        int max = 0;
        for (org.objectweb.asm.tree.LocalVariableNode lv : methodNode.localVariables) {
            int end = lv.index + ("J".equals(lv.desc) || "D".equals(lv.desc) ? 2 : 1);
            if (end > max) {
                max = end;
            }
        }
        return max;
    }

    private Set<Integer> createEmptyIntSet(MethodNode methodNode) {
        Set<Integer> res = new java.util.HashSet<>();
        for (org.objectweb.asm.tree.AbstractInsnNode insn = methodNode.instructions.getFirst(); insn != null; insn = insn.getNext()) {
            if (insn instanceof org.objectweb.asm.tree.IincInsnNode) {
                res.add(((org.objectweb.asm.tree.IincInsnNode) insn).var);
            }
        }
        return res;
    }

    private int computeIntResult(ClassNode classNode, MethodNode methodNode) throws AnalyzerException {
        int paramSlots = this.isStaticFlag(methodNode);
        Set<Integer> usedSlots = this.resolveInteger(methodNode);
        Set<Integer> iincSlots = this.createEmptyIntSet(methodNode);
        Analyzer<org.objectweb.asm.tree.analysis.BasicValue> analyzer = new Analyzer<>(new BasicInterpreter());
        org.objectweb.asm.tree.analysis.Frame<org.objectweb.asm.tree.analysis.BasicValue>[] frames = analyzer.analyze(classNode.name, methodNode);
        java.util.Map<Integer, Set<org.objectweb.asm.tree.analysis.BasicValue>> slotTypes = new java.util.HashMap<>();
        org.objectweb.asm.tree.AbstractInsnNode[] insnArr = methodNode.instructions.toArray();
        for (int i = 0; i < insnArr.length; i++) {
            org.objectweb.asm.tree.analysis.Frame<org.objectweb.asm.tree.analysis.BasicValue> fr = frames[i];
            if (fr == null) {
                continue;
            }
            for (int s = paramSlots; s < fr.getLocals(); s++) {
                org.objectweb.asm.tree.analysis.BasicValue val = fr.getLocal(s);
                if (val != null && val != org.objectweb.asm.tree.analysis.BasicValue.UNINITIALIZED_VALUE) {
                    ((Set<org.objectweb.asm.tree.analysis.BasicValue>) slotTypes.computeIfAbsent(s, createEmptySetMapper())).add(val);
                }
            }
        }
        java.util.List<Integer> candidates = new ArrayList<>();
        for (java.util.Map.Entry<Integer, Set<org.objectweb.asm.tree.analysis.BasicValue>> e : slotTypes.entrySet()) {
            int slot = e.getKey();
            Set<org.objectweb.asm.tree.analysis.BasicValue> types = e.getValue();
            if (types.size() == 1
                    && types.contains(org.objectweb.asm.tree.analysis.BasicValue.INT_VALUE)
                    && !iincSlots.contains(slot)
                    && !usedSlots.contains(slot + 1)) {
                candidates.add(slot);
            }
        }
        if (candidates.isEmpty()) {
            return 0;
        }
        java.util.Collections.sort(candidates);
        java.util.Collections.shuffle(candidates, this.secureRandom);
        int limit = Math.min(this.config.data.localVarTypeConfuser.maxPromotions, Math.max(1, (int) (candidates.size() * this.config.data.localVarTypeConfuser.ratio)));
        Set<Integer> promoted = new java.util.HashSet<>();
        for (int slot : candidates) {
            if (promoted.size() >= limit) {
                break;
            }
            if (usedSlots.contains(slot + 1)) {
                continue;
            }
            promoted.add(slot);
            usedSlots.add(slot + 1);
        }
        if (promoted.isEmpty()) {
            methodNode.maxLocals = Math.max(methodNode.maxLocals, this.computeIntResult(methodNode) + 1);
            return 0;
        }
        for (org.objectweb.asm.tree.AbstractInsnNode insn : insnArr) {
            if (insn instanceof org.objectweb.asm.tree.VarInsnNode) {
                org.objectweb.asm.tree.VarInsnNode vi = (org.objectweb.asm.tree.VarInsnNode) insn;
                if (promoted.contains(vi.var)) {
                    if (vi.getOpcode() == 21) {
                        vi.setOpcode(22);
                        methodNode.instructions.insert(vi, new org.objectweb.asm.tree.InsnNode(136));
                    } else if (vi.getOpcode() == 54) {
                        methodNode.instructions.insertBefore(vi, new org.objectweb.asm.tree.InsnNode(133));
                        vi.setOpcode(55);
                    }
                }
            }
        }
        if (methodNode.localVariables != null) {
            for (org.objectweb.asm.tree.LocalVariableNode lv : methodNode.localVariables) {
                if (promoted.contains(lv.index) && "I".equals(lv.desc)) {
                    lv.desc = "J";
                }
            }
        }
        this.noOpPassHook(methodNode, promoted);
        methodNode.maxLocals = Math.max(methodNode.maxLocals, this.computeIntResult(methodNode) + 1);
        return promoted.size();
    }

    private Set<Integer> resolveInteger(MethodNode methodNode) {
        Set<Integer> used = new java.util.HashSet<>();
        for (org.objectweb.asm.tree.LocalVariableNode lv : methodNode.localVariables) {
            used.add(lv.index);
            if ("J".equals(lv.desc) || "D".equals(lv.desc)) {
                used.add(lv.index + 1);
            }
        }
        return used;
    }

    private void noOpPassHook(MethodNode methodNode, Set<Integer> keys) {
        // observed to have no side effects on any Java-visible surface
    }

    private int isStaticFlag(MethodNode methodNode) {
        int slots = (methodNode.access & 8) == 0 ? 1 : 0;
        for (org.objectweb.asm.Type arg : org.objectweb.asm.Type.getArgumentTypes(methodNode.desc)) {
            slots += arg.getSize();
        }
        return slots;
    }

    public void analyzeFrameAndMore() {
        AideLogger.info("Starting Local Variable Type Confuser...");
        AtomicInteger counter = new AtomicInteger(0);
        AtomicInteger atomicInteger = new AtomicInteger(0);
        ConcurrentHashMap map = new ConcurrentHashMap();
        ArrayList<ClassMetadataEntry> items = new ArrayList<>(this.main.getClasses().values());
        TaskRetryExecutor.runTaskWithRetry(
                items,
                this.config.data.parallelThreads,
                "LocalVarTypeConfuser",
                classEntry -> {
                    if (!classEntry.getLibraryClass()) {
                        if (this.filterMatcher.isOptionEnabled(classEntry)) {
                            ClassNode classNodeAlt = classEntry.getClassNode();
                            boolean booleanFlag = false;

                            for (MethodNode methodNode : classNodeAlt.methods) {
                                if ((methodNode.access & 1024) == 0
                                        && (methodNode.access & 256) == 0
                                        && methodNode.instructions != null
                                        && methodNode.instructions.size() != 0
                                        && methodNode.localVariables != null
                                        && !methodNode.localVariables.isEmpty()) {
                                    try {
                                        int count = this.computeIntResult(classNodeAlt, methodNode);
                                        if (count > 0) {
                                            booleanFlag = true;
                                            atomicInteger.addAndGet(count);
                                        }
                                    } catch (Exception ex) {
                                        AideLogger.debug("Skipping method {}.{}{}: {}", classNodeAlt.name, methodNode.name, methodNode.desc, ex.getMessage());
                                    }
                                }
                            }

                            if (booleanFlag) {
                                try {
                                    HierarchyClassWriter rawBytes = new HierarchyClassWriter(3, text -> {
                                        ClassMetadataEntry classEntryAlt = this.main.getClasses().get(text);
                                        return classEntryAlt != null ? classEntryAlt.toByteArray() : null;
                                    });
                                    classNodeAlt.accept(rawBytes);
                                    byte[] rawBytesAlt = rawBytes.toByteArray();
                                    Analyzer analyzer = new Analyzer<>(new BasicInterpreter());
                                    ClassReader cr = new ClassReader(rawBytesAlt);
                                    ClassNode classNode = new ClassNode();
                                    cr.accept(classNode, 0);

                                    for (MethodNode methodNodeAlt : classNode.methods) {
                                        if ((methodNodeAlt.access & 1280) == 0) {
                                            analyzer.analyze(classNode.name, methodNodeAlt);
                                        }
                                    }

                                    ClassMetadataEntry classEntryNext = ClassMetadataEntry.createClassAnalyzer(cr, rawBytesAlt);
                                    classEntryNext.getClassNode().version = classNodeAlt.version;
                                    map.put(classEntry.getName(), classEntryNext);
                                    counter.incrementAndGet();
                                } catch (AnalyzerException exAlt) {
                                    AideLogger.warn("Type confuser verification failed for {}, reverting: {}", classNodeAlt.name, exAlt.getMessage());
                                } catch (Exception exNext) {
                                    AideLogger.warn("Type confuser failed for {}: {}", classNodeAlt.name, exNext.getMessage());
                                }
                            }
                        }
                    }
                }
        );
        this.main.getClasses().putAll(map);
        AideLogger.info("Local Variable Type Confuser completed. Classes: {}, Variables promoted: {}", counter.get(), atomicInteger.get());
    }

    private void noOpPassHook(Main aideObfuscator) {
        // observed to have no side effects on any Java-visible surface
    }
}
