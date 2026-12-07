package dev.aide.pass.bytecode;

import dev.aide.Main;
import dev.aide.ObfuscatorConfig;
import dev.aide.model.ClassMetadataEntry;
import dev.aide.model.HierarchyClassWriter;
import dev.aide.util.AideLogger;
import dev.aide.util.AntWildcardMatcher;
import dev.aide.util.TaskRetryExecutor;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

public class JunkCodeInjectionPass {
    private final Main main;
    private final SecureRandom secureRandom = new SecureRandom();
    private final AntWildcardMatcher filterMatcher;
    private final ObfuscatorConfig config;
    private final Map<String, String> mappings;

    public JunkCodeInjectionPass(Main obfuscator) {
        this.main = obfuscator;
        this.config = obfuscator.getConfig();
        this.filterMatcher = AntWildcardMatcher.resolveAntWildcardMatcher(this.config.data.filters, this.config.data.junkCode.filters, true);
        this.mappings = new HashMap<>();
        this.noOpPassHook(obfuscator);
    }

    static String formatOutputText(java.lang.String text, java.lang.String textAlt) {
        return "abc" + text;
    }

    private boolean isAbstractFlag(MethodNode methodNode) {
        if (Main.runtimeMemberNames[0].equals(methodNode.name) || Main.runtimeMemberNames[1].equals(methodNode.name)) {
            return true;
        }
        return (methodNode.access & 1024) != 0 || (methodNode.access & 256) != 0;
    }

    private boolean isStaticFlag(String text, MethodNode methodNode) {
        if ((methodNode.access & 8) == 0) {
            return false;
        }
        if (!methodNode.desc.endsWith("V")) {
            return false;
        }
        if (methodNode.desc.indexOf('L') >= 0 || methodNode.desc.indexOf('[') >= 0) {
            return false;
        }
        for (AbstractInsnNode insn = methodNode.instructions.getFirst(); insn != null; insn = insn.getNext()) {
            if (insn instanceof org.objectweb.asm.tree.MethodInsnNode) {
                org.objectweb.asm.tree.MethodInsnNode min = (org.objectweb.asm.tree.MethodInsnNode) insn;
                if (min.getOpcode() == 184 && min.owner.equals(text) && min.name.equals(methodNode.name) && min.desc.equals(methodNode.desc)) {
                    return true;
                }
            }
        }
        return false;
    }

    private AbstractInsnNode resolveAbstractInsnNode(AbstractInsnNode instruction) {
        while (instruction != null
                && (instruction instanceof org.objectweb.asm.tree.LabelNode
                || instruction instanceof org.objectweb.asm.tree.FrameNode
                || instruction.getOpcode() == 0)) {
            instruction = instruction.getNext();
        }
        return instruction;
    }

    public void collectFromAccessor() {
        if (this.config.data.flag) {
            AideLogger.info("Starting junk code injection...");
            AtomicInteger counter = new AtomicInteger(0);
            AtomicInteger atomicInteger = new AtomicInteger(0);
            ConcurrentHashMap map = new ConcurrentHashMap();
            ArrayList<ClassMetadataEntry> items = new ArrayList<>(this.main.getClasses().values());
            TaskRetryExecutor.runTaskWithRetry(items, this.config.data.parallelThreads, "JunkCode", classEntry -> {
                if (this.computeMatchesTargetPattern(classEntry)) {
                    ClassNode classNode = classEntry.getClassNode();
                    boolean booleanFlag = false;

                    for (MethodNode methodNode : classNode.methods) {
                        if (!this.isAbstractFlag(methodNode) && methodNode.instructions != null && methodNode.instructions.size() >= 5 && !this.isStaticFlag(classNode.name, methodNode)) {
                            this.noOpPassHook(methodNode, classNode.name);
                            booleanFlag = true;
                            counter.incrementAndGet();
                        }
                    }

                    if (booleanFlag) {
                        HierarchyClassWriter rawBytes = new HierarchyClassWriter(3, text -> {
                            ClassMetadataEntry classEntryAlt = this.main.getClasses().get(text);
                            return classEntryAlt != null ? classEntryAlt.toByteArray() : null;
                        });
                        classNode.accept(rawBytes);
                        byte[] rawBytesAlt = rawBytes.toByteArray();
                        ClassMetadataEntry classReader = ClassMetadataEntry.createClassAnalyzer(new ClassReader(rawBytesAlt), rawBytesAlt);
                        classReader.getClassNode().version = classNode.version;
                        map.put(classEntry.getName(), classReader);
                        atomicInteger.incrementAndGet();
                    }
                }
            });
            this.main.getClasses().putAll(map);
            AideLogger.info("Junk code injection completed. Classes: {}, Methods: {}", atomicInteger.get(), counter.get());
        }
    }

    private boolean computeMatchesTargetPattern(ClassMetadataEntry classEntry) {
        String name = classEntry.getName();
        if (name.startsWith("java/") || name.startsWith("javax/") || name.startsWith("sun/") || name.startsWith("jdk/")) {
            return false;
        }
        if (this.main.getConfig().data.preInjection.enable && this.main.getNativeAssetRemapper() != null && this.main.getNativeAssetRemapper().computeMatchesTargetPattern(name)) {
            return false;
        }
        String origName = this.mappings.getOrDefault(name, name);
        int dollar = name.indexOf(Main.runtimeMemberNames[3]);
        if (dollar > 0 && !this.mappings.containsKey(name)) {
            String outer = name.substring(0, dollar);
            String outerOrig = this.mappings.get(outer);
            if (outerOrig != null) {
                origName = outerOrig + name.substring(dollar);
            }
        }
        return this.filterMatcher.isOptionEnabled(origName);
    }

    private void noOpPassHook(MethodNode methodNode, String text) {
        // observed to have no side effects on any Java-visible surface
    }

    private void noOpPassHook(Main aideObfuscator) {
        // observed to have no side effects on any Java-visible surface
    }
}
