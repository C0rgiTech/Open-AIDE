package dev.aide.pass.bytecode;

import dev.aide.Main;
import dev.aide.ObfuscatorConfig;
import dev.aide.model.ClassMetadataEntry;
import dev.aide.model.HierarchyClassWriter;
import dev.aide.util.AideLogger;
import dev.aide.util.AntWildcardMatcher;
import dev.aide.util.TaskRetryExecutor;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.*;

import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

public class StringConcatRewriter {
    private static final String BUFFER = "java/lang/StringBuffer";
    private static final String BUILDER = "java/lang/StringBuilder";
    private final Main main;
    private final ObfuscatorConfig config;
    private final AntWildcardMatcher filterMatcher;

    public StringConcatRewriter(Main obfuscator) {
        this.main = obfuscator;
        this.config = obfuscator.getConfig();
        this.filterMatcher = AntWildcardMatcher.resolveAntWildcardMatcher(this.config.data.filters, this.config.data.stringConcat.filters, true);
        this.noOpPassHook(obfuscator);
    }

    static String formatOutputTextAlt(java.lang.String text) {
        return "(Ljava/lang/String;)L" + text + ";";
    }

    static String emitUnsignedNegate(java.lang.String text) {
        return "(Ljava/lang/String;)L" + text + ";";
    }

    static String emitMbaExpression(java.lang.String text) {
        return "(II)L" + text + ";";
    }

    static String formatOutputText(java.lang.String text) {
        return "(Ljava/lang/String;)L" + text + ";";
    }

    static String formatOutputTextSecondary(java.lang.String text) {
        return "(Ljava/lang/String;)L" + text + ";";
    }

    private boolean checkThresholdOrCondition(MethodNode methodNode, String text, Set<StringConcatRewriter.MutationStrategy> set) {
        List<StringConcatRewriter.ConcatChainMatch> chains = this.transformInstructions(methodNode);
        if (chains.isEmpty()) {
            return false;
        }
        Random rng = new Random(((long) methodNode.name.hashCode() << 32) ^ (long) text.hashCode());
        double ratio = this.config.data.stringConcat.ratio;
        boolean flag = false;
        for (StringConcatRewriter.ConcatChainMatch chain : chains) {
            if (chain.entries.isEmpty()) {
                continue;
            }
            if (rng.nextDouble() > ratio) {
                continue;
            }
            StringConcatRewriter.MutationStrategy strategy = this.resolveMutationStrategy(rng, set);
            if (this.isEligibleMethodOrInsn(methodNode, chain, strategy, rng)) {
                flag = true;
            }
        }
        return flag;
    }

    private StringConcatRewriter.MutationStrategy resolveMutationStrategy(Random random, Set<StringConcatRewriter.MutationStrategy> set) {
        List<StringConcatRewriter.MutationStrategy> list = new ArrayList<>(set);
        return list.get(random.nextInt(list.size()));
    }

    private AbstractInsnNode transformInstructions(AbstractInsnNode insn) {
        AbstractInsnNode cur = insn;
        while (cur != null && (cur instanceof org.objectweb.asm.tree.LabelNode
                || cur instanceof org.objectweb.asm.tree.LineNumberNode
                || cur instanceof org.objectweb.asm.tree.FrameNode)) {
            cur = cur.getNext();
        }
        return cur;
    }

    private boolean isEligibleMethodOrInsn(MethodNode methodNode, StringConcatRewriter.ConcatChainMatch concatChainMatch, Random random) {
        int len = 2 + random.nextInt(5);
        StringBuilder sb = new StringBuilder(len);
        for (int i = 0; i < len; i++) {
            sb.append((char) (97 + random.nextInt(26)));
        }
        String junk = sb.toString();
        InsnList before = new InsnList();
        before.add(new InsnNode(89));
        before.add(new MethodInsnNode(182, concatChainMatch.nameOrTag, "length", "()I", false));
        before.add(new InsnNode(95));
        before.add(new org.objectweb.asm.tree.LdcInsnNode(junk));
        before.add(new MethodInsnNode(182, concatChainMatch.nameOrTag, "append", "(Ljava/lang/String;)L" + concatChainMatch.nameOrTag + ";", false));
        methodNode.instructions.insertBefore(concatChainMatch.stateValueTertiary, before);

        InsnList after = new InsnList();
        after.add(new InsnNode(95));
        after.add(new InsnNode(3));
        after.add(new InsnNode(95));
        after.add(new MethodInsnNode(182, "java/lang/String", "substring", "(II)Ljava/lang/String;", false));
        methodNode.instructions.insert(concatChainMatch.stateValueTertiary, after);
        return true;
    }

    private List<StringConcatRewriter.ConcatChainMatch> transformInstructions(MethodNode methodNode) {
        List<StringConcatRewriter.ConcatChainMatch> list = new ArrayList<>();
        for (AbstractInsnNode insn = methodNode.instructions.getFirst(); insn != null; insn = insn.getNext()) {
            if (insn.getOpcode() == 187 && insn instanceof TypeInsnNode) {
                TypeInsnNode tn = (TypeInsnNode) insn;
                if ("java/lang/StringBuilder".equals(tn.desc) || "java/lang/StringBuffer".equals(tn.desc)) {
                    StringConcatRewriter.ConcatChainMatch chain = this.transformInstructions(tn);
                    if (chain != null) {
                        list.add(chain);
                    }
                }
            }
        }
        return list;
    }

    private Set<StringConcatRewriter.MutationStrategy> resolveMutationStrategy() {
        java.util.EnumSet<StringConcatRewriter.MutationStrategy> set = java.util.EnumSet.noneOf(StringConcatRewriter.MutationStrategy.class);
        for (String s : this.config.data.stringConcat.strategies) {
            try {
                set.add(StringConcatRewriter.MutationStrategy.valueOf(s.toUpperCase()));
            } catch (IllegalArgumentException ignored) {
            }
        }
        if (set.isEmpty()) {
            set.addAll(java.util.EnumSet.of(
                    StringConcatRewriter.MutationStrategy.FAKE_APPEND,
                    StringConcatRewriter.MutationStrategy.CHAIN_SPLIT,
                    StringConcatRewriter.MutationStrategy.CONST_SPLIT
            ));
        }
        return set;
    }

    private boolean isAbstractFlag(MethodNode methodNode) {
        if (Main.runtimeMemberNames[0].equals(methodNode.name) || Main.runtimeMemberNames[1].equals(methodNode.name)) {
            return true;
        }
        return (methodNode.access & 1024) != 0 || (methodNode.access & 256) != 0;
    }

    private void rewriteBytecodeTarget(InsnList instructions, int count) {
        if (count >= -1 && count <= 5) {
            instructions.add(new InsnNode(3 + count));
        } else if (count >= -128 && count <= 127) {
            instructions.add(new org.objectweb.asm.tree.IntInsnNode(16, count));
        } else if (count >= -32768 && count <= 32767) {
            instructions.add(new org.objectweb.asm.tree.IntInsnNode(17, count));
        } else {
            instructions.add(new org.objectweb.asm.tree.LdcInsnNode(count));
        }
    }

    private boolean computeMatchesTargetPattern(String text) {
        if (text.startsWith("java/") || text.startsWith("javax/") || text.startsWith("sun/") || text.startsWith("jdk/")) {
            return true;
        }
        return this.main.getConfig().data.preInjection.enable && this.main.getNativeAssetRemapper() != null && this.main.getNativeAssetRemapper().computeMatchesTargetPattern(text);
    }

    private StringConcatRewriter.ConcatChainMatch transformInstructions(TypeInsnNode typeInsn) {
        String owner = typeInsn.desc;
        AbstractInsnNode n1 = this.transformInstructions(typeInsn.getNext());
        if (!(n1 instanceof InsnNode) || n1.getOpcode() != 89) {
            return null;
        }
        AbstractInsnNode n2 = this.transformInstructions(n1.getNext());
        if (!(n2 instanceof MethodInsnNode)) {
            return null;
        }
        MethodInsnNode init = (MethodInsnNode) n2;
        if (init.getOpcode() != 183 || !owner.equals(init.owner) || !Main.runtimeMemberNames[1].equals(init.name)) {
            return null;
        }
        StringConcatRewriter.ConcatChainMatch chain = new StringConcatRewriter.ConcatChainMatch();
        chain.stateValue = typeInsn;
        chain.stateValueQuaternary = (InsnNode) n1;
        chain.stateValueSecondary = init;
        chain.nameOrTag = owner;
        AbstractInsnNode cur = this.transformInstructions(init.getNext());
        while (cur != null) {
            if (!(cur instanceof MethodInsnNode)) {
                return null;
            }
            MethodInsnNode m = (MethodInsnNode) cur;
            if (!owner.equals(m.owner)) {
                return null;
            }
            if ("append".equals(m.name)) {
                chain.entries.add(m);
                cur = this.transformInstructions(cur.getNext());
            } else if ("toString".equals(m.name)) {
                chain.stateValueTertiary = m;
                return chain;
            } else {
                return null;
            }
        }
        return null;
    }

    private boolean computeMatchesTargetPattern(MethodNode methodNode, StringConcatRewriter.ConcatChainMatch concatChainMatch) {
        String target = "java/lang/StringBuilder".equals(concatChainMatch.nameOrTag) ? "java/lang/StringBuffer" : "java/lang/StringBuilder";
        concatChainMatch.stateValue.desc = target;
        concatChainMatch.stateValueSecondary.owner = target;
        for (MethodInsnNode m : concatChainMatch.entries) {
            m.owner = target;
            m.desc = m.desc.replace(concatChainMatch.nameOrTag, target);
        }
        concatChainMatch.stateValueTertiary.owner = target;
        return true;
    }

    private boolean isEligibleMethodOrInsn(MethodNode methodNode, StringConcatRewriter.ConcatChainMatch concatChainMatch, StringConcatRewriter.MutationStrategy mutationStrategy, Random random) {
        switch (mutationStrategy) {
            case FAKE_APPEND: {
                String junk = this.formatOutputText(random);
                InsnList insns = new InsnList();
                insns.add(new org.objectweb.asm.tree.LdcInsnNode(junk));
                insns.add(new MethodInsnNode(182, concatChainMatch.nameOrTag, "append", "(Ljava/lang/String;)L" + concatChainMatch.nameOrTag + ";", false));
                insns.add(new InsnNode(89));
                insns.add(new MethodInsnNode(182, concatChainMatch.nameOrTag, "length", "()I", false));
                insns.add(new InsnNode(89));
                this.rewriteBytecodeTarget(insns, junk.length());
                insns.add(new InsnNode(100));
                insns.add(new InsnNode(95));
                insns.add(new MethodInsnNode(182, concatChainMatch.nameOrTag, "delete", "(II)L" + concatChainMatch.nameOrTag + ";", false));
                methodNode.instructions.insertBefore(concatChainMatch.stateValueTertiary, insns);
                return true;
            }
            case BUILDER_SWAP:
                return this.computeMatchesTargetPattern(methodNode, concatChainMatch);
            case CHAIN_SPLIT: {
                if (concatChainMatch.entries.size() < 2) {
                    return false;
                }
                int idx = 1 + random.nextInt(concatChainMatch.entries.size() - 1);
                MethodInsnNode target = concatChainMatch.entries.get(idx);
                InsnList insns = new InsnList();
                insns.add(new MethodInsnNode(182, concatChainMatch.nameOrTag, "toString", "()Ljava/lang/String;", false));
                insns.add(new TypeInsnNode(187, concatChainMatch.nameOrTag));
                insns.add(new InsnNode(90));
                insns.add(new InsnNode(95));
                insns.add(new MethodInsnNode(183, concatChainMatch.nameOrTag, "<init>", "(Ljava/lang/String;)V", false));
                methodNode.instructions.insertBefore(target, insns);
                return true;
            }
            case TOSTRING_TRUNCATE:
                return this.isEligibleMethodOrInsn(methodNode, concatChainMatch, random);
            case CONST_SPLIT: {
                for (MethodInsnNode app : concatChainMatch.entries) {
                    if (!("(Ljava/lang/String;)L" + concatChainMatch.nameOrTag + ";").equals(app.desc)) {
                        continue;
                    }
                    AbstractInsnNode prev = app.getPrevious();
                    if (prev instanceof org.objectweb.asm.tree.LdcInsnNode) {
                        org.objectweb.asm.tree.LdcInsnNode ldc = (org.objectweb.asm.tree.LdcInsnNode) prev;
                        if (ldc.cst instanceof String) {
                            String s = (String) ldc.cst;
                            if (s.length() >= 4) {
                                int split = 1 + random.nextInt(s.length() - 2);
                                ldc.cst = s.substring(0, split);
                                InsnList extra = new InsnList();
                                extra.add(new org.objectweb.asm.tree.LdcInsnNode(s.substring(split)));
                                extra.add(new MethodInsnNode(182, concatChainMatch.nameOrTag, "append", app.desc, false));
                                methodNode.instructions.insert(app, extra);
                                return true;
                            }
                        }
                    }
                }
                return false;
            }
            default:
                return false;
        }
    }

    public void mergeEntries() {
        if (this.config.data.stringConcat.enable) {
            AideLogger.info("Starting StringBuilder confuser (ratio={}, strategies={})...", this.config.data.stringConcat.ratio, this.config.data.stringConcat.strategies);
            Set seen = this.resolveMutationStrategy();
            AtomicInteger counter = new AtomicInteger(0);
            AtomicInteger atomicInteger = new AtomicInteger(0);
            ConcurrentHashMap map = new ConcurrentHashMap();
            ArrayList<ClassMetadataEntry> items = new ArrayList<>(this.main.getClasses().values());
            TaskRetryExecutor.runTaskWithRetry(items, this.config.data.parallelThreads, "SBConfuser", classEntry -> {
                if (this.filterMatcher.isOptionEnabled(classEntry)) {
                    if (!this.computeMatchesTargetPattern(classEntry.getName())) {
                        ClassNode classNode = classEntry.getClassNode();
                        boolean booleanFlag = false;

                        for (MethodNode methodNode : classNode.methods) {
                            if (!this.isAbstractFlag(methodNode) && methodNode.instructions != null && methodNode.instructions.size() >= 10 && this.checkThresholdOrCondition(methodNode, classNode.name, seen)) {
                                booleanFlag = true;
                                counter.incrementAndGet();
                            }
                        }

                        if (booleanFlag) {
                            try {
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
                            } catch (Exception ex) {
                                AideLogger.warn("StringBuilder confuser rewrite failed for {}: {}", classEntry.getName(), ex.getMessage());
                            }
                        }
                    }
                }
            });
            this.main.getClasses().putAll(map);
            AideLogger.info("StringBuilder confuser completed. Classes: {}, Methods: {}", atomicInteger.get(), counter.get());
        }
    }

    private String formatOutputText(Random random) {
        int len = 2 + random.nextInt(5);
        StringBuilder sb = new StringBuilder(len);
        for (int i = 0; i < len; i++) {
            sb.append((char) (97 + random.nextInt(26)));
        }
        return sb.toString();
    }

    private void noOpPassHook(Main aideObfuscator) {
        // observed to have no side effects on any Java-visible surface
    }

    private enum MutationStrategy {
        FAKE_APPEND,
        BUILDER_SWAP,
        CHAIN_SPLIT,
        TOSTRING_TRUNCATE,
        CONST_SPLIT;


        private static StringConcatRewriter.MutationStrategy[] getEnumValues() {
            return new StringConcatRewriter.MutationStrategy[]{FAKE_APPEND, BUILDER_SWAP, CHAIN_SPLIT, TOSTRING_TRUNCATE, CONST_SPLIT};
        }

        /* Recovered signature: body stripped from the protected build. */
        /* Recovered signature: body stripped from the protected build. */
    }

    private static class ConcatChainMatch {
        InsnNode stateValueQuaternary;
        TypeInsnNode stateValue;
        String nameOrTag;
        List<MethodInsnNode> entries;
        MethodInsnNode stateValueSecondary;
        MethodInsnNode stateValueTertiary;

        private ConcatChainMatch() {
            this.setEntries();
        }


        private void setEntries() {
            this.entries = new ArrayList<>();
        }
    }
}
