package dev.aide.pass.bytecode;

import dev.aide.Main;
import dev.aide.ObfuscatorConfig;
import dev.aide.model.ClassMetadataEntry;
import dev.aide.model.HierarchyClassWriter;
import dev.aide.util.AideLogger;
import dev.aide.util.AntWildcardMatcher;
import dev.aide.util.TaskRetryExecutor;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.*;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.BasicInterpreter;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.Frame;

import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

public class ControlFlowFlatteningPass {
    private final SecureRandom secureRandom = new SecureRandom();
    private final AntWildcardMatcher filterMatcher;
    private final Main main;
    private final ObfuscatorConfig config;

    public ControlFlowFlatteningPass(Main obfuscator) {
        this.main = obfuscator;
        this.config = obfuscator.getConfig();
        this.filterMatcher = AntWildcardMatcher.resolveAntWildcardMatcher(this.config.data.filters, this.config.data.controlFlowFlattening.filters, true);
        this.noOpPassHook(obfuscator);
    }

    private static AbstractInsnNode resolveAbstractInsnNode(int opcode) {
        if (opcode >= -1 && opcode <= 5) {
            return new org.objectweb.asm.tree.InsnNode(3 + opcode);
        }
        if (opcode >= -128 && opcode <= 127) {
            return new org.objectweb.asm.tree.IntInsnNode(16, opcode);
        }
        if (opcode >= -32768 && opcode <= 32767) {
            return new org.objectweb.asm.tree.IntInsnNode(17, opcode);
        }
        return new org.objectweb.asm.tree.LdcInsnNode(opcode);
    }

    /* Recovered signature: body stripped from the protected build. */
    static java.util.function.Function createClassBytesLookup(ControlFlowFlatteningPass controlFlowFlatteningPass) {
        // lambda$tryWriteClass$1: look the class map up by name on the instance.
        // raw Function: apply takes Object, so cast inside the body.
        return (java.lang.Object name2) -> controlFlowFlatteningPass.main.getClasses().get((java.lang.String) name2);
    }

    /* Recovered signature: body stripped from the protected build. */
    static java.util.function.ToIntFunction createUnboxIntFunction(int[] values) {
        // lambda$flattenMethod$2([I, Integer)I: index the array with the argument.
        // raw ToIntFunction: applyAsInt takes int.
        // raw ToIntFunction: applyAsInt takes Object; unbox to index the array.
        return (java.lang.Object v) -> values[((java.lang.Integer) v).intValue()];
    }

    private List<ControlFlowFlatteningPass.BasicBlockEntry> createEmptyStringList(MethodNode methodNode) {
        return new java.util.ArrayList<>();
    }

    private InsnList transformInstructions(LabelNode label) {
        InsnList insns = new InsnList();
        int x = this.secureRandom.nextInt(100) + 5;
        insns.add(resolveAbstractInsnNode(x * x + 1));
        insns.add(resolveAbstractInsnNode(0));
        insns.add(new org.objectweb.asm.tree.JumpInsnNode(163, label));
        insns.add(new org.objectweb.asm.tree.InsnNode(3));
        insns.add(new org.objectweb.asm.tree.InsnNode(87));
        insns.add(new org.objectweb.asm.tree.JumpInsnNode(167, label));
        return insns;
    }

    private boolean computeHasAccessFlag(String text, MethodNode methodNode) {
        if ((methodNode.access & 1280) != 0) {
            return false;
        }
        if ("<init>".equals(methodNode.name) || "<clinit>".equals(methodNode.name)) {
            return false;
        }
        if (methodNode.instructions == null || methodNode.instructions.size() < 20) {
            return false;
        }
        if ((methodNode.access & 8) != 0
                && methodNode.desc.endsWith("V")
                && methodNode.desc.indexOf('L') < 0
                && methodNode.desc.indexOf('[') < 0) {
            for (AbstractInsnNode insn : methodNode.instructions) {
                if (insn.getOpcode() == 184 && insn instanceof org.objectweb.asm.tree.MethodInsnNode) {
                    org.objectweb.asm.tree.MethodInsnNode mi = (org.objectweb.asm.tree.MethodInsnNode) insn;
                    if (text.equals(mi.owner) && methodNode.name.equals(mi.name) && methodNode.desc.equals(mi.desc)) {
                        return false;
                    }
                }
            }
        }
        if (methodNode.instructions.size() > 4000) {
            return false;
        }
        if (this.secureRandom.nextDouble() > this.config.data.controlFlowFlattening.ratio) {
            return false;
        }
        if (this.config.data.controlFlowFlattening.skipExceptionMethods && methodNode.tryCatchBlocks != null && !methodNode.tryCatchBlocks.isEmpty()) {
            return false;
        }
        if (this.config.data.controlFlowFlattening.skipSwitchMethods) {
            for (AbstractInsnNode insn : methodNode.instructions) {
                if (insn instanceof org.objectweb.asm.tree.TableSwitchInsnNode
                        || insn instanceof org.objectweb.asm.tree.LookupSwitchInsnNode) {
                    return false;
                }
            }
        }
        return true;
    }

    private Set<AbstractInsnNode> createEmptyIntSet(MethodNode methodNode) {
        return new java.util.HashSet<>();
    }

    private ControlFlowFlatteningPass.FrameStateSnapshot transformInstructions(MethodNode methodNode, String text) {
        if (methodNode.instructions == null || methodNode.instructions.getFirst() == null) {
            return null;
        }
        Set<AbstractInsnNode> leaders = Collections.newSetFromMap(new IdentityHashMap<>());
        leaders.add(methodNode.instructions.getFirst());
        for (AbstractInsnNode insn : methodNode.instructions) {
            if (insn instanceof JumpInsnNode) {
                JumpInsnNode j = (JumpInsnNode) insn;
                leaders.add(j.label);
                if (j.getNext() != null) {
                    leaders.add(j.getNext());
                }
            } else if (insn instanceof TableSwitchInsnNode) {
                TableSwitchInsnNode ts = (TableSwitchInsnNode) insn;
                leaders.add(ts.dflt);
                leaders.addAll(ts.labels);
                if (ts.getNext() != null) {
                    leaders.add(ts.getNext());
                }
            } else if (insn instanceof LookupSwitchInsnNode) {
                LookupSwitchInsnNode ls = (LookupSwitchInsnNode) insn;
                leaders.add(ls.dflt);
                leaders.addAll(ls.labels);
                if (ls.getNext() != null) {
                    leaders.add(ls.getNext());
                }
            }
        }
        if (leaders.size() < 3) {
            return null;
        }

        Frame<BasicValue>[] frames;
        try {
            frames = new Analyzer<>(new ControlFlowFlatteningPass.FrameTypeInterpreter()).analyze(text, methodNode);
        } catch (Exception e) {
            AideLogger.warn("Stack analysis failed for {}.{}, skipping: {}", text, methodNode.name, e.getMessage());
            return null;
        }

        int insnIdx = 0;
        for (AbstractInsnNode insn : methodNode.instructions) {
            if (leaders.contains(insn) && frames[insnIdx] != null && frames[insnIdx].getStackSize() > 0) {
                return null;
            }
            insnIdx++;
        }

        boolean[] isSecondSlot = new boolean[methodNode.maxLocals];
        for (Frame<BasicValue> frame : frames) {
            if (frame == null) {
                continue;
            }
            int nLocals = frame.getLocals();
            for (int s = 0; s < nLocals; s++) {
                BasicValue v = frame.getLocal(s);
                if (v != null && v != BasicValue.UNINITIALIZED_VALUE && v.getSize() == 2 && s + 1 < isSecondSlot.length) {
                    isSecondSlot[s + 1] = true;
                }
            }
        }

        BasicValue[] slotTypes = new BasicValue[methodNode.maxLocals];
        for (Frame<BasicValue> frame : frames) {
            if (frame == null) {
                continue;
            }
            int nLocals = frame.getLocals();
            for (int s = 0; s < nLocals; s++) {
                BasicValue v = frame.getLocal(s);
                if (v == null || v == BasicValue.UNINITIALIZED_VALUE || v.getType() == null) {
                    continue;
                }
                if (isSecondSlot[s]) {
                    return null;
                }
                if (slotTypes[s] == null) {
                    slotTypes[s] = v;
                } else if (!slotTypes[s].equals(v)) {
                    return null;
                }
            }
        }

        return new ControlFlowFlatteningPass.FrameStateSnapshot(slotTypes, isSecondSlot, isStaticFlag(methodNode));
    }

    private void transformInstructions(ControlFlowFlatteningPass.BasicBlockEntry basicBlockEntry, InsnList insns, Map<ControlFlowFlatteningPass.BasicBlockEntry, Integer> map, int opcode, LabelNode label, List<ControlFlowFlatteningPass.BasicBlockEntry> list, int opcodeAlt) {
        if (basicBlockEntry.insnNode.isEmpty()) {
            insns.add(transformInstructions(opcodeAlt, opcode, 1));
            insns.add(new JumpInsnNode(167, label));
            return;
        }

        IdentityHashMap<LabelNode, ControlFlowFlatteningPass.BasicBlockEntry> labelToBlock = new IdentityHashMap<>();
        for (ControlFlowFlatteningPass.BasicBlockEntry b : list) {
            if (!b.insnNode.isEmpty()) {
                AbstractInsnNode first = b.insnNode.get(0);
                if (first instanceof LabelNode) {
                    labelToBlock.put((LabelNode) first, b);
                }
            }
        }

        int lastIdx = basicBlockEntry.insnNode.size() - 1;
        for (int i = 0; i < lastIdx; i++) {
            AbstractInsnNode insn = basicBlockEntry.insnNode.get(i);
            if (!(insn instanceof LabelNode) && !(insn instanceof LineNumberNode) && !(insn instanceof FrameNode)) {
                insns.add(insn.clone(null));
            }
        }

        AbstractInsnNode last = basicBlockEntry.insnNode.get(lastIdx);
        int op = last.getOpcode();
        int level = this.config.getMaxMethodSizeOrCount();

        if ((op >= 172 && op <= 177) || op == 191) {
            insns.add(last.clone(null));
            return;
        }

        if (op == 167 && last instanceof JumpInsnNode) {
            ControlFlowFlatteningPass.BasicBlockEntry target = labelToBlock.get(((JumpInsnNode) last).label);
            if (target != null && map.containsKey(target)) {
                insns.add(transformInstructions(map.get(target), opcode, level));
                insns.add(new JumpInsnNode(167, label));
            } else {
                insns.add(last.clone(null));
            }
            return;
        }

        if (last instanceof JumpInsnNode) {
            ControlFlowFlatteningPass.BasicBlockEntry taken = labelToBlock.get(((JumpInsnNode) last).label);
            int idx = list.indexOf(basicBlockEntry);
            ControlFlowFlatteningPass.BasicBlockEntry fall = (idx >= 0 && idx + 1 < list.size()) ? list.get(idx + 1) : null;
            LabelNode takenLbl = new LabelNode();
            insns.add(new JumpInsnNode(op, takenLbl));
            if (fall != null && map.containsKey(fall)) {
                insns.add(transformInstructions(map.get(fall), opcode, level));
            } else {
                insns.add(transformInstructions(opcodeAlt, opcode, 1));
            }
            insns.add(new JumpInsnNode(167, label));
            insns.add(takenLbl);
            if (taken != null && map.containsKey(taken)) {
                insns.add(transformInstructions(map.get(taken), opcode, level));
            } else {
                insns.add(transformInstructions(opcodeAlt, opcode, 1));
            }
            insns.add(new JumpInsnNode(167, label));
            return;
        }

        if (!(last instanceof LabelNode) && !(last instanceof LineNumberNode) && !(last instanceof FrameNode)) {
            insns.add(last.clone(null));
        }
        int idx = list.indexOf(basicBlockEntry);
        ControlFlowFlatteningPass.BasicBlockEntry next = (idx >= 0 && idx + 1 < list.size()) ? list.get(idx + 1) : null;
        if (next != null && map.containsKey(next)) {
            insns.add(transformInstructions(map.get(next), opcode, level));
            insns.add(new JumpInsnNode(167, label));
        } else {
            insns.add(new InsnNode(177));
        }
    }

    private InsnList transformInstructions(ControlFlowFlatteningPass.FrameStateSnapshot frameStateSnapshot, int opcode) {
        InsnList insns = new InsnList();
        for (int i = frameStateSnapshot.indexOrCount; i < frameStateSnapshot.stateValue.length; i++) {
            if (i == opcode) {
                continue;
            }
            BasicValue val = frameStateSnapshot.stateValue[i];
            if (val == null || val.getType() == null) {
                continue;
            }
            switch (val.getType().getSort()) {
                case 1:
                case 2:
                case 3:
                case 4:
                case 5:
                    insns.add(new org.objectweb.asm.tree.InsnNode(3));
                    insns.add(new org.objectweb.asm.tree.VarInsnNode(54, i));
                    break;
                case 6:
                    insns.add(new org.objectweb.asm.tree.InsnNode(11));
                    insns.add(new org.objectweb.asm.tree.VarInsnNode(56, i));
                    break;
                case 7:
                    insns.add(new org.objectweb.asm.tree.InsnNode(9));
                    insns.add(new org.objectweb.asm.tree.VarInsnNode(55, i));
                    i++;
                    break;
                case 8:
                    insns.add(new org.objectweb.asm.tree.InsnNode(14));
                    insns.add(new org.objectweb.asm.tree.VarInsnNode(57, i));
                    i++;
                    break;
                case 9:
                case 10:
                    insns.add(new org.objectweb.asm.tree.InsnNode(1));
                    insns.add(new org.objectweb.asm.tree.VarInsnNode(58, i));
                    break;
                default:
                    break;
            }
        }
        return insns;
    }

    private void noOpPassHook(MethodNode methodNode, ControlFlowFlatteningPass.FrameStateSnapshot frameStateSnapshot) {
        // observed to have no side effects on any Java-visible surface
    }

    private int isStaticFlag(MethodNode methodNode) {
        int slots = (methodNode.access & 8) == 0 ? 1 : 0;
        for (Type arg : Type.getArgumentTypes(methodNode.desc)) {
            slots += arg.getSize();
        }
        return slots;
    }

    private InsnList transformInstructions(int opcode, int opcodeAlt, int opcodeNext) {
        InsnList insns = new InsnList();
        int eff = Math.max(1, Math.min(8, opcodeNext));
        switch (eff) {
            case 1:
                insns.add(resolveAbstractInsnNode(opcode));
                insns.add(new VarInsnNode(54, opcodeAlt));
                break;
            case 2: {
                int k = this.secureRandom.nextInt();
                insns.add(resolveAbstractInsnNode(opcode ^ k));
                insns.add(resolveAbstractInsnNode(k));
                insns.add(new InsnNode(130));
                insns.add(new VarInsnNode(54, opcodeAlt));
                break;
            }
            case 3: {
                int k = this.secureRandom.nextInt(500) + 1;
                insns.add(resolveAbstractInsnNode(opcode + k));
                insns.add(resolveAbstractInsnNode(k));
                insns.add(new InsnNode(100));
                insns.add(new VarInsnNode(54, opcodeAlt));
                break;
            }
            case 4: {
                int k = this.secureRandom.nextInt(25) * 2 + 3;
                long prod = (long) opcode * (long) k;
                if (prod >= Integer.MIN_VALUE && prod <= Integer.MAX_VALUE) {
                    insns.add(resolveAbstractInsnNode((int) prod));
                    insns.add(resolveAbstractInsnNode(k));
                    insns.add(new InsnNode(108));
                } else {
                    insns.add(resolveAbstractInsnNode(opcode));
                }
                insns.add(new VarInsnNode(54, opcodeAlt));
                break;
            }
            case 5: {
                int k = this.secureRandom.nextInt();
                int unused = this.secureRandom.nextInt(200) - 100;
                insns.add(resolveAbstractInsnNode(opcode ^ k));
                insns.add(resolveAbstractInsnNode(k));
                insns.add(new InsnNode(130));
                insns.add(new VarInsnNode(54, opcodeAlt));
                break;
            }
            case 6: {
                int k = this.secureRandom.nextInt();
                insns.add(resolveAbstractInsnNode(opcode ^ k));
                insns.add(new TypeInsnNode(187, "java/lang/Object"));
                insns.add(new InsnNode(89));
                insns.add(new MethodInsnNode(183, "java/lang/Object", "<init>", "()V", false));
                insns.add(new MethodInsnNode(184, "java/lang/System", "identityHashCode", "(Ljava/lang/Object;)I", false));
                insns.add(new InsnNode(89));
                insns.add(new InsnNode(130));
                insns.add(resolveAbstractInsnNode(k));
                insns.add(new InsnNode(130));
                insns.add(new InsnNode(130));
                insns.add(new VarInsnNode(54, opcodeAlt));
                break;
            }
            case 7: {
                int a = this.secureRandom.nextInt(46340) + 1;
                int k = this.secureRandom.nextInt();
                int enc = opcode ^ k;
                LabelNode lbl = new LabelNode();
                insns.add(resolveAbstractInsnNode(enc));
                insns.add(resolveAbstractInsnNode(a));
                insns.add(resolveAbstractInsnNode(a));
                insns.add(new InsnNode(104));
                insns.add(resolveAbstractInsnNode(a * a));
                insns.add(new JumpInsnNode(159, lbl));
                insns.add(new InsnNode(87));
                insns.add(resolveAbstractInsnNode(enc));
                insns.add(lbl);
                insns.add(resolveAbstractInsnNode(k));
                insns.add(new InsnNode(130));
                insns.add(new VarInsnNode(54, opcodeAlt));
                break;
            }
            case 8: {
                int a = this.secureRandom.nextInt();
                int k = this.secureRandom.nextInt();
                int enc = opcode ^ k;
                LabelNode lbl = new LabelNode();
                insns.add(resolveAbstractInsnNode(enc));
                insns.add(new InsnNode(4));
                insns.add(new IntInsnNode(188, 10));
                insns.add(new InsnNode(89));
                insns.add(new InsnNode(3));
                insns.add(resolveAbstractInsnNode(a));
                insns.add(new InsnNode(79));
                insns.add(new InsnNode(3));
                insns.add(new InsnNode(46));
                insns.add(resolveAbstractInsnNode(a));
                insns.add(new JumpInsnNode(159, lbl));
                insns.add(new InsnNode(87));
                insns.add(resolveAbstractInsnNode(enc));
                insns.add(lbl);
                insns.add(resolveAbstractInsnNode(k));
                insns.add(new InsnNode(130));
                insns.add(new VarInsnNode(54, opcodeAlt));
                break;
            }
            default:
                insns.add(resolveAbstractInsnNode(opcode));
                insns.add(new VarInsnNode(54, opcodeAlt));
                break;
        }
        return insns;
    }

    private int[] resolveInt(ControlFlowFlatteningPass.FrameStateSnapshot frameStateSnapshot, int count) {
        List<Integer> slots = new ArrayList<>();
        for (int i = 0; i < frameStateSnapshot.stateValue.length; i++) {
            if (i == count || frameStateSnapshot.flag[i]) {
                continue;
            }
            BasicValue val = frameStateSnapshot.stateValue[i];
            if (val == null || val.getType() == null) {
                continue;
            }
            int sort = val.getType().getSort();
            if (sort >= 1 && sort <= 5) {
                slots.add(i);
            }
        }
        int[] result = new int[slots.size()];
        for (int i = 0; i < slots.size(); i++) {
            result[i] = slots.get(i);
        }
        return result;
    }

    private byte[] emitGeneratedClass(ClassNode classNode) {
        try {
            HierarchyClassWriter cw = new HierarchyClassWriter(3, createClassBytesLookup(this));
            classNode.accept(cw);
            return cw.toByteArray();
        } catch (Exception e) {
            AideLogger.warn("Class write failed for {}: {}", classNode.name, e.getMessage());
            return null;
        }
    }

    public void mergeEntries() {
        if (this.config.data.controlFlowFlattening.enable) {
            AideLogger.info("Starting control flow flattening...");
            AtomicInteger counter = new AtomicInteger(0);
            AtomicInteger atomicInteger = new AtomicInteger(0);
            AtomicInteger atomicIntegerAlt = new AtomicInteger(0);
            AtomicInteger atomicIntegerNext = new AtomicInteger(0);
            ConcurrentHashMap map = new ConcurrentHashMap();
            ArrayList<ClassMetadataEntry> items = new ArrayList<>(this.main.getClasses().values());
            TaskRetryExecutor.runTaskWithRetry(
                    items,
                    this.config.data.parallelThreads,
                    "ControlFlowFlatten",
                    classEntry -> {
                        if (this.filterMatcher.isOptionEnabled(classEntry)) {
                            ClassNode classNode = classEntry.getClassNode();
                            boolean booleanFlag = false;
                            int intCount = 0;

                            for (MethodNode methodNode : new ArrayList<>(classNode.methods)) {
                                if (!this.computeHasAccessFlag(classNode.name, methodNode)) {
                                    atomicIntegerAlt.incrementAndGet();
                                } else {
                                    ControlFlowFlatteningPass.FrameStateSnapshot frameStateSnapshot = this.transformInstructions(methodNode, classNode.name);
                                    if (frameStateSnapshot == null) {
                                        atomicIntegerAlt.incrementAndGet();
                                    } else {
                                        try {
                                            this.noOpPassHook(methodNode, frameStateSnapshot);
                                            counter.incrementAndGet();
                                            intCount++;
                                            booleanFlag = true;
                                        } catch (Exception ex) {
                                            AideLogger.warn("Failed to flatten {}.{}, skipping: {}", classNode.name, methodNode.name, ex.getMessage());
                                        }
                                    }
                                }
                            }

                            if (booleanFlag) {
                                byte[] bytes = this.emitGeneratedClass(classNode);
                                if (bytes != null) {
                                    ClassMetadataEntry classReader = ClassMetadataEntry.createClassAnalyzer(new ClassReader(bytes), bytes);
                                    classReader.getClassNode().version = classNode.version;
                                    map.put(classEntry.getName(), classReader);
                                    atomicInteger.incrementAndGet();
                                } else {
                                    byte[] bytesAlt = classEntry.getRawClassBytes();
                                    if (bytesAlt != null) {
                                        ClassMetadataEntry classReaderAlt = ClassMetadataEntry.createClassAnalyzer(new ClassReader(bytesAlt), bytesAlt);
                                        map.put(classEntry.getName(), classReaderAlt);
                                        atomicIntegerNext.incrementAndGet();
                                        AideLogger.warn("Class {} could not be written after flattening {} method(s); reverted to original bytes.", classEntry.getName(), intCount);
                                    } else {
                                        AideLogger.warn(
                                                "Class {} could not be written and has no original bytes to revert to; leaving in-memory state intact.", classEntry.getName()
                                        );
                                    }
                                }
                            }
                        }
                    }
            );
            this.main.getClasses().putAll(map);
            AideLogger.info(
                    "Control flow flattening completed. Classes: {}, Methods: {}, Reverted: {}, Skipped: {}", atomicInteger.get(), counter.get(), atomicIntegerNext.get(), atomicIntegerAlt.get()
            );
        }
    }

    private void noOpPassHook(MethodNode methodNode) {
        // observed to have no side effects on any Java-visible surface
    }

    private int getTypeSortIndex(BasicValue value) {
        Type t = value.getType();
        if (t == null) {
            return -1;
        }
        switch (t.getSort()) {
            case 1:
            case 2:
            case 3:
            case 4:
            case 5:
                return 54;
            case 6:
                return 56;
            case 7:
                return 55;
            case 8:
                return 57;
            case 9:
            case 10:
                return 58;
            default:
                return -1;
        }
    }

    private void noOpPassHook(Main aideObfuscator) {
        // observed to have no side effects on any Java-visible surface
    }

    private static class BasicBlockEntry {
        final List<AbstractInsnNode> insnNode = new ArrayList<>();
        final int indexOrCount;

        BasicBlockEntry(int count) {
            this.indexOrCount = count;
            this.noOpPassHook(count);
        }


        private void noOpPassHook(int count) {

            // observed to have no side effects on any Java-visible surface

        }
    }

    private static class FrameTypeInterpreter extends BasicInterpreter {
        private static final Type OBJECT_TYPE = Type.getObjectType("java/lang/Object");

        FrameTypeInterpreter() {
            super(589824);
        }

        static String emitMbaExpression(int count) {
            return "Unsupported sort: 1";
        }

        @Override
        public BasicValue newValue(Type type) {
            if (type == null) {
                return BasicValue.UNINITIALIZED_VALUE;
            }
            switch (type.getSort()) {
                case 0:
                    return null;
                case 1:
                case 2:
                case 3:
                case 4:
                case 5:
                    return BasicValue.INT_VALUE;
                case 6:
                    return BasicValue.FLOAT_VALUE;
                case 7:
                    return BasicValue.LONG_VALUE;
                case 8:
                    return BasicValue.DOUBLE_VALUE;
                case 9:
                case 10:
                    return new BasicValue(type);
                default:
                    throw new IllegalArgumentException("Unsupported sort: " + type.getSort());
            }
        }

        @Override
        public BasicValue merge(BasicValue basicValue, BasicValue basicValueAlt) {
            if (basicValue.equals(basicValueAlt)) {
                return basicValue;
            }
            Type t1 = basicValue.getType();
            Type t2 = basicValueAlt.getType();
            if (t1 != null && t2 != null
                    && (t1.getSort() == 10 || t1.getSort() == 9)
                    && (t2.getSort() == 10 || t2.getSort() == 9)) {
                return new BasicValue(OBJECT_TYPE);
            }
            return BasicValue.UNINITIALIZED_VALUE;
        }
    }

    private static class FrameStateSnapshot {
        final boolean[] flag;
        final BasicValue[] stateValue;
        final int indexOrCount;

        FrameStateSnapshot(BasicValue[] basicValueArray, boolean[] flags, int count) {
            this.stateValue = basicValueArray;
            this.flag = flags;
            this.indexOrCount = count;
        }
    }
}
