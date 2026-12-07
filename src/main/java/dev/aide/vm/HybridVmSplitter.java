package dev.aide.vm;

import org.objectweb.asm.tree.*;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.Frame;

import java.util.*;

public class HybridVmSplitter {
    private static final int MAX_BBS_PER_FRAGMENT = 3;
    private final StackVmEmitter stateValueSecondary;
    private final DataFlowVmEmitter stateValue;
    private final long seedValue;

    public HybridVmSplitter(StackVmEmitter stackVmEmitter, DataFlowVmEmitter dataFlowVmEmitter, long seed) {
        this.stateValueSecondary = stackVmEmitter;
        this.stateValue = dataFlowVmEmitter;
        this.seedValue = seed;
    }

    private static boolean isOpcodeInLowBand(int count) {
        return count >= 153 && count <= 166
                || count == 198
                || count == 199
                || count == 167
                || count == 168
                || count >= 172 && count <= 177
                || count == 191
                || count == 170
                || count == 171;
    }

    private List<HybridVmSplitter.MethodFragment> collectInstructionRefs(List<HybridVmSplitter.BasicBlockNode> itemsAlt, MethodNode methodNode) {
        ArrayList list = new ArrayList();
        boolean[] len = new boolean[itemsAlt.size()];
        int intCount = 0;
        long seed = this.hashMethodNameWithSeed(methodNode);

        for (int idx = 0; idx < itemsAlt.size(); idx++) {
            if (!len[idx]) {
                ArrayList items = new ArrayList();
                LinkedList linkedList = new LinkedList();
                linkedList.add(idx);

                while (!linkedList.isEmpty() && items.size() < 3) {
                    int count = (Integer) linkedList.poll();
                    if (!len[count]) {
                        len[count] = true;
                        items.add((HybridVmSplitter.BasicBlockNode) itemsAlt.get(count));

                        for (int countAlt : ((HybridVmSplitter.BasicBlockNode) itemsAlt.get(count)).trackedKeys) {
                            if (!len[countAlt] && items.size() < 3) {
                                linkedList.add(countAlt);
                            }
                        }
                    }
                }

                HybridVmSplitter.VmKind vmKind = this.resolveVmKind(intCount, seed);
                ArrayList listAlt = new ArrayList();

                for (HybridVmSplitter.BasicBlockNode basicBlockNode : ((java.util.Collection<BasicBlockNode>) items)) {
                    listAlt.addAll(basicBlockNode.insnNode);
                }

                LinkedHashSet set = new LinkedHashSet();

                for (HybridVmSplitter.BasicBlockNode basicBlockNodeAlt : ((java.util.Collection<BasicBlockNode>) items)) {
                    for (int countNext : basicBlockNodeAlt.trackedKeys) {
                        if (!len[countNext]) {
                        }

                        if (!items.contains(itemsAlt.get(countNext))) {
                            set.add(countNext);
                        }
                    }
                }

                long seedAlt = this.finalizeSplitMixWord(seed, intCount, vmKind);
                int countCur = ((HybridVmSplitter.BasicBlockNode) items.get(0)).indexOrCount;
                list.add(new HybridVmSplitter.MethodFragment(intCount, vmKind, listAlt, countCur, new int[0], seedAlt));
                intCount++;
            }
        }

        HashMap map = new HashMap();

        for (int idxAlt = 0; idxAlt < list.size(); idxAlt++) {
            HybridVmSplitter.MethodFragment methodFragment = (HybridVmSplitter.MethodFragment) list.get(idxAlt);

            for (int idxNext = 0; idxNext < itemsAlt.size(); idxNext++) {
                if (len[idxNext]) {
                    for (int idxCur = 0; idxCur < list.size(); idxCur++) {
                        HybridVmSplitter.MethodFragment methodFragmentAlt = (HybridVmSplitter.MethodFragment) list.get(idxCur);

                        for (AbstractInsnNode insn : methodFragmentAlt.insnNode) {
                            if (insn == ((HybridVmSplitter.BasicBlockNode) itemsAlt.get(idxNext)).labelNode || ((HybridVmSplitter.BasicBlockNode) itemsAlt.get(idxNext)).insnNode.contains(insn)) {
                                map.put(idxNext, idxCur);
                                break;
                            }
                        }
                    }
                }
            }
        }

        return this.collectByStream(list, itemsAlt);
    }

    private void transformInstructions(List<HybridVmSplitter.BasicBlockNode> items, MethodNode methodNode) {
        HashMap map = new HashMap();

        for (HybridVmSplitter.BasicBlockNode basicBlockNode : items) {
            for (AbstractInsnNode insn : basicBlockNode.insnNode) {
                map.put(insn, basicBlockNode.indexOrCount);
            }
        }

        HashMap mapAlt = new HashMap();

        for (HybridVmSplitter.BasicBlockNode basicBlockNodeAlt : items) {
            mapAlt.put(basicBlockNodeAlt.labelNode, basicBlockNodeAlt.indexOrCount);
        }

        for (HybridVmSplitter.BasicBlockNode basicBlockNodeNext : items) {
            AbstractInsnNode abstractInsnNode = basicBlockNodeNext.insnNode.get(basicBlockNodeNext.insnNode.size() - 1);
            int intOpcode = abstractInsnNode.getOpcode();
            if (intOpcode == 167) {
                JumpInsnNode jumpInsnNode = (JumpInsnNode) abstractInsnNode;
                Integer integer = (Integer) mapAlt.get(jumpInsnNode.label);
                if (integer != null) {
                    basicBlockNodeNext.trackedKeys.add(integer);
                }
            } else if ((intOpcode < 153 || intOpcode > 199) && intOpcode != 165 && intOpcode != 166) {
                if (abstractInsnNode instanceof TableSwitchInsnNode tableSwitchInsnNode) {
                    Integer integerAlt = (Integer) mapAlt.get(tableSwitchInsnNode.dflt);
                    if (integerAlt != null) {
                        basicBlockNodeNext.trackedKeys.add(integerAlt);
                    }

                    for (LabelNode label : tableSwitchInsnNode.labels) {
                        Integer integerNext = (Integer) mapAlt.get(label);
                        if (integerNext != null) {
                            basicBlockNodeNext.trackedKeys.add(integerNext);
                        }
                    }
                } else if (abstractInsnNode instanceof LookupSwitchInsnNode lookupSwitchInsnNode) {
                    Integer integerCur = (Integer) mapAlt.get(lookupSwitchInsnNode.dflt);
                    if (integerCur != null) {
                        basicBlockNodeNext.trackedKeys.add(integerCur);
                    }

                    for (LabelNode labelAlt : lookupSwitchInsnNode.labels) {
                        Integer integerPrev = (Integer) mapAlt.get(labelAlt);
                        if (integerPrev != null) {
                            basicBlockNodeNext.trackedKeys.add(integerPrev);
                        }
                    }
                } else if ((intOpcode < 172 || intOpcode > 177) && basicBlockNodeNext.indexOrCount + 1 < items.size()) {
                    basicBlockNodeNext.trackedKeys.add(basicBlockNodeNext.indexOrCount + 1);
                }
            } else {
                JumpInsnNode jumpInsn = (JumpInsnNode) abstractInsnNode;
                Integer integerExtra = (Integer) mapAlt.get(jumpInsn.label);
                if (integerExtra != null) {
                    basicBlockNodeNext.trackedKeys.add(integerExtra);
                }

                if (basicBlockNodeNext.indexOrCount + 1 < items.size()) {
                    basicBlockNodeNext.trackedKeys.add(basicBlockNodeNext.indexOrCount + 1);
                }
            }
        }
    }

    public List<HybridVmSplitter.MethodFragment> transformInstructions(MethodNode methodNode, Frame<BasicValue>[] frame) {
        if (methodNode.instructions.size() < 8) {
            return Collections.emptyList();
        }

        if (methodNode.tryCatchBlocks != null && !methodNode.tryCatchBlocks.isEmpty()) {
            return Collections.emptyList();
        }

        List items = this.transformInstructions(methodNode);
        if (items.size() < 2) {
            return Collections.emptyList();
        }

        this.transformInstructions(items, methodNode);
        return this.collectInstructionRefs(items, methodNode);
    }

    private HybridVmSplitter.VmKind resolveVmKind(int count, long value) {
        long seed = value ^ count * -7046029254386353131L;
        seed ^= seed >>> 33;
        seed *= -49064778989728563L;
        seed ^= seed >>> 29;
        int countAlt = count % 4;
        long seedAlt = seed & 3L;
        if (countAlt == 0) {
            return seedAlt == 0L ? HybridVmSplitter.VmKind.REG_VM : (seedAlt == 1L ? HybridVmSplitter.VmKind.SVMB_VM : (seedAlt == 2L ? HybridVmSplitter.VmKind.RVM8_VM : HybridVmSplitter.VmKind.DFVM_VM));
        } else if (countAlt == 1) {
            return seedAlt == 0L ? HybridVmSplitter.VmKind.SVMB_VM : (seedAlt == 1L ? HybridVmSplitter.VmKind.RVM8_VM : (seedAlt == 2L ? HybridVmSplitter.VmKind.DFVM_VM : HybridVmSplitter.VmKind.REG_VM));
        } else if (countAlt == 2) {
            return seedAlt == 0L ? HybridVmSplitter.VmKind.RVM8_VM : (seedAlt == 1L ? HybridVmSplitter.VmKind.DFVM_VM : (seedAlt == 2L ? HybridVmSplitter.VmKind.REG_VM : HybridVmSplitter.VmKind.SVMB_VM));
        } else {
            return seedAlt == 0L ? HybridVmSplitter.VmKind.DFVM_VM : (seedAlt == 1L ? HybridVmSplitter.VmKind.REG_VM : (seedAlt == 2L ? HybridVmSplitter.VmKind.SVMB_VM : HybridVmSplitter.VmKind.RVM8_VM));
        }
    }

    private List<HybridVmSplitter.BasicBlockNode> transformInstructions(MethodNode methodNode) {
        LinkedHashSet set = new LinkedHashSet();
        InsnList insns = methodNode.instructions;
        if (insns.size() > 0) {
            set.add(insns.getFirst());
        }

        for (int idx = 0; idx < insns.size(); idx++) {
            AbstractInsnNode abstractInsnNode = insns.get(idx);
            int intOpcode = abstractInsnNode.getOpcode();
            if (abstractInsnNode instanceof LabelNode) {
                set.add(abstractInsnNode);
            }

            if (isOpcodeInLowBand(intOpcode) && idx + 1 < insns.size()) {
                AbstractInsnNode insn = insns.get(idx + 1);
                if (intOpcode != 167 && intOpcode < 172) {
                }

                if (insn instanceof LabelNode) {
                    set.add(insn);
                } else if (!(abstractInsnNode instanceof TableSwitchInsnNode) && !(abstractInsnNode instanceof LookupSwitchInsnNode)) {
                    set.add(insn);
                }
            }

            if (abstractInsnNode instanceof TableSwitchInsnNode tableSwitchInsnNode) {
                set.add(tableSwitchInsnNode.dflt);

                for (LabelNode label : tableSwitchInsnNode.labels) {
                    set.add(label);
                }
            }

            if (abstractInsnNode instanceof LookupSwitchInsnNode lookupSwitchInsnNode) {
                set.add(lookupSwitchInsnNode.dflt);

                for (LabelNode labelAlt : lookupSwitchInsnNode.labels) {
                    set.add(labelAlt);
                }
            }

            if (methodNode.tryCatchBlocks != null) {
                for (TryCatchBlockNode tryCatch : methodNode.tryCatchBlocks) {
                    set.add(tryCatch.handler);
                }
            }
        }

        ArrayList items = new ArrayList();
        ArrayList list = new ArrayList(set);

        for (int idxAlt = 0; idxAlt < list.size(); idxAlt++) {
            AbstractInsnNode insnAlt = (AbstractInsnNode) list.get(idxAlt);
            AbstractInsnNode insnNext = idxAlt + 1 < list.size() ? (AbstractInsnNode) list.get(idxAlt + 1) : null;
            ArrayList listAlt = new ArrayList();

            for (AbstractInsnNode idxNext = insnAlt; idxNext != null && idxNext != insnNext; idxNext = idxNext.getNext()) {
                if (!(idxNext instanceof LabelNode) && !(idxNext instanceof FrameNode) && !(idxNext instanceof LineNumberNode)) {
                    listAlt.add(idxNext);
                }
            }

            if (!listAlt.isEmpty()) {
                items.add(new HybridVmSplitter.BasicBlockNode(items.size(), insnAlt, listAlt));
            }
        }

        return items;
    }

    private long hashMethodNameWithSeed(MethodNode methodNode) {
        long seed = -3750763034362895579L;
        seed ^= this.seedValue;

        for (int idx = 0; idx < methodNode.name.length(); idx++) {
            seed ^= methodNode.name.charAt(idx);
            seed *= 1099511628211L;
        }

        for (int idxAlt = 0; idxAlt < methodNode.desc.length(); idxAlt++) {
            seed ^= methodNode.desc.charAt(idxAlt);
            seed *= 1099511628211L;
        }

        return seed;
    }

    private List<HybridVmSplitter.MethodFragment> collectByStream(List<HybridVmSplitter.MethodFragment> itemsAlt, List<HybridVmSplitter.BasicBlockNode> items2) {
        HashMap map = new HashMap();

        for (int idx = 0; idx < itemsAlt.size(); idx++) {
            HybridVmSplitter.MethodFragment methodFragment = (HybridVmSplitter.MethodFragment) itemsAlt.get(idx);
            map.put(methodFragment.indexOrCountSecondary, idx);
        }

        ArrayList items = new ArrayList();

        for (int idxAlt = 0; idxAlt < itemsAlt.size(); idxAlt++) {
            HybridVmSplitter.MethodFragment methodFragmentAlt = (HybridVmSplitter.MethodFragment) itemsAlt.get(idxAlt);
            LinkedHashSet set = new LinkedHashSet();

            for (int idxNext = 0; idxNext < items2.size(); idxNext++) {
                if (((java.lang.Integer) map.getOrDefault(idxNext, -1)) == idxAlt) {
                    for (int count : ((HybridVmSplitter.BasicBlockNode) items2.get(idxNext)).trackedKeys) {
                        int countAlt = ((java.lang.Integer) map.getOrDefault(count, -1));
                        if (countAlt >= 0 && countAlt != idxAlt) {
                            set.add(countAlt);
                        }
                    }
                }
            }

            if (set.isEmpty() && idxAlt + 1 < itemsAlt.size()) {
                set.add(idxAlt + 1);
            }

            int[] intArray = set.stream().mapToInt(v -> ((java.lang.Integer) v).intValue()).toArray();
            items.add(new HybridVmSplitter.MethodFragment(methodFragmentAlt.indexOrCount, methodFragmentAlt.stateValue, methodFragmentAlt.insnNode, methodFragmentAlt.indexOrCountSecondary, intArray, methodFragmentAlt.seedValue));
        }

        return items;
    }

    private long finalizeSplitMixWord(long value, int count, HybridVmSplitter.VmKind vmKind) {
        long seed = value ^ count * -2960836687051489901L ^ (long) vmKind.ordinal() << 32;
        seed ^= seed >>> 30;
        seed *= -4658895280553007687L;
        seed ^= seed >>> 27;
        seed *= -7723592293110705685L;
        return seed ^ seed >>> 31;
    }

    public enum VmKind {
        REG_VM,
        DFVM_VM,
        SVMB_VM,
        RVM8_VM;

        /* Recovered signature: body stripped from the protected build. */
        /* Recovered signature: body stripped from the protected build. */
    }

    public static class MethodFragment {
        public final List<AbstractInsnNode> insnNode;
        public final int[] indexTable;
        public final int indexOrCountSecondary;
        public final long seedValue;
        public final HybridVmSplitter.VmKind stateValue;
        public final int indexOrCount;

        public MethodFragment(int count, HybridVmSplitter.VmKind vmKind, List<AbstractInsnNode> items, int countArg, int[] values, long value) {
            this.indexOrCount = count;
            this.stateValue = vmKind;
            this.insnNode = items;
            this.indexOrCountSecondary = countArg;
            this.indexTable = values;
            this.seedValue = value;
        }
    }

    static class BasicBlockNode {
        final Set<Integer> trackedKeys = new LinkedHashSet<>();
        final int indexOrCount;
        final LabelNode labelNode;
        final List<AbstractInsnNode> insnNode;

        BasicBlockNode(int count, AbstractInsnNode insn, List<AbstractInsnNode> list) {
            this.indexOrCount = count;
            this.labelNode = insn instanceof LabelNode ? (LabelNode) insn : null;
            this.insnNode = list;
        }
    }
}
