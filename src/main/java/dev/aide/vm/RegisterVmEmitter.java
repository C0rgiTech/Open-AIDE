package dev.aide.vm;

import dev.aide.model.ClassMetadataEntry;
import dev.aide.model.MethodAccessFlags;
import dev.aide.nativegen.NativeCodegenSupport;
import dev.aide.nativegen.NativeCompilationSession;
import dev.aide.nativegen.NativeSourceShardManager;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.*;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.Frame;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

public class RegisterVmEmitter {
    private static final int MAX_SPILL = 32;
    private static final int NUM_REGS = 8;
    private static final AtomicInteger METHOD_COUNTER = new AtomicInteger(0);
    private static final AtomicLong compiledMethodCount = new AtomicLong(0L);
    private static final AtomicLong LONG_COUNTER = new AtomicLong(0L);
    private final int indexOrCount;
    private final boolean flag;
    private final long seedValue;
    private final int indexOrCountSecondary;
    private final boolean flagSecondary;

    public RegisterVmEmitter(int count, int countAlt, int count2, int count3, boolean flag, long value, boolean flagAlt, boolean flag2) {
        this.seedValue = value;
        this.flag = flagAlt;
        this.flagSecondary = flag2;
        this.indexOrCount = count2;
        this.indexOrCountSecondary = count3;
    }

    private static String toHex8(int count) {
        return "0x" + String.format("%08X", count);
    }

    public byte[] writeOutput(MethodNode methodNode) {
        RegisterVmEmitter.EmitContext emitContext = new RegisterVmEmitter.EmitContext();
        RegisterVmEmitter.RegisterLruAllocator registerLruAllocator = new RegisterVmEmitter.RegisterLruAllocator(8);
        InsnList insns = methodNode.instructions;

        for (int idx = 0; idx < insns.size(); idx++) {
            AbstractInsnNode abstractInsnNode = insns.get(idx);
            if (!(abstractInsnNode instanceof LabelNode) && !(abstractInsnNode instanceof FrameNode) && !(abstractInsnNode instanceof LineNumberNode)) {
                emitContext.insnNode.put(abstractInsnNode, emitContext.bytecodeBuffer.size());

                try {
                    this.computeProcessTargetItem(abstractInsnNode, methodNode, emitContext, registerLruAllocator);
                } catch (Exception ex) {
                    emitContext.flag = true;
                    return null;
                }

                if (emitContext.flag) {
                    return null;
                }
            }
        }

        emitContext.bytecodeBuffer.write(255);
        emitContext.bytecodeBuffer.write(RegVmOpcodes.computePackThreeRegOperands(0, 0, 0));
        emitContext.bytecodeBuffer.write(RegVmOpcodes.computePackRegAndImmOperands(0, 0));
        return emitContext.bytecodeBuffer.toByteArray();
    }

    private void emitTypedOperand(RegisterVmEmitter.EmitContext seedPerInstanceRandom7, int count, int countArg, int count2, int count3, int count4) {
        seedPerInstanceRandom7.bytecodeBuffer.write(count);
        seedPerInstanceRandom7.bytecodeBuffer.write(RegVmOpcodes.computePackThreeRegOperands(countArg, count2, 0));
        seedPerInstanceRandom7.bytecodeBuffer.write(RegVmOpcodes.computePackRegAndImmOperands(count3, count4));
    }

    private void emitIntOperand(RegisterVmEmitter.EmitContext seedPerInstanceRandom7, int count, RegisterVmEmitter.RegisterLruAllocator registerLruAllocator, int countArg) {
        int countAlt = registerLruAllocator.countHotEntriesHelper();
        int countNext = countArg >= -128 && countArg <= 127 ? 1 : 2;
        seedPerInstanceRandom7.bytecodeBuffer.write(count);
        seedPerInstanceRandom7.bytecodeBuffer.write(RegVmOpcodes.computePackThreeRegOperands(countAlt, 0, countNext));
        if (countNext == 1) {
            seedPerInstanceRandom7.bytecodeBuffer.write(countArg & 0xFF);
        } else {
            byte[] bytes = new byte[4];
            RegVmOpcodes.writeLittleEndianInt(bytes, 0, countArg);
            seedPerInstanceRandom7.bytecodeBuffer.write(bytes, 0, 4);
        }

        registerLruAllocator.advanceSlotCounters(countAlt);
    }

    private void emitExpressionCopy(RegisterVmEmitter.EmitContext seedPerInstanceRandom7, int count, RegisterVmEmitter.RegisterLruAllocator registerLruAllocator) {
        int countAlt = registerLruAllocator.countHotEntriesAlt();
        int countNext = registerLruAllocator.countHotEntriesAlt();
        int countCur = registerLruAllocator.countHotEntriesHelper();
        this.emitTypedOperand(seedPerInstanceRandom7, count, countCur, countNext, countAlt, 0);
        registerLruAllocator.advanceSlotCounters(countCur);
        registerLruAllocator.clearSlotIfInRange(countAlt);
        registerLruAllocator.clearSlotIfInRange(countNext);
    }

    private boolean hasReferenceTypesInSignature(MethodNode methodNode, Type type, Type[] types) {
        int count = type.getSort();
        if (count != 10 && count != 9 && count != 11) {
            for (Type typeAlt : types) {
                int intSort = typeAlt.getSort();
                if (intSort == 10 || intSort == 9 || intSort == 11 || intSort == 0) {
                    return false;
                }
            }

            if (methodNode.tryCatchBlocks != null && !methodNode.tryCatchBlocks.isEmpty()) {
                return false;
            }

            for (AbstractInsnNode idx = methodNode.instructions.getFirst(); idx != null; idx = idx.getNext()) {
                int intOpcode = idx.getOpcode();
                if (intOpcode >= 0) {
                    if (idx instanceof MethodInsnNode || idx instanceof FieldInsnNode || idx instanceof TypeInsnNode) {
                        return false;
                    }

                    if (idx instanceof LdcInsnNode ldcInsn
                            && !(ldcInsn.cst instanceof Integer)
                            && !(ldcInsn.cst instanceof Long)
                            && !(ldcInsn.cst instanceof Float)
                            && !(ldcInsn.cst instanceof Double)) {
                        return false;
                    }

                    switch (intOpcode) {
                        case 1:
                        case 25:
                        case 46:
                        case 47:
                        case 48:
                        case 49:
                        case 50:
                        case 51:
                        case 52:
                        case 53:
                        case 58:
                        case 79:
                        case 80:
                        case 81:
                        case 82:
                        case 83:
                        case 84:
                        case 85:
                        case 86:
                        case 168:
                        case 169:
                        case 176:
                        case 186:
                        case 190:
                        case 191:
                        case 194:
                        case 195:
                        case 197:
                            return false;
                    }
                }
            }

            return true;
        } else {
            return false;
        }
    }

    public String usedByEmitAotCoreBody(ClassMetadataEntry classEntry, MethodAccessFlags methodEntry, NativeCompilationSession nativeCompilationSession, NativeSourceShardManager nativeSourceShardManager, NativeVmCommonUtils nativeVmCommonUtils, Frame<BasicValue>[] frame, String text) {
        MethodNode methodNode = methodEntry.getMethodNode();
        Type type = Type.getReturnType(methodEntry.getMethodDescriptor());
        Type[] types = Type.getArgumentTypes(methodEntry.getMethodDescriptor());
        if (methodNode.instructions.size() < 4) {
            LONG_COUNTER.incrementAndGet();
            return null;
        }

        if (methodNode.maxLocals <= 32 && this.hasReferenceTypesInSignature(methodNode, type, types)) {
            byte[] bytes = this.writeOutput(methodNode);
            if (bytes != null && bytes.length != 0) {
                boolean flagAlt = methodEntry.isStaticFlag();
                int count = METHOD_COUNTER.getAndIncrement();
                String textAlt = this.emitJniFunctionHeader(text, bytes, count, type, types, flagAlt, this.seedValue, null);
                compiledMethodCount.incrementAndGet();
                return textAlt;
            } else {
                LONG_COUNTER.incrementAndGet();
                return null;
            }
        } else {
            LONG_COUNTER.incrementAndGet();
            return null;
        }
    }

    public int readCachedCounterAsInt() {
        return (int) LONG_COUNTER.get();
    }

    private void writeOutput(RegisterVmEmitter.EmitContext seedPerInstanceRandom7, int count, RegisterVmEmitter.RegisterLruAllocator registerLruAllocator) {
        seedPerInstanceRandom7.bytecodeBuffer.write(count);
        seedPerInstanceRandom7.bytecodeBuffer.write(RegVmOpcodes.computePackThreeRegOperands(0, 0, 0));
        seedPerInstanceRandom7.bytecodeBuffer.write(RegVmOpcodes.computePackRegAndImmOperands(0, 0));
    }

    private void emitLocalLoad(RegisterVmEmitter.EmitContext seedPerInstanceRandom7, int count, RegisterVmEmitter.RegisterLruAllocator registerLruAllocator) {
        int countAlt = registerLruAllocator.countHotEntriesAlt();
        int countNext = registerLruAllocator.countHotEntriesHelper();
        this.emitTypedOperand(seedPerInstanceRandom7, count, countNext, countAlt, 0, 0);
        registerLruAllocator.advanceSlotCounters(countNext);
        registerLruAllocator.clearSlotIfInRange(countAlt);
    }

    private int jumpDistanceTimesThree(JumpInsnNode jumpInsn, AbstractInsnNode insn, MethodNode methodNode) {
        InsnList insns = methodNode.instructions;
        int intSlot = insns.indexOf(jumpInsn.label);
        int count = insns.indexOf(insn);
        return (intSlot - count) * 3;
    }

    private void fillRandomBytes(RegisterVmEmitter.EmitContext seedPerInstanceRandom7, RegisterVmEmitter.RegisterLruAllocator registerLruAllocator, AbstractInsnNode instruction, MethodNode methodNode) {
        int intSize = seedPerInstanceRandom7.entries.size();
        seedPerInstanceRandom7.entries.add(intSize);
        int count = registerLruAllocator.countHotEntriesSecondary();
        seedPerInstanceRandom7.bytecodeBuffer.write(130);
        seedPerInstanceRandom7.bytecodeBuffer.write(RegVmOpcodes.computePackThreeRegOperands(0, 0, 2));
        byte[] bytes = new byte[4];
        RegVmOpcodes.writeLittleEndianInt(bytes, 0, intSize);
        seedPerInstanceRandom7.bytecodeBuffer.write(bytes, 0, 4);
        registerLruAllocator.resetAllSlots();
    }

    private void computeProcessTargetItem(AbstractInsnNode instruction, MethodNode methodNode, RegisterVmEmitter.EmitContext seedPerInstanceRandom7, RegisterVmEmitter.RegisterLruAllocator registerLruAllocator) {
        int intOpcode = instruction.getOpcode();
        switch (intOpcode) {
            case 1:
                this.emitIntOperand(seedPerInstanceRandom7, 146, registerLruAllocator, 0);
                break;
            case 2:
                this.emitIntOperand(seedPerInstanceRandom7, 146, registerLruAllocator, -1);
                break;
            case 3:
                this.emitIntOperand(seedPerInstanceRandom7, 146, registerLruAllocator, 0);
                break;
            case 4:
                this.emitIntOperand(seedPerInstanceRandom7, 146, registerLruAllocator, 1);
                break;
            case 5:
                this.emitIntOperand(seedPerInstanceRandom7, 146, registerLruAllocator, 2);
                break;
            case 6:
                this.emitIntOperand(seedPerInstanceRandom7, 146, registerLruAllocator, 3);
                break;
            case 7:
                this.emitIntOperand(seedPerInstanceRandom7, 146, registerLruAllocator, 4);
                break;
            case 8:
                this.emitIntOperand(seedPerInstanceRandom7, 146, registerLruAllocator, 5);
                break;
            case 9:
                int count = registerLruAllocator.countHotEntriesHelper();
                this.emitIntOperand(seedPerInstanceRandom7, 146, registerLruAllocator, 0);
                registerLruAllocator.clearSlotIfInRange(count);
                break;
            case 10:
                int countAlt = registerLruAllocator.countHotEntriesHelper();
                this.emitIntOperand(seedPerInstanceRandom7, 146, registerLruAllocator, 1);
                registerLruAllocator.clearSlotIfInRange(countAlt);
                break;
            case 11:
                this.emitIntOperand(seedPerInstanceRandom7, 146, registerLruAllocator, Float.floatToIntBits(0.0F));
                break;
            case 12:
                this.emitIntOperand(seedPerInstanceRandom7, 146, registerLruAllocator, Float.floatToIntBits(1.0F));
                break;
            case 13:
                this.emitIntOperand(seedPerInstanceRandom7, 146, registerLruAllocator, Float.floatToIntBits(2.0F));
                break;
            case 14:
                this.emitIntOperand(seedPerInstanceRandom7, 146, registerLruAllocator, 0);
                break;
            case 15:
                this.emitIntOperand(seedPerInstanceRandom7, 146, registerLruAllocator, 1);
                break;
            case 16:
                int countNext = ((IntInsnNode) instruction).operand;
                this.emitIntOperand(seedPerInstanceRandom7, 146, registerLruAllocator, countNext);
                break;
            case 17:
                int countCur = ((IntInsnNode) instruction).operand;
                this.emitIntOperand(seedPerInstanceRandom7, 146, registerLruAllocator, countCur);
                break;
            case 18:
                Object obj = ((LdcInsnNode) instruction).cst;
                if (obj instanceof Integer integer) {
                    this.emitIntOperand(seedPerInstanceRandom7, 146, registerLruAllocator, integer);
                } else if (obj instanceof Long longValue) {
                    int countPrev = registerLruAllocator.countHotEntriesHelper();
                    int countExtra = (int) (longValue >> 32);
                    int countWork = longValue.intValue();
                    this.emitIntOperand(seedPerInstanceRandom7, 146, registerLruAllocator, countWork);
                    registerLruAllocator.clearSlotIfInRange(countPrev);
                } else if (obj instanceof Float floatValue) {
                    this.emitIntOperand(seedPerInstanceRandom7, 146, registerLruAllocator, Float.floatToIntBits(floatValue));
                } else if (obj instanceof Double doubleValue) {
                    long seed = Double.doubleToLongBits(doubleValue);
                    int countTemp = registerLruAllocator.countHotEntriesHelper();
                    this.emitIntOperand(seedPerInstanceRandom7, 146, registerLruAllocator, (int) seed);
                    registerLruAllocator.clearSlotIfInRange(countTemp);
                } else {
                    this.fillRandomBytes(seedPerInstanceRandom7, registerLruAllocator, instruction, methodNode);
                }
                break;
            case 19:
            case 20:
            case 26:
            case 27:
            case 28:
            case 29:
            case 30:
            case 31:
            case 32:
            case 33:
            case 34:
            case 35:
            case 36:
            case 37:
            case 38:
            case 39:
            case 40:
            case 41:
            case 42:
            case 43:
            case 44:
            case 45:
            case 59:
            case 60:
            case 61:
            case 62:
            case 63:
            case 64:
            case 65:
            case 66:
            case 67:
            case 68:
            case 69:
            case 70:
            case 71:
            case 72:
            case 73:
            case 74:
            case 75:
            case 76:
            case 77:
            case 78:
            case 88:
            case 90:
            case 91:
            case 92:
            case 93:
            case 94:
            case 132:
            case 145:
            case 146:
            case 147:
            case 148:
            case 149:
            case 150:
            case 151:
            case 152:
            case 159:
            case 160:
            case 161:
            case 162:
            case 163:
            case 164:
            case 165:
            case 166:
            case 168:
            case 169:
            case 170:
            case 171:
            case 186:
            case 191:
            case 194:
            case 195:
            case 196:
            case 197:
            default:
                this.fillRandomBytes(seedPerInstanceRandom7, registerLruAllocator, instruction, methodNode);
                break;
            case 21:
            case 22:
            case 23:
            case 24:
            case 25:
                VarInsnNode varInsnNode = (VarInsnNode) instruction;
                int countSub = registerLruAllocator.countHotEntriesHelper();
                this.emitIntOperand(seedPerInstanceRandom7, 146, registerLruAllocator, varInsnNode.var);
                registerLruAllocator.advanceSlotCounters(countSub);
                break;
            case 46:
                this.emitExpressionCopy(seedPerInstanceRandom7, 80, registerLruAllocator);
                break;
            case 47:
                this.emitExpressionCopy(seedPerInstanceRandom7, 81, registerLruAllocator);
                break;
            case 48:
                this.emitExpressionCopy(seedPerInstanceRandom7, 82, registerLruAllocator);
                break;
            case 49:
                this.emitExpressionCopy(seedPerInstanceRandom7, 83, registerLruAllocator);
                break;
            case 50:
                this.emitExpressionCopy(seedPerInstanceRandom7, 84, registerLruAllocator);
                break;
            case 51:
                this.emitExpressionCopy(seedPerInstanceRandom7, 85, registerLruAllocator);
                break;
            case 52:
                this.emitExpressionCopy(seedPerInstanceRandom7, 86, registerLruAllocator);
                break;
            case 53:
                this.emitExpressionCopy(seedPerInstanceRandom7, 87, registerLruAllocator);
                break;
            case 54:
            case 55:
            case 56:
            case 57:
            case 58:
                VarInsnNode varInsn = (VarInsnNode) instruction;
                int countInner = registerLruAllocator.countHotEntriesAlt();
                this.emitTypedOperand(seedPerInstanceRandom7, 3, 0, countInner, 0, varInsn.var);
                registerLruAllocator.clearSlotIfInRange(countInner);
                break;
            case 79:
                this.emitExpressionCopy(seedPerInstanceRandom7, 88, registerLruAllocator);
                break;
            case 80:
                this.emitExpressionCopy(seedPerInstanceRandom7, 89, registerLruAllocator);
                break;
            case 81:
                this.emitExpressionCopy(seedPerInstanceRandom7, 90, registerLruAllocator);
                break;
            case 82:
                this.emitExpressionCopy(seedPerInstanceRandom7, 91, registerLruAllocator);
                break;
            case 83:
                this.emitExpressionCopy(seedPerInstanceRandom7, 92, registerLruAllocator);
                break;
            case 84:
                this.emitExpressionCopy(seedPerInstanceRandom7, 93, registerLruAllocator);
                break;
            case 85:
                this.emitExpressionCopy(seedPerInstanceRandom7, 94, registerLruAllocator);
                break;
            case 86:
                this.emitExpressionCopy(seedPerInstanceRandom7, 95, registerLruAllocator);
                break;
            case 87:
                int countOuter = registerLruAllocator.countHotEntriesAlt();
                registerLruAllocator.clearSlotIfInRange(countOuter);
                break;
            case 89:
                int countAux = registerLruAllocator.countHotEntries();
                int countFirst = registerLruAllocator.countHotEntriesHelper();
                this.emitTypedOperand(seedPerInstanceRandom7, 144, countFirst, countAux, 0, 0);
                registerLruAllocator.advanceSlotCounters(countFirst);
                break;
            case 95:
                this.writeOutput(seedPerInstanceRandom7, 6, registerLruAllocator);
                break;
            case 96:
                this.emitExpressionCopy(seedPerInstanceRandom7, 16, registerLruAllocator);
                break;
            case 97:
                this.emitExpressionCopy(seedPerInstanceRandom7, 32, registerLruAllocator);
                break;
            case 98:
                this.emitExpressionCopy(seedPerInstanceRandom7, 48, registerLruAllocator);
                break;
            case 99:
                this.emitExpressionCopy(seedPerInstanceRandom7, 54, registerLruAllocator);
                break;
            case 100:
                this.emitExpressionCopy(seedPerInstanceRandom7, 17, registerLruAllocator);
                break;
            case 101:
                this.emitExpressionCopy(seedPerInstanceRandom7, 33, registerLruAllocator);
                break;
            case 102:
                this.emitExpressionCopy(seedPerInstanceRandom7, 49, registerLruAllocator);
                break;
            case 103:
                this.emitExpressionCopy(seedPerInstanceRandom7, 55, registerLruAllocator);
                break;
            case 104:
                this.emitExpressionCopy(seedPerInstanceRandom7, 18, registerLruAllocator);
                break;
            case 105:
                this.emitExpressionCopy(seedPerInstanceRandom7, 34, registerLruAllocator);
                break;
            case 106:
                this.emitExpressionCopy(seedPerInstanceRandom7, 50, registerLruAllocator);
                break;
            case 107:
                this.emitExpressionCopy(seedPerInstanceRandom7, 56, registerLruAllocator);
                break;
            case 108:
                this.emitExpressionCopy(seedPerInstanceRandom7, 19, registerLruAllocator);
                break;
            case 109:
                this.emitExpressionCopy(seedPerInstanceRandom7, 35, registerLruAllocator);
                break;
            case 110:
                this.emitExpressionCopy(seedPerInstanceRandom7, 51, registerLruAllocator);
                break;
            case 111:
                this.emitExpressionCopy(seedPerInstanceRandom7, 57, registerLruAllocator);
                break;
            case 112:
                this.emitExpressionCopy(seedPerInstanceRandom7, 20, registerLruAllocator);
                break;
            case 113:
                this.emitExpressionCopy(seedPerInstanceRandom7, 36, registerLruAllocator);
                break;
            case 114:
                this.emitExpressionCopy(seedPerInstanceRandom7, 52, registerLruAllocator);
                break;
            case 115:
                this.emitExpressionCopy(seedPerInstanceRandom7, 58, registerLruAllocator);
                break;
            case 116:
                int countSecond = registerLruAllocator.countHotEntriesHelper();
                int countThird = registerLruAllocator.countHotEntriesAlt();
                this.emitTypedOperand(seedPerInstanceRandom7, 21, countSecond, countThird, 0, 0);
                registerLruAllocator.advanceSlotCounters(countSecond);
                registerLruAllocator.clearSlotIfInRange(countThird);
                break;
            case 117:
                int countFourth = registerLruAllocator.countHotEntriesHelper();
                int countFifth = registerLruAllocator.countHotEntriesAlt();
                this.emitTypedOperand(seedPerInstanceRandom7, 37, countFourth, countFifth, 0, 0);
                registerLruAllocator.advanceSlotCounters(countFourth);
                registerLruAllocator.clearSlotIfInRange(countFifth);
                break;
            case 118:
                int countSixth = registerLruAllocator.countHotEntriesHelper();
                int countSeventh = registerLruAllocator.countHotEntriesAlt();
                this.emitTypedOperand(seedPerInstanceRandom7, 53, countSixth, countSeventh, 0, 0);
                registerLruAllocator.advanceSlotCounters(countSixth);
                registerLruAllocator.clearSlotIfInRange(countSeventh);
                break;
            case 119:
                int countEighth = registerLruAllocator.countHotEntriesHelper();
                int countNinth = registerLruAllocator.countHotEntriesAlt();
                this.emitTypedOperand(seedPerInstanceRandom7, 59, countEighth, countNinth, 0, 0);
                registerLruAllocator.advanceSlotCounters(countEighth);
                registerLruAllocator.clearSlotIfInRange(countNinth);
                break;
            case 120:
                this.emitExpressionCopy(seedPerInstanceRandom7, 25, registerLruAllocator);
                break;
            case 121:
                this.emitExpressionCopy(seedPerInstanceRandom7, 41, registerLruAllocator);
                break;
            case 122:
                this.emitExpressionCopy(seedPerInstanceRandom7, 26, registerLruAllocator);
                break;
            case 123:
                this.emitExpressionCopy(seedPerInstanceRandom7, 42, registerLruAllocator);
                break;
            case 124:
                this.emitExpressionCopy(seedPerInstanceRandom7, 27, registerLruAllocator);
                break;
            case 125:
                this.emitExpressionCopy(seedPerInstanceRandom7, 43, registerLruAllocator);
                break;
            case 126:
                this.emitExpressionCopy(seedPerInstanceRandom7, 22, registerLruAllocator);
                break;
            case 127:
                this.emitExpressionCopy(seedPerInstanceRandom7, 38, registerLruAllocator);
                break;
            case 128:
                this.emitExpressionCopy(seedPerInstanceRandom7, 23, registerLruAllocator);
                break;
            case 129:
                this.emitExpressionCopy(seedPerInstanceRandom7, 39, registerLruAllocator);
                break;
            case 130:
                this.emitExpressionCopy(seedPerInstanceRandom7, 24, registerLruAllocator);
                break;
            case 131:
                this.emitExpressionCopy(seedPerInstanceRandom7, 40, registerLruAllocator);
                break;
            case 133:
                this.emitLocalLoad(seedPerInstanceRandom7, 64, registerLruAllocator);
                break;
            case 134:
                this.emitLocalLoad(seedPerInstanceRandom7, 65, registerLruAllocator);
                break;
            case 135:
                this.emitLocalLoad(seedPerInstanceRandom7, 66, registerLruAllocator);
                break;
            case 136:
                this.emitLocalLoad(seedPerInstanceRandom7, 67, registerLruAllocator);
                break;
            case 137:
                this.emitLocalLoad(seedPerInstanceRandom7, 68, registerLruAllocator);
                break;
            case 138:
                this.emitLocalLoad(seedPerInstanceRandom7, 69, registerLruAllocator);
                break;
            case 139:
                this.emitLocalLoad(seedPerInstanceRandom7, 70, registerLruAllocator);
                break;
            case 140:
                this.emitLocalLoad(seedPerInstanceRandom7, 71, registerLruAllocator);
                break;
            case 141:
                this.emitLocalLoad(seedPerInstanceRandom7, 72, registerLruAllocator);
                break;
            case 142:
                this.emitLocalLoad(seedPerInstanceRandom7, 73, registerLruAllocator);
                break;
            case 143:
                this.emitLocalLoad(seedPerInstanceRandom7, 74, registerLruAllocator);
                break;
            case 144:
                this.emitLocalLoad(seedPerInstanceRandom7, 75, registerLruAllocator);
                break;
            case 153:
            case 154:
            case 155:
            case 156:
            case 157:
            case 158:
            case 198:
            case 199:
                byte bVal = switch (intOpcode) {
                    case 153 -> 96;
                    case 154 -> 97;
                    case 155 -> 98;
                    case 156 -> 99;
                    case 157 -> 100;
                    case 158 -> 101;
                    case 198 -> 105;
                    case 199 -> 106;
                    default -> 96;
                };
                int countTenth = registerLruAllocator.countHotEntriesAlt();
                JumpInsnNode jumpInsnNode = (JumpInsnNode) instruction;
                int countAlpha = this.jumpDistanceTimesThree(jumpInsnNode, instruction, methodNode);
                seedPerInstanceRandom7.bytecodeBuffer.write(bVal);
                seedPerInstanceRandom7.bytecodeBuffer.write(RegVmOpcodes.computePackThreeRegOperands(0, countTenth, 2));
                byte[] bytes = new byte[4];
                RegVmOpcodes.writeLittleEndianInt(bytes, 0, countAlpha);
                seedPerInstanceRandom7.bytecodeBuffer.write(bytes, 0, 4);
                registerLruAllocator.clearSlotIfInRange(countTenth);
                break;
            case 167:
                JumpInsnNode jumpInsn = (JumpInsnNode) instruction;
                int countBeta = this.jumpDistanceTimesThree(jumpInsn, instruction, methodNode);
                seedPerInstanceRandom7.bytecodeBuffer.write(104);
                seedPerInstanceRandom7.bytecodeBuffer.write(RegVmOpcodes.computePackThreeRegOperands(0, 0, 2));
                byte[] bytesAlt = new byte[4];
                RegVmOpcodes.writeLittleEndianInt(bytesAlt, 0, countBeta);
                seedPerInstanceRandom7.bytecodeBuffer.write(bytesAlt, 0, 4);
                break;
            case 172:
                int countGamma = registerLruAllocator.countHotEntriesAlt();
                seedPerInstanceRandom7.bytecodeBuffer.write(161);
                seedPerInstanceRandom7.bytecodeBuffer.write(RegVmOpcodes.computePackThreeRegOperands(0, countGamma, 0));
                seedPerInstanceRandom7.bytecodeBuffer.write(RegVmOpcodes.computePackRegAndImmOperands(0, 0));
                registerLruAllocator.clearSlotIfInRange(countGamma);
                break;
            case 173:
                int countDelta = registerLruAllocator.countHotEntriesAlt();
                seedPerInstanceRandom7.bytecodeBuffer.write(162);
                seedPerInstanceRandom7.bytecodeBuffer.write(RegVmOpcodes.computePackThreeRegOperands(0, countDelta, 0));
                seedPerInstanceRandom7.bytecodeBuffer.write(RegVmOpcodes.computePackRegAndImmOperands(0, 0));
                registerLruAllocator.clearSlotIfInRange(countDelta);
                break;
            case 174:
                int countEpsilon = registerLruAllocator.countHotEntriesAlt();
                seedPerInstanceRandom7.bytecodeBuffer.write(163);
                seedPerInstanceRandom7.bytecodeBuffer.write(RegVmOpcodes.computePackThreeRegOperands(0, countEpsilon, 0));
                seedPerInstanceRandom7.bytecodeBuffer.write(RegVmOpcodes.computePackRegAndImmOperands(0, 0));
                registerLruAllocator.clearSlotIfInRange(countEpsilon);
                break;
            case 175:
                int countZeta = registerLruAllocator.countHotEntriesAlt();
                seedPerInstanceRandom7.bytecodeBuffer.write(164);
                seedPerInstanceRandom7.bytecodeBuffer.write(RegVmOpcodes.computePackThreeRegOperands(0, countZeta, 0));
                seedPerInstanceRandom7.bytecodeBuffer.write(RegVmOpcodes.computePackRegAndImmOperands(0, 0));
                registerLruAllocator.clearSlotIfInRange(countZeta);
                break;
            case 176:
                int countEta = registerLruAllocator.countHotEntriesAlt();
                seedPerInstanceRandom7.bytecodeBuffer.write(165);
                seedPerInstanceRandom7.bytecodeBuffer.write(RegVmOpcodes.computePackThreeRegOperands(0, countEta, 0));
                seedPerInstanceRandom7.bytecodeBuffer.write(RegVmOpcodes.computePackRegAndImmOperands(0, 0));
                registerLruAllocator.clearSlotIfInRange(countEta);
                break;
            case 177:
                seedPerInstanceRandom7.bytecodeBuffer.write(160);
                seedPerInstanceRandom7.bytecodeBuffer.write(RegVmOpcodes.computePackThreeRegOperands(0, 0, 0));
                seedPerInstanceRandom7.bytecodeBuffer.write(RegVmOpcodes.computePackRegAndImmOperands(0, 0));
                break;
            case 178:
            case 179:
            case 180:
            case 181:
            case 187:
            case 188:
            case 189:
            case 192:
            case 193:
                this.fillRandomBytes(seedPerInstanceRandom7, registerLruAllocator, instruction, methodNode);
                break;
            case 182:
            case 183:
            case 184:
            case 185:
                this.fillRandomBytes(seedPerInstanceRandom7, registerLruAllocator, instruction, methodNode);
                break;
            case 190:
                this.emitLocalLoad(seedPerInstanceRandom7, 119, registerLruAllocator);
        }
    }

    public String emitJniFunctionHeader(String text, byte[] data, int count, Type type, Type[] types, boolean flag, long value, int[] values) {
        StringBuilder out = new StringBuilder(8192);
        byte[] bytes = this.flag ? VmCryptoPrimitives.computeXteaCtrCryptPayload(data, this.seedValue, count) : data;
        int len = (bytes.length + 64 - 1) / 64;
        String textAlt = flag ? "jclass" : "jobject";
        out.append("// ChimeraVM RegVM-8 method %d\n".formatted(count));
        out.append("__attribute__((visibility(\"hidden\"), noinline, used))\n");
        out.append("%s JNICALL %s(JNIEnv *env, %s thiz".formatted(NativeCodegenSupport.voidTypeName(type), text, textAlt));

        for (int idx = 0; idx < types.length; idx++) {
            out.append(", ").append(NativeCodegenSupport.voidTypeName(types[idx])).append(" arg").append(idx);
        }

        out.append(") {\n");
        int lenAlt = (int) (this.seedValue ^ count * -2960836687051489901L ^ (long) bytes.length << 13 ^ value);
        out.append("    if (nbsp_antidebug_check() >= aide_entry_threshold_v(")
                .append(count)
                .append(", ")
                .append(toHex8(lenAlt))
                .append("u)) { return")
                .append(type.getSort() == 0 ? "" : " 0")
                .append("; }\n");
        out.append("    StackValue locals[%d];\n".formatted(Math.max(8, types.length + (flag ? 0 : 1))));
        out.append("    StackValue stack[256];\n");
        out.append("    StackValue ret; memset(&ret, 0, sizeof(ret));\n");
        int intCount = 0;
        if (!flag) {
            out.append("    locals[0].l = thiz;\n");
            intCount = 1;
        }

        for (int idxAlt = 0; idxAlt < types.length; idxAlt++) {
            String textNext = NativeCodegenSupport.descriptorLetterForSort(types[idxAlt]);
            out.append("    locals[").append(intCount).append("].").append(textNext).append(" = arg").append(idxAlt).append(";\n");
            intCount += types[idxAlt].getSize();
        }

        int countAlt = intCount;
        out.append("    static const AIDE_CVMP_SECTION unsigned char bc_enc[] = {");

        for (int idxNext = 0; idxNext < bytes.length; idxNext++) {
            if (idxNext % 16 == 0) {
                out.append("\n        ");
            }

            out.append(String.format("0x%02X,", bytes[idxNext] & 255));
        }

        out.append("\n    };\n");
        if (this.flag) {
            out.append("    static const uint64_t bc_key_material[").append(Math.max(1, len)).append("][3] = {\n");

            for (int idxCur = 0; idxCur < Math.max(1, len); idxCur++) {
                long[] longArray = VmCryptoPrimitives.deriveXteaKeysKdf(this.seedValue, count, idxCur);
                out.append("        { 0x")
                        .append(String.format("%016X", longArray[0]))
                        .append("ULL, 0x")
                        .append(String.format("%016X", longArray[1]))
                        .append("ULL, 0x")
                        .append(String.format("%016X", longArray[2]))
                        .append("ULL },\n");
            }

            out.append("    };\n");
        }

        out.append("    unsigned char bc_dec[").append(bytes.length).append("];\n");
        if (this.flag) {
            out.append("    memcpy(bc_dec, bc_enc, ").append(bytes.length).append(");\n");
            out.append("    for (int blk = 0; blk < ").append(len).append("; blk++) {\n");
            out.append("        aide_vmp_refill_window(bc_dec, ")
                    .append(bytes.length)
                    .append(", blk, bc_key_material[blk][0], bc_key_material[blk][1], bc_key_material[blk][2]);\n");
            out.append("    }\n");
        } else {
            out.append("    memcpy(bc_dec, bc_enc, ").append(bytes.length).append(");\n");
        }

        out.append("    int rc = rvm8_run(env, thiz, bc_dec, %d, locals, %d, stack, 256, NULL, 0, NULL, 0, %d, &ret);\n".formatted(bytes.length, countAlt, count));
        out.append("    if (rc != 0) { return").append(type.getSort() == 0 ? "" : " 0").append("; }\n");
        switch (type.getSort()) {
            case 0:
                out.append("    return;\n");
                break;
            case 1:
            case 2:
            case 3:
            case 4:
            case 5:
            default:
                out.append("    return ").append(NativeCodegenSupport.castToPrimitive(type, "ret.i")).append(";\n");
                break;
            case 6:
                out.append("    return ret.f;\n");
                break;
            case 7:
                out.append("    return ret.j;\n");
                break;
            case 8:
                out.append("    return ret.d;\n");
                break;
            case 9:
            case 10:
                out.append("    return ret.l;\n");
        }

        out.append("}\n\n");
        return out.toString();
    }

    public int getCompiledMethodCount() {
        return (int) compiledMethodCount.get();
    }

    static class EmitContext {
        final List<String> entriesSecondary;
        final List<String> entriesTertiary;
        final List<Integer> entries;
        final ByteArrayOutputStream bytecodeBuffer = new ByteArrayOutputStream(4096);
        final Map<AbstractInsnNode, Integer> insnNode;
        boolean flag;
        int indexOrCountSecondary;
        int indexOrCount;

        EmitContext() {
            this.entries = new ArrayList<>();
            this.entriesSecondary = new ArrayList<>();
            this.entriesTertiary = new ArrayList<>();
            this.insnNode = new HashMap<>();
            this.indexOrCountSecondary = 0;
            this.indexOrCount = 0;
            this.flag = false;
        }
    }

    static class RegisterLruAllocator {
        private final int[] indexTable;
        private final int[] indexTableSecondary;
        private final int indexOrCount;
        private int indexOrCountTertiary;
        private int indexOrCountSecondary = 0;

        RegisterLruAllocator(int count) {
            this.indexOrCountTertiary = 0;
            this.indexOrCount = count;
            this.indexTableSecondary = new int[count];
            this.indexTable = new int[count];
        }

        int countHotEntriesAlt() {
            int count = -1;
            int intCount = 0;

            for (int idx = 0; idx < this.indexOrCount; idx++) {
                if (this.indexTableSecondary[idx] > intCount) {
                    intCount = this.indexTableSecondary[idx];
                    count = idx;
                }
            }

            if (count >= 0) {
                this.indexTableSecondary[count] = 0;
            }

            return count >= 0 ? count : 0;
        }

        int countHotEntries() {
            int intCount = 0;
            int count = 0;

            for (int idx = 0; idx < this.indexOrCount; idx++) {
                if (this.indexTableSecondary[idx] > count) {
                    count = this.indexTableSecondary[idx];
                    intCount = idx;
                }
            }

            return intCount;
        }

        void advanceSlotCounters(int count) {
            this.indexTableSecondary[count] = ++this.indexOrCountTertiary;
            this.indexTable[count] = ++this.indexOrCountSecondary;
        }

        void clearSlotIfInRange(int count) {
            if (count >= 0 && count < this.indexOrCount) {
                this.indexTableSecondary[count] = 0;
            }
        }

        void resetAllSlots() {
            for (int idx = 0; idx < this.indexOrCount; idx++) {
                this.indexTableSecondary[idx] = 0;
            }

            this.indexOrCountTertiary = 0;
        }

        int countHotEntriesSecondary() {
            int intCount = 0;

            for (int idx = 0; idx < this.indexOrCount; idx++) {
                if (this.indexTableSecondary[idx] > 0) {
                    intCount++;
                }
            }

            return intCount;
        }

        int countHotEntriesHelper() {
            for (int idx = 0; idx < this.indexOrCount; idx++) {
                if (this.indexTableSecondary[idx] == 0) {
                    this.indexTableSecondary[idx] = ++this.indexOrCountTertiary;
                    this.indexTable[idx] = ++this.indexOrCountSecondary;
                    return idx;
                }
            }

            int intCount = 0;

            for (int idxAlt = 1; idxAlt < this.indexOrCount; idxAlt++) {
                if (this.indexTable[idxAlt] < this.indexTable[intCount]) {
                    intCount = idxAlt;
                }
            }

            this.indexTableSecondary[intCount] = ++this.indexOrCountTertiary;
            this.indexTable[intCount] = ++this.indexOrCountSecondary;
            return intCount;
        }
    }
}
