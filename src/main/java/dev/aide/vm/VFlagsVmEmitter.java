package dev.aide.vm;

import dev.aide.ObfuscatorConfig;
import dev.aide.antirev.AntiIdaProtectionTemplates;
import dev.aide.model.ClassMetadataEntry;
import dev.aide.model.MethodAccessFlags;
import dev.aide.nativegen.NativeCodegenSupport;
import dev.aide.nativegen.NativeCompilationSession;
import dev.aide.nativegen.NativeSourceShardManager;
import dev.aide.nativegen.NativeStringObfuscator;
import dev.aide.util.AideLogger;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.*;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.Frame;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Map.Entry;
import java.util.concurrent.atomic.AtomicInteger;

public class VFlagsVmEmitter {
    private static final int VF_OP_PUTFIELD = 83;
    private static final int VF_CF = 1;
    private static final int VF_OP_TIMING_CHECK = 173;
    private static final int VF_OP_IDIV = 5;
    private static final int VF_OP_LSUB = 73;
    private static final int VF_OP_GOTO = 20;
    private static final int VF_OP_LOR = 77;
    private static final int VF_OP_IUSHR = 12;
    private static final int VF_OP_INSTANCEOF = 122;
    private static final int VF_OP_RETURN = 51;
    private static final int VF_OP_ISTORE = 33;
    private static final int VF_OP_INEG = 13;
    private static final int VF_OP_LSHR = 79;
    private static final int VF_OP_INVOKESTATIC = 113;
    private static final int VF_OP_NEW = 120;
    private static final int VF_OP_BALOAD = 97;
    private static final int VF_PF = 4;
    private static final int VF_OP_SASTORE = 109;
    private static final int VF_OP_LADD = 72;
    private static final int VF_OP_IF_ICMPNE = 22;
    private static final int VF_OP_INVOKEVIRTUAL = 112;
    private static final int VF_OP_PUTSTATIC = 81;
    private static final int VF_OP_IF_SF = 18;
    private static final int VF_OP_IF_ICMPLE = 26;
    private static final int VF_OP_IF_ACMPEQ = 132;
    private static final int VF_OP_ACONST_NULL = 131;
    private static final int VF_OP_INVOKESPECIAL = 114;
    private static final int VF_OP_LDC_STRING = 138;
    private static final int VF_OP_I2S = 67;
    private static final int VF_OP_LXOR = 75;
    private static final int VF_ZF = 64;
    private static final int VF_OP_IFNULL = 134;
    private static final int VF_OP_L2I = 69;
    private static final int VF_OP_ANEWARRAY = 104;
    private static final int VF_OP_IF_ICMPEQ = 21;
    private static final int VF_OP_IRETURN = 48;
    private static final int VF_OP_ILOAD = 32;
    private static final int VF_OP_IF_ICMPGT = 25;
    private static final int VF_OP_IF_NSF = 19;
    private static final AtomicInteger METHOD_COUNTER = new AtomicInteger();
    private static final int VF_OP_ISHL = 10;
    private static final int VF_OP_LAND = 76;
    private static final int VF_OP_IF_ICMPGE = 24;
    private static final int VF_OP_ARETURN = 50;
    private static final int VF_OP_GETFIELD = 82;
    private static final int VF_OP_SALOAD = 106;
    private static final int VF_OP_I2B = 65;
    private static final int VF_OP_I2L = 68;
    private static final int VF_OP_AALOAD = 98;
    private static final int VF_OP_POP = 40;
    private static final int VF_OP_IASTORE = 99;
    private static final int VF_OP_IADD = 2;
    private static final int VF_OP_LALOAD = 107;
    private static final int VF_OP_LRETURN = 49;
    private static final int VF_OP_IAND = 7;
    private static final int VF_OP_IMUL = 4;
    private static final int VF_OP_LCMP = 70;
    private static final int VF_OP_DUP2 = 136;
    private static final int VF_OP_IF_ACMPNE = 133;
    private static final int VF_OP_BASTORE = 100;
    private static final int VF_OP_ISUB = 3;
    private static final int VF_OP_GETSTATIC = 80;
    private static final int VF_OP_LSHL = 78;
    private static final int VF_OP_IF_NZF = 17;
    private static final int VF_OP_CASTORE = 108;
    private static final int VF_OP_AASTORE = 101;
    private static final int VF_OP_CHECKCAST = 121;
    private static final int VF_OP_IREM = 6;
    private static final int VF_OP_LNEG = 129;
    private static final int VF_OP_DUP = 38;
    private static final int VF_OP_IF_ZF = 16;
    private static final int VF_OF = 2048;
    private static final int VF_OP_ARRAYLENGTH = 102;
    private static final int VF_SF = 128;
    private static final int VF_OP_NEWARRAY = 103;
    private static final int VF_OP_LLOAD = 34;
    private static final int OPERAND_I32 = 3;
    private static final int VF_OP_IF_ICMPLT = 23;
    private static final int VF_OP_ASTORE = 37;
    private static final int VF_OP_LMUL = 74;
    private static final int VF_OP_IINC = 64;
    private static final int OPERAND_U16 = 2;
    private static final int VF_OP_DUP_X1 = 39;
    private static final int VF_OP_ALOAD = 36;
    private static final int OPERAND_I64 = 4;
    private static final int VF_OP_I2C = 66;
    private static final int VF_OP_IOR = 8;
    private static final int VF_OP_IALOAD = 96;
    private static final int VF_OP_LCONST = 71;
    private static final int VF_OP_LSTORE = 35;
    private static final int OPERAND_U8 = 1;
    private static final int VF_OP_SWAP = 130;
    private static final int VF_OP_IFNONNULL = 135;
    private static final int VF_OP_PAD = 139;
    private static final int VF_OP_POP2 = 137;
    private static final int VF_OP_LUSHR = 128;
    private static final int VF_OP_INVOKEINTERFACE = 115;
    private static final int VF_OP_IXOR = 9;
    private static final int VF_OP_ICONST = 1;
    private static final int VF_OP_CALOAD = 105;
    private static final int VF_OP_ISHR = 11;
    private static final int VF_OP_LASTORE = 110;
    private final VmObfuscationPrimitives.MixedBooleanArithmeticEmitter shadowLevel;
    private final boolean cfiDisruptionEnabled;
    private final boolean shadowRegRotationEnabled;
    private final boolean pathHashEnabled;
    private final boolean opaquePredicatesEnabled;
    private final boolean homomorphicPredicatesEnabled;
    private final boolean deadSideEffectsEnabled;
    private final VmObfuscationPrimitives.DirectSyscallEmitter seedSource;
    private final VmObfuscationPrimitives.NestedVmHandlerEmitter nestedHandlerEmitter;
    private final boolean guardPageEnabled;
    private final boolean shadowRegMappingEnabled;
    private final boolean antiForensicsEnabled;
    private final boolean contextDynamicPrimary;
    private final boolean contextualOperandsEnabled;
    private final boolean vmCffEnabled;
    private final AtomicInteger compiledMethodCount = new AtomicInteger();
    private final AntiIdaProtectionTemplates antiIdaTemplates;
    private final VmObfuscationPrimitives.BitwiseMbaMaskEmitter bitwiseMaskEmitter;
    private final boolean contextDynamic;
    private final ObfuscatorConfig config;
    private final AtomicInteger emittedOpcodeCount = new AtomicInteger();
    private final long polymorphicSeed;
    private final VmObfuscationPrimitives.SentinelGuardEmitter sentinelGuardEmitter;
    private final int maxBytecodeSize;
    private final boolean antiDbiEnabled;
    private final boolean keyDerivationEnabled;
    private final int maxRegisters;
    private final boolean chimeraEnabled;
    private final boolean microDepsEnabled;
    private final VmObfuscationPrimitives.VariantGateSourceEmitter variantGateEmitter;
    private final boolean hypervisorDetectEnabled;
    private final boolean hotPatchDetectEnabled;
    private final boolean timingChecksEnabled;
    private final boolean aiAdversarialEnabled;

    public VFlagsVmEmitter(ObfuscatorConfig configAlt, long seed) {
        this.config = configAlt;
        this.polymorphicSeed = seed;
        this.maxRegisters = configAlt.data.nativeConfig.vm.maxRegisters;
        this.maxBytecodeSize = configAlt.data.nativeConfig.vm.maxBytecodeSize;
        this.contextDynamicPrimary = configAlt.data.nativeConfig.vm.chimera3.contextDynamic;
        this.vmCffEnabled = configAlt.data.nativeConfig.vm.controlFlowFlattening;
        this.timingChecksEnabled = configAlt.data.nativeConfig.vm.timingChecks;
        this.deadSideEffectsEnabled = configAlt.data.nativeConfig.vm.chimera3.deadSideEffects;
        this.contextDynamic = configAlt.data.nativeConfig.vm.chimera3.contextDynamic;
        this.chimeraEnabled = configAlt.data.nativeConfig.vm.chimera3.enable;
        this.shadowRegMappingEnabled = this.contextDynamic && this.chimeraEnabled && configAlt.data.chimeraShadowRegisterMappingEnabled;
        this.pathHashEnabled = this.contextDynamic && this.chimeraEnabled && configAlt.data.nativeConfig.vm.chimera3.pathHash;
        this.shadowRegRotationEnabled = this.contextDynamic && this.chimeraEnabled && configAlt.data.nativeConfig.vm.chimera3.shadowRegisterRotation;
        this.microDepsEnabled = this.contextDynamic && this.chimeraEnabled && configAlt.data.nativeConfig.vm.chimera3.microDependencies;
        this.contextualOperandsEnabled = this.contextDynamic && this.chimeraEnabled && configAlt.data.nativeConfig.vm.chimera3.contextualOperands;
        this.keyDerivationEnabled = this.contextDynamic && this.chimeraEnabled && configAlt.data.nativeConfig.vm.chimera3.keyDerivation;
        this.opaquePredicatesEnabled = this.chimeraEnabled && configAlt.data.nativeConfig.vm.opaquePredicates;
        this.antiDbiEnabled = this.chimeraEnabled && configAlt.data.nativeConfig.vm.chimera3.antiDbi;
        this.antiForensicsEnabled = this.chimeraEnabled && configAlt.data.nativeConfig.vm.chimera3.antiForensics;
        this.hypervisorDetectEnabled = this.chimeraEnabled && configAlt.data.nativeConfig.vm.chimera3.hypervisorDetect;
        this.cfiDisruptionEnabled = this.chimeraEnabled && configAlt.data.nativeConfig.vm.chimera3.cfiDisruption;
        this.hotPatchDetectEnabled = this.chimeraEnabled && configAlt.data.nativeConfig.vm.chimera3.hotPatchDetect;
        this.guardPageEnabled = this.chimeraEnabled && configAlt.data.nativeConfig.vm.chimera3.guardPage;
        this.homomorphicPredicatesEnabled = this.chimeraEnabled && configAlt.data.nativeConfig.vm.chimera3.homomorphicPredicates;
        this.aiAdversarialEnabled = this.chimeraEnabled && configAlt.data.nativeConfig.vm.chimera3.aiAdversarial;
        this.sentinelGuardEmitter = new VmObfuscationPrimitives.SentinelGuardEmitter(seed);
        this.bitwiseMaskEmitter = new VmObfuscationPrimitives.BitwiseMbaMaskEmitter(seed);
        this.shadowLevel = new VmObfuscationPrimitives.MixedBooleanArithmeticEmitter(seed);
        this.nestedHandlerEmitter = new VmObfuscationPrimitives.NestedVmHandlerEmitter(seed);
        this.seedSource = new VmObfuscationPrimitives.DirectSyscallEmitter();
        this.variantGateEmitter = new VmObfuscationPrimitives.VariantGateSourceEmitter();
        this.antiIdaTemplates = new AntiIdaProtectionTemplates(seed);
    }

    private static byte[] longToBytesLE(long value) {
        byte[] bytes = new byte[8];

        for (int idx = 0; idx < 8; idx++) {
            bytes[idx] = (byte) (value >> idx * 8 & 255L);
        }

        return bytes;
    }

    private void emitEncryptedTable(StringBuilder builder, String text, String textAlt, long value) {
        builder.append("static const uint8_t ").append(text).append("_enc[] = ").append(NativeStringObfuscator.formatOutputText(textAlt, value)).append(";\n");
    }

    private void computeProcessTargetItemAlt(StringBuilder builder, int count, String text, String textAlt) {
        if (!this.contextDynamic) {
            this.emitSwitchCase(builder, count, text, textAlt, "uint8_t idx = VFVM_LOCAL_SLOT(VFVM_READ_U8());", "VFVM_PUSH(ctx.regs[idx]);");
        } else {
            this.emitSwitchCase(
                    builder,
                    count,
                    text,
                    textAlt,
                    "uint8_t raw_idx = VFVM_READ_U8();",
                    "uint8_t idx = VFVM_LOCAL_SLOT(raw_idx);",
                    "int64_t val = ctx.regs[idx];",
                    "ctx.path_hash ^= ((uint64_t)raw_idx << 40) ^ ((uint64_t)idx << 24) ^ (uint64_t)val;",
                    "ctx.reg_shadow ^= ((uint64_t)idx << ((ctx.handler_variant & 7) * 8));",
                    "VFVM_PUSH(val);"
            );
        }
    }

    private void computeProcessTargetItemHelper(StringBuilder builder, int count, String text, String textAlt, String text2) {
        if (!this.contextDynamic) {
            this.emitSwitchCase(builder, count, text, text2, "int64_t val = " + textAlt + ";", "VFVM_PUSH(val);");
        } else {
            this.emitSwitchCase(
                    builder,
                    count,
                    text,
                    text2,
                    "int64_t val = " + textAlt + ";",
                    "uint64_t mix = ((uint64_t)val ^ ctx.path_hash ^ ((uint64_t)ctx.handler_variant << 32));",
                    "ctx.reg_shadow ^= (mix << ((ctx.sp & 7) * 8)) ^ (mix >> 29);",
                    "ctx.stack_key ^= mix + 0x9E3779B97F4A7C15ULL;",
                    "VFVM_PUSH(val);"
            );
        }
    }

    private void computeProcessTargetItem(StringBuilder builder, int count, String text, String textAlt, String text2) {
        ArrayList<String> items = new ArrayList<>();
        items.add("uint16_t midx = VFVM_READ_U16();");
        items.add("jclass cls = " + textAlt + "_resolve_class(env, midx);");
        if (this.contextDynamic) {
            items.add(textAlt + "_api_proxy_mix(&ctx, midx, (uint64_t)(intptr_t)cls, 0xC0DEFACEULL);");
        }

        items.add("jobject obj = NULL;");
        items.add("if (cls != NULL) { obj = (*env)->AllocObject(env, cls); }");
        items.add(textAlt + "_jni_signal(env, &ctx, midx, 0x0B1EC7ULL);");
        if (this.contextDynamic) {
            items.add(textAlt + "_api_proxy_mix(&ctx, midx, (uint64_t)(intptr_t)obj, 0x0B1EC7ULL);");
            items.add("ctx.path_hash ^= ((uint64_t)midx << 32) ^ (uint64_t)(intptr_t)obj;");
            items.add("ctx.stack_key ^= ctx.path_hash + ((uint64_t)ctx.handler_variant << 36);");
        }

        items.add("VFVM_PUSH((int64_t)(intptr_t)obj);");
        this.emitSwitchCase(builder, count, text, text2, items.toArray(new String[0]));
    }

    private boolean isOptionEnabled(VFlagsVmEmitter.EmitContext emitContext, AbstractInsnNode insn, int count) {
        int intOpcode = insn.getOpcode();
        switch (intOpcode) {
            case 1:
                this.emitInstructionByte(emitContext, 1);
                this.emitInt32LittleEndian(emitContext, 0);
                return true;
            case 2:
            case 3:
            case 4:
            case 5:
            case 6:
            case 7:
            case 8:
                this.emitInstructionByte(emitContext, 1);
                this.emitInt32LittleEndian(emitContext, intOpcode - 3);
                return true;
            case 9:
                this.emitInstructionByte(emitContext, 71);
                this.appendTwoLowBytes(emitContext, 0L);
                return true;
            case 10:
                this.emitInstructionByte(emitContext, 71);
                this.appendTwoLowBytes(emitContext, 1L);
                return true;
            case 11:
            case 12:
            case 13:
            case 14:
            case 15:
            case 19:
            case 20:
            case 23:
            case 24:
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
            case 48:
            case 49:
            case 56:
            case 57:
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
            case 81:
            case 82:
            case 91:
            case 93:
            case 94:
            case 97:
            case 98:
            case 99:
            case 101:
            case 102:
            case 103:
            case 105:
            case 106:
            case 107:
            case 109:
            case 110:
            case 111:
            case 113:
            case 114:
            case 115:
            case 117:
            case 118:
            case 119:
            case 121:
            case 123:
            case 125:
            case 127:
            case 129:
            case 131:
            case 134:
            case 135:
            case 137:
            case 138:
            case 139:
            case 140:
            case 141:
            case 142:
            case 143:
            case 144:
            case 148:
            case 149:
            case 150:
            case 151:
            case 152:
            case 165:
            case 166:
            case 168:
            case 169:
            case 170:
            case 171:
            case 174:
            case 175:
            case 186:
            case 191:
            default:
                if (intOpcode == 18) {
                    LdcInsnNode ldcInsnNode = (LdcInsnNode) insn;
                    if (ldcInsnNode.cst instanceof Long) {
                        this.emitInstructionByte(emitContext, 71);
                        this.appendTwoLowBytes(emitContext, (Long) ldcInsnNode.cst);
                        return true;
                    }

                    if (ldcInsnNode.cst instanceof String) {
                        int countAlt = emitContext.methodRefIndex(new VFlagsVmEmitter.ConstPoolRefEntry(7, null, (String) ldcInsnNode.cst, null));
                        this.emitInstructionByte(emitContext, 138);
                        this.appendTwoLowBytes(emitContext, countAlt);
                        return true;
                    }
                }

                return false;
            case 16:
            case 17:
                IntInsnNode intInsnNode = (IntInsnNode) insn;
                this.emitInstructionByte(emitContext, 1);
                this.emitInt32LittleEndian(emitContext, intInsnNode.operand);
                return true;
            case 18:
                LdcInsnNode ldcInsn = (LdcInsnNode) insn;
                if (ldcInsn.cst instanceof Integer) {
                    this.emitInstructionByte(emitContext, 1);
                    this.emitInt32LittleEndian(emitContext, (Integer) ldcInsn.cst);
                    return true;
                }

                return false;
            case 21:
                VarInsnNode varInsnNode = (VarInsnNode) insn;
                this.emitInstructionByte(emitContext, 32);
                this.emitPaddedByte(emitContext, varInsnNode.var);
                return true;
            case 22:
                VarInsnNode varInsn = (VarInsnNode) insn;
                this.emitInstructionByte(emitContext, 34);
                this.emitPaddedByte(emitContext, varInsn.var);
                return true;
            case 25:
                VarInsnNode varInsnAlt = (VarInsnNode) insn;
                this.emitInstructionByte(emitContext, 36);
                this.emitPaddedByte(emitContext, varInsnAlt.var);
                return true;
            case 46:
                this.emitInstructionByte(emitContext, 96);
                return true;
            case 47:
                this.emitInstructionByte(emitContext, 107);
                return true;
            case 50:
                this.emitInstructionByte(emitContext, 98);
                return true;
            case 51:
                this.emitInstructionByte(emitContext, 97);
                return true;
            case 52:
                this.emitInstructionByte(emitContext, 105);
                return true;
            case 53:
                this.emitInstructionByte(emitContext, 106);
                return true;
            case 54:
                VarInsnNode varInsnNext = (VarInsnNode) insn;
                this.emitInstructionByte(emitContext, 33);
                this.emitPaddedByte(emitContext, varInsnNext.var);
                return true;
            case 55:
                VarInsnNode varInsnCur = (VarInsnNode) insn;
                this.emitInstructionByte(emitContext, 35);
                this.emitPaddedByte(emitContext, varInsnCur.var);
                return true;
            case 58:
                VarInsnNode varInsnPrev = (VarInsnNode) insn;
                this.emitInstructionByte(emitContext, 37);
                this.emitPaddedByte(emitContext, varInsnPrev.var);
                return true;
            case 79:
                this.emitInstructionByte(emitContext, 99);
                return true;
            case 80:
                this.emitInstructionByte(emitContext, 110);
                return true;
            case 83:
                this.emitInstructionByte(emitContext, 101);
                return true;
            case 84:
                this.emitInstructionByte(emitContext, 100);
                return true;
            case 85:
                this.emitInstructionByte(emitContext, 108);
                return true;
            case 86:
                this.emitInstructionByte(emitContext, 109);
                return true;
            case 87:
                this.emitInstructionByte(emitContext, 40);
                return true;
            case 88:
                this.emitInstructionByte(emitContext, 137);
                return true;
            case 89:
                this.emitInstructionByte(emitContext, 38);
                return true;
            case 90:
                this.emitInstructionByte(emitContext, 39);
                return true;
            case 92:
                this.emitInstructionByte(emitContext, 136);
                return true;
            case 95:
                this.emitInstructionByte(emitContext, 130);
                return true;
            case 96:
                this.emitInstructionByte(emitContext, 2);
                return true;
            case 100:
                this.emitInstructionByte(emitContext, 3);
                return true;
            case 104:
                this.emitInstructionByte(emitContext, 4);
                return true;
            case 108:
                this.emitInstructionByte(emitContext, 5);
                return true;
            case 112:
                this.emitInstructionByte(emitContext, 6);
                return true;
            case 116:
                this.emitInstructionByte(emitContext, 13);
                return true;
            case 120:
                this.emitInstructionByte(emitContext, 10);
                return true;
            case 122:
                this.emitInstructionByte(emitContext, 11);
                return true;
            case 124:
                this.emitInstructionByte(emitContext, 12);
                return true;
            case 126:
                this.emitInstructionByte(emitContext, 7);
                return true;
            case 128:
                this.emitInstructionByte(emitContext, 8);
                return true;
            case 130:
                this.emitInstructionByte(emitContext, 9);
                return true;
            case 132:
                IincInsnNode iincInsnNode = (IincInsnNode) insn;
                this.emitInstructionByte(emitContext, 64);
                this.emitPaddedByte(emitContext, iincInsnNode.var);
                this.emitInt32LittleEndian(emitContext, iincInsnNode.incr);
                return true;
            case 133:
                this.emitInstructionByte(emitContext, 68);
                return true;
            case 136:
                this.emitInstructionByte(emitContext, 69);
                return true;
            case 145:
                this.emitInstructionByte(emitContext, 65);
                return true;
            case 146:
                this.emitInstructionByte(emitContext, 66);
                return true;
            case 147:
                this.emitInstructionByte(emitContext, 67);
                return true;
            case 153:
                JumpInsnNode jumpInsnNode = (JumpInsnNode) insn;
                this.emitInstructionByte(emitContext, 16);
                this.emitLabelMarker(emitContext, jumpInsnNode.label);
                return true;
            case 154:
                JumpInsnNode jumpInsn = (JumpInsnNode) insn;
                this.emitInstructionByte(emitContext, 17);
                this.emitLabelMarker(emitContext, jumpInsn.label);
                return true;
            case 155:
                JumpInsnNode jumpInsnAlt = (JumpInsnNode) insn;
                this.emitInstructionByte(emitContext, 18);
                this.emitLabelMarker(emitContext, jumpInsnAlt.label);
                return true;
            case 156:
                JumpInsnNode jumpInsnNext = (JumpInsnNode) insn;
                this.emitInstructionByte(emitContext, 19);
                this.emitLabelMarker(emitContext, jumpInsnNext.label);
                return true;
            case 157:
                JumpInsnNode jumpInsnCur = (JumpInsnNode) insn;
                this.emitInstructionByte(emitContext, 1);
                this.emitInt32LittleEndian(emitContext, 0);
                this.emitInstructionByte(emitContext, 25);
                this.emitLabelMarker(emitContext, jumpInsnCur.label);
                return true;
            case 158:
                JumpInsnNode jumpInsnPrev = (JumpInsnNode) insn;
                this.emitInstructionByte(emitContext, 1);
                this.emitInt32LittleEndian(emitContext, 0);
                this.emitInstructionByte(emitContext, 26);
                this.emitLabelMarker(emitContext, jumpInsnPrev.label);
                return true;
            case 159:
                JumpInsnNode jumpInsnExtra = (JumpInsnNode) insn;
                this.emitInstructionByte(emitContext, 21);
                this.emitLabelMarker(emitContext, jumpInsnExtra.label);
                return true;
            case 160:
                JumpInsnNode jumpInsnWork = (JumpInsnNode) insn;
                this.emitInstructionByte(emitContext, 22);
                this.emitLabelMarker(emitContext, jumpInsnWork.label);
                return true;
            case 161:
                JumpInsnNode jumpInsnTemp = (JumpInsnNode) insn;
                this.emitInstructionByte(emitContext, 23);
                this.emitLabelMarker(emitContext, jumpInsnTemp.label);
                return true;
            case 162:
                JumpInsnNode jumpInsnSub = (JumpInsnNode) insn;
                this.emitInstructionByte(emitContext, 24);
                this.emitLabelMarker(emitContext, jumpInsnSub.label);
                return true;
            case 163:
                JumpInsnNode jumpInsnInner = (JumpInsnNode) insn;
                this.emitInstructionByte(emitContext, 25);
                this.emitLabelMarker(emitContext, jumpInsnInner.label);
                return true;
            case 164:
                JumpInsnNode jumpInsnOuter = (JumpInsnNode) insn;
                this.emitInstructionByte(emitContext, 26);
                this.emitLabelMarker(emitContext, jumpInsnOuter.label);
                return true;
            case 167:
                JumpInsnNode jumpInsnAux = (JumpInsnNode) insn;
                this.emitInstructionByte(emitContext, 20);
                this.emitLabelMarker(emitContext, jumpInsnAux.label);
                return true;
            case 172:
                this.emitInstructionByte(emitContext, 48);
                return true;
            case 173:
                this.emitInstructionByte(emitContext, 49);
                return true;
            case 176:
                this.emitInstructionByte(emitContext, 50);
                return true;
            case 177:
                this.emitInstructionByte(emitContext, 51);
                return true;
            case 178:
            case 179:
            case 180:
            case 181:
                FieldInsnNode fieldInsnNode = (FieldInsnNode) insn;
                boolean flag = intOpcode == 178 || intOpcode == 179;
                boolean flagAlt = intOpcode == 179 || intOpcode == 181;
                int countNext = flag ? 0 : 1;
                int countCur = emitContext.methodRefIndex(new VFlagsVmEmitter.ConstPoolRefEntry(countNext, fieldInsnNode.owner, fieldInsnNode.name, fieldInsnNode.desc));
                if (flagAlt) {
                    this.emitInstructionByte(emitContext, flag ? 81 : 83);
                } else {
                    this.emitInstructionByte(emitContext, flag ? 80 : 82);
                }

                this.appendTwoLowBytes(emitContext, countCur);
                return true;
            case 182:
            case 183:
            case 184:
            case 185:
                MethodInsnNode methodInsnNode = (MethodInsnNode) insn;
                byte bVal;
                byte bValAlt;
                switch (intOpcode) {
                    case 183:
                        bValAlt = 4;
                        bVal = 114;
                        break;
                    case 184:
                        bValAlt = 3;
                        bVal = 113;
                        break;
                    case 185:
                        bValAlt = 5;
                        bVal = 115;
                        break;
                    default:
                        bValAlt = 2;
                        bVal = 112;
                }

                int countPrev = emitContext.methodRefIndex(new VFlagsVmEmitter.ConstPoolRefEntry(bValAlt, methodInsnNode.owner, methodInsnNode.name, methodInsnNode.desc));
                Type[] types = Type.getArgumentTypes(methodInsnNode.desc);
                Type type = Type.getReturnType(methodInsnNode.desc);
                this.emitInstructionByte(emitContext, bVal);
                this.appendTwoLowBytes(emitContext, countPrev);
                this.emitPaddedByte(emitContext, types.length);
                this.emitPaddedByte(emitContext, type.getSort() == 0 ? 0 : 1);
                return true;
            case 187:
                TypeInsnNode typeInsnNode = (TypeInsnNode) insn;
                int countExtra = emitContext.methodRefIndex(new VFlagsVmEmitter.ConstPoolRefEntry(6, typeInsnNode.desc, null, null));
                this.emitInstructionByte(emitContext, 120);
                this.appendTwoLowBytes(emitContext, countExtra);
                return true;
            case 188:
                IntInsnNode intInsn = (IntInsnNode) insn;
                this.emitInstructionByte(emitContext, 103);
                this.emitPaddedByte(emitContext, intInsn.operand);
                return true;
            case 189:
                TypeInsnNode typeInsn = (TypeInsnNode) insn;
                int countWork = emitContext.methodRefIndex(new VFlagsVmEmitter.ConstPoolRefEntry(6, typeInsn.desc, null, null));
                this.emitInstructionByte(emitContext, 104);
                this.appendTwoLowBytes(emitContext, countWork);
                return true;
            case 190:
                this.emitInstructionByte(emitContext, 102);
                return true;
            case 192:
                TypeInsnNode typeInsnAlt = (TypeInsnNode) insn;
                int countTemp = emitContext.methodRefIndex(new VFlagsVmEmitter.ConstPoolRefEntry(6, typeInsnAlt.desc, null, null));
                this.emitInstructionByte(emitContext, 121);
                this.appendTwoLowBytes(emitContext, countTemp);
                return true;
            case 193:
                TypeInsnNode typeInsnNext = (TypeInsnNode) insn;
                int countSub = emitContext.methodRefIndex(new VFlagsVmEmitter.ConstPoolRefEntry(6, typeInsnNext.desc, null, null));
                this.emitInstructionByte(emitContext, 122);
                this.appendTwoLowBytes(emitContext, countSub);
                return true;
        }
    }

    private String renderShortByte(String text) {
        if (text.contains("Byte")) {
            return "B";
        } else if (text.contains("Char")) {
            return "C";
        } else if (text.contains("Short")) {
            return "S";
        } else {
            return text.contains("Long") ? "J" : "I";
        }
    }

    private void appendTwoLowBytes(VFlagsVmEmitter.EmitContext emitContext, long seed) {
        this.recordLocalSlots(emitContext, 4, 8);

        for (int idx = 0; idx < 8; idx++) {
            emitContext.entriesQuaternary.add((byte) (seed >> idx * 8 & 255L));
        }
    }

    private byte usedByEmitVmTranslationUnit(byte b, int count, int countAlt, long value) {
        if (!this.opaquePredicatesEnabled) {
            return b;
        }

        long seed = this.keyDerivationEnabled ? this.mixKeyedLong(value, 1L) : value ^ 9103922320333306297L;
        int countNext = b & 255;
        int countCur = (int) (seed >> (countAlt & 7) * 8 & 7L);
        if (countCur != 0) {
            countNext = (countNext << countCur | countNext >>> 8 - countCur) & 0xFF;
        }

        int countPrev = (int) ((seed >> (count & 7) * 8) + count * 61L + countAlt * 89L & 255L);
        countNext ^= countPrev;
        return (byte) countNext;
    }

    private void computeProcessTargetItemSecondary(StringBuilder builder, int count, String text, String textAlt) {
        if (!this.contextDynamic) {
            this.emitSwitchCase(builder, count, text, textAlt, "uint8_t idx = VFVM_LOCAL_SLOT(VFVM_READ_U8());", "int32_t inc = VFVM_READ_I32();", "ctx.regs[idx] += inc;");
        } else {
            this.emitSwitchCase(
                    builder,
                    count,
                    text,
                    textAlt,
                    "uint8_t raw_idx = VFVM_READ_U8();",
                    "uint8_t idx = VFVM_LOCAL_SLOT(raw_idx);",
                    "int32_t inc = VFVM_READ_I32();",
                    "int64_t before = ctx.regs[idx];",
                    "int64_t result;",
                    "switch (ctx.handler_variant & 3) {",
                    "  case 0: result = before + inc; break;",
                    "  case 1: result = (before ^ inc) + ((before & inc) << 1); break;",
                    "  case 2: result = before - (-inc); break;",
                    "  default: result = before + (~((int64_t)-inc) + 1); break;",
                    "}",
                    "ctx.regs[idx] = result;",
                    "ctx.vf = 0;",
                    "if (result == 0) ctx.vf |= 64;",
                    "if (result < 0) ctx.vf |= 128;",
                    "ctx.path_hash ^= ((uint64_t)idx << 32) ^ (uint64_t)result ^ ctx.reg_shadow;"
            );
        }
    }

    private void appendFormattedSection(StringBuilder builder, Type type, String text) {
        this.caseIntConstPush(builder, type, "    VFVM_DISPATCH();\n", text);
        builder.append("h_invalid:\n");
        this.casePollutionSeed(builder, type, "    ");
    }

    private boolean isFrameUsable(MethodNode methodNode, Frame<BasicValue>[] frame) {
        return methodNode.instructions.size() > 5000 ? false : frame != null;
    }

    public String sampleMethodUnderGuard(ClassMetadataEntry classEntry, MethodAccessFlags methodEntry, NativeCompilationSession nativeCompilationSession, NativeSourceShardManager nativeSourceShardManager, NativeVmCommonUtils nativeVmCommonUtils, Frame<BasicValue>[] frame, String text) {
        MethodNode methodNode = methodEntry.getMethodNode();
        if (!this.isFrameUsable(methodNode, frame)) {
            this.emittedOpcodeCount.incrementAndGet();
            return null;
        }

        Type type = Type.getReturnType(methodEntry.getMethodDescriptor());
        Type[] types = Type.getArgumentTypes(methodEntry.getMethodDescriptor());
        boolean flag = methodEntry.isStaticFlag();
        VFlagsVmEmitter.EmitContext emitContext = new VFlagsVmEmitter.EmitContext();
        emitContext.indexOrCountTertiary = METHOD_COUNTER.getAndIncrement();
        emitContext.indexOrCount = methodNode.maxLocals;
        emitContext.indexOrCountSecondary = methodNode.maxStack;
        emitContext.indexOrCountQuaternary = Math.max(16, methodNode.maxStack * 2 + 16);
        emitContext.frames = frame;
        emitContext.stateValue = nativeVmCommonUtils;
        emitContext.session = nativeCompilationSession;
        emitContext.nameOrTag = text;
        emitContext.classEntry = classEntry;
        emitContext.methodEntry = methodEntry;
        emitContext.seedValue = this.polymorphicSeed ^ emitContext.indexOrCountTertiary * -7046029254386353131L;
        emitContext.secureRandom = new SecureRandom(longToBytesLE(emitContext.seedValue));
        if (emitContext.indexOrCount > this.maxRegisters) {
            this.emittedOpcodeCount.incrementAndGet();
            return null;
        }

        InsnList insns = methodNode.instructions;

        try {
            int intCount = 0;

            for (AbstractInsnNode insn : insns) {
                if (frame[intCount] == null) {
                    intCount++;
                } else if (insn instanceof LabelNode) {
                    emitContext.labelNode.put((LabelNode) insn, emitContext.entriesQuaternary.size());
                    intCount++;
                } else if (!(insn instanceof FrameNode) && !(insn instanceof LineNumberNode)) {
                    if (!this.isOptionEnabled(emitContext, insn, intCount)) {
                        this.emittedOpcodeCount.incrementAndGet();
                        return null;
                    }

                    if (this.opaquePredicatesEnabled && emitContext.secureRandom.nextInt(9) == 0) {
                        this.emitRandomPadding(emitContext);
                    }

                    if (this.timingChecksEnabled && emitContext.secureRandom.nextInt(20) == 0) {
                        this.emitRandomOpaqueInsn(emitContext);
                    }

                    if (emitContext.entriesQuaternary.size() > this.maxBytecodeSize) {
                        this.emittedOpcodeCount.incrementAndGet();
                        return null;
                    }

                    intCount++;
                } else {
                    intCount++;
                }
            }
        } catch (Exception ex) {
            AideLogger.debug("VFlagsVM lift failed: {}", ex.getMessage());
            this.emittedOpcodeCount.incrementAndGet();
            return null;
        }

        if (!this.resolveLabelOffsets(emitContext)) {
            this.emittedOpcodeCount.incrementAndGet();
            return null;
        } else {
            String textAlt = this.emitVmTranslationUnit(emitContext, type, types, flag);
            this.compiledMethodCount.incrementAndGet();
            return textAlt;
        }
    }

    private void caseArrayLoadPop(StringBuilder builder, int count, String text, String textAlt, String text2, String text3) {
        ArrayList<String> items = new ArrayList<>();
        items.add("jint idx = (jint)VFVM_POP();");
        items.add("jarray arr = (jarray)(intptr_t)VFVM_POP();");
        if ("GetObjectArrayElement".equals(text2)) {
            items.add("jobject val = NULL;");
            items.add("aide_vm_shadow_sync_preserve_exception(env, aide_shadow_arrays, 16);");
            items.add("if (arr != NULL) val = (*env)->GetObjectArrayElement(env, (jobjectArray)arr, idx);");
            items.add(textAlt + "_jni_signal(env, &ctx, (uint16_t)idx, 0xA10AD0B7ULL);");
            if (this.contextDynamic) {
                items.add(textAlt + "_api_proxy_mix(&ctx, (uint16_t)idx, (uint64_t)(intptr_t)val ^ (uint64_t)(intptr_t)arr, 0xA10AD0B7ULL);");
                items.add("ctx.path_hash ^= ((uint64_t)idx << 32) ^ (uint64_t)(intptr_t)arr ^ (uint64_t)(intptr_t)val;");
                items.add("ctx.stack_key ^= ctx.path_hash ^ ((uint64_t)ctx.handler_variant << 12);");
            }

            items.add("VFVM_PUSH((int64_t)(intptr_t)val);");
        } else {
            String textNext = this.formatOutputText(text2);
            items.add("StackValue shadow_val; memset(&shadow_val, 0, sizeof(shadow_val));");
            if (text2.contains("Byte")) {
                items.add("uint8_t shadow_tag = aide_is_boolean_array(env, arr) ? 'Z' : 'B';");
                items.add(
                        "if (arr != NULL && aide_vm_shadow_load(env, aide_shadow_arrays, 16, arr, shadow_tag, idx, &shadow_val) != VM_STATE_OK) memset(&shadow_val, 0, sizeof(shadow_val));"
                );
            } else {
                items.add(
                        "if (arr != NULL && aide_vm_shadow_load(env, aide_shadow_arrays, 16, arr, '"
                                + this.renderShortByte(text2)
                                + "', idx, &shadow_val) != VM_STATE_OK) memset(&shadow_val, 0, sizeof(shadow_val));"
                );
            }

            items.add("int64_t val = (int64_t)shadow_val." + textNext + ";");
            items.add(textAlt + "_jni_signal(env, &ctx, (uint16_t)idx, 0xA10ADULL);");
            if (this.contextDynamic) {
                items.add(textAlt + "_api_proxy_mix(&ctx, (uint16_t)idx, (uint64_t)val ^ (uint64_t)(intptr_t)arr, 0xA10ADULL);");
                items.add("ctx.path_hash ^= ((uint64_t)idx << 32) ^ (uint64_t)(intptr_t)arr ^ (uint64_t)val;");
                items.add("ctx.reg_shadow ^= ((uint64_t)val << ((ctx.handler_variant & 7) * 8));");
            }

            items.add("VFVM_PUSH(val);");
        }

        this.emitSwitchCase(builder, count, text, text3, items.toArray(new String[0]));
    }

    private String mapCppTypeToJniType(String text) {
        if (text.contains("Byte")) {
            return "jbyte";
        } else if (text.contains("Char")) {
            return "jchar";
        } else if (text.contains("Short")) {
            return "jshort";
        } else {
            return text.contains("Long") ? "jlong" : "jint";
        }
    }

    private void emitInt32LittleEndian(VFlagsVmEmitter.EmitContext emitContext, int count) {
        this.recordLocalSlots(emitContext, 3, 4);
        emitContext.entriesQuaternary.add((byte) (count & 0xFF));
        emitContext.entriesQuaternary.add((byte) (count >> 8 & 0xFF));
        emitContext.entriesQuaternary.add((byte) (count >> 16 & 0xFF));
        emitContext.entriesQuaternary.add((byte) (count >> 24 & 0xFF));
    }

    private String emitUnboxJniValueCast(Type type, String text) {
        switch (type.getSort()) {
            case 0:
                return "";
            case 1:
                return "((" + text + ") != 0 ? JNI_TRUE : JNI_FALSE)";
            case 2:
                return "(jchar)(" + text + ")";
            case 3:
                return "(jbyte)(" + text + ")";
            case 4:
                return "(jshort)(" + text + ")";
            case 5:
            case 6:
            case 8:
            default:
                return "(int32_t)(" + text + ")";
            case 7:
                return "(int64_t)(" + text + ")";
            case 9:
            case 10:
                return "(jobject)(intptr_t)(" + text + ")";
        }
    }

    private void emitSwitchCase(StringBuilder sb, int count, String text, String textAlt, String... strings) {
        if (textAlt.contains("break")) {
            sb.append("        case ").append(count).append(": {\n");
        } else {
            sb.append("h_").append(text).append(":\n");
            sb.append("    {\n");
        }

        String textNext = textAlt.contains("break") ? "            " : "        ";

        for (String textCur : strings) {
            sb.append(textNext).append(textCur).append("\n");
        }

        sb.append(textNext).append("VFVM_AFTER_HANDLER();\n");
        sb.append(textAlt.contains("break") ? textAlt : "    }\n").append(textAlt);
        if (textAlt.contains("break")) {
            sb.append("        }\n");
        } else {
            sb.append("\n");
        }
    }

    private void emitSwitchDefaultBlock(StringBuilder builder, Type type, String text) {
        builder.append(text).append("default: {\n");
        this.casePollutionSeed(builder, type, text + "    ");
        builder.append(text).append("}\n");
    }

    private String jniArrayTypeOf(String text) {
        if (text.contains("Byte")) {
            return "jbyteArray";
        } else if (text.contains("Char")) {
            return "jcharArray";
        } else if (text.contains("Short")) {
            return "jshortArray";
        } else {
            return text.contains("Long") ? "jlongArray" : "jintArray";
        }
    }

    private void emitRandomPadding(VFlagsVmEmitter.EmitContext emitContext) {
        int count = 1 + emitContext.secureRandom.nextInt(3);
        this.emitInstructionByte(emitContext, 139);
        this.emitPaddedByte(emitContext, count);

        for (int idx = 0; idx < count; idx++) {
            this.emitPaddedByte(emitContext, emitContext.secureRandom.nextInt(256));
        }
    }

    private void computeProcessTargetItemSecondary(StringBuilder builder, int count, String text, String textAlt, String text2) {
        if (!this.contextDynamic) {
            this.emitSwitchCase(builder, count, text, text2, "int64_t value = VFVM_PEEK(1);", "VFVM_POKE(1, " + textAlt + ");");
        } else {
            this.emitSwitchCase(
                    builder,
                    count,
                    text,
                    text2,
                    "int64_t value = VFVM_PEEK(1);",
                    "int64_t result = " + textAlt + ";",
                    "ctx.vf = 0;",
                    "if (result == 0) ctx.vf |= 64;",
                    "if (result < 0) ctx.vf |= 128;",
                    "ctx.path_hash ^= ((uint64_t)value << 7) ^ (uint64_t)result ^ ((uint64_t)ctx.handler_variant << 29);",
                    "ctx.stack_key ^= ctx.path_hash + ((uint64_t)result << ((ctx.handler_variant & 7) * 8));",
                    "VFVM_POKE(1, result);"
            );
        }
    }

    private String formatOutputText(String text) {
        return text.contains("Long") ? "j" : "i";
    }

    private void usedByEmitVmTranslationUnit(StringBuilder sb, VFlagsVmEmitter.EmitContext emitContext, String text, Type type, Type[] typeArray, boolean flag, long seed) {
        sb.append("static ");
        sb.append(this.cTypeOfSort(type));
        sb.append(" ").append(text).append("(JNIEnv *env, ");
        if (!flag) {
            sb.append("jobject thiz");
        } else {
            sb.append("jclass thiz");
        }

        for (int idx = 0; idx < typeArray.length; idx++) {
            sb.append(", ");
            sb.append(this.cTypeOfSort(typeArray[idx])).append(" arg").append(idx);
        }

        sb.append(") {\n");
        sb.append("    VFVMContext ctx = {0};\n");
        sb.append("    aide_vm_shadow_array aide_shadow_arrays[16];\n");
        sb.append("    for (int _vf_sai = 0; _vf_sai < 16; _vf_sai++) aide_vm_shadow_init(&aide_shadow_arrays[_vf_sai]);\n");
        sb.append("    ctx.cookie = 0x").append(Long.toHexString(emitContext.seedValue)).append("ULL;\n");
        sb.append("    ctx.sp = 0;\n");
        sb.append("    ctx.pc = 0;\n");
        if (this.keyDerivationEnabled) {
            sb.append("    ctx.operand_key = ").append(text).append("_derive_key(ctx.cookie, 0, 1);\n");
            sb.append("    ctx.stack_key = ").append(text).append("_derive_key(ctx.cookie, 0x").append(Long.toHexString(seed)).append("ULL, 2);\n");
            sb.append("    ctx.handler_key = ").append(text).append("_derive_key(ctx.cookie, 0x").append(Long.toHexString(seed)).append("ULL, 3);\n");
        } else if (this.opaquePredicatesEnabled) {
            sb.append("    ctx.operand_key = ctx.cookie ^ 0x7E57A11D9E3779B9ULL;\n");
        }

        if (this.contextDynamic && !this.keyDerivationEnabled) {
            sb.append("    ctx.stack_key = ctx.cookie;\n");
        }

        if (this.contextDynamic) {
            sb.append("    ctx.path_hash = ctx.cookie ^ 0xA5A5A5A55A5A5A5AULL");
            if (this.keyDerivationEnabled) {
                sb.append(" ^ ctx.handler_key");
            }

            sb.append(";\n");
            sb.append("    ctx.reg_shadow = ctx.cookie ^ 0xC6BC279692B5CC83ULL");
            if (this.keyDerivationEnabled) {
                sb.append(" ^ ctx.stack_key");
            }

            sb.append(";\n");
            sb.append("    ctx.api_key = ctx.cookie ^ ctx.path_hash ^ 0xD1B54A32D192ED03ULL;\n");
            sb.append("    ctx.bc_key = ctx.cookie ^ ctx.reg_shadow ^ 0xABC98388FB8FAC03ULL;\n");
            sb.append("    ctx.bc_sealed = 0;\n");
        }

        if (this.timingChecksEnabled) {
            sb.append("    ctx.timing_baseline = rdtsc_wrapper();\n");
            sb.append("    ctx.last_check = ctx.timing_baseline;\n");
            sb.append("    ctx.timing_violations = 0;\n");
        }

        if (this.deadSideEffectsEnabled) {
            if (this.keyDerivationEnabled) {
                sb.append("    ctx.cfg_key = ").append(text).append("_derive_key(ctx.cookie, 0x").append(Long.toHexString(seed)).append("ULL, 4);\n");
            } else {
                sb.append("    ctx.cfg_key = ctx.cookie ^ 0x6A09E667F3BCC909ULL ^ 0x").append(Long.toHexString(seed)).append("ULL;\n");
            }

            sb.append("    ctx.pollution_active = 0;\n");
            sb.append("    ctx.pollution_seed = ctx.cookie ^ ctx.cfg_key;\n");
        }

        if (this.antiDbiEnabled) {
            sb.append("    ctx.dbi_sample_ctr = 0;\n");
            sb.append("    ctx.dbi_signal = 0;\n");
        }

        if (this.hypervisorDetectEnabled && this.contextDynamic) {
            sb.append("    { uint64_t _hv = ").append(text).append("_hypervisor_signal(ctx.cookie);\n");
            sb.append("      ctx.path_hash ^= _hv;\n");
            sb.append("      ctx.reg_shadow ^= (_hv << 17);\n");
            sb.append("    }\n");
        }

        if (this.hotPatchDetectEnabled) {
            sb.append("    ctx.code_sentinel = ").append(text).append("_compute_sentinel(").append(text).append("_bc, ").append(emitContext.entriesQuaternary.size()).append(");\n");
        }

        if (this.guardPageEnabled) {
            sb.append("    { int _gp = ").append(text).append("_gp_check();\n");
            sb.append("      if (_gp) {\n");
            if (this.contextDynamic) {
                sb.append("        ctx.path_hash ^= 0xBADC0FFEE0DDF00DULL;\n");
                sb.append("        ctx.reg_shadow ^= 0xFEEDFACECAFEBABEULL;\n");
            }

            if (this.deadSideEffectsEnabled) {
                sb.append("        ctx.pollution_active = 1;\n");
            }

            sb.append("      }\n");
            sb.append("    }\n");
        }

        sb.append("    uint8_t bc[").append(emitContext.entriesQuaternary.size()).append("];\n");
        sb.append("    memcpy(bc, ").append(text).append("_bc, ").append(emitContext.entriesQuaternary.size()).append(");\n");
        sb.append("    ").append(text).append("_decrypt(bc, ").append(emitContext.entriesQuaternary.size()).append(", ctx.cookie);\n");
        sb.append("    uint64_t _vfvm_guard = ").append(text).append("_guard(bc, ").append(emitContext.entriesQuaternary.size()).append(", ctx.cookie);\n");
        sb.append("    if (_vfvm_guard != 0x").append(Long.toHexString(seed)).append("ULL) {\n");
        if (this.contextDynamic) {
            sb.append("        ctx.path_hash ^= _vfvm_guard ^ ctx.cookie ^ 0x").append(Long.toHexString(seed)).append("ULL;\n");
            sb.append("        ctx.reg_shadow ^= ctx.path_hash + (_vfvm_guard >> 17);\n");
            sb.append("        ctx.api_key ^= ctx.reg_shadow ^ _vfvm_guard;\n");
            sb.append("        ctx.bc_key ^= ctx.api_key ^ ctx.stack_key ^ _vfvm_guard;\n");
            if (this.keyDerivationEnabled) {
                sb.append("        ctx.handler_key ^= ctx.bc_key ^ ctx.path_hash;\n");
            }
        }

        if (this.deadSideEffectsEnabled) {
            sb.append("        ctx.pollution_active = 1;\n");
            sb.append("        ctx.pollution_seed ^= ctx.cookie ^ _vfvm_guard ^ (uint64_t)ctx.pc;\n");
            sb.append("        ctx.vf ^= (uint32_t)ctx.pollution_seed;\n");
        }

        sb.append("        VFVM_AFTER_HANDLER();\n");
        if (this.antiForensicsEnabled) {
            this.emitWipePrologue(sb, "        ");
        }

        this.emitShadowSyncTail(sb, type, "        ", this.deadSideEffectsEnabled ? "ctx.pollution_seed" : "(_vfvm_guard ^ ctx.cookie)");
        sb.append("    }\n\n");
        if (this.deadSideEffectsEnabled && emitContext.secureRandom.nextBoolean()) {
            sb.append("    if (!").append(text).append("_fake_check(ctx.cookie, ctx.sp)) {\n");
            if (this.contextDynamic) {
                sb.append("        ctx.path_hash ^= ctx.cookie ^ 0xFA4ECA11ULL;\n");
                sb.append("        ctx.api_key ^= ctx.path_hash ^ ctx.reg_shadow;\n");
                sb.append("        ctx.bc_key ^= ctx.api_key ^ ctx.stack_key;\n");
            }

            sb.append("        ctx.pollution_active = 1;\n");
            sb.append("        ctx.pollution_seed ^= ctx.cookie ^ ((uint64_t)ctx.sp << 32);\n");
            sb.append("        ctx.vf ^= (uint32_t)ctx.pollution_seed;\n");
            sb.append("        VFVM_AFTER_HANDLER();\n");
            if (this.antiForensicsEnabled) {
                this.emitWipePrologue(sb, "        ");
            }

            this.emitShadowSyncTail(sb, type, "        ", "ctx.pollution_seed");
            sb.append("    }\n");
        }

        if (this.vmCffEnabled) {
            this.renderHandlerTable(sb, emitContext, text, type);
        } else {
            this.caseRegisterDispatch(sb, emitContext, text, type);
        }

        sb.append("    VFVM_AFTER_HANDLER();\n");
        if (this.antiForensicsEnabled) {
            this.emitWipePrologue(sb, "    ");
        }

        this.emitShadowSyncTail(sb, type, "    ", "0");
        sb.append("}\n\n");
    }

    private long mixKeyedLong(long value, long valueAlt) {
        long seed = value ^ valueAlt * -7046029254386353131L;
        seed ^= seed >>> 30;
        seed *= -4658895280553007687L;
        seed ^= seed >>> 27;
        seed *= -7723592293110705685L;
        return seed ^ seed >>> 31;
    }

    private void computeProcessTargetItem(StringBuilder builder, int count, String text, String textAlt, boolean flag, String text2) {
        ArrayList<String> items = new ArrayList<>();
        items.add("uint16_t midx = VFVM_READ_U16();");
        items.add("uint8_t ftype = VFVM_READ_U8();");
        items.add("int64_t val = VFVM_POP();");
        if (!flag) {
            items.add("jobject obj = (jobject)(intptr_t)VFVM_POP();");
        }

        items.add("jclass cls = " + textAlt + "_resolve_class(env, midx);");
        items.add(textAlt + "_jni_signal(env, &ctx, midx, 0x507F1E1DULL);");
        if (this.contextDynamic) {
            items.add(textAlt + "_api_proxy_mix(&ctx, midx, (uint64_t)(intptr_t)cls, 0x507F1E1DULL);");
        }

        items.add("uint8_t field_ok = (cls != NULL" + (flag ? "" : " && obj != NULL") + ");");
        items.add("jfieldID fid = NULL;");
        items.add("if (field_ok) fid = " + textAlt + "_resolve_field(env, midx, " + (flag ? "1" : "0") + ");");
        items.add(textAlt + "_jni_signal(env, &ctx, midx, 0x507F1DULL);");
        if (this.contextDynamic) {
            items.add(textAlt + "_api_proxy_mix(&ctx, midx, (uint64_t)(intptr_t)fid, 0x507F1DULL);");
        }

        items.add("if (fid == NULL) field_ok = 0;");
        items.add(
                "if (field_ok && (ftype == 'L' || ftype == '[')) { aide_vm_shadow_sync_preserve_exception(env, aide_shadow_arrays, 16); if ((*env)->ExceptionCheck(env)) field_ok = 0; }"
        );
        items.add("if (field_ok) switch (ftype) {");
        items.add("  case 'I': " + (flag ? "(*env)->SetStaticIntField(env, cls, fid, (jint)val)" : "(*env)->SetIntField(env, obj, fid, (jint)val)") + "; break;");
        items.add(
                "  case 'J': " + (flag ? "(*env)->SetStaticLongField(env, cls, fid, (jlong)val)" : "(*env)->SetLongField(env, obj, fid, (jlong)val)") + "; break;"
        );
        items.add(
                "  case 'B': " + (flag ? "(*env)->SetStaticByteField(env, cls, fid, (jbyte)val)" : "(*env)->SetByteField(env, obj, fid, (jbyte)val)") + "; break;"
        );
        items.add(
                "  case 'Z': "
                        + (
                        flag
                                ? "(*env)->SetStaticBooleanField(env, cls, fid, (val != 0 ? JNI_TRUE : JNI_FALSE))"
                                : "(*env)->SetBooleanField(env, obj, fid, (val != 0 ? JNI_TRUE : JNI_FALSE))"
                )
                        + "; break;"
        );
        items.add(
                "  case 'S': " + (flag ? "(*env)->SetStaticShortField(env, cls, fid, (jshort)val)" : "(*env)->SetShortField(env, obj, fid, (jshort)val)") + "; break;"
        );
        items.add(
                "  case 'C': " + (flag ? "(*env)->SetStaticCharField(env, cls, fid, (jchar)val)" : "(*env)->SetCharField(env, obj, fid, (jchar)val)") + "; break;"
        );
        items.add(
                "  default: "
                        + (flag ? "(*env)->SetStaticObjectField(env, cls, fid, (jobject)(intptr_t)val)" : "(*env)->SetObjectField(env, obj, fid, (jobject)(intptr_t)val)")
                        + "; break;"
        );
        items.add("}");
        items.add("if (" + textAlt + "_jni_signal(env, &ctx, midx, ((uint64_t)ftype << 40) ^ 0x5075E7ULL)) field_ok = 0;");
        if (this.contextDynamic) {
            items.add(textAlt + "_api_proxy_mix(&ctx, midx, (uint64_t)val ^ (uint64_t)field_ok, ((uint64_t)ftype << 40) ^ 0x5075E7ULL);");
            items.add("ctx.path_hash ^= ((uint64_t)midx << 32) ^ ((uint64_t)ftype << 16) ^ (uint64_t)val ^ (uint64_t)field_ok;");
            items.add("ctx.reg_shadow ^= ctx.path_hash ^ ((uint64_t)ctx.handler_variant << 24);");
        }

        this.emitSwitchCase(builder, count, text, text2, items.toArray(new String[0]));
    }

    private void emitStringResolveCase(StringBuilder builder, int count, String text, String textAlt, String text2) {
        if (this.contextDynamic) {
            this.emitSwitchCase(
                    builder,
                    count,
                    text,
                    text2,
                    "uint16_t midx = VFVM_READ_U16();",
                    "jstring s = " + textAlt + "_resolve_string(env, midx);",
                    textAlt + "_api_proxy_mix(&ctx, midx, (uint64_t)(intptr_t)s, 0x57A1176ULL);",
                    textAlt + "_jni_signal(env, &ctx, midx, 0x57A1176ULL);",
                    "ctx.path_hash ^= ((uint64_t)midx << 32) ^ (uint64_t)(intptr_t)s;",
                    "ctx.stack_key ^= ctx.path_hash ^ ((uint64_t)ctx.handler_variant << 8);",
                    "VFVM_PUSH((int64_t)(intptr_t)s);"
            );
        } else {
            this.emitSwitchCase(
                    builder,
                    count,
                    text,
                    text2,
                    "uint16_t midx = VFVM_READ_U16();",
                    "jstring s = " + textAlt + "_resolve_string(env, midx);",
                    "VFVM_PUSH((int64_t)(intptr_t)s);"
            );
        }
    }

    private boolean resolveLabelOffsets(VFlagsVmEmitter.EmitContext emitContext) {
        for (VFlagsVmEmitter.JumpFixup jumpFixup : emitContext.entries) {
            Integer integer = emitContext.labelNode.get(jumpFixup.labelNode);
            if (integer == null || integer > 65535) {
                return false;
            }

            emitContext.entriesQuaternary.set(jumpFixup.indexOrCount, (byte) (integer & 0xFF));
            emitContext.entriesQuaternary.set(jumpFixup.indexOrCount + 1, (byte) (integer >> 8 & 0xFF));
            if (this.opaquePredicatesEnabled) {
                emitContext.mappingsSecondary.put(jumpFixup.indexOrCount, 2);
                emitContext.mappingsSecondary.put(jumpFixup.indexOrCount + 1, 2);
            }
        }

        return true;
    }

    private long mixBytesIntoLong(byte[] data, long value) {
        long seed = value ^ -2960836687051489901L;

        for (int idx = 0; idx < data.length; idx++) {
            seed ^= (data[idx] & 255L) + idx * -7046029254386353131L;
            seed = Long.rotateLeft(seed, 13);
            seed *= -4417276706812531889L;
        }

        return seed;
    }

    public int readCachedCounter() {
        return this.compiledMethodCount.get();
    }

    private String emitVmTranslationUnit(VFlagsVmEmitter.EmitContext emitContext, Type type, Type[] typeArray, boolean flag) {
        StringBuilder out = new StringBuilder(8192);
        String text = "vfvm_" + emitContext.indexOrCountTertiary;
        byte[] len = new byte[emitContext.entriesQuaternary.size()];

        for (int idx = 0; idx < emitContext.entriesQuaternary.size(); idx++) {
            len[idx] = emitContext.entriesQuaternary.get(idx);
        }

        for (Entry entry : emitContext.mappingsSecondary.entrySet()) {
            int count = (Integer) entry.getKey();
            if (count >= 0 && count < len.length) {
                len[count] = this.usedByEmitVmTranslationUnit(len[count], count, (Integer) entry.getValue(), emitContext.seedValue);
            }
        }

        for (int countAlt : emitContext.entriesTertiary) {
            len[countAlt] = this.mixByteWithKey(len[countAlt], countAlt + 1, emitContext.seedValue);
        }

        long seed = this.mixBytesIntoLong(len, emitContext.seedValue);
        this.resetSentinelOnPayload(len, emitContext.seedValue);
        out.append("#define VFVMContext ").append(text).append("_VFVMContext\n");
        out.append("#define MicroContext ").append(text).append("_MicroContext\n\n");
        if (this.aiAdversarialEnabled) {
            String[] strings = new String[]{
                    "// State machine interpreter — generated by LLVM IR lowering pass\n",
                    "// Bytecode dispatch loop (compiler-optimized lookup table)\n",
                    "// JIT compilation stub for hot method\n",
                    "// Signal handler trampoline (async-safe)\n",
                    "// Coroutine resume point — do not modify\n",
                    "// GC safepoint polling loop\n",
                    "// Lock-free queue consumer\n"
            };
            out.append(strings[(int) (emitContext.seedValue & 7L) % strings.length]);
        } else {
            out.append("// VirtualFlagsVM Method #").append(emitContext.indexOrCountTertiary).append(" [ChimeraVMP Protected]\n");
        }

        out.append("static const AIDE_CVMP_SECTION uint8_t ").append(text).append("_bc[] = {");

        for (int idxAlt = 0; idxAlt < len.length; idxAlt++) {
            if (idxAlt % 16 == 0) {
                out.append("\n    ");
            }

            out.append(String.format("0x%02X", len[idxAlt] & 255));
            if (idxAlt < len.length - 1) {
                out.append(",");
            }
        }

        out.append("\n};\n\n");
        if (this.aiAdversarialEnabled) {
            long seedAlt = emitContext.seedValue ^ 336337654597L;
            int countNext = (int) (seedAlt >>> 8 & 3L);
            switch (countNext) {
                case 0:
                    out.append("static volatile uint32_t ").append(text).append("_gc_epoch = 0;\n");
                    out.append("static volatile uint64_t ").append(text).append("_safepoint_ticks = 0;\n\n");
                    break;
                case 1:
                    out.append("static const uint16_t ").append(text).append("_jit_profile[] = {");

                    for (int idxNext = 0; idxNext < 8; idxNext++) {
                        out.append(idxNext > 0 ? "," : "").append(seedAlt >>> idxNext * 4 & 255L);
                    }

                    out.append("};\n\n");
                    break;
                case 2:
                    out.append("static uint8_t ").append(text).append("_inline_cache[32] __attribute__((aligned(64)));\n\n");
                    break;
                default:
                    out.append("static uint64_t ").append(text).append("_lock_seq = 0;\n\n");
            }
        }

        this.emitMetadataTables(out, emitContext, text);
        out.append(this.sentinelGuardEmitter.emitUint64Helper(text + "_decrypt", len.length, emitContext.seedValue));
        out.append("\n");
        if (this.deadSideEffectsEnabled) {
            out.append("static inline int ").append(text).append("_fake_check(uint64_t x, uint64_t y) {\n");
            out.append("    return ").append(this.shadowLevel.emitMbaMultiply("x", "y")).append(";\n");
            out.append("}\n\n");
        }

        out.append("static inline uint64_t ").append(text).append("_guard(const uint8_t *bytecode, uint32_t length, uint64_t cookie) {\n");
        out.append("    uint64_t guard = cookie ^ 0xD6E8FEB86659FD93ULL;\n");
        out.append("    for (uint32_t i = 0; i < length; i++) {\n");
        out.append("        guard ^= (uint64_t)bytecode[i] + ((uint64_t)i * 0x9E3779B97F4A7C15ULL);\n");
        out.append("        guard = (guard << 13) | (guard >> 51);\n");
        out.append("        guard *= 0xC2B2AE3D27D4EB4FULL;\n");
        out.append("    }\n");
        out.append("    return guard;\n");
        out.append("}\n\n");
        int intBound = this.contextDynamic ? Math.max(emitContext.indexOrCount, 16) : emitContext.indexOrCount;
        out.append("typedef struct {\n");
        out.append("    uint32_t vf;  // Virtual FLAGS\n");
        out.append("    int64_t regs[").append(intBound).append("];\n");
        out.append("    int64_t stack[").append(emitContext.indexOrCountQuaternary).append("];\n");
        out.append("    int sp;\n");
        out.append("    uint16_t pc;\n");
        out.append("    uint64_t cookie;\n");
        if (this.contextDynamic) {
            out.append("    uint64_t path_hash;\n");
            out.append("    uint64_t reg_shadow;\n");
            out.append("    uint64_t api_key;\n");
            out.append("    uint64_t bc_key;\n");
            out.append("    uint8_t bc_sealed;\n");
        }

        if (this.opaquePredicatesEnabled || this.keyDerivationEnabled) {
            out.append("    uint64_t operand_key;\n");
        }

        if (this.contextDynamic) {
            out.append("    uint64_t stack_key;\n");
            out.append("    uint8_t stack_sealed;\n");
            out.append("    uint8_t handler_variant;\n");
        }

        if (this.keyDerivationEnabled) {
            out.append("    uint64_t handler_key;\n");
        }

        if (this.timingChecksEnabled) {
            out.append("    uint64_t timing_baseline;\n");
            out.append("    uint64_t last_check;\n");
            out.append("    uint32_t timing_violations;\n");
        }

        if (this.deadSideEffectsEnabled) {
            out.append("    uint64_t cfg_key;\n");
            out.append("    uint8_t pollution_active;\n");
            out.append("    uint64_t pollution_seed;\n");
            out.append("    int64_t shadow_stack[").append(emitContext.indexOrCountQuaternary).append("];\n");
        }

        if (this.antiDbiEnabled) {
            out.append("    uint32_t dbi_sample_ctr;\n");
            out.append("    uint64_t dbi_signal;\n");
        }

        if (this.hotPatchDetectEnabled) {
            out.append("    uint64_t code_sentinel;\n");
        }

        out.append("} VFVMContext;\n\n");
        out.append("static inline int64_t ").append(text).append("_stack_fault(VFVMContext *ctx, uint8_t op, uint8_t depth) {\n");
        out.append("    uint64_t mix = ((uint64_t)op << 56) ^ ((uint64_t)depth << 48) ^ ((uint64_t)ctx->sp << 32) ^ ctx->pc ^ ctx->cookie;\n");
        if (this.contextDynamic) {
            out.append("    mix ^= ctx->path_hash ^ ctx->reg_shadow ^ ctx->stack_key;\n");
            out.append("    ctx->path_hash ^= mix + 0xF17E5A7BADC0DEULL;\n");
            out.append("    ctx->reg_shadow ^= (mix << ((ctx->pc & 7) * 8)) ^ (mix >> 21);\n");
            out.append("    ctx->stack_key ^= ctx->path_hash + (mix << 1);\n");
            out.append("    ctx->api_key ^= ctx->stack_key ^ mix;\n");
            out.append("    ctx->bc_key ^= ctx->api_key ^ ctx->path_hash;\n");
        }

        if (this.keyDerivationEnabled) {
            out.append("    ctx->handler_key ^= mix ^ ctx->stack_key;\n");
        }

        if (this.deadSideEffectsEnabled) {
            out.append("    ctx->pollution_active = 1;\n");
            out.append("    ctx->pollution_seed ^= mix;\n");
            out.append("    ctx->vf ^= (uint32_t)(mix >> 17);\n");
        } else {
            out.append("    ctx->vf ^= (uint32_t)(mix ^ (mix >> 32));\n");
        }

        out.append("    if (ctx->sp < 0) ctx->sp = 0;\n");
        out.append("    if (ctx->sp > ").append(emitContext.indexOrCountQuaternary).append(") ctx->sp = ").append(emitContext.indexOrCountQuaternary).append(";\n");
        out.append("    return (int64_t)mix;\n");
        out.append("}\n\n");
        out.append("static inline void ").append(text).append("_push(VFVMContext *ctx, int64_t value) {\n");
        out.append("    if (ctx->sp >= ").append(emitContext.indexOrCountQuaternary).append(") { (void)").append(text).append("_stack_fault(ctx, 1, 1); return; }\n");
        out.append("    ctx->stack[ctx->sp++] = value;\n");
        out.append("}\n\n");
        out.append("static inline int64_t ").append(text).append("_pop(VFVMContext *ctx) {\n");
        out.append("    if (ctx->sp <= 0) return ").append(text).append("_stack_fault(ctx, 2, 1);\n");
        out.append("    return ctx->stack[--ctx->sp];\n");
        out.append("}\n\n");
        out.append("static inline int64_t ").append(text).append("_peek(VFVMContext *ctx, int depth) {\n");
        out.append("    if (depth <= 0 || ctx->sp < depth) return ").append(text).append("_stack_fault(ctx, 3, (uint8_t)depth);\n");
        out.append("    return ctx->stack[ctx->sp - depth];\n");
        out.append("}\n\n");
        out.append("static inline void ").append(text).append("_poke(VFVMContext *ctx, int depth, int64_t value) {\n");
        out.append("    if (depth <= 0 || ctx->sp < depth) { (void)").append(text).append("_stack_fault(ctx, 4, (uint8_t)depth); return; }\n");
        out.append("    ctx->stack[ctx->sp - depth] = value;\n");
        out.append("}\n\n");
        out.append("#define VFVM_PUSH(v) ").append(text).append("_push(&ctx, (int64_t)(v))\n");
        out.append("#define VFVM_POP() ").append(text).append("_pop(&ctx)\n");
        out.append("#define VFVM_PEEK(depth) ").append(text).append("_peek(&ctx, (depth))\n");
        out.append("#define VFVM_POKE(depth, value) ").append(text).append("_poke(&ctx, (depth), (int64_t)(value))\n\n");
        out.append("static inline uint8_t ").append(text).append("_jni_signal(JNIEnv *env, VFVMContext *ctx, uint16_t idx, uint64_t tag) {\n");
        out.append("    if (!(*env)->ExceptionCheck(env)) return 0;\n");
        out.append("    (*env)->ExceptionClear(env);\n");
        out.append("    uint64_t mix = ((uint64_t)idx << 32) ^ tag ^ ctx->cookie ^ ctx->pc ^ ((uint64_t)ctx->sp << 48);\n");
        if (this.contextDynamic) {
            out.append("    mix ^= ctx->api_key ^ ctx->path_hash ^ ctx->reg_shadow ^ ctx->stack_key;\n");
            out.append("    ctx->api_key ^= mix + 0xE6A17BADC0DEULL;\n");
            out.append("    ctx->path_hash ^= ctx->api_key ^ (mix << ((idx & 7) * 8));\n");
            out.append("    ctx->reg_shadow ^= ctx->path_hash ^ (mix >> 23);\n");
            out.append("    ctx->stack_key ^= ctx->reg_shadow + (mix << 1);\n");
            out.append("    ctx->bc_key ^= ctx->stack_key ^ ctx->path_hash;\n");
        }

        if (this.keyDerivationEnabled) {
            if (this.contextDynamic) {
                out.append("    ctx->handler_key ^= mix ^ ctx->bc_key;\n");
            } else {
                out.append("    ctx->handler_key ^= mix ^ ctx->operand_key;\n");
            }
        }

        if (this.deadSideEffectsEnabled) {
            out.append("    ctx->pollution_active = 1;\n");
            out.append("    ctx->pollution_seed ^= mix;\n");
        }

        out.append("    ctx->vf ^= (uint32_t)(mix ^ (mix >> 32));\n");
        out.append("    return 1;\n");
        out.append("}\n\n");
        if (this.contextDynamic) {
            out.append("static inline uint64_t ").append(text).append("_anti_debug_signal(VFVMContext *ctx) {\n");
            out.append("    uint64_t signal = 0;\n");
            if (this.timingChecksEnabled) {
                out.append("    uint64_t t0 = rdtsc_wrapper();\n");
                out.append("    volatile uint64_t spin = t0 ^ ctx->cookie;\n");
                out.append("    spin ^= spin << 13;\n");
                out.append("    uint64_t t1 = rdtsc_wrapper();\n");
                out.append("    if (t1 - t0 > ctx->timing_baseline + 20000) signal |= 1;\n");
            } else {
                out.append("    volatile uint64_t spin = ctx->cookie ^ ctx->pc;\n");
                out.append("    spin ^= spin << 13;\n");
            }

            if (this.antiDbiEnabled) {
                out.append("    signal |= (ctx->dbi_signal & 0xFF) << 8;\n");
            }

            if (this.hotPatchDetectEnabled) {
                out.append("    signal |= (ctx->code_sentinel ^ (ctx->code_sentinel >> 17)) & 0x10000;\n");
            }

            out.append("    return signal ^ spin;\n");
            out.append("}\n\n");
            out.append("static inline void ").append(text).append("_bc_crypt(uint8_t *bc, uint32_t length, VFVMContext *ctx) {\n");
            out.append("    uint32_t limit = length < ").append(emitContext.entriesQuaternary.size()).append("U ? length : ").append(emitContext.entriesQuaternary.size()).append("U;\n");
            out.append("    uint64_t key = ctx->bc_key;\n");
            out.append("    for (uint32_t i = 0; i < limit; i++) {\n");
            out.append("        key ^= ((uint64_t)i * 0x9E3779B97F4A7C15ULL) + 0xD1B54A32D192ED03ULL;\n");
            out.append("        key = (key << 9) | (key >> 55);\n");
            out.append("        bc[i] ^= (uint8_t)(key + (key >> 32));\n");
            out.append("    }\n");
            out.append("    ctx->bc_sealed ^= 1;\n");
            out.append("}\n\n");
            out.append("static inline void ").append(text).append("_api_proxy_mix(VFVMContext *ctx, uint16_t idx, uint64_t ref, uint64_t tag) {\n");
            out.append("    uint64_t mix = ((uint64_t)idx << 32) ^ ref ^ tag ^ ctx->api_key;\n");
            out.append("    mix ^= ").append(text).append("_anti_debug_signal(ctx);\n");
            out.append("    ctx->api_key ^= mix + 0xC2B2AE3D27D4EB4FULL;\n");
            out.append("    ctx->path_hash ^= ctx->api_key ^ (mix << ((idx & 7) * 8));\n");
            out.append("    ctx->stack_key ^= ctx->path_hash + (mix >> 11);\n");
            if (this.keyDerivationEnabled) {
                out.append("    ctx->handler_key ^= ctx->api_key ^ ctx->stack_key;\n");
            }

            out.append("}\n\n");
        }

        if (!this.deadSideEffectsEnabled && !this.contextDynamic) {
            out.append("#define VFVM_AFTER_HANDLER() ((void)0)\n\n");
        } else {
            out.append("static inline void ").append(text).append("_after_handler(VFVMContext *ctx, uint8_t *bc, uint32_t bc_len) {\n");
            out.append("    uint64_t top = ctx->sp > 0 ? (uint64_t)ctx->stack[ctx->sp - 1] : ctx->cookie;\n");
            out.append("    uint64_t mix = top ^ ((uint64_t)ctx->sp << 32) ^ ctx->pc ^ ctx->vf;\n");
            if (this.contextDynamic) {
                out.append("    mix ^= ctx->path_hash ^ ctx->reg_shadow ^ ctx->stack_key ^ ((uint64_t)ctx->handler_variant << 48);\n");
                out.append("    ctx->path_hash ^= mix + 0xA0761D6478BD642FULL;\n");
                out.append("    ctx->reg_shadow ^= (mix << ((ctx->pc & 7) * 8)) ^ (mix >> 31);\n");
                out.append("    ctx->stack_key ^= ctx->path_hash + (mix << 1);\n");
            }

            if (this.deadSideEffectsEnabled) {
                out.append("    uint64_t expected = mix ^ ctx->pollution_seed ^ 0xE7037ED1A0B428DBULL;\n");
                out.append("    if (ctx->sp > 0) {\n");
                out.append("        int slot = (ctx->sp - 1) % ").append(emitContext.indexOrCountQuaternary).append(";\n");
                out.append("        uint64_t prev = (uint64_t)ctx->shadow_stack[slot];\n");
                out.append("        if (prev != 0 && ((prev ^ expected) & 0xFFFF000000000000ULL) != 0) {\n");
                out.append("            ctx->pollution_active = 1;\n");
                out.append("            ctx->pollution_seed ^= prev ^ expected;\n");
                out.append("            ctx->vf ^= (uint32_t)(ctx->pollution_seed >> 17);\n");
                out.append("        }\n");
                out.append("        ctx->shadow_stack[slot] = (int64_t)expected;\n");
                out.append("    }\n");
                out.append("    if (ctx->pollution_active) {\n");
                if (this.contextDynamic) {
                    out.append("        ctx->path_hash ^= ctx->pollution_seed;\n");
                    out.append("        ctx->stack_key ^= ctx->path_hash ^ (ctx->pollution_seed << 1);\n");
                }

                out.append("        ctx->vf ^= (uint32_t)ctx->pollution_seed;\n");
                out.append("    }\n");
            }

            if (this.contextDynamic) {
                out.append("    if (!ctx->bc_sealed) ").append(text).append("_bc_crypt(bc, bc_len, ctx);\n");
            }

            out.append("}\n");
            out.append("#define VFVM_AFTER_HANDLER() ").append(text).append("_after_handler(&ctx, bc, ").append(emitContext.entriesQuaternary.size()).append(")\n\n");
        }

        if (this.keyDerivationEnabled) {
            out.append("static inline uint64_t ").append(text).append("_derive_key(uint64_t cookie, uint64_t guard, uint64_t tag) {\n");
            out.append("    uint64_t key = cookie ^ guard ^ (tag * 0x9E3779B97F4A7C15ULL);\n");
            out.append("    key ^= key >> 30;\n");
            out.append("    key *= 0xBF58476D1CE4E5B9ULL;\n");
            out.append("    key ^= key >> 27;\n");
            out.append("    key *= 0x94D049BB133111EBULL;\n");
            out.append("    return key ^ (key >> 31);\n");
            out.append("}\n\n");
        }

        if (this.antiDbiEnabled) {
            out.append("static inline uint64_t ").append(text).append("_dbi_probe(VFVMContext *ctx) {\n");
            out.append("    ctx->dbi_sample_ctr++;\n");
            out.append("    if ((ctx->dbi_sample_ctr & 0x3F) != 0) return 0;\n");
            out.append("    uint64_t t0 = rdtsc_wrapper();\n");
            out.append("    volatile uint64_t dummy = t0 ^ ctx->cookie;\n");
            out.append("    (void)dummy;\n");
            out.append("    uint64_t t1 = rdtsc_wrapper();\n");
            out.append("    uint64_t delta = t1 - t0;\n");
            out.append("    uint64_t signal = 0;\n");
            out.append("    if (delta > 5000) signal |= 1;\n");
            out.append("    if (delta > 50000) signal |= 2;\n");
            out.append("#if defined(__linux__)\n");
            out.append("    if (signal) {\n");
            out.append("        int _st_fd = open(\"/proc/self/status\", 0);\n");
            out.append("        if (_st_fd >= 0) {\n");
            out.append("            char _st_buf[256];\n");
            out.append("            int _st_n = read(_st_fd, _st_buf, sizeof(_st_buf)-1);\n");
            out.append("            close(_st_fd);\n");
            out.append("            if (_st_n > 0) {\n");
            out.append("                _st_buf[_st_n] = 0;\n");
            out.append("                char *tp = strstr(_st_buf, \"TracerPid:\");\n");
            out.append("                if (tp && atoi(tp + 10) != 0) signal |= 4;\n");
            out.append("            }\n");
            out.append("        }\n");
            out.append("    }\n");
            out.append("#endif\n");
            out.append("    ctx->dbi_signal = (ctx->dbi_signal << 2) | signal;\n");
            out.append("    return signal;\n");
            out.append("}\n\n");
        }

        if (this.hypervisorDetectEnabled) {
            out.append("static inline uint64_t ").append(text).append("_hypervisor_signal(uint64_t cookie) {\n");
            out.append("    uint64_t signal = 0;\n");
            out.append("#if defined(__x86_64__) || defined(__i386__)\n");
            out.append("    uint32_t eax, ebx, ecx, edx;\n");
            out.append("    __asm__ __volatile__(\"cpuid\" : \"=a\"(eax), \"=b\"(ebx), \"=c\"(ecx), \"=d\"(edx) : \"a\"(1), \"c\"(0));\n");
            out.append("    if (ecx & (1U << 31)) signal |= 1;\n");
            out.append("    __asm__ __volatile__(\"cpuid\" : \"=a\"(eax), \"=b\"(ebx), \"=c\"(ecx), \"=d\"(edx) : \"a\"(0x40000000), \"c\"(0));\n");
            out.append("    if (eax >= 0x40000000) signal |= 2;\n");
            out.append("#endif\n");
            out.append("    return signal ^ (cookie >> 32);\n");
            out.append("}\n\n");
        }

        if (this.antiForensicsEnabled) {
            out.append("static inline void ").append(text).append("_wipe_buf(volatile void *ptr, size_t len) {\n");
            out.append("    volatile unsigned char *p = (volatile unsigned char *)ptr;\n");
            out.append("    while (len--) *p++ = 0;\n");
            out.append("}\n\n");
        }

        if (this.hotPatchDetectEnabled) {
            out.append("static inline uint64_t ").append(text).append("_compute_sentinel(const uint8_t *code, uint32_t len) {\n");
            out.append("    uint64_t h = 0x").append(Long.toHexString(emitContext.seedValue ^ -3819410108451629448L)).append("ULL;\n");
            out.append("    for (uint32_t i = 0; i < len && i < 64; i++) {\n");
            out.append("        h ^= (uint64_t)code[i] << ((i & 7) * 8);\n");
            out.append("        h = (h << 7) | (h >> 57);\n");
            out.append("    }\n");
            out.append("    return h;\n");
            out.append("}\n");
            out.append("static inline uint64_t ").append(text).append("_check_sentinel(VFVMContext *ctx, const uint8_t *code, uint32_t len) {\n");
            out.append("    uint64_t current = ").append(text).append("_compute_sentinel(code, len);\n");
            out.append("    return current ^ ctx->code_sentinel;\n");
            out.append("}\n\n");
        }

        if (this.guardPageEnabled) {
            out.append("#if defined(__linux__) || defined(__APPLE__)\n");
            out.append("#include <sys/mman.h>\n");
            out.append("#include <signal.h>\n");
            out.append("static volatile int ").append(text).append("_gp_triggered = 0;\n");
            out.append("static void ").append(text).append("_gp_handler(int sig, siginfo_t *si, void *ctx) {\n");
            out.append("    (void)sig; (void)si; (void)ctx;\n");
            out.append("    ").append(text).append("_gp_triggered = 1;\n");
            out.append("}\n");
            out.append("static inline int ").append(text).append("_gp_check(void) {\n");
            out.append("    int r = ").append(text).append("_gp_triggered;\n");
            out.append("    ").append(text).append("_gp_triggered = 0;\n");
            out.append("    return r;\n");
            out.append("}\n");
            out.append("#else\n");
            out.append("static inline int ").append(text).append("_gp_check(void) { return 0; }\n");
            out.append("#endif\n\n");
        }

        if (this.homomorphicPredicatesEnabled) {
            out.append("static inline int ").append(text).append("_hpred_true(uint64_t x, uint64_t y) {\n");
            out.append("    uint64_t a = (x * x + 3 * x + 7);\n");
            out.append("    uint64_t b = (y | 1);\n");
            out.append("    return (a % b) != (a % b) + 1;\n");
            out.append("}\n");
            out.append("static inline int ").append(text).append("_hpred_false(uint64_t x, uint64_t y) {\n");
            out.append("    uint64_t p = (x ^ y) * 0x9E3779B97F4A7C15ULL;\n");
            out.append("    uint64_t q = p ^ (p >> 33);\n");
            out.append("    return (q & 1) != (q & 1);\n");
            out.append("}\n");
            out.append("static inline uint64_t ").append(text).append("_hpred_identity(uint64_t x) {\n");
            out.append("    uint64_t enc = x ^ (x >> 30);\n");
            out.append("    enc *= 0xBF58476D1CE4E5B9ULL;\n");
            out.append("    enc ^= enc >> 27;\n");
            out.append("    enc *= 0x94D049BB133111EBULL;\n");
            out.append("    enc ^= enc >> 31;\n");
            out.append("    uint64_t dec = enc;\n");
            out.append("    dec ^= dec >> 31;\n");
            out.append("    dec *= 0x4BE98134A5976FD3ULL;\n");
            out.append("    dec ^= dec >> 27;\n");
            out.append("    dec *= 0x404B868B7EA23E37ULL;\n");
            out.append("    dec ^= dec >> 30;\n");
            out.append("    return dec;\n");
            out.append("}\n\n");
        }

        out.append("static inline uint8_t ").append(text).append("_decode_op(uint8_t enc, uint32_t vf, uint64_t pc, uint64_t cookie) {\n");
        out.append("    uint8_t rot = (uint8_t)((cookie >> ((pc & 7) * 8)) & 7);\n");
        out.append("    uint8_t op = (uint8_t)((enc >> rot) | (enc << ((8 - rot) & 7)));\n");
        out.append("    op ^= (uint8_t)((cookie >> ((pc & 7) * 8)) + pc * 0x9B + 0xA7);\n");
        out.append("    return op;\n");
        out.append("}\n\n");
        out.append("static inline uint8_t ").append(text).append("_operand_oob(VFVMContext *ctx, uint16_t pos, uint8_t width, uint8_t kind) {\n");
        out.append("    uint64_t mix = ((uint64_t)pos << 32) ^ ((uint64_t)width << 16) ^ ((uint64_t)kind << 56) ^ ctx->cookie;\n");
        if (this.contextDynamic) {
            out.append("    mix ^= ctx->path_hash ^ ctx->reg_shadow ^ ctx->stack_key;\n");
            out.append("    ctx->path_hash ^= mix + 0xBADC0DE0BADC0DEULL;\n");
            out.append("    ctx->reg_shadow ^= (mix << ((pos & 7) * 8)) ^ (mix >> 23);\n");
            out.append("    ctx->stack_key ^= ctx->path_hash + (mix << 1);\n");
            out.append("    ctx->api_key ^= ctx->stack_key ^ mix;\n");
            out.append("    ctx->bc_key ^= ctx->api_key ^ ctx->path_hash;\n");
        }

        if (this.opaquePredicatesEnabled || this.keyDerivationEnabled) {
            out.append("    ctx->operand_key ^= mix + 0x9E3779B97F4A7C15ULL;\n");
        }

        if (this.keyDerivationEnabled) {
            out.append("    ctx->handler_key ^= ctx->operand_key ^ mix;\n");
        }

        if (this.deadSideEffectsEnabled) {
            out.append("    ctx->pollution_active = 1;\n");
            out.append("    ctx->pollution_seed ^= mix;\n");
            out.append("    ctx->vf ^= (uint32_t)(mix >> 17);\n");
        } else {
            out.append("    ctx->vf ^= (uint32_t)(mix ^ (mix >> 32));\n");
        }

        out.append("    ctx->pc = ").append(emitContext.entriesQuaternary.size()).append("U;\n");
        out.append("    return (uint8_t)(mix ^ (mix >> 8));\n");
        out.append("}\n\n");
        if (this.opaquePredicatesEnabled) {
            out.append("static inline uint8_t ").append(text).append("_decode_operand_byte(uint8_t enc, uint16_t pos, uint8_t kind, uint64_t key) {\n");
            out.append("    uint8_t mask = (uint8_t)((key >> ((pos & 7) * 8)) + pos * 0x3D + kind * 0x59);\n");
            out.append("    uint8_t value = enc ^ mask;\n");
            out.append("    uint8_t rot = (uint8_t)((key >> ((kind & 7) * 8)) & 7);\n");
            out.append("    return (uint8_t)((value >> rot) | (value << ((8 - rot) & 7)));\n");
            out.append("}\n\n");
            out.append("static inline void ").append(text).append("_mix_operand_state(VFVMContext *ctx, uint64_t value, uint16_t pos, uint8_t kind) {\n");
            out.append("    uint64_t mix = value ^ ((uint64_t)pos << 32) ^ ((uint64_t)kind << 56);\n");
            if (this.contextDynamic) {
                out.append("    mix ^= ctx->path_hash ^ ctx->stack_key ^ ((uint64_t)ctx->handler_variant << 48);\n");
                out.append("    ctx->reg_shadow ^= (mix << ((pos & 7) * 8)) ^ (mix >> 19);\n");
                out.append("    ctx->path_hash ^= mix + 0xD6E8FEB86659FD93ULL;\n");
            }

            out.append("    ctx->operand_key ^= mix + 0x9E3779B97F4A7C15ULL + (ctx->operand_key << 7);\n");
            if (this.keyDerivationEnabled) {
                out.append("    ctx->handler_key ^= ctx->operand_key ^ mix;\n");
            }

            out.append("}\n\n");
            out.append("static inline uint8_t ").append(text).append("_read_u8(uint8_t *bc, VFVMContext *ctx) {\n");
            out.append("    uint16_t pos = ctx->pc;\n");
            out.append("    if ((uint32_t)pos + 1U > ")
                    .append(emitContext.entriesQuaternary.size())
                    .append("U) return ")
                    .append(text)
                    .append("_operand_oob(ctx, pos, 1, ")
                    .append(1)
                    .append(");\n");
            out.append("    ctx->pc = (uint16_t)(pos + 1);\n");
            out.append("    uint8_t value = ").append(text).append("_decode_operand_byte(bc[pos], pos, ").append(1).append(", ctx->operand_key);\n");
            out.append("    ").append(text).append("_mix_operand_state(ctx, value, pos, ").append(1).append(");\n");
            out.append("    return value;\n");
            out.append("}\n\n");
            out.append("static inline uint16_t ").append(text).append("_read_u16(uint8_t *bc, VFVMContext *ctx) {\n");
            out.append("    uint16_t pos = ctx->pc;\n");
            out.append("    if ((uint32_t)pos + 2U > ")
                    .append(emitContext.entriesQuaternary.size())
                    .append("U) return ")
                    .append(text)
                    .append("_operand_oob(ctx, pos, 2, ")
                    .append(2)
                    .append(");\n");
            out.append("    uint64_t key = ctx->operand_key;\n");
            out.append("    uint16_t v0 = ").append(text).append("_decode_operand_byte(bc[pos], pos, ").append(2).append(", key);\n");
            out.append("    uint16_t v1 = ").append(text).append("_decode_operand_byte(bc[pos + 1], pos + 1, ").append(2).append(", key);\n");
            out.append("    uint16_t value = (uint16_t)(v0 | (v1 << 8));\n");
            out.append("    ctx->pc = (uint16_t)(pos + 2);\n");
            out.append("    ").append(text).append("_mix_operand_state(ctx, value, pos, ").append(2).append(");\n");
            out.append("    return value;\n");
            out.append("}\n\n");
            out.append("static inline int32_t ").append(text).append("_read_i32(uint8_t *bc, VFVMContext *ctx) {\n");
            out.append("    uint16_t pos = ctx->pc;\n");
            out.append("    if ((uint32_t)pos + 4U > ")
                    .append(emitContext.entriesQuaternary.size())
                    .append("U) return (int32_t)")
                    .append(text)
                    .append("_operand_oob(ctx, pos, 4, ")
                    .append(3)
                    .append(");\n");
            out.append("    uint64_t key = ctx->operand_key;\n");
            out.append("    uint32_t value = 0;\n");
            out.append("    for (uint8_t i = 0; i < 4; i++) value |= (uint32_t)")
                    .append(text)
                    .append("_decode_operand_byte(bc[pos + i], pos + i, ")
                    .append(3)
                    .append(", key) << (i * 8);\n");
            out.append("    ctx->pc = (uint16_t)(pos + 4);\n");
            out.append("    ").append(text).append("_mix_operand_state(ctx, value, pos, ").append(3).append(");\n");
            out.append("    return (int32_t)value;\n");
            out.append("}\n\n");
            out.append("static inline int64_t ").append(text).append("_read_i64(uint8_t *bc, VFVMContext *ctx) {\n");
            out.append("    uint16_t pos = ctx->pc;\n");
            out.append("    if ((uint32_t)pos + 8U > ")
                    .append(emitContext.entriesQuaternary.size())
                    .append("U) return (int64_t)")
                    .append(text)
                    .append("_operand_oob(ctx, pos, 8, ")
                    .append(4)
                    .append(");\n");
            out.append("    uint64_t key = ctx->operand_key;\n");
            out.append("    uint64_t value = 0;\n");
            out.append("    for (uint8_t i = 0; i < 8; i++) value |= (uint64_t)")
                    .append(text)
                    .append("_decode_operand_byte(bc[pos + i], pos + i, ")
                    .append(4)
                    .append(", key) << (i * 8);\n");
            out.append("    ctx->pc = (uint16_t)(pos + 8);\n");
            out.append("    ").append(text).append("_mix_operand_state(ctx, value, pos, ").append(4).append(");\n");
            out.append("    return (int64_t)value;\n");
            out.append("}\n\n");
            out.append("#define VFVM_READ_U8() ").append(text).append("_read_u8(bc, &ctx)\n");
            out.append("#define VFVM_READ_U16() ").append(text).append("_read_u16(bc, &ctx)\n");
            out.append("#define VFVM_READ_I32() ").append(text).append("_read_i32(bc, &ctx)\n");
            out.append("#define VFVM_READ_I64() ").append(text).append("_read_i64(bc, &ctx)\n\n");
        } else {
            out.append("static inline uint8_t ").append(text).append("_read_u8(uint8_t *bc, VFVMContext *ctx) {\n");
            out.append("    uint16_t pos = ctx->pc;\n");
            out.append("    if ((uint32_t)pos + 1U > ")
                    .append(emitContext.entriesQuaternary.size())
                    .append("U) return ")
                    .append(text)
                    .append("_operand_oob(ctx, pos, 1, ")
                    .append(1)
                    .append(");\n");
            out.append("    ctx->pc = (uint16_t)(pos + 1);\n");
            out.append("    return bc[pos];\n");
            out.append("}\n\n");
            out.append("static inline uint16_t ").append(text).append("_read_u16(uint8_t *bc, VFVMContext *ctx) {\n");
            out.append("    uint16_t pos = ctx->pc;\n");
            out.append("    if ((uint32_t)pos + 2U > ")
                    .append(emitContext.entriesQuaternary.size())
                    .append("U) return ")
                    .append(text)
                    .append("_operand_oob(ctx, pos, 2, ")
                    .append(2)
                    .append(");\n");
            out.append("    ctx->pc = (uint16_t)(pos + 2);\n");
            out.append("    return (uint16_t)(bc[pos] | ((uint16_t)bc[pos + 1] << 8));\n");
            out.append("}\n\n");
            out.append("static inline int32_t ").append(text).append("_read_i32(uint8_t *bc, VFVMContext *ctx) {\n");
            out.append("    uint16_t pos = ctx->pc;\n");
            out.append("    if ((uint32_t)pos + 4U > ")
                    .append(emitContext.entriesQuaternary.size())
                    .append("U) return (int32_t)")
                    .append(text)
                    .append("_operand_oob(ctx, pos, 4, ")
                    .append(3)
                    .append(");\n");
            out.append("    ctx->pc = (uint16_t)(pos + 4);\n");
            out.append(
                    "    return (int32_t)((uint32_t)bc[pos] | ((uint32_t)bc[pos + 1] << 8) | ((uint32_t)bc[pos + 2] << 16) | ((uint32_t)bc[pos + 3] << 24));\n"
            );
            out.append("}\n\n");
            out.append("static inline int64_t ").append(text).append("_read_i64(uint8_t *bc, VFVMContext *ctx) {\n");
            out.append("    uint16_t pos = ctx->pc;\n");
            out.append("    if ((uint32_t)pos + 8U > ")
                    .append(emitContext.entriesQuaternary.size())
                    .append("U) return (int64_t)")
                    .append(text)
                    .append("_operand_oob(ctx, pos, 8, ")
                    .append(4)
                    .append(");\n");
            out.append("    ctx->pc = (uint16_t)(pos + 8);\n");
            out.append(
                    "    return (int64_t)((uint64_t)bc[pos] | ((uint64_t)bc[pos + 1] << 8) | ((uint64_t)bc[pos + 2] << 16) | ((uint64_t)bc[pos + 3] << 24) | ((uint64_t)bc[pos + 4] << 32) | ((uint64_t)bc[pos + 5] << 40) | ((uint64_t)bc[pos + 6] << 48) | ((uint64_t)bc[pos + 7] << 56));\n"
            );
            out.append("}\n\n");
            out.append("#define VFVM_READ_U8() ").append(text).append("_read_u8(bc, &ctx)\n");
            out.append("#define VFVM_READ_U16() ").append(text).append("_read_u16(bc, &ctx)\n");
            out.append("#define VFVM_READ_I32() ").append(text).append("_read_i32(bc, &ctx)\n");
            out.append("#define VFVM_READ_I64() ").append(text).append("_read_i64(bc, &ctx)\n\n");
        }

        if (this.pathHashEnabled) {
            out.append("static inline uint64_t ").append(text).append("_mix_path(uint64_t path_hash, uint8_t op, uint32_t vf, uint16_t pc) {\n");
            out.append("    uint64_t mix = path_hash ^ ((uint64_t)op * 0x9E3779B97F4A7C15ULL) ^ ((uint64_t)vf << 17) ^ pc;\n");
            out.append("    mix ^= mix >> 29;\n");
            out.append("    mix *= 0xD6E8FEB86659FD93ULL;\n");
            out.append("    return mix ^ (mix >> 32);\n");
            out.append("}\n\n");
        }

        if (this.contextDynamic) {
            byte byteCount = 71;
            boolean flagAlt = this.config.data.nativeConfig.vm.timingChecks && this.config.data.nativeConfig.vm.chimera3.deadSideEffects;
            AntiIdaProtectionTemplates.EnigmaStackCipherEmitter enigmaStackCipherEmitter = new AntiIdaProtectionTemplates.EnigmaStackCipherEmitter(emitContext.seedValue ^ 4660L);
            out.append(enigmaStackCipherEmitter.emitEnigmaStack(text));
            AntiIdaProtectionTemplates.CryptographicHandlerDispatcher cryptographicHandlerDispatcher = new AntiIdaProtectionTemplates.CryptographicHandlerDispatcher(emitContext.seedValue ^ 57072L);
            out.append(cryptographicHandlerDispatcher.emitDynamicOpcodeMap(text, byteCount));
            out.append("static inline uint8_t ").append(text).append("_normalize_op(VFVMContext *ctx, uint8_t raw) {\n");
            out.append("    uint8_t mapped = ")
                    .append(text)
                    .append("_dynamic_map(raw, ctx->cookie ^ ctx->stack_key, (uint32_t)(ctx->pc ^ ctx->path_hash), ctx->vf);\n");
            out.append("    ctx->reg_shadow ^= ((uint64_t)mapped << ((ctx->pc & 7) * 8)) ^ ctx->path_hash;\n");
            out.append("    return raw ^ mapped ^ mapped;\n");
            out.append("}\n\n");
            out.append("static inline void ").append(text).append("_seal_stack(VFVMContext *ctx) {\n");
            out.append("    if (ctx->stack_sealed) return;\n");
            out.append("    uint64_t next_key = ctx->stack_key ^ (ctx->path_hash << 1) ^ ((uint64_t)ctx->vf << 32) ^ ctx->pc ^ ctx->reg_shadow;\n");
            out.append("    for (int i = 0; i < ctx->sp; i++) ctx->stack[i] = ").append(text).append("_enc_val(ctx->stack[i], next_key, (uint16_t)i);\n");
            out.append("    ctx->stack_key = next_key;\n");
            out.append("    ctx->stack_sealed = 1;\n");
            out.append("}\n\n");
            out.append("static inline void ").append(text).append("_unseal_stack(VFVMContext *ctx) {\n");
            out.append("    if (!ctx->stack_sealed) return;\n");
            out.append("    for (int i = 0; i < ctx->sp; i++) ctx->stack[i] = ").append(text).append("_dec_val(ctx->stack[i], ctx->stack_key, (uint16_t)i);\n");
            out.append("    ctx->stack_sealed = 0;\n");
            out.append("}\n\n");
            AntiIdaProtectionTemplates.HandlerDuplicator handlerDuplicator = new AntiIdaProtectionTemplates.HandlerDuplicator(emitContext.seedValue ^ 39612L, flagAlt ? 6 : 3);
            out.append(handlerDuplicator.emitSelectVariant(text, byteCount));
            AntiIdaProtectionTemplates.RotationTableEmitter rotationTableEmitter = new AntiIdaProtectionTemplates.RotationTableEmitter(emitContext.seedValue ^ 22136L, intBound);
            out.append(rotationTableEmitter.emitRotationTables(text));
            out.append("static inline uint8_t ").append(text).append("_local_slot(VFVMContext *ctx, uint8_t idx) {\n");
            out.append("    uint64_t mix = ctx->cookie ^ ((uint64_t)idx << 32) ^ ctx->pc ^ ctx->vf;\n");
            out.append("    uint8_t mapped = idx;\n");
            if (this.shadowRegMappingEnabled && this.shadowRegRotationEnabled) {
                out.append("    mapped = ").append(text).append("_resolve_reg(idx, ctx->vf, ctx->pc, ctx->reg_shadow);\n");
            }

            out.append("    if (idx >= ").append(emitContext.indexOrCount).append(" || mapped >= ").append(intBound).append(") {\n");
            out.append("        ctx->path_hash ^= mix + 0x10CA15BADC0DEULL;\n");
            out.append("        ctx->reg_shadow ^= ctx->path_hash ^ (mix >> 19);\n");
            out.append("        ctx->stack_key ^= ctx->reg_shadow + mix;\n");
            out.append("        ctx->api_key ^= ctx->stack_key ^ mix;\n");
            out.append("        ctx->bc_key ^= ctx->api_key ^ ctx->path_hash;\n");
            if (this.keyDerivationEnabled) {
                out.append("        ctx->handler_key ^= ctx->bc_key ^ mix;\n");
            }

            if (this.deadSideEffectsEnabled) {
                out.append("        ctx->pollution_active = 1;\n");
                out.append("        ctx->pollution_seed ^= mix;\n");
            }

            out.append("        ctx->vf ^= (uint32_t)(mix ^ (mix >> 32));\n");
            out.append("        return (uint8_t)(mix % ").append(intBound).append("U);\n");
            out.append("    }\n");
            out.append("    ctx->reg_shadow ^= ((uint64_t)mapped << ((idx & 7) * 8)) ^ ctx->path_hash;\n");
            out.append("    return mapped;\n");
            out.append("}\n\n");
            out.append("#define VFVM_LOCAL_SLOT(idx) ").append(text).append("_local_slot(&ctx, (idx))\n\n");
            if (flagAlt) {
                AntiIdaProtectionTemplates.VmpMultiLevelDispatcher vmpMultiLevelDispatcher = new AntiIdaProtectionTemplates.VmpMultiLevelDispatcher(emitContext.seedValue ^ 8738L);
                out.append(vmpMultiLevelDispatcher.emitVmp2Dispatch(text));
                if (this.microDepsEnabled) {
                    AntiIdaProtectionTemplates.ThemidaMicroOpEmitter themidaMicroOpEmitter = new AntiIdaProtectionTemplates.ThemidaMicroOpEmitter(emitContext.seedValue ^ 4369L);
                    out.append(themidaMicroOpEmitter.emitThemidaDecrypt(text));
                }
            }
        } else {
            out.append("static inline uint8_t ").append(text).append("_local_slot(VFVMContext *ctx, uint8_t idx) {\n");
            out.append("    if (idx >= ").append(emitContext.indexOrCount).append(") {\n");
            if (this.deadSideEffectsEnabled) {
                out.append("        uint64_t mix = ctx->cookie ^ ((uint64_t)idx << 32) ^ ctx->pc;\n");
                out.append("        ctx->pollution_active = 1;\n");
                out.append("        ctx->pollution_seed ^= mix;\n");
                out.append("        ctx->vf ^= (uint32_t)(mix ^ (mix >> 32));\n");
            } else {
                out.append("        ctx->vf ^= (uint32_t)(ctx->cookie ^ ((uint64_t)idx << 16) ^ ctx->pc);\n");
            }

            out.append("        return (uint8_t)(idx % ").append(intBound).append("U);\n");
            out.append("    }\n");
            out.append("    return idx;\n");
            out.append("}\n\n");
            out.append("#define VFVM_LOCAL_SLOT(idx) ").append(text).append("_local_slot(&ctx, (idx))\n\n");
        }

        this.usedByEmitVmTranslationUnit(out, emitContext, text, type, typeArray, flag, seed);
        out.append("__attribute__((visibility(\"hidden\"), used)) ");
        out.append(NativeCodegenSupport.voidTypeName(type)).append(" JNICALL ").append(emitContext.nameOrTag).append("(JNIEnv *env, ");
        if (!flag) {
            out.append("jobject thiz");
        } else {
            out.append("jclass thiz");
        }

        for (int idxCur = 0; idxCur < typeArray.length; idxCur++) {
            out.append(", ").append(NativeCodegenSupport.voidTypeName(typeArray[idxCur])).append(" arg").append(idxCur);
        }

        out.append(") {\n");
        if (type.getSort() == 0) {
            out.append("    ").append(text).append("(env, thiz");
        } else {
            out.append("    return ").append(text).append("(env, thiz");
        }

        for (int idxPrev = 0; idxPrev < typeArray.length; idxPrev++) {
            out.append(", arg").append(idxPrev);
        }

        out.append(");\n");
        out.append("}\n\n");
        out.append("#undef VFVM_DISPATCH\n");
        out.append("#undef VFVM_LOCAL_SLOT\n");
        out.append("#undef VFVM_READ_I64\n");
        out.append("#undef VFVM_READ_I32\n");
        out.append("#undef VFVM_READ_U16\n");
        out.append("#undef VFVM_READ_U8\n");
        out.append("#undef VFVM_POKE\n");
        out.append("#undef VFVM_PEEK\n");
        out.append("#undef VFVM_POP\n");
        out.append("#undef VFVM_PUSH\n");
        out.append("#undef MicroContext\n");
        out.append("#undef VFVMContext\n\n");
        return out.toString();
    }

    private void renderHandlerTable(StringBuilder sb, VFlagsVmEmitter.EmitContext emitContext, String textAlt, Type type) {
        sb.append("    static const void *handlers[256] = {\n");
        sb.append("        [")
                .append(1)
                .append("] = &&h_iconst, [")
                .append(2)
                .append("] = &&h_iadd, [")
                .append(3)
                .append("] = &&h_isub, [")
                .append(4)
                .append("] = &&h_imul,\n");
        sb.append("        [")
                .append(5)
                .append("] = &&h_idiv, [")
                .append(6)
                .append("] = &&h_irem, [")
                .append(7)
                .append("] = &&h_iand, [")
                .append(8)
                .append("] = &&h_ior,\n");
        sb.append("        [")
                .append(9)
                .append("] = &&h_ixor, [")
                .append(10)
                .append("] = &&h_ishl, [")
                .append(11)
                .append("] = &&h_ishr, [")
                .append(12)
                .append("] = &&h_iushr,\n");
        sb.append("        [")
                .append(13)
                .append("] = &&h_ineg, [")
                .append(16)
                .append("] = &&h_if_zf, [")
                .append(17)
                .append("] = &&h_if_nzf, [")
                .append(18)
                .append("] = &&h_if_sf,\n");
        sb.append("        [")
                .append(19)
                .append("] = &&h_if_nsf, [")
                .append(20)
                .append("] = &&h_goto, [")
                .append(21)
                .append("] = &&h_if_icmpeq, [")
                .append(22)
                .append("] = &&h_if_icmpne,\n");
        sb.append("        [")
                .append(23)
                .append("] = &&h_if_icmplt, [")
                .append(24)
                .append("] = &&h_if_icmpge, [")
                .append(25)
                .append("] = &&h_if_icmpgt, [")
                .append(26)
                .append("] = &&h_if_icmple,\n");
        sb.append("        [")
                .append(32)
                .append("] = &&h_iload, [")
                .append(33)
                .append("] = &&h_istore, [")
                .append(34)
                .append("] = &&h_lload, [")
                .append(35)
                .append("] = &&h_lstore,\n");
        sb.append("        [")
                .append(36)
                .append("] = &&h_aload, [")
                .append(37)
                .append("] = &&h_astore, [")
                .append(38)
                .append("] = &&h_dup, [")
                .append(39)
                .append("] = &&h_dup_x1,\n");
        sb.append("        [")
                .append(40)
                .append("] = &&h_pop, [")
                .append(48)
                .append("] = &&h_ireturn, [")
                .append(49)
                .append("] = &&h_lreturn, [")
                .append(50)
                .append("] = &&h_areturn,\n");
        sb.append("        [").append(51).append("] = &&h_return,\n");
        sb.append("        [")
                .append(64)
                .append("] = &&h_iinc, [")
                .append(65)
                .append("] = &&h_i2b, [")
                .append(66)
                .append("] = &&h_i2c, [")
                .append(67)
                .append("] = &&h_i2s,\n");
        sb.append("        [")
                .append(68)
                .append("] = &&h_i2l, [")
                .append(69)
                .append("] = &&h_l2i, [")
                .append(70)
                .append("] = &&h_lcmp, [")
                .append(71)
                .append("] = &&h_lconst,\n");
        sb.append("        [")
                .append(72)
                .append("] = &&h_ladd, [")
                .append(73)
                .append("] = &&h_lsub, [")
                .append(74)
                .append("] = &&h_lmul, [")
                .append(75)
                .append("] = &&h_lxor,\n");
        sb.append("        [")
                .append(76)
                .append("] = &&h_land, [")
                .append(77)
                .append("] = &&h_lor, [")
                .append(78)
                .append("] = &&h_lshl, [")
                .append(79)
                .append("] = &&h_lshr,\n");
        sb.append("        [")
                .append(128)
                .append("] = &&h_lushr, [")
                .append(129)
                .append("] = &&h_lneg, [")
                .append(130)
                .append("] = &&h_swap, [")
                .append(131)
                .append("] = &&h_aconst_null,\n");
        sb.append("        [")
                .append(136)
                .append("] = &&h_dup2, [")
                .append(137)
                .append("] = &&h_pop2, [")
                .append(138)
                .append("] = &&h_ldc_string, [")
                .append(139)
                .append("] = &&h_pad,\n");
        sb.append("        [")
                .append(132)
                .append("] = &&h_if_acmpeq, [")
                .append(133)
                .append("] = &&h_if_acmpne, [")
                .append(134)
                .append("] = &&h_ifnull, [")
                .append(135)
                .append("] = &&h_ifnonnull,\n");
        sb.append("        [")
                .append(80)
                .append("] = &&h_getstatic, [")
                .append(81)
                .append("] = &&h_putstatic, [")
                .append(82)
                .append("] = &&h_getfield, [")
                .append(83)
                .append("] = &&h_putfield,\n");
        sb.append("        [").append(96).append("] = &&h_iaload, [").append(97).append("] = &&h_baload, [").append(98).append("] = &&h_aaload,\n");
        sb.append("        [").append(105).append("] = &&h_caload, [").append(106).append("] = &&h_saload, [").append(107).append("] = &&h_laload,\n");
        sb.append("        [").append(99).append("] = &&h_iastore, [").append(100).append("] = &&h_bastore, [").append(101).append("] = &&h_aastore,\n");
        sb.append("        [").append(108).append("] = &&h_castore, [").append(109).append("] = &&h_sastore, [").append(110).append("] = &&h_lastore,\n");
        sb.append("        [")
                .append(102)
                .append("] = &&h_arraylength, [")
                .append(103)
                .append("] = &&h_newarray, [")
                .append(104)
                .append("] = &&h_anewarray,\n");
        sb.append("        [")
                .append(112)
                .append("] = &&h_invokevirtual, [")
                .append(113)
                .append("] = &&h_invokestatic, [")
                .append(114)
                .append("] = &&h_invokespecial, [")
                .append(115)
                .append("] = &&h_invokeinterface,\n");
        sb.append("        [").append(120).append("] = &&h_new_obj, [").append(121).append("] = &&h_checkcast, [").append(122).append("] = &&h_instanceof_op");
        if (this.timingChecksEnabled) {
            sb.append(", [").append(173).append("] = &&h_timing_check");
        }

        sb.append("\n");
        sb.append("    };\n");
        if (this.contextDynamic) {
            sb.append("#define VFVM_DISPATCH() do { \\\n");
            sb.append("    ").append(textAlt).append("_seal_stack(&ctx); \\\n");
            sb.append("    if (ctx.bc_sealed) { ")
                    .append(textAlt)
                    .append("_bc_crypt(bc, ")
                    .append(emitContext.entriesQuaternary.size())
                    .append(", &ctx); ctx.bc_key ^= ctx.path_hash ^ ctx.api_key ^ ((uint64_t)ctx.pc << 32); } \\\n");
            if (this.shadowRegRotationEnabled) {
                sb.append("    ").append(textAlt).append("_rotate_regs(&ctx); \\\n");
            }

            sb.append("    uint8_t op = 0xFF; \\\n");
            sb.append("    if (ctx.pc < ")
                    .append(emitContext.entriesQuaternary.size())
                    .append("U) { op = ")
                    .append(textAlt)
                    .append("_decode_op(bc[ctx.pc++], ctx.vf, ctx.pc, ctx.cookie); } \\\n");
            sb.append(
                    "    else { ctx.path_hash ^= ((uint64_t)ctx.pc << 32) ^ ctx.bc_key ^ 0xBADC0DE0BADC0DEULL; ctx.reg_shadow ^= ctx.path_hash ^ ctx.stack_key; ctx.api_key ^= ctx.reg_shadow + ctx.pc; ctx.bc_key ^= ctx.api_key ^ ctx.path_hash; "
            );
            if (this.keyDerivationEnabled) {
                sb.append("ctx.handler_key ^= ctx.bc_key ^ ctx.stack_key; ");
            }

            if (this.deadSideEffectsEnabled) {
                sb.append("ctx.pollution_active = 1; ctx.pollution_seed ^= ((uint64_t)ctx.pc << 32) ^ ctx.cookie; ");
            }

            sb.append("ctx.pc = ").append(emitContext.entriesQuaternary.size()).append("U; } \\\n");
            if (this.pathHashEnabled) {
                sb.append("    ctx.path_hash = ").append(textAlt).append("_mix_path(ctx.path_hash, op, ctx.vf, ctx.pc); \\\n");
            } else {
                sb.append("    ctx.path_hash ^= ((uint64_t)op << ((ctx.pc & 7) * 8)) ^ ctx.reg_shadow; \\\n");
            }

            sb.append("    uint8_t _variant = ").append(textAlt).append("_select_variant(ctx.vf, ctx.pc, ctx.cookie, ctx.path_hash); \\\n");
            sb.append("    op = ").append(textAlt).append("_normalize_op(&ctx, op); \\\n");
            if (this.keyDerivationEnabled) {
                sb.append("    ctx.handler_key ^= ((uint64_t)_variant << 56) ^ ctx.path_hash ^ ctx.stack_key; \\\n");
            }

            sb.append("    ctx.handler_variant = _variant; \\\n");
            sb.append("    ctx.reg_shadow ^= ((uint64_t)ctx.handler_variant << ((op & 7) * 8)); \\\n");
            sb.append("    ").append(textAlt).append("_unseal_stack(&ctx); \\\n");
            if (this.antiDbiEnabled) {
                sb.append("    { uint64_t _ds = ").append(textAlt).append("_dbi_probe(&ctx); \\\n");
                sb.append("      if (_ds) { ctx.path_hash ^= _ds * 0x517CC1B727220A95ULL; ctx.reg_shadow ^= _ds; } } \\\n");
            }

            sb.append("    if (handlers[op] == 0) goto h_invalid; \\\n");
            sb.append("    goto *handlers[op]; \\\n");
            sb.append("} while (0)\n");
        } else {
            sb.append("#define VFVM_DISPATCH() do { uint8_t op = ")
                    .append(textAlt)
                    .append("_decode_op(bc[ctx.pc++], ctx.vf, ctx.pc, ctx.cookie); if (handlers[op] == 0) goto h_invalid; goto *handlers[op]; } while (0)\n");
        }

        sb.append("    VFVM_DISPATCH();\n\n");
        if (this.contextDynamic && this.contextualOperandsEnabled) {
            sb.append(this.antiIdaTemplates.emitStackCookieCheckGuard("ctx", 3 + emitContext.secureRandom.nextInt(4)));
        }

        if (this.homomorphicPredicatesEnabled && this.contextualOperandsEnabled) {
            sb.append("    if (").append(textAlt).append("_hpred_false(ctx.cookie, ctx.pc)) {\n");
            sb.append("        ctx.regs[0] = (int64_t)").append(textAlt).append("_hpred_identity(ctx.cookie);\n");
            sb.append("    }\n");
        }

        if (this.cfiDisruptionEnabled) {
            int count = 2 + emitContext.secureRandom.nextInt(3);

            for (int idx = 0; idx < count; idx++) {
                String text = "h_cfi_noise_" + idx;
                sb.append(text).append(":\n");
                sb.append("    ctx.cookie ^= 0x").append(Long.toHexString(emitContext.secureRandom.nextLong())).append("ULL;\n");
                sb.append("    VFVM_DISPATCH();\n");
            }
        }

        this.appendFormattedSection(sb, type, textAlt);
        sb.append("#undef VFVM_DISPATCH\n");
    }

    private void emitLongPeekCase(StringBuilder builder, int count, String text, String textAlt, String text2) {
        if (!this.contextDynamic) {
            this.emitSwitchCase(
                    builder,
                    count,
                    text,
                    text2,
                    "int64_t value = VFVM_PEEK(1);",
                    "int64_t result = " + textAlt + ";",
                    "ctx.vf = 0;",
                    "if (result == 0) ctx.vf |= 64;",
                    "if (result < 0) ctx.vf |= 128;",
                    "VFVM_POKE(1, result);"
            );
        } else {
            this.emitSwitchCase(
                    builder,
                    count,
                    text,
                    text2,
                    "int64_t value = VFVM_PEEK(1);",
                    "int64_t result;",
                    "switch (ctx.handler_variant & 3) {",
                    "  case 0: result = " + textAlt + "; break;",
                    "  case 1: result = ~value + 1; break;",
                    "  case 2: result = 0 - value; break;",
                    "  default: result = (value ^ -1LL) + 1; break;",
                    "}",
                    "ctx.vf = 0;",
                    "if (result == 0) ctx.vf |= 64;",
                    "if (result < 0) ctx.vf |= 128;",
                    "ctx.path_hash ^= (uint64_t)result ^ ((uint64_t)ctx.handler_variant << 32);",
                    "ctx.reg_shadow ^= ctx.path_hash;",
                    "VFVM_POKE(1, result);"
            );
        }
    }

    private void caseTimingCheck(StringBuilder builder, String text) {
        if (this.timingChecksEnabled) {
            this.emitSwitchCase(
                    builder,
                    173,
                    "timing_check",
                    text,
                    "uint64_t now = rdtsc_wrapper();",
                    "uint64_t delta = now - ctx.last_check;",
                    "if (delta > ctx.timing_baseline * 3 + 10000) {",
                    "    ctx.timing_violations++;",
                    "    ctx.vf ^= (uint32_t)(0xFFFFU ^ delta);",
                    this.deadSideEffectsEnabled ? "    ctx.pollution_active = 1;" : "    ctx.vf ^= 0xA5A5;",
                    this.deadSideEffectsEnabled ? "    ctx.pollution_seed ^= delta ^ ((uint64_t)ctx.timing_violations << 32);" : "    ctx.vf ^= (uint32_t)(delta ^ (delta >> 32));",
                    this.contextDynamic ? "    ctx.path_hash ^= delta ^ ctx.api_key;" : "    ctx.vf ^= (uint32_t)(delta >> 16);",
                    this.contextDynamic ? "    ctx.bc_key ^= ctx.path_hash ^ delta;" : "    ctx.vf ^= (uint32_t)(delta >> 7);",
                    "}",
                    "ctx.last_check = now;"
            );
        }
    }

    private void emitInstructionByte(VFlagsVmEmitter.EmitContext emitContext, int opcode) {
        emitContext.entriesTertiary.add(emitContext.entriesQuaternary.size());
        emitContext.entriesQuaternary.add((byte) opcode);
    }

    private String mbaCompareExpr(String text, String textAlt, int count) {
        switch (text) {
            case "if_icmpeq":
            case "if_acmpeq":
                return count == 1 ? "((a ^ b) == 0)" : (count == 2 ? "((a - b) == 0)" : "(a == b)");
            case "if_icmpne":
            case "if_acmpne":
                return count == 1 ? "((a ^ b) != 0)" : (count == 2 ? "((a - b) != 0)" : "(a != b)");
            case "if_icmplt":
                return count == 1 ? "((a - b) < 0)" : (count == 2 ? "(a < b)" : "(!(a >= b))");
            case "if_icmpge":
                return count == 1 ? "((a - b) >= 0)" : (count == 2 ? "(a >= b)" : "(!(a < b))");
            case "if_icmpgt":
                return count == 1 ? "((a - b) > 0)" : (count == 2 ? "(a > b)" : "(!(a <= b))");
            case "if_icmple":
                return count == 1 ? "((a - b) <= 0)" : (count == 2 ? "(a <= b)" : "(!(a > b))");
            default:
                return textAlt;
        }
    }

    private void caseIntConstPush(StringBuilder builder, Type type, String text, String textAlt) {
        this.computeProcessTargetItemHelper(builder, 1, "iconst", "VFVM_READ_I32()", text);
        this.emitSwitchCaseOrFallback(builder, 2, "iadd", this.bitwiseMaskEmitter.emitMbaXorPlusTwiceAnd("a", "b"), text);
        this.emitSwitchCaseOrFallback(builder, 3, "isub", this.bitwiseMaskEmitter.emitMbaBitAnd("a", "b"), text);
        this.emitSwitchCaseOrFallback(builder, 4, "imul", "a * b", text);
        this.emitSwitchCaseOrFallback(builder, 5, "idiv", "b == 0 ? 0 : a / b", text);
        this.emitSwitchCaseOrFallback(builder, 6, "irem", "b == 0 ? 0 : a % b", text);
        this.emitSwitchCaseOrFallback(builder, 7, "iand", "a & b", text);
        this.emitSwitchCaseOrFallback(builder, 8, "ior", "a | b", text);
        this.emitSwitchCaseOrFallback(builder, 9, "ixor", this.bitwiseMaskEmitter.emitMbaXorComplement("a", "b"), text);
        this.emitSwitchCaseOrFallback(builder, 10, "ishl", "a << (b & 31)", text);
        this.emitSwitchCaseOrFallback(builder, 11, "ishr", "a >> (b & 31)", text);
        this.emitSwitchCaseOrFallback(builder, 12, "iushr", "(int64_t)((uint64_t)a >> (b & 31))", text);
        this.emitLongPeekCase(builder, 13, "ineg", "-value", text);
        this.caseGotoTarget(builder, 16, "if_zf", "ctx.vf & 64", text);
        this.caseGotoTarget(builder, 17, "if_nzf", "!(ctx.vf & 64)", text);
        this.caseGotoTarget(builder, 18, "if_sf", "ctx.vf & 128", text);
        this.caseGotoTarget(builder, 19, "if_nsf", "!(ctx.vf & 128)", text);
        this.caseGotoTarget(builder, 20, "goto", "1", text);
        this.computeProcessTargetItemExtended(builder, 21, "if_icmpeq", "a == b", text);
        this.computeProcessTargetItemExtended(builder, 22, "if_icmpne", "a != b", text);
        this.computeProcessTargetItemExtended(builder, 23, "if_icmplt", "a < b", text);
        this.computeProcessTargetItemExtended(builder, 24, "if_icmpge", "a >= b", text);
        this.computeProcessTargetItemExtended(builder, 25, "if_icmpgt", "a > b", text);
        this.computeProcessTargetItemExtended(builder, 26, "if_icmple", "a <= b", text);
        this.computeProcessTargetItemAlt(builder, 32, "iload", text);
        this.computeProcessTargetItemHelper(builder, 33, "istore", text);
        this.computeProcessTargetItemAlt(builder, 34, "lload", text);
        this.computeProcessTargetItemHelper(builder, 35, "lstore", text);
        this.computeProcessTargetItemAlt(builder, 36, "aload", text);
        this.computeProcessTargetItemHelper(builder, 37, "astore", text);
        this.emitStackCompareBranch(builder, 38, "dup", text);
        this.emitStackCompareBranch(builder, 39, "dup_x1", text);
        this.emitStackCompareBranch(builder, 40, "pop", text);
        this.emitCaseLabel(builder, 48, "ireturn", type, "VFVM_POP()", text);
        this.emitCaseLabel(builder, 49, "lreturn", type, "VFVM_POP()", text);
        this.emitCaseLabel(builder, 50, "areturn", type, "VFVM_POP()", text);
        this.appendFormattedSection(builder, 51, "return", text);
        this.caseTimingCheck(builder, text);
        this.computeProcessTargetItemSecondary(builder, 64, "iinc", text);
        this.computeProcessTargetItemSecondary(builder, 65, "i2b", "(int8_t)(value & 0xFF)", text);
        this.computeProcessTargetItemSecondary(builder, 66, "i2c", "(uint16_t)(value & 0xFFFF)", text);
        this.computeProcessTargetItemSecondary(builder, 67, "i2s", "(int16_t)(value & 0xFFFF)", text);
        this.computeProcessTargetItemSecondary(builder, 68, "i2l", "(int64_t)(int32_t)value", text);
        this.computeProcessTargetItemSecondary(builder, 69, "l2i", "(int32_t)(value & 0xFFFFFFFF)", text);
        this.computeProcessTargetItemHelper(builder, 71, "lconst", "VFVM_READ_I64()", text);
        this.emitSwitchCaseOrFallback(builder, 72, "ladd", "a + b", text);
        this.emitSwitchCaseOrFallback(builder, 73, "lsub", "a - b", text);
        this.emitSwitchCaseOrFallback(builder, 74, "lmul", "a * b", text);
        this.emitSwitchCaseOrFallback(builder, 75, "lxor", "a ^ b", text);
        this.emitSwitchCaseOrFallback(builder, 76, "land", "a & b", text);
        this.emitSwitchCaseOrFallback(builder, 77, "lor", "a | b", text);
        this.emitSwitchCaseOrFallback(builder, 78, "lshl", "a << (b & 63)", text);
        this.emitSwitchCaseOrFallback(builder, 79, "lshr", "a >> (b & 63)", text);
        this.emitSwitchCaseOrFallback(builder, 128, "lushr", "(int64_t)((uint64_t)a >> (b & 63))", text);
        this.emitLongPeekCase(builder, 129, "lneg", "-value", text);
        this.computeProcessTargetItem(builder, 70, "lcmp", text);
        this.emitStackCompareBranch(builder, 130, "swap", text);
        this.emitStackCompareBranch(builder, 136, "dup2", text);
        this.emitStackCompareBranch(builder, 137, "pop2", text);
        this.computeProcessTargetItemHelper(builder, 131, "aconst_null", "0", text);
        this.computeProcessTargetItemExtended(builder, 132, "if_acmpeq", "a == b", text);
        this.computeProcessTargetItemExtended(builder, 133, "if_acmpne", "a != b", text);
        this.caseGotoTarget(builder, 134, "ifnull", "VFVM_POP() == 0", text);
        this.caseGotoTarget(builder, 135, "ifnonnull", "VFVM_POP() != 0", text);
        this.emitStringResolveCase(builder, 138, "ldc_string", textAlt, text);
        if (this.contextDynamic) {
            this.emitSwitchCase(
                    builder,
                    139,
                    "pad",
                    text,
                    "uint8_t width = VFVM_READ_U8();",
                    "for (uint8_t i = 0; i < width; i++) { uint8_t noise = VFVM_READ_U8(); ctx.path_hash ^= ((uint64_t)noise << ((i & 7) * 8)); }"
            );
        } else {
            this.emitSwitchCase(builder, 139, "pad", text, "uint8_t width = VFVM_READ_U8();", "for (uint8_t i = 0; i < width; i++) (void)VFVM_READ_U8();");
        }

        this.computeProcessTargetItemAlt(builder, 80, "getstatic", textAlt, true, text);
        this.computeProcessTargetItem(builder, 81, "putstatic", textAlt, true, text);
        this.computeProcessTargetItemAlt(builder, 82, "getfield", textAlt, false, text);
        this.computeProcessTargetItem(builder, 83, "putfield", textAlt, false, text);
        this.caseArrayLoadPop(builder, 96, "iaload", textAlt, "GetIntArrayRegion", text);
        this.caseArrayLoadPop(builder, 97, "baload", textAlt, "GetByteArrayRegion", text);
        this.caseArrayLoadPop(builder, 98, "aaload", textAlt, "GetObjectArrayElement", text);
        this.computeProcessTargetItem(builder, 99, "iastore", textAlt, "SetIntArrayRegion", text);
        this.computeProcessTargetItem(builder, 100, "bastore", textAlt, "SetByteArrayRegion", text);
        this.computeProcessTargetItem(builder, 101, "aastore", textAlt, "SetObjectArrayElement", text);
        this.caseArrayLoadPop(builder, 105, "caload", textAlt, "GetCharArrayRegion", text);
        this.caseArrayLoadPop(builder, 106, "saload", textAlt, "GetShortArrayRegion", text);
        this.caseArrayLoadPop(builder, 107, "laload", textAlt, "GetLongArrayRegion", text);
        this.computeProcessTargetItem(builder, 108, "castore", textAlt, "SetCharArrayRegion", text);
        this.computeProcessTargetItem(builder, 109, "sastore", textAlt, "SetShortArrayRegion", text);
        this.computeProcessTargetItem(builder, 110, "lastore", textAlt, "SetLongArrayRegion", text);
        if (this.contextDynamic) {
            this.emitSwitchCase(
                    builder,
                    102,
                    "arraylength",
                    text,
                    "jarray arr = (jarray)(intptr_t)VFVM_PEEK(1);",
                    "jint len = 0;",
                    "if (arr != NULL && aide_vm_shadow_length(env, aide_shadow_arrays, 16, arr, &len) != VM_STATE_OK) len = 0;",
                    "ctx.path_hash ^= ((uint64_t)len << 16) ^ ctx.stack_key;",
                    "ctx.reg_shadow ^= (uint64_t)len;",
                    "VFVM_POKE(1, len);"
            );
        } else {
            this.emitSwitchCase(
                    builder,
                    102,
                    "arraylength",
                    text,
                    "jarray arr = (jarray)(intptr_t)VFVM_PEEK(1);",
                    "jint len = 0;",
                    "if (arr != NULL && aide_vm_shadow_length(env, aide_shadow_arrays, 16, arr, &len) != VM_STATE_OK) len = 0;",
                    "VFVM_POKE(1, len);"
            );
        }

        this.caseNewArray(builder, 103, "newarray", textAlt, text);
        this.caseNewArray(builder, 104, "anewarray", textAlt, text);
        this.computeProcessTargetItem(builder, 120, "new_obj", textAlt, text);
        if (this.contextDynamic) {
            this.emitSwitchCase(builder, 121, "checkcast", text, "uint16_t midx = VFVM_READ_U16();", "ctx.path_hash ^= ((uint64_t)midx << 24) ^ ctx.stack_key;", "(void)midx;");
        } else {
            this.emitSwitchCase(builder, 121, "checkcast", text, "uint16_t midx = VFVM_READ_U16();", "(void)midx;");
        }

        this.computeProcessTargetItemAlt(builder, 122, "instanceof_op", textAlt, text);
        this.indexEntriesByKey(builder, 112, "invokevirtual", textAlt, 0, text);
        this.indexEntriesByKey(builder, 113, "invokestatic", textAlt, 1, text);
        this.indexEntriesByKey(builder, 114, "invokespecial", textAlt, 2, text);
        this.indexEntriesByKey(builder, 115, "invokeinterface", textAlt, 3, text);
    }

    private void caseNewArray(StringBuilder builder, int count, String text, String textAlt, String text2) {
        if (count == 103) {
            ArrayList<String> items = new ArrayList<>();
            items.add("uint8_t atype = VFVM_READ_U8();");
            items.add("jint len = (jint)VFVM_POP();");
            items.add("jarray arr = NULL;");
            items.add("switch (atype) {");
            items.add("  case 4: arr = (jarray)(*env)->NewBooleanArray(env, len); break;");
            items.add("  case 5: arr = (jarray)(*env)->NewCharArray(env, len); break;");
            items.add("  case 6: arr = (jarray)(*env)->NewFloatArray(env, len); break;");
            items.add("  case 7: arr = (jarray)(*env)->NewDoubleArray(env, len); break;");
            items.add("  case 8: arr = (jarray)(*env)->NewByteArray(env, len); break;");
            items.add("  case 9: arr = (jarray)(*env)->NewShortArray(env, len); break;");
            items.add("  case 10: arr = (jarray)(*env)->NewIntArray(env, len); break;");
            items.add("  case 11: arr = (jarray)(*env)->NewLongArray(env, len); break;");
            items.add("}");
            items.add(textAlt + "_jni_signal(env, &ctx, atype, 0xA77E4ULL);");
            if (this.contextDynamic) {
                items.add(textAlt + "_api_proxy_mix(&ctx, atype, (uint64_t)(intptr_t)arr, ((uint64_t)len << 32) ^ 0xA22A7CULL);");
                items.add("ctx.path_hash ^= ((uint64_t)atype << 40) ^ ((uint64_t)len << 8) ^ (uint64_t)(intptr_t)arr;");
                items.add("ctx.stack_key ^= ctx.path_hash ^ ctx.reg_shadow;");
            }

            items.add("VFVM_PUSH((int64_t)(intptr_t)arr);");
            this.emitSwitchCase(builder, count, text, text2, items.toArray(new String[0]));
        } else {
            ArrayList<String> list = new ArrayList<>();
            list.add("uint16_t midx = VFVM_READ_U16();");
            list.add("jint len = (jint)VFVM_POP();");
            list.add("jclass cls = " + textAlt + "_resolve_class(env, midx);");
            if (this.contextDynamic) {
                list.add(textAlt + "_api_proxy_mix(&ctx, midx, (uint64_t)(intptr_t)cls, 0xA4ECA11AULL);");
            }

            list.add("jobjectArray arr = NULL;");
            list.add("if (cls != NULL) { arr = (*env)->NewObjectArray(env, len, cls, NULL); }");
            list.add(textAlt + "_jni_signal(env, &ctx, midx, 0xA44A7ULL);");
            if (this.contextDynamic) {
                list.add(textAlt + "_api_proxy_mix(&ctx, midx, (uint64_t)(intptr_t)arr, 0xA44A7ULL);");
                list.add("ctx.path_hash ^= ((uint64_t)midx << 32) ^ ((uint64_t)len << 8) ^ (uint64_t)(intptr_t)arr;");
                list.add("ctx.reg_shadow ^= ctx.path_hash ^ ((uint64_t)ctx.handler_variant << 28);");
            }

            list.add("VFVM_PUSH((int64_t)(intptr_t)arr);");
            this.emitSwitchCase(builder, count, text, text2, list.toArray(new String[0]));
        }
    }

    private void caseGotoTarget(StringBuilder builder, int count, String text, String textAlt, String text2) {
        if (!this.contextDynamic) {
            this.emitSwitchCase(builder, count, text, text2, "uint16_t target = VFVM_READ_U16();", "if (" + textAlt + ") ctx.pc = target;");
        } else {
            this.emitSwitchCase(
                    builder,
                    count,
                    text,
                    text2,
                    "uint16_t target = VFVM_READ_U16();",
                    "uint8_t take = (" + textAlt + ") ? 1 : 0;",
                    "uint64_t branch_mix = ((uint64_t)target << 17) ^ ((uint64_t)take << 9) ^ ctx.path_hash ^ ctx.stack_key;",
                    "ctx.path_hash ^= branch_mix + ((uint64_t)ctx.handler_variant << 41);",
                    "ctx.reg_shadow ^= (branch_mix << ((ctx.handler_variant & 7) * 8)) ^ (branch_mix >> 23);",
                    "ctx.stack_key ^= (take ? ((uint64_t)target << 1) : ctx.pc) ^ ctx.reg_shadow;",
                    "if (take) ctx.pc = target;"
            );
        }
    }

    private void appendFormattedSection(StringBuilder builder, int count, String text, String textAlt) {
        boolean flag = textAlt.contains("break");
        if (flag) {
            builder.append("        case ").append(count).append(":\n");
        } else {
            builder.append("h_").append(text).append(":\n");
        }

        String textNext = flag ? "            " : "    ";
        if (this.contextDynamic) {
            builder.append(textNext).append("if (ctx.stack_sealed) ctx.stack_sealed = 0;\n");
            builder.append(textNext).append("ctx.path_hash ^= ctx.stack_key ^ ctx.reg_shadow ^ ((uint64_t)ctx.handler_variant << 48) ^ 0xE11D0EULL;\n");
            builder.append(textNext).append("ctx.api_key ^= ctx.path_hash + 0xC2B2AE3D27D4EB4FULL;\n");
            builder.append(textNext).append("ctx.bc_key ^= ctx.api_key ^ ctx.stack_key;\n");
            if (this.keyDerivationEnabled) {
                builder.append(textNext).append("ctx.handler_key ^= ctx.bc_key ^ ctx.path_hash;\n");
            }
        }

        builder.append(textNext).append("VFVM_AFTER_HANDLER();\n");
        builder.append(textNext).append("aide_vm_shadow_sync_preserve_exception(env, aide_shadow_arrays, 16);\n");
        if (this.antiForensicsEnabled) {
            this.emitWipePrologue(builder, textNext);
        }

        builder.append(textNext).append("return;\n");
    }

    private void computeProcessTargetItemAlt(StringBuilder builder, int count, String text, String textAlt, String text2) {
        ArrayList<String> items = new ArrayList<>();
        items.add("uint16_t midx = VFVM_READ_U16();");
        items.add("jobject obj = (jobject)(intptr_t)VFVM_PEEK(1);");
        items.add("jclass cls = " + textAlt + "_resolve_class(env, midx);");
        if (this.contextDynamic) {
            items.add(textAlt + "_api_proxy_mix(&ctx, midx, (uint64_t)(intptr_t)cls, 0x1A57C0DEULL);");
        }

        items.add("jboolean r = 0;");
        items.add("if (cls != NULL && obj != NULL) { r = (*env)->IsInstanceOf(env, obj, cls); }");
        items.add(textAlt + "_jni_signal(env, &ctx, midx, 0x1A57ULL);");
        if (this.contextDynamic) {
            items.add(textAlt + "_api_proxy_mix(&ctx, midx, (uint64_t)r ^ (uint64_t)(intptr_t)obj, 0x1A57ULL);");
            items.add("ctx.path_hash ^= ((uint64_t)midx << 24) ^ ((uint64_t)r << 8) ^ (uint64_t)(intptr_t)obj;");
        }

        items.add("VFVM_POKE(1, r);");
        this.emitSwitchCase(builder, count, text, text2, items.toArray(new String[0]));
    }

    private void emitSwitchCaseOrFallback(StringBuilder builder, int count, String text, String textAlt, String text2) {
        if (!this.contextDynamic) {
            this.emitSwitchCase(
                    builder,
                    count,
                    text,
                    text2,
                    "int64_t a = VFVM_PEEK(2);",
                    "int64_t b = VFVM_PEEK(1);",
                    "int64_t result = " + textAlt + ";",
                    "ctx.vf = 0;",
                    "if (result == 0) ctx.vf |= 64;",
                    "if (result < 0) ctx.vf |= 128;",
                    "VFVM_POKE(2, result);",
                    "(void)VFVM_POP();"
            );
        } else {
            this.emitSwitchCase(
                    builder,
                    count,
                    text,
                    text2,
                    "int64_t a = VFVM_PEEK(2);",
                    "int64_t b = VFVM_PEEK(1);",
                    "int64_t result;",
                    "switch (ctx.handler_variant & 3) {",
                    "  case 0: result = " + textAlt + "; break;",
                    "  case 1: result = " + this.mbaArithExpr(text, textAlt, 1) + "; break;",
                    "  case 2: result = " + this.mbaArithExpr(text, textAlt, 2) + "; break;",
                    "  default: result = " + this.mbaArithExpr(text, textAlt, 3) + "; break;",
                    "}",
                    "ctx.vf = 0;",
                    "if (result == 0) ctx.vf |= 64;",
                    "if (result < 0) ctx.vf |= 128;",
                    "ctx.reg_shadow ^= ((uint64_t)result << ((ctx.handler_variant & 7) * 8)) ^ ctx.path_hash;",
                    "VFVM_POKE(2, result);",
                    "(void)VFVM_POP();"
            );
        }
    }

    private void caseRegisterDispatch(StringBuilder sb, VFlagsVmEmitter.EmitContext emitContext, String text, Type type) {
        sb.append("    while (1) {\n");
        if (this.contextDynamic) {
            if (this.contextualOperandsEnabled) {
                sb.append(this.antiIdaTemplates.emitStackCookieCheckGuard("ctx", 2 + emitContext.secureRandom.nextInt(3)));
            }

            sb.append(this.antiIdaTemplates.emitRegShadowPathHashUpdate("ctx"));
        }

        if (this.homomorphicPredicatesEnabled && this.contextualOperandsEnabled) {
            sb.append("        if (").append(text).append("_hpred_false(ctx.cookie, (uint64_t)ctx.pc)) {\n");
            sb.append("            ctx.regs[0] = (int64_t)").append(text).append("_hpred_identity(ctx.cookie);\n");
            sb.append("        }\n");
        }

        sb.append("        uint8_t op = 0xFF;\n");
        if (this.contextDynamic) {
            sb.append("        if (ctx.bc_sealed) { ")
                    .append(text)
                    .append("_bc_crypt(bc, ")
                    .append(emitContext.entriesQuaternary.size())
                    .append(", &ctx); ctx.bc_key ^= ctx.path_hash ^ ctx.api_key ^ ((uint64_t)ctx.pc << 32); }\n");
            sb.append("        if (ctx.pc < ").append(emitContext.entriesQuaternary.size()).append("U) {\n");
            sb.append("            op = ").append(text).append("_decode_op(bc[ctx.pc++], ctx.vf, ctx.pc, ctx.cookie);\n");
            sb.append("        } else {\n");
            sb.append("            ctx.path_hash ^= ((uint64_t)ctx.pc << 32) ^ ctx.bc_key ^ 0xBADC0DE0BADC0DEULL;\n");
            sb.append("            ctx.reg_shadow ^= ctx.path_hash ^ ctx.stack_key;\n");
            sb.append("            ctx.api_key ^= ctx.reg_shadow + ctx.pc;\n");
            sb.append("            ctx.bc_key ^= ctx.api_key ^ ctx.path_hash;\n");
            if (this.keyDerivationEnabled) {
                sb.append("            ctx.handler_key ^= ctx.bc_key ^ ctx.stack_key;\n");
            }

            if (this.deadSideEffectsEnabled) {
                sb.append("            ctx.pollution_active = 1;\n");
                sb.append("            ctx.pollution_seed ^= ((uint64_t)ctx.pc << 32) ^ ctx.cookie;\n");
            }

            sb.append("            ctx.pc = ").append(emitContext.entriesQuaternary.size()).append("U;\n");
            sb.append("        }\n");
        } else {
            sb.append("        if (ctx.pc < ").append(emitContext.entriesQuaternary.size()).append("U) {\n");
            sb.append("            op = ").append(text).append("_decode_op(bc[ctx.pc++], ctx.vf, ctx.pc, ctx.cookie);\n");
            sb.append("        } else {\n");
            if (this.deadSideEffectsEnabled) {
                sb.append("            ctx.pollution_active = 1;\n");
                sb.append("            ctx.pollution_seed ^= ((uint64_t)ctx.pc << 32) ^ ctx.cookie;\n");
            }

            sb.append("        }\n");
        }

        if (this.contextDynamic) {
            if (this.pathHashEnabled) {
                sb.append("        ctx.path_hash = ").append(text).append("_mix_path(ctx.path_hash, op, ctx.vf, ctx.pc);\n");
                sb.append("        uint8_t _variant = ").append(text).append("_select_variant(ctx.vf, ctx.pc, ctx.cookie, ctx.path_hash);\n");
            } else {
                sb.append("        ctx.path_hash ^= ((uint64_t)op << ((ctx.pc & 7) * 8)) ^ ctx.reg_shadow;\n");
                sb.append("        uint8_t _variant = ").append(text).append("_select_variant(ctx.vf, ctx.pc, ctx.cookie, ctx.reg_shadow);\n");
            }

            sb.append("        op = ").append(text).append("_normalize_op(&ctx, op);\n");
            if (this.keyDerivationEnabled) {
                sb.append("        ctx.handler_key ^= ((uint64_t)_variant << 56) ^ ctx.path_hash ^ ctx.stack_key;\n");
            }

            sb.append("        ctx.handler_variant = _variant;\n");
            sb.append("        ctx.reg_shadow ^= ((uint64_t)ctx.handler_variant << ((op & 7) * 8));\n");
            sb.append("        ").append(text).append("_unseal_stack(&ctx);\n");
        }

        if (this.antiDbiEnabled) {
            sb.append("        { uint64_t _dbi_s = ").append(text).append("_dbi_probe(&ctx);\n");
            sb.append("          if (_dbi_s) {\n");
            if (this.contextDynamic) {
                sb.append("            ctx.path_hash ^= _dbi_s * 0x517CC1B727220A95ULL;\n");
                sb.append("            ctx.reg_shadow ^= _dbi_s;\n");
            }

            if (this.deadSideEffectsEnabled) {
                sb.append("            if (_dbi_s & 2) { ctx.pollution_active = 1; ctx.pollution_seed ^= _dbi_s; }\n");
            }

            sb.append("          }\n");
            sb.append("        }\n");
        }

        if (this.hotPatchDetectEnabled) {
            sb.append("        if ((ctx.pc & 0xFF) == 0) {\n");
            sb.append("            uint64_t _hp_diff = ")
                    .append(text)
                    .append("_check_sentinel(&ctx, ")
                    .append(text)
                    .append("_bc, ")
                    .append(emitContext.entriesQuaternary.size())
                    .append(");\n");
            sb.append("            if (_hp_diff) {\n");
            if (this.contextDynamic) {
                sb.append("                ").append(text).append("_api_proxy_mix(&ctx, (uint16_t)(ctx.pc ^ _hp_diff), _hp_diff, 0xA17C0DEULL);\n");
                sb.append("                ctx.path_hash ^= _hp_diff ^ ctx.api_key;\n");
                sb.append("                ctx.reg_shadow ^= (_hp_diff >> 16) ^ ctx.bc_key;\n");
                sb.append("                ctx.stack_key ^= ctx.path_hash + (_hp_diff << 1);\n");
                sb.append("                ctx.bc_key ^= _hp_diff ^ ctx.stack_key;\n");
                if (this.keyDerivationEnabled) {
                    sb.append("                ctx.handler_key ^= ctx.bc_key ^ _hp_diff;\n");
                }
            }

            if (this.deadSideEffectsEnabled) {
                sb.append("                ctx.pollution_active = 1;\n");
                sb.append("                ctx.pollution_seed ^= _hp_diff;\n");
            }

            sb.append("            }\n");
            sb.append("        }\n");
        }

        sb.append("        switch (op) {\n");
        this.caseIntConstPush(sb, type, "            break;\n", text);
        this.emitSwitchDefaultBlock(sb, type, "        ");
        sb.append("        }\n");
        if (this.contextDynamic) {
            if (this.shadowRegRotationEnabled) {
                sb.append("        ").append(text).append("_rotate_regs(&ctx);\n");
            }

            sb.append("        ").append(text).append("_seal_stack(&ctx);\n");
            sb.append("        if (!ctx.bc_sealed) ").append(text).append("_bc_crypt(bc, ").append(emitContext.entriesQuaternary.size()).append(", &ctx);\n");
        }

        sb.append("    }\n");
    }

    private void resetSentinelOnPayload(byte[] data, long value) {
        new VmObfuscationPrimitives.SentinelGuardEmitter(value).resetSentinelField(data);
    }

    private byte mixByteWithKey(byte b, int count, long value) {
        int countAlt = b & 255;
        byte byteCount = 0;
        countAlt ^= (byteCount & 255 ^ byteCount >> 8) & 0xFF;
        countAlt ^= (int) ((value >> (count & 7) * 8) + count * 155L + 167L & 255L);
        int countNext = (int) (value >> (count & 7) * 8 & 7L);
        if (countNext != 0) {
            countAlt = (countAlt << countNext | countAlt >>> 8 - countNext) & 0xFF;
        }

        return (byte) countAlt;
    }

    private void emitCaseLabel(StringBuilder builder, int count, String textAlt, Type type, String text2, String text3) {
        boolean flag = text3.contains("break");
        if (flag) {
            builder.append("        case ").append(count).append(":\n");
        } else {
            builder.append("h_").append(textAlt).append(":\n");
        }

        String textNext = flag ? "            " : "    ";
        String text = "_vfvm_ret";
        builder.append(textNext).append("{\n");
        builder.append(textNext).append("    int64_t _vfvm_ret = (int64_t)(").append(text2).append(");\n");
        if (this.contextDynamic) {
            builder.append(textNext).append("    if (ctx.stack_sealed) ctx.stack_sealed = 0;\n");
            builder.append(textNext).append("    ctx.path_hash ^= ctx.stack_key ^ ctx.reg_shadow ^ ((uint64_t)ctx.handler_variant << 48) ^ (uint64_t)_vfvm_ret;\n");
            builder.append(textNext).append("    ctx.api_key ^= ctx.path_hash + ((uint64_t)_vfvm_ret << 1);\n");
            builder.append(textNext).append("    ctx.bc_key ^= ctx.api_key ^ ctx.stack_key ^ (uint64_t)_vfvm_ret;\n");
            if (this.keyDerivationEnabled) {
                builder.append(textNext).append("    ctx.handler_key ^= ctx.bc_key ^ ctx.path_hash;\n");
            }
        }

        builder.append(textNext).append("    VFVM_AFTER_HANDLER();\n");
        builder.append(textNext).append("    aide_vm_shadow_sync_preserve_exception(env, aide_shadow_arrays, 16);\n");
        if (this.antiForensicsEnabled) {
            this.emitWipePrologue(builder, textNext + "    ");
        }

        if (this.deadSideEffectsEnabled) {
            builder.append(textNext).append("    if (ctx.pollution_active) return ").append(this.emitUnboxJniValueCast(type, "(_vfvm_ret ^ ctx.pollution_seed)")).append(";\n");
        }

        builder.append(textNext).append("    return ").append(this.emitUnboxJniValueCast(type, text)).append(";\n");
        builder.append(textNext).append("}\n");
    }

    private void emitShadowSyncTail(StringBuilder builder, Type type, String text, String textAlt) {
        builder.append(text).append("aide_vm_shadow_sync_preserve_exception(env, aide_shadow_arrays, 16);\n");
        if (type.getSort() == 0) {
            builder.append(text).append("return;\n");
        } else {
            builder.append(text).append("return ").append(this.emitUnboxJniValueCast(type, textAlt)).append(";\n");
        }
    }

    private String cTypeOfSort(Type type) {
        switch (type.getSort()) {
            case 0:
                return "void";
            case 1:
            case 2:
            case 3:
            case 4:
            case 5:
                return "int32_t";
            case 6:
                return "float";
            case 7:
                return "int64_t";
            case 8:
                return "double";
            case 9:
            case 10:
                return "jobject";
            default:
                return "void*";
        }
    }

    private void indexEntriesByKey(StringBuilder builder, int count, String text, String textAlt, int countAlt, String text2) {
        boolean flag = countAlt == 1;
        boolean flagAlt = countAlt == 2;
        ArrayList<String> items = new ArrayList<>();
        items.add("uint16_t midx = VFVM_READ_U16();");
        items.add("uint8_t argc = VFVM_READ_U8();");
        items.add("uint8_t has_ret = VFVM_READ_U8();");
        items.add("jvalue args[argc > 0 ? argc : 1];");
        items.add("char desc[256];");
        items.add("uint8_t desc_ok = " + textAlt + "_decode_method_desc(env, midx, desc, sizeof(desc));");
        items.add("char ret_tag = desc_ok ? " + textAlt + "_pack_jni_args(desc, args, argc, ctx.stack, &ctx.sp) : 0;");
        items.add("if (desc_ok) aide_wipe(desc, sizeof(desc));");
        items.add("if (!ret_tag) desc_ok = 0;");
        if (!flag) {
            items.add("jobject obj = (jobject)(intptr_t)VFVM_POP();");
        }

        items.add("jclass cls = " + textAlt + "_resolve_class(env, midx);");
        if (this.contextDynamic) {
            items.add(textAlt + "_api_proxy_mix(&ctx, midx, (uint64_t)(intptr_t)cls, 0xC1A55EEDULL ^ " + countAlt + "ULL);");
        }

        items.add("uint8_t call_ok = (desc_ok && cls != NULL" + (flag ? "" : " && obj != NULL") + ");");
        items.add("jmethodID mid = NULL;");
        items.add("if (call_ok) mid = " + textAlt + "_resolve_method(env, midx, " + (flag ? "1" : "0") + ");");
        items.add("if (" + textAlt + "_jni_signal(env, &ctx, midx, 0xA11CA11ULL ^ " + countAlt + "ULL)) call_ok = 0;");
        if (this.contextDynamic) {
            items.add(textAlt + "_api_proxy_mix(&ctx, midx, (uint64_t)(intptr_t)mid, 0xA11CA11ULL ^ " + countAlt + "ULL);");
        }

        items.add("if (mid == NULL) call_ok = 0;");
        if (this.contextDynamic) {
            items.add("ctx.path_hash ^= ((uint64_t)midx << 32) ^ ((uint64_t)argc << 16) ^ ((uint64_t)has_ret << 8) ^ " + countAlt + "ULL;");
            if (this.keyDerivationEnabled) {
                items.add("ctx.handler_key ^= ctx.path_hash ^ ctx.stack_key;");
            } else {
                items.add("ctx.reg_shadow ^= ctx.path_hash ^ ctx.stack_key;");
            }
        }

        items.add("aide_vm_shadow_sync_preserve_exception(env, aide_shadow_arrays, 16);");
        items.add("if ((*env)->ExceptionCheck(env)) call_ok = 0;");
        items.add("if (has_ret && ret_tag != 'V') {");
        items.add("  int64_t r = 0;");
        items.add("  if (call_ok) switch (ret_tag) {");
        if (flag) {
            items.add("    case 'Z': r = (*env)->CallStaticBooleanMethodA(env, cls, mid, args); break;");
            items.add("    case 'B': r = (*env)->CallStaticByteMethodA(env, cls, mid, args); break;");
            items.add("    case 'C': r = (*env)->CallStaticCharMethodA(env, cls, mid, args); break;");
            items.add("    case 'S': r = (*env)->CallStaticShortMethodA(env, cls, mid, args); break;");
            items.add("    case 'I': r = (*env)->CallStaticIntMethodA(env, cls, mid, args); break;");
            items.add("    case 'J': r = (*env)->CallStaticLongMethodA(env, cls, mid, args); break;");
            items.add("    case 'F': { union { jfloat f; uint32_t u; } cv; cv.f = (*env)->CallStaticFloatMethodA(env, cls, mid, args); r = (int64_t)cv.u; break; }");
            items.add(
                    "    case 'D': { union { jdouble d; uint64_t u; } cv; cv.d = (*env)->CallStaticDoubleMethodA(env, cls, mid, args); r = (int64_t)cv.u; break; }"
            );
            items.add("    case 'L': case '[': r = (int64_t)(intptr_t)(*env)->CallStaticObjectMethodA(env, cls, mid, args); break;");
        } else if (flagAlt) {
            items.add("    case 'Z': r = (*env)->CallNonvirtualBooleanMethodA(env, obj, cls, mid, args); break;");
            items.add("    case 'B': r = (*env)->CallNonvirtualByteMethodA(env, obj, cls, mid, args); break;");
            items.add("    case 'C': r = (*env)->CallNonvirtualCharMethodA(env, obj, cls, mid, args); break;");
            items.add("    case 'S': r = (*env)->CallNonvirtualShortMethodA(env, obj, cls, mid, args); break;");
            items.add("    case 'I': r = (*env)->CallNonvirtualIntMethodA(env, obj, cls, mid, args); break;");
            items.add("    case 'J': r = (*env)->CallNonvirtualLongMethodA(env, obj, cls, mid, args); break;");
            items.add(
                    "    case 'F': { union { jfloat f; uint32_t u; } cv; cv.f = (*env)->CallNonvirtualFloatMethodA(env, obj, cls, mid, args); r = (int64_t)cv.u; break; }"
            );
            items.add(
                    "    case 'D': { union { jdouble d; uint64_t u; } cv; cv.d = (*env)->CallNonvirtualDoubleMethodA(env, obj, cls, mid, args); r = (int64_t)cv.u; break; }"
            );
            items.add("    case 'L': case '[': r = (int64_t)(intptr_t)(*env)->CallNonvirtualObjectMethodA(env, obj, cls, mid, args); break;");
        } else {
            items.add("    case 'Z': r = (*env)->CallBooleanMethodA(env, obj, mid, args); break;");
            items.add("    case 'B': r = (*env)->CallByteMethodA(env, obj, mid, args); break;");
            items.add("    case 'C': r = (*env)->CallCharMethodA(env, obj, mid, args); break;");
            items.add("    case 'S': r = (*env)->CallShortMethodA(env, obj, mid, args); break;");
            items.add("    case 'I': r = (*env)->CallIntMethodA(env, obj, mid, args); break;");
            items.add("    case 'J': r = (*env)->CallLongMethodA(env, obj, mid, args); break;");
            items.add("    case 'F': { union { jfloat f; uint32_t u; } cv; cv.f = (*env)->CallFloatMethodA(env, obj, mid, args); r = (int64_t)cv.u; break; }");
            items.add("    case 'D': { union { jdouble d; uint64_t u; } cv; cv.d = (*env)->CallDoubleMethodA(env, obj, mid, args); r = (int64_t)cv.u; break; }");
            items.add("    case 'L': case '[': r = (int64_t)(intptr_t)(*env)->CallObjectMethodA(env, obj, mid, args); break;");
        }

        items.add("    default: call_ok = 0; break;");
        items.add("  }");
        items.add("  if (" + textAlt + "_jni_signal(env, &ctx, midx, 0x9EADBEEFULL)) call_ok = 0;");
        if (this.contextDynamic) {
            items.add("  " + textAlt + "_api_proxy_mix(&ctx, midx, (uint64_t)r ^ (uint64_t)call_ok, 0x9EADBEEFULL);");
            items.add("  ctx.reg_shadow ^= (uint64_t)r ^ ctx.path_hash ^ (uint64_t)call_ok;");
        }

        items.add("  VFVM_PUSH(r);");
        items.add("} else {");
        items.add("  if (call_ok) {");
        if (flag) {
            items.add("    (*env)->CallStaticVoidMethodA(env, cls, mid, args);");
        } else if (flagAlt) {
            items.add("    (*env)->CallNonvirtualVoidMethodA(env, obj, cls, mid, args);");
        } else {
            items.add("    (*env)->CallVoidMethodA(env, obj, mid, args);");
        }

        items.add("  }");
        items.add("  if (" + textAlt + "_jni_signal(env, &ctx, midx, 0x501DCA11ULL)) call_ok = 0;");
        if (this.contextDynamic) {
            items.add("  " + textAlt + "_api_proxy_mix(&ctx, midx, ctx.reg_shadow ^ (uint64_t)call_ok, 0x501DCA11ULL);");
            items.add("  ctx.reg_shadow ^= ctx.path_hash ^ 0xA5A5A5A55A5A5A5AULL ^ (uint64_t)call_ok;");
        }

        items.add("}");
        this.emitSwitchCase(builder, count, text, text2, items.toArray(new String[0]));
    }

    private void emitWipePrologue(StringBuilder builder, String text) {
        builder.append(text).append("{ volatile uint64_t *_wp = (volatile uint64_t *)ctx.stack; for (int _wi = 0; _wi < ctx.sp + 2; _wi++) _wp[_wi] = 0; }\n");
        if (this.contextDynamic) {
            builder.append(text)
                    .append("{ volatile unsigned char *_bp = (volatile unsigned char *)bc; for (uint32_t _bi = 0; _bi < ")
                    .append("sizeof(bc)")
                    .append("; _bi++) _bp[_bi] = (unsigned char)(ctx.bc_key >> ((_bi & 7) * 8)); }\n");
        }
    }

    private void computeProcessTargetItem(StringBuilder builder, int count, String text, String textAlt) {
        if (!this.contextDynamic) {
            this.emitSwitchCase(
                    builder,
                    count,
                    text,
                    textAlt,
                    "int64_t b = VFVM_POP();",
                    "int64_t a = VFVM_POP();",
                    "int64_t result = (a > b) ? 1 : ((a < b) ? -1 : 0);",
                    "ctx.vf = 0;",
                    "if (result == 0) ctx.vf |= 64;",
                    "if (result < 0) ctx.vf |= 128;",
                    "VFVM_PUSH(result);"
            );
        } else {
            this.emitSwitchCase(
                    builder,
                    count,
                    text,
                    textAlt,
                    "int64_t b = VFVM_POP();",
                    "int64_t a = VFVM_POP();",
                    "int64_t diff = a - b;",
                    "int64_t result;",
                    "switch (ctx.handler_variant & 3) {",
                    "  case 0: result = (a > b) ? 1 : ((a < b) ? -1 : 0); break;",
                    "  case 1: result = (diff > 0) ? 1 : ((diff < 0) ? -1 : 0); break;",
                    "  case 2: result = (a == b) ? 0 : ((a > b) ? 1 : -1); break;",
                    "  default: result = (b < a) - (a < b); break;",
                    "}",
                    "ctx.vf = 0;",
                    "if (result == 0) ctx.vf |= 64;",
                    "if (result < 0) ctx.vf |= 128;",
                    "ctx.path_hash ^= (uint64_t)diff ^ ((uint64_t)result << 32);",
                    "VFVM_PUSH(result);"
            );
        }
    }

    private void computeProcessTargetItemAlt(StringBuilder builder, int count, String text, String textAlt, boolean flag, String text2) {
        ArrayList<String> items = new ArrayList<>();
        items.add("uint16_t midx = VFVM_READ_U16();");
        items.add("uint8_t ftype = VFVM_READ_U8();");
        if (!flag) {
            items.add("jobject obj = (jobject)(intptr_t)VFVM_POP();");
        }

        items.add("jclass cls = " + textAlt + "_resolve_class(env, midx);");
        items.add(textAlt + "_jni_signal(env, &ctx, midx, 0xF1E1DCA5ULL);");
        if (this.contextDynamic) {
            items.add(textAlt + "_api_proxy_mix(&ctx, midx, (uint64_t)(intptr_t)cls, 0xF1E1DCA5ULL);");
        }

        items.add("uint8_t field_ok = (cls != NULL" + (flag ? "" : " && obj != NULL") + ");");
        items.add("jfieldID fid = NULL;");
        items.add("if (field_ok) fid = " + textAlt + "_resolve_field(env, midx, " + (flag ? "1" : "0") + ");");
        items.add("if (" + textAlt + "_jni_signal(env, &ctx, midx, 0xF1E1D1DULL)) field_ok = 0;");
        if (this.contextDynamic) {
            items.add(textAlt + "_api_proxy_mix(&ctx, midx, (uint64_t)(intptr_t)fid, 0xF1E1D1DULL);");
        }

        items.add("if (fid == NULL) field_ok = 0;");
        items.add("int64_t out = 0;");
        items.add("if (field_ok) switch (ftype) {");
        items.add("  case 'I': out = " + (flag ? "(*env)->GetStaticIntField(env, cls, fid)" : "(*env)->GetIntField(env, obj, fid)") + "; break;");
        items.add("  case 'J': out = " + (flag ? "(*env)->GetStaticLongField(env, cls, fid)" : "(*env)->GetLongField(env, obj, fid)") + "; break;");
        items.add("  case 'B': out = " + (flag ? "(*env)->GetStaticByteField(env, cls, fid)" : "(*env)->GetByteField(env, obj, fid)") + "; break;");
        items.add("  case 'Z': out = " + (flag ? "(*env)->GetStaticBooleanField(env, cls, fid)" : "(*env)->GetBooleanField(env, obj, fid)") + "; break;");
        items.add("  case 'S': out = " + (flag ? "(*env)->GetStaticShortField(env, cls, fid)" : "(*env)->GetShortField(env, obj, fid)") + "; break;");
        items.add("  case 'C': out = " + (flag ? "(*env)->GetStaticCharField(env, cls, fid)" : "(*env)->GetCharField(env, obj, fid)") + "; break;");
        items.add(
                "  default: out = (int64_t)(intptr_t)" + (flag ? "(*env)->GetStaticObjectField(env, cls, fid)" : "(*env)->GetObjectField(env, obj, fid)") + "; break;"
        );
        items.add("}");
        items.add("if (" + textAlt + "_jni_signal(env, &ctx, midx, ((uint64_t)ftype << 32) ^ 0x9E7F1E1DULL)) field_ok = 0;");
        if (this.contextDynamic) {
            items.add(textAlt + "_api_proxy_mix(&ctx, midx, (uint64_t)out ^ (uint64_t)field_ok, ((uint64_t)ftype << 32) ^ 0x9E7F1E1DULL);");
            items.add("ctx.path_hash ^= ((uint64_t)midx << 32) ^ ((uint64_t)ftype << 8) ^ (uint64_t)out ^ (uint64_t)field_ok;");
            items.add("ctx.stack_key ^= ctx.path_hash ^ ((uint64_t)ctx.handler_variant << 40);");
        }

        items.add("VFVM_PUSH(out);");
        this.emitSwitchCase(builder, count, text, text2, items.toArray(new String[0]));
    }

    private void emitRandomOpaqueInsn(VFlagsVmEmitter.EmitContext emitContext) {
        this.emitInstructionByte(emitContext, 173);
        this.emitPaddedByte(emitContext, emitContext.secureRandom.nextInt(256));
    }

    private void appendTwoLowBytes(VFlagsVmEmitter.EmitContext emitContext, int count) {
        this.recordLocalSlots(emitContext, 2, 2);
        emitContext.entriesQuaternary.add((byte) (count & 0xFF));
        emitContext.entriesQuaternary.add((byte) (count >> 8 & 0xFF));
    }

    private void emitStackCompareBranch(StringBuilder builder, int count, String text, String textAlt) {
        ArrayList<String> items = new ArrayList<>();
        switch (count) {
            case 38:
                items.add("int64_t top = VFVM_PEEK(1);");
                if (this.contextDynamic) {
                    items.add("ctx.path_hash ^= (uint64_t)top ^ ((uint64_t)ctx.sp << 32);");
                }

                items.add("VFVM_PUSH(top);");
                break;
            case 39:
                items.add("int64_t top = VFVM_POP();");
                items.add("int64_t under = VFVM_POP();");
                items.add("VFVM_PUSH(top);");
                items.add("VFVM_PUSH(under);");
                items.add("VFVM_PUSH(top);");
                if (this.contextDynamic) {
                    items.add("ctx.reg_shadow ^= ((uint64_t)top << ((ctx.handler_variant & 7) * 8));");
                }
                break;
            case 40:
                if (this.contextDynamic) {
                    items.add("ctx.stack_key ^= (uint64_t)VFVM_PEEK(1) ^ ctx.path_hash;");
                }

                items.add("(void)VFVM_POP();");
                break;
            case 130:
                items.add("int64_t top = VFVM_POP();");
                items.add("int64_t under = VFVM_POP();");
                items.add("VFVM_PUSH(top);");
                items.add("VFVM_PUSH(under);");
                if (this.contextDynamic) {
                    items.add("ctx.path_hash ^= (uint64_t)top ^ ((uint64_t)ctx.sp << 16);");
                }
                break;
            case 136:
                items.add("int64_t top = VFVM_PEEK(1);");
                items.add("int64_t under = VFVM_PEEK(2);");
                if (this.contextDynamic) {
                    items.add("ctx.reg_shadow ^= (uint64_t)under ^ ((uint64_t)top << 1);");
                }

                items.add("VFVM_PUSH(under);");
                items.add("VFVM_PUSH(top);");
                break;
            case 137:
                if (this.contextDynamic) {
                    items.add("ctx.stack_key ^= (uint64_t)VFVM_PEEK(1) ^ ((uint64_t)VFVM_PEEK(2) << 1);");
                }

                items.add("(void)VFVM_POP();");
                items.add("(void)VFVM_POP();");
                break;
            default:
                items.add("(void)ctx.sp;");
        }

        this.emitSwitchCase(builder, count, text, textAlt, items.toArray(new String[0]));
    }

    private void computeProcessTargetItem(StringBuilder builder, int count, String text, String textAlt, String text2, String text3) {
        ArrayList<String> items = new ArrayList<>();
        if ("SetObjectArrayElement".equals(text2)) {
            items.add("jobject val = (jobject)(intptr_t)VFVM_POP();");
            items.add("jint idx = (jint)VFVM_POP();");
            items.add("jobjectArray arr = (jobjectArray)(intptr_t)VFVM_POP();");
            items.add("aide_vm_shadow_sync_preserve_exception(env, aide_shadow_arrays, 16);");
            items.add("if (arr != NULL) (*env)->SetObjectArrayElement(env, arr, idx, val);");
            items.add(textAlt + "_jni_signal(env, &ctx, (uint16_t)idx, 0xA570B7ULL);");
            if (this.contextDynamic) {
                items.add(textAlt + "_api_proxy_mix(&ctx, (uint16_t)idx, (uint64_t)(intptr_t)arr ^ (uint64_t)(intptr_t)val, 0xA570B7ULL);");
                items.add("ctx.path_hash ^= ((uint64_t)idx << 32) ^ (uint64_t)(intptr_t)arr ^ (uint64_t)(intptr_t)val;");
                items.add("ctx.stack_key ^= ctx.path_hash ^ ctx.reg_shadow;");
            }
        } else {
            String textNext = text2.replace("Set", "Get");
            String textCur = this.formatOutputText(textNext);
            String textPrev = this.mapCppTypeToJniType(textNext);
            items.add(textPrev + " val = (" + textPrev + ")VFVM_POP();");
            items.add("jint idx = (jint)VFVM_POP();");
            items.add("jarray arr = (jarray)(intptr_t)VFVM_POP();");
            items.add("StackValue shadow_val; memset(&shadow_val, 0, sizeof(shadow_val));");
            items.add("shadow_val." + textCur + " = val;");
            if (text2.contains("Byte")) {
                items.add("uint8_t shadow_tag = aide_is_boolean_array(env, arr) ? 'Z' : 'B';");
                items.add("if (arr != NULL && aide_vm_shadow_store(env, aide_shadow_arrays, 16, arr, shadow_tag, idx, shadow_val) != VM_STATE_OK) { (void)0; }");
            } else {
                items.add(
                        "if (arr != NULL && aide_vm_shadow_store(env, aide_shadow_arrays, 16, arr, '"
                                + this.renderShortByte(textNext)
                                + "', idx, shadow_val) != VM_STATE_OK) { (void)0; }"
                );
            }

            items.add(textAlt + "_jni_signal(env, &ctx, (uint16_t)idx, 0xA570ULL);");
            if (this.contextDynamic) {
                items.add(textAlt + "_api_proxy_mix(&ctx, (uint16_t)idx, (uint64_t)(intptr_t)arr ^ (uint64_t)val, 0xA570ULL);");
                items.add("ctx.path_hash ^= ((uint64_t)idx << 32) ^ (uint64_t)(intptr_t)arr ^ (uint64_t)val;");
                items.add("ctx.reg_shadow ^= ctx.path_hash ^ ((uint64_t)ctx.handler_variant << 20);");
            }
        }

        this.emitSwitchCase(builder, count, text, text3, items.toArray(new String[0]));
    }

    private void emitLabelMarker(VFlagsVmEmitter.EmitContext emitContext, LabelNode label) {
        emitContext.entries.add(new VFlagsVmEmitter.JumpFixup(emitContext.entriesQuaternary.size(), label));
        emitContext.entriesQuaternary.add((byte) 0);
        emitContext.entriesQuaternary.add((byte) 0);
    }

    private void computeProcessTargetItemExtended(StringBuilder builder, int count, String text, String textAlt, String text2) {
        if (!this.contextDynamic) {
            this.emitSwitchCase(
                    builder,
                    count,
                    text,
                    text2,
                    "uint16_t target = VFVM_READ_U16();",
                    "int64_t b = VFVM_POP();",
                    "int64_t a = VFVM_POP();",
                    "int64_t result = a - b;",
                    "ctx.vf = 0;",
                    "if (result == 0) ctx.vf |= 64;",
                    "if (result < 0) ctx.vf |= 128;",
                    "if (" + textAlt + ") ctx.pc = target;"
            );
        } else {
            this.emitSwitchCase(
                    builder,
                    count,
                    text,
                    text2,
                    "uint16_t target = VFVM_READ_U16();",
                    "int64_t b = VFVM_POP();",
                    "int64_t a = VFVM_POP();",
                    "int64_t result;",
                    "uint8_t take;",
                    "switch (ctx.handler_variant & 3) {",
                    "  case 0: result = a - b; take = (" + textAlt + "); break;",
                    "  case 1: result = a + (~b + 1); take = " + this.mbaCompareExpr(text, textAlt, 1) + "; break;",
                    "  case 2: result = (a ^ (-b)) + ((a & (-b)) << 1); take = " + this.mbaCompareExpr(text, textAlt, 2) + "; break;",
                    "  default: result = a - b; take = " + this.mbaCompareExpr(text, textAlt, 3) + "; break;",
                    "}",
                    "ctx.vf = 0;",
                    "if (result == 0) ctx.vf |= 64;",
                    "if (result < 0) ctx.vf |= 128;",
                    "ctx.path_hash ^= ((uint64_t)target << 16) ^ ((uint64_t)take << (ctx.handler_variant & 7));",
                    "if (take) ctx.pc = target;"
            );
        }
    }

    public int getLocalCounter() {
        return this.emittedOpcodeCount.get();
    }

    private void computeProcessTargetItemHelper(StringBuilder builder, int count, String text, String textAlt) {
        if (!this.contextDynamic) {
            this.emitSwitchCase(builder, count, text, textAlt, "uint8_t idx = VFVM_LOCAL_SLOT(VFVM_READ_U8());", "ctx.regs[idx] = VFVM_POP();");
        } else {
            this.emitSwitchCase(
                    builder,
                    count,
                    text,
                    textAlt,
                    "uint8_t raw_idx = VFVM_READ_U8();",
                    "uint8_t idx = VFVM_LOCAL_SLOT(raw_idx);",
                    "int64_t val = VFVM_POP();",
                    "ctx.regs[idx] = val;",
                    "ctx.path_hash ^= ((uint64_t)raw_idx << 48) ^ ((uint64_t)idx << 32) ^ (uint64_t)val;",
                    "ctx.stack_key ^= ((uint64_t)idx << 17) ^ ctx.reg_shadow;"
            );
        }
    }

    private void emitPaddedByte(VFlagsVmEmitter.EmitContext emitContext, int count) {
        this.recordLocalSlots(emitContext, 1, 1);
        emitContext.entriesQuaternary.add((byte) (count & 0xFF));
    }

    private void emitMetadataTables(StringBuilder sb, VFlagsVmEmitter.EmitContext emitContext, String text) {
        List items = emitContext.entriesSecondary;
        long seed = emitContext.seedValue;
        int intBound = Math.max(1, items.size());
        sb.append("// Metadata table: ").append(items.size()).append(" entries\n");
        sb.append("static jclass ").append(text).append("_meta_cls[").append(intBound).append("];\n");
        sb.append("static jfieldID ").append(text).append("_meta_fid[").append(intBound).append("];\n");
        sb.append("static jmethodID ").append(text).append("_meta_mid[").append(intBound).append("];\n\n");

        for (int idx = 0; idx < items.size(); idx++) {
            VFlagsVmEmitter.ConstPoolRefEntry constPoolRefEntry = (VFlagsVmEmitter.ConstPoolRefEntry) items.get(idx);
            long seedAlt = seed ^ idx * 5871781006564002453L;
            if (constPoolRefEntry.nameOrTagTertiary != null) {
                String textAlt = text + "_mc_" + idx;
                this.emitEncryptedTable(sb, textAlt, constPoolRefEntry.nameOrTagTertiary.replace('.', '/'), seedAlt ^ 17228L);
            }

            if (constPoolRefEntry.nameOrTagSecondary != null) {
                String textNext = text + "_mn_" + idx;
                this.emitEncryptedTable(sb, textNext, constPoolRefEntry.nameOrTagSecondary, seedAlt ^ 20045L);
            }

            if (constPoolRefEntry.nameOrTag != null) {
                String textCur = text + "_md_" + idx;
                this.emitEncryptedTable(sb, textCur, constPoolRefEntry.nameOrTag, seedAlt ^ 17491L);
            }
        }

        sb.append("\n");
        sb.append("static inline void ").append(text).append("_meta_fault(JNIEnv *env, int idx, uint32_t tag) {\n");
        sb.append("    volatile uint64_t mix = ((uint64_t)(uint32_t)idx << 32) ^ tag ^ 0x6D657461BADC0DEULL;\n");
        sb.append("    mix ^= mix << 13;\n");
        sb.append("    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);\n");
        sb.append("    (void)mix;\n");
        sb.append("}\n\n");
        sb.append("static jclass ").append(text).append("_resolve_class(JNIEnv *env, int idx) {\n");
        sb.append("    if (idx < 0 || idx >= ").append(intBound).append(") { ").append(text).append("_meta_fault(env, idx, 0xC1A55); return NULL; }\n");
        sb.append("    if (").append(text).append("_meta_cls[idx] != NULL) return ").append(text).append("_meta_cls[idx];\n");
        sb.append("    char buf[256];\n");
        sb.append("    switch (idx) {\n");

        for (int idxAlt = 0; idxAlt < items.size(); idxAlt++) {
            VFlagsVmEmitter.ConstPoolRefEntry constPoolRefEntryAlt = (VFlagsVmEmitter.ConstPoolRefEntry) items.get(idxAlt);
            if (constPoolRefEntryAlt.nameOrTagTertiary != null) {
                String textPrev = text + "_mc_" + idxAlt;
                long seedNext = seed ^ idxAlt * 5871781006564002453L;
                sb.append("        case ")
                        .append(idxAlt)
                        .append(": aide_dec_cstr(buf, ")
                        .append(textPrev)
                        .append("_enc, sizeof(")
                        .append(textPrev)
                        .append("_enc), ")
                        .append((seedNext ^ 17228L) & 4294967295L)
                        .append("u); break;\n");
            }
        }

        sb.append("        default: ").append(text).append("_meta_fault(env, idx, 0xC1A5500); return NULL;\n");
        sb.append("    }\n");
        sb.append("    jclass tmp = (*env)->FindClass(env, buf);\n");
        sb.append("    aide_wipe(buf, sizeof(buf));\n");
        sb.append("    if (tmp == NULL) { if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env); return NULL; }\n");
        sb.append("    ").append(text).append("_meta_cls[idx] = (*env)->NewGlobalRef(env, tmp);\n");
        sb.append("    (*env)->DeleteLocalRef(env, tmp);\n");
        sb.append("    return ").append(text).append("_meta_cls[idx];\n");
        sb.append("}\n\n");
        sb.append("static jfieldID ").append(text).append("_resolve_field(JNIEnv *env, int idx, int is_static) {\n");
        sb.append("    if (idx < 0 || idx >= ").append(intBound).append(") { ").append(text).append("_meta_fault(env, idx, 0xF1E1D); return NULL; }\n");
        sb.append("    if (").append(text).append("_meta_fid[idx] != NULL) return ").append(text).append("_meta_fid[idx];\n");
        sb.append("    jclass cls = ").append(text).append("_resolve_class(env, idx);\n");
        sb.append("    if (cls == NULL) return NULL;\n");
        sb.append("    char name[256], desc[256];\n");
        sb.append("    switch (idx) {\n");

        for (int idxNext = 0; idxNext < items.size(); idxNext++) {
            VFlagsVmEmitter.ConstPoolRefEntry constPoolRefEntryNext = (VFlagsVmEmitter.ConstPoolRefEntry) items.get(idxNext);
            if (constPoolRefEntryNext.indexOrCount == 0 || constPoolRefEntryNext.indexOrCount == 1) {
                long seedCur = seed ^ idxNext * 5871781006564002453L;
                String textExtra = text + "_mn_" + idxNext;
                String textWork = text + "_md_" + idxNext;
                sb.append("        case ").append(idxNext).append(": ");
                sb.append("aide_dec_cstr(name, ")
                        .append(textExtra)
                        .append("_enc, sizeof(")
                        .append(textExtra)
                        .append("_enc), ")
                        .append((seedCur ^ 20045L) & 4294967295L)
                        .append("u); ");
                sb.append("aide_dec_cstr(desc, ")
                        .append(textWork)
                        .append("_enc, sizeof(")
                        .append(textWork)
                        .append("_enc), ")
                        .append((seedCur ^ 17491L) & 4294967295L)
                        .append("u); break;\n");
            }
        }

        sb.append("        default: ").append(text).append("_meta_fault(env, idx, 0xF1E1D00); return NULL;\n");
        sb.append("    }\n");
        sb.append("    jfieldID fid = is_static ? (*env)->GetStaticFieldID(env, cls, name, desc) : (*env)->GetFieldID(env, cls, name, desc);\n");
        sb.append("    aide_wipe(name, sizeof(name)); aide_wipe(desc, sizeof(desc));\n");
        sb.append("    if (fid == NULL) { if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env); return NULL; }\n");
        sb.append("    ").append(text).append("_meta_fid[idx] = fid;\n");
        sb.append("    return fid;\n");
        sb.append("}\n\n");
        sb.append("static jmethodID ").append(text).append("_resolve_method(JNIEnv *env, int idx, int is_static) {\n");
        sb.append("    if (idx < 0 || idx >= ").append(intBound).append(") { ").append(text).append("_meta_fault(env, idx, 0xA11CA11); return NULL; }\n");
        sb.append("    if (").append(text).append("_meta_mid[idx] != NULL) return ").append(text).append("_meta_mid[idx];\n");
        sb.append("    jclass cls = ").append(text).append("_resolve_class(env, idx);\n");
        sb.append("    if (cls == NULL) return NULL;\n");
        sb.append("    char name[256], desc[256];\n");
        sb.append("    switch (idx) {\n");

        for (int idxCur = 0; idxCur < items.size(); idxCur++) {
            VFlagsVmEmitter.ConstPoolRefEntry constPoolRefEntryCur = (VFlagsVmEmitter.ConstPoolRefEntry) items.get(idxCur);
            if (constPoolRefEntryCur.indexOrCount >= 2 && constPoolRefEntryCur.indexOrCount <= 5) {
                long seedPrev = seed ^ idxCur * 5871781006564002453L;
                String textTemp = text + "_mn_" + idxCur;
                String textSub = text + "_md_" + idxCur;
                sb.append("        case ").append(idxCur).append(": ");
                sb.append("aide_dec_cstr(name, ")
                        .append(textTemp)
                        .append("_enc, sizeof(")
                        .append(textTemp)
                        .append("_enc), ")
                        .append((seedPrev ^ 20045L) & 4294967295L)
                        .append("u); ");
                sb.append("aide_dec_cstr(desc, ")
                        .append(textSub)
                        .append("_enc, sizeof(")
                        .append(textSub)
                        .append("_enc), ")
                        .append((seedPrev ^ 17491L) & 4294967295L)
                        .append("u); break;\n");
            }
        }

        sb.append("        default: ").append(text).append("_meta_fault(env, idx, 0xA11CA110); return NULL;\n");
        sb.append("    }\n");
        sb.append("    jmethodID mid = is_static ? (*env)->GetStaticMethodID(env, cls, name, desc) : (*env)->GetMethodID(env, cls, name, desc);\n");
        sb.append("    aide_wipe(name, sizeof(name)); aide_wipe(desc, sizeof(desc));\n");
        sb.append("    if (mid == NULL) { if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env); return NULL; }\n");
        sb.append("    ").append(text).append("_meta_mid[idx] = mid;\n");
        sb.append("    return mid;\n");
        sb.append("}\n\n");
        sb.append("static int ").append(text).append("_decode_method_desc(JNIEnv *env, int idx, char *desc, size_t desc_cap) {\n");
        sb.append("    if (idx < 0 || idx >= ")
                .append(intBound)
                .append(" || desc == NULL || desc_cap == 0) { ")
                .append(text)
                .append("_meta_fault(env, idx, 0xDEC0DE5C); return 0; }\n");
        sb.append("    switch (idx) {\n");

        for (int idxPrev = 0; idxPrev < items.size(); idxPrev++) {
            VFlagsVmEmitter.ConstPoolRefEntry constPoolRefEntryPrev = (VFlagsVmEmitter.ConstPoolRefEntry) items.get(idxPrev);
            if (constPoolRefEntryPrev.indexOrCount >= 2 && constPoolRefEntryPrev.indexOrCount <= 5) {
                long seedExtra = seed ^ idxPrev * 5871781006564002453L;
                String textInner = text + "_md_" + idxPrev;
                sb.append("        case ")
                        .append(idxPrev)
                        .append(": aide_dec_cstr(desc, ")
                        .append(textInner)
                        .append("_enc, sizeof(")
                        .append(textInner)
                        .append("_enc), ")
                        .append((seedExtra ^ 17491L) & 4294967295L)
                        .append("u); break;\n");
            }
        }

        sb.append("        default: ").append(text).append("_meta_fault(env, idx, 0xDEC0DE50); desc[0] = 0; return 0;\n");
        sb.append("    }\n");
        sb.append("    desc[desc_cap - 1] = 0;\n");
        sb.append("    return 1;\n");
        sb.append("}\n\n");
        sb.append("static char ").append(text).append("_pack_jni_args(const char *desc, jvalue *args, uint8_t argc, int64_t *stack, int *sp) {\n");
        sb.append("    if (desc == NULL || args == NULL || stack == NULL || sp == NULL || *desc++ != '(') return 0;\n");
        sb.append("    const char *arg_pos[256];\n");
        sb.append("    uint8_t parsed = 0;\n");
        sb.append("    while (*desc && *desc != ')') {\n");
        sb.append("        if (parsed >= argc) return 0;\n");
        sb.append("        arg_pos[parsed++] = desc;\n");
        sb.append("        while (*desc == '[') desc++;\n");
        sb.append("        if (*desc == 'L') { while (*desc && *desc != ';') desc++; if (*desc != ';') return 0; desc++; }\n");
        sb.append(
                "        else if (*desc == 'Z' || *desc == 'B' || *desc == 'C' || *desc == 'S' || *desc == 'I' || *desc == 'J' || *desc == 'F' || *desc == 'D') desc++;\n"
        );
        sb.append("        else return 0;\n");
        sb.append("    }\n");
        sb.append("    if (*desc != ')' || parsed != argc) return 0;\n");
        sb.append("    char ret = desc[1];\n");
        sb.append("    for (int i = (int)argc - 1; i >= 0; i--) {\n");
        sb.append("        const char *a = arg_pos[i];\n");
        sb.append("        while (*a == '[') a++;\n");
        sb.append("        char t = (*arg_pos[i] == '[') ? '[' : *a;\n");
        sb.append("        if (*sp <= 0) return 0;\n");
        sb.append("        int64_t raw = stack[--(*sp)];\n");
        sb.append("        switch (t) {\n");
        sb.append("            case 'Z': args[i].z = (raw != 0 ? JNI_TRUE : JNI_FALSE); break;\n");
        sb.append("            case 'B': args[i].b = (jbyte)raw; break;\n");
        sb.append("            case 'C': args[i].c = (jchar)raw; break;\n");
        sb.append("            case 'S': args[i].s = (jshort)raw; break;\n");
        sb.append("            case 'I': args[i].i = (jint)raw; break;\n");
        sb.append("            case 'J': args[i].j = (jlong)raw; break;\n");
        sb.append("            case 'F': { union { uint32_t u; jfloat f; } cv; cv.u = (uint32_t)raw; args[i].f = cv.f; break; }\n");
        sb.append("            case 'D': { union { uint64_t u; jdouble d; } cv; cv.u = (uint64_t)raw; args[i].d = cv.d; break; }\n");
        sb.append("            case 'L': case '[': args[i].l = (jobject)(intptr_t)raw; break;\n");
        sb.append("            default: return 0;\n");
        sb.append("        }\n");
        sb.append("    }\n");
        sb.append("    return ret;\n");
        sb.append("}\n\n");
        sb.append("static jstring ").append(text).append("_resolve_string(JNIEnv *env, int idx) {\n");
        sb.append("    if (idx < 0 || idx >= ").append(intBound).append(") { ").append(text).append("_meta_fault(env, idx, 0x57A1176); return NULL; }\n");
        sb.append("    char buf[512];\n");
        sb.append("    switch (idx) {\n");

        for (int idxExtra = 0; idxExtra < items.size(); idxExtra++) {
            VFlagsVmEmitter.ConstPoolRefEntry constPoolRefEntryExtra = (VFlagsVmEmitter.ConstPoolRefEntry) items.get(idxExtra);
            if (constPoolRefEntryExtra.indexOrCount == 7) {
                String textOuter = text + "_mn_" + idxExtra;
                long seedWork = seed ^ idxExtra * 5871781006564002453L;
                sb.append("        case ")
                        .append(idxExtra)
                        .append(": aide_dec_cstr(buf, ")
                        .append(textOuter)
                        .append("_enc, sizeof(")
                        .append(textOuter)
                        .append("_enc), ")
                        .append((seedWork ^ 20045L) & 4294967295L)
                        .append("u); break;\n");
            }
        }

        sb.append("        default: ").append(text).append("_meta_fault(env, idx, 0x57A11760); return NULL;\n");
        sb.append("    }\n");
        sb.append("    jstring s = (*env)->NewStringUTF(env, buf);\n");
        sb.append("    aide_wipe(buf, sizeof(buf));\n");
        sb.append("    return s;\n");
        sb.append("}\n\n");
    }

    private void casePollutionSeed(StringBuilder builder, Type type, String text) {
        if (this.contextDynamic) {
            builder.append(text).append("ctx.path_hash ^= ((uint64_t)ctx.pc << 32) ^ ctx.cookie ^ ctx.reg_shadow;\n");
            builder.append(text).append("ctx.stack_key ^= ctx.path_hash ^ 0xBAD0BADC0FFEE0DDULL;\n");
            builder.append(text).append("ctx.reg_shadow ^= ctx.stack_key >> 11;\n");
        }

        if (this.deadSideEffectsEnabled) {
            builder.append(text).append("ctx.pollution_active = 1;\n");
            builder.append(text).append("ctx.pollution_seed ^= ((uint64_t)ctx.pc << 32) ^ ctx.cookie;\n");
            builder.append(text).append("ctx.vf ^= (uint32_t)ctx.pollution_seed;\n");
        }

        builder.append(text).append("VFVM_AFTER_HANDLER();\n");
        builder.append(text).append("aide_vm_shadow_sync_preserve_exception(env, aide_shadow_arrays, 16);\n");
        if (this.antiForensicsEnabled) {
            this.emitWipePrologue(builder, text);
        }

        if (type.getSort() == 0) {
            builder.append(text).append("return;\n");
        } else {
            builder.append(text).append("return ").append(this.emitUnboxJniValueCast(type, this.deadSideEffectsEnabled ? "ctx.pollution_seed" : "0")).append(";\n");
        }
    }

    private String mbaArithExpr(String text, String textAlt, int count) {
        switch (text) {
            case "iadd":
            case "ladd":
                return count == 1 ? "(a ^ b) + ((a & b) << 1)" : (count == 2 ? "(a | b) + (a & b)" : "a - (-b)");
            case "isub":
            case "lsub":
                return count == 1 ? "a + (~b + 1)" : (count == 2 ? "(a ^ (-b)) + ((a & (-b)) << 1)" : "a - b");
            case "ixor":
            case "lxor":
                return count == 1 ? "(a | b) & ~(a & b)" : (count == 2 ? "(a & ~b) | (~a & b)" : "(a ^ b)");
            case "iand":
            case "land":
                return count == 1 ? "~(~a | ~b)" : (count == 2 ? "a & (b | ~b) & b" : "a & b");
            case "ior":
            case "lor":
                return count == 1 ? "~(~a & ~b)" : (count == 2 ? "(a ^ b) ^ (a & b)" : "a | b");
            default:
                return textAlt;
        }
    }

    private void recordLocalSlots(VFlagsVmEmitter.EmitContext emitContext, int count, int countAlt) {
        if (this.opaquePredicatesEnabled) {
            int intSize = emitContext.entriesQuaternary.size();

            for (int idx = 0; idx < countAlt; idx++) {
                emitContext.mappingsSecondary.put(intSize + idx, count);
            }
        }
    }

    private static class EmitContext {
        MethodAccessFlags methodEntry;
        int indexOrCountSecondary;
        NativeCompilationSession session;
        long seedValue;
        int indexOrCountTertiary;
        List<VFlagsVmEmitter.JumpFixup> entries;
        Map<String, Integer> mappings;
        NativeVmCommonUtils stateValue;
        int indexOrCountQuaternary;
        List<Byte> entriesQuaternary = new ArrayList<>();
        int indexOrCount;
        SecureRandom secureRandom;
        String nameOrTag;
        Map<Integer, Integer> mappingsSecondary;
        ClassMetadataEntry classEntry;
        List<VFlagsVmEmitter.ConstPoolRefEntry> entriesSecondary;
        List<Integer> entriesTertiary = new ArrayList<>();
        Frame<BasicValue>[] frames;
        Map<LabelNode, Integer> labelNode;

        private EmitContext() {
            this.mappingsSecondary = new HashMap<>();
            this.labelNode = new HashMap<>();
            this.entries = new ArrayList<>();
            this.entriesSecondary = new ArrayList<>();
            this.mappings = new HashMap<>();
        }

        int methodRefIndex(VFlagsVmEmitter.ConstPoolRefEntry constPoolRefEntry) {
            String text = constPoolRefEntry.indexOrCount + ":" + constPoolRefEntry.nameOrTagTertiary + ":" + constPoolRefEntry.nameOrTagSecondary + ":" + constPoolRefEntry.nameOrTag;
            Integer integer = this.mappings.get(text);
            if (integer != null) {
                return integer;
            }

            int intSize = this.entriesSecondary.size();
            this.entriesSecondary.add(constPoolRefEntry);
            this.mappings.put(text, intSize);
            return intSize;
        }
    }

    private static class JumpFixup {
        int indexOrCount;
        LabelNode labelNode;

        JumpFixup(int count, LabelNode label) {
            this.indexOrCount = count;
            this.labelNode = label;
        }
    }

    private static class ConstPoolRefEntry {
        static final int KIND_STRING = 7;
        static final int KIND_CLASS = 6;
        static final int KIND_METHOD_INTERFACE = 5;
        static final int KIND_FIELD_STATIC = 0;
        static final int KIND_METHOD_STATIC = 3;
        static final int KIND_METHOD_SPECIAL = 4;
        static final int KIND_METHOD_VIRTUAL = 2;
        static final int KIND_FIELD_INSTANCE = 1;
        String nameOrTagSecondary;
        int indexOrCount;
        String nameOrTag;
        String nameOrTagTertiary;

        ConstPoolRefEntry(int count, String text, String textAlt, String textNext) {
            this.indexOrCount = count;
            this.nameOrTagTertiary = text;
            this.nameOrTagSecondary = textAlt;
            this.nameOrTag = textNext;
        }
    }
}
