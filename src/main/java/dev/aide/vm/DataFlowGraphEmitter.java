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
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

public class DataFlowGraphEmitter {
    private static final AtomicLong LONG_COUNTER = new AtomicLong(0L);
    private static final int MAX_EDGES = 1024;
    private static final AtomicLong LONG_COUNTER_SECONDARY = new AtomicLong(0L);
    private static final AtomicInteger METHOD_COUNTER = new AtomicInteger(0);
    private static final int MAX_NODES = 256;
    private final boolean flag;
    private final long seedValue;

    public DataFlowGraphEmitter(long value, boolean flag) {
        this.seedValue = value;
        this.flag = flag;
    }

    private static void writeIntLittleEndianAlt(ByteArrayOutputStream byteArrayOutputStream, int count) {
        byteArrayOutputStream.write(count & 0xFF);
        byteArrayOutputStream.write(count >> 8 & 0xFF);
    }

    private static void writeLongLittleEndian(ByteArrayOutputStream byteArrayOutputStream, long seed) {
        writeIntLittleEndian(byteArrayOutputStream, (int) seed);
        writeIntLittleEndian(byteArrayOutputStream, (int) (seed >> 32));
    }

    private static void writeIntLittleEndian(ByteArrayOutputStream byteArrayOutputStream, int count) {
        byteArrayOutputStream.write(count & 0xFF);
        byteArrayOutputStream.write(count >> 8 & 0xFF);
        byteArrayOutputStream.write(count >> 16 & 0xFF);
        byteArrayOutputStream.write(count >> 24 & 0xFF);
    }

    private static String toHex8(int count) {
        return "0x" + String.format("%08X", count);
    }

    private String emitJniEntryHeader(String text, byte[] bytes, int count, DataFlowGraphEmitter.DataFlowGraph dataFlowGraph, Type type, Type[] typeArray, boolean flagAlt, byte[] bytesAlt) {
        StringBuilder out = new StringBuilder(8192);
        String textAlt = flagAlt ? "jclass" : "jobject";
        int len = (bytes.length + 64 - 1) / 64;
        out.append("// ChimeraVM DataFlow method %d (%d nodes, %d edges)\n".formatted(count, dataFlowGraph.entries.size(), dataFlowGraph.entriesSecondary.size()));
        out.append("__attribute__((visibility(\"hidden\"), noinline, used))\n");
        out.append("%s JNICALL %s(JNIEnv *env, %s thiz".formatted(NativeCodegenSupport.voidTypeName(type), text, textAlt));

        for (int idx = 0; idx < typeArray.length; idx++) {
            out.append(", ").append(NativeCodegenSupport.voidTypeName(typeArray[idx])).append(" arg").append(idx);
        }

        out.append(") {\n");
        int lenAlt = (int) (this.seedValue ^ count * -7046029254386353131L ^ (long) bytes.length << 11 ^ (long) dataFlowGraph.entries.size() << 3 ^ dataFlowGraph.entriesSecondary.size());
        out.append("    if (nbsp_antidebug_check() >= aide_entry_threshold_v(")
                .append(count)
                .append(", ")
                .append(toHex8(lenAlt))
                .append("u)) { return")
                .append(type.getSort() == 0 ? "" : " 0")
                .append("; }\n");
        out.append("    static const AIDE_CVMP_SECTION unsigned char df_graph[] = {");

        for (int idxAlt = 0; idxAlt < bytes.length; idxAlt++) {
            if (idxAlt % 16 == 0) {
                out.append("\n        ");
            }

            out.append(String.format("0x%02X,", bytes[idxAlt] & 255));
        }

        out.append("\n    };\n");
        if (this.flag) {
            out.append("    static const uint64_t df_key_material[").append(Math.max(1, len)).append("][3] = {\n");

            for (int idxNext = 0; idxNext < Math.max(1, len); idxNext++) {
                long[] longArray = VmCryptoPrimitives.deriveXteaKeysKdf(this.seedValue, count, idxNext);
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

        out.append("    unsigned char df_dec[").append(bytes.length).append("];\n");
        if (this.flag) {
            out.append("    memcpy(df_dec, df_graph, ").append(bytes.length).append(");\n");
            out.append("    for (int blk = 0; blk < ").append(len).append("; blk++) {\n");
            out.append("        aide_vmp_refill_window(df_dec, ")
                    .append(bytes.length)
                    .append(", blk, df_key_material[blk][0], df_key_material[blk][1], df_key_material[blk][2]);\n");
            out.append("    }\n");
        } else {
            out.append("    memcpy(df_dec, df_graph, ").append(bytes.length).append(");\n");
        }

        out.append("    int node_count = (df_dec[0] & 0xFF) | ((df_dec[1] & 0xFF) << 8);\n");
        out.append("    int edge_count = (df_dec[2] & 0xFF) | ((df_dec[3] & 0xFF) << 8);\n");
        out.append("    df_node nodes[DF_MAX_NODES];\n");
        out.append("    df_edge edges[DF_MAX_EDGES];\n");
        out.append("    memset(nodes, 0, sizeof(nodes));\n");
        out.append("    memset(edges, 0, sizeof(edges));\n\n");
        out.append("    int off = 4;\n");
        out.append("    for (int i = 0; i < node_count && i < DF_MAX_NODES; i++) {\n");
        out.append("        nodes[i].opcode = df_dec[off]; off++;\n");
        out.append("        nodes[i].ready_threshold = df_dec[off]; off++;\n");
        out.append("        nodes[i].input_count = df_dec[off]; off++;\n");
        out.append("        nodes[i].output_count = df_dec[off]; off++;\n");
        out.append("        for (int j = 0; j < 4; j++) {\n");
        out.append("            nodes[i].input_edges[j] = (uint16_t)(df_dec[off] & 0xFF) | ((uint16_t)(df_dec[off+1] & 0xFF) << 8); off += 2;\n");
        out.append("        }\n");
        out.append("        for (int j = 0; j < 4; j++) {\n");
        out.append("            nodes[i].output_edges[j] = (uint16_t)(df_dec[off] & 0xFF) | ((uint16_t)(df_dec[off+1] & 0xFF) << 8); off += 2;\n");
        out.append("        }\n");
        out.append("        uint64_t c = 0;\n");
        out.append("        for (int j = 0; j < 8; j++) c |= ((uint64_t)(df_dec[off+j] & 0xFF)) << (j * 8);\n");
        out.append("        nodes[i].constant.i = (jint)(c & 0xFFFFFFFFULL);\n");
        out.append("        nodes[i].constant.j = (jlong)c;\n");
        out.append("        off += 8;\n");
        out.append("    }\n\n");
        out.append("    for (int i = 0; i < edge_count && i < DF_MAX_EDGES; i++) {\n");
        out.append("        edges[i].target_node = (uint16_t)(df_dec[off] & 0xFF) | ((uint16_t)(df_dec[off+1] & 0xFF) << 8); off += 2;\n");
        out.append("        edges[i].target_port = df_dec[off]; off++;\n");
        out.append("        edges[i].flags = df_dec[off]; off++;\n");
        out.append("    }\n\n");
        out.append("    StackValue locals[%d];\n".formatted(Math.max(8, dataFlowGraph.entries.size() > 0 ? 16 : 8)));
        out.append("    memset(locals, 0, sizeof(locals));\n");
        int intCount = 0;
        if (!flagAlt) {
            out.append("    locals[0].l = thiz;\n");
            intCount = 1;
        }

        for (int idxCur = 0; idxCur < typeArray.length; idxCur++) {
            String textNext = NativeCodegenSupport.descriptorLetterForSort(typeArray[idxCur]);
            out.append("    locals[").append(intCount).append("].").append(textNext).append(" = arg").append(idxCur).append(";\n");
            intCount += typeArray[idxCur].getSize();
        }

        int countAlt = intCount;
        out.append("    StackValue ret; memset(&ret, 0, sizeof(ret));\n");
        out.append("    int rc = dfvm_run(env, thiz, nodes, node_count, edges, edge_count, locals, %d, NULL, 0, %d, &ret);\n".formatted(countAlt, count));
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

    public int readCachedCounterAsInt() {
        return (int) LONG_COUNTER.get();
    }

    private boolean isEligibleMethodOrInsn(MethodNode methodNode, Type type, Type[] types) {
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

    public int getEmittedMethodCount() {
        return (int) LONG_COUNTER_SECONDARY.get();
    }

    private int allocateLabelSlot(DataFlowGraphEmitter.DataFlowGraph dataFlowGraph, int count, int countAlt, int[] intArray, int countNext) {
        int countCur = dataFlowGraph.countUnderLock(count);
        if (countCur < 0) {
            return -1;
        }

        for (int idx = countAlt - 1; idx >= 0; idx--) {
            int countPrev = this.popLastInt(intArray, countNext);
            if (countPrev >= 0) {
                dataFlowGraph.addIntEntry(countPrev, countCur, idx);
            }
        }

        dataFlowGraph.entries.get(countCur).indexOrCountQuaternary = countAlt;
        return countCur;
    }

    private DataFlowGraphEmitter.DataFlowGraph buildInstructionMap(MethodNode methodNode, Frame<BasicValue>[] frame) {
        DataFlowGraphEmitter.DataFlowGraph dataFlowGraph = new DataFlowGraphEmitter.DataFlowGraph();
        new HashMap();
        InsnList insns = methodNode.instructions;
        int[] intArray = new int[256];
        Arrays.fill(intArray, -1);
        int intCount = 0;
        int count = methodNode.maxLocals;
        int[] intArrayAlt = new int[count];

        for (int idx = 0; idx < count; idx++) {
            intArrayAlt[idx] = dataFlowGraph.countUnderLock(2);
            if (intArrayAlt[idx] >= 0) {
                dataFlowGraph.entries.get(intArrayAlt[idx]).seedValue = idx;
                dataFlowGraph.entries.get(intArrayAlt[idx]).indexOrCountQuaternary = 0;
            }
        }

        HashMap map = new HashMap();
        int countAlt = 0;

        for (int idxAlt = 0; idxAlt < insns.size(); idxAlt++) {
            AbstractInsnNode abstractInsnNode = insns.get(idxAlt);
            if (!(abstractInsnNode instanceof LabelNode) && !(abstractInsnNode instanceof FrameNode) && !(abstractInsnNode instanceof LineNumberNode)) {
                try {
                    int countNext = -1;
                    switch (abstractInsnNode.getOpcode()) {
                        case 2:
                            countNext = this.labelIndexForBci(dataFlowGraph, map, -1);
                            break;
                        case 3:
                            countNext = this.labelIndexForBci(dataFlowGraph, map, 0);
                            break;
                        case 4:
                            countNext = this.labelIndexForBci(dataFlowGraph, map, 1);
                            break;
                        case 5:
                            countNext = this.labelIndexForBci(dataFlowGraph, map, 2);
                            break;
                        case 6:
                            countNext = this.labelIndexForBci(dataFlowGraph, map, 3);
                            break;
                        case 7:
                            countNext = this.labelIndexForBci(dataFlowGraph, map, 4);
                            break;
                        case 8:
                            countNext = this.labelIndexForBci(dataFlowGraph, map, 5);
                            break;
                        case 9:
                        case 10:
                        case 11:
                        case 12:
                        case 13:
                        case 14:
                        case 15:
                        case 18:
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
                        case 46:
                        case 47:
                        case 48:
                        case 49:
                        case 50:
                        case 51:
                        case 52:
                        case 53:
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
                        case 79:
                        case 80:
                        case 81:
                        case 82:
                        case 83:
                        case 84:
                        case 85:
                        case 86:
                        case 87:
                        case 88:
                        case 89:
                        case 90:
                        case 91:
                        case 92:
                        case 93:
                        case 94:
                        case 95:
                        case 112:
                        case 113:
                        case 114:
                        case 115:
                        case 117:
                        case 118:
                        case 119:
                        case 120:
                        case 121:
                        case 122:
                        case 123:
                        case 124:
                        case 125:
                        case 127:
                        case 129:
                        case 131:
                        case 132:
                        case 137:
                        case 138:
                        case 140:
                        case 141:
                        case 143:
                        case 144:
                        case 145:
                        case 146:
                        case 147:
                        case 148:
                        case 149:
                        case 150:
                        case 151:
                        case 152:
                        case 153:
                        case 154:
                        case 155:
                        case 156:
                        case 157:
                        case 158:
                        case 159:
                        case 160:
                        case 161:
                        case 162:
                        case 163:
                        case 164:
                        case 165:
                        case 166:
                        case 167:
                        case 168:
                        case 169:
                        case 170:
                        case 171:
                        default:
                            return null;
                        case 16:
                            int countCur = ((IntInsnNode) abstractInsnNode).operand;
                            countNext = this.labelIndexForBci(dataFlowGraph, map, countCur);
                            break;
                        case 17:
                            int countPrev = ((IntInsnNode) abstractInsnNode).operand;
                            countNext = this.labelIndexForBci(dataFlowGraph, map, countPrev);
                            break;
                        case 21:
                        case 22:
                        case 23:
                        case 24:
                        case 25:
                            VarInsnNode varInsnNode = (VarInsnNode) abstractInsnNode;
                            countNext = intArrayAlt[varInsnNode.var];
                            if (countNext >= 0) {
                                dataFlowGraph.entries.get(countNext).indexOrCountQuaternary = 0;
                            }
                            break;
                        case 54:
                        case 55:
                        case 56:
                        case 57:
                        case 58:
                            VarInsnNode varInsn = (VarInsnNode) abstractInsnNode;
                            int countExtra = this.popLastInt(intArray, intCount);
                            int countWork = dataFlowGraph.countUnderLock(3);
                            if (countWork >= 0 && countExtra >= 0) {
                                dataFlowGraph.entries.get(countWork).seedValue = varInsn.var;
                                dataFlowGraph.addIntEntry(countExtra, countWork, 0);
                                intArrayAlt[varInsn.var] = countWork;
                                countNext = countWork;
                            }
                            break;
                        case 96:
                            countNext = this.allocateLabelSlot(dataFlowGraph, 10, 2, intArray, intCount);
                            break;
                        case 97:
                            countNext = this.allocateLabelSlot(dataFlowGraph, 20, 2, intArray, intCount);
                            break;
                        case 98:
                            countNext = this.allocateLabelSlot(dataFlowGraph, 30, 2, intArray, intCount);
                            break;
                        case 99:
                            countNext = this.allocateLabelSlot(dataFlowGraph, 34, 2, intArray, intCount);
                            break;
                        case 100:
                            countNext = this.allocateLabelSlot(dataFlowGraph, 11, 2, intArray, intCount);
                            break;
                        case 101:
                            countNext = this.allocateLabelSlot(dataFlowGraph, 21, 2, intArray, intCount);
                            break;
                        case 102:
                            countNext = this.allocateLabelSlot(dataFlowGraph, 31, 2, intArray, intCount);
                            break;
                        case 103:
                            countNext = this.allocateLabelSlot(dataFlowGraph, 35, 2, intArray, intCount);
                            break;
                        case 104:
                            countNext = this.allocateLabelSlot(dataFlowGraph, 12, 2, intArray, intCount);
                            break;
                        case 105:
                            countNext = this.allocateLabelSlot(dataFlowGraph, 22, 2, intArray, intCount);
                            break;
                        case 106:
                            countNext = this.allocateLabelSlot(dataFlowGraph, 32, 2, intArray, intCount);
                            break;
                        case 107:
                            countNext = this.allocateLabelSlot(dataFlowGraph, 36, 2, intArray, intCount);
                            break;
                        case 108:
                            countNext = this.allocateLabelSlot(dataFlowGraph, 13, 2, intArray, intCount);
                            break;
                        case 109:
                            countNext = this.allocateLabelSlot(dataFlowGraph, 23, 2, intArray, intCount);
                            break;
                        case 110:
                            countNext = this.allocateLabelSlot(dataFlowGraph, 33, 2, intArray, intCount);
                            break;
                        case 111:
                            countNext = this.allocateLabelSlot(dataFlowGraph, 37, 2, intArray, intCount);
                            break;
                        case 116:
                            countNext = this.allocateLabelSlot(dataFlowGraph, 14, 1, intArray, intCount);
                            break;
                        case 126:
                            countNext = this.allocateLabelSlot(dataFlowGraph, 15, 2, intArray, intCount);
                            break;
                        case 128:
                            countNext = this.allocateLabelSlot(dataFlowGraph, 16, 2, intArray, intCount);
                            break;
                        case 130:
                            countNext = this.allocateLabelSlot(dataFlowGraph, 17, 2, intArray, intCount);
                            break;
                        case 133:
                            countNext = this.allocateLabelSlot(dataFlowGraph, 40, 1, intArray, intCount);
                            break;
                        case 134:
                            countNext = this.allocateLabelSlot(dataFlowGraph, 42, 1, intArray, intCount);
                            break;
                        case 135:
                            countNext = this.allocateLabelSlot(dataFlowGraph, 44, 1, intArray, intCount);
                            break;
                        case 136:
                            countNext = this.allocateLabelSlot(dataFlowGraph, 41, 1, intArray, intCount);
                            break;
                        case 139:
                            countNext = this.allocateLabelSlot(dataFlowGraph, 43, 1, intArray, intCount);
                            break;
                        case 142:
                            countNext = this.allocateLabelSlot(dataFlowGraph, 45, 1, intArray, intCount);
                            break;
                        case 172:
                        case 173:
                        case 174:
                        case 175:
                        case 176:
                            int countTemp = dataFlowGraph.countUnderLock(70);
                            int countSub = this.popLastInt(intArray, intCount);
                            if (countTemp >= 0 && countSub >= 0) {
                                dataFlowGraph.addIntEntry(countSub, countTemp, 0);
                                dataFlowGraph.entries.get(countTemp).indexOrCountQuaternary = 1;
                            }

                            countNext = countTemp;
                            break;
                        case 177:
                            countNext = dataFlowGraph.countUnderLock(70);
                    }

                    if (countNext >= 0) {
                        intArray[intCount] = countNext;
                        intCount++;
                    }

                    countAlt++;
                } catch (Exception ex) {
                    return null;
                }

                if (dataFlowGraph.entries.size() > 256 || dataFlowGraph.entriesSecondary.size() > 1024) {
                    return null;
                }
            }
        }

        if (dataFlowGraph.entries.isEmpty() || dataFlowGraph.entries.get(dataFlowGraph.entries.size() - 1).indexOrCountSecondary != 70) {
            dataFlowGraph.countUnderLock(255);
        }

        for (DataFlowGraphEmitter.DataFlowNode dataFlowNode : dataFlowGraph.entries) {
            if (dataFlowNode.indexOrCountQuaternary == 0 && dataFlowNode.entries.size() > 0) {
                dataFlowNode.indexOrCountQuaternary = dataFlowNode.entries.size();
            }
        }

        return dataFlowGraph;
    }

    private byte[] toBytes(DataFlowGraphEmitter.DataFlowGraph dataFlowGraph) {
        ByteArrayOutputStream byteOut = new ByteArrayOutputStream(8192);
        writeIntLittleEndianAlt(byteOut, dataFlowGraph.entries.size());
        writeIntLittleEndianAlt(byteOut, dataFlowGraph.entriesSecondary.size());

        for (DataFlowGraphEmitter.DataFlowNode dataFlowNode : dataFlowGraph.entries) {
            byteOut.write(dataFlowNode.indexOrCountSecondary & 0xFF);
            byteOut.write(Math.min(dataFlowNode.indexOrCountQuaternary, 255) & 0xFF);
            byteOut.write(Math.min(dataFlowNode.entries.size(), 4) & 0xFF);
            byteOut.write(Math.min(dataFlowNode.entriesSecondary.size(), 4) & 0xFF);

            for (int idx = 0; idx < 4; idx++) {
                int count = idx < dataFlowNode.entries.size() ? dataFlowNode.entries.get(idx) : 65535;
                writeIntLittleEndianAlt(byteOut, count);
            }

            for (int idxAlt = 0; idxAlt < 4; idxAlt++) {
                int countAlt = idxAlt < dataFlowNode.entriesSecondary.size() ? dataFlowNode.entriesSecondary.get(idxAlt) : 65535;
                writeIntLittleEndianAlt(byteOut, countAlt);
            }

            writeLongLittleEndian(byteOut, dataFlowNode.seedValue);
        }

        for (DataFlowGraphEmitter.DataFlowEdge dataFlowEdge : dataFlowGraph.entriesSecondary) {
            writeIntLittleEndianAlt(byteOut, dataFlowEdge.indexOrCount);
            byteOut.write(dataFlowEdge.indexOrCountTertiary & 0xFF);
            byteOut.write(dataFlowEdge.indexOrCountQuaternary & 0xFF);
        }

        return byteOut.toByteArray();
    }

    private int labelIndexForBci(DataFlowGraphEmitter.DataFlowGraph dataFlowGraph, Map<Integer, Integer> map, int count) {
        return map.computeIfAbsent(count, integer -> {
            int countAlt = dataFlowGraph.countUnderLock(1);
            if (countAlt >= 0) {
                dataFlowGraph.entries.get(countAlt).seedValue = integer.intValue();
                dataFlowGraph.entries.get(countAlt).indexOrCountQuaternary = 0;
            }

            return countAlt;
        });
    }

    public String usedByEmitAotCoreBody(ClassMetadataEntry classEntry, MethodAccessFlags methodEntry, NativeCompilationSession nativeCompilationSession, NativeSourceShardManager nativeSourceShardManager, NativeVmCommonUtils nativeVmCommonUtils, Frame<BasicValue>[] frame, String text) {
        MethodNode methodNode = methodEntry.getMethodNode();
        Type type = Type.getReturnType(methodEntry.getMethodDescriptor());
        Type[] types = Type.getArgumentTypes(methodEntry.getMethodDescriptor());
        if (methodNode.instructions.size() >= 3 && methodNode.instructions.size() <= 500 && this.isEligibleMethodOrInsn(methodNode, type, types)) {
            DataFlowGraphEmitter.DataFlowGraph dataFlowGraph = this.buildInstructionMap(methodNode, frame);
            if (dataFlowGraph != null && !dataFlowGraph.entries.isEmpty()) {
                byte[] bytes = this.toBytes(dataFlowGraph);
                if (bytes == null) {
                    LONG_COUNTER_SECONDARY.incrementAndGet();
                    return null;
                } else {
                    int count = METHOD_COUNTER.getAndIncrement();
                    byte[] bytesAlt = this.flag ? VmCryptoPrimitives.computeXteaCtrCryptPayload(bytes, this.seedValue, count) : bytes;
                    boolean flagAlt = methodEntry.isStaticFlag();
                    String textAlt = this.emitJniEntryHeader(text, bytesAlt, count, dataFlowGraph, type, types, flagAlt, bytes);
                    LONG_COUNTER.incrementAndGet();
                    return textAlt;
                }
            } else {
                LONG_COUNTER_SECONDARY.incrementAndGet();
                return null;
            }
        } else {
            LONG_COUNTER_SECONDARY.incrementAndGet();
            return null;
        }
    }

    private int popLastInt(int[] values, int count) {
        if (count <= 0) {
            return -1;
        }

        int countAlt = values[count - 1];
        values[count - 1] = -1;
        return countAlt;
    }

    static class DataFlowNode {
        int indexOrCount;
        int indexOrCountTertiary;
        List<Integer> entriesSecondary;
        List<Integer> entries;
        long seedValue;
        int indexOrCountSecondary;
        int indexOrCountQuaternary = 1;

        DataFlowNode() {
            this.entries = new ArrayList<>(4);
            this.entriesSecondary = new ArrayList<>(4);
            this.seedValue = 0L;
            this.indexOrCountTertiary = 0;
        }
    }

    static class DataFlowGraph {
        List<DataFlowGraphEmitter.DataFlowEdge> entriesSecondary;
        List<DataFlowGraphEmitter.DataFlowNode> entries = new ArrayList<>();

        DataFlowGraph() {
            this.entriesSecondary = new ArrayList<>();
        }

        int addIntEntry(int count, int countAlt, int count2) {
            if (this.entriesSecondary.size() >= 1024) {
                return -1;
            } else if (count >= 0 && countAlt >= 0) {
                DataFlowGraphEmitter.DataFlowEdge dataFlowEdge = new DataFlowGraphEmitter.DataFlowEdge();
                dataFlowEdge.indexOrCountSecondary = this.entriesSecondary.size();
                dataFlowEdge.indexOrCount = countAlt;
                dataFlowEdge.indexOrCountTertiary = count2;
                this.entriesSecondary.add(dataFlowEdge);
                this.entries.get(count).entriesSecondary.add(dataFlowEdge.indexOrCountSecondary);
                this.entries.get(countAlt).entries.add(dataFlowEdge.indexOrCountSecondary);
                return dataFlowEdge.indexOrCountSecondary;
            } else {
                return -1;
            }
        }

        int countUnderLock(int count) {
            if (this.entries.size() >= 256) {
                return -1;
            }

            DataFlowGraphEmitter.DataFlowNode dataFlowNode = new DataFlowGraphEmitter.DataFlowNode();
            dataFlowNode.indexOrCount = this.entries.size();
            dataFlowNode.indexOrCountSecondary = count;
            this.entries.add(dataFlowNode);
            return dataFlowNode.indexOrCount;
        }
    }

    static class DataFlowEdge {
        int indexOrCount;
        int indexOrCountTertiary;
        int indexOrCountSecondary;
        int indexOrCountQuaternary;
    }

}
