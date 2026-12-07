package dev.aide.pass.constenc;

import dev.aide.Main;
import dev.aide.model.ClassEntryConsumer;
import dev.aide.model.ClassMetadataEntry;
import org.objectweb.asm.*;

import java.util.Collections;
import java.util.List;

import static org.objectweb.asm.Opcodes.*;

public class EncryptionServiceGenerator {
    private static final long PACK_XOR = -8306560040656073257L;
    private static final String INT_CACHE_TAG = "intCacheTag";
    private static final int TOKEN_META_INIT_CHUNK = 256;
    private static final int CLASS_NAME_INIT_CHUNK = 256;
    private static final int CLASS_KEY_INIT_CHUNK = 64;
    private static final String CHUNK_HELPER_MARKER = "__AIDE_CONSTENCRYPT_CHUNK__";
    private static final int NEVER_CACHE_INIT_CHUNK = 256;
    private static final String LONG_CACHE_PRESENT = "longCachePresent";
    private static final String STR_CACHE_PRESENT = "strCachePresent";
    private static final long PACK_ADD = -3335678366873096957L;
    private static final String STR_CACHE_TAG = "strCacheTag";
    private static final String STR_CACHE_FIELD = "strCache";
    private static final long TOKEN_XOR = -4658895280553007687L;
    private static final int CLASS_COOKIE_INIT_CHUNK = 256;
    private static final String INT_CACHE_FIELD = "intCache";
    private static final String LONG_CACHE_TAG = "longCacheTag";
    private static final String INT_CACHE_PRESENT = "intCachePresent";
    private static final String LONG_CACHE_FIELD = "longCache";
    private static final long TOKEN_ADD = -7723592293110705685L;
    private final List<String> entriesTertiary;
    private final List<String> entriesQuaternary;
    private final List<ConstantTokenEntry> tokenEntry;
    private final List<long[]> entries;
    private final ClassEntryConsumer stateValue;
    private final List<Long> entriesSecondary;
    private final long[] seedWords;
    private final EncryptionLevel encryptionLevel;
    private final String nameOrTag;
    private final boolean android;

    public EncryptionServiceGenerator(String text,
                                      ClassEntryConsumer classEntryConsumer,
                                      List<long[]> list,
                                      List<Long> listAlt,
                                      List<String> listNext,
                                      long[] longArray,
                                      List<ConstantTokenEntry> listCur,
                                      EncryptionLevel encryptionLevelAlt,
                                      List<String> listPrev,
                                      boolean android
    ) {
        this.nameOrTag = text;
        this.stateValue = classEntryConsumer;
        this.entries = list;
        this.entriesSecondary = listAlt == null ? repeatConstant(list) : listAlt;
        this.entriesTertiary = listNext;
        this.tokenEntry = listCur == null ? Collections.emptyList() : listCur;
        this.seedWords = longArray;
        this.encryptionLevel = encryptionLevelAlt == null ? EncryptionLevel.HEAVY : encryptionLevelAlt;
        this.entriesQuaternary = listPrev == null ? Collections.emptyList() : listPrev;
        this.android = android;
    }


    private static int computeMixedHashInt(String text, String textAlt, int count, boolean flag, boolean flagAlt) {
        String[] strings = textAlt.split("\\*", -1);
        int countAlt = count;

        for (int idx = 0; idx < strings.length; idx++) {
            String textNext = strings[idx];
            if (idx == 0 && flag && !text.startsWith(textNext, countAlt)) {
                int intSlot = text.indexOf(textNext, countAlt);
                if (intSlot < 0) {
                    return -1;
                }

                countAlt = intSlot + textNext.length();
            } else if (idx == 0 && !flag) {
                int countNext = text.indexOf(textNext, countAlt);
                if (countNext < 0) {
                    return -1;
                }

                countAlt = countNext + textNext.length();
            } else if (idx == strings.length - 1 && flagAlt) {
                if (!text.endsWith(textNext)) {
                    return -1;
                }

                int countCur = text.lastIndexOf(textNext);
                if (countCur < countAlt) {
                    return -1;
                }

                countAlt = countCur + textNext.length();
            } else {
                int countPrev = text.indexOf(textNext, countAlt);
                if (countPrev < 0) {
                    return -1;
                }

                if (text.substring(countAlt, countPrev).indexOf(47) >= 0) {
                    return -1;
                }

                countAlt = countPrev + textNext.length();
            }
        }

        return countAlt - textAlt.length();
    }

    private static List<Long> repeatConstant(List<long[]> items) {
        int intSize = items == null ? 0 : items.size();
        return Collections.nCopies(intSize, 0L);
    }

    private static boolean checkThresholdOrCondition(String text, String textAlt) {
        if (textAlt != null && !textAlt.isEmpty()) {
            String[] strings = textAlt.split("\\*\\*", -1);
            int intCount = 0;

            for (int idx = 0; idx < strings.length; idx++) {
                String textNext = strings[idx];
                if (!textNext.isEmpty()) {
                    int len = computeMixedHashInt(text, textNext, intCount, idx == 0, idx == strings.length - 1);
                    if (len < 0) {
                        return false;
                    }

                    intCount = len + textNext.length();
                }
            }

            return true;
        } else {
            return false;
        }
    }

    private void injectVerifyCallerSlice(MethodVisitor visitor, int count, int countArg, int count2, int count3, int count4, int count5, int count6, int count7) {
        visitor.visitVarInsn(21, count3);
        visitor.visitMethodInsn(184, this.nameOrTag, "verifyCaller", "(I)V", false);
        visitor.visitVarInsn(21, countArg);
        visitor.visitVarInsn(21, count2);
        visitor.visitInsn(7);
        visitor.visitInsn(96);
        visitor.visitMethodInsn(184, this.nameOrTag, "copyRvaSlice", "(II)[B", false);
        visitor.visitVarInsn(58, count);
        visitor.visitVarInsn(21, count2);
        visitor.visitIntInsn(188, 8);
        visitor.visitVarInsn(58, count5);
        visitor.visitVarInsn(25, count);
        visitor.visitInsn(7);
        visitor.visitVarInsn(25, count5);
        visitor.visitInsn(3);
        visitor.visitVarInsn(21, count2);
        visitor.visitMethodInsn(184, "java/lang/System", "arraycopy", "(Ljava/lang/Object;ILjava/lang/Object;II)V", false);
        visitor.visitFieldInsn(178, this.nameOrTag, "classKeys", "[[J");
        visitor.visitVarInsn(21, count3);
        visitor.visitInsn(50);
        visitor.visitVarInsn(58, count6);
        visitor.visitVarInsn(21, count3);
        visitor.visitVarInsn(21, count4);
        visitor.visitMethodInsn(184, this.nameOrTag, "deriveNonce", "(II)J", false);
        visitor.visitFieldInsn(178, this.nameOrTag, "classCookies", "[J");
        visitor.visitVarInsn(21, count3);
        visitor.visitInsn(47);
        visitor.visitInsn(131);
        visitor.visitMethodInsn(184, this.nameOrTag, "runtimeProbe", "()J", false);
        visitor.visitInsn(131);
        visitor.visitVarInsn(55, count7);
        if (this.encryptionLevel.mbaLayer()) {
            visitor.visitVarInsn(25, count5);
            visitor.visitInsn(3);
            visitor.visitVarInsn(21, count2);
            visitor.visitVarInsn(25, count6);
            visitor.visitVarInsn(22, count7);
            visitor.visitMethodInsn(184, this.nameOrTag, "mbaInverse", "([BII[JJ)V", false);
        }

        visitor.visitVarInsn(25, count5);
        visitor.visitInsn(3);
        visitor.visitVarInsn(21, count2);
        visitor.visitVarInsn(25, count6);
        visitor.visitVarInsn(22, count7);
        visitor.visitMethodInsn(184, this.nameOrTag, "xteaCTRTransform", "([BII[JJ)V", false);
    }

    private void newStringProbeRef(ClassWriter writer) {
        this.injectUnpackMix(writer);
        this.injectSecurityCheck(writer, "p0", "(J)Ljava/lang/String;", "decryptString", "([BIIII)Ljava/lang/String;", true, true, ConstantTokenKind.STRING.ordinal());
        this.injectSecurityCheck(writer, "p1", "(J)I", "decryptInt", "([BIII)I", false, false, ConstantTokenKind.INT.ordinal());
        this.injectSecurityCheck(writer, "p2", "(J)J", "decryptLong", "([BIII)J", false, false, ConstantTokenKind.LONG.ordinal());
        this.injectSecurityCheck(writer, "p3", "(J)F", "decryptFloat", "([BIII)F", false, false, ConstantTokenKind.FLOAT.ordinal());
        this.injectSecurityCheck(writer, "p4", "(J)D", "decryptDouble", "([BIII)D", false, false, ConstantTokenKind.DOUBLE.ordinal());
    }

    private boolean checkThresholdOrCondition(String text) {
        if (this.entriesQuaternary.isEmpty()) {
            return false;
        }

        if (text == null) {
            return false;
        }

        String textAlt = text.replace('.', '/');

        for (String textNext : this.entriesQuaternary) {
            if (checkThresholdOrCondition(textAlt, textNext.replace('.', '/'))) {
                return true;
            }
        }

        return false;
    }

    private void injectSecurityCheck(ClassWriter writer, String text, String textArg, String text2, String text3, boolean flag, boolean flagArg, int count) {
        MethodVisitor mv = writer.visitMethod(9, text, textArg, null, null);
        mv.visitCode();
        mv.visitVarInsn(22, 0);
        mv.visitLdcInsn(-7723592293110705685L);
        mv.visitInsn(101);
        mv.visitVarInsn(55, 2);
        mv.visitVarInsn(22, 2);
        mv.visitIntInsn(16, 17);
        mv.visitInsn(125);
        mv.visitVarInsn(22, 2);
        mv.visitIntInsn(16, 47);
        mv.visitInsn(121);
        mv.visitInsn(129);
        mv.visitLdcInsn(-4658895280553007687L);
        mv.visitInsn(131);
        mv.visitVarInsn(55, 2);
        mv.visitVarInsn(22, 2);
        mv.visitLdcInsn(268435455L);
        mv.visitInsn(127);
        mv.visitInsn(136);
        mv.visitVarInsn(54, 4);
        mv.visitVarInsn(22, 2);
        mv.visitIntInsn(16, 28);
        mv.visitInsn(125);
        mv.visitLdcInsn(15L);
        mv.visitInsn(127);
        mv.visitInsn(136);
        mv.visitLdcInsn(count);
        Label label = new Label();
        mv.visitJumpInsn(159, label);
        mv.visitTypeInsn(187, "java/lang/SecurityException");
        mv.visitInsn(89);
        mv.visitLdcInsn("Invalid token type");
        mv.visitMethodInsn(183, "java/lang/SecurityException", Main.runtimeMemberNames[1], "(Ljava/lang/String;)V", false);
        mv.visitInsn(191);
        mv.visitLabel(label);
        mv.visitVarInsn(22, 2);
        mv.visitIntInsn(16, 32);
        mv.visitInsn(125);
        mv.visitInsn(136);
        mv.visitVarInsn(54, 5);
        mv.visitFieldInsn(178, this.nameOrTag, "tokenMeta", "[[I");
        mv.visitVarInsn(21, 4);
        mv.visitInsn(50);
        mv.visitVarInsn(58, 6);
        mv.visitVarInsn(25, 6);
        mv.visitInsn(3);
        mv.visitInsn(46);
        mv.visitLdcInsn(count);
        Label labelAlt = new Label();
        mv.visitJumpInsn(159, labelAlt);
        mv.visitTypeInsn(187, "java/lang/SecurityException");
        mv.visitInsn(89);
        mv.visitLdcInsn("Token metadata mismatch");
        mv.visitMethodInsn(183, "java/lang/SecurityException", Main.runtimeMemberNames[1], "(Ljava/lang/String;)V", false);
        mv.visitInsn(191);
        mv.visitLabel(labelAlt);
        mv.visitVarInsn(25, 6);
        mv.visitIntInsn(16, 5);
        mv.visitInsn(46);
        mv.visitVarInsn(21, 5);
        Label labelNext = new Label();
        mv.visitJumpInsn(159, labelNext);
        mv.visitTypeInsn(187, "java/lang/SecurityException");
        mv.visitInsn(89);
        mv.visitLdcInsn("Token guard mismatch");
        mv.visitMethodInsn(183, "java/lang/SecurityException", Main.runtimeMemberNames[1], "(Ljava/lang/String;)V", false);
        mv.visitInsn(191);
        mv.visitLabel(labelNext);
        mv.visitVarInsn(25, 6);
        mv.visitInsn(4);
        mv.visitInsn(46);
        mv.visitVarInsn(54, 7);
        mv.visitVarInsn(25, 6);
        mv.visitInsn(5);
        mv.visitInsn(46);
        mv.visitVarInsn(54, 8);
        mv.visitVarInsn(25, 6);
        mv.visitInsn(6);
        mv.visitInsn(46);
        mv.visitVarInsn(54, 9);
        mv.visitVarInsn(25, 6);
        mv.visitInsn(7);
        mv.visitInsn(46);
        mv.visitVarInsn(54, 10);
        mv.visitInsn(1);
        mv.visitVarInsn(21, 7);
        if (flag) {
            mv.visitVarInsn(21, 8);
        }

        mv.visitVarInsn(21, 9);
        mv.visitVarInsn(21, 10);
        mv.visitMethodInsn(184, this.nameOrTag, text2, text3, false);
        switch (textArg.substring(textArg.indexOf(41) + 1)) {
            case "Ljava/lang/String;":
                mv.visitInsn(176);
                break;
            case "I":
                mv.visitInsn(172);
                break;
            case "J":
                mv.visitInsn(173);
                break;
            case "F":
                mv.visitInsn(174);
                break;
            case "D":
                mv.visitInsn(175);
                break;
            default:
                throw new IllegalStateException("unsupported return: " + textArg);
        }

        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private void injectProbePropertyRef(MethodVisitor visitor, String text, int count) {
        visitor.visitVarInsn(22, count);
        visitor.visitLdcInsn(text);
        visitor.visitMethodInsn(184, this.nameOrTag, "probeProperty", "(Ljava/lang/String;)J", false);
        visitor.visitInsn(131);
        visitor.visitVarInsn(55, count);
    }

    private void emitMethodCallAndMore(MethodVisitor visitor, int count, int countArg, int count2, int count3, int count4) {
        visitor.visitInsn(3);
        visitor.visitVarInsn(54, 11);

        for (int idx = 0; idx < 4; idx++) {
            int countAlt = switch (idx) {
                case 0 -> countArg;
                case 1 -> count2;
                case 2 -> count3;
                default -> count4;
            };
            visitor.visitVarInsn(21, 11);
            visitor.visitVarInsn(21, countAlt);
            visitor.visitVarInsn(21, count);
            visitor.visitLdcInsn(idx);
            visitor.visitMethodInsn(184, this.nameOrTag, "mbaSelectMask", "(II)I", false);
            visitor.visitInsn(126);
            visitor.visitInsn(128);
            visitor.visitVarInsn(54, 11);
        }

        visitor.visitVarInsn(21, 11);
        this.emitLdcMask(visitor);
        visitor.visitInsn(172);
        visitor.visitMaxs(0, 0);
        visitor.visitEnd();
    }

    private void injectMbaInverse(ClassWriter writer) {
        MethodVisitor mv = writer.visitMethod(10, "mbaInverse", "([BII[JJ)V", null, null);
        mv.visitCode();
        mv.visitVarInsn(25, 3);
        mv.visitInsn(3);
        mv.visitInsn(47);
        mv.visitVarInsn(22, 4);
        mv.visitIntInsn(16, 17);
        mv.visitInsn(121);
        mv.visitVarInsn(22, 4);
        mv.visitIntInsn(16, 47);
        mv.visitInsn(125);
        mv.visitInsn(129);
        mv.visitInsn(131);
        mv.visitVarInsn(55, 6);
        mv.visitVarInsn(25, 3);
        mv.visitInsn(4);
        mv.visitInsn(47);
        mv.visitVarInsn(22, 4);
        mv.visitIntInsn(16, 41);
        mv.visitInsn(121);
        mv.visitVarInsn(22, 4);
        mv.visitIntInsn(16, 23);
        mv.visitInsn(125);
        mv.visitInsn(129);
        mv.visitInsn(131);
        mv.visitVarInsn(55, 8);
        mv.visitVarInsn(22, 6);
        mv.visitLdcInsn(255L);
        mv.visitInsn(127);
        mv.visitInsn(136);
        mv.visitVarInsn(54, 10);
        mv.visitVarInsn(22, 6);
        mv.visitIntInsn(16, 16);
        mv.visitInsn(125);
        mv.visitLdcInsn(255L);
        mv.visitInsn(127);
        mv.visitInsn(136);
        mv.visitVarInsn(54, 11);
        mv.visitVarInsn(22, 8);
        mv.visitIntInsn(16, 8);
        mv.visitInsn(125);
        mv.visitLdcInsn(255L);
        mv.visitInsn(127);
        mv.visitInsn(136);
        mv.visitVarInsn(54, 12);
        mv.visitVarInsn(22, 8);
        mv.visitIntInsn(16, 32);
        mv.visitInsn(125);
        mv.visitLdcInsn(255L);
        mv.visitInsn(127);
        mv.visitInsn(136);
        mv.visitVarInsn(54, 13);
        mv.visitInsn(3);
        mv.visitVarInsn(54, 14);
        Label label = new Label();
        Label labelAlt = new Label();
        mv.visitLabel(label);
        mv.visitVarInsn(21, 14);
        mv.visitVarInsn(21, 2);
        mv.visitJumpInsn(162, labelAlt);
        mv.visitVarInsn(21, 10);
        mv.visitVarInsn(21, 14);
        mv.visitLdcInsn(55);
        mv.visitInsn(104);
        mv.visitInsn(96);
        mv.visitVarInsn(21, 11);
        mv.visitVarInsn(21, 14);
        mv.visitInsn(5);
        mv.visitInsn(120);
        mv.visitInsn(130);
        mv.visitInsn(130);
        mv.visitVarInsn(21, 12);
        mv.visitVarInsn(21, 14);
        mv.visitInsn(4);
        mv.visitInsn(124);
        mv.visitInsn(96);
        mv.visitInsn(130);
        mv.visitVarInsn(21, 13);
        mv.visitVarInsn(21, 14);
        mv.visitLdcInsn(109);
        mv.visitInsn(104);
        mv.visitInsn(130);
        mv.visitInsn(130);
        mv.visitVarInsn(54, 15);
        mv.visitVarInsn(25, 0);
        mv.visitVarInsn(21, 1);
        mv.visitVarInsn(21, 14);
        mv.visitInsn(96);
        mv.visitInsn(51);
        mv.visitLdcInsn(255);
        mv.visitInsn(126);
        mv.visitVarInsn(21, 15);
        mv.visitInsn(6);
        mv.visitInsn(124);
        mv.visitLdcInsn(255);
        mv.visitInsn(126);
        mv.visitVarInsn(22, 6);
        mv.visitVarInsn(22, 8);
        mv.visitInsn(131);
        mv.visitVarInsn(21, 14);
        mv.visitInsn(133);
        mv.visitLdcInsn(2654435769L);
        mv.visitInsn(105);
        mv.visitInsn(131);
        mv.visitInsn(136);
        mv.visitVarInsn(21, 14);
        mv.visitMethodInsn(184, this.nameOrTag, "mbaXor8Masked", "(IIII)I", false);
        mv.visitVarInsn(21, 15);
        mv.visitLdcInsn(255);
        mv.visitInsn(126);
        mv.visitInsn(100);
        mv.visitLdcInsn(255);
        mv.visitInsn(126);
        mv.visitInsn(145);
        mv.visitVarInsn(54, 16);
        mv.visitVarInsn(25, 0);
        mv.visitVarInsn(21, 1);
        mv.visitVarInsn(21, 14);
        mv.visitInsn(96);
        mv.visitVarInsn(21, 16);
        mv.visitInsn(145);
        mv.visitInsn(84);
        mv.visitIincInsn(14, 1);
        mv.visitJumpInsn(167, label);
        mv.visitLabel(labelAlt);
        mv.visitInsn(177);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private void injectUnpackMix(ClassWriter writer) {
        MethodVisitor mv = writer.visitMethod(10, "unpack$mix", "(J)J", null, null);
        mv.visitCode();
        mv.visitVarInsn(22, 0);
        mv.visitLdcInsn(-7046029254386353131L);
        mv.visitInsn(105);
        mv.visitVarInsn(55, 2);
        mv.visitVarInsn(22, 2);
        mv.visitVarInsn(22, 2);
        mv.visitIntInsn(16, 33);
        mv.visitInsn(125);
        mv.visitInsn(131);
        mv.visitLdcInsn(-49064778989728563L);
        mv.visitInsn(105);
        mv.visitVarInsn(55, 2);
        mv.visitVarInsn(22, 2);
        mv.visitVarInsn(22, 2);
        mv.visitIntInsn(16, 33);
        mv.visitInsn(125);
        mv.visitInsn(131);
        mv.visitLdcInsn(-4265267296055464877L);
        mv.visitInsn(105);
        mv.visitVarInsn(55, 2);
        mv.visitVarInsn(22, 2);
        mv.visitVarInsn(22, 2);
        mv.visitIntInsn(16, 33);
        mv.visitInsn(125);
        mv.visitInsn(131);
        mv.visitInsn(173);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private void emitFieldAccessAndMore(ClassWriter writer) {
        MethodVisitor mv = writer.visitMethod(42, "ensureInitialized", "()V", null, null);
        mv.visitCode();
        mv.visitFieldInsn(178, this.nameOrTag, "initialized", "Z");
        Label label = new Label();
        mv.visitJumpInsn(154, label);
        if (this.encryptionLevel.cacheEnabled()) {
            mv.visitFieldInsn(178, this.nameOrTag, "tokenMeta", "[[I");
            mv.visitInsn(190);
            mv.visitInsn(4);
            mv.visitInsn(96);
            mv.visitVarInsn(54, 0);
            mv.visitVarInsn(21, 0);
            mv.visitTypeInsn(189, "java/lang/String");
            mv.visitFieldInsn(179, this.nameOrTag, "strCache", "[Ljava/lang/String;");
            mv.visitVarInsn(21, 0);
            mv.visitIntInsn(188, 11);
            mv.visitFieldInsn(179, this.nameOrTag, "strCacheTag", "[J");
            mv.visitVarInsn(21, 0);
            mv.visitIntInsn(188, 4);
            mv.visitFieldInsn(179, this.nameOrTag, "strCachePresent", "[Z");
            mv.visitVarInsn(21, 0);
            mv.visitIntInsn(188, 10);
            mv.visitFieldInsn(179, this.nameOrTag, "intCache", "[I");
            mv.visitVarInsn(21, 0);
            mv.visitIntInsn(188, 11);
            mv.visitFieldInsn(179, this.nameOrTag, "intCacheTag", "[J");
            mv.visitVarInsn(21, 0);
            mv.visitIntInsn(188, 4);
            mv.visitFieldInsn(179, this.nameOrTag, "intCachePresent", "[Z");
            mv.visitVarInsn(21, 0);
            mv.visitIntInsn(188, 11);
            mv.visitFieldInsn(179, this.nameOrTag, "longCache", "[J");
            mv.visitVarInsn(21, 0);
            mv.visitIntInsn(188, 11);
            mv.visitFieldInsn(179, this.nameOrTag, "longCacheTag", "[J");
            mv.visitVarInsn(21, 0);
            mv.visitIntInsn(188, 4);
            mv.visitFieldInsn(179, this.nameOrTag, "longCachePresent", "[Z");
        }

        mv.visitInsn(4);
        mv.visitFieldInsn(179, this.nameOrTag, "initialized", "Z");
        mv.visitLabel(label);
        mv.visitInsn(177);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private void emitAccessorMethodAlt(ClassWriter writer) {
        MethodVisitor mv = writer.visitMethod(8, Main.runtimeMemberNames[0], Main.runtimeMemberNames[2], null, null);
        mv.visitCode();
        mv.visitInsn(3);
        mv.visitFieldInsn(179, this.nameOrTag, "initialized", "Z");
        int intSize = this.entries.size();
        mv.visitLdcInsn(intSize);
        mv.visitTypeInsn(189, "[J");
        mv.visitFieldInsn(179, this.nameOrTag, "classKeys", "[[J");
        mv.visitLdcInsn(intSize);
        mv.visitIntInsn(188, 11);
        mv.visitFieldInsn(179, this.nameOrTag, "classCookies", "[J");
        int len = this.tokenEntry.size();
        mv.visitLdcInsn(len);
        mv.visitTypeInsn(189, "[I");
        mv.visitFieldInsn(179, this.nameOrTag, "tokenMeta", "[[I");
        mv.visitLdcInsn(intSize);
        mv.visitTypeInsn(189, "java/lang/String");
        mv.visitFieldInsn(179, this.nameOrTag, "classNames", "[Ljava/lang/String;");
        mv.visitLdcInsn(intSize);
        mv.visitIntInsn(188, 4);
        mv.visitFieldInsn(179, this.nameOrTag, "neverCacheClass", "[Z");
        this.emitChunkedNames(mv, "K", "classKeys", "[[J", intSize, 64, this::emitVarAccessAndMoreAlt);
        this.emitChunkedNames(mv, "C", "classCookies", "[J", intSize, 256, this::emitVarAccessAndMore);
        this.emitChunkedNames(mv, "T", "tokenMeta", "[[I", len, 256, this::emitRangeAlt);
        this.emitChunkedNames(mv, "N", "classNames", "[Ljava/lang/String;", intSize, 256, this::emitRange);
        this.emitChunkedNames(mv, "X", "neverCacheClass", "[Z", intSize, 256, this::emitRangeSecondary);
        mv.visitInsn(177);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    public void emitGeneratedClass() {
        ClassWriter cw = new ClassWriter(3);
        cw.visit(52, 17, this.nameOrTag, null, Main.runtimeMemberNames[7], null);
        this.injectRvaDataInit(cw);
        this.emitAccessorMethodAlt(cw);
        this.emitAccessorMethod(cw);
        this.emitMethodCallAndMoreExtended(cw);
        this.emitFieldAccessAndMore(cw);
        this.injectCopyRvaSlice(cw);
        this.emitMethodCallAndMore(cw);
        this.injectAllProbes(cw);
        this.emitByteArrayAccessor(cw);
        this.injectMbaSelectMask(cw);
        this.emitVarAccessAndMore(cw);
        this.injectMbaAdd8Blend(cw);
        this.injectMbaSub8Blend(cw);
        this.injectMbaXor8Masked(cw);
        if (this.encryptionLevel.useXtea()) {
            this.injectXteaCtrTransform(cw);
            this.emitVarAccessAndMoreAlt(cw);
        } else {
            this.emitByteArraySliceAccessor(cw);
        }

        if (this.encryptionLevel.mbaLayer()) {
            this.injectMbaInverse(cw);
        }

        this.injectDecryptInt(cw);
        this.emitFieldAccessAndMoreSecondary(cw);
        this.emitMethodCallAndMoreSecondary(cw);
        this.emitMethodCallAndMoreAlt(cw);
        this.emitMethodCallAndMoreHelper(cw);
        this.newStringProbeRef(cw);
        cw.visitEnd();
        byte[] rawBytes = cw.toByteArray();
        this.stateValue.computeConsumeClassEntry(this.nameOrTag, new ClassMetadataEntry(new ClassReader(rawBytes), true, rawBytes));
    }

    private long computeMixedHashLong() {
        long seed = -3750763034362895579L;

        for (String text : this.entriesTertiary) {
            String textAlt = text.replace('/', '.');

            for (int idx = 0; idx < textAlt.length(); idx++) {
                seed ^= textAlt.charAt(idx) & 255L;
                seed *= 1099511628211L;
            }

            seed ^= 255L;
            seed *= 1099511628211L;
        }

        return seed;
    }

    private void injectProbeEnv(ClassWriter writer) {
        MethodVisitor mv = writer.visitMethod(10, "probeEnv", "(Ljava/lang/String;)J", null, null);
        mv.visitCode();
        Label label = new Label();
        Label labelAlt = new Label();
        Label labelNext = new Label();
        mv.visitTryCatchBlock(label, labelAlt, labelNext, "java/lang/Throwable");
        mv.visitLabel(label);
        mv.visitVarInsn(25, 0);
        mv.visitMethodInsn(184, "java/lang/System", "getenv", "(Ljava/lang/String;)Ljava/lang/String;", false);
        mv.visitMethodInsn(184, this.nameOrTag, "probeText", "(Ljava/lang/String;)J", false);
        mv.visitLabel(labelAlt);
        mv.visitInsn(173);
        mv.visitLabel(labelNext);
        mv.visitVarInsn(58, 1);
        mv.visitInsn(9);
        mv.visitInsn(173);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private void injectMbaAdd8Blend(ClassWriter writer) {
        MethodVisitor mv = writer.visitMethod(10, "mbaAdd8Blend", "(III)I", null, null);
        mv.visitCode();
        mv.visitVarInsn(21, 0);
        this.emitLdcMask(mv);
        mv.visitVarInsn(54, 4);
        mv.visitVarInsn(21, 1);
        this.emitLdcMask(mv);
        mv.visitVarInsn(54, 5);
        mv.visitVarInsn(21, 2);
        mv.visitVarInsn(21, 2);
        mv.visitIntInsn(16, 5);
        mv.visitInsn(124);
        mv.visitInsn(130);
        mv.visitInsn(6);
        mv.visitInsn(126);
        mv.visitVarInsn(54, 6);
        mv.visitVarInsn(21, 4);
        mv.visitVarInsn(21, 5);
        mv.visitInsn(130);
        mv.visitVarInsn(21, 4);
        mv.visitVarInsn(21, 5);
        mv.visitInsn(126);
        mv.visitInsn(4);
        mv.visitInsn(120);
        mv.visitInsn(96);
        this.emitLdcMask(mv);
        mv.visitVarInsn(54, 7);
        mv.visitVarInsn(21, 4);
        mv.visitVarInsn(21, 5);
        mv.visitInsn(128);
        mv.visitVarInsn(21, 4);
        mv.visitVarInsn(21, 5);
        mv.visitInsn(126);
        mv.visitInsn(96);
        this.emitLdcMask(mv);
        mv.visitVarInsn(54, 8);
        mv.visitVarInsn(21, 4);
        mv.visitVarInsn(21, 5);
        mv.visitInsn(2);
        mv.visitInsn(130);
        this.emitLdcMask(mv);
        mv.visitInsn(100);
        mv.visitInsn(4);
        mv.visitInsn(100);
        this.emitLdcMask(mv);
        mv.visitVarInsn(54, 9);
        mv.visitVarInsn(21, 4);
        mv.visitVarInsn(21, 5);
        mv.visitInsn(96);
        mv.visitLdcInsn(165);
        mv.visitInsn(130);
        mv.visitLdcInsn(165);
        mv.visitInsn(130);
        this.emitLdcMask(mv);
        mv.visitVarInsn(54, 10);
        this.emitMethodCallAndMore(mv, 6, 7, 8, 9, 10);
    }

    private void injectDecryptInt(ClassWriter writer) {
        MethodVisitor mv = writer.visitMethod(9, "decryptInt", "([BIII)I", null, null);
        mv.visitCode();
        if (this.encryptionLevel.cacheEnabled()) {
            this.ensureInit(mv, 2, 3, "intCachePresent", "[Z");
            mv.visitVarInsn(54, 10);
            mv.visitVarInsn(21, 2);
            mv.visitInsn(133);
            mv.visitIntInsn(16, 32);
            mv.visitInsn(121);
            mv.visitVarInsn(21, 3);
            mv.visitInsn(133);
            mv.visitLdcInsn(4294967295L);
            mv.visitInsn(127);
            mv.visitInsn(129);
            mv.visitVarInsn(55, 11);
            Label label = new Label();
            mv.visitFieldInsn(178, this.nameOrTag, "neverCacheClass", "[Z");
            mv.visitVarInsn(21, 2);
            mv.visitInsn(51);
            mv.visitJumpInsn(154, label);
            mv.visitFieldInsn(178, this.nameOrTag, "intCachePresent", "[Z");
            mv.visitVarInsn(21, 10);
            mv.visitInsn(51);
            mv.visitJumpInsn(153, label);
            mv.visitFieldInsn(178, this.nameOrTag, "intCacheTag", "[J");
            mv.visitVarInsn(21, 10);
            mv.visitInsn(47);
            mv.visitVarInsn(22, 11);
            mv.visitInsn(148);
            mv.visitJumpInsn(154, label);
            mv.visitFieldInsn(178, this.nameOrTag, "intCache", "[I");
            mv.visitVarInsn(21, 10);
            mv.visitInsn(46);
            mv.visitInsn(172);
            mv.visitLabel(label);
        }

        mv.visitLdcInsn(4);
        mv.visitVarInsn(54, 9);
        this.injectVerifyCallerSlice(mv, 0, 1, 9, 2, 3, 4, 5, 7);
        mv.visitVarInsn(25, 4);
        mv.visitInsn(3);
        mv.visitInsn(51);
        mv.visitLdcInsn(255);
        mv.visitInsn(126);
        mv.visitIntInsn(16, 24);
        mv.visitInsn(120);
        mv.visitVarInsn(25, 4);
        mv.visitInsn(4);
        mv.visitInsn(51);
        mv.visitLdcInsn(255);
        mv.visitInsn(126);
        mv.visitIntInsn(16, 16);
        mv.visitInsn(120);
        mv.visitInsn(128);
        mv.visitVarInsn(25, 4);
        mv.visitInsn(5);
        mv.visitInsn(51);
        mv.visitLdcInsn(255);
        mv.visitInsn(126);
        mv.visitIntInsn(16, 8);
        mv.visitInsn(120);
        mv.visitInsn(128);
        mv.visitVarInsn(25, 4);
        mv.visitInsn(6);
        mv.visitInsn(51);
        mv.visitLdcInsn(255);
        mv.visitInsn(126);
        mv.visitInsn(128);
        if (this.encryptionLevel.cacheEnabled()) {
            mv.visitInsn(89);
            mv.visitVarInsn(54, 13);
            Label labelAlt = new Label();
            mv.visitFieldInsn(178, this.nameOrTag, "neverCacheClass", "[Z");
            mv.visitVarInsn(21, 2);
            mv.visitInsn(51);
            mv.visitJumpInsn(154, labelAlt);
            mv.visitFieldInsn(178, this.nameOrTag, "intCache", "[I");
            mv.visitVarInsn(21, 10);
            mv.visitVarInsn(21, 13);
            mv.visitInsn(79);
            mv.visitFieldInsn(178, this.nameOrTag, "intCacheTag", "[J");
            mv.visitVarInsn(21, 10);
            mv.visitVarInsn(22, 11);
            mv.visitInsn(80);
            mv.visitFieldInsn(178, this.nameOrTag, "intCachePresent", "[Z");
            mv.visitVarInsn(21, 10);
            mv.visitInsn(4);
            mv.visitInsn(84);
            mv.visitLabel(labelAlt);
            mv.visitVarInsn(21, 13);
        }

        mv.visitInsn(172);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private void injectGetRvaDataLegacy(ClassWriter writer) {
        MethodVisitor mv = writer.visitMethod(42, "getRvaDataLegacy", "()[B", null, null);
        mv.visitCode();
        mv.visitFieldInsn(178, this.nameOrTag, "initialized", "Z");
        Label label = new Label();
        mv.visitJumpInsn(154, label);
        mv.visitMethodInsn(184, this.nameOrTag + "$RvaData", "getData", "()[B", false);
        mv.visitMethodInsn(184, this.nameOrTag, "decryptRvaData", "([B)[B", false);
        mv.visitFieldInsn(179, this.nameOrTag, "rvaData", "[B");
        if (this.encryptionLevel.cacheEnabled()) {
            mv.visitFieldInsn(178, this.nameOrTag, "rvaData", "[B");
            mv.visitInsn(190);
            mv.visitInsn(7);
            mv.visitInsn(108);
            mv.visitInsn(4);
            mv.visitInsn(96);
            mv.visitVarInsn(54, 0);
            mv.visitVarInsn(21, 0);
            mv.visitTypeInsn(189, "java/lang/String");
            mv.visitFieldInsn(179, this.nameOrTag, "strCache", "[Ljava/lang/String;");
            mv.visitVarInsn(21, 0);
            mv.visitIntInsn(188, 11);
            mv.visitFieldInsn(179, this.nameOrTag, "strCacheTag", "[J");
            mv.visitVarInsn(21, 0);
            mv.visitIntInsn(188, 4);
            mv.visitFieldInsn(179, this.nameOrTag, "strCachePresent", "[Z");
            mv.visitVarInsn(21, 0);
            mv.visitIntInsn(188, 10);
            mv.visitFieldInsn(179, this.nameOrTag, "intCache", "[I");
            mv.visitVarInsn(21, 0);
            mv.visitIntInsn(188, 11);
            mv.visitFieldInsn(179, this.nameOrTag, "intCacheTag", "[J");
            mv.visitVarInsn(21, 0);
            mv.visitIntInsn(188, 4);
            mv.visitFieldInsn(179, this.nameOrTag, "intCachePresent", "[Z");
            mv.visitVarInsn(21, 0);
            mv.visitIntInsn(188, 11);
            mv.visitFieldInsn(179, this.nameOrTag, "longCache", "[J");
            mv.visitVarInsn(21, 0);
            mv.visitIntInsn(188, 11);
            mv.visitFieldInsn(179, this.nameOrTag, "longCacheTag", "[J");
            mv.visitVarInsn(21, 0);
            mv.visitIntInsn(188, 4);
            mv.visitFieldInsn(179, this.nameOrTag, "longCachePresent", "[Z");
        }

        mv.visitInsn(4);
        mv.visitFieldInsn(179, this.nameOrTag, "initialized", "Z");
        mv.visitLabel(label);
        mv.visitFieldInsn(178, this.nameOrTag, "rvaData", "[B");
        mv.visitInsn(176);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private void emitMethodCallAndMore(ClassWriter writer) {
        MethodVisitor mv = writer.visitMethod(10, "verifyCaller", "(I)V", null, null);
        mv.visitCode();
        EncryptionLevel.ConstantRangeMode constantRangeMode = this.encryptionLevel.callerCheck();
        if (constantRangeMode == EncryptionLevel.ConstantRangeMode.NONE) {
            mv.visitInsn(177);
            mv.visitMaxs(0, 0);
            mv.visitEnd();
        } else {
            this.emitMethodCallAndMore(mv);
            mv.visitVarInsn(21, 0);
            mv.visitInsn(3);
            Label label = new Label();
            mv.visitJumpInsn(162, label);
            mv.visitTypeInsn(187, "java/lang/SecurityException");
            mv.visitInsn(89);
            mv.visitLdcInsn("Invalid classId");
            mv.visitMethodInsn(183, "java/lang/SecurityException", Main.runtimeMemberNames[1], "(Ljava/lang/String;)V", false);
            mv.visitInsn(191);
            mv.visitLabel(label);
            mv.visitVarInsn(21, 0);
            mv.visitFieldInsn(178, this.nameOrTag, "classNames", "[Ljava/lang/String;");
            mv.visitInsn(190);
            Label labelAlt = new Label();
            mv.visitJumpInsn(161, labelAlt);
            mv.visitTypeInsn(187, "java/lang/SecurityException");
            mv.visitInsn(89);
            mv.visitLdcInsn("Invalid classId");
            mv.visitMethodInsn(183, "java/lang/SecurityException", Main.runtimeMemberNames[1], "(Ljava/lang/String;)V", false);
            mv.visitInsn(191);
            mv.visitLabel(labelAlt);
            if (constantRangeMode == EncryptionLevel.ConstantRangeMode.RANGE_ONLY) {
                mv.visitInsn(177);
                mv.visitMaxs(0, 0);
                mv.visitEnd();
            } else {
                mv.visitMethodInsn(184, "java/lang/Thread", "currentThread", "()Ljava/lang/Thread;", false);
                mv.visitMethodInsn(182, "java/lang/Thread", "getStackTrace", "()[Ljava/lang/StackTraceElement;", false);
                mv.visitVarInsn(58, 1);
                mv.visitLdcInsn(this.nameOrTag.replace('/', '.'));
                mv.visitVarInsn(58, 3);
                mv.visitInsn(3);
                mv.visitVarInsn(54, 4);
                Label labelNext = new Label();
                Label labelCur = new Label();
                Label labelPrev = new Label();
                Label labelExtra = new Label();
                mv.visitLabel(labelNext);
                mv.visitVarInsn(21, 4);
                mv.visitVarInsn(25, 1);
                mv.visitInsn(190);
                mv.visitJumpInsn(162, labelCur);
                mv.visitVarInsn(25, 1);
                mv.visitVarInsn(21, 4);
                mv.visitInsn(50);
                mv.visitMethodInsn(182, "java/lang/StackTraceElement", "getClassName", "()Ljava/lang/String;", false);
                mv.visitVarInsn(58, 5);
                mv.visitVarInsn(25, 5);
                mv.visitVarInsn(25, 3);
                mv.visitMethodInsn(182, "java/lang/String", "equals", "(Ljava/lang/Object;)Z", false);
                mv.visitJumpInsn(154, labelPrev);
                mv.visitVarInsn(25, 5);
                mv.visitLdcInsn("java.lang.Thread");
                mv.visitMethodInsn(182, "java/lang/String", "equals", "(Ljava/lang/Object;)Z", false);
                mv.visitJumpInsn(154, labelPrev);
                mv.visitInsn(3);
                mv.visitVarInsn(54, 6);
                Label labelWork = new Label();
                Label labelTemp = new Label();
                mv.visitLabel(labelWork);
                mv.visitVarInsn(21, 6);
                mv.visitFieldInsn(178, this.nameOrTag, "classNames", "[Ljava/lang/String;");
                mv.visitInsn(190);
                mv.visitJumpInsn(162, labelTemp);
                mv.visitVarInsn(25, 5);
                mv.visitFieldInsn(178, this.nameOrTag, "classNames", "[Ljava/lang/String;");
                mv.visitVarInsn(21, 6);
                mv.visitInsn(50);
                mv.visitMethodInsn(182, "java/lang/String", "equals", "(Ljava/lang/Object;)Z", false);
                mv.visitJumpInsn(154, labelExtra);
                mv.visitIincInsn(6, 1);
                mv.visitJumpInsn(167, labelWork);
                mv.visitLabel(labelTemp);
                mv.visitLabel(labelPrev);
                mv.visitIincInsn(4, 1);
                mv.visitJumpInsn(167, labelNext);
                mv.visitLabel(labelCur);
                mv.visitTypeInsn(187, "java/lang/SecurityException");
                mv.visitInsn(89);
                mv.visitLdcInsn("Caller verification failed");
                mv.visitMethodInsn(183, "java/lang/SecurityException", Main.runtimeMemberNames[1], "(Ljava/lang/String;)V", false);
                mv.visitInsn(191);
                mv.visitLabel(labelExtra);
                mv.visitInsn(177);
                mv.visitMaxs(0, 0);
                mv.visitEnd();
            }
        }
    }

    private void injectProbeClass(ClassWriter writer) {
        MethodVisitor mv = writer.visitMethod(10, "probeClass", "(Ljava/lang/String;J)J", null, null);
        mv.visitCode();
        Label label = new Label();
        Label labelAlt = new Label();
        Label labelNext = new Label();
        mv.visitTryCatchBlock(label, labelAlt, labelNext, "java/lang/Throwable");
        mv.visitLabel(label);
        mv.visitVarInsn(25, 0);
        mv.visitInsn(3);
        mv.visitMethodInsn(184, "java/lang/Thread", "currentThread", "()Ljava/lang/Thread;", false);
        mv.visitMethodInsn(182, "java/lang/Thread", "getContextClassLoader", "()Ljava/lang/ClassLoader;", false);
        mv.visitMethodInsn(184, "java/lang/Class", "forName", "(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;", false);
        mv.visitInsn(87);
        mv.visitVarInsn(22, 1);
        mv.visitLabel(labelAlt);
        mv.visitInsn(173);
        mv.visitLabel(labelNext);
        mv.visitVarInsn(58, 3);
        mv.visitInsn(9);
        mv.visitInsn(173);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private void emitRangeAlt(MethodVisitor visitor, int count, int countArg) {
        for (int idx = count; idx < countArg; idx++) {
            ConstantTokenEntry constantTokenEntry = this.tokenEntry.get(idx);
            int countAlt = constantTokenEntry.type().ordinal();
            int countNext = constantTokenEntry.classId();
            long seed = countNext >= 0 && countNext < this.entriesSecondary.size() ? this.entriesSecondary.get(countNext) : 0L;
            int len = (int) ConstantEncryptMethodVisitor.packCountersToLong(idx, countAlt, constantTokenEntry.offset(), constantTokenEntry.length(), constantTokenEntry.classId(), constantTokenEntry.constId(), seed);
            int[] lenAlt = new int[]{countAlt, constantTokenEntry.offset(), constantTokenEntry.length(), constantTokenEntry.classId(), constantTokenEntry.constId(), len};
            visitor.visitVarInsn(25, 0);
            visitor.visitLdcInsn(idx);
            visitor.visitLdcInsn(lenAlt.length);
            visitor.visitIntInsn(188, 10);

            for (int idxAlt = 0; idxAlt < lenAlt.length; idxAlt++) {
                visitor.visitInsn(89);
                visitor.visitLdcInsn(idxAlt);
                visitor.visitLdcInsn(lenAlt[idxAlt]);
                visitor.visitInsn(79);
            }

            visitor.visitInsn(83);
        }
    }

    private void emitMethodCallAndMoreAlt(ClassWriter writer) {
        MethodVisitor mv = writer.visitMethod(9, "decryptDouble", "([BIII)D", null, null);
        mv.visitCode();
        mv.visitVarInsn(25, 0);
        mv.visitVarInsn(21, 1);
        mv.visitVarInsn(21, 2);
        mv.visitVarInsn(21, 3);
        mv.visitMethodInsn(184, this.nameOrTag, "decryptLong", "([BIII)J", false);
        mv.visitMethodInsn(184, "java/lang/Double", "longBitsToDouble", "(J)D", false);
        mv.visitInsn(175);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private void emitVarAccessAndMore(ClassWriter writer) {
        MethodVisitor mv = writer.visitMethod(10, "mbaXor8Blend", "(III)I", null, null);
        mv.visitCode();
        mv.visitVarInsn(21, 0);
        this.emitLdcMask(mv);
        mv.visitVarInsn(54, 4);
        mv.visitVarInsn(21, 1);
        this.emitLdcMask(mv);
        mv.visitVarInsn(54, 5);
        mv.visitVarInsn(21, 2);
        mv.visitVarInsn(21, 2);
        mv.visitIntInsn(16, 9);
        mv.visitInsn(124);
        mv.visitInsn(130);
        mv.visitInsn(6);
        mv.visitInsn(126);
        mv.visitVarInsn(54, 6);
        mv.visitVarInsn(21, 4);
        mv.visitVarInsn(21, 5);
        mv.visitInsn(128);
        mv.visitVarInsn(21, 4);
        mv.visitVarInsn(21, 5);
        mv.visitInsn(126);
        mv.visitInsn(100);
        this.emitLdcMask(mv);
        mv.visitVarInsn(54, 7);
        mv.visitVarInsn(21, 4);
        mv.visitVarInsn(21, 5);
        mv.visitInsn(96);
        mv.visitVarInsn(21, 4);
        mv.visitVarInsn(21, 5);
        mv.visitInsn(126);
        mv.visitInsn(4);
        mv.visitInsn(120);
        mv.visitInsn(100);
        this.emitLdcMask(mv);
        mv.visitVarInsn(54, 8);
        mv.visitVarInsn(21, 4);
        mv.visitVarInsn(21, 5);
        mv.visitInsn(128);
        mv.visitVarInsn(21, 4);
        mv.visitVarInsn(21, 5);
        mv.visitInsn(126);
        mv.visitInsn(2);
        mv.visitInsn(130);
        mv.visitInsn(126);
        this.emitLdcMask(mv);
        mv.visitVarInsn(54, 9);
        mv.visitVarInsn(21, 4);
        mv.visitVarInsn(21, 5);
        mv.visitInsn(2);
        mv.visitInsn(130);
        this.emitLdcMask(mv);
        mv.visitInsn(126);
        mv.visitVarInsn(21, 4);
        mv.visitInsn(2);
        mv.visitInsn(130);
        this.emitLdcMask(mv);
        mv.visitVarInsn(21, 5);
        mv.visitInsn(126);
        mv.visitInsn(128);
        this.emitLdcMask(mv);
        mv.visitVarInsn(54, 10);
        this.emitMethodCallAndMore(mv, 6, 7, 8, 9, 10);
    }

    private void emitMethodCallAndMoreSecondary(ClassWriter writer) {
        MethodVisitor mv = writer.visitMethod(9, "decryptFloat", "([BIII)F", null, null);
        mv.visitCode();
        mv.visitVarInsn(25, 0);
        mv.visitVarInsn(21, 1);
        mv.visitVarInsn(21, 2);
        mv.visitVarInsn(21, 3);
        mv.visitMethodInsn(184, this.nameOrTag, "decryptInt", "([BIII)I", false);
        mv.visitMethodInsn(184, "java/lang/Float", "intBitsToFloat", "(I)F", false);
        mv.visitInsn(174);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private void emitLdcMask(MethodVisitor visitor) {
        visitor.visitLdcInsn(255);
        visitor.visitInsn(126);
    }

    private void ensureInit(MethodVisitor visitor, int count, int countArg, String text, String textArg) {
        visitor.visitMethodInsn(184, this.nameOrTag, "ensureInitialized", "()V", false);
        visitor.visitVarInsn(21, count);
        visitor.visitLdcInsn(1315423911);
        visitor.visitInsn(104);
        visitor.visitVarInsn(21, countArg);
        visitor.visitInsn(130);
        visitor.visitLdcInsn(Integer.MAX_VALUE);
        visitor.visitInsn(126);
        visitor.visitFieldInsn(178, this.nameOrTag, text, textArg);
        visitor.visitInsn(190);
        visitor.visitInsn(112);
    }

    private void injectAllProbes(ClassWriter writer) {
        this.emitMethodCallAndMoreStrict(writer);
        this.injectProbeText(writer);
        this.injectProbeProperty(writer);
        this.injectProbeEnv(writer);
        this.injectProbeClass(writer);
        this.injectProbeRuntimeArgs(writer);
        this.injectMixProbe(writer);
    }

    private void injectMbaSub8Blend(ClassWriter writer) {
        MethodVisitor mv = writer.visitMethod(10, "mbaSub8Blend", "(III)I", null, null);
        mv.visitCode();
        mv.visitVarInsn(21, 0);
        this.emitLdcMask(mv);
        mv.visitVarInsn(54, 4);
        mv.visitVarInsn(21, 1);
        this.emitLdcMask(mv);
        mv.visitVarInsn(54, 5);
        mv.visitVarInsn(21, 2);
        mv.visitVarInsn(21, 2);
        mv.visitIntInsn(16, 7);
        mv.visitInsn(124);
        mv.visitInsn(130);
        mv.visitInsn(6);
        mv.visitInsn(126);
        mv.visitVarInsn(54, 6);
        mv.visitVarInsn(21, 4);
        mv.visitVarInsn(21, 5);
        mv.visitInsn(130);
        mv.visitVarInsn(21, 4);
        mv.visitInsn(2);
        mv.visitInsn(130);
        this.emitLdcMask(mv);
        mv.visitVarInsn(21, 5);
        mv.visitInsn(126);
        mv.visitInsn(4);
        mv.visitInsn(120);
        mv.visitInsn(100);
        this.emitLdcMask(mv);
        mv.visitVarInsn(54, 7);
        mv.visitVarInsn(21, 4);
        mv.visitVarInsn(21, 5);
        mv.visitInsn(2);
        mv.visitInsn(130);
        this.emitLdcMask(mv);
        mv.visitInsn(96);
        mv.visitInsn(4);
        mv.visitInsn(96);
        this.emitLdcMask(mv);
        mv.visitVarInsn(54, 8);
        mv.visitVarInsn(21, 4);
        mv.visitVarInsn(21, 5);
        mv.visitInsn(100);
        mv.visitLdcInsn(60);
        mv.visitInsn(130);
        mv.visitLdcInsn(60);
        mv.visitInsn(130);
        this.emitLdcMask(mv);
        mv.visitVarInsn(54, 9);
        mv.visitVarInsn(21, 4);
        mv.visitVarInsn(21, 5);
        mv.visitInsn(2);
        mv.visitInsn(130);
        this.emitLdcMask(mv);
        mv.visitInsn(96);
        mv.visitLdcInsn(255);
        mv.visitInsn(100);
        this.emitLdcMask(mv);
        mv.visitVarInsn(54, 10);
        this.emitMethodCallAndMore(mv, 6, 7, 8, 9, 10);
    }

    private void emitRange(MethodVisitor visitor, int count, int countArg) {
        for (int idx = count; idx < countArg; idx++) {
            visitor.visitVarInsn(25, 0);
            visitor.visitLdcInsn(idx);
            String text = this.entriesTertiary.get(idx).replace('/', '.');
            visitor.visitLdcInsn(text);
            visitor.visitInsn(83);
        }
    }

    private void emitByteArrayAccessor(ClassWriter writer) {
        MethodVisitor mv = writer.visitMethod(10, "deriveNonce", "(II)J", null, null);
        mv.visitCode();
        mv.visitVarInsn(21, 0);
        mv.visitInsn(133);
        mv.visitIntInsn(16, 32);
        mv.visitInsn(121);
        mv.visitVarInsn(21, 1);
        mv.visitInsn(133);
        mv.visitLdcInsn(4294967295L);
        mv.visitInsn(127);
        mv.visitInsn(131);
        mv.visitVarInsn(55, 2);
        mv.visitVarInsn(22, 2);
        mv.visitLdcInsn(-6510615555426900571L);
        mv.visitInsn(131);
        mv.visitVarInsn(55, 4);
        mv.visitVarInsn(22, 4);
        mv.visitVarInsn(22, 4);
        mv.visitIntInsn(16, 33);
        mv.visitInsn(125);
        mv.visitInsn(131);
        mv.visitLdcInsn(-49064778989728563L);
        mv.visitInsn(105);
        mv.visitVarInsn(55, 4);
        mv.visitVarInsn(22, 4);
        mv.visitVarInsn(22, 4);
        mv.visitIntInsn(16, 33);
        mv.visitInsn(125);
        mv.visitInsn(131);
        mv.visitLdcInsn(-4265267296055464877L);
        mv.visitInsn(105);
        mv.visitVarInsn(55, 4);
        mv.visitVarInsn(22, 4);
        mv.visitVarInsn(22, 4);
        mv.visitIntInsn(16, 33);
        mv.visitInsn(125);
        mv.visitInsn(131);
        mv.visitInsn(173);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private void injectProbeEnvRef(MethodVisitor visitor, String text, int count) {
        visitor.visitVarInsn(22, count);
        visitor.visitLdcInsn(text);
        visitor.visitMethodInsn(184, this.nameOrTag, "probeEnv", "(Ljava/lang/String;)J", false);
        visitor.visitInsn(131);
        visitor.visitVarInsn(55, count);
    }

    private void probeClassConst(MethodVisitor visitor, String text, long value, int count) {
        visitor.visitVarInsn(22, count);
        visitor.visitLdcInsn(text);
        visitor.visitLdcInsn(value);
        visitor.visitMethodInsn(184, this.nameOrTag, "probeClass", "(Ljava/lang/String;J)J", false);
        visitor.visitInsn(131);
        visitor.visitVarInsn(55, count);
    }

    private void emitRangeSecondary(MethodVisitor visitor, int count, int countArg) {
        for (int idx = count; idx < countArg; idx++) {
            if (this.checkThresholdOrCondition(this.entriesTertiary.get(idx))) {
                visitor.visitVarInsn(25, 0);
                visitor.visitLdcInsn(idx);
                visitor.visitInsn(4);
                visitor.visitInsn(84);
            }
        }
    }

    private void emitMethodCallAndMoreHelper(ClassWriter writer) {
        MethodVisitor mv = writer.visitMethod(9, "decryptString", "([BIIII)Ljava/lang/String;", null, null);
        mv.visitCode();
        if (this.encryptionLevel.cacheEnabled()) {
            this.ensureInit(mv, 3, 4, "strCachePresent", "[Z");
            mv.visitVarInsn(54, 9);
            mv.visitVarInsn(21, 3);
            mv.visitInsn(133);
            mv.visitIntInsn(16, 32);
            mv.visitInsn(121);
            mv.visitVarInsn(21, 4);
            mv.visitInsn(133);
            mv.visitLdcInsn(4294967295L);
            mv.visitInsn(127);
            mv.visitInsn(129);
            mv.visitVarInsn(55, 10);
            Label label = new Label();
            mv.visitFieldInsn(178, this.nameOrTag, "neverCacheClass", "[Z");
            mv.visitVarInsn(21, 3);
            mv.visitInsn(51);
            mv.visitJumpInsn(154, label);
            mv.visitFieldInsn(178, this.nameOrTag, "strCachePresent", "[Z");
            mv.visitVarInsn(21, 9);
            mv.visitInsn(51);
            mv.visitJumpInsn(153, label);
            mv.visitFieldInsn(178, this.nameOrTag, "strCacheTag", "[J");
            mv.visitVarInsn(21, 9);
            mv.visitInsn(47);
            mv.visitVarInsn(22, 10);
            mv.visitInsn(148);
            mv.visitJumpInsn(154, label);
            mv.visitFieldInsn(178, this.nameOrTag, "strCache", "[Ljava/lang/String;");
            mv.visitVarInsn(21, 9);
            mv.visitInsn(50);
            mv.visitInsn(176);
            mv.visitLabel(label);
        }

        this.injectVerifyCallerSlice(mv, 0, 1, 2, 3, 4, 5, 6, 7);
        mv.visitTypeInsn(187, "java/lang/String");
        mv.visitInsn(89);
        mv.visitVarInsn(25, 5);
        mv.visitFieldInsn(178, "java/nio/charset/StandardCharsets", "UTF_8", "Ljava/nio/charset/Charset;");
        mv.visitMethodInsn(183, "java/lang/String", Main.runtimeMemberNames[1], "([BLjava/nio/charset/Charset;)V", false);
        mv.visitVarInsn(58, 12);
        Label labelAlt = new Label();
        mv.visitFieldInsn(178, this.nameOrTag, "neverCacheClass", "[Z");
        mv.visitVarInsn(21, 3);
        mv.visitInsn(51);
        mv.visitJumpInsn(154, labelAlt);
        mv.visitVarInsn(25, 12);
        mv.visitMethodInsn(182, "java/lang/String", "intern", "()Ljava/lang/String;", false);
        mv.visitVarInsn(58, 12);
        mv.visitLabel(labelAlt);
        if (this.encryptionLevel.cacheEnabled()) {
            Label labelNext = new Label();
            mv.visitFieldInsn(178, this.nameOrTag, "neverCacheClass", "[Z");
            mv.visitVarInsn(21, 3);
            mv.visitInsn(51);
            mv.visitJumpInsn(154, labelNext);
            mv.visitFieldInsn(178, this.nameOrTag, "strCache", "[Ljava/lang/String;");
            mv.visitVarInsn(21, 9);
            mv.visitVarInsn(25, 12);
            mv.visitInsn(83);
            mv.visitFieldInsn(178, this.nameOrTag, "strCacheTag", "[J");
            mv.visitVarInsn(21, 9);
            mv.visitVarInsn(22, 10);
            mv.visitInsn(80);
            mv.visitFieldInsn(178, this.nameOrTag, "strCachePresent", "[Z");
            mv.visitVarInsn(21, 9);
            mv.visitInsn(4);
            mv.visitInsn(84);
            mv.visitLabel(labelNext);
        }

        mv.visitVarInsn(25, 12);
        mv.visitInsn(176);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private void injectRvaDataInit(ClassWriter writer) {
        writer.visitField(10, "rvaData", "[B", null, null).visitEnd();
        writer.visitField(10, "initialized", "Z", null, null).visitEnd();
        writer.visitField(10, "probeReady", "Z", null, null).visitEnd();
        writer.visitField(10, "probeCache", "J", null, null).visitEnd();
        writer.visitField(26, "classKeys", "[[J", null, null).visitEnd();
        writer.visitField(26, "classCookies", "[J", null, null).visitEnd();
        writer.visitField(26, "tokenMeta", "[[I", null, null).visitEnd();
        writer.visitField(26, "classNames", "[Ljava/lang/String;", null, null).visitEnd();
        writer.visitField(26, "frag0", "J", null, this.seedWords[0]).visitEnd();
        writer.visitField(26, "frag1", "J", null, this.seedWords[1]).visitEnd();
        writer.visitField(26, "frag2", "J", null, this.seedWords[2]).visitEnd();
        writer.visitField(26, "frag3", "J", null, this.seedWords[3]).visitEnd();
        writer.visitField(26, "classNamesHash", "J", null, this.computeMixedHashLong()).visitEnd();
        writer.visitField(26, "neverCacheClass", "[Z", null, null).visitEnd();
        if (this.encryptionLevel.cacheEnabled()) {
            writer.visitField(10, "strCache", "[Ljava/lang/String;", null, null).visitEnd();
            writer.visitField(10, "strCacheTag", "[J", null, null).visitEnd();
            writer.visitField(10, "strCachePresent", "[Z", null, null).visitEnd();
            writer.visitField(10, "intCache", "[I", null, null).visitEnd();
            writer.visitField(10, "intCacheTag", "[J", null, null).visitEnd();
            writer.visitField(10, "intCachePresent", "[Z", null, null).visitEnd();
            writer.visitField(10, "longCache", "[J", null, null).visitEnd();
            writer.visitField(10, "longCacheTag", "[J", null, null).visitEnd();
            writer.visitField(10, "longCachePresent", "[Z", null, null).visitEnd();
        }
    }

    private void injectProbeProperty(ClassWriter writer) {
        MethodVisitor mv = writer.visitMethod(10, "probeProperty", "(Ljava/lang/String;)J", null, null);
        mv.visitCode();
        Label label = new Label();
        Label labelAlt = new Label();
        Label labelNext = new Label();
        mv.visitTryCatchBlock(label, labelAlt, labelNext, "java/lang/Throwable");
        mv.visitLabel(label);
        mv.visitVarInsn(25, 0);
        mv.visitMethodInsn(184, "java/lang/System", "getProperty", "(Ljava/lang/String;)Ljava/lang/String;", false);
        mv.visitMethodInsn(184, this.nameOrTag, "probeText", "(Ljava/lang/String;)J", false);
        mv.visitLabel(labelAlt);
        mv.visitInsn(173);
        mv.visitLabel(labelNext);
        mv.visitVarInsn(58, 1);
        mv.visitInsn(9);
        mv.visitInsn(173);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private void injectProbeText(ClassWriter writer) {
        MethodVisitor mv = writer.visitMethod(10, "probeText", "(Ljava/lang/String;)J", null, null);
        mv.visitCode();
        Label label = new Label();
        mv.visitVarInsn(25, 0);
        mv.visitJumpInsn(199, label);
        mv.visitInsn(9);
        mv.visitInsn(173);
        mv.visitLabel(label);
        mv.visitVarInsn(25, 0);
        mv.visitMethodInsn(182, "java/lang/String", "toLowerCase", "()Ljava/lang/String;", false);
        mv.visitVarInsn(58, 1);
        mv.visitInsn(9);
        mv.visitVarInsn(55, 2);
        this.emitStringContainsGuard(mv, "jdwp", -7319120206409862911L, 2);
        this.emitStringContainsGuard(mv, "xdebug", -1490172770707226863L, 2);
        this.emitStringContainsGuard(mv, "javaagent", -4248415268852406765L, 2);
        this.emitStringContainsGuard(mv, "agentlib", 4431307038065277987L, 2);
        this.emitStringContainsGuard(mv, "agentpath", 7461097675338020177L, 2);
        this.emitStringContainsGuard(mv, "frida", 9091103851876792561L, 2);
        this.emitStringContainsGuard(mv, "xposed", 5337849362964555605L, 2);
        this.emitStringContainsGuard(mv, "substrate", 5968291475647070283L, 2);
        this.emitStringContainsGuard(mv, "byteman", 2062182040566711431L, 2);
        this.emitStringContainsGuard(mv, "bytebuddy", 7170210878868562813L, 2);
        this.emitStringContainsGuard(mv, "jacoco", 8866862256409904161L, 2);
        this.emitStringContainsGuard(mv, "jprofiler", 2802840997724976081L, 2);
        this.emitStringContainsGuard(mv, "yourkit", 1274371110210954091L, 2);
        this.emitStringContainsGuard(mv, "async-profiler", 7892631666625722341L, 2);
        this.emitStringContainsGuard(mv, "jmxremote", 5327807463062050395L, 2);
        mv.visitVarInsn(22, 2);
        mv.visitInsn(9);
        mv.visitInsn(148);
        Label labelAlt = new Label();
        mv.visitJumpInsn(154, labelAlt);
        mv.visitInsn(9);
        mv.visitInsn(173);
        mv.visitLabel(labelAlt);
        mv.visitVarInsn(22, 2);
        mv.visitVarInsn(25, 1);
        mv.visitMethodInsn(182, "java/lang/String", "length", "()I", false);
        mv.visitInsn(133);
        mv.visitLdcInsn(-7046029254386353131L);
        mv.visitInsn(105);
        mv.visitInsn(131);
        mv.visitVarInsn(25, 1);
        mv.visitMethodInsn(182, "java/lang/String", "hashCode", "()I", false);
        mv.visitInsn(133);
        mv.visitInsn(131);
        mv.visitMethodInsn(184, this.nameOrTag, "mixProbe", "(J)J", false);
        mv.visitInsn(173);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private void emitMethodCallAndMoreExtended(ClassWriter writer) {
        MethodVisitor mv = writer.visitMethod(41, "getRvaData", "()[B", null, null);
        mv.visitCode();
        mv.visitMethodInsn(184, this.nameOrTag, "ensureInitialized", "()V", false);
        mv.visitIntInsn(16, 32);
        mv.visitIntInsn(188, 8);
        mv.visitVarInsn(58, 0);
        mv.visitInsn(3);
        mv.visitVarInsn(54, 1);
        Label label = new Label();
        Label labelAlt = new Label();
        mv.visitLabel(label);
        mv.visitVarInsn(21, 1);
        mv.visitIntInsn(16, 32);
        mv.visitJumpInsn(162, labelAlt);
        mv.visitVarInsn(25, 0);
        mv.visitVarInsn(21, 1);
        mv.visitFieldInsn(178, this.nameOrTag + "$RvaData", "SHELL_KEY", "J");
        mv.visitVarInsn(21, 1);
        mv.visitInsn(133);
        mv.visitLdcInsn(-7046029254386353131L);
        mv.visitInsn(105);
        mv.visitInsn(131);
        mv.visitInsn(136);
        mv.visitVarInsn(21, 1);
        mv.visitLdcInsn(93);
        mv.visitInsn(104);
        mv.visitInsn(130);
        mv.visitInsn(145);
        mv.visitInsn(84);
        mv.visitIincInsn(1, 1);
        mv.visitJumpInsn(167, label);
        mv.visitLabel(labelAlt);
        mv.visitVarInsn(25, 0);
        mv.visitInsn(176);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private void emitVarAccessAndMoreAlt(ClassWriter writer) {
        MethodVisitor mv = writer.visitMethod(10, "xteaEncryptBlock", "(J[J[B)V", null, null);
        mv.visitCode();
        mv.visitVarInsn(22, 0);
        mv.visitIntInsn(16, 32);
        mv.visitInsn(125);
        mv.visitInsn(136);
        mv.visitVarInsn(54, 4);
        mv.visitVarInsn(22, 0);
        mv.visitInsn(136);
        mv.visitVarInsn(54, 5);
        mv.visitVarInsn(25, 2);
        mv.visitInsn(3);
        mv.visitInsn(47);
        mv.visitIntInsn(16, 32);
        mv.visitInsn(125);
        mv.visitInsn(136);
        mv.visitVarInsn(54, 6);
        mv.visitVarInsn(25, 2);
        mv.visitInsn(3);
        mv.visitInsn(47);
        mv.visitInsn(136);
        mv.visitVarInsn(54, 7);
        mv.visitVarInsn(25, 2);
        mv.visitInsn(4);
        mv.visitInsn(47);
        mv.visitIntInsn(16, 32);
        mv.visitInsn(125);
        mv.visitInsn(136);
        mv.visitVarInsn(54, 8);
        mv.visitVarInsn(25, 2);
        mv.visitInsn(4);
        mv.visitInsn(47);
        mv.visitInsn(136);
        mv.visitVarInsn(54, 9);
        mv.visitInsn(3);
        mv.visitVarInsn(54, 10);
        mv.visitInsn(3);
        mv.visitVarInsn(54, 11);
        Label label = new Label();
        Label labelAlt = new Label();
        mv.visitLabel(label);
        mv.visitVarInsn(21, 11);
        mv.visitLdcInsn(this.encryptionLevel.xteaRounds());
        mv.visitJumpInsn(162, labelAlt);
        mv.visitVarInsn(21, 4);
        mv.visitVarInsn(21, 5);
        mv.visitInsn(7);
        mv.visitInsn(120);
        mv.visitVarInsn(21, 5);
        mv.visitInsn(8);
        mv.visitInsn(124);
        mv.visitInsn(130);
        mv.visitVarInsn(21, 5);
        mv.visitInsn(96);
        mv.visitVarInsn(21, 10);
        mv.visitVarInsn(21, 6);
        mv.visitInsn(96);
        mv.visitInsn(130);
        mv.visitInsn(96);
        mv.visitVarInsn(54, 4);
        mv.visitVarInsn(21, 10);
        mv.visitInsn(6);
        mv.visitInsn(126);
        mv.visitInsn(4);
        Label labelNext = new Label();
        mv.visitJumpInsn(160, labelNext);
        mv.visitVarInsn(21, 4);
        mv.visitVarInsn(21, 7);
        mv.visitVarInsn(21, 6);
        mv.visitInsn(100);
        mv.visitInsn(96);
        mv.visitVarInsn(54, 4);
        mv.visitLabel(labelNext);
        mv.visitVarInsn(21, 10);
        mv.visitInsn(6);
        mv.visitInsn(126);
        mv.visitInsn(5);
        Label labelCur = new Label();
        mv.visitJumpInsn(160, labelCur);
        mv.visitVarInsn(21, 4);
        mv.visitVarInsn(21, 8);
        mv.visitVarInsn(21, 7);
        mv.visitInsn(100);
        mv.visitInsn(96);
        mv.visitVarInsn(54, 4);
        mv.visitLabel(labelCur);
        mv.visitVarInsn(21, 10);
        mv.visitInsn(6);
        mv.visitInsn(126);
        mv.visitInsn(6);
        Label labelPrev = new Label();
        mv.visitJumpInsn(160, labelPrev);
        mv.visitVarInsn(21, 4);
        mv.visitVarInsn(21, 9);
        mv.visitVarInsn(21, 8);
        mv.visitInsn(100);
        mv.visitInsn(96);
        mv.visitVarInsn(54, 4);
        mv.visitLabel(labelPrev);
        mv.visitVarInsn(21, 10);
        mv.visitLdcInsn(-1640531527);
        mv.visitInsn(96);
        mv.visitVarInsn(54, 10);
        mv.visitVarInsn(21, 5);
        mv.visitVarInsn(21, 4);
        mv.visitInsn(7);
        mv.visitInsn(120);
        mv.visitVarInsn(21, 4);
        mv.visitInsn(8);
        mv.visitInsn(124);
        mv.visitInsn(130);
        mv.visitVarInsn(21, 4);
        mv.visitInsn(96);
        mv.visitVarInsn(21, 10);
        mv.visitVarInsn(21, 9);
        mv.visitInsn(96);
        mv.visitInsn(130);
        mv.visitInsn(96);
        mv.visitVarInsn(54, 5);
        mv.visitVarInsn(21, 10);
        mv.visitIntInsn(16, 11);
        mv.visitInsn(124);
        mv.visitInsn(6);
        mv.visitInsn(126);
        mv.visitInsn(3);
        Label labelExtra = new Label();
        mv.visitJumpInsn(160, labelExtra);
        mv.visitVarInsn(21, 5);
        mv.visitVarInsn(21, 6);
        mv.visitVarInsn(21, 9);
        mv.visitInsn(100);
        mv.visitInsn(96);
        mv.visitVarInsn(54, 5);
        mv.visitLabel(labelExtra);
        mv.visitVarInsn(21, 10);
        mv.visitIntInsn(16, 11);
        mv.visitInsn(124);
        mv.visitInsn(6);
        mv.visitInsn(126);
        mv.visitInsn(4);
        Label labelWork = new Label();
        mv.visitJumpInsn(160, labelWork);
        mv.visitVarInsn(21, 5);
        mv.visitVarInsn(21, 7);
        mv.visitVarInsn(21, 6);
        mv.visitInsn(100);
        mv.visitInsn(96);
        mv.visitVarInsn(54, 5);
        mv.visitLabel(labelWork);
        mv.visitVarInsn(21, 10);
        mv.visitIntInsn(16, 11);
        mv.visitInsn(124);
        mv.visitInsn(6);
        mv.visitInsn(126);
        mv.visitInsn(5);
        Label labelTemp = new Label();
        mv.visitJumpInsn(160, labelTemp);
        mv.visitVarInsn(21, 5);
        mv.visitVarInsn(21, 8);
        mv.visitVarInsn(21, 7);
        mv.visitInsn(100);
        mv.visitInsn(96);
        mv.visitVarInsn(54, 5);
        mv.visitLabel(labelTemp);
        mv.visitIincInsn(11, 1);
        mv.visitJumpInsn(167, label);
        mv.visitLabel(labelAlt);
        mv.visitVarInsn(25, 3);
        mv.visitInsn(3);
        mv.visitVarInsn(21, 4);
        mv.visitIntInsn(16, 24);
        mv.visitInsn(124);
        mv.visitInsn(145);
        mv.visitInsn(84);
        mv.visitVarInsn(25, 3);
        mv.visitInsn(4);
        mv.visitVarInsn(21, 4);
        mv.visitIntInsn(16, 16);
        mv.visitInsn(124);
        mv.visitInsn(145);
        mv.visitInsn(84);
        mv.visitVarInsn(25, 3);
        mv.visitInsn(5);
        mv.visitVarInsn(21, 4);
        mv.visitIntInsn(16, 8);
        mv.visitInsn(124);
        mv.visitInsn(145);
        mv.visitInsn(84);
        mv.visitVarInsn(25, 3);
        mv.visitInsn(6);
        mv.visitVarInsn(21, 4);
        mv.visitInsn(145);
        mv.visitInsn(84);
        mv.visitVarInsn(25, 3);
        mv.visitInsn(7);
        mv.visitVarInsn(21, 5);
        mv.visitIntInsn(16, 24);
        mv.visitInsn(124);
        mv.visitInsn(145);
        mv.visitInsn(84);
        mv.visitVarInsn(25, 3);
        mv.visitInsn(8);
        mv.visitVarInsn(21, 5);
        mv.visitIntInsn(16, 16);
        mv.visitInsn(124);
        mv.visitInsn(145);
        mv.visitInsn(84);
        mv.visitVarInsn(25, 3);
        mv.visitIntInsn(16, 6);
        mv.visitVarInsn(21, 5);
        mv.visitIntInsn(16, 8);
        mv.visitInsn(124);
        mv.visitInsn(145);
        mv.visitInsn(84);
        mv.visitVarInsn(25, 3);
        mv.visitIntInsn(16, 7);
        mv.visitVarInsn(21, 5);
        mv.visitInsn(145);
        mv.visitInsn(84);
        mv.visitInsn(177);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private void injectMbaXor8Masked(ClassWriter writer) {
        MethodVisitor mv = writer.visitMethod(10, "mbaXor8Masked", "(IIII)I", null, null);
        mv.visitCode();
        mv.visitVarInsn(21, 0);
        this.emitLdcMask(mv);
        mv.visitVarInsn(54, 4);
        mv.visitVarInsn(21, 1);
        this.emitLdcMask(mv);
        mv.visitVarInsn(54, 5);
        mv.visitVarInsn(21, 2);
        mv.visitVarInsn(21, 3);
        mv.visitInsn(6);
        mv.visitInsn(126);
        mv.visitInsn(6);
        mv.visitInsn(120);
        mv.visitInsn(124);
        mv.visitVarInsn(21, 3);
        mv.visitLdcInsn(157);
        mv.visitInsn(104);
        mv.visitInsn(130);
        mv.visitLdcInsn(167);
        mv.visitInsn(130);
        this.emitLdcMask(mv);
        mv.visitVarInsn(54, 6);
        mv.visitVarInsn(21, 6);
        mv.visitVarInsn(21, 2);
        mv.visitIntInsn(16, 11);
        mv.visitInsn(124);
        mv.visitInsn(130);
        mv.visitVarInsn(21, 3);
        mv.visitLdcInsn(57);
        mv.visitInsn(104);
        mv.visitInsn(96);
        mv.visitLdcInsn(81);
        mv.visitInsn(96);
        this.emitLdcMask(mv);
        mv.visitVarInsn(54, 10);
        mv.visitVarInsn(21, 2);
        mv.visitVarInsn(21, 3);
        mv.visitInsn(4);
        mv.visitInsn(96);
        mv.visitInsn(6);
        mv.visitInsn(126);
        mv.visitInsn(6);
        mv.visitInsn(120);
        mv.visitInsn(124);
        mv.visitVarInsn(21, 3);
        mv.visitLdcInsn(93);
        mv.visitInsn(104);
        mv.visitInsn(96);
        mv.visitLdcInsn(195);
        mv.visitInsn(96);
        mv.visitVarInsn(21, 2);
        mv.visitInsn(6);
        mv.visitInsn(124);
        mv.visitInsn(130);
        this.emitLdcMask(mv);
        mv.visitVarInsn(54, 12);
        mv.visitVarInsn(21, 12);
        mv.visitVarInsn(21, 6);
        mv.visitInsn(96);
        mv.visitVarInsn(21, 2);
        mv.visitIntInsn(16, 19);
        mv.visitInsn(124);
        this.emitLdcMask(mv);
        mv.visitInsn(96);
        mv.visitVarInsn(21, 3);
        mv.visitLdcInsn(33);
        mv.visitInsn(104);
        mv.visitInsn(96);
        mv.visitLdcInsn(107);
        mv.visitInsn(130);
        this.emitLdcMask(mv);
        mv.visitVarInsn(54, 13);
        mv.visitVarInsn(21, 4);
        mv.visitVarInsn(21, 6);
        mv.visitVarInsn(21, 2);
        mv.visitVarInsn(21, 3);
        mv.visitInsn(96);
        mv.visitMethodInsn(184, this.nameOrTag, "mbaXor8Blend", "(III)I", false);
        mv.visitVarInsn(54, 7);
        mv.visitVarInsn(21, 5);
        mv.visitVarInsn(21, 6);
        mv.visitVarInsn(21, 2);
        mv.visitInsn(6);
        mv.visitInsn(124);
        mv.visitVarInsn(21, 3);
        mv.visitInsn(100);
        mv.visitMethodInsn(184, this.nameOrTag, "mbaXor8Blend", "(III)I", false);
        mv.visitVarInsn(54, 8);
        mv.visitVarInsn(21, 7);
        mv.visitVarInsn(21, 8);
        mv.visitVarInsn(21, 2);
        mv.visitIntInsn(16, 11);
        mv.visitInsn(124);
        mv.visitVarInsn(21, 3);
        mv.visitInsn(130);
        mv.visitMethodInsn(184, this.nameOrTag, "mbaXor8Blend", "(III)I", false);
        mv.visitVarInsn(54, 9);
        mv.visitVarInsn(21, 9);
        mv.visitVarInsn(21, 10);
        mv.visitVarInsn(21, 2);
        mv.visitIntInsn(16, 17);
        mv.visitInsn(124);
        mv.visitVarInsn(21, 3);
        mv.visitInsn(96);
        mv.visitMethodInsn(184, this.nameOrTag, "mbaAdd8Blend", "(III)I", false);
        mv.visitVarInsn(21, 10);
        mv.visitVarInsn(21, 2);
        mv.visitIntInsn(16, 23);
        mv.visitInsn(124);
        mv.visitVarInsn(21, 3);
        mv.visitInsn(130);
        mv.visitMethodInsn(184, this.nameOrTag, "mbaSub8Blend", "(III)I", false);
        mv.visitVarInsn(54, 9);
        mv.visitVarInsn(21, 9);
        mv.visitVarInsn(21, 12);
        mv.visitVarInsn(21, 2);
        mv.visitInsn(8);
        mv.visitInsn(124);
        mv.visitVarInsn(21, 3);
        mv.visitLdcInsn(109);
        mv.visitInsn(104);
        mv.visitInsn(130);
        mv.visitMethodInsn(184, this.nameOrTag, "mbaXor8Blend", "(III)I", false);
        mv.visitVarInsn(21, 12);
        mv.visitVarInsn(21, 2);
        mv.visitIntInsn(16, 13);
        mv.visitInsn(124);
        mv.visitVarInsn(21, 3);
        mv.visitLdcInsn(195);
        mv.visitInsn(104);
        mv.visitInsn(130);
        mv.visitMethodInsn(184, this.nameOrTag, "mbaXor8Blend", "(III)I", false);
        mv.visitVarInsn(54, 9);
        mv.visitVarInsn(21, 2);
        mv.visitVarInsn(21, 3);
        mv.visitInsn(130);
        mv.visitVarInsn(21, 12);
        mv.visitInsn(130);
        mv.visitIntInsn(16, 7);
        mv.visitInsn(126);
        mv.visitVarInsn(54, 14);
        mv.visitVarInsn(21, 9);
        mv.visitVarInsn(21, 14);
        mv.visitInsn(120);
        mv.visitVarInsn(21, 9);
        mv.visitIntInsn(16, 8);
        mv.visitVarInsn(21, 14);
        mv.visitInsn(100);
        mv.visitIntInsn(16, 7);
        mv.visitInsn(126);
        mv.visitInsn(124);
        mv.visitInsn(128);
        this.emitLdcMask(mv);
        mv.visitVarInsn(54, 15);
        mv.visitVarInsn(21, 15);
        mv.visitVarInsn(21, 14);
        mv.visitInsn(124);
        mv.visitVarInsn(21, 15);
        mv.visitIntInsn(16, 8);
        mv.visitVarInsn(21, 14);
        mv.visitInsn(100);
        mv.visitIntInsn(16, 7);
        mv.visitInsn(126);
        mv.visitInsn(120);
        mv.visitInsn(128);
        this.emitLdcMask(mv);
        mv.visitVarInsn(54, 9);
        mv.visitVarInsn(21, 9);
        mv.visitVarInsn(21, 13);
        mv.visitVarInsn(21, 2);
        mv.visitInsn(5);
        mv.visitInsn(124);
        mv.visitVarInsn(21, 3);
        mv.visitLdcInsn(17);
        mv.visitInsn(104);
        mv.visitInsn(130);
        mv.visitMethodInsn(184, this.nameOrTag, "mbaAdd8Blend", "(III)I", false);
        mv.visitVarInsn(21, 13);
        mv.visitVarInsn(21, 2);
        mv.visitIntInsn(16, 29);
        mv.visitInsn(124);
        mv.visitVarInsn(21, 3);
        mv.visitLdcInsn(123);
        mv.visitInsn(104);
        mv.visitInsn(130);
        mv.visitMethodInsn(184, this.nameOrTag, "mbaSub8Blend", "(III)I", false);
        mv.visitInsn(172);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private void injectProbeRuntimeArgs(ClassWriter writer) {
        MethodVisitor mv = writer.visitMethod(10, "probeRuntimeArgs", "()J", null, null);
        mv.visitCode();
        if (android) {
            Label goesWrong = new Label();

            mv.visitInsn(LCONST_0);
            mv.visitVarInsn(LSTORE, 0);

            mv.visitMethodInsn(INVOKESTATIC, "android/os/Debug", "waitingForDebugger", "()Z", false);
            mv.visitJumpInsn(IFNE, goesWrong);

            mv.visitMethodInsn(INVOKESTATIC, "android/os/Debug", "isDebuggerConnected", "()Z", false);
            mv.visitJumpInsn(IFNE, goesWrong);


            // Nothing goes wrong:

            mv.visitVarInsn(LLOAD, 0);
            mv.visitInsn(LRETURN);

            // Something went wrong:

            mv.visitLabel(goesWrong);
            mv.visitIntInsn(SIPUSH, 12339);
            mv.visitInsn(I2L);
            mv.visitVarInsn(LLOAD, 0);
            mv.visitInsn(LOR);
            mv.visitInsn(ARETURN);
            mv.visitMaxs(0, 0);
            mv.visitEnd();

        } else {
            mv.visitInsn(9); // LCONST_0 (initialize result = 0L)
            mv.visitVarInsn(55, 0); // LSTORE 0

            Label labelTryStart = new Label();
            Label labelTryEnd = new Label();
            Label labelCatch = new Label();
            Label labelLoopHeader = new Label();
            Label labelLoopEnd = new Label();
            Label labelNotNull = new Label();
            Label labelReturn = new Label();

            mv.visitTryCatchBlock(labelTryStart, labelTryEnd, labelCatch, "java/lang/Throwable");
            mv.visitLabel(labelTryStart);

            // ManagementFactory.getRuntimeMXBean()
            mv.visitMethodInsn(184, "java/lang/management/ManagementFactory", "getRuntimeMXBean", "()Ljava/lang/management/RuntimeMXBean;", false);

            // runtimeMXBean.getInputArguments() -> List
            mv.visitMethodInsn(185, "java/lang/management/RuntimeMXBean", "getInputArguments", "()Ljava/util/List;", true);

            // list.iterator() -> Iterator
            mv.visitMethodInsn(185, "java/util/List", "iterator", "()Ljava/util/Iterator;", true);
            mv.visitVarInsn(58, 2); // ASTORE 2 (store iterator)

            mv.visitLabel(labelLoopHeader);
            // iterator.hasNext()
            mv.visitVarInsn(25, 2); // ALOAD 2
            mv.visitMethodInsn(185, "java/util/Iterator", "hasNext", "()Z", true);
            mv.visitJumpInsn(153, labelLoopEnd); // IFEQ (exit loop if false)

            // iterator.next()
            mv.visitVarInsn(25, 2); // ALOAD 2
            mv.visitMethodInsn(185, "java/util/Iterator", "next", "()Ljava/lang/Object;", true);
            mv.visitVarInsn(58, 3); // ASTORE 3 (store current argument object)

            // if (arg == null) jump to labelNotNull (skip)
            mv.visitVarInsn(25, 3); // ALOAD 3
            mv.visitJumpInsn(198, labelNotNull); // IFNULL

            // result += probeText(String.valueOf(arg))
            mv.visitVarInsn(22, 0); // LLOAD 0
            mv.visitVarInsn(25, 3); // ALOAD 3
            mv.visitMethodInsn(184, "java/lang/String", "valueOf", "(Ljava/lang/Object;)Ljava/lang/String;", false);
            mv.visitMethodInsn(184, this.nameOrTag, "probeText", "(Ljava/lang/String;)J", false);
            mv.visitInsn(131); // LADD
            mv.visitVarInsn(55, 0); // LSTORE 0

            mv.visitLabel(labelNotNull);
            mv.visitJumpInsn(167, labelLoopHeader); // GOTO loopHeader

            mv.visitLabel(labelLoopEnd);
            mv.visitLabel(labelTryEnd);

            mv.visitJumpInsn(167, labelReturn); // GOTO return

            mv.visitLabel(labelCatch);
            mv.visitVarInsn(58, 3); // ASTORE 3 (catch and ignore exception)

            mv.visitLabel(labelReturn);
            mv.visitVarInsn(22, 0); // LLOAD 0
            mv.visitInsn(173); // LRETURN

            mv.visitMaxs(0, 0);
            mv.visitEnd();
        }
    }

    private void emitGeneratedClass(String text, String textArg, int count, int countArg, EncryptionServiceGenerator.ChunkMethodEmitter chunkMethodEmitter) {
        ClassWriter cw = new ClassWriter(3);
        cw.visit(52, 4144, text, null, Main.runtimeMemberNames[7], null);
        cw.visitField(4122, "__AIDE_CONSTENCRYPT_CHUNK__", "Z", null, Boolean.TRUE).visitEnd();
        MethodVisitor mv = cw.visitMethod(4104, "i", "(" + textArg + ")V", null, null);
        mv.visitCode();
        chunkMethodEmitter.emitChunkMethod(mv, count, countArg);
        mv.visitInsn(177);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
        cw.visitEnd();
        byte[] rawBytes = cw.toByteArray();
        this.stateValue.computeConsumeClassEntry(text, new ClassMetadataEntry(new ClassReader(rawBytes), true, rawBytes));
    }

    private void injectCopyRvaSlice(ClassWriter writer) {
        MethodVisitor mv = writer.visitMethod(10, "copyRvaSlice", "(II)[B", null, null);
        mv.visitCode();
        mv.visitMethodInsn(184, this.nameOrTag, "ensureInitialized", "()V", false);
        mv.visitVarInsn(21, 0);
        mv.visitVarInsn(21, 1);
        mv.visitMethodInsn(184, this.nameOrTag + "$RvaData", "getDataSlice", "(II)[B", false);
        mv.visitVarInsn(58, 2);
        mv.visitFieldInsn(178, this.nameOrTag + "$RvaData", "SHELL_KEY", "J");
        mv.visitVarInsn(55, 3);
        mv.visitInsn(3);
        mv.visitVarInsn(54, 5);
        Label label = new Label();
        Label labelAlt = new Label();
        mv.visitLabel(label);
        mv.visitVarInsn(21, 5);
        mv.visitVarInsn(25, 2);
        mv.visitInsn(190);
        mv.visitJumpInsn(162, labelAlt);
        mv.visitVarInsn(22, 3);
        mv.visitVarInsn(21, 0);
        mv.visitVarInsn(21, 5);
        mv.visitInsn(96);
        mv.visitInsn(133);
        mv.visitLdcInsn(-7046029254386353131L);
        mv.visitInsn(105);
        mv.visitInsn(131);
        mv.visitVarInsn(55, 6);
        mv.visitVarInsn(22, 6);
        mv.visitVarInsn(22, 6);
        mv.visitIntInsn(16, 33);
        mv.visitInsn(125);
        mv.visitInsn(131);
        mv.visitLdcInsn(-49064778989728563L);
        mv.visitInsn(105);
        mv.visitVarInsn(55, 6);
        mv.visitVarInsn(22, 6);
        mv.visitVarInsn(22, 6);
        mv.visitIntInsn(16, 33);
        mv.visitInsn(125);
        mv.visitInsn(131);
        mv.visitLdcInsn(-4265267296055464877L);
        mv.visitInsn(105);
        mv.visitVarInsn(55, 6);
        mv.visitVarInsn(22, 6);
        mv.visitVarInsn(22, 6);
        mv.visitIntInsn(16, 33);
        mv.visitInsn(125);
        mv.visitInsn(131);
        mv.visitVarInsn(55, 6);
        mv.visitVarInsn(25, 2);
        mv.visitVarInsn(21, 5);
        mv.visitVarInsn(25, 2);
        mv.visitVarInsn(21, 5);
        mv.visitInsn(51);
        mv.visitVarInsn(22, 6);
        mv.visitInsn(136);
        mv.visitInsn(130);
        mv.visitInsn(145);
        mv.visitInsn(84);
        mv.visitIincInsn(5, 1);
        mv.visitJumpInsn(167, label);
        mv.visitLabel(labelAlt);
        mv.visitVarInsn(25, 2);
        mv.visitInsn(176);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private void injectXteaCtrTransform(ClassWriter writer) {
        MethodVisitor mv = writer.visitMethod(10, "xteaCTRTransform", "([BII[JJ)V", null, null);
        mv.visitCode();
        mv.visitVarInsn(21, 2);
        Label label = new Label();
        mv.visitJumpInsn(158, label);
        mv.visitVarInsn(21, 2);
        mv.visitLdcInsn(8);
        mv.visitInsn(108);
        mv.visitVarInsn(54, 6);
        mv.visitVarInsn(21, 2);
        mv.visitLdcInsn(8);
        mv.visitInsn(112);
        mv.visitVarInsn(54, 7);
        mv.visitVarInsn(22, 4);
        mv.visitVarInsn(55, 8);
        mv.visitLdcInsn(8);
        mv.visitIntInsn(188, 8);
        mv.visitVarInsn(58, 10);
        mv.visitInsn(3);
        mv.visitVarInsn(54, 11);
        Label labelAlt = new Label();
        Label labelNext = new Label();
        mv.visitLabel(labelAlt);
        mv.visitVarInsn(21, 11);
        mv.visitVarInsn(21, 6);
        mv.visitJumpInsn(162, labelNext);
        mv.visitVarInsn(22, 8);
        mv.visitVarInsn(25, 3);
        mv.visitVarInsn(25, 10);
        mv.visitMethodInsn(184, this.nameOrTag, "xteaEncryptBlock", "(J[J[B)V", false);
        mv.visitVarInsn(22, 8);
        mv.visitVarInsn(22, 8);
        mv.visitIntInsn(16, 32);
        mv.visitInsn(125);
        mv.visitInsn(131);
        mv.visitVarInsn(21, 11);
        mv.visitInsn(133);
        mv.visitLdcInsn(2654435769L);
        mv.visitInsn(105);
        mv.visitInsn(131);
        mv.visitInsn(136);
        mv.visitVarInsn(54, 14);
        mv.visitVarInsn(21, 1);
        mv.visitVarInsn(21, 11);
        mv.visitLdcInsn(8);
        mv.visitInsn(104);
        mv.visitInsn(96);
        mv.visitVarInsn(54, 12);
        mv.visitInsn(3);
        mv.visitVarInsn(54, 13);
        Label labelCur = new Label();
        Label labelPrev = new Label();
        mv.visitLabel(labelCur);
        mv.visitVarInsn(21, 13);
        mv.visitLdcInsn(8);
        mv.visitJumpInsn(162, labelPrev);
        mv.visitVarInsn(25, 0);
        mv.visitVarInsn(21, 12);
        mv.visitVarInsn(21, 13);
        mv.visitInsn(96);
        mv.visitInsn(51);
        mv.visitVarInsn(25, 10);
        mv.visitVarInsn(21, 13);
        mv.visitInsn(51);
        mv.visitVarInsn(21, 14);
        mv.visitVarInsn(21, 13);
        mv.visitMethodInsn(184, this.nameOrTag, "mbaXor8Masked", "(IIII)I", false);
        mv.visitVarInsn(54, 15);
        mv.visitVarInsn(25, 0);
        mv.visitVarInsn(21, 12);
        mv.visitVarInsn(21, 13);
        mv.visitInsn(96);
        mv.visitVarInsn(21, 15);
        mv.visitInsn(145);
        mv.visitInsn(84);
        mv.visitIincInsn(13, 1);
        mv.visitJumpInsn(167, labelCur);
        mv.visitLabel(labelPrev);
        mv.visitVarInsn(22, 8);
        mv.visitInsn(10);
        mv.visitInsn(97);
        mv.visitVarInsn(55, 8);
        mv.visitIincInsn(11, 1);
        mv.visitJumpInsn(167, labelAlt);
        mv.visitLabel(labelNext);
        mv.visitVarInsn(21, 7);
        mv.visitJumpInsn(158, label);
        mv.visitVarInsn(22, 8);
        mv.visitVarInsn(25, 3);
        mv.visitVarInsn(25, 10);
        mv.visitMethodInsn(184, this.nameOrTag, "xteaEncryptBlock", "(J[J[B)V", false);
        mv.visitVarInsn(22, 8);
        mv.visitVarInsn(22, 8);
        mv.visitIntInsn(16, 32);
        mv.visitInsn(125);
        mv.visitInsn(131);
        mv.visitVarInsn(21, 6);
        mv.visitInsn(133);
        mv.visitLdcInsn(2654435769L);
        mv.visitInsn(105);
        mv.visitInsn(131);
        mv.visitInsn(136);
        mv.visitVarInsn(54, 14);
        mv.visitVarInsn(21, 1);
        mv.visitVarInsn(21, 6);
        mv.visitLdcInsn(8);
        mv.visitInsn(104);
        mv.visitInsn(96);
        mv.visitVarInsn(54, 12);
        mv.visitInsn(3);
        mv.visitVarInsn(54, 13);
        Label labelExtra = new Label();
        Label labelWork = new Label();
        mv.visitLabel(labelExtra);
        mv.visitVarInsn(21, 13);
        mv.visitVarInsn(21, 7);
        mv.visitJumpInsn(162, labelWork);
        mv.visitVarInsn(25, 0);
        mv.visitVarInsn(21, 12);
        mv.visitVarInsn(21, 13);
        mv.visitInsn(96);
        mv.visitInsn(51);
        mv.visitVarInsn(25, 10);
        mv.visitVarInsn(21, 13);
        mv.visitInsn(51);
        mv.visitVarInsn(21, 14);
        mv.visitVarInsn(21, 13);
        mv.visitMethodInsn(184, this.nameOrTag, "mbaXor8Masked", "(IIII)I", false);
        mv.visitVarInsn(54, 15);
        mv.visitVarInsn(25, 0);
        mv.visitVarInsn(21, 12);
        mv.visitVarInsn(21, 13);
        mv.visitInsn(96);
        mv.visitVarInsn(21, 15);
        mv.visitInsn(145);
        mv.visitInsn(84);
        mv.visitIincInsn(13, 1);
        mv.visitJumpInsn(167, labelExtra);
        mv.visitLabel(labelWork);
        mv.visitLabel(label);
        mv.visitInsn(177);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private void injectMixProbe(ClassWriter writer) {
        MethodVisitor mv = writer.visitMethod(10, "mixProbe", "(J)J", null, null);
        mv.visitCode();
        mv.visitVarInsn(22, 0);
        mv.visitVarInsn(22, 0);
        mv.visitIntInsn(16, 33);
        mv.visitInsn(125);
        mv.visitInsn(131);
        mv.visitLdcInsn(-49064778989728563L);
        mv.visitInsn(105);
        mv.visitVarInsn(55, 0);
        mv.visitVarInsn(22, 0);
        mv.visitVarInsn(22, 0);
        mv.visitIntInsn(16, 33);
        mv.visitInsn(125);
        mv.visitInsn(131);
        mv.visitLdcInsn(-4265267296055464877L);
        mv.visitInsn(105);
        mv.visitVarInsn(55, 0);
        mv.visitVarInsn(22, 0);
        mv.visitVarInsn(22, 0);
        mv.visitIntInsn(16, 33);
        mv.visitInsn(125);
        mv.visitInsn(131);
        mv.visitVarInsn(55, 0);
        mv.visitVarInsn(22, 0);
        mv.visitInsn(9);
        mv.visitInsn(148);
        Label label = new Label();
        mv.visitJumpInsn(154, label);
        mv.visitLdcInsn(-3335678366873096957L);
        mv.visitInsn(173);
        mv.visitLabel(label);
        mv.visitVarInsn(22, 0);
        mv.visitInsn(173);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private void emitMethodCallAndMoreStrict(ClassWriter writer) {
        MethodVisitor mv = writer.visitMethod(42, "runtimeProbe", "()J", null, null);
        mv.visitCode();
        Label label = new Label();
        mv.visitFieldInsn(178, this.nameOrTag, "probeReady", "Z");
        mv.visitJumpInsn(153, label);
        mv.visitFieldInsn(178, this.nameOrTag, "probeCache", "J");
        mv.visitInsn(173);
        mv.visitLabel(label);
        mv.visitInsn(9);
        mv.visitVarInsn(55, 0);
        this.injectProbePropertyRef(mv, "java.vm.info", 0);
        this.injectProbePropertyRef(mv, "sun.java.command", 0);
        this.injectProbePropertyRef(mv, "jdk.attach.allowAttachSelf", 0);
        this.injectProbePropertyRef(mv, "com.sun.management.jmxremote", 0);
        this.injectProbeEnvRef(mv, "JAVA_TOOL_OPTIONS", 0);
        this.injectProbeEnvRef(mv, "_JAVA_OPTIONS", 0);
        this.injectProbeEnvRef(mv, "JDWP", 0);
        this.injectProbeEnvRef(mv, "FRIDA", 0);
        mv.visitVarInsn(22, 0);
        mv.visitMethodInsn(184, this.nameOrTag, "probeRuntimeArgs", "()J", false);
        mv.visitInsn(131);
        mv.visitVarInsn(55, 0);
        this.probeClassConst(mv, "de.robv.android.xposed.XposedBridge", 5636160175782300177L, 0);
        this.probeClassConst(mv, "org.jacoco.agent.rt.RT", 2245673667192125313L, 0);
        this.probeClassConst(mv, "net.bytebuddy.agent.ByteBuddyAgent", 8197648061496643424L, 0);
        this.probeClassConst(mv, "org.jboss.byteman.agent.Main", 6535255049466168975L, 0);
        this.probeClassConst(mv, "com.saurik.substrate.MS", 3703829552808849421L, 0);
        mv.visitVarInsn(22, 0);
        mv.visitInsn(9);
        mv.visitInsn(148);
        Label labelAlt = new Label();
        Label labelNext = new Label();
        mv.visitJumpInsn(153, labelAlt);
        mv.visitVarInsn(22, 0);
        mv.visitFieldInsn(178, this.nameOrTag, "frag0", "J");
        mv.visitInsn(131);
        mv.visitFieldInsn(178, this.nameOrTag, "frag1", "J");
        mv.visitInsn(131);
        mv.visitFieldInsn(178, this.nameOrTag, "classNamesHash", "J");
        mv.visitInsn(131);
        mv.visitMethodInsn(184, this.nameOrTag, "mixProbe", "(J)J", false);
        mv.visitFieldInsn(179, this.nameOrTag, "probeCache", "J");
        mv.visitJumpInsn(167, labelNext);
        mv.visitLabel(labelAlt);
        mv.visitInsn(9);
        mv.visitFieldInsn(179, this.nameOrTag, "probeCache", "J");
        mv.visitLabel(labelNext);
        mv.visitInsn(4);
        mv.visitFieldInsn(179, this.nameOrTag, "probeReady", "Z");
        mv.visitFieldInsn(178, this.nameOrTag, "probeCache", "J");
        mv.visitInsn(173);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private void emitStringContainsGuard(MethodVisitor visitor, String text, long value, int count) {
        Label label = new Label();
        visitor.visitVarInsn(25, 1);
        visitor.visitLdcInsn(text);
        visitor.visitMethodInsn(182, "java/lang/String", "contains", "(Ljava/lang/CharSequence;)Z", false);
        visitor.visitJumpInsn(153, label);
        visitor.visitVarInsn(22, count);
        visitor.visitLdcInsn(value);
        visitor.visitInsn(131);
        visitor.visitVarInsn(55, count);
        visitor.visitLabel(label);
    }

    private void emitChunkedNames(MethodVisitor visitor, String text, String textArg, String text2, int count, int countArg, EncryptionServiceGenerator.ChunkMethodEmitter chunkMethodEmitter) {
        int intCount = 0;
        int countAlt = 0;

        while (countAlt < count) {
            int intBound = Math.min(count, countAlt + countArg);
            String textAlt = this.nameOrTag + "$" + text + intCount++;
            this.emitGeneratedClass(textAlt, text2, countAlt, intBound, chunkMethodEmitter);
            visitor.visitFieldInsn(178, this.nameOrTag, textArg, text2);
            visitor.visitMethodInsn(184, textAlt, "i", "(" + text2 + ")V", false);
            countAlt += countArg;
        }
    }

    private void emitByteArraySliceAccessor(ClassWriter writer) {
        MethodVisitor mv = writer.visitMethod(10, "xteaCTRTransform", "([BII[JJ)V", null, null);
        mv.visitCode();
        mv.visitVarInsn(22, 4);
        mv.visitLdcInsn(255L);
        mv.visitInsn(127);
        mv.visitInsn(136);
        mv.visitVarInsn(54, 6);
        mv.visitVarInsn(22, 4);
        mv.visitIntInsn(16, 13);
        mv.visitInsn(125);
        mv.visitLdcInsn(255L);
        mv.visitInsn(127);
        mv.visitInsn(136);
        mv.visitVarInsn(54, 7);
        mv.visitVarInsn(22, 4);
        mv.visitIntInsn(16, 27);
        mv.visitInsn(125);
        mv.visitLdcInsn(255L);
        mv.visitInsn(127);
        mv.visitInsn(136);
        mv.visitVarInsn(54, 8);
        mv.visitInsn(3);
        mv.visitVarInsn(54, 9);
        Label label = new Label();
        Label labelAlt = new Label();
        mv.visitLabel(label);
        mv.visitVarInsn(21, 9);
        mv.visitVarInsn(21, 2);
        mv.visitJumpInsn(162, labelAlt);
        mv.visitVarInsn(21, 6);
        mv.visitVarInsn(21, 9);
        mv.visitLdcInsn(157);
        mv.visitInsn(104);
        mv.visitInsn(130);
        mv.visitVarInsn(21, 7);
        mv.visitVarInsn(21, 9);
        mv.visitInsn(96);
        mv.visitInsn(130);
        mv.visitVarInsn(21, 8);
        mv.visitVarInsn(21, 9);
        mv.visitInsn(6);
        mv.visitInsn(120);
        mv.visitInsn(130);
        mv.visitInsn(130);
        mv.visitLdcInsn(255);
        mv.visitInsn(126);
        mv.visitVarInsn(54, 10);
        mv.visitVarInsn(22, 4);
        mv.visitVarInsn(22, 4);
        mv.visitIntInsn(16, 32);
        mv.visitInsn(125);
        mv.visitInsn(131);
        mv.visitVarInsn(21, 9);
        mv.visitInsn(133);
        mv.visitLdcInsn(73244475L);
        mv.visitInsn(105);
        mv.visitInsn(131);
        mv.visitInsn(136);
        mv.visitVarInsn(54, 11);
        mv.visitVarInsn(25, 0);
        mv.visitVarInsn(21, 1);
        mv.visitVarInsn(21, 9);
        mv.visitInsn(96);
        mv.visitInsn(51);
        mv.visitVarInsn(21, 10);
        mv.visitVarInsn(21, 11);
        mv.visitVarInsn(21, 9);
        mv.visitMethodInsn(184, this.nameOrTag, "mbaXor8Masked", "(IIII)I", false);
        mv.visitVarInsn(54, 12);
        mv.visitVarInsn(25, 0);
        mv.visitVarInsn(21, 1);
        mv.visitVarInsn(21, 9);
        mv.visitInsn(96);
        mv.visitVarInsn(21, 12);
        mv.visitInsn(145);
        mv.visitInsn(84);
        mv.visitIincInsn(9, 1);
        mv.visitJumpInsn(167, label);
        mv.visitLabel(labelAlt);
        mv.visitInsn(177);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private void emitAccessorMethod(ClassWriter writer) {
        MethodVisitor mv = writer.visitMethod(2, Main.runtimeMemberNames[1], Main.runtimeMemberNames[2], null, null);
        mv.visitCode();
        mv.visitVarInsn(25, 0);
        mv.visitMethodInsn(183, Main.runtimeMemberNames[7], Main.runtimeMemberNames[1], Main.runtimeMemberNames[2], false);
        mv.visitInsn(177);
        mv.visitMaxs(1, 1);
        mv.visitEnd();
    }

    private void emitFieldAccessAndMoreAlt(ClassWriter writer) {
        MethodVisitor mv = writer.visitMethod(10, "decryptRvaData", "([B)[B", null, null);
        mv.visitCode();
        mv.visitVarInsn(25, 0);
        mv.visitInsn(190);
        mv.visitIntInsn(188, 8);
        mv.visitVarInsn(58, 1);
        mv.visitFieldInsn(178, this.nameOrTag + "$RvaData", "SHELL_KEY", "J");
        mv.visitVarInsn(55, 3);
        mv.visitInsn(3);
        mv.visitVarInsn(54, 2);
        Label label = new Label();
        Label labelAlt = new Label();
        mv.visitLabel(label);
        mv.visitVarInsn(21, 2);
        mv.visitVarInsn(25, 0);
        mv.visitInsn(190);
        mv.visitJumpInsn(162, labelAlt);
        mv.visitVarInsn(22, 3);
        mv.visitVarInsn(21, 2);
        mv.visitInsn(133);
        mv.visitLdcInsn(-7046029254386353131L);
        mv.visitInsn(105);
        mv.visitInsn(131);
        mv.visitVarInsn(55, 5);
        mv.visitVarInsn(22, 5);
        mv.visitVarInsn(22, 5);
        mv.visitIntInsn(16, 33);
        mv.visitInsn(125);
        mv.visitInsn(131);
        mv.visitLdcInsn(-49064778989728563L);
        mv.visitInsn(105);
        mv.visitVarInsn(55, 5);
        mv.visitVarInsn(22, 5);
        mv.visitVarInsn(22, 5);
        mv.visitIntInsn(16, 33);
        mv.visitInsn(125);
        mv.visitInsn(131);
        mv.visitLdcInsn(-4265267296055464877L);
        mv.visitInsn(105);
        mv.visitVarInsn(55, 5);
        mv.visitVarInsn(22, 5);
        mv.visitVarInsn(22, 5);
        mv.visitIntInsn(16, 33);
        mv.visitInsn(125);
        mv.visitInsn(131);
        mv.visitVarInsn(55, 5);
        mv.visitVarInsn(25, 1);
        mv.visitVarInsn(21, 2);
        mv.visitVarInsn(25, 0);
        mv.visitVarInsn(21, 2);
        mv.visitInsn(51);
        mv.visitVarInsn(22, 5);
        mv.visitInsn(136);
        mv.visitInsn(130);
        mv.visitInsn(145);
        mv.visitInsn(84);
        mv.visitIincInsn(2, 1);
        mv.visitJumpInsn(167, label);
        mv.visitLabel(labelAlt);
        mv.visitVarInsn(25, 1);
        mv.visitInsn(176);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private void emitMethodCallAndMore(MethodVisitor visitor) {
        visitor.visitLdcInsn(-3750763034362895579L);
        visitor.visitVarInsn(55, 6);
        visitor.visitFieldInsn(178, this.nameOrTag, "classNames", "[Ljava/lang/String;");
        visitor.visitVarInsn(58, 8);
        visitor.visitInsn(3);
        visitor.visitVarInsn(54, 9);
        Label label = new Label();
        Label labelAlt = new Label();
        visitor.visitLabel(label);
        visitor.visitVarInsn(21, 9);
        visitor.visitVarInsn(25, 8);
        visitor.visitInsn(190);
        visitor.visitJumpInsn(162, labelAlt);
        visitor.visitVarInsn(25, 8);
        visitor.visitVarInsn(21, 9);
        visitor.visitInsn(50);
        visitor.visitVarInsn(58, 10);
        visitor.visitInsn(3);
        visitor.visitVarInsn(54, 11);
        Label labelNext = new Label();
        Label labelCur = new Label();
        visitor.visitLabel(labelNext);
        visitor.visitVarInsn(21, 11);
        visitor.visitVarInsn(25, 10);
        visitor.visitMethodInsn(182, "java/lang/String", "length", "()I", false);
        visitor.visitJumpInsn(162, labelCur);
        visitor.visitVarInsn(22, 6);
        visitor.visitVarInsn(25, 10);
        visitor.visitVarInsn(21, 11);
        visitor.visitMethodInsn(182, "java/lang/String", "charAt", "(I)C", false);
        visitor.visitIntInsn(17, 255);
        visitor.visitInsn(126);
        visitor.visitInsn(133);
        visitor.visitInsn(131);
        visitor.visitLdcInsn(1099511628211L);
        visitor.visitInsn(105);
        visitor.visitVarInsn(55, 6);
        visitor.visitIincInsn(11, 1);
        visitor.visitJumpInsn(167, labelNext);
        visitor.visitLabel(labelCur);
        visitor.visitVarInsn(22, 6);
        visitor.visitLdcInsn(255L);
        visitor.visitInsn(131);
        visitor.visitLdcInsn(1099511628211L);
        visitor.visitInsn(105);
        visitor.visitVarInsn(55, 6);
        visitor.visitIincInsn(9, 1);
        visitor.visitJumpInsn(167, label);
        visitor.visitLabel(labelAlt);
        visitor.visitVarInsn(22, 6);
        visitor.visitFieldInsn(178, this.nameOrTag, "classNamesHash", "J");
        visitor.visitInsn(148);
        Label labelPrev = new Label();
        visitor.visitJumpInsn(153, labelPrev);
        visitor.visitTypeInsn(187, "java/lang/SecurityException");
        visitor.visitInsn(89);
        visitor.visitLdcInsn("Caller table tampered");
        visitor.visitMethodInsn(183, "java/lang/SecurityException", Main.runtimeMemberNames[1], "(Ljava/lang/String;)V", false);
        visitor.visitInsn(191);
        visitor.visitLabel(labelPrev);
    }

    private void injectMbaSelectMask(ClassWriter writer) {
        MethodVisitor mv = writer.visitMethod(10, "mbaSelectMask", "(II)I", null, null);
        mv.visitCode();
        mv.visitVarInsn(21, 0);
        mv.visitVarInsn(21, 1);
        mv.visitInsn(130);
        mv.visitInsn(6);
        mv.visitInsn(126);
        mv.visitVarInsn(54, 2);
        mv.visitVarInsn(21, 2);
        mv.visitVarInsn(21, 2);
        mv.visitInsn(4);
        mv.visitInsn(124);
        mv.visitInsn(128);
        mv.visitInsn(4);
        mv.visitInsn(126);
        mv.visitInsn(4);
        mv.visitInsn(100);
        this.emitLdcMask(mv);
        mv.visitInsn(172);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private void emitFieldAccessAndMoreSecondary(ClassWriter writer) {
        MethodVisitor mv = writer.visitMethod(9, "decryptLong", "([BIII)J", null, null);
        mv.visitCode();
        if (this.encryptionLevel.cacheEnabled()) {
            this.ensureInit(mv, 2, 3, "longCachePresent", "[Z");
            mv.visitVarInsn(54, 13);
            mv.visitVarInsn(21, 2);
            mv.visitInsn(133);
            mv.visitIntInsn(16, 32);
            mv.visitInsn(121);
            mv.visitVarInsn(21, 3);
            mv.visitInsn(133);
            mv.visitLdcInsn(4294967295L);
            mv.visitInsn(127);
            mv.visitInsn(129);
            mv.visitVarInsn(55, 14);
            Label label = new Label();
            mv.visitFieldInsn(178, this.nameOrTag, "neverCacheClass", "[Z");
            mv.visitVarInsn(21, 2);
            mv.visitInsn(51);
            mv.visitJumpInsn(154, label);
            mv.visitFieldInsn(178, this.nameOrTag, "longCachePresent", "[Z");
            mv.visitVarInsn(21, 13);
            mv.visitInsn(51);
            mv.visitJumpInsn(153, label);
            mv.visitFieldInsn(178, this.nameOrTag, "longCacheTag", "[J");
            mv.visitVarInsn(21, 13);
            mv.visitInsn(47);
            mv.visitVarInsn(22, 14);
            mv.visitInsn(148);
            mv.visitJumpInsn(154, label);
            mv.visitFieldInsn(178, this.nameOrTag, "longCache", "[J");
            mv.visitVarInsn(21, 13);
            mv.visitInsn(47);
            mv.visitInsn(173);
            mv.visitLabel(label);
        }

        mv.visitLdcInsn(8);
        mv.visitVarInsn(54, 9);
        this.injectVerifyCallerSlice(mv, 0, 1, 9, 2, 3, 4, 5, 7);
        mv.visitInsn(9);
        mv.visitVarInsn(55, 10);
        mv.visitInsn(3);
        mv.visitVarInsn(54, 12);
        Label labelAlt = new Label();
        Label labelNext = new Label();
        mv.visitLabel(labelAlt);
        mv.visitVarInsn(21, 12);
        mv.visitLdcInsn(8);
        mv.visitJumpInsn(162, labelNext);
        mv.visitVarInsn(22, 10);
        mv.visitIntInsn(16, 8);
        mv.visitInsn(121);
        mv.visitVarInsn(25, 4);
        mv.visitVarInsn(21, 12);
        mv.visitInsn(51);
        mv.visitLdcInsn(255);
        mv.visitInsn(126);
        mv.visitInsn(133);
        mv.visitInsn(129);
        mv.visitVarInsn(55, 10);
        mv.visitIincInsn(12, 1);
        mv.visitJumpInsn(167, labelAlt);
        mv.visitLabel(labelNext);
        if (this.encryptionLevel.cacheEnabled()) {
            Label labelCur = new Label();
            mv.visitFieldInsn(178, this.nameOrTag, "neverCacheClass", "[Z");
            mv.visitVarInsn(21, 2);
            mv.visitInsn(51);
            mv.visitJumpInsn(154, labelCur);
            mv.visitFieldInsn(178, this.nameOrTag, "longCache", "[J");
            mv.visitVarInsn(21, 13);
            mv.visitVarInsn(22, 10);
            mv.visitInsn(80);
            mv.visitFieldInsn(178, this.nameOrTag, "longCacheTag", "[J");
            mv.visitVarInsn(21, 13);
            mv.visitVarInsn(22, 14);
            mv.visitInsn(80);
            mv.visitFieldInsn(178, this.nameOrTag, "longCachePresent", "[Z");
            mv.visitVarInsn(21, 13);
            mv.visitInsn(4);
            mv.visitInsn(84);
            mv.visitLabel(labelCur);
        }

        mv.visitVarInsn(22, 10);
        mv.visitInsn(173);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private void emitVarAccessAndMore(MethodVisitor visitor, int count, int countArg) {
        for (int idx = count; idx < countArg; idx++) {
            long seed = idx < this.entriesSecondary.size() ? this.entriesSecondary.get(idx) : 0L;
            visitor.visitVarInsn(25, 0);
            visitor.visitLdcInsn(idx);
            visitor.visitLdcInsn(seed);
            visitor.visitInsn(80);
        }
    }

    private void emitVarAccessAndMoreAlt(MethodVisitor visitor, int count, int countArg) {
        for (int idx = count; idx < countArg; idx++) {
            visitor.visitVarInsn(25, 0);
            visitor.visitLdcInsn(idx);
            visitor.visitInsn(5);
            visitor.visitIntInsn(188, 11);
            long[] longArray = this.entries.get(idx);

            for (int idxAlt = 0; idxAlt < 2; idxAlt++) {
                visitor.visitInsn(89);
                visitor.visitLdcInsn(idxAlt);
                visitor.visitLdcInsn(longArray[idxAlt]);
                visitor.visitInsn(80);
            }

            visitor.visitInsn(83);
        }
    }

    private interface ChunkMethodEmitter {
        void emitChunkMethod(MethodVisitor mv, int count, int countAlt);
    }
}
