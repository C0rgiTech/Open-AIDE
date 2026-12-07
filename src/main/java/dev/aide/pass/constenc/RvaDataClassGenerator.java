package dev.aide.pass.constenc;

import dev.aide.Main;
import dev.aide.model.ClassEntryConsumer;
import dev.aide.model.ClassMetadataEntry;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;

import java.security.SecureRandom;

public class RvaDataClassGenerator {
    private static final int CHUNK_SIZE = 4000;
    private final String nameOrTag;
    private final ClassEntryConsumer stateValue;
    private final long encryptionSeed;

    public RvaDataClassGenerator(String text, ClassEntryConsumer classEntryConsumer) {
        this.nameOrTag = text + "$RvaData";
        this.stateValue = classEntryConsumer;
        this.encryptionSeed = new SecureRandom().nextLong();
    }

    static byte mixToByte(long value, int count) {
        long seed = value ^ count * -7046029254386353131L;
        seed = (seed ^ seed >>> 33) * -49064778989728563L;
        seed = (seed ^ seed >>> 33) * -4265267296055464877L;
        seed ^= seed >>> 33;
        return (byte) seed;
    }

    public long getEncryptionSeed() {
        return this.encryptionSeed;
    }

    private void getDataPartName(ClassWriter writer, int count, byte[] data, int countArg, int count2) {
        MethodVisitor mv = writer.visitMethod(4106, "getDataPart" + count, "()[B", null, null);
        mv.visitCode();
        int countAlt = count2 - countArg;
        mv.visitLdcInsn(countAlt);
        mv.visitIntInsn(188, 8);

        for (int idx = countArg; idx < count2; idx++) {
            mv.visitInsn(89);
            mv.visitLdcInsn(idx - countArg);
            int countNext = mixToByte(this.encryptionSeed, idx) & 255;
            mv.visitLdcInsn(data[idx] ^ countNext);
            mv.visitInsn(84);
        }

        mv.visitInsn(176);
        mv.visitMaxs(3, 0);
        mv.visitEnd();
    }

    private void emitByteArrayAccessor(ClassWriter writer) {
        MethodVisitor mv = writer.visitMethod(9, "getData", "()[B", null, null);
        mv.visitCode();
        mv.visitInsn(3);
        mv.visitIntInsn(188, 8);
        mv.visitInsn(176);
        mv.visitMaxs(1, 0);
        mv.visitEnd();
    }

    private void emitByteArrayAccessor(ClassWriter writer, int count, int countArg) {
        MethodVisitor mv = writer.visitMethod(9, "getData", "()[B", null, null);
        mv.visitCode();
        mv.visitLdcInsn(countArg);
        mv.visitIntInsn(188, 8);
        mv.visitVarInsn(58, 0);
        mv.visitInsn(3);
        mv.visitVarInsn(54, 1);

        for (int idx = 0; idx < count; idx++) {
            mv.visitMethodInsn(184, this.nameOrTag, "getDataPart" + idx, "()[B", false);
            mv.visitVarInsn(58, 2);
            mv.visitVarInsn(25, 2);
            mv.visitInsn(3);
            mv.visitVarInsn(25, 0);
            mv.visitVarInsn(21, 1);
            mv.visitVarInsn(25, 2);
            mv.visitInsn(190);
            mv.visitMethodInsn(184, "java/lang/System", "arraycopy", "(Ljava/lang/Object;ILjava/lang/Object;II)V", false);
            mv.visitVarInsn(21, 1);
            mv.visitVarInsn(25, 2);
            mv.visitInsn(190);
            mv.visitInsn(96);
            mv.visitVarInsn(54, 1);
        }

        mv.visitVarInsn(25, 0);
        mv.visitInsn(176);
        mv.visitMaxs(5, 3);
        mv.visitEnd();
    }

    public void finishNode(byte[] data) {
        ClassWriter cw = new ClassWriter(3);
        cw.visit(52, 4113, this.nameOrTag, null, Main.runtimeMemberNames[7], null);
        cw.visitField(25, "SHELL_KEY", "J", null, this.encryptionSeed).visitEnd();
        if (data.length == 0) {
            this.emitByteArrayAccessor(cw);
        } else {
            int len = (data.length + 4000 - 1) / 4000;

            for (int idx = 0; idx < len; idx++) {
                int count = idx * 4000;
                int intBound = Math.min((idx + 1) * 4000, data.length);
                this.getDataPartName(cw, idx, data, count, intBound);
            }

            this.getDataChunkName(cw, len);
            this.emitByteArraySliceAccessor(cw, data.length);
            this.emitByteArrayAccessor(cw, len, data.length);
        }

        cw.visitEnd();
        byte[] rawBytes = cw.toByteArray();
        this.stateValue.computeConsumeClassEntry(this.nameOrTag, new ClassMetadataEntry(new ClassReader(rawBytes), true, rawBytes));
    }

    private void emitByteArraySliceAccessor(ClassWriter writer, int count) {
        MethodVisitor mv = writer.visitMethod(4105, "getDataSlice", "(II)[B", null, null);
        mv.visitCode();
        Label label = new Label();
        mv.visitVarInsn(21, 1);
        mv.visitJumpInsn(157, label);
        mv.visitInsn(3);
        mv.visitIntInsn(188, 8);
        mv.visitInsn(176);
        mv.visitLabel(label);
        Label labelAlt = new Label();
        Label labelNext = new Label();
        mv.visitVarInsn(21, 0);
        mv.visitJumpInsn(156, labelAlt);
        mv.visitTypeInsn(187, "java/lang/ArrayIndexOutOfBoundsException");
        mv.visitInsn(89);
        mv.visitMethodInsn(183, "java/lang/ArrayIndexOutOfBoundsException", "<init>", "()V", false);
        mv.visitInsn(191);
        mv.visitLabel(labelAlt);
        mv.visitVarInsn(21, 0);
        mv.visitVarInsn(21, 1);
        mv.visitInsn(96);
        mv.visitLdcInsn(count);
        mv.visitJumpInsn(164, labelNext);
        mv.visitTypeInsn(187, "java/lang/ArrayIndexOutOfBoundsException");
        mv.visitInsn(89);
        mv.visitMethodInsn(183, "java/lang/ArrayIndexOutOfBoundsException", "<init>", "()V", false);
        mv.visitInsn(191);
        mv.visitLabel(labelNext);
        mv.visitVarInsn(21, 1);
        mv.visitIntInsn(188, 8);
        mv.visitVarInsn(58, 2);
        mv.visitInsn(3);
        mv.visitVarInsn(54, 3);
        mv.visitVarInsn(21, 0);
        mv.visitVarInsn(54, 4);
        Label labelCur = new Label();
        Label labelPrev = new Label();
        mv.visitLabel(labelCur);
        mv.visitVarInsn(21, 3);
        mv.visitVarInsn(21, 1);
        mv.visitJumpInsn(162, labelPrev);
        mv.visitVarInsn(21, 4);
        mv.visitLdcInsn(4000);
        mv.visitInsn(108);
        mv.visitVarInsn(54, 5);
        mv.visitVarInsn(21, 4);
        mv.visitVarInsn(21, 5);
        mv.visitLdcInsn(4000);
        mv.visitInsn(104);
        mv.visitInsn(100);
        mv.visitVarInsn(54, 6);
        mv.visitVarInsn(21, 5);
        mv.visitMethodInsn(184, this.nameOrTag, "getDataChunk", "(I)[B", false);
        mv.visitVarInsn(58, 7);
        Label labelExtra = new Label();
        mv.visitVarInsn(25, 7);
        mv.visitJumpInsn(199, labelExtra);
        mv.visitTypeInsn(187, "java/lang/ArrayIndexOutOfBoundsException");
        mv.visitInsn(89);
        mv.visitMethodInsn(183, "java/lang/ArrayIndexOutOfBoundsException", "<init>", "()V", false);
        mv.visitInsn(191);
        mv.visitLabel(labelExtra);
        mv.visitVarInsn(21, 1);
        mv.visitVarInsn(21, 3);
        mv.visitInsn(100);
        mv.visitVarInsn(25, 7);
        mv.visitInsn(190);
        mv.visitVarInsn(21, 6);
        mv.visitInsn(100);
        mv.visitMethodInsn(184, "java/lang/Math", "min", "(II)I", false);
        mv.visitVarInsn(54, 8);
        Label labelWork = new Label();
        mv.visitVarInsn(21, 8);
        mv.visitJumpInsn(157, labelWork);
        mv.visitTypeInsn(187, "java/lang/ArrayIndexOutOfBoundsException");
        mv.visitInsn(89);
        mv.visitMethodInsn(183, "java/lang/ArrayIndexOutOfBoundsException", "<init>", "()V", false);
        mv.visitInsn(191);
        mv.visitLabel(labelWork);
        mv.visitVarInsn(25, 7);
        mv.visitVarInsn(21, 6);
        mv.visitVarInsn(25, 2);
        mv.visitVarInsn(21, 3);
        mv.visitVarInsn(21, 8);
        mv.visitMethodInsn(184, "java/lang/System", "arraycopy", "(Ljava/lang/Object;ILjava/lang/Object;II)V", false);
        mv.visitIincInsn(3, 0);
        mv.visitVarInsn(21, 3);
        mv.visitVarInsn(21, 8);
        mv.visitInsn(96);
        mv.visitVarInsn(54, 3);
        mv.visitVarInsn(21, 4);
        mv.visitVarInsn(21, 8);
        mv.visitInsn(96);
        mv.visitVarInsn(54, 4);
        mv.visitJumpInsn(167, labelCur);
        mv.visitLabel(labelPrev);
        mv.visitVarInsn(25, 2);
        mv.visitInsn(176);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }

    private void getDataChunkName(ClassWriter writer, int count) {
        MethodVisitor mv = writer.visitMethod(4106, "getDataChunk", "(I)[B", null, null);
        mv.visitCode();
        Label label = new Label();
        Label labelAlt = new Label();
        Label[] labelNext = new Label[count];

        for (int idx = 0; idx < count; idx++) {
            labelNext[idx] = new Label();
        }

        mv.visitVarInsn(21, 0);
        mv.visitTableSwitchInsn(0, count - 1, label, labelNext);

        for (int idxAlt = 0; idxAlt < count; idxAlt++) {
            mv.visitLabel(labelNext[idxAlt]);
            mv.visitMethodInsn(184, this.nameOrTag, "getDataPart" + idxAlt, "()[B", false);
            mv.visitJumpInsn(167, labelAlt);
        }

        mv.visitLabel(label);
        mv.visitInsn(1);
        mv.visitLabel(labelAlt);
        mv.visitInsn(176);
        mv.visitMaxs(0, 0);
        mv.visitEnd();
    }
}
