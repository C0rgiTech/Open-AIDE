package dev.aide.model;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;

public class ClassFileSerializer {
    public static byte[] assembleClassFileWithMagic(byte[] data) {
        return assembleClassFile(data, 8);
    }

    public static byte[] assembleClassFile(byte[] data, int countAlt) {
        final int countNext = lookupByIndex(countAlt);
        ClassReader cr = new ClassReader(data);
        if (cr.readShort(6) <= countNext) {
            return data;
        }

        ClassWriter cw = new ClassWriter(2);
        cr.accept(new ClassVisitor(589824, cw) {
            @Override
            public void visit(int count, int countCur, String textAlt, String textNext, String text, String[] parts) {
                super.visit(countNext, countCur, textAlt, textNext, text, parts);
            }
        }, 0);
        return cw.toByteArray();
    }

    public static int lookupByIndex(int count) {
        return switch (count) {
            case 1 -> 196653;
            case 2 -> 46;
            case 3 -> 47;
            case 4 -> 48;
            case 5 -> 49;
            case 6 -> 50;
            case 7 -> 51;
            case 8 -> 52;
            case 9 -> 53;
            case 10 -> 54;
            case 11 -> 55;
            case 12 -> 56;
            case 13 -> 57;
            case 14 -> 58;
            case 15 -> 59;
            case 16 -> 60;
            case 17 -> 61;
            case 18 -> 62;
            case 19 -> 63;
            case 20 -> 64;
            case 21 -> 65;
            default -> 52;
        };
    }
}
