package dev.aide.model;

import dev.aide.Main;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;

import java.io.IOException;
import java.util.function.Function;

public class HierarchyClassWriter extends ClassWriter {
    private final Function<String, byte[]> rawBytes;

    public HierarchyClassWriter(int count, Function<String, byte[]> function) {
        super(count);
        this.rawBytes = function;
    }

    private HierarchyClassWriter.ClassHierarchyCacheEntry emitGeneratedClass(byte[] bytes) throws IOException {
        ClassReader cr = new ClassReader(bytes);
        final HierarchyClassWriter.ClassHierarchyCacheEntry classHierarchyCacheEntry = new HierarchyClassWriter.ClassHierarchyCacheEntry();
        cr.accept(new ClassVisitor(589824) {
            @Override
            public void visit(int count, int countAlt, String textAlt, String text, String textAltAlt, String[] parts) {
                classHierarchyCacheEntry.indexOrCount = countAlt;
                classHierarchyCacheEntry.nameOrTag = textAltAlt;
                classHierarchyCacheEntry.flag = (countAlt & 512) != 0;
            }
        }, 7);
        return classHierarchyCacheEntry;
    }

    @Override
    protected String getCommonSuperClass(String text, String textAlt) {
        try {
            if (text.equals(textAlt)) {
                return text;
            }

            if (text.charAt(0) != '[' && textAlt.charAt(0) != '[') {
                byte[] bytes = this.rawBytes != null ? this.rawBytes.apply(text) : null;
                byte[] bytesAlt = this.rawBytes != null ? this.rawBytes.apply(textAlt) : null;
                if (bytes != null && bytesAlt != null) {
                    HierarchyClassWriter.ClassHierarchyCacheEntry classHierarchyCacheEntry = this.emitGeneratedClass(bytes);
                    HierarchyClassWriter.ClassHierarchyCacheEntry classHierarchyCacheEntryAlt = this.emitGeneratedClass(bytesAlt);
                    if (!classHierarchyCacheEntry.flag && !classHierarchyCacheEntryAlt.flag) {
                        String textNext = textAlt;

                        while (textNext != null && !textNext.equals(Main.runtimeMemberNames[7])) {
                            if (text.equals(textNext)) {
                                return text;
                            }

                            byte[] bytesNext = this.rawBytes.apply(textNext);
                            if (bytesNext == null) {
                                break;
                            }

                            HierarchyClassWriter.ClassHierarchyCacheEntry classHierarchyCacheEntryNext = this.emitGeneratedClass(bytesNext);
                            textNext = classHierarchyCacheEntryNext.nameOrTag;
                        }

                        textNext = text;

                        while (textNext != null && !textNext.equals(Main.runtimeMemberNames[7])) {
                            if (textAlt.equals(textNext)) {
                                return textAlt;
                            }

                            byte[] bytesCur = this.rawBytes.apply(textNext);
                            if (bytesCur == null) {
                                break;
                            }

                            HierarchyClassWriter.ClassHierarchyCacheEntry classHierarchyCacheEntryCur = this.emitGeneratedClass(bytesCur);
                            textNext = classHierarchyCacheEntryCur.nameOrTag;
                        }

                        textNext = classHierarchyCacheEntry.nameOrTag;

                        while (textNext != null && !textNext.equals(Main.runtimeMemberNames[7])) {
                            String textCur = textAlt;

                            while (textCur != null && !textCur.equals(Main.runtimeMemberNames[7])) {
                                if (textNext.equals(textCur)) {
                                    return textNext;
                                }

                                byte[] bytesPrev = this.rawBytes.apply(textCur);
                                if (bytesPrev == null) {
                                    break;
                                }

                                HierarchyClassWriter.ClassHierarchyCacheEntry classHierarchyCacheEntryPrev = this.emitGeneratedClass(bytesPrev);
                                textCur = classHierarchyCacheEntryPrev.nameOrTag;
                            }

                            byte[] bytesExtra = this.rawBytes.apply(textNext);
                            if (bytesExtra == null) {
                                break;
                            }

                            HierarchyClassWriter.ClassHierarchyCacheEntry classHierarchyCacheEntryExtra = this.emitGeneratedClass(bytesExtra);
                            textNext = classHierarchyCacheEntryExtra.nameOrTag;
                        }

                        return Main.runtimeMemberNames[7];
                    } else {
                        return Main.runtimeMemberNames[7];
                    }
                } else {
                    return Main.runtimeMemberNames[7];
                }
            } else {
                return !text.equals(textAlt) ? Main.runtimeMemberNames[7] : text;
            }
        } catch (Exception ex) {
            return Main.runtimeMemberNames[7];
        }
    }

    private static class ClassHierarchyCacheEntry {
        int indexOrCount;
        String nameOrTag;
        boolean flag;
    }
}
