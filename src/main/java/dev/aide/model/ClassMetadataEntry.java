package dev.aide.model;

import dev.aide.util.AideLogger;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.*;

import java.util.*;
import java.util.stream.Stream;

public class ClassMetadataEntry implements Opcodes {
    private static final int INPUT_READER_FLAGS = 4;
    private static final int LIB_READER_FLAGS = 7;
    private static final int CP_COUNT_OFFSET = 8;
    private final List<ClassMetadataEntry> subClasses;
    private final boolean libraryClass;
    private final List<ClassMetadataEntry> superClasses = new ArrayList<>();
    private final List<MethodAccessFlags> methods;
    private final String internalName;
    private final List<FieldAccessFlags> fields;
    public ClassNode classNode;
    public List<String> extraTags;
    private byte[] rawClassBytes;

    public ClassMetadataEntry(ClassReader cr, boolean flag, byte[] bytes) {
        this.subClasses = new ArrayList<>();
        this.extraTags = new ArrayList<>(Collections.singletonList("SkyShield1.0"));
        this.rawClassBytes = bytes;
        ClassNode classNode = new ClassNode();
        cr.accept(classNode, flag ? 7 : 10);
        this.classNode = classNode;
        this.internalName = classNode.name;
        this.libraryClass = flag;
        this.methods = MethodAnalyzerCollector.collectFieldAnalyzers(this);
        this.fields = FieldAnalyzerCollector.collectFieldAnalyzers(this);
    }

    public ClassMetadataEntry(ClassNode classNode, boolean flag) {
        this.subClasses = new ArrayList<>();
        this.extraTags = new ArrayList<>(Collections.singletonList("SkyShield1.0"));
        this.classNode = classNode;
        this.internalName = classNode.name;
        this.libraryClass = flag;
        this.methods = MethodAnalyzerCollector.collectFieldAnalyzers(this);
        this.fields = FieldAnalyzerCollector.collectFieldAnalyzers(this);
        this.rawClassBytes = null;
    }

    public static ClassMetadataEntry createClassAnalyzer(ClassReader cr) {
        return new ClassMetadataEntry(cr, true, null);
    }

    public static ClassMetadataEntry createClassAnalyzer(ClassReader cr, byte[] bytes) {
        return new ClassMetadataEntry(cr, false, bytes);
    }

    public boolean hasVisibleAnnotations() {
        return this.classNode.visibleAnnotations != null && !this.classNode.visibleAnnotations.isEmpty();
    }

    public boolean isFinalFlag() {
        return (this.classNode.access & 16) != 0;
    }

    public boolean isModernClassVersion() {
        return this.classNode.version >= 55 && this.classNode.version != 196653;
    }

    public int computeClassHeaderHash() {
        ClassWriter cw = new ClassWriter(0);
        this.extraTags.forEach(cw::newUTF8);
        this.classNode.accept(cw);
        byte[] rawBytes = cw.toByteArray();
        return (rawBytes[8] & 0xFF) << 8 | rawBytes[9] & 0xFF;
    }

    public boolean isSynchronizedOrSuperFlag() {
        return (this.classNode.access & 32) != 0;
    }

    public int getDefaultConstantSeven() {
        return 7;
    }

    public boolean computeHasMethodWithNativeFlag() {
        for (MethodAccessFlags methodEntry : this.methods) {
            if ((methodEntry.getMethodNode().access & 256) != 0) {
                return true;
            }
        }

        return false;
    }

    public void clearAccessFlagBit(int count) {
        this.classNode.access &= ~count;
    }

    public List<String> getExtraTags() {
        return this.extraTags;
    }

    public void setExtraTags(List<String> items) {
        this.extraTags = items;
    }

    public boolean isModuleOrRecordFlag() {
        return (this.classNode.access & 65536) != 0;
    }

    public boolean isLegacyClassVersion() {
        return this.classNode.version <= 49 || this.classNode.version == 196653;
    }

    public String getName() {
        return this.classNode.name;
    }

    private void removeBrokenTryCatch() {
        for (MethodNode methodNode : this.classNode.methods) {
            if (methodNode.tryCatchBlocks != null && !methodNode.tryCatchBlocks.isEmpty()) {
                HashSet seen = new HashSet();

                for (AbstractInsnNode idx = methodNode.instructions.getFirst(); idx != null; idx = idx.getNext()) {
                    if (idx instanceof LabelNode) {
                        seen.add((LabelNode) idx);
                    }
                }

                int intCount = 0;
                Iterator iterator = methodNode.tryCatchBlocks.iterator();

                while (iterator.hasNext()) {
                    TryCatchBlockNode tryCatchBlockNode = (TryCatchBlockNode) iterator.next();
                    if (tryCatchBlockNode.start == null
                            || tryCatchBlockNode.end == null
                            || tryCatchBlockNode.handler == null
                            || !seen.contains(tryCatchBlockNode.start)
                            || !seen.contains(tryCatchBlockNode.end)
                            || !seen.contains(tryCatchBlockNode.handler)) {
                        iterator.remove();
                        intCount++;
                    }
                }

                if (intCount > 0) {
                    AideLogger.debug("Removed {} broken try-catch block(s) from method {}.{}", intCount, this.classNode.name, methodNode.name);
                }
            }
        }
    }

    public List<MethodAccessFlags> getMethods() {
        return this.methods;
    }

    public String getInternalName() {
        return this.internalName;
    }

    public int getDefaultConstantEight() {
        return 8;
    }

    public boolean getLibraryClass() {
        return this.libraryClass;
    }

    public boolean isPrivateFlag() {
        return (this.classNode.access & 2) != 0;
    }

    public boolean isEnumFlag() {
        return (this.classNode.access & 16384) != 0;
    }

    public void addExtraTag(String text) {
        this.extraTags.add(text);
    }

    public void registerFieldNode(FieldNode fieldNode) {
        synchronized (this.classNode.fields) {
            this.classNode.fields.add(fieldNode);
            this.fields.add(FieldAccessFlags.createMethodAnalyzer(fieldNode, this));
        }
    }

    public boolean isAnnotationFlag() {
        return (this.classNode.access & 8192) != 0;
    }

    public Stream<FieldAccessFlags> streamFields() {
        return this.getFields().stream();
    }

    public int getDefaultConstantFour() {
        return 4;
    }

    public boolean isAbstractFlag() {
        return (this.classNode.access & 1024) != 0;
    }

    public List<ClassMetadataEntry> getSuperClasses() {
        return this.superClasses;
    }

    public FieldNode resolveFieldNode(String text, String textAlt) {
        return this.classNode.fields.stream().filter(fieldNode -> text.equals(fieldNode.name) && textAlt.equals(fieldNode.desc)).findAny().orElse(null);
    }

    public boolean isInterfaceFlag() {
        return (this.classNode.access & 512) != 0;
    }

    public List<ClassMetadataEntry> getSubClasses() {
        return this.subClasses;
    }

    public byte[] getRawClassBytes() {
        return this.rawClassBytes;
    }

    public void setRawClassBytes(byte[] data) {
        this.rawClassBytes = data;
    }

    public List<FieldAccessFlags> getFields() {
        return this.fields;
    }

    public boolean hasMethodByNameAndDesc(String text, String textAlt) {
        return this.classNode.methods.stream().anyMatch(methodNode -> text.equals(methodNode.name) && textAlt.equals(methodNode.desc));
    }

    public boolean isPublicFlag() {
        return (this.classNode.access & 1) != 0;
    }

    private void scrubLineNumbers() {
        for (MethodNode methodNode : this.classNode.methods) {
            if (methodNode.instructions != null && methodNode.instructions.size() != 0) {
                HashSet seen = new HashSet();

                for (AbstractInsnNode idx = methodNode.instructions.getFirst(); idx != null; idx = idx.getNext()) {
                    if (idx instanceof LabelNode label) {
                        seen.add(label);
                    }
                }

                int intCount = 0;
                int count = 0;
                int countAlt = 0;
                AbstractInsnNode insn = methodNode.instructions.getFirst();

                while (insn != null) {
                    AbstractInsnNode abstractInsnNode = insn.getNext();
                    if (insn instanceof FrameNode) {
                        methodNode.instructions.remove(insn);
                        intCount++;
                    } else if (insn instanceof LineNumberNode lineNumberNode) {
                        if (lineNumberNode.start == null || !seen.contains(lineNumberNode.start)) {
                            methodNode.instructions.remove(insn);
                            count++;
                        }
                    } else if (insn instanceof JumpInsnNode jumpInsn) {
                        if (jumpInsn.label == null || !seen.contains(jumpInsn.label)) {
                            methodNode.instructions.remove(insn);
                            countAlt++;
                        }
                    } else if (insn instanceof TableSwitchInsnNode tableSwitchInsnNode) {
                        boolean flag = tableSwitchInsnNode.dflt == null || !seen.contains(tableSwitchInsnNode.dflt);
                        if (!flag && tableSwitchInsnNode.labels != null) {
                            for (LabelNode labelAlt : tableSwitchInsnNode.labels) {
                                if (labelAlt == null || !seen.contains(labelAlt)) {
                                    flag = true;
                                    break;
                                }
                            }
                        }

                        if (flag) {
                            methodNode.instructions.remove(insn);
                            countAlt++;
                        }
                    } else if (insn instanceof LookupSwitchInsnNode lookupSwitchInsnNode) {
                        boolean flagAlt = lookupSwitchInsnNode.dflt == null || !seen.contains(lookupSwitchInsnNode.dflt);
                        if (!flagAlt && lookupSwitchInsnNode.labels != null) {
                            for (LabelNode labelNext : lookupSwitchInsnNode.labels) {
                                if (labelNext == null || !seen.contains(labelNext)) {
                                    flagAlt = true;
                                    break;
                                }
                            }
                        }

                        if (flagAlt) {
                            methodNode.instructions.remove(insn);
                            countAlt++;
                        }
                    }

                    insn = abstractInsnNode;
                }

                int countNext = 0;
                if (methodNode.localVariables != null) {
                    Iterator iterator = methodNode.localVariables.iterator();

                    while (iterator.hasNext()) {
                        LocalVariableNode localVariableNode = (LocalVariableNode) iterator.next();
                        if (localVariableNode.start == null || localVariableNode.end == null || !seen.contains(localVariableNode.start) || !seen.contains(localVariableNode.end)) {
                            iterator.remove();
                            countNext++;
                        }
                    }
                }

                if (intCount + count + countAlt + countNext > 0) {
                    AideLogger.debug("Scrubbed {}.{}: frames={}, lines={}, jumps={}, locals={}", this.classNode.name, methodNode.name, intCount, count, countAlt, countNext);
                }
            }
        }
    }

    public ClassNode getClassNode() {
        return this.classNode;
    }

    public void setClassNode(ClassNode classNode) {
        this.classNode = classNode;
    }

    public boolean isDeprecatedFlag() {
        return (this.classNode.access & 131072) != 0;
    }

    public byte[] toByteArray() {
        if (!this.computeHasMethodWithNativeFlag() && this.rawClassBytes != null) {
            return this.rawClassBytes;
        }

        boolean flag = this.classNode.version >= 51;
        if (flag) {
            try {
                HierarchyClassWriter hierarchyClassWriter = new HierarchyClassWriter(2, text -> null);
                this.extraTags.forEach(hierarchyClassWriter::newUTF8);
                this.classNode.accept(hierarchyClassWriter);
                return hierarchyClassWriter.toByteArray();
            } catch (Throwable ex) {
                AideLogger.warn("Error writing class {} with COMPUTE_FRAMES: {}", this.classNode.name, ex.getMessage());
                this.removeBrokenTryCatch();

                try {
                    HierarchyClassWriter hierarchyClassWriterAlt = new HierarchyClassWriter(2, textAlt -> null);
                    this.extraTags.forEach(hierarchyClassWriterAlt::newUTF8);
                    this.classNode.accept(hierarchyClassWriterAlt);
                    AideLogger.info("Successfully wrote class {} with COMPUTE_FRAMES after repairing try-catch blocks", this.classNode.name);
                    return hierarchyClassWriterAlt.toByteArray();
                } catch (Throwable exAlt) {
                    AideLogger.warn("Second COMPUTE_FRAMES attempt failed for {}: {} — scrubbing stale frames/labels and retrying", this.classNode.name, exAlt.getMessage());
                    this.scrubLineNumbers();

                    try {
                        HierarchyClassWriter hierarchyClassWriterNext = new HierarchyClassWriter(2, textNext -> null);
                        this.extraTags.forEach(hierarchyClassWriterNext::newUTF8);
                        this.classNode.accept(hierarchyClassWriterNext);
                        AideLogger.info("Successfully wrote class {} with COMPUTE_FRAMES after scrubbing stale metadata", this.classNode.name);
                        return hierarchyClassWriterNext.toByteArray();
                    } catch (Throwable exNext) {
                        if (this.rawClassBytes != null) {
                            AideLogger.warn(
                                    "All COMPUTE_FRAMES attempts failed for {}: {} — using last-known-good bytes (some late-stage transforms will be lost for this class).",
                                    this.classNode.name,
                                    exNext.getMessage()
                            );
                            return this.rawClassBytes;
                        } else {
                            AideLogger.error("All COMPUTE_FRAMES attempts failed for {} and no fallback bytes available: {}", this.classNode.name, exNext.getMessage());
                            throw new RuntimeException(
                                    "Failed to serialize class "
                                            + this.classNode.name
                                            + " with COMPUTE_FRAMES, and no last-known-good bytes are available. Falling back to COMPUTE_MAXS would produce a class without StackMapTable, which the JVM rejects on Java 7+. Add this class to the appropriate filter (-"
                                            + this.classNode.name
                                            + ") to skip it.",
                                    exNext
                            );
                        }
                    }
                }
            }
        } else {
            try {
                HierarchyClassWriter hierarchyClassWriterCur = new HierarchyClassWriter(1, textCur -> null);
                this.extraTags.forEach(hierarchyClassWriterCur::newUTF8);
                this.classNode.accept(hierarchyClassWriterCur);
                return hierarchyClassWriterCur.toByteArray();
            } catch (Throwable exCur) {
                AideLogger.error("Error writing class {}: {}", this.classNode.name, exCur.getMessage());
                throw new RuntimeException("Failed to serialize class: " + this.classNode.name, exCur);
            }
        }
    }

    public boolean isProtectedFlag() {
        return (this.classNode.access & 4) != 0;
    }

    public MethodNode hasMethodWithName(String text, String textAlt) {
        return this.classNode.methods.stream().filter(methodNode -> text.equals(methodNode.name) && textAlt.equals(methodNode.desc)).findAny().orElse(null);
    }

    public void registerFieldNode(MethodNode methodNode) {
        synchronized (this.classNode.methods) {
            this.classNode.methods.add(methodNode);
            this.methods.add(MethodAccessFlags.createMethodAnalyzer(methodNode, this));
        }
    }

    public Stream<MethodAccessFlags> streamMethods() {
        return this.getMethods().stream();
    }

    public void setAccessFlagBits(int count) {
        this.classNode.access |= count;
    }

    public boolean computeMatchesTargetPattern(String text, String textAlt) {
        return this.classNode.fields.stream().anyMatch(fieldNode -> text.equals(fieldNode.name) && textAlt.equals(fieldNode.desc));
    }

    public List<String> getInterfaces() {
        return this.classNode.interfaces;
    }

    public String getSuperName() {
        return this.classNode.superName;
    }

    public boolean isModernClassVersionAlt() {
        return this.classNode.version >= 51 && this.classNode.version != 196653;
    }

    public boolean isSyntheticFlag() {
        return (this.classNode.access & 4096) != 0;
    }

    public boolean isMandatedFlag() {
        return (this.classNode.access & 32768) != 0;
    }

}
