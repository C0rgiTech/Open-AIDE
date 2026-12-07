package dev.aide.model;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.commons.CodeSizeEvaluator;
import org.objectweb.asm.tree.MethodNode;

public class MethodAccessFlags implements Opcodes {
    private static final int MAX_CODE_SIZE = 65535;
    private final ClassMetadataEntry ownerClass;
    private final String methodName;
    private final String methodDescriptor;
    private MethodNode methodNode;

    public MethodAccessFlags(MethodNode methodNode, ClassMetadataEntry context) {
        this.methodNode = methodNode;
        this.methodName = methodNode.name;
        this.methodDescriptor = methodNode.desc;
        this.ownerClass = context;
    }

    public static MethodAccessFlags createMethodAnalyzer(MethodNode methodNode, ClassMetadataEntry context) {
        return new MethodAccessFlags(methodNode, context);
    }

    public boolean isBridgeOrVolatileFlag() {
        return (64 & this.methodNode.access) != 0;
    }

    public int countHotEntries() {
        CodeSizeEvaluator codeSizeEvaluator = new CodeSizeEvaluator(null);
        this.methodNode.accept(codeSizeEvaluator);
        return codeSizeEvaluator.getMaxSize();
    }

    public boolean isStrictFlag() {
        return (2048 & this.methodNode.access) != 0;
    }

    public int invert16BitMask() {
        return 65535 - this.countHotEntries();
    }

    public boolean isAbstractFlag() {
        return (1024 & this.methodNode.access) != 0;
    }

    public boolean isSyntheticFlag() {
        return (4096 & this.methodNode.access) != 0;
    }

    public MethodNode getMethodNode() {
        return this.methodNode;
    }

    public void setMethodNode(MethodNode methodNode) {
        this.methodNode = methodNode;
    }

    public boolean isPublicFlag() {
        return (1 & this.methodNode.access) != 0;
    }

    public boolean isSynchronizedOrSuperFlag() {
        return (32 & this.methodNode.access) != 0;
    }

    public ClassMetadataEntry getOwnerClass() {
        return this.ownerClass;
    }

    public boolean isVarargsOrTransientFlag() {
        return (128 & this.methodNode.access) != 0;
    }

    public boolean isFinalFlag() {
        return (16 & this.methodNode.access) != 0;
    }

    public boolean isStaticFlag() {
        return (8 & this.methodNode.access) != 0;
    }

    public boolean isPrivateFlag() {
        return (2 & this.methodNode.access) != 0;
    }

    public void clearAccessFlags(int count) {
        this.methodNode.access &= ~count;
    }

    public boolean isMandatedFlag() {
        return (32768 & this.methodNode.access) != 0;
    }

    public boolean isProtectedFlag() {
        return (4 & this.methodNode.access) != 0;
    }

    public boolean isDeprecatedFlag() {
        return (131072 & this.methodNode.access) != 0;
    }

    public void setAccessFlagBits(int count) {
        this.methodNode.access |= count;
    }

    public String getMethodName() {
        return this.methodName;
    }

    public int allocateLocalSlots(boolean flag) {
        this.methodNode.maxLocals += flag ? 2 : 1;
        return this.methodNode.maxLocals - 1;
    }

    public String getMethodDescriptor() {
        return this.methodDescriptor;
    }

    public boolean hasAnyInstructions() {
        return this.methodNode.instructions.size() > 0;
    }

    public boolean checkThresholdOrCondition() {
        return this.methodNode.visibleAnnotations != null && !this.methodNode.visibleAnnotations.isEmpty();
    }

    public boolean isNativeFlag() {
        return (256 & this.methodNode.access) != 0;
    }
}
