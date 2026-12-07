package dev.aide.model;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.FieldNode;

public class FieldAccessFlags implements Opcodes {
    private final String fieldName;
    private final ClassMetadataEntry ownerClass;
    private final String fieldDescriptor;
    private FieldNode fieldNode;

    public FieldAccessFlags(FieldNode fieldNode, ClassMetadataEntry context) {
        this.fieldNode = fieldNode;
        this.fieldName = fieldNode.name;
        this.fieldDescriptor = fieldNode.desc;
        this.ownerClass = context;
    }

    public static FieldAccessFlags createMethodAnalyzer(FieldNode fieldNode, ClassMetadataEntry context) {
        return new FieldAccessFlags(fieldNode, context);
    }

    public void setAccessFlagBits(int count) {
        this.fieldNode.access |= count;
    }

    public boolean checkThresholdOrCondition() {
        return this.fieldNode.visibleAnnotations != null && this.fieldNode.visibleAnnotations.size() > 0;
    }

    public boolean isPublicFlag() {
        return (1 & this.fieldNode.access) != 0;
    }

    public String getFieldName() {
        return this.fieldName;
    }

    public boolean isStaticFlag() {
        return (8 & this.fieldNode.access) != 0;
    }

    public String getFieldDescriptor() {
        return this.fieldDescriptor;
    }

    public boolean isSyntheticFlag() {
        return (4096 & this.fieldNode.access) != 0;
    }

    public boolean isPrivateFlag() {
        return (2 & this.fieldNode.access) != 0;
    }

    public void computeHasAccessFlag(int count) {
        this.fieldNode.access &= ~count;
    }

    public boolean isProtectedFlag() {
        return (4 & this.fieldNode.access) != 0;
    }

    public boolean isPublicFlagAlt() {
        return (1 & this.fieldNode.access) != 0;
    }

    public boolean isDeprecatedFlag() {
        return (131072 & this.fieldNode.access) != 0;
    }

    public FieldNode getFieldNode() {
        return this.fieldNode;
    }

    public void setFieldNode(FieldNode fieldNode) {
        this.fieldNode = fieldNode;
    }

    public ClassMetadataEntry getOwnerClass() {
        return this.ownerClass;
    }

    public boolean isFinalFlag() {
        return (16 & this.fieldNode.access) != 0;
    }

    public boolean isPublicFlagSecondary() {
        return (1 & this.fieldNode.access) != 0;
    }
}
