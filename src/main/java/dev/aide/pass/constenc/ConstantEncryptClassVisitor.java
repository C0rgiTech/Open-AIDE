package dev.aide.pass.constenc;

import org.objectweb.asm.*;
import org.objectweb.asm.commons.GeneratorAdapter;
import org.objectweb.asm.commons.Method;
import org.objectweb.asm.tree.*;
import dev.aide.Main;
import dev.aide.model.ClassMetadataEntry;
import dev.aide.util.AideLogger;
import dev.aide.util.AntWildcardMatcher;
import dev.aide.util.ThrowingAction;

import java.io.IOException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

public class ConstantEncryptClassVisitor extends ClassVisitor {
    private final AtomicBoolean stateFlag;
    private final String nameOrTag;
    private final long[] seedWords;
    private boolean flag;
    private final List<ConstantEncryptClassVisitor.EncryptedFieldSpec> entries = new ArrayList<>();
    private final AtomicInteger counterSecondary;
    private final String nameOrTagSecondary;
    private final int indexOrCount;
    private final ConstantEncryptionConfig stateValue;
    private final SecureRandom secureRandom;
    private final ConstantPoolBuffer constantPool;
    private final AntWildcardMatcher filterMatcher;
    private final AtomicInteger counter;
    private final ClassMetadataEntry classEntry;

    public ConstantEncryptClassVisitor(
            ClassWriter cw,
            int count,
            ClassMetadataEntry classEntryAlt,
            AtomicBoolean atomicBoolean,
            SecureRandom secureRandomAlt,
            String text,
            ConstantEncryptionConfig constantEncryptionConfig,
            ConstantPoolBuffer constantPoolBuffer,
            AntWildcardMatcher antWildcardMatcher,
            String textAlt,
            int countAlt,
            long[] longArray,
            AtomicInteger atomicInteger
    ) {
        super(count, cw);
        this.classEntry = classEntryAlt;
        this.stateFlag = atomicBoolean;
        this.secureRandom = secureRandomAlt;
        this.nameOrTagSecondary = text;
        this.stateValue = constantEncryptionConfig;
        this.constantPool = constantPoolBuffer;
        this.filterMatcher = antWildcardMatcher;
        this.nameOrTag = textAlt;
        this.indexOrCount = countAlt;
        this.seedWords = longArray;
        this.counterSecondary = atomicInteger;
        this.counter = new AtomicInteger(0);
    }

    private ConstantEncryptClassVisitor.EncryptedFieldSpec reportUnsupportedFieldConst(String text, String textAlt, Object obj) throws IOException {
        int count = this.counterSecondary.getAndIncrement();
        byte[] bytes;
        ConstantTokenKind constantTokenKind;
        int countAlt;
        if (obj instanceof String textNext) {
            bytes = XteaPayloadCipher.encryptUtf8Payload(textNext, this.nameOrTag, this.seedWords[0], this.seedWords[1], this.seedWords[2], this.seedWords[3], this.indexOrCount, count, this.stateValue.level());
            constantTokenKind = ConstantTokenKind.STRING;
            countAlt = bytes.length;
        } else if (obj instanceof Integer integer) {
            bytes = XteaPayloadCipher.encryptPackedCount(integer, this.nameOrTag, this.seedWords[0], this.seedWords[1], this.seedWords[2], this.seedWords[3], this.indexOrCount, count, this.stateValue.level());
            constantTokenKind = ConstantTokenKind.INT;
            countAlt = 4;
        } else if (obj instanceof Long longValue) {
            bytes = XteaPayloadCipher.encodeBytePayload(longValue, this.nameOrTag, this.seedWords[0], this.seedWords[1], this.seedWords[2], this.seedWords[3], this.indexOrCount, count, this.stateValue.level());
            constantTokenKind = ConstantTokenKind.LONG;
            countAlt = 8;
        } else if (obj instanceof Float floatValue) {
            bytes = XteaPayloadCipher.encodeBytePayload(floatValue, this.nameOrTag, this.seedWords[0], this.seedWords[1], this.seedWords[2], this.seedWords[3], this.indexOrCount, count, this.stateValue.level());
            constantTokenKind = ConstantTokenKind.FLOAT;
            countAlt = 4;
        } else {
            if (!(obj instanceof Double doubleValue)) {
                throw new IOException("Unsupported field constant: " + obj.getClass().getName());
            }

            bytes = XteaPayloadCipher.encodeBytePayload(doubleValue, this.nameOrTag, this.seedWords[0], this.seedWords[1], this.seedWords[2], this.seedWords[3], this.indexOrCount, count, this.stateValue.level());
            constantTokenKind = ConstantTokenKind.DOUBLE;
            countAlt = 8;
        }

        int countNext = this.constantPool.countMatchingItems(bytes);
        int countCur = this.constantPool.readSharedNativeState(new ConstantTokenEntry(constantTokenKind, countNext, countAlt, this.indexOrCount, count));
        long seed = XteaPayloadCipher.hashPayloadWithKey(this.nameOrTag, this.seedWords[0], this.seedWords[1], this.seedWords[2], this.seedWords[3], this.indexOrCount);
        long seedAlt = ConstantEncryptMethodVisitor.tokenTableOverflow(countCur, constantTokenKind, countNext, countAlt, this.indexOrCount, count, seed);
        return new ConstantEncryptClassVisitor.EncryptedFieldSpec(text, textAlt, constantTokenKind, seedAlt);
    }

    @Override
    public FieldVisitor visitField(int count, String text, String textAlt, String text2, Object input) {
        if (this.checkThresholdOrCondition(count, textAlt, input)) {
            try {
                this.entries.add(this.reportUnsupportedFieldConst(text, textAlt, input));
                this.stateFlag.set(true);
                return super.visitField(count, text, textAlt, text2, null);
            } catch (IOException ioEx) {
                AideLogger.warn("Failed to encrypt field constant {}.{} — Detail: {}", this.classEntry.getName(), text, AideLogger.getThrowableDetail(ioEx), ioEx);
            }
        }

        return super.visitField(count, text, textAlt, text2, input);
    }

    private void emitTrampolineCall(GeneratorAdapter generatorAdapter, ConstantEncryptClassVisitor.EncryptedFieldSpec encryptedFieldSpec) {
        generatorAdapter.push(encryptedFieldSpec.token());
        generatorAdapter.invokeStatic(Type.getType("L" + this.nameOrTagSecondary + ";"), this.newStringMethodRef(encryptedFieldSpec));
        generatorAdapter.putStatic(Type.getObjectType(this.classEntry.getName()), encryptedFieldSpec.name(), Type.getType(encryptedFieldSpec.descriptor()));
    }

    @Override
    public MethodVisitor visitMethod(int count, String text, String textAlt, String text2, String[] parts) {
        if (Main.runtimeMemberNames[0].equals(text)) {
            this.flag = true;
        }

        MethodVisitor mv = super.visitMethod(count, text, textAlt, text2, parts);
        if (Main.runtimeMemberNames[0].equals(text) && !this.entries.isEmpty()) {
            mv = new ConstantEncryptClassVisitor.ClinitEncryptAdapter(this.api, mv, count, text, textAlt);
        }

        MethodNode methodNode = this.usedByVisitMethod(text, textAlt);
        MethodNode methodNodeAlt = methodNode != null ? methodNode : new MethodNode(count, text, textAlt, text2, parts);
        boolean entryName = this.parseTypeMarkerSuffix(this.classEntry.getName());
        if (!entryName && !this.filterMatcher.matchesMethodByName(this.nameOrTag, methodNodeAlt)) {
            return mv;
        }

        ThrowingAction throwingAction = () -> this.stateFlag.set(true);
        AtomicInteger counter = new AtomicInteger(0);
        AtomicInteger atomicInteger = Main.runtimeMemberNames[0].equals(text) ? this.counter : new AtomicInteger(0);
        return new ConstantEncryptMethodVisitor(
                mv,
                count,
                text,
                textAlt,
                this.classEntry.getName(),
                this.secureRandom,
                this.nameOrTagSecondary,
                this.stateValue,
                this.constantPool,
                throwingAction,
                counter,
                atomicInteger,
                this.isRewritableMethod(methodNodeAlt),
                this.nameOrTag,
                this.indexOrCount,
                this.seedWords,
                this.counterSecondary
        );
    }

    private boolean checkThresholdOrCondition(int count, String text, Object input) {
        if (this.stateValue.level() != EncryptionLevel.VMP || input == null) {
            return false;
        } else if ((count & 8) == 0) {
            return false;
        } else if (input instanceof String textAlt) {
            int len = textAlt.length();
            return this.stateValue.encryptStrings() && len >= this.stateValue.minStringLength() && len <= this.stateValue.maxStringLength();
        } else {
            return input instanceof Number && this.stateValue.encryptNumbers() && !text.equals("Ljava/lang/String;");
        }
    }

    private MethodNode usedByVisitMethod(String text, String textAlt) {
        for (MethodNode methodNode : this.classEntry.getClassNode().methods) {
            if (text.equals(methodNode.name) && textAlt.equals(methodNode.desc)) {
                return methodNode;
            }
        }

        return null;
    }

    private boolean scanLabelNodes(MethodNode methodNode) {
        if (methodNode.instructions != null && methodNode.instructions.size() != 0) {
            IdentityHashMap identityHashMap = new IdentityHashMap();
            int intCount = 0;

            for (AbstractInsnNode idx = methodNode.instructions.getFirst(); idx != null; intCount++) {
                if (idx instanceof LabelNode label) {
                    identityHashMap.put(label, intCount);
                }

                idx = idx.getNext();
            }

            intCount = 0;

            for (AbstractInsnNode idxAlt = methodNode.instructions.getFirst(); idxAlt != null; intCount++) {
                if (idxAlt instanceof JumpInsnNode jumpInsn) {
                    Integer integer = (Integer) identityHashMap.get(jumpInsn.label);
                    if (integer != null && integer <= intCount) {
                        return true;
                    }
                } else if (idxAlt instanceof IincInsnNode) {
                    return true;
                }

                idxAlt = idxAlt.getNext();
            }

            return false;
        } else {
            return false;
        }
    }

    private boolean isEligibleMethodOrInsn(MethodNode methodNode) {
        int intCount = 0;
        int count = 0;

        for (AbstractInsnNode idx = methodNode.instructions.getFirst(); idx != null; idx = idx.getNext()) {
            int intOpcode = idx.getOpcode();
            if (intOpcode >= 0) {
                if (this.isSingleByteOpcodeRange(intOpcode)) {
                    intCount++;
                }

                if (idx instanceof MethodInsnNode) {
                    count++;
                }
            }
        }

        return intCount >= 8 && intCount >= count;
    }

    private boolean isRewritableMethod(MethodNode methodNode) {
        if (methodNode == null) {
            return false;
        } else {
            return (methodNode.access & 1280) != 0 ? false : this.scanLabelNodes(methodNode) && this.isEligibleMethodOrInsn(methodNode);
        }
    }

    private boolean parseTypeMarkerSuffix(String text) {
        if (text != null && text.contains("/T_")) {
            int count = text.lastIndexOf("/T_");
            if (count > 0 && count + 3 < text.length()) {
                String textAlt = text.substring(count + 3);
                String[] strings = textAlt.split("_");
                if (strings.length >= 2) {
                    try {
                        Integer.parseInt(strings[0]);
                        return true;
                    } catch (NumberFormatException ex) {
                        return false;
                    }
                } else {
                    return false;
                }
            } else {
                return false;
            }
        } else {
            return false;
        }
    }

    private boolean isSingleByteOpcodeRange(int count) {
        return switch (count) {
            case 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116,
                 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 128, 129, 130, 131, 132, 133, 134, 135, 136,
                 137, 138, 139, 140, 141, 142, 143, 144 -> true;
            default -> false;
        };
    }

    @Override
    public void visitEnd() {
        if (!this.entries.isEmpty() && !this.flag) {
            MethodVisitor mv = super.visitMethod(8, Main.runtimeMemberNames[0], Main.runtimeMemberNames[2], null, null);
            GeneratorAdapter generatorAdapter = new GeneratorAdapter(mv, 8, Main.runtimeMemberNames[0], Main.runtimeMemberNames[2]);
            generatorAdapter.visitCode();

            for (ConstantEncryptClassVisitor.EncryptedFieldSpec encryptedFieldSpec : this.entries) {
                this.emitTrampolineCall(generatorAdapter, encryptedFieldSpec);
            }

            generatorAdapter.returnValue();
            generatorAdapter.endMethod();
        }

        super.visitEnd();
    }

    private Method newStringMethodRef(ConstantEncryptClassVisitor.EncryptedFieldSpec encryptedFieldSpec) {
        return switch (encryptedFieldSpec.type()) {
            case STRING -> new Method("p0", "(J)Ljava/lang/String;");
            case INT -> new Method("p1", "(J)I");
            case LONG -> new Method("p2", "(J)J");
            case FLOAT -> new Method("p3", "(J)F");
            case DOUBLE -> new Method("p4", "(J)D");
        };
    }

    private final class ClinitEncryptAdapter extends GeneratorAdapter {
        ClinitEncryptAdapter(int count, MethodVisitor mvAlt, int countAlt, String text, String textAlt) {
            super(count, mvAlt, countAlt, text, textAlt);
        }

        @Override
        public void visitCode() {
            super.visitCode();

            for (ConstantEncryptClassVisitor.EncryptedFieldSpec encryptedFieldSpec : ConstantEncryptClassVisitor.this.entries) {
                ConstantEncryptClassVisitor.this.emitTrampolineCall(this, encryptedFieldSpec);
            }
        }
    }

    private record EncryptedFieldSpec(String name, String descriptor, ConstantTokenKind type, long token) {

    }

}
