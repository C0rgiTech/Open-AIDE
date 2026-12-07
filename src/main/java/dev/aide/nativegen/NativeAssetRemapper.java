package dev.aide.nativegen;

import dev.aide.Main;
import dev.aide.ObfuscatorConfig;
import dev.aide.model.ClassMetadataEntry;
import dev.aide.util.AideLogger;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Type;
import org.objectweb.asm.commons.ClassRemapper;
import org.objectweb.asm.commons.Remapper;
import org.objectweb.asm.tree.FieldNode;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Map;
import java.util.Map.Entry;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

public class NativeAssetRemapper {
    public static final String ORIGINAL_SERVICE_RVA_NAME = "dev/aide/runtime/EncryptionService$RvaData";
    public static final String PLACEHOLDER_MARKER_FIELD = "__AIDE_INJECTABLE_PLACEHOLDER__";
    public static final String ORIGINAL_LOADER_NAME = "dev/aide/JNICLoader";
    public static final String ORIGINAL_SERVICE_NAME = "dev/aide/runtime/EncryptionService";
    private final Main main;
    private final ObfuscatorConfig config;

    public NativeAssetRemapper(Main obfuscator) {
        this.main = obfuscator;
        this.config = obfuscator.getConfig();
    }

    private static byte[] remapInjectableClass(byte[] data, String textAlt) {
        if (data != null && textAlt != null && !textAlt.isEmpty()) {
            final String textNext = textAlt.replace('.', '/');

            try {
                ClassReader cr = new ClassReader(data);
                final String textCur = cr.getClassName();
                if (textNext.equals(textCur)) {
                    return data;
                }

                ClassWriter cw = new ClassWriter(0);
                ClassRemapper classRemapper = new ClassRemapper(cw, new Remapper() {
                    @Override
                    public String map(String text) {
                        return textCur.equals(text) ? textNext : text;
                    }
                });
                cr.accept(classRemapper, 8);
                AideLogger.info("Remapped injectable class bytes: {} -> {}", textCur, textNext);
                return cw.toByteArray();
            } catch (Throwable ex) {
                AideLogger.warn("Failed to remap injectable class bytes to {}: {}", textNext, ex.getMessage());
                return data;
            }
        } else {
            return data;
        }
    }

    public static boolean isLegacyAideClass(String text) {
        if (text == null) {
            return false;
        }

        String textAlt = text.replace('.', '/');
        return textAlt.equals("aide/ILi/iiI")
                || textAlt.equals("aide/ILi/Oii")
                || textAlt.startsWith("dev/aide/runtime/EncryptionService" + Main.runtimeMemberNames[3])
                || textAlt.equals("dev/aide/runtime/EncryptionService$RvaData");
    }

    public static byte[] readStreamBytes(Class<?> owner, String text, String textAlt) {
        try (InputStream in = owner.getResourceAsStream(text)) {
            if (in == null) {
                return null;
            }

            ZipEntry zipEntry;
            try (ZipInputStream zipInputStream = new ZipInputStream(in)) {
                while ((zipEntry = zipInputStream.getNextEntry()) != null) {
                    if (textAlt.equals(zipEntry.getName())) {
                        return readStreamBytes(zipInputStream);
                    }
                }
            }
        } catch (IOException ioEx) {
            AideLogger.debug("Failed to load class from binary resource: {} - {}", text, ioEx.getMessage());
        }

        return null;
    }

    private static byte[] readStreamBytes(InputStream in) throws IOException {
        ByteArrayOutputStream byteOut = new ByteArrayOutputStream();
        byte[] bytes = new byte[8192];

        int count;
        while ((count = in.read(bytes)) != -1) {
            byteOut.write(bytes, 0, count);
        }

        return byteOut.toByteArray();
    }

    private void preInjectLoaderClass() {
        byte[] bytes = this.resolveLoaderClassBytes();
        if (bytes == null) {
            AideLogger.warn("JNICLoader.class not found in resources, skipping pre-injection.");
        } else {
            try {
                bytes = remapInjectableClass(bytes, "aide/ILi/iiI");
                ClassReader cr = new ClassReader(bytes);
                ClassMetadataEntry classEntry = ClassMetadataEntry.createClassAnalyzer(cr, bytes);
                classEntry.getClassNode().version = 52;
                this.main.getClasses().put("aide/ILi/iiI", classEntry);
                AideLogger.info("Pre-injected JNICLoader template: {}", "aide/ILi/iiI");
            } catch (Exception ex) {
                AideLogger.error("Failed to pre-inject JNICLoader", ex);
            }
        }
    }

    public boolean computeMatchesTargetPattern(String text) {
        if (text == null) {
            return false;
        } else {
            String textAlt = text.replace('.', '/');
            if (textAlt.equals("aide/ILi/iiI")) {
                return true;
            } else if (textAlt.equals("aide/ILi/Oii")) {
                return true;
            } else if (textAlt.startsWith("dev/aide/runtime/EncryptionService" + Main.runtimeMemberNames[3])) {
                return true;
            } else if (textAlt.equals("dev/aide/runtime/EncryptionService$RvaData")) {
                return true;
            } else {
                String textNext = this.internalToBinaryName();
                String textCur = this.getEncryptionMasterName();
                if (textNext != null && textAlt.equals(textNext)) {
                    return true;
                } else {
                    return textCur != null && textAlt.equals(textCur) ? true : textCur != null && textAlt.startsWith(textCur + Main.runtimeMemberNames[3]);
                }
            }
        }
    }

    private byte[] resolveLoaderClassBytes() {
        String[] strings = new String[]{"/dev/aide/JNICLoader.class", "/dev/aide/JNICLoader.class"};

        for (String text : strings) {
            try (InputStream in = this.getClass().getResourceAsStream(text)) {
                if (in != null) {
                    AideLogger.info("Loaded JNICLoader from classpath");
                    return readStreamBytes(in);
                }
            } catch (IOException ioEx) {
                AideLogger.debug("Failed to load JNICLoader from resource: {}", text);
            }
        }

        byte[] bytes = readStreamBytes(this.getClass(), "/binaries/aide-loader.bin", "dev/aide/JNICLoader.class");
        if (bytes != null) {
            AideLogger.info("Loaded JNICLoader from aide-loader.bin");
            return bytes;
        } else {
            return null;
        }
    }

    private byte[] encodeBytePayload(InputStream in) throws IOException {
        return readStreamBytes(in);
    }

    public void preinjectSupportClasses() {
        AideLogger.info("Pre-injecting support classes for obfuscation chain...");
        this.preInjectLoaderClass();
        this.isRvaClassRef();
        AideLogger.info("Pre-injection completed. JNICLoader and EncryptionService are now in the obfuscation chain.");
    }

    private void isRvaClassRef() {
        try {
            byte[] bytes = this.usedByIsRvaClassRef();
            if (bytes == null) {
                AideLogger.warn("EncryptionService not found in binaries, creating placeholder.");
                bytes = this.usedByIsRvaClassRef("aide/ILi/Oii");
            } else {
                bytes = remapInjectableClass(bytes, "aide/ILi/Oii");
            }

            ClassReader cr = new ClassReader(bytes);
            ClassMetadataEntry classEntry = ClassMetadataEntry.createClassAnalyzer(cr, bytes);
            classEntry.getClassNode().version = 52;
            this.main.getClasses().put("aide/ILi/Oii", classEntry);
            AideLogger.info("Pre-injected EncryptionService: {}", "aide/ILi/Oii");
        } catch (Exception ex) {
            AideLogger.error("Failed to pre-inject EncryptionService", ex);
        }
    }

    private void emitStubMethod(ClassWriter writer, int count, String text, String textArg, String text2) {
        MethodVisitor mv = writer.visitMethod(count, text, textArg, null, null);
        mv.visitCode();
        Type type = Type.getReturnType(textArg);
        switch (type.getSort()) {
            case 0:
                mv.visitInsn(177);
                break;
            case 1:
            case 2:
            case 3:
            case 4:
            case 5:
                mv.visitInsn(3);
                mv.visitInsn(172);
                break;
            case 6:
                mv.visitInsn(11);
                mv.visitInsn(174);
                break;
            case 7:
                mv.visitInsn(9);
                mv.visitInsn(173);
                break;
            case 8:
                mv.visitInsn(14);
                mv.visitInsn(175);
                break;
            case 9:
            case 10:
                mv.visitInsn(1);
                mv.visitInsn(176);
                break;
            default:
                mv.visitInsn(177);
        }

        mv.visitMaxs(1, 1);
        mv.visitEnd();
    }

    public String getEncryptionMasterName() {
        if (this.main.getRenamerPass() != null) {
            Map map = this.main.getRenamerPass().getClassNameMappings();
            if (map != null) {
                String text = "aide/ILi/Oii".replace('/', '.');
                if (map.containsKey(text)) {
                    return ((String) map.get(text)).replace('.', '/');
                }

                if (map.containsKey("aide/ILi/Oii")) {
                    return (String) map.get("aide/ILi/Oii");
                }
            }
        }

        for (Entry entry : this.main.getClasses().entrySet()) {
            if (this.isInjectablePlaceholder((ClassMetadataEntry) entry.getValue())) {
                return (String) entry.getKey();
            }
        }

        String textAlt = this.config.config$getEncryptionMasterName();
        return textAlt != null && !textAlt.isEmpty() ? textAlt : "aide/ILi/Oii";
    }

    private boolean embedNbspKeys(ClassMetadataEntry context) {
        if (context.getClassNode() != null && context.getClassNode().fields != null) {
            boolean booleanFlag = false;
            boolean flag = false;
            boolean flagAlt = false;
            boolean flagNext = false;
            boolean flagCur = false;
            boolean flagPrev = false;
            boolean flagExtra = false;

            for (FieldNode fieldNode : context.getClassNode().fields) {
                switch (fieldNode.name) {
                    case "IDX_NAME":
                        booleanFlag = true;
                        break;
                    case "NBSP_KEY_A":
                        flag = true;
                        break;
                    case "NBSP_KEY_B":
                        flagAlt = true;
                        break;
                    case "NBSP_HMAC_A":
                        flagNext = true;
                        break;
                    case "NBSP_HMAC_B":
                        flagCur = true;
                        break;
                    case "NBSP_FRAG_A":
                        flagPrev = true;
                        break;
                    case "NBSP_FRAG_B":
                        flagExtra = true;
                }
            }

            return booleanFlag && flag && flagAlt && flagNext && flagCur && flagPrev && flagExtra;
        } else {
            return false;
        }
    }

    public String internalToBinaryName() {
        if (this.main.getRenamerPass() != null) {
            Map map = this.main.getRenamerPass().getClassNameMappings();
            if (map != null) {
                String text = "aide/ILi/iiI".replace('/', '.');
                if (map.containsKey(text)) {
                    return ((String) map.get(text)).replace('.', '/');
                }

                if (map.containsKey("aide/ILi/iiI")) {
                    return (String) map.get("aide/ILi/iiI");
                }
            }
        }

        for (Entry entry : this.main.getClasses().entrySet()) {
            if (this.embedNbspKeys((ClassMetadataEntry) entry.getValue())) {
                return (String) entry.getKey();
            }
        }

        String textAlt = this.config.getJnicLoaderInternalName();
        return textAlt != null && !textAlt.isEmpty() ? textAlt : "aide/ILi/iiI";
    }

    private boolean isInjectablePlaceholder(ClassMetadataEntry context) {
        if (context.getClassNode() != null && context.getClassNode().fields != null) {
            for (FieldNode fieldNode : context.getClassNode().fields) {
                if ("__AIDE_INJECTABLE_PLACEHOLDER__".equals(fieldNode.name)) {
                    return true;
                }
            }

            return false;
        } else {
            return false;
        }
    }

    private byte[] usedByIsRvaClassRef() {
        byte[] bytes = readStreamBytes(this.getClass(), "/binaries/aide-service.bin", "dev/aide/runtime/EncryptionService.class");
        if (bytes != null) {
            AideLogger.info("Loaded EncryptionService from aide-service.bin");
            return bytes;
        }

        String[] strings = new String[]{"/dev/aide/runtime/EncryptionService.class", "/dev/aide/runtime/EncryptionService.class"};

        for (String text : strings) {
            try (InputStream in = this.getClass().getResourceAsStream(text)) {
                if (in != null) {
                    return readStreamBytes(in);
                }
            } catch (IOException ioEx) {
                AideLogger.debug("Failed to load EncryptionService from resource: {}", text);
            }
        }

        return null;
    }

    private byte[] usedByIsRvaClassRef(String text) {
        ClassWriter cw = new ClassWriter(3);
        cw.visit(52, 17, text, null, Main.runtimeMemberNames[7], null);
        cw.visitField(10, "__AIDE_INJECTABLE_PLACEHOLDER__", "Z", null, Boolean.TRUE).visitEnd();
        cw.visitField(10, "rvaData", "[B", null, null).visitEnd();
        cw.visitField(10, "initialized", "Z", null, null).visitEnd();
        cw.visitField(10, "classKeys", "[[J", null, null).visitEnd();
        cw.visitField(10, "classNames", "[Ljava/lang/String;", null, null).visitEnd();
        cw.visitField(10, "frag0", "J", null, 0L).visitEnd();
        cw.visitField(10, "frag1", "J", null, 0L).visitEnd();
        cw.visitField(10, "frag2", "J", null, 0L).visitEnd();
        cw.visitField(10, "frag3", "J", null, 0L).visitEnd();
        MethodVisitor mv = cw.visitMethod(2, Main.runtimeMemberNames[1], Main.runtimeMemberNames[2], null, null);
        mv.visitCode();
        mv.visitVarInsn(25, 0);
        mv.visitMethodInsn(183, Main.runtimeMemberNames[7], Main.runtimeMemberNames[1], Main.runtimeMemberNames[2], false);
        mv.visitInsn(177);
        mv.visitMaxs(1, 1);
        mv.visitEnd();
        MethodVisitor mvAlt = cw.visitMethod(8, Main.runtimeMemberNames[0], Main.runtimeMemberNames[2], null, null);
        mvAlt.visitCode();
        mvAlt.visitInsn(177);
        mvAlt.visitMaxs(0, 0);
        mvAlt.visitEnd();
        this.emitStubMethod(cw, 9, "getRvaData", "()[B", text);
        this.emitStubMethod(cw, 9, "decryptInt", "([BIII)I", text);
        this.emitStubMethod(cw, 9, "decryptLong", "([BIII)J", text);
        this.emitStubMethod(cw, 9, "decryptFloat", "([BIII)F", text);
        this.emitStubMethod(cw, 9, "decryptDouble", "([BIII)D", text);
        this.emitStubMethod(cw, 9, "decryptString", "([BIIII)Ljava/lang/String;", text);
        this.emitStubMethod(cw, 9, "applyOps", "(III)I", text);
        this.emitStubMethod(cw, 9, "applyOpsLong", "(JIJ)J", text);
        this.emitStubMethod(cw, 9, "decryptBytes", "([BII)[B", text);
        this.emitStubMethod(cw, 9, "readIntFromRva", "([BI)I", text);
        cw.visitEnd();
        return cw.toByteArray();
    }
}
