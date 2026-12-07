package dev.aide.android;

import com.googlecode.d2j.dex.ClassVisitorFactory;
import com.googlecode.d2j.dex.Dex2Asm;
import com.googlecode.d2j.node.DexClassNode;
import com.googlecode.d2j.node.DexFileNode;
import com.googlecode.d2j.reader.DexFileReader;
import dev.aide.util.AideLogger;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;

import java.util.ArrayList;
import java.util.List;

/**
 * Converts dalvik {@code .dex} payloads into JVM {@link ClassNode}s with dex2jar.
 *
 * <p>dex2jar's {@code Dex2Asm} is the only dependency involved; the archived
 * smali/dexlib2 stack is not used. Conversion is attempted for the whole dex first
 * (fast, and it resolves inner-class metadata across the file). If a single
 * unsupported class aborts that pass, the converter retries class by class so one
 * bad class cannot cost the rest of the archive.
 */
public final class DexClassConverter {
    private DexClassConverter() {
    }

    public static final class Result {
        public final List<ClassNode> classes = new ArrayList<>();
        public int failed;
    }

    public static Result convert(byte[] dexBytes, String label) {
        Result result = new Result();
        DexFileNode fileNode = new DexFileNode();
        try {
            new DexFileReader(dexBytes).accept(fileNode);
        } catch (Throwable ex) {
            throw new IllegalStateException("Cannot parse dex " + label + ": " + ex.getMessage(), ex);
        }
        if (fileNode.clzs == null || fileNode.clzs.isEmpty()) {
            AideLogger.warn("Dex {} contains no classes", label);
            return result;
        }

        Dex2Asm dex2Asm = new Dex2Asm();
        ClassVisitorFactory factory = createFactory(result);
        try {
            dex2Asm.convertDex(fileNode, factory);
        } catch (Throwable ex) {
            AideLogger.warn(
                    "dex2jar failed while converting {} ({}); retrying class by class",
                    label,
                    ex.toString());
            result.classes.clear();
            result.failed = 0;
            for (DexClassNode classNode : fileNode.clzs) {
                try {
                    dex2Asm.convertClass(classNode, factory, fileNode);
                } catch (Throwable classEx) {
                    result.failed++;
                    AideLogger.warn(
                            "Skipping dex class {}: {}",
                            classNode.className,
                            classEx.toString());
                }
            }
        }
        return result;
    }

    private static ClassVisitorFactory createFactory(Result result) {
        return internalName -> {
            final ClassNode classNode = new ClassNode();
            return new ClassVisitor(Opcodes.ASM9, classNode) {
                private boolean complete;

                @Override
                public void visitEnd() {
                    super.visitEnd();
                    this.complete = true;
                    result.classes.add(classNode);
                }
            };
        };
    }
}
