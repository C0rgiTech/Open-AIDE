package dev.aide.pass.constenc;

import dev.aide.Main;
import dev.aide.ObfuscatorConfig;
import dev.aide.model.ClassMetadataEntry;
import dev.aide.nativegen.NativeAssetRemapper;
import dev.aide.util.AideLogger;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.*;

import java.io.BufferedWriter;
import java.io.File;
import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.concurrent.atomic.AtomicInteger;

public class ResidualConstantAuditPass {
    private final Main main;
    private final ObfuscatorConfig config;

    public ResidualConstantAuditPass(Main obfuscator) {
        this.main = obfuscator;
        this.config = obfuscator.getConfig();
        this.noOpPassHook(obfuscator);
    }

    static String formatOutputText(java.lang.String text) {
        return text + "...";
    }

    private String formatJavaLangObject(Object input) {
        return "java.lang.Object@6608ebcf";
    }

    public void auditResidualConstants() {
        if (this.config.isAuditEnabled()) {
            AideLogger.info("Running residual-constant audit...");
            File file = this.resolveFile();
            AtomicInteger counter = new AtomicInteger();
            AtomicInteger atomicInteger = new AtomicInteger();
            AtomicInteger atomicIntegerAlt = new AtomicInteger();
            AtomicInteger atomicIntegerNext = new AtomicInteger();
            AtomicInteger atomicIntegerCur = new AtomicInteger();
            AtomicInteger atomicIntegerPrev = new AtomicInteger();
            AtomicInteger atomicIntegerExtra = new AtomicInteger();

            try (
                    BufferedWriter bufferedWriter = Files.newBufferedWriter(file.toPath(), StandardCharsets.UTF_8);
                    PrintWriter printWriter = new PrintWriter(bufferedWriter);
            ) {
                printWriter.println("type\tclass\tmember\tpreview");

                for (ClassMetadataEntry classEntry : this.main.classes.values()) {
                    if (classEntry != null && classEntry.getClassNode() != null) {
                        String entryName = classEntry.getName();
                        if (entryName != null && !this.checkThresholdOrCondition(entryName)) {
                            counter.incrementAndGet();
                            if (classEntry.getClassNode().fields != null) {
                                for (FieldNode fieldNode : classEntry.getClassNode().fields) {
                                    if (fieldNode.value != null) {
                                        atomicIntegerPrev.incrementAndGet();
                                        printWriter.printf("FIELD\t%s\t%s %s\t%s%n", entryName, fieldNode.name, fieldNode.desc, this.formatJavaLangObject(fieldNode.value));
                                    }
                                }
                            }

                            if (classEntry.getClassNode().methods != null) {
                                for (MethodNode methodNode : classEntry.getClassNode().methods) {
                                    if ((methodNode.access & 256) == 0 && (methodNode.access & 1024) == 0 && methodNode.instructions != null && methodNode.instructions.size() != 0) {
                                        atomicIntegerExtra.incrementAndGet();
                                        printWriter.printf("METHOD_BODY\t%s\t%s %s\tinsns=%d%n", entryName, methodNode.name, methodNode.desc, methodNode.instructions.size());
                                        boolean booleanFlag = false;

                                        for (AbstractInsnNode idx = methodNode.instructions.getFirst(); idx != null; idx = idx.getNext()) {
                                            if (idx instanceof LdcInsnNode ldcInsn) {
                                                Object obj = ldcInsn.cst;
                                                String text;
                                                if (obj instanceof String) {
                                                    text = "LDC_STR";
                                                    atomicIntegerAlt.incrementAndGet();
                                                } else if (obj instanceof Type) {
                                                    text = "LDC_TYPE";
                                                    atomicIntegerNext.incrementAndGet();
                                                } else {
                                                    text = "LDC_NUM";
                                                    atomicIntegerNext.incrementAndGet();
                                                }

                                                printWriter.printf("%s\t%s\t%s %s\t%s%n", text, entryName, methodNode.name, methodNode.desc, this.formatJavaLangObject(obj));
                                                booleanFlag = true;
                                            } else if (idx instanceof IntInsnNode intInsn && (idx.getOpcode() == 16 || idx.getOpcode() == 17)) {
                                                atomicIntegerCur.incrementAndGet();
                                                printWriter.printf("INT\t%s\t%s %s\t%d%n", entryName, methodNode.name, methodNode.desc, intInsn.operand);
                                                booleanFlag = true;
                                            }
                                        }

                                        if (booleanFlag) {
                                            atomicInteger.incrementAndGet();
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            } catch (IOException ioEx) {
                AideLogger.warn("Failed to write audit report to {}: {}", file, ioEx.getMessage());
                return;
            }

            AideLogger.info(
                    "Audit: scanned {} class(es); residual: {} methods, {} LDC strings, {} LDC type/num, {} BIPUSH/SIPUSH, {} field initializers",
                    counter.get(),
                    atomicInteger.get(),
                    atomicIntegerAlt.get(),
                    atomicIntegerNext.get(),
                    atomicIntegerCur.get(),
                    atomicIntegerPrev.get()
            );
            AideLogger.info("Audit: {} non-native Java method {} remain after native processing", atomicIntegerExtra.get(), atomicIntegerExtra.get() == 1 ? "body" : "bodies");
            AideLogger.info("Audit report written to: {}", file.getAbsolutePath());
        }
    }

    private File resolveFile() {
        String name = this.config.getAuditResidueFileName();
        if (name == null || name.isEmpty()) {
            name = "audit-residue.txt";
        }
        File parent = new File(this.config.data.outputJarPath).getParentFile();
        if (parent != null && !parent.exists()) {
            parent.mkdirs();
        }
        return new File(parent, name);
    }

    private boolean checkThresholdOrCondition(String text) {
        if (NativeAssetRemapper.isLegacyAideClass(text)) {
            return true;
        }
        return this.main.getNativeAssetRemapper() != null && this.main.getNativeAssetRemapper().computeMatchesTargetPattern(text);
    }

    private void noOpPassHook(Main aideObfuscator) {
        // observed to have no side effects on any Java-visible surface
    }
}
