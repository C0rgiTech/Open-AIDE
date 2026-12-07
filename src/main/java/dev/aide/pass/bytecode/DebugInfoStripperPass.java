package dev.aide.pass.bytecode;

import dev.aide.Main;
import dev.aide.ObfuscatorConfig;
import dev.aide.model.ClassMetadataEntry;
import dev.aide.nativegen.NativeAssetRemapper;
import dev.aide.util.AideLogger;
import dev.aide.util.AntWildcardMatcher;
import dev.aide.util.TaskRetryExecutor;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.LineNumberNode;
import org.objectweb.asm.tree.MethodNode;

import java.util.ArrayList;
import java.util.concurrent.atomic.AtomicInteger;

public final class DebugInfoStripperPass {
    private final ObfuscatorConfig config;
    private final AntWildcardMatcher filterMatcher;
    private final Main main;

    public DebugInfoStripperPass(Main obfuscator) {
        this.main = obfuscator;
        this.config = obfuscator.getConfig();
        this.filterMatcher = AntWildcardMatcher.resolveAntWildcardMatcher(this.config.data.filters, this.config.data.debugInfoStripper.filters, true);
        this.noOpPassHook(obfuscator);
    }

    public void computeExecuteBatchTask() {
        if (this.config.data.debugInfoStripper.enable) {
            AideLogger.info("Starting Debug Info Stripper...");
            AtomicInteger counter = new AtomicInteger();
            AtomicInteger atomicInteger = new AtomicInteger();
            ArrayList<ClassMetadataEntry> items = new ArrayList<>(this.main.getClasses().values());
            TaskRetryExecutor.runTaskWithRetry(items, this.config.data.parallelThreads, "DebugInfoStripper", classEntry -> {
                if (classEntry != null && !classEntry.getLibraryClass() && classEntry.getClassNode() != null) {
                    if (this.filterMatcher.isOptionEnabled(classEntry)) {
                        String name = classEntry.getName();
                        if (!NativeAssetRemapper.isLegacyAideClass(name) || this.config.data.stripDebugOnAideClasses) {
                            if (this.config.data.debugInfoStripper.stripSourceFile) {
                                classEntry.getClassNode().sourceFile = null;
                                classEntry.getClassNode().sourceDebug = null;
                            }

                            if (this.config.data.debugInfoStripper.stripInnerClasses) {
                                if (classEntry.getClassNode().innerClasses != null) {
                                    classEntry.getClassNode().innerClasses.clear();
                                }

                                classEntry.getClassNode().outerClass = null;
                                classEntry.getClassNode().outerMethod = null;
                                classEntry.getClassNode().outerMethodDesc = null;
                                classEntry.getClassNode().nestHostClass = null;
                                if (classEntry.getClassNode().nestMembers != null) {
                                    classEntry.getClassNode().nestMembers.clear();
                                }
                            }

                            if (classEntry.getClassNode().methods != null) {
                                for (MethodNode methodNode : classEntry.getClassNode().methods) {
                                    boolean booleanFlag = false;
                                    if (this.config.data.debugInfoStripper.stripLineNumbers && methodNode.instructions != null) {
                                        AbstractInsnNode insn = methodNode.instructions.getFirst();

                                        while (insn != null) {
                                            AbstractInsnNode abstractInsnNode = insn.getNext();
                                            if (insn instanceof LineNumberNode) {
                                                methodNode.instructions.remove(insn);
                                                booleanFlag = true;
                                            }

                                            insn = abstractInsnNode;
                                        }
                                    }

                                    if (this.config.data.debugInfoStripper.stripLocalVariables) {
                                        if (methodNode.localVariables != null && !methodNode.localVariables.isEmpty()) {
                                            methodNode.localVariables.clear();
                                            booleanFlag = true;
                                        }

                                        if (methodNode.visibleLocalVariableAnnotations != null && !methodNode.visibleLocalVariableAnnotations.isEmpty()) {
                                            methodNode.visibleLocalVariableAnnotations.clear();
                                            booleanFlag = true;
                                        }

                                        if (methodNode.invisibleLocalVariableAnnotations != null && !methodNode.invisibleLocalVariableAnnotations.isEmpty()) {
                                            methodNode.invisibleLocalVariableAnnotations.clear();
                                            booleanFlag = true;
                                        }
                                    }

                                    if (booleanFlag) {
                                        atomicInteger.incrementAndGet();
                                    }
                                }
                            }

                            classEntry.setRawClassBytes(null);
                            counter.incrementAndGet();
                        }
                    }
                }
            });
            AideLogger.info("Debug Info Stripper completed. Re-emitting {} classes, stripped metadata from {} methods.", counter.get(), atomicInteger.get());
        }
    }

    private void noOpPassHook(Main aideObfuscator) {
        // observed to have no side effects on any Java-visible surface
    }
}
