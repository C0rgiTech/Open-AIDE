package dev.aide.pass.bytecode;

import dev.aide.Main;
import dev.aide.ObfuscatorConfig;
import dev.aide.model.ClassMetadataEntry;
import dev.aide.util.AideLogger;
import dev.aide.util.AntWildcardMatcher;
import dev.aide.util.TaskRetryExecutor;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentHashMap.KeySetView;
import java.util.concurrent.atomic.AtomicInteger;

public class FakeInheritancePass {
    private final ObfuscatorConfig config;
    private final SecureRandom secureRandom = new SecureRandom();
    private final Main main;
    private final AntWildcardMatcher filterMatcher;

    public FakeInheritancePass(Main obfuscator) {
        this.main = obfuscator;
        this.config = obfuscator.getConfig();
        this.filterMatcher = AntWildcardMatcher.resolveAntWildcardMatcher(this.config.data.filters, this.config.data.fakeInheritance.filters, true);
        this.noOpPassHook(obfuscator);
    }

    static String formatOutputText(java.lang.String text, java.lang.String textAlt) {
        return "abc" + text;
    }

    static String formatOutputText(java.lang.String text) {
        return "dev/aide/fake/I" + text;
    }

    private boolean isEligibleMethodOrInsn(ClassNode classNode, Set<String> keys) {
        for (MethodNode m : classNode.methods) {
            if (!keys.contains(m.name + m.desc)) {
                return false;
            }
        }
        return true;
    }

    public void injectFakeInheritance() {
        AideLogger.info("Starting Fake Inheritance injection...");
        List items = Collections.synchronizedList(new ArrayList());
        KeySetView seen = ConcurrentHashMap.newKeySet();
        TaskRetryExecutor.runTaskWithRetry(new ArrayList<>(this.main.getClasses().values()), this.config.data.parallelThreads, "FakeInherit-scan", classEntry -> {
            if (!classEntry.getLibraryClass()) {
                if (this.filterMatcher.isOptionEnabled(classEntry)) {
                    ClassNode classNodeAlt = ((ClassMetadataEntry) classEntry).getClassNode();
                    if ((classNodeAlt.access & 512) == 0) {
                        if ((classNodeAlt.access & 8192) == 0) {
                            items.add(classEntry);

                            for (MethodNode methodNode : classNodeAlt.methods) {
                                if ((methodNode.access & 8) == 0 && (methodNode.access & 2) == 0 && !methodNode.name.startsWith("<")) {
                                    seen.add(methodNode.name + methodNode.desc);
                                }
                            }
                        }
                    }
                }
            }
        });
        if (!seen.isEmpty() && !items.isEmpty()) {
            ArrayList list = new ArrayList(seen);
            int count = this.config.data.fakeInheritance.count;
            double dVal = this.config.data.fakeInheritance.ratio;
            ArrayList listAlt = new ArrayList();

            for (int idx = 0; idx < count; idx++) {
                ClassNode classNode = this.resolveClassNode(list);
                listAlt.add(classNode);
                ClassMetadataEntry classEntryAlt = new ClassMetadataEntry(classNode, false);
                this.main.getClasses().put(classNode.name, classEntryAlt);
            }

            AtomicInteger counter = new AtomicInteger(0);
            ArrayList listNext = new ArrayList(items);
            Collections.shuffle(listNext, this.secureRandom);
            int intBound = Math.max(1, (int) (listNext.size() * dVal));
            List len = listNext.subList(0, Math.min(intBound, listNext.size()));
            TaskRetryExecutor.runTaskWithRetry(new ArrayList<>(len), this.config.data.parallelThreads, "FakeInherit-inject", obj -> {
                ClassNode classNodeNext = ((ClassMetadataEntry) obj).getClassNode();
                HashSet set = new HashSet();

                for (MethodNode methodNodeAlt : classNodeNext.methods) {
                    if (!methodNodeAlt.name.startsWith("<")) {
                        set.add(methodNodeAlt.name + methodNodeAlt.desc);
                    }
                }

                for (ClassNode classNodeCur : ((java.util.Collection<ClassNode>) listAlt)) {
                    if (this.isEligibleMethodOrInsn(classNodeCur, set)) {
                        synchronized (classNodeNext) {
                            if (classNodeNext.interfaces == null) {
                                classNodeNext.interfaces = new ArrayList<>();
                            }

                            if (!classNodeNext.interfaces.contains(classNodeCur.name)) {
                                classNodeNext.interfaces.add(classNodeCur.name);
                                counter.incrementAndGet();
                            }
                        }
                    }
                }
            });
            AideLogger.info("Fake Inheritance completed. Generated {} interfaces, injected into {} class-interface pairs.", listAlt.size(), counter.get());
        } else {
            AideLogger.info("Fake Inheritance: no eligible classes found, skipping.");
        }
    }

    private ClassNode resolveClassNode(List<String> list) {
        ClassNode cn = new ClassNode();
        cn.version = 52;
        cn.access = 1537;
        String chars = "iIlL0Oo1";
        StringBuilder sb = new StringBuilder();
        sb.append(chars.charAt(this.secureRandom.nextInt(4)));
        for (int i = 1; i < 8; i++) {
            sb.append(chars.charAt(this.secureRandom.nextInt(8)));
        }
        cn.name = "dev/aide/fake/I" + sb.toString();
        cn.superName = "java/lang/Object";
        cn.interfaces = new ArrayList<>();
        cn.fields = new ArrayList<>();
        cn.methods = new ArrayList<>();
        int count = 3 + this.secureRandom.nextInt(6);
        List<String> copy = new ArrayList<>(list);
        Collections.shuffle(copy, this.secureRandom);
        for (String sig : copy) {
            if (cn.methods.size() >= count) {
                break;
            }
            int p = sig.indexOf('(');
            if (p > 0) {
                cn.methods.add(new MethodNode(1025, sig.substring(0, p), sig.substring(p), null, null));
            }
        }
        return cn;
    }

    private String getFixedLiteral(int count) {
        return "i";
    }

    private void noOpPassHook(Main aideObfuscator) {
        // observed to have no side effects on any Java-visible surface
    }
}
