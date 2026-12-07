package dev.aide.pass.bytecode;

import dev.aide.Main;
import dev.aide.ObfuscatorConfig;
import dev.aide.model.ClassMetadataEntry;
import dev.aide.model.HierarchyClassWriter;
import dev.aide.util.AideLogger;
import dev.aide.util.AntWildcardMatcher;
import dev.aide.util.TaskRetryExecutor;
import org.jetbrains.annotations.NotNull;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.tree.ClassNode;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.AtomicInteger;

public class MemberShuffler {

    private final AntWildcardMatcher filterMatcher;
    private final Main main;
    private final ObfuscatorConfig config;

    public MemberShuffler(Main obfuscator) {
        this.main = obfuscator;
        this.config = obfuscator.getConfig();

        this.filterMatcher = AntWildcardMatcher.resolveAntWildcardMatcher(
                this.config.data.filters,
                this.config.createMemberShufflerExcludeFilters(),
                true
        );
    }

    /**
     * Resolves class bytes for HierarchyClassWriter.
     */
    static java.util.function.Function<String, byte[]> createClassBytesLookup(
            MemberShuffler memberShuffler
    ) {

        return name -> {

            // First check the main class collection.
            ClassMetadataEntry entry =
                    memberShuffler.main.getClasses().get(name);

            if (entry != null) {
                try {
                    return entry.toByteArray();
                } catch (Exception ignored) {
                    return null;
                }
            }

            // Fall back to the classpath cache.
            try {

                java.lang.reflect.Field field =
                        memberShuffler.main.getClass()
                                .getDeclaredField("classpath");

                field.setAccessible(true);

                Object value = field.get(memberShuffler.main);

                if (!(value instanceof Map)) {
                    return null;
                }

                Map<?, ?> cache = (Map<?, ?>) value;

                Object cached = cache.get(name);

                if (cached == null) {
                    return null;
                }

                // Support ClassMetadataEntry and other
                // class metadata implementations.
                java.lang.reflect.Method method =
                        cached.getClass().getMethod("toByteArray");

                Object result = method.invoke(cached);

                return result instanceof byte[]
                        ? (byte[]) result
                        : null;

            } catch (Exception ignored) {
                return null;
            }
        };
    }

    private ClassMetadataEntry resolveClassMetadataEntry(
            ClassMetadataEntry classEntry
    ) {
        ClassReader cr = new ClassReader(classEntry.toByteArray());

        ClassNode cn = new ClassNode();
        cr.accept(cn, ClassReader.EXPAND_FRAMES);

        // Shuffle fields and methods independently.
        // Preserve the original member contents and access flags.
        Collections.shuffle(cn.fields, ThreadLocalRandom.current());
        Collections.shuffle(cn.methods, ThreadLocalRandom.current());

        ClassWriter cw = emitGeneratedClass();

        cn.accept(cw);

        byte[] bytes = cw.toByteArray();

        return new ClassMetadataEntry(
                new ClassReader(bytes),
                false,
                bytes
        );
    }

    @NotNull
    private ClassWriter emitGeneratedClass() {
        return new HierarchyClassWriter(
                ClassWriter.COMPUTE_MAXS | ClassWriter.COMPUTE_FRAMES,
                createClassBytesLookup(this)
        );
    }

    public void updateStateUnderLock() {

        if (!config.data.memberShuffler.enable) {
            return;
        }

        AideLogger.info("Starting Member Shuffler...");

        ConcurrentHashMap<String, ClassMetadataEntry> map =
                new ConcurrentHashMap<>();

        AtomicInteger processed = new AtomicInteger();
        AtomicInteger skipped = new AtomicInteger();

        ArrayList<Map.Entry<String, ClassMetadataEntry>> items =
                new ArrayList<>(main.getClasses().entrySet());

        TaskRetryExecutor.runTaskWithRetry(
                items,
                config.data.parallelThreads,
                "MemberShuffler",
                entry -> {

                    String name = entry.getKey();
                    ClassMetadataEntry classEntry = entry.getValue();

                    // Skip excluded classes.
                    if (!filterMatcher.isOptionEnabled(classEntry)) {
                        skipped.incrementAndGet();
                        map.put(name, classEntry);
                        return;
                    }

                    // Never modify library classes.
                    if (classEntry.getLibraryClass()) {
                        map.put(name, classEntry);
                        return;
                    }

                    try {

                        ClassMetadataEntry shuffled =
                                resolveClassMetadataEntry(classEntry);

                        map.put(name, shuffled);

                        processed.incrementAndGet();

                    } catch (Exception ex) {

                        AideLogger.error(
                                "Failed to shuffle class: {}",
                                name,
                                ex
                        );

                        // Preserve the original class on failure.
                        map.put(name, classEntry);
                    }
                }
        );

        if (skipped.get() > 0) {
            AideLogger.debug(
                    "Member Shuffler: Skipped {} filtered classes",
                    skipped.get()
            );
        }

        // Replace the original class collection.
        main.getClasses().clear();
        main.getClasses().putAll(map);

        AideLogger.info(
                "Member Shuffler completed. Processed {} classes.",
                processed.get()
        );
    }
}