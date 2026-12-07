package dev.aide.android;

import java.io.File;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * State captured while reading an Android artifact ({@code .apk} or {@code .dex}).
 *
 * <p>The obfuscator works on JVM {@code ClassNode}s, so the original dex payload and
 * the container layout have to be remembered to rebuild a valid artifact afterwards.
 */
public final class AndroidWorkspace {
    public enum Kind {
        APK,
        DEX
    }

    public final File sourceFile;
    public final Kind kind;
    /** Root-level dex entry names found in the input, in archive order. */
    public final List<String> dexEntries = new ArrayList<>();
    /** Non-dex entry names in archive order. */
    public final List<String> resourceOrder = new ArrayList<>();
    /** Compression method that each resource used in the input archive. */
    public final Map<String, Integer> resourceMethods = new HashMap<>();
    /** Classes referenced by the manifest/resources; never renamed. */
    public final Set<String> preservedClasses = new LinkedHashSet<>();
    public int convertedClassCount;
    public int failedClassCount;

    public AndroidWorkspace(File sourceFile, Kind kind) {
        this.sourceFile = sourceFile;
        this.kind = kind;
    }

    public boolean isApk() {
        return this.kind == Kind.APK;
    }
}
