package dev.aide.android;

import dev.aide.Main;
import dev.aide.ObfuscatorConfig;
import dev.aide.model.ClassMetadataEntry;
import dev.aide.util.AideLogger;
import org.objectweb.asm.tree.ClassNode;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Reads {@code .apk}/{@code .dex} inputs into the obfuscator's class and resource maps.
 *
 * <p>APK handling follows the dex2jar-based approach: root-level {@code classes*.dex}
 * entries are converted with {@link DexClassConverter}, every other entry is kept as a
 * resource for reassembly. Existing signatures are dropped because the dex payload is
 * rewritten.
 */
public final class AndroidInputLoader {
    private static final Pattern DEX_ENTRY = Pattern.compile("classes(?:[0-9]+)?\\.dex");

    private AndroidInputLoader() {
    }

    public static boolean isAndroidArtifact(String path) {
        if (path == null) {
            return false;
        }
        String lower = path.toLowerCase(Locale.ROOT);
        return lower.endsWith(".apk") || lower.endsWith(".dex");
    }

    public static AndroidWorkspace load(Main main) {
        String path = main.getConfig().data.inputJarPath;
        if (!main.getConfig().data.android.enable) {
            throw new IllegalStateException(
                    "Android input " + path + " requires android.enable = true in the configuration");
        }
        File source = new File(path);
        if (!source.isFile()) {
            throw new IllegalStateException("Android input not found: " + source.getAbsolutePath());
        }
        boolean apk = path.toLowerCase(Locale.ROOT).endsWith(".apk");
        AndroidWorkspace workspace = new AndroidWorkspace(source, apk ? AndroidWorkspace.Kind.APK : AndroidWorkspace.Kind.DEX);
        try {
            if (apk) {
                loadApk(main, workspace);
            } else {
                loadDex(main, workspace, "classes.dex", Files.readAllBytes(source.toPath()));
            }
        } catch (IOException ex) {
            throw new IllegalStateException("Cannot read Android input " + source.getAbsolutePath(), ex);
        }
        collectPreservedClasses(main, workspace);
        // The restored build never derives this transient from renamer.enable, which leaves
        // class renaming disabled. Android artifacts depend on it for meaningful obfuscation.
        main.getConfig().data.renamerClassFilterEnabled = main.getConfig().data.renamer.enable;
        // Fail before the (potentially long) obfuscation run if dex output is impossible.
        DexToolchain.locate(main.getConfig().data.android);
        AideLogger.info(
                "Android input: {} classes from {} dex file(s){}",
                workspace.convertedClassCount,
                workspace.dexEntries.size(),
                workspace.failedClassCount > 0 ? (" (" + workspace.failedClassCount + " failed)") : "");
        return workspace;
    }

    private static void loadApk(Main main, AndroidWorkspace workspace) throws IOException {
        try (ZipFile zipFile = new ZipFile(workspace.sourceFile)) {
            Enumeration<? extends ZipEntry> entries = zipFile.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                if (entry.isDirectory()) {
                    continue;
                }
                String name = entry.getName();
                if (isSignatureEntry(name)) {
                    AideLogger.debug("Dropping stale signature entry {}", name);
                    continue;
                }
                byte[] data;
                try (InputStream in = zipFile.getInputStream(entry)) {
                    data = in.readAllBytes();
                }
                if (DEX_ENTRY.matcher(name).matches()) {
                    loadDex(main, workspace, name, data);
                } else {
                    workspace.resourceOrder.add(name);
                    workspace.resourceMethods.put(name, entry.getMethod());
                    main.getResources().put(name, data);
                }
            }
        }
        if (workspace.dexEntries.isEmpty()) {
            throw new IllegalStateException(
                    "APK contains no root-level classes*.dex entry: " + workspace.sourceFile.getAbsolutePath());
        }
    }

    private static void loadDex(Main main, AndroidWorkspace workspace, String entryName, byte[] data) {
        workspace.dexEntries.add(entryName);
        DexClassConverter.Result result = DexClassConverter.convert(data, entryName);
        workspace.failedClassCount += result.failed;
        for (ClassNode classNode : result.classes) {
            String name = classNode.name;
            if (main.getClasses().containsKey(name)) {
                AideLogger.warn("Duplicate class {} in dex {}; keeping the first copy", name, entryName);
                continue;
            }
            main.getClasses().put(name, new ClassMetadataEntry(classNode, false));
            workspace.convertedClassCount++;
        }
        workspace.dexEntries.sort(AndroidInputLoader::compareDexNames);
    }

    private static int compareDexNames(String left, String right) {
        return Integer.compare(dexIndex(left), dexIndex(right));
    }

    private static int dexIndex(String name) {
        String digits = name.substring("classes".length(), name.length() - ".dex".length());
        return digits.isEmpty() ? 1 : Integer.parseInt(digits);
    }

    private static boolean isSignatureEntry(String name) {
        String upper = name.toUpperCase(Locale.ROOT);
        if (!upper.startsWith("META-INF/")) {
            return false;
        }
        return upper.endsWith(".SF")
                || upper.endsWith(".RSA")
                || upper.endsWith(".DSA")
                || upper.endsWith(".EC")
                || upper.equals("META-INF/MANIFEST.MF");
    }

    private static final Pattern PLAUSIBLE_NAME = Pattern.compile(
            "\\.?[A-Za-z_$][A-Za-z0-9_$]*(?:\\.[A-Za-z_$][A-Za-z0-9_$]*)*");

    private static void collectPreservedClasses(Main main, AndroidWorkspace workspace) {
        ObfuscatorConfig.ConfigData data = main.getConfig().data;
        Set<String> strings = new LinkedHashSet<>();
        if (data.android.preserveManifestClasses) {
            for (String name : workspace.resourceOrder) {
                byte[] payload = main.getResources().get(name);
                if (payload == null || payload.length == 0) {
                    continue;
                }
                String lower = name.toLowerCase(Locale.ROOT);
                if (lower.endsWith(".xml")) {
                    strings.addAll(AndroidBinaryXml.strings(payload));
                } else if (name.equals("resources.arsc")) {
                    strings.addAll(AndroidBinaryXml.scanRaw(payload));
                }
            }
        }
        Set<String> packages = collectPackagePrefixes(main.getClasses().keySet());
        for (String raw : strings) {
            resolvePreservedName(main, workspace, packages, raw);
        }
        for (String configured : data.android.preservedClasses) {
            if (configured == null || configured.trim().isEmpty()) {
                continue;
            }
            String value = configured.trim().replace('/', '.');
            if (main.getClasses().containsKey(value.replace('.', '/'))) {
                addWithOuterClasses(workspace.preservedClasses, value.replace('.', '/'));
            }
        }
        if (!workspace.preservedClasses.isEmpty()) {
            AideLogger.info(
                    "Preserving {} class name(s) referenced by the manifest/resources",
                    workspace.preservedClasses.size());
        }
    }

    private static void resolvePreservedName(Main main, AndroidWorkspace workspace,
                                             Set<String> packages, String raw) {
        if (raw == null) {
            return;
        }
        String value = raw.trim();
        if (value.isEmpty() || value.length() > 300 || !PLAUSIBLE_NAME.matcher(value).matches()) {
            return;
        }
        if (isPreservedClass(main, workspace, value)) {
            return;
        }
        if (value.startsWith(".")) {
            for (String pkg : packages) {
                if (isPreservedClass(main, workspace, pkg + value)) {
                    return;
                }
            }
        } else if (value.indexOf('.') < 0) {
            for (String pkg : packages) {
                if (isPreservedClass(main, workspace, pkg + "." + value)) {
                    return;
                }
            }
        }
    }

    private static boolean isPreservedClass(Main main, AndroidWorkspace workspace, String binaryName) {
        String internalName = binaryName.replace('.', '/');
        if (!main.getClasses().containsKey(internalName)) {
            return false;
        }
        addWithOuterClasses(workspace.preservedClasses, internalName);
        return true;
    }

    /** Dotted package prefixes of the classes that were actually loaded. */
    private static Set<String> collectPackagePrefixes(Set<String> classNames) {
        Set<String> packages = new LinkedHashSet<>();
        for (String internalName : classNames) {
            String dotted = internalName.replace('/', '.');
            int index = dotted.lastIndexOf('.');
            while (index > 0) {
                packages.add(dotted.substring(0, index));
                index = dotted.lastIndexOf('.', index - 1);
            }
        }
        return packages;
    }

    private static void addWithOuterClasses(Set<String> out, String internalName) {
        out.add(internalName);
        int dollar = internalName.indexOf('$');
        while (dollar > 0) {
            internalName = internalName.substring(0, dollar);
            out.add(internalName);
            dollar = internalName.indexOf('$');
        }
    }
}
