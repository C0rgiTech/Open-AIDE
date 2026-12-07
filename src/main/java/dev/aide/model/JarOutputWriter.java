package dev.aide.model;

import dev.aide.Main;
import dev.aide.util.AideLogger;
import dev.aide.util.AntWildcardMatcher;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.FieldNode;

import java.io.*;
import java.util.*;
import java.util.Map.Entry;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;
import java.util.jar.Manifest;
import java.util.zip.CRC32;

public class JarOutputWriter {
    private static final Random ZIP_RANDOM = new Random();
    private final List<String> warnings;
    private final Map<String, byte[]> resources;
    private final List<String> missingLibraries = new ArrayList<>();

    public JarOutputWriter() {
        this.warnings = new ArrayList<>();
        this.resources = Main.getLicenseSingleton().getResources();
    }

    private static void renderTreeEntry(StringBuilder builder, JarOutputWriter.ResourceTreeNode resourceTreeNode, String text, boolean flag, boolean flagArg) {
        if (!flag) {
            builder.append(text);
            builder.append(flagArg ? "└── " : "├── ");
            builder.append(resourceTreeNode.nameOrTag);
            builder.append("\n");
        }

        ArrayList<java.util.Map.Entry<String, JarOutputWriter.ResourceTreeNode>> entry =
                new ArrayList<>(resourceTreeNode.mappings.entrySet());
        entry.sort(new java.util.Comparator<java.util.Map.Entry<String, JarOutputWriter.ResourceTreeNode>>() {
            @Override
            public int compare(java.util.Map.Entry<String, JarOutputWriter.ResourceTreeNode> entryAlt,
                               java.util.Map.Entry<String, JarOutputWriter.ResourceTreeNode> entryNext) {
                JarOutputWriter.ResourceTreeNode resourceTreeNodeAlt = entryAlt.getValue();
                JarOutputWriter.ResourceTreeNode resourceTreeNodeNext = entryNext.getValue();
                boolean flagAlt = !resourceTreeNodeAlt.flag || !resourceTreeNodeAlt.mappings.isEmpty();
                boolean flagNext = !resourceTreeNodeNext.flag || !resourceTreeNodeNext.mappings.isEmpty();
                if (flagAlt != flagNext) {
                    return flagAlt ? -1 : 1;
                }
                return String.valueOf(entryAlt.getKey()).compareTo(String.valueOf(entryNext.getKey()));
            }
        });
        String textAlt = flag ? "" : text + (flagArg ? "    " : "│   ");

        for (int idx = 0; idx < entry.size(); idx++) {
            boolean len = idx == entry.size() - 1;
            renderTreeEntry(builder, (JarOutputWriter.ResourceTreeNode) ((Entry) entry.get(idx)).getValue(), textAlt, false, len);
        }
    }

    public static String normalizeTextOrCheckBlank(List<String> items) {
        if (items.isEmpty()) {
            return "(empty)\n";
        }

        StringBuilder out = new StringBuilder();
        JarOutputWriter.ResourceTreeNode resourceTreeNode = new JarOutputWriter.ResourceTreeNode("");

        for (String text : items) {
            String[] strings = text.split("/");
            JarOutputWriter.ResourceTreeNode resourceTreeNodeAlt = resourceTreeNode;

            for (String textAlt : strings) {
                resourceTreeNodeAlt = resourceTreeNodeAlt.mappings.computeIfAbsent(textAlt, JarOutputWriter.ResourceTreeNode::new);
            }

            resourceTreeNodeAlt.flag = true;
        }

        renderTreeEntry(out, resourceTreeNode, "", true, true);
        return out.toString();
    }

    public List<String> getWarnings() {
        return this.warnings;
    }

    private List<String> collectDistinct() {
        ArrayList items = new ArrayList<>(Main.getLicenseSingleton().getClasses().keySet());
        if (Main.getLicenseSingleton().getConfig().data.shuffleJarEntriesEnabled) {
            Collections.shuffle(items, ZIP_RANDOM);
        } else {
            Collections.sort(items);
        }

        return items;
    }

    private void expandVersionPlaceholder(File file, boolean flag, boolean flagAlt) throws IOException {
//      String text = "Protected by Aide Obfuscator\nVersion: {version}\nWebsite: https://www.aide.wiki/\nAuthor: J.Rain (QQ1320510756)\n"
//         .replace("{version}", AideObfuscator.VERSION);
        File fileAlt = file.getParentFile();
        if (fileAlt != null && !fileAlt.exists()) {
            fileAlt.mkdirs();
        }

        try (JarOutputStream jarOutputStream = new JarOutputStream(new FileOutputStream(file))) {
//         jarOutputStream.setComment(text);
            if (flag) {
                HashSet seen = new HashSet();

                for (String textAlt : this.collectDistinct()) {
                    String textNext = textAlt.replace('.', '/');

                    int count;
                    while ((count = textNext.lastIndexOf(47)) != -1) {
                        String textCur = textNext.substring(0, count + 1);
                        if (seen.add(textCur)) {
                            JarEntry jarEntry = new JarEntry(textCur);
                            this.applyEntryTimestamp(jarEntry);
                            jarOutputStream.putNextEntry(jarEntry);
                            jarOutputStream.closeEntry();
                            this.warnings.add(textCur);
                        }

                        textNext = textNext.substring(0, count);
                    }
                }
            }

            for (String textPrev : this.collectDistinct()) {
                ClassMetadataEntry classEntry = Main.getLicenseSingleton().getClasses().get(textPrev);
                if (classEntry != null) {
                    this.computeProcessTargetItem(jarOutputStream, textPrev, classEntry, flagAlt, flag);
                }
            }

            if (flag) {
                this.isManifestEntry(jarOutputStream);
            }
        }
    }

    private void computeProcessTargetItem(JarOutputStream jarOutputStream, String text, ClassMetadataEntry classEntry, boolean flag, boolean flagAlt) throws IOException {
        String textAlt = text.replace('.', '/');
        if (!textAlt.endsWith(".class")) {
            textAlt = textAlt + ".class";
        }

        JarEntry jarEntry = new JarEntry(textAlt);
        this.applyEntryTimestamp(jarEntry);
        byte[] rawBytes = classEntry.toByteArray();
        int count = Main.getLicenseSingleton().getConfig().data.zipCompressionLevel;
        AntWildcardMatcher antWildcardMatcher = AntWildcardMatcher.resolveAntWildcardMatcher(Main.getLicenseSingleton().getConfig().data.filters, Collections.emptyList(), false);
        if (antWildcardMatcher.checkThresholdOrConditionAlt(text)) {
            rawBytes = ClassFileSerializer.assembleClassFile(rawBytes, count);
        }

        if (flag && !this.computeMatchesTargetPattern(text)) {
            jarEntry.setMethod(0);
            jarEntry.setSize(rawBytes.length);
            jarEntry.setCompressedSize(rawBytes.length);
            CRC32 cRC32 = new CRC32();
            cRC32.update(rawBytes);
            jarEntry.setCrc(cRC32.getValue());
        }

        jarOutputStream.putNextEntry(jarEntry);
        jarOutputStream.write(rawBytes);
        jarOutputStream.closeEntry();
        if (flagAlt) {
            this.warnings.add(textAlt);
        }
    }

    public void runWithFailurePath() {
        String text = Main.getLicenseSingleton().getConfig().data.outputJarPath;
        File file = new File(text);
        AideLogger.info("Saving output to: {}", file.getAbsolutePath());

        try {
            this.expandVersionPlaceholder(file, true, Main.getLicenseSingleton().getConfig().data.printClassesAsDirectory);
            Collections.sort(this.warnings);
            AideLogger.info("Recorded {} entries for output JAR", this.warnings.size());
            AideLogger.info("Output saved successfully: {}", file.getAbsolutePath());
            if (Main.getLicenseSingleton().getConfig().data.printClassesAsDirectory) {
                AideLogger.info("Class directory obfuscation enabled");
            }
        } catch (IOException ioEx) {
            AideLogger.error("Failed to save output jar", ioEx);
            throw new RuntimeException(ioEx);
        }
    }

    public void refreshManifestFromFile() {
        File file = new File(Main.getLicenseSingleton().getConfig().data.inputJarPath);
        this.readJarManifest(file);
    }

    public void warnMissingLibraries() {
        for (String text : Main.getLicenseSingleton().getConfig().data.nativeExportExtraDirs) {
            File file = new File(text);
            if (!file.exists()) {
                AideLogger.warn("Library not found: {}", text);
            } else if (file.isFile()) {
                this.rewriteJarEntries(file);
            } else if (file.isDirectory()) {
                File[] files = file.listFiles();
                if (files != null) {
                    for (File fileAlt : files) {
                        if (fileAlt.isFile() && fileAlt.getName().endsWith(".jar")) {
                            this.rewriteJarEntries(fileAlt);
                        }
                    }
                }
            }
        }
    }

    public List<String> getMissingLibraries() {
        return this.missingLibraries;
    }

    private void applyEntryTimestamp(JarEntry jarEntry) {
        long seed = Main.getLicenseSingleton().getConfig().data.fixedEntryTimestampMillis;
        if (seed >= 0L) {
            jarEntry.setTime(seed);
        }
    }

    private void isManifestEntry(JarOutputStream jarOutputStream) throws IOException {
        Map map = Main.getLicenseSingleton().getResources();
        ArrayList items = new ArrayList(map.entrySet());
        if (Main.getLicenseSingleton().getConfig().data.shuffleJarEntriesEnabled) {
            Collections.shuffle(items, ZIP_RANDOM);
        } else {
            items.sort(Entry.comparingByKey());
        }

        for (java.util.Map.Entry entry : ((java.util.List<java.util.Map.Entry>) items)) {
            String text = (String) entry.getKey();
            byte[] bytes = (byte[]) entry.getValue();
            if (!"META-INF/MANIFEST.MF".equalsIgnoreCase(text)) {
                JarEntry jarEntry = new JarEntry(text);
                this.applyEntryTimestamp(jarEntry);
                jarOutputStream.putNextEntry(jarEntry);
                jarOutputStream.write(bytes);
                jarOutputStream.closeEntry();
                this.warnings.add(text);
            }
        }

        if (map.containsKey("META-INF/MANIFEST.MF")) {
            jarOutputStream.putNextEntry(new JarEntry("META-INF/MANIFEST.MF"));
            jarOutputStream.write((byte[]) map.get("META-INF/MANIFEST.MF"));
            jarOutputStream.closeEntry();
            if (!this.warnings.contains("META-INF/MANIFEST.MF")) {
                this.warnings.add("META-INF/MANIFEST.MF");
            }
        }
    }

    private void readJarManifest(File path) {
        try (JarFile jarFile = new JarFile(path)) {
            Manifest manifest = jarFile.getManifest();
            if (manifest != null) {
                try (ByteArrayOutputStream byteOut = new ByteArrayOutputStream()) {
                    manifest.write(byteOut);
                    Main.getLicenseSingleton().getResources().put("META-INF/MANIFEST.MF", byteOut.toByteArray());
                }
            }

            Enumeration enumeration = jarFile.entries();

            while (enumeration.hasMoreElements()) {
                this.loadClassOrResource(jarFile, (JarEntry) enumeration.nextElement());
            }

            Collections.sort(this.missingLibraries);
            AideLogger.info("Recorded {} entries from input JAR", this.missingLibraries.size());
        } catch (IOException ioEx) {
            throw new RuntimeException(ioEx);
        }
    }

    private boolean computeMatchesTargetPattern(String text) {
        if (text == null) {
            return false;
        }

        ClassMetadataEntry classEntry = Main.getLicenseSingleton().getClasses().get(text);
        if (classEntry != null && classEntry.getClassNode() != null && classEntry.getClassNode().fields != null) {
            for (FieldNode fieldNode : classEntry.getClassNode().fields) {
                if ("IDX_NAME".equals(fieldNode.name) || fieldNode.name.startsWith("NBSP_")) {
                    return true;
                }
            }

            return false;
        } else {
            return false;
        }
    }

    private byte[] readStreamBytes(InputStream in) throws IOException {
        ByteArrayOutputStream byteOut = new ByteArrayOutputStream();
        byte[] bytes = new byte[16384];

        int count;
        while ((count = in.read(bytes, 0, bytes.length)) != -1) {
            byteOut.write(bytes, 0, count);
        }

        return byteOut.toByteArray();
    }

    private void rewriteJarEntries(File path) {
        try (JarFile jarFile = new JarFile(path)) {
            Enumeration enumeration = jarFile.entries();

            while (enumeration.hasMoreElements()) {
                JarEntry jarEntry = (JarEntry) enumeration.nextElement();
                if (!jarEntry.isDirectory()) {
                    String name = jarEntry.getName();
                    if (name.endsWith(".class")) {
                        try (InputStream in = jarFile.getInputStream(jarEntry)) {
                            byte[] bytes = this.readStreamBytes(in);
                            Main.getLicenseSingleton().getClasspath().put(name.substring(0, name.length() - 6), ClassMetadataEntry.createClassAnalyzer(new ClassReader(bytes)));
                        } catch (Throwable ex) {
                            AideLogger.warn("Error loading lib class: {}", jarEntry.getName());
                        }
                    }
                }
            }
        } catch (IOException ioEx) {
            AideLogger.error("Error loading library: {}", path.getName(), ioEx);
        }
    }

    public Map<String, byte[]> getResources() {
        return this.resources;
    }

    private void loadClassOrResource(JarFile jarFile, JarEntry jarEntry) throws IOException {
        if (!jarEntry.isDirectory()) {
            String name = jarEntry.getName();
            this.missingLibraries.add(name);
            if (name.endsWith(".class")) {
                String len = name.substring(0, name.length() - 6);

                try (InputStream in = jarFile.getInputStream(jarEntry)) {
                    byte[] bytes = this.readStreamBytes(in);
                    Main.getLicenseSingleton().getClasses().put(len, ClassMetadataEntry.createClassAnalyzer(new ClassReader(bytes), bytes));
                    Main.getLicenseSingleton().getClasspath().put(len, ClassMetadataEntry.createClassAnalyzer(new ClassReader(bytes)));
                } catch (Throwable ex) {
                    AideLogger.warn("Error loading class: {}, loading as resource", len);

                    try (InputStream inAlt = jarFile.getInputStream(jarEntry)) {
                        Main.getLicenseSingleton().getResources().put(name, this.readStreamBytes(inAlt));
                    }
                }
            } else {
                try (InputStream inNext = jarFile.getInputStream(jarEntry)) {
                    Main.getLicenseSingleton().getResources().put(name, this.readStreamBytes(inNext));
                }
            }
        }
    }

    private static class ResourceTreeNode {
        String nameOrTag;
        Map<String, JarOutputWriter.ResourceTreeNode> mappings = new TreeMap<>();
        boolean flag = false;

        ResourceTreeNode(String text) {
            this.nameOrTag = text;
        }
    }

    /* Recovered signature: body stripped from the protected build. */
}
