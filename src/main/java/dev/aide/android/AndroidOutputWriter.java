package dev.aide.android;

import dev.aide.Main;
import dev.aide.ObfuscatorConfig;
import dev.aide.model.ClassMetadataEntry;
import dev.aide.util.AideLogger;

import java.io.BufferedOutputStream;
import java.io.FileOutputStream;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * Writes the obfuscated Android artifact.
 *
 * <p>The pipeline works on JVM classes, so the output is produced in three steps:
 * pack the classes into a temporary jar, let {@code d8} turn that jar into
 * {@code classes*.dex}, then rebuild the container. For APK inputs every non-dex entry
 * is copied back (with its original compression method) and the stale signature
 * entries are dropped; for {@code .dex} inputs the generated dex is written directly.
 */
public final class AndroidOutputWriter {
    private static final long ENTRY_TIME_MILLIS = 315532800000L; // 1980-02-01, the zip epoch
    private static final int ALIGNMENT_SO = 4096;
    private static final int ALIGNMENT_DEFAULT = 4;

    private AndroidOutputWriter() {
    }

    public static void write(Main main) {
        AndroidWorkspace workspace = main.getAndroidWorkspace();
        ObfuscatorConfig.Android config = main.getConfig().data.android;
        Path output = new java.io.File(main.getConfig().data.outputJarPath).toPath();
        try {
            Path temp = Files.createTempDirectory(main.getTempWorkingDir().toPath(), "android-");
            Path classesJar = temp.resolve("classes.jar");
            writeClassesJar(main, classesJar);
            DexToolchain toolchain = DexToolchain.locate(config);
            Path dexDir = toolchain.runD8(classesJar, temp.resolve("dex"), config.minApi);
            List<Path> dexFiles = listDexFiles(dexDir);

            boolean apkOutput = workspace.isApk() || output.toString().toLowerCase(Locale.ROOT).endsWith(".apk");
            if (apkOutput) {
                if (!main.getResources().containsKey("AndroidManifest.xml")) {
                    throw new IllegalStateException(
                            "Cannot write an APK without AndroidManifest.xml; use a .dex output path or an .apk input");
                }
                buildApk(main, workspace, dexFiles, output);
                if (config.sign.enable) {
                    toolchain.sign(output, config.sign);
                }
                AideLogger.success("APK written: " + output.toAbsolutePath());
            } else {
                writeDex(dexFiles, output);
                AideLogger.success("DEX written: " + output.toAbsolutePath());
            }
        } catch (IOException ex) {
            throw new IllegalStateException("Failed to write Android output " + output.toAbsolutePath(), ex);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Android output interrupted", ex);
        }
    }

    private static void writeClassesJar(Main main, Path target) throws IOException {
        List<String> names = new ArrayList<>(main.getClasses().keySet());
        names.sort(Comparator.naturalOrder());
        try (JarOutputStream jarOutputStream =
                     new JarOutputStream(new BufferedOutputStream(Files.newOutputStream(target)))) {
            for (String name : names) {
                ClassMetadataEntry entry = main.getClasses().get(name);
                if (entry == null) {
                    continue;
                }
                byte[] bytes;
                try {
                    bytes = entry.toByteArray();
                } catch (RuntimeException ex) {
                    throw new IllegalStateException("Cannot serialize class " + name, ex);
                }
                JarEntry jarEntry = new JarEntry(name + ".class");
                jarEntry.setTime(ENTRY_TIME_MILLIS);
                jarOutputStream.putNextEntry(jarEntry);
                jarOutputStream.write(bytes);
                jarOutputStream.closeEntry();
            }
        }
    }

    private static List<Path> listDexFiles(Path dexDir) throws IOException {
        List<Path> files = new ArrayList<>();
        try (var stream = Files.list(dexDir)) {
            stream.filter(Files::isRegularFile)
                    .filter(path -> path.getFileName().toString().matches("classes(?:[0-9]+)?\\.dex"))
                    .forEach(files::add);
        }
        files.sort(Comparator.comparingInt(path -> dexIndex(path.getFileName().toString())));
        if (files.isEmpty()) {
            throw new IllegalStateException("d8 produced no dex files in " + dexDir);
        }
        return files;
    }

    private static int dexIndex(String name) {
        String digits = name.substring("classes".length(), name.length() - ".dex".length());
        return digits.isEmpty() ? 1 : Integer.parseInt(digits);
    }

    private static void writeDex(List<Path> dexFiles, Path output) throws IOException {
        Path parent = output.toAbsolutePath().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Files.copy(dexFiles.get(0), output, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        for (int index = 1; index < dexFiles.size(); index++) {
            Path sibling = parent == null
                    ? java.nio.file.Paths.get("classes" + (index + 1) + ".dex")
                    : parent.resolve("classes" + (index + 1) + ".dex");
            Files.copy(dexFiles.get(index), sibling, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            AideLogger.warn("Multi-dex output: wrote extra dex file {}", sibling);
        }
    }

    private static void buildApk(Main main, AndroidWorkspace workspace, List<Path> dexFiles, Path output)
            throws IOException {
        Path parent = output.toAbsolutePath().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        try (OutputStream fileOut = new BufferedOutputStream(new FileOutputStream(output.toFile()))) {
            CountingOutputStream counting = new CountingOutputStream(fileOut);
            ZipOutputStream zipOutputStream = new ZipOutputStream(counting);
            zipOutputStream.setLevel(8);
            Set<String> written = new LinkedHashSet<>();
            for (String name : workspace.resourceOrder) {
                byte[] data = main.getResources().get(name);
                if (data == null) {
                    continue;
                }
                int method = workspace.resourceMethods.getOrDefault(name, ZipEntry.DEFLATED);
                if (name.equals("resources.arsc")) {
                    // Android 11+ requires resources.arsc to be uncompressed and aligned.
                    method = ZipEntry.STORED;
                }
                writeEntry(zipOutputStream, counting, name, data, method);
                written.add(name);
            }
            for (Map.Entry<String, byte[]> entry : main.getResources().entrySet()) {
                if (written.contains(entry.getKey())) {
                    continue;
                }
                writeEntry(zipOutputStream, counting, entry.getKey(), entry.getValue(), ZipEntry.DEFLATED);
                written.add(entry.getKey());
            }
            for (Path dex : dexFiles) {
                byte[] data = Files.readAllBytes(dex);
                writeEntry(zipOutputStream, counting, dex.getFileName().toString(), data, ZipEntry.DEFLATED);
            }
            zipOutputStream.finish();
            zipOutputStream.flush();
            AideLogger.info("Rebuilt APK with {} entries", written.size() + dexFiles.size());
        }
    }

    private static void writeEntry(ZipOutputStream zipOutputStream, CountingOutputStream counting,
                                   String name, byte[] data, int method) throws IOException {
        ZipEntry entry = new ZipEntry(name);
        entry.setTime(ENTRY_TIME_MILLIS);
        if (method == ZipEntry.STORED) {
            entry.setMethod(ZipEntry.STORED);
            entry.setSize(data.length);
            entry.setCompressedSize(data.length);
            CRC32 crc = new CRC32();
            crc.update(data);
            entry.setCrc(crc.getValue());

            int alignment = alignmentFor(name);
            int nameLength = name.getBytes(StandardCharsets.UTF_8).length;
            // Local file header is 30 bytes, followed by the name and the extra field.
            long baseOffset = counting.getCount() + 30L + nameLength;
            int padding = (int) ((alignment - ((baseOffset + 4L) % alignment)) % alignment);
            byte[] extra = new byte[4 + padding];
            // Private extra-field header: [id=0xCAFE][size=padding][zero padding]
            extra[0] = (byte) 0xFE;
            extra[1] = (byte) 0xCA;
            extra[2] = (byte) (padding & 0xFF);
            extra[3] = (byte) ((padding >>> 8) & 0xFF);
            entry.setExtra(extra);
        } else {
            entry.setMethod(ZipEntry.DEFLATED);
        }
        zipOutputStream.putNextEntry(entry);
        zipOutputStream.write(data);
        zipOutputStream.closeEntry();
    }

    private static int alignmentFor(String name) {
        if (name.startsWith("lib/") && name.endsWith(".so")) {
            return ALIGNMENT_SO;
        }
        return ALIGNMENT_DEFAULT;
    }

    private static final class CountingOutputStream extends FilterOutputStream {
        private long count;

        private CountingOutputStream(OutputStream out) {
            super(out);
        }

        long getCount() {
            return this.count;
        }

        @Override
        public void write(int value) throws IOException {
            this.out.write(value);
            this.count++;
        }

        @Override
        public void write(byte[] bytes, int offset, int length) throws IOException {
            this.out.write(bytes, offset, length);
            this.count += length;
        }

        @Override
        public void close() throws IOException {
            super.close();
        }
    }
}
