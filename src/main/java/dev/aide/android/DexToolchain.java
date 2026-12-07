package dev.aide.android;

import dev.aide.ObfuscatorConfig;
import dev.aide.util.AideLogger;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

/**
 * Locates and runs the Android SDK tools needed to turn JVM classes back into dex code.
 *
 * <p>dex2jar only converts dex to JVM bytecode; writing dex is done by the SDK's
 * {@code d8} (and optionally {@code apksigner}). Both are outside the obfuscator jar,
 * so the paths are resolved from the configuration, environment variables and the
 * standard SDK install locations.
 */
public final class DexToolchain {
    private static final long PROCESS_TIMEOUT_MINUTES = 10L;

    private final Path d8;
    private final Path androidJar;
    private final Path apksigner;

    private DexToolchain(Path d8, Path androidJar, Path apksigner) {
        this.d8 = d8;
        this.androidJar = androidJar;
        this.apksigner = apksigner;
    }

    public static DexToolchain locate(ObfuscatorConfig.Android config) {
        List<Path> roots = sdkRoots(config.d8Path);
        Path d8 = firstPath(
                pathOrNull(config.d8Path),
                pathOrNull(System.getenv("AIDE_D8")),
                findTool("d8", roots),
                findOnPath("d8"));
        if (d8 == null) {
            throw new IllegalStateException(
                    "Cannot find the Android d8 tool. Set android.d8_path, AIDE_D8, or ANDROID_HOME "
                            + "so that <sdk>/build-tools/<version>/d8 exists.");
        }
        Path androidJar = firstPath(
                pathOrNull(config.androidJarPath),
                pathOrNull(System.getenv("AIDE_ANDROID_JAR")),
                findAndroidJar(roots));
        Path apksigner = firstPath(findTool("apksigner", roots), findOnPath("apksigner"));
        AideLogger.info("Android toolchain: d8={}, android.jar={}", d8, androidJar == null ? "<none>" : androidJar);
        return new DexToolchain(d8, androidJar, apksigner);
    }

    /** Runs {@code d8} over {@code classesJar} and returns the directory with the generated dex files. */
    public Path runD8(Path classesJar, Path outputDirectory, int minApi) throws IOException, InterruptedException {
        Files.createDirectories(outputDirectory);
        List<String> command = new ArrayList<>();
        if (isWindows() && this.d8.toString().toLowerCase(Locale.ROOT).endsWith(".bat")) {
            command.add("cmd");
            command.add("/c");
        }
        command.add(this.d8.toString());
        command.add("--min-api");
        command.add(Integer.toString(minApi));
        command.add("--output");
        command.add(outputDirectory.toString());
        if (this.androidJar != null) {
            command.add("--lib");
            command.add(this.androidJar.toString());
        }
        command.add(classesJar.toString());
        run(command, "d8");
        if (!Files.isRegularFile(outputDirectory.resolve("classes.dex"))) {
            throw new IllegalStateException("d8 did not produce classes.dex in " + outputDirectory);
        }
        return outputDirectory;
    }

    public void sign(Path apk, ObfuscatorConfig.Android.Sign sign) throws IOException, InterruptedException {
        if (this.apksigner == null) {
            AideLogger.warn("apksigner not found; the APK stays unsigned");
            return;
        }
        String storePassword = System.getenv(sign.storePasswordEnv);
        String keyPassword = System.getenv(sign.keyPasswordEnv);
        if (storePassword == null || storePassword.isEmpty()) {
            AideLogger.warn("Environment variable {} is not set; the APK stays unsigned", sign.storePasswordEnv);
            return;
        }
        List<String> command = new ArrayList<>();
        if (isWindows() && this.apksigner.toString().toLowerCase(Locale.ROOT).endsWith(".bat")) {
            command.add("cmd");
            command.add("/c");
        }
        command.add(this.apksigner.toString());
        command.add("sign");
        command.add("--ks");
        command.add(sign.keystore);
        if (sign.alias != null && !sign.alias.isEmpty()) {
            command.add("--ks-key-alias");
            command.add(sign.alias);
        }
        command.add("--ks-pass");
        command.add("env:" + sign.storePasswordEnv);
        if (keyPassword != null && !keyPassword.isEmpty()) {
            command.add("--key-pass");
            command.add("env:" + sign.keyPasswordEnv);
        }
        command.add(apk.toString());
        run(command, "apksigner");
        AideLogger.success("APK signed: " + apk);
    }

    private static void run(List<String> command, String tool) throws IOException, InterruptedException {
        AideLogger.info("Running {}: {}", tool, String.join(" ", command));
        Path log = Files.createTempFile("aide-" + tool + "-", ".log");
        try {
            ProcessBuilder processBuilder = new ProcessBuilder(command)
                    .redirectErrorStream(true)
                    .redirectOutput(log.toFile());

            Map<String, String> env = processBuilder.environment();
            env.remove("JAVA_HOME");
            env.put("PATH",  System.getProperty("java.home") + "/bin/:" + env.get("PATH"));
            env.put("JAVA_HOME", System.getProperty("java.home"));

            Process process = processBuilder.start();

            boolean finished = process.waitFor(PROCESS_TIMEOUT_MINUTES, TimeUnit.MINUTES);
            if (!finished) {
                process.destroyForcibly();
                throw new IllegalStateException(tool + " timed out after " + PROCESS_TIMEOUT_MINUTES + " minutes");
            }
            String text = Files.readString(log, StandardCharsets.UTF_8).trim();
            if (process.exitValue() != 0) {
                throw new IllegalStateException(
                        tool + " failed with exit code " + process.exitValue() + ":\n" + tail(text, 4000));
            }
            if (!text.isEmpty()) {
                AideLogger.debug("{} output:\n{}", tool, tail(text, 4000));
            }
        } finally {
            Files.deleteIfExists(log);
        }
    }

    private static String tail(String text, int limit) {
        return text.length() <= limit ? text : text.substring(text.length() - limit);
    }

    private static List<Path> sdkRoots(String configuredD8) {
        List<Path> roots = new ArrayList<>();
        addRoot(roots, System.getenv("ANDROID_HOME"));
        addRoot(roots, System.getenv("ANDROID_SDK_ROOT"));
        String home = System.getProperty("user.home");
        addRoot(roots, home == null ? null : home + "/Android/Sdk");
        addRoot(roots, home == null ? null : home + "/Library/Android/sdk");
        addRoot(roots, "/usr/lib/android-sdk");
        addRoot(roots, "/opt/android-sdk");
        addRoot(roots, "/opt/android/sdk");
        if (configuredD8 != null && !configuredD8.isEmpty()) {
            // <sdk>/build-tools/<version>/d8 -> <sdk>
            Path parent = Paths.get(configuredD8).toAbsolutePath().getParent();
            if (parent != null && parent.getParent() != null && parent.getParent().getParent() != null) {
                addRoot(roots, parent.getParent().getParent().toString());
            }
        }
        return roots;
    }

    private static void addRoot(List<Path> roots, String path) {
        if (path == null || path.isEmpty()) {
            return;
        }
        Path root = Paths.get(path);
        if (Files.isDirectory(root) && !roots.contains(root)) {
            roots.add(root);
        }
    }

    private static Path findTool(String tool, List<Path> roots) {
        for (Path root : roots) {
            Path buildTools = root.resolve("build-tools");
            if (!Files.isDirectory(buildTools)) {
                continue;
            }
            try (Stream<Path> versions = Files.list(buildTools)) {
                List<Path> sorted = new ArrayList<>(versions.filter(Files::isDirectory).toList());
                sorted.sort((left, right) -> compareVersions(
                        right.getFileName().toString(), left.getFileName().toString()));
                for (Path version : sorted) {
                    Path candidate = version.resolve(tool);
                    if (Files.isRegularFile(candidate)) {
                        return candidate;
                    }
                    Path batch = version.resolve(tool + ".bat");
                    if (Files.isRegularFile(batch)) {
                        return batch;
                    }
                }
            } catch (IOException ignored) {
                // Ignore unreadable build-tools directories.
            }
        }
        return null;
    }

    private static Path findAndroidJar(List<Path> roots) {
        for (Path root : roots) {
            Path platforms = root.resolve("platforms");
            if (!Files.isDirectory(platforms)) {
                continue;
            }
            try (Stream<Path> versions = Files.list(platforms)) {
                List<Path> sorted = new ArrayList<>(versions.filter(Files::isDirectory).toList());
                sorted.sort(Comparator.comparing(DexToolchain::platformVersion).reversed());
                for (Path platform : sorted) {
                    Path jar = platform.resolve("android.jar");
                    if (Files.isRegularFile(jar)) {
                        return jar;
                    }
                }
            } catch (IOException ignored) {
                // Ignore unreadable platform directories.
            }
        }
        return null;
    }

    private static int platformVersion(Path platform) {
        String name = platform.getFileName().toString();
        int dash = name.lastIndexOf('-');
        if (dash < 0) {
            return 0;
        }
        try {
            return Integer.parseInt(name.substring(dash + 1).split("\\.")[0]);
        } catch (NumberFormatException ex) {
            return 0;
        }
    }

    /** Compares dotted version directory names numerically ({@code 9.0.0 < 35.0.1}). */
    private static int compareVersions(String left, String right) {
        String[] leftParts = left.split("[^0-9]+");
        String[] rightParts = right.split("[^0-9]+");
        int length = Math.max(leftParts.length, rightParts.length);
        for (int index = 0; index < length; index++) {
            int leftValue = index < leftParts.length ? parseIntOrZero(leftParts[index]) : 0;
            int rightValue = index < rightParts.length ? parseIntOrZero(rightParts[index]) : 0;
            if (leftValue != rightValue) {
                return Integer.compare(leftValue, rightValue);
            }
        }
        return left.compareTo(right);
    }

    private static int parseIntOrZero(String value) {
        if (value == null || value.isEmpty()) {
            return 0;
        }
        try {
            return Integer.parseInt(value);
        } catch (NumberFormatException ex) {
            return 0;
        }
    }

    private static Path findOnPath(String tool) {
        String path = System.getenv("PATH");
        if (path == null) {
            return null;
        }
        for (String dir : path.split(File.pathSeparator)) {
            for (String name : Arrays.asList(tool, tool + ".bat", tool + ".cmd", tool + ".exe")) {
                Path candidate = Paths.get(dir, name);
                if (Files.isRegularFile(candidate)) {
                    return candidate;
                }
            }
        }
        return null;
    }

    private static Path pathOrNull(String candidate) {
        if (candidate == null || candidate.isBlank()) {
            return null;
        }
        Path path = Paths.get(candidate.trim());
        return Files.isRegularFile(path) ? path.toAbsolutePath() : null;
    }

    private static Path firstPath(Path... candidates) {
        for (Path candidate : candidates) {
            if (candidate != null) {
                return candidate.toAbsolutePath();
            }
        }
        return null;
    }

    private static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
    }
}
