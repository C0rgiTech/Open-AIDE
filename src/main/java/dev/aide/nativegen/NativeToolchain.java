package dev.aide.nativegen;

import dev.aide.util.AideLogger;
import org.jetbrains.annotations.NotNull;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.lang.management.ManagementFactory;
import java.lang.management.OperatingSystemMXBean;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

public final class NativeToolchain {
    private static final int GENERATED_SHARD_MAX_TIMEOUT_MINUTES = 150;
    private static final int LINK_TIMEOUT_MINUTES = 90;
    private static final int DEFAULT_TOOL_TIMEOUT_MINUTES = 15;
    private static final int GENERATED_SHARD_BASE_TIMEOUT_MINUTES = 20;
    private static final long ONE_MIB = 1048576L;
    private static final int GENERATED_SHARD_TIMEOUT_MINUTES_PER_MB = 6;

    private NativeToolchain() {
        this.rejectUtilityInstantiation();
    }

    private static String hostPrebuiltTag() {
        String os = System.getProperty("os.name", "").toLowerCase();
        String arch = System.getProperty("os.arch", "").toLowerCase();
        if (os.contains("win")) {
            return "windows-x86_64";
        } else if (os.contains("mac")) {
            return !arch.contains("aarch64") && !arch.contains("arm64") ? "darwin-x86_64" : "darwin-arm64";
        } else {
            return "linux-x86_64";
        }
    }

    private static int countMatchingItems(int count, int countAlt, int countNext) {
        long freeMb = 4096L;
        long totalMb = 0L;

        try {
            OperatingSystemMXBean bean = ManagementFactory.getOperatingSystemMXBean();
            if (bean instanceof com.sun.management.OperatingSystemMXBean osBean) {
                long freeBytes = osBean.getFreeMemorySize();
                if (freeBytes > 0L) {
                    freeMb = freeBytes / 1048576L;
                }

                long totalBytes = osBean.getTotalMemorySize();
                if (totalBytes > 0L) {
                    totalMb = totalBytes / 1048576L;
                }
            }
        } catch (Throwable ignored) {
        }

        long effMb = totalMb > 0L ? Math.max(freeMb, totalMb * 65L / 100L) : freeMb;
        long memBase = countAlt < 768 && countAlt >= 24 ? freeMb : effMb;
        long perJob = countAlt >= 768 ? 180L : (countAlt >= 256 ? 260L : (countAlt >= 96 ? 360L : (countAlt >= 16 ? 700L : 600L)));
        if (countNext > 1) {
            perJob += 100L;
        }

        long usable = Math.max(1024L, memBase - Math.max(2048L, memBase / 4L));
        int jobs = Math.min(count, (int) Math.max(1L, usable / perJob));
        int maxCap = countAlt >= 768 ? 32 : (countAlt >= 256 ? 24 : 12);
        jobs = Math.min(jobs, maxCap);
        if (countNext == 1 && countAlt >= 768 && freeMb >= 12288L) {
            int boost = effMb >= 32768L ? 28 : (effMb >= 24576L ? 22 : 16);
            jobs = Math.max(jobs, Math.min(count, boost));
        } else if (countNext == 1 && countAlt >= 256 && freeMb >= 16384L) {
            int boost = effMb >= 32768L ? 20 : (effMb >= 24576L ? 16 : 12);
            jobs = Math.max(jobs, Math.min(count, boost));
        }

        if (countNext == 1 && countAlt >= 8 && effMb >= 8192L) {
            int b1 = effMb >= 32768L ? 10 : (effMb >= 24576L ? 8 : (effMb >= 16384L ? 6 : 4));
            jobs = Math.max(jobs, Math.min(count, b1));
            if (countAlt >= 24 && freeMb >= 24576L) {
                int b2 = freeMb >= 32768L ? 12 : 8;
                jobs = Math.max(jobs, Math.min(count, b2));
            }
        }

        if (countNext == 1 && countAlt <= 16 && totalMb >= 15360L && freeMb >= 6144L) {
            jobs = Math.max(jobs, Math.min(count, 6));
        }

        if (freeMb < 12288L) {
            int cap;
            if (countAlt >= 768) {
                cap = 12;
            } else if (countAlt >= 256) {
                cap = 8;
            } else if (countAlt >= 24) {
                cap = 4;
            } else if (countAlt <= 16 && totalMb >= 15360L) {
                cap = 6;
            } else if (countAlt >= 16 && freeMb >= 10240L) {
                cap = 6;
            } else {
                cap = 5;
            }

            jobs = Math.min(jobs, cap);
        }

        if (freeMb < 8192L && !(countNext == 1 && countAlt <= 16 && totalMb >= 15360L && freeMb >= 6144L)) {
            jobs = Math.min(jobs, 4);
        }

        if (countNext == 1 && countAlt >= 768) {
            jobs = Math.max(jobs, Math.min(count, 12));
        }

        return Math.max(1, Math.min(count, jobs));
    }

    private static void computeProcessTargetItem(List<String> list, String text, boolean flag, boolean flagAlt) {
        list.add(text);
        // Machine-generated C has unreachable/dummy return paths (allocation failures,
        // exhaustive switches). Keep the diagnostic visible but do not fail the TU on it.
        list.add("-Wno-error=return-type");
        list.add("-g0");
        list.add("-fno-builtin");
        list.add("-fvisibility=hidden");
        list.add("-fvisibility-inlines-hidden");
        list.add("-fno-asynchronous-unwind-tables");
        list.add("-fno-unwind-tables");
        list.add("-fno-ident");
        list.add("-ffunction-sections");
        list.add("-fdata-sections");
        if (!flagAlt) {
            list.add("-fmerge-all-constants");
        }

        list.add("-fno-stack-protector");
        if (flag) {
            list.add("-flto=thin");
        }
    }

    private static void computeProcessTargetItem(List<String> list, File file) {
        if (file != null && file.isDirectory()) {
            list.add("--sysroot=" + file.getAbsolutePath());
        }
    }

    private static boolean computeMatchesTargetPattern(File file) {
        return file.getName().startsWith("aide_methods_");
    }

    private static String getFixedLiteral(String... strings) {
        return "a";
    }

    private static boolean computeMatchesTargetPattern(String text) {
        return text != null && !"-O0".equals(text);
    }

    public static boolean compile(List<File> items, File path, List<String> targets, String text, String textAlt, String text2, int count, boolean flag, boolean flagAlt, boolean flag2, File pathAlt) {
        if (targets == null || targets.isEmpty()) {
            AideLogger.warn("No targets specified for compilation.");
            return false;
        }

        if (items != null && !items.isEmpty()) {
            File file = resolveFile(text);
            if (file == null) {
                AideLogger.error("Zig compiler not found! Please install Zig and add it to PATH.");
                AideLogger.error("Download from: https://ziglang.org/download/");
                return false;
            }

            String textNext = flag ? detectCompilerCacheWrapper() : null;
            int countAlt = Runtime.getRuntime().availableProcessors();
            int len = count > 0 ? count : countMatchingItems(countAlt, items.size(), targets.size());
            File fileAlt = pathAlt != null ? pathAlt : path;
            if (flag2 && !fileAlt.exists() && !fileAlt.mkdirs()) {
                AideLogger.warn("Could not create native compile cache dir: {}", fileAlt.getAbsolutePath());
                fileAlt = path;
            }

            File fileNext = resolveFile(fileAlt, "zig-global");
            if (fileNext == null) {
                AideLogger.warn("Could not create isolated zig global cache dir under {}", fileAlt.getAbsolutePath());
            }

            File fileCur = fileAlt;
            File filePrev = fileNext;
            AideLogger.info(
                    "Zig: {} | TUs={} | targets={} | jobs={} | optLevel={} | thinLto={}{}{}",
                    file.getAbsolutePath(),
                    items.size(),
                    targets.size(),
                    len,
                    text2,
                    flagAlt ? "requested" : "off",
                    textNext != null ? " | cache=" + textNext : "",
                    flag2 ? " | objectCache=" + fileCur.getAbsolutePath() : ""
            );
            ExecutorService executorService = Executors.newFixedThreadPool(len, runnable -> {
                Thread thread = new Thread(runnable, "zig-cc");
                thread.setDaemon(true);
                return thread;
            });
            int successfullyCompiled = 0;
            int failedToCompile = 0;

            for (String textCur : targets) {
                NativeToolchain.ToolchainTarget toolchainTarget = resolveToolchainTarget(textCur, textAlt);
                if (toolchainTarget == null) {
                    AideLogger.warn("Unknown target: {}, skipping", textCur);
                } else {
                    try {
                        boolean flagNext = runCompileTargets(items, path, fileCur, toolchainTarget, file, textNext, text2, flagAlt, flag2, executorService, len, filePrev);
                        if (flagNext) {
                            successfullyCompiled++;
                        } else {
                            failedToCompile++;
                        }
                    } catch (Exception ex) {
                        AideLogger.error("[{}] Target driver failed", textCur, ex);
                        failedToCompile++;
                    }
                }
            }

            executorService.shutdown();

            try {
                if (!executorService.awaitTermination(60L, TimeUnit.SECONDS)) {
                    executorService.shutdownNow();
                }
            } catch (InterruptedException interruptEx) {
                executorService.shutdownNow();
                Thread.currentThread().interrupt();
            }

            AideLogger.info("Compilation summary: {} succeeded, {} failed out of {} targets", successfullyCompiled, failedToCompile, targets.size());
            return failedToCompile == 0 && successfullyCompiled == targets.size();
        } else {
            AideLogger.warn("No translation units to compile.");
            return false;
        }
    }

    private static boolean computeMatchesTargetPattern(File file, String text, String textAlt, File fileAlt) {
        return fileAlt != null && !"aide_runtime.c".equals(file.getName()) && checkThresholdOrCondition(text, textAlt);
    }

    private static void computeProcessTargetItem(List<String> list, String text, boolean flag) {
        computeProcessTargetItem(list, text, flag, false);
    }

    public static void computeProcessTargetItem(File file, File fileAlt, List<String> list, String text, String textAlt) {
        compile(List.of(file), fileAlt, list, text, textAlt, "-O3", 0, false, false, false, null);
    }

    private static boolean checkThresholdOrCondition(List<File> list) {
        if (list.size() >= 128) {
            return true;
        } else {
            long total = 0L;

            for (File f : list) {
                total += (long) f.getAbsolutePath().length() + 4L;
                if (total > 12000L) {
                    return true;
                }
            }

            return false;
        }
    }

    private static File resolveFile(List<String> list, File file, int count, String text, String textAlt, File fileAlt) {
        return prepareZigCache(list, file, count, text, textAlt, fileAlt, null);
    }

    private static void appendFormattedSection(File file, List<File> list) throws IOException {
        StringBuilder sb = new StringBuilder();

        for (File f : list) {
            sb.append('"')
                    .append(f.getAbsolutePath().replace("\\", "\\\\").replace("\"", "\\\""))
                    .append('"')
                    .append(System.lineSeparator());
        }

        Files.writeString(file.toPath(), sb.toString(), StandardCharsets.UTF_8);
    }

    private static void computeProcessTargetItem(List<File> list, String text) {
        if (text != null && !text.isBlank()) {
            list.add(new File(text));
        }
    }

    private static void noOpHook(File path, File pathAlt) {
        // observed to have no side effects on any Java-visible surface
    }

    private static boolean checkThresholdOrCondition(File file) {
        return computeMatchesTargetPattern(file) && file.length() >= 2097152L;
    }

    private static NativeToolchain.ToolchainTarget resolveToolchainTarget(String text, String textAlt) {
        if (text == null) {
            return null;
        } else {
            String suffix = textAlt != null && !textAlt.isEmpty() ? "." + textAlt : "";
            String zigTarget;
            switch (text) {
                case "WINDOWS_X86_64":
                    zigTarget = "x86_64-windows";
                    break;
                case "LINUX_X86_64":
                    zigTarget = "x86_64-linux-gnu" + suffix;
                    break;
                case "MACOS_X86_64":
                    zigTarget = "x86_64-macos";
                    break;
                case "MACOS_ARM64":
                    zigTarget = "aarch64-macos";
                    break;
                case "ANDROID_ARM64":
                    zigTarget = "aarch64-linux-android";
                    break;
                case "ANDROID_ARM32":
                    zigTarget = "arm-linux-androideabi";
                    break;
                case "ANDROID_X86_64":
                    zigTarget = "x86_64-linux-android";
                    break;
                case "ANDROID_X86":
                    zigTarget = "x86-linux-android";
                    break;
                default:
                    return null;
            }

            if (text.startsWith("ANDROID")) {
                File ndk = resolveFile();
                if (ndk == null) {
                    AideLogger.error("[{}] Android NDK not found. Please set android.ndk_path in config, or ANDROID_NDK_HOME/ANDROID_HOME env vars", text);
                    AideLogger.error("[{}] Without NDK sysroot, Zig cannot find Android headers (stdio.h, jni.h, etc.)", text);
                    return new NativeToolchain.ToolchainTarget(text, zigTarget, null);
                } else {
                    File sysroot = new File(ndk, "toolchains/llvm/prebuilt/" + hostPrebuiltTag() + "/sysroot");
                    if (!sysroot.isDirectory()) {
                        sysroot = new File(ndk, "sysroot");
                    }

                    if (!sysroot.isDirectory()) {
                        AideLogger.error("[{}] NDK sysroot not found at expected paths in {}", text, ndk.getAbsolutePath());
                        sysroot = null;
                    }

                    return new NativeToolchain.ToolchainTarget(text, zigTarget, sysroot);
                }
            } else {
                if ("LINUX_X86_64".equals(text) && !zigTarget.contains("musl")) {
                    int idx = zigTarget.lastIndexOf(".gnu");
                    if (idx < 0 || zigTarget.indexOf('.', idx + 4) < 0) {
                        zigTarget = "x86_64-linux-gnu.2.17";
                        if (AideLogger.debugEnabled) {
                            AideLogger.debug("[{}] Forcing glibc compat target: {}", text, zigTarget);
                        }
                    }
                }

                return new NativeToolchain.ToolchainTarget(text, zigTarget, null);
            }
        }
    }

    private static File resolveFile(File file, String text, List<File> list, File fileAlt, NativeToolchain.ToolchainTarget toolchainTarget, String textAlt, boolean flag, boolean flagAlt, File fileNext) {
        if (list == null || list.isEmpty()) {
            return null;
        } else {
            String configTarget = toolchainTarget.configTarget();
            String zigTarget = toolchainTarget.zigTarget();
            File hdr = new File(list.get(0).getParentFile(), "aide_common.h");
            if (!hdr.exists()) {
                return null;
            } else {
                boolean isWin = zigTarget.contains("windows");
                File pch = new File(fileAlt, "aide_common.h.pch");
                File stamp = new File(fileAlt, "aide_common.h.pch.stamp");
                String hash = null;
                if (flagAlt) {
                    try {
                        hash = computeSha256Hash(hdr, zigTarget, textAlt, flag, text, file, toolchainTarget.sysroot(), "");
                        if (pch.exists() && stamp.exists() && Files.readString(stamp.toPath()).trim().equals(hash)) {
                            return pch;
                        }
                    } catch (Exception ignored) {
                    }
                }

                List<String> cmd = new ArrayList<>();
                if (text != null) {
                    cmd.add(text);
                }

                cmd.add(file.getAbsolutePath());
                cmd.add("cc");
                cmd.add("-target");
                cmd.add(zigTarget);
                computeProcessTargetItem(cmd, toolchainTarget.sysroot());
                if (!isWin) {
                    cmd.add("-fPIC");
                }
                cmd.add("-x");
                cmd.add("c-header");
                cmd.add(hdr.getAbsolutePath());
                cmd.add("-o");
                cmd.add(pch.getAbsolutePath());
                computeProcessTargetItem(cmd, textAlt, flag);
                long t0 = System.currentTimeMillis();
                File res = prepareZigCache(cmd, hdr.getParentFile(), 15, configTarget, "pch aide_common.h", pch, fileNext);

                for (File dir : new File[]{fileAlt, hdr.getParentFile()}) {
                    if (dir != null) {
                        for (String stray : new String[]{"aide_common.o", "aide_common.obj"}) {
                            File f = new File(dir, stray);
                            if (f.exists()) {
                                try {
                                    Files.deleteIfExists(f.toPath());
                                } catch (IOException ignored) {
                                }
                            }
                        }
                    }
                }

                if (res == null) {
                    return null;
                } else {
                    AideLogger.debug("[{}] pch aide_common.h in {}ms", configTarget, System.currentTimeMillis() - t0);
                    if (flagAlt && hash != null) {
                        try {
                            Files.writeString(stamp.toPath(), hash);
                        } catch (IOException ignored) {
                        }
                    }

                    return res;
                }
            }
        }
    }

    private static File resolveFile(
            File file,
            String text,
            File fileAlt,
            File fileNext,
            String textAlt,
            File fileCur,
            String textNext,
            boolean flag,
            String textCur,
            File filePrev,
            String textPrev,
            boolean flagAlt,
            File fileExtra
    ) {
        boolean isWin = textAlt.contains("windows");
        String ext = isWin ? ".obj" : ".o";
        File obj = new File(fileNext, fileAlt.getName().replaceAll("\\.c$", ext));
        String effOpt = formatOutputText(fileAlt, textNext);
        boolean usePch = computeMatchesTargetPattern(fileAlt, effOpt, textNext, filePrev);
        String pchTag = usePch ? textPrev : "no-pch";
        String hash = null;
        if (flagAlt && obj.exists()) {
            File stamp = new File(fileNext, obj.getName() + ".stamp");

            try {
                hash = computeSha256Hash(fileAlt, textAlt, effOpt, flag, text, file, fileCur, pchTag);
                if (stamp.exists() && Files.readString(stamp.toPath()).trim().equals(hash)) {
                    return obj;
                }
            } catch (Exception ignored) {
            }
        }

        List<String> cmd = new ArrayList<>();
        if (text != null) {
            cmd.add(text);
        }

        cmd.add(file.getAbsolutePath());
        cmd.add("cc");
        cmd.add("-c");
        cmd.add("-target");
        cmd.add(textAlt);
        computeProcessTargetItem(cmd, fileCur);
        if (!isWin) {
            cmd.add("-fPIC");
        }

        if (usePch) {
            cmd.add("-include-pch");
            cmd.add(filePrev.getAbsolutePath());
        }

        cmd.add("-o");
        cmd.add(obj.getAbsolutePath());
        cmd.add(fileAlt.getAbsolutePath());
        computeProcessTargetItem(cmd, effOpt, flag, checkThresholdOrCondition(fileAlt));
        long t0 = System.currentTimeMillis();
        int timeout = computeMixedHashInt(fileAlt);
        File res = prepareZigCache(cmd, fileAlt.getParentFile(), timeout, textCur, "compile " + fileAlt.getName(), obj, fileExtra);
        if (res == null) {
            return null;
        } else {
            AideLogger.debug("[{}] compile {} in {}ms", textCur, fileAlt.getName(), System.currentTimeMillis() - t0);
            if (flagAlt) {
                try {
                    if (hash == null) {
                        hash = computeSha256Hash(fileAlt, textAlt, effOpt, flag, text, file, fileCur, pchTag);
                    }

                    File stamp = new File(fileNext, obj.getName() + ".stamp");
                    Files.writeString(stamp.toPath(), hash);
                } catch (Exception ignored) {
                }
            }

            return res;
        }
    }

    private static String computeSha256Hash(File file, String text, String textAlt, boolean flag, String textNext, File fileAlt, File fileNext, String textCur) throws IOException, NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update(text.getBytes());
        md.update((byte) 0);
        md.update(textAlt.getBytes());
        md.update((byte) (flag ? 1 : 0));
        if (textNext != null) {
            md.update(textNext.getBytes());
        }

        md.update((byte) 0);
        md.update(Long.toString(fileAlt.lastModified()).getBytes());
        md.update(Long.toString(fileAlt.length()).getBytes());
        if (fileNext != null) {
            md.update(fileNext.getAbsolutePath().getBytes());
            md.update(Long.toString(fileNext.lastModified()).getBytes());
        }

        if (textCur != null) {
            md.update(textCur.getBytes());
        }

        md.update((byte) 0);
        md.update(file.getName().getBytes());
        md.update((byte) 0);
        md.update(Files.readAllBytes(file.toPath()));
        StringBuilder sb = new StringBuilder();

        for (byte b : md.digest()) {
            sb.append(String.format("%02x", b));
        }

        return sb.toString();
    }

    private static String formatNull(String text, String textAlt) {
        return "null";
    }

    private static File prepareZigCache(List<String> items, File path, int count, String text, String textAlt, File pathAlt, File path2) {
        Process process = null;

        try {
            ProcessBuilder pb = new ProcessBuilder(items);
            if (path != null) {
                pb.directory(path);
            }

            if (path2 != null) {
                File file = path2.getParentFile();
                pb.environment().put("ZIG_GLOBAL_CACHE_DIR", path2.getAbsolutePath());
                File fileAlt = resolveFile(file, "zig-local");
                if (fileAlt != null) {
                    pb.environment().put("ZIG_LOCAL_CACHE_DIR", fileAlt.getAbsolutePath());
                }

                File fileNext = resolveFile(file, "ccache");
                if (fileNext != null) {
                    pb.environment().put("CCACHE_DIR", fileNext.getAbsolutePath());
                }

                File fileCur = resolveFile(file, "sccache");
                if (fileCur != null) {
                    pb.environment().put("SCCACHE_DIR", fileCur.getAbsolutePath());
                }
            }

            pb.redirectErrorStream(true);
            process = pb.start();
            StringBuilder sb = new StringBuilder();
            Thread thread = errorThread(text, process, sb);
            thread.start();
            boolean flag = process.waitFor(count, TimeUnit.MINUTES);

            try {
                thread.join(5000L);
            } catch (InterruptedException interruptEx) {
            }

            if (!flag) {
                computeProcessTargetItem(process);
                AideLogger.error("[{}] {} timed out (>{}min)", text, textAlt, count);
                return null;
            }

            int countAlt = process.exitValue();
            if (countAlt != 0) {
                AideLogger.error("[{}] {} failed (exit={})", text, textAlt, countAlt);
                if (!sb.isEmpty()) {
                    AideLogger.error("[{}] {} output:\n{}", text, textAlt, sb);
                }

                return null;
            } else {
                return pathAlt;
            }
        } catch (Exception ex) {
            AideLogger.error("[{}] {} crashed", text, textAlt, ex);
            return null;
        } finally {
            if (process != null && process.isAlive()) {
                computeProcessTargetItem(process);
            }
        }
    }

    private static String normalizeTextOrCheckBlank(List<File> items, String text, String textAlt, boolean flag, String text2, File path, File pathAlt) {
        if (items != null && !items.isEmpty()) {
            File hdr = new File(items.get(0).getParentFile(), "aide_common.h");
            if (!hdr.exists()) {
                return "";
            } else {
                try {
                    return computeSha256Hash(hdr, text, textAlt, flag, text2, path, pathAlt, "");
                } catch (Exception e) {
                    return "";
                }
            }
        } else {
            return "";
        }
    }

    private static File resolveFile(String text) {
        if (text != null && !text.isBlank()) {
            File f = new File(text);
            if (f.exists() && f.canExecute()) {
                AideLogger.info("Using Zig from config path: {}", f.getAbsolutePath());
                return f;
            }

            AideLogger.warn("Configured zig path not found or not executable: {}", text);
        }

        String[] candidates = new String[]{
                "zig.exe",
                "zig/zig.exe",
                "build/libs/zig.exe",
                "zig",
                "C:/Program Files/Zig/zig.exe",
                "C:/zig/zig.exe",
                System.getenv("LOCALAPPDATA") + "/zig/zig.exe",
                System.getenv("USERPROFILE") + "/zig/zig.exe"
        };

        for (String p : candidates) {
            File f = new File(p);
            if (f.exists() && f.canExecute()) {
                return f;
            }
        }

        String pathEnv = System.getenv("PATH");
        if (pathEnv != null) {
            for (String dir : pathEnv.split(File.pathSeparator)) {
                if (!dir.isBlank()) {
                    for (String exe : new String[]{"zig.exe", "zig"}) {
                        File f = new File(dir.trim(), exe);
                        if (f.exists() && f.canExecute()) {
                            return f;
                        }
                    }
                }
            }
        }

        boolean isWin = System.getProperty("os.name", "").toLowerCase().contains("win");

        try {
            if (isWin) {
                Process p = new ProcessBuilder("where", "zig").redirectErrorStream(true).start();

                try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                    String line;
                    while ((line = br.readLine()) != null) {
                        String trimmed = line.trim();
                        if (!trimmed.isEmpty()) {
                            File f = new File(trimmed);
                            if (f.exists()) {
                                return f;
                            }
                        }
                    }
                }
            } else {
                Process p = new ProcessBuilder("zig", "version").redirectErrorStream(true).start();
                if (p.waitFor() == 0) {
                    return new File("zig");
                }
            }
        } catch (Exception ignored) {
        }

        return null;
    }

    private static File resolveFile() {
        List<File> candidates = new ArrayList<>();
        computeProcessTargetItem(candidates, System.getenv("ANDROID_NDK_HOME"));
        computeProcessTargetItem(candidates, System.getenv("ANDROID_NDK_ROOT"));
        String androidHome = System.getenv("ANDROID_HOME");
        String sdkRoot = System.getenv("ANDROID_SDK_ROOT");
        String sdk = androidHome != null && !androidHome.isBlank() ? androidHome : sdkRoot;
        if (sdk != null && !sdk.isBlank()) {
            File bundle = new File(sdk, "ndk-bundle");
            if (bundle.isDirectory()) {
                candidates.add(bundle);
            }

            File[] vers = new File(sdk, "ndk").listFiles(File::isDirectory);
            if (vers != null) {
                Arrays.sort(vers, Comparator.comparing(File::getName).reversed());
                candidates.addAll(Arrays.asList(vers));
            }
        }

        String localAppData = System.getenv("LOCALAPPDATA");
        if (localAppData != null && !localAppData.isBlank()) {
            File[] vers = new File(localAppData, "Android/Sdk/ndk").listFiles(File::isDirectory);
            if (vers != null) {
                Arrays.sort(vers, Comparator.comparing(File::getName).reversed());
                candidates.addAll(Arrays.asList(vers));
            }
        }

        String userProfile = System.getenv("USERPROFILE");
        if (userProfile != null && !userProfile.isBlank()) {
            File[] vers = new File(userProfile, "AppData/Local/Android/Sdk/ndk").listFiles(File::isDirectory);
            if (vers != null) {
                Arrays.sort(vers, Comparator.comparing(File::getName).reversed());
                candidates.addAll(Arrays.asList(vers));
            }
        }

        for (String p : new String[]{"C:/Android/sdk/ndk", "C:/Android/Sdk/ndk"}) {
            File[] vers = new File(p).listFiles(File::isDirectory);
            if (vers != null) {
                Arrays.sort(vers, Comparator.comparing(File::getName).reversed());
                candidates.addAll(Arrays.asList(vers));
            }
        }

        for (File c : candidates) {
            if (checkThresholdOrConditionAlt(c)) {
                return c.getAbsoluteFile();
            }
        }

        return null;
    }

    private static String computeSha256Hash(List<File> list, String text, boolean flag, String textAlt, File file, File fileAlt) throws IOException, NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update(text.getBytes());
        md.update((byte) (flag ? 1 : 0));
        if (textAlt != null) {
            md.update(textAlt.getBytes());
        }

        md.update((byte) 0);
        md.update(Long.toString(file.lastModified()).getBytes());
        md.update(Long.toString(file.length()).getBytes());
        if (fileAlt != null) {
            md.update(fileAlt.getAbsolutePath().getBytes());
            md.update(Long.toString(fileAlt.lastModified()).getBytes());
        }

        List<File> sorted = new ArrayList<>(list);
        sorted.sort(Comparator.comparing(File::getName));

        for (File tu : sorted) {
            md.update(tu.getName().getBytes());
            md.update((byte) 0);
            md.update(Files.readAllBytes(tu.toPath()));
        }

        if (!sorted.isEmpty()) {
            File hdr = new File(sorted.get(0).getParentFile(), "aide_common.h");
            if (hdr.isFile()) {
                md.update(hdr.getName().getBytes());
                md.update((byte) 0);
                md.update(Files.readAllBytes(hdr.toPath()));
            }
        }

        StringBuilder sb = new StringBuilder();

        for (byte b : md.digest()) {
            sb.append(String.format("%02x", b));
        }

        return sb.toString();
    }

    private static String getText(String text) {
        return text;
    }

    private static boolean runCompileTargets(
            List<File> list,
            File file,
            File fileAlt,
            NativeToolchain.ToolchainTarget toolchainTarget,
            File fileNext,
            String text,
            String textAlt,
            boolean flag,
            boolean flagAlt,
            ExecutorService executorService,
            int count,
            File fileCur
    ) {
        long longTimestamp = System.currentTimeMillis();
        if (!file.exists()) {
            file.mkdirs();
        }

        String textNext = toolchainTarget.configTarget();
        String textCur = toolchainTarget.zigTarget();
        File filePrev = new File(file, emitUnsignedNegate(textNext));
        boolean flagNext = flag && !textNext.startsWith("WINDOWS");
        if (flag && !flagNext) {
            AideLogger.info("[{}] ThinLTO disabled for this target to avoid lld-link bottleneck", textNext);
        }

        File fileExtra = flagAlt ? new File(fileAlt, textNext + "/" + formatOutputText(textCur, textAlt, flagNext, text, fileNext, toolchainTarget.sysroot())) : new File(file, ".obj/" + textNext);
        if (!fileExtra.exists()) {
            fileExtra.mkdirs();
        }

        File entryName = new File(fileExtra, filePrev.getName());
        File fileWork = new File(fileExtra, ".compile-stamp.txt");
        String textPrev = null;
        if (flagAlt) {
            try {
                textPrev = computeSha256Hash(list, textAlt, flagNext, text, fileNext, toolchainTarget.sysroot());
                if (entryName.exists() && fileWork.exists()) {
                    String textExtra = Files.readString(fileWork.toPath()).trim();
                    if (textPrev.equals(textExtra)) {
                        Files.copy(entryName.toPath(), filePrev.toPath(), StandardCopyOption.REPLACE_EXISTING);
                        AideLogger.info("[{}] Cache hit (hash={}...), restored cached library", textNext, textPrev.substring(0, Math.min(12, textPrev.length())));
                        return true;
                    }
                }
            } catch (Exception ex) {
                if (AideLogger.debugEnabled) {
                    AideLogger.debug("[{}] hash compute failed: {}", textNext, ex.getMessage());
                }
            }
        }

        String textWork = normalizeTextOrCheckBlank(list, textCur, textAlt, flagNext, text, fileNext, toolchainTarget.sysroot());
        File fileTemp = resolveFile(fileNext, text, list, fileExtra, toolchainTarget, textAlt, flagNext, flagAlt, fileCur);
        String textTemp = textCur;
        File fileSub = fileTemp;
        AideLogger.setProgressTotal(list.size());
        AtomicInteger counter = new AtomicInteger(0);
        ArrayList items = new ArrayList(list.size());

        for (File fileInner : list) {
            items.add(executorService.submit(() -> {
                String entryNameAlt = textNext + " " + fileInner.getName();
                AideLogger.setProgressItem(counter.get(), entryNameAlt);
                File fileOuter = resolveFile(fileNext, text, fileInner, fileExtra, textTemp, toolchainTarget.sysroot(), textAlt, flagNext, textNext, fileSub, textWork, flagAlt, fileCur);
                AideLogger.setProgressItem(counter.incrementAndGet(), entryNameAlt);
                return fileOuter;
            }));
        }

        ArrayList len = new ArrayList(list.size());
        boolean booleanEnabled = true;

        for (Future future : ((java.util.Collection<java.util.concurrent.Future>) items)) {
            try {
                File fileAux = (File) future.get();
                if (fileAux == null) {
                    booleanEnabled = false;
                } else {
                    len.add(fileAux);
                }
            } catch (InterruptedException interruptEx) {
                Thread.currentThread().interrupt();
                AideLogger.error("[{}] TU compile interrupted", textNext);
                booleanEnabled = false;
                break;
            } catch (ExecutionException exAlt) {
                AideLogger.error("[{}] TU compile failed: {}", textNext, formatThrowable(exAlt.getCause()));
                booleanEnabled = false;
            } catch (Exception exNext) {
                AideLogger.error("[{}] TU compile failed: {}", textNext, formatThrowable(exNext));
                booleanEnabled = false;
            }
        }

        AideLogger.resetProgress();
        if (!booleanEnabled) {
            AideLogger.error("[{}] One or more TUs failed; aborting link", textNext);
            return false;
        }

        boolean flagCur = computeMatchesTargetPattern(fileNext, text, len, filePrev, toolchainTarget, flagNext, count, fileCur);
        if (!flagCur) {
            return false;
        }

        long seed = System.currentTimeMillis() - longTimestamp;
        long lenAlt = filePrev.exists() ? filePrev.length() : 0L;
        AideLogger.info("[{}] OK in {}ms ({} bytes, {} TUs)", textNext, seed, lenAlt, list.size());
        if (flagAlt && textPrev != null) {
            try {
                Files.copy(filePrev.toPath(), entryName.toPath(), StandardCopyOption.REPLACE_EXISTING);
                Files.writeString(fileWork.toPath(), textPrev);
            } catch (IOException ioEx) {
            }
        }

        if (textNext.equals("LINUX_X86_64") && !System.getProperty("os.name", "").toLowerCase().contains("win")) {
            computeProcessTargetItem(filePrev, textNext);
        }

        return true;
    }

    private static boolean checkThresholdOrConditionAlt(File file) {
        if (file != null && file.isDirectory()) {
            return new File(file, "toolchains/llvm/prebuilt/" + hostPrebuiltTag()).isDirectory()
                    || new File(file, "sysroot").isDirectory();
        } else {
            return false;
        }
    }

    /**
     * Builds the on-disk library name from a target id. It must match {@code JNICLoader}'s
     * runtime lookup ({@code "libaide_" + arch + "-" + platform + ext}), otherwise the loader
     * finds the encrypted index but rejects the packaged library by name and fails to load it.
     */
    private static String emitUnsignedNegate(String text) {
        String platform;
        String arch;
        if (text.startsWith("WINDOWS_")) {
            platform = "windows";
            arch = text.substring("WINDOWS_".length());
        } else if (text.startsWith("MACOS_")) {
            platform = "macos";
            arch = text.substring("MACOS_".length());
        } else if (text.startsWith("ANDROID_")) {
            platform = "android";
            arch = text.substring("ANDROID_".length());
        } else if (text.startsWith("LINUX_")) {
            platform = "linux-gnu";
            arch = text.substring("LINUX_".length());
        } else {
            platform = "linux-gnu";
            arch = text;
        }

        arch = arch.replace("ARM64", "aarch64").replace("AARCH64", "aarch64").replace("ARM32", "arm").toLowerCase();
        String ext = "windows".equals(platform) ? ".dll" : "macos".equals(platform) ? ".dylib" : ".so";
        return "libaide_" + arch + "-" + platform + ext;
    }

    private static File resolveFile(File file, String text) {
        if (file == null) {
            return null;
        } else {
            File dir = new File(file, text);
            return !dir.isDirectory() && !dir.mkdirs() ? null : dir;
        }
    }

    private static String formatOutputText(String text, String textAlt, boolean flag, String textNext, File file, File fileAlt) {
        StringBuilder sb = new StringBuilder();
        sb.append(text)
                .append('|')
                .append(textAlt)
                .append('|')
                .append(flag ? '1' : '0')
                .append('|')
                .append(textNext != null ? textNext : "")
                .append('|')
                .append(file.getAbsolutePath())
                .append('|')
                .append(file.lastModified())
                .append('|')
                .append(file.length());
        if (fileAlt != null) {
            sb.append('|').append(fileAlt.getAbsolutePath()).append('|').append(fileAlt.lastModified());
        }

        return Integer.toHexString(sb.toString().hashCode());
    }

    private static void noOpHook(File path) {
        // observed to have no side effects on any Java-visible surface
    }

    private static void computeProcessTargetItem(Process process) {
        process.descendants().forEach(p -> {
            try {
                p.destroyForcibly();
            } catch (Throwable ignored) {
            }
        });
        process.destroyForcibly();
    }

    private static String formatThrowable(Throwable error) {
        return "Throwable";
    }

    private static String detectCompilerCacheWrapper() {
        for (String text : new String[]{"sccache", "ccache"}) {
            try {
                Process pb = new ProcessBuilder(text, "--version").redirectErrorStream(true).start();
                if (pb.waitFor(5L, TimeUnit.SECONDS) && pb.exitValue() == 0) {
                    AideLogger.info("Compile cache wrapper detected: {}", text);
                    return text;
                }

                pb.destroyForcibly();
            } catch (Exception ex) {
            }
        }

        return null;
    }

    private static void computeProcessTargetItem(File path, String text) {
        try {
            ProcessBuilder pb = new ProcessBuilder("readelf", "-V", path.getAbsolutePath());
            pb.redirectErrorStream(true);
            Process process = pb.start();
            StringBuilder out = new StringBuilder();
            BufferedReader inStream = new BufferedReader(new InputStreamReader(process.getInputStream()));

            String textAlt;
            try {
                while ((textAlt = inStream.readLine()) != null) {
                    if (textAlt.contains("GLIBC_")) {
                        out.append(textAlt.trim()).append("\n");
                    }
                }
            } catch (Throwable ex) {
                try {
                    inStream.close();
                } catch (Throwable exAlt) {
                    ex.addSuppressed(exAlt);
                }

                throw ex;
            }

            inStream.close();
            process.waitFor(5L, TimeUnit.SECONDS);
            if (!out.isEmpty() && AideLogger.debugEnabled) {
                AideLogger.info("[{}] GLIBC dependencies:\n{}", text, out);
            }

            String textNext = out.toString();

            for (int idx = 2; idx <= 4; idx++) {
                for (int idxAlt = 30; idxAlt <= 50; idxAlt++) {
                    if (textNext.contains("GLIBC_" + idx + "." + idxAlt)) {
                        AideLogger.error("[{}] WARNING: links against GLIBC_{}.{}, may break on older systems", text, idx, idxAlt);
                    }
                }
            }
        } catch (Exception exNext) {
            AideLogger.debug("[{}] Could not verify glibc compatibility: {}", text, exNext.getMessage());
        }
    }

    private static String formatOutputText(File file, String text) {
        if ("aide_runtime.c".equals(file.getName())) {
            return "-O3";
        } else if (checkThresholdOrCondition(file)) {
            return "-O1";
        } else {
            return computeMatchesTargetPattern(file) && ("-O2".equals(text) || "-O3".equals(text)) ? "-O1" : text;
        }
    }

    private static String formatWindows() {
        return "windows-x86_64";
    }

    private static boolean checkThresholdOrCondition(String text, String textAlt) {
        return computeMatchesTargetPattern(text) == computeMatchesTargetPattern(textAlt);
    }

    private static boolean computeMatchesTargetPattern(File file, String text, List<File> list, File fileAlt, NativeToolchain.ToolchainTarget toolchainTarget, boolean flag, int count, File fileNext) {
        String configTarget = toolchainTarget.configTarget();
        String zigTarget = toolchainTarget.zigTarget();
        boolean isWin = zigTarget.contains("windows");
        boolean isMac = zigTarget.contains("macos");
        List<String> cmd = new ArrayList<>();
        cmd.add(file.getAbsolutePath());
        cmd.add("cc");
        cmd.add("-target");
        cmd.add(zigTarget);
        computeProcessTargetItem(cmd, toolchainTarget.sysroot());
        cmd.add("-shared");
        if (!isWin) {
            cmd.add("-fPIC");
        }

        cmd.add("-o");
        cmd.add(fileAlt.getAbsolutePath());
        File rsp = null;
        if (checkThresholdOrCondition(list)) {
            rsp = new File(fileAlt.getParentFile(), "aide_link_" + configTarget.replaceAll("[^A-Za-z0-9_.-]", "_") + ".rsp");

            try {
                appendFormattedSection(rsp, list);
                cmd.add("@" + rsp.getAbsolutePath());
            } catch (IOException e) {
                AideLogger.error("[{}] Failed to write link response file: {}", configTarget, e.getMessage());
                return false;
            }
        } else {
            for (File obj : list) {
                cmd.add(obj.getAbsolutePath());
            }
        }

        if (flag) {
            cmd.add("-flto=thin");
        }

        if (zigTarget.contains("linux")) {
            cmd.add("-Wl,--strip-all");
            cmd.add("-Wl,--gc-sections");
            cmd.add("-Wl,-z,relro");
            cmd.add("-Wl,-z,now");
            cmd.add("-Wl,-z,noexecstack");
            cmd.add("-Wl,--hash-style=gnu");
            cmd.add("-Wl,--build-id=none");
            if (!zigTarget.contains("musl") && !configTarget.startsWith("ANDROID")) {
                cmd.add("-lc");
            }
        } else if (isWin) {
            cmd.add("-Wl,--strip-all");
            cmd.add("-Wl,--gc-sections");
        } else if (isMac) {
            cmd.add("-Wl,-x");
            cmd.add("-Wl,-dead_strip");
            cmd.add("-Wl,-no_deduplicate");
        }

        long t0 = System.currentTimeMillis();

        try {
            File res = prepareZigCache(cmd, fileAlt.getParentFile(), 90, configTarget, "link", fileAlt, fileNext);
            if (res == null) {
                return false;
            } else {
                AideLogger.debug("[{}] link in {}ms", configTarget, System.currentTimeMillis() - t0);
                return true;
            }
        } finally {
            if (rsp != null) {
                try {
                    Files.deleteIfExists(rsp.toPath());
                } catch (IOException ignored) {
                }
            }
        }
    }

    private static int computeMixedHashInt(File file) {
        if (!computeMatchesTargetPattern(file)) {
            return 15;
        } else {
            long mb = Math.max(1L, (file.length() + 1048575L) / 1048576L);
            return (int) Math.max(15L, Math.min(150L, 20L + mb * 6L));
        }
    }

    @NotNull
    private static Thread errorThread(String text, Process process, StringBuilder sb) {
        Thread inStream = new Thread(() -> {
            String textAlt;
            try (BufferedReader inStreamAlt = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
                while ((textAlt = inStreamAlt.readLine()) != null) {
                    sb.append(textAlt).append("\n");
                    if (textAlt.contains("error") || textAlt.contains("warning")) {
                        AideLogger.info("[{}] {}", text, textAlt);
                    }
                }
            } catch (Exception ex) {
            }
        }, "zig-out-" + text);
        inStream.setDaemon(true);
        return inStream;
    }

    static String formatOutputText(java.lang.String text) {
        return "--sysroot=" + text;
    }

    static String prependColonSpace(java.lang.String text) {
        return ": " + text;
    }

    static String formatOutputTextAlt(java.lang.String text, java.lang.String textAlt) {
        return "abc" + text;
    }

    static String buildToolchainPath(java.lang.String text) {
        return "toolchains/llvm/prebuilt/" + text;
    }

    static String prependDot(java.lang.String text) {
        return "." + text;
    }

    static String formatOutputTextSecondary(java.lang.String text) {
        return "x86_64-linux-gnu" + text;
    }

    static String buildToolchainPathAlt(String text) {
        return "toolchains/llvm/prebuilt/" + text + "/sysroot";
    }

    static String formatOutputText(java.lang.String text, java.lang.String textAlt) {
        return "libaide_abc" + text;
    }

    static String formatOutputTextAlt(String text) {
        return "aide_link_" + text + ".rsp";
    }

    static String prependAtSign(java.lang.String text) {
        return "@" + text;
    }

    static String formatOutputTextExtended(java.lang.String text) {
        return text + ".stamp";
    }

    static String formatOutputTextHelper(java.lang.String text) {
        return "compile " + text;
    }

    static String appendStampSuffix(java.lang.String text) {
        return text + ".stamp";
    }

    static String formatOutputTextStrict(java.lang.String text) {
        return text + "/zig/zig.exe";
    }

    static String appendZigExecutablePath(java.lang.String text) {
        return text + "/zig/zig.exe";
    }

    /* 原版体（aide.ILi.IOI.w20895q）：invokedynamic BS[10] -> lambda$destroyProcessTree$2(ProcessHandle)V，
       该方法体带异常表 [0,7) -> 10 catch java/lang/Throwable，等价于 try { p.destroyForcibly(); } catch (Throwable t) {}。 */
    static java.util.function.Consumer createProcessDestroyConsumer() {
        return (java.util.function.Consumer<java.lang.ProcessHandle>) p -> {
            try {
                p.destroyForcibly();
            } catch (java.lang.Throwable t) {
            }
        };
    }

    /* Recovered signature: body stripped from the protected build. */
    static java.util.function.Function createFileNameExtractor() {
        return (java.util.function.Function<java.io.File, java.lang.String>) java.io.File::getName;
    }

    /* Recovered signature: body stripped from the protected build. */
    static java.io.FileFilter createDirectoryFileFilterAlt() {
        return java.io.File::isDirectory;
    }

    /* Recovered signature: body stripped from the protected build. */
    static java.io.FileFilter createDirectoryFileFilter() {
        return java.io.File::isDirectory;
    }

    /* Recovered signature: body stripped from the protected build. */
    static java.util.function.Function createFileNameExtractorAlt() {
        return (java.util.function.Function<java.io.File, java.lang.String>) java.io.File::getName;
    }

    private void rejectUtilityInstantiation() {
        throw new AssertionError("Utility class should not be instantiated");
    }

    private record ToolchainTarget(String configTarget, String zigTarget, File sysroot) {


        /* Native helper from the protected build; body lives in the native image. */
        /* Native helper from the protected build; body lives in the native image. */
        /* Native helper from the protected build; body lives in the native image. */
        /* Recovered signature: body stripped from the protected build. */
        static int computeRecordHash(NativeToolchain.ToolchainTarget toolchainTarget) {
            return toolchainTarget.hashCode();
        }

        /* Recovered signature: body stripped from the protected build. */
        static java.lang.String formatRecordString(NativeToolchain.ToolchainTarget toolchainTarget) {
            return toolchainTarget.toString();
        }

        /* Recovered signature: body stripped from the protected build. */
        static boolean checkRecordEquals(NativeToolchain.ToolchainTarget toolchainTarget, java.lang.Object obj) {
            return toolchainTarget.equals(obj);
        }
    }
}
