package dev.aide.util;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;

public final class AideLogger {
    private static final DateTimeFormatter TIME_FORMATTER = DateTimeFormatter.ofPattern("HH:mm:ss");
    private static final char[] SPINNER_CHARS = new char[]{'|', '/', '-', '\\'};
    private static final int CONSOLE_WIDTH = 120;
    private static final int MAX_TASK_LENGTH = 50;
    private static final int PROGRESS_BAR_WIDTH = 20;
    private static final int SPINNER_INTERVAL_MS = 100;
    private static final String ANSI_RESET = "\u001b[0m";
    private static final String ANSI_GRAY = "\u001b[38;5;240m";
    private static final String ANSI_BLUE = "\u001b[38;5;147m";
    private static final String ANSI_YELLOW = "\u001b[33m";
    private static final String ANSI_RED = "\u001b[31m";
    private static final String ANSI_ACCENT = "\u001b[38;5;147m";
    private static final String ANSI_SHINE = "\u001b[97m";
    private static final Object LOCK = new Object();
    public static volatile boolean debugEnabled = false;
    private static volatile int spinnerIndex = 0;
    private static volatile String currentTask = "Initializing...";
    private static volatile boolean spinnerMode = false;
    private static volatile boolean paused = false;
    private static volatile long spinnerStartTime = 0L;
    private static volatile int progressCurrent = 0;
    private static volatile int progressTotal = 0;
    private static volatile String progressItemName = "";
    private static Thread spinnerThread = null;

    private AideLogger() {
        throw new AssertionError("Utility class should not be instantiated");
    }

    public static void setDebugEnabled(boolean flag) {
        debugEnabled = flag;
    }

    public static void startSpinner() {
        synchronized (LOCK) {
            stopSpinnerInternal();
            spinnerMode = true;
            paused = false;
            spinnerStartTime = System.currentTimeMillis();
            currentTask = "Ready";
            spinnerThread = new Thread(AideLogger::spinnerLoop, "Aide-Spinner");
            spinnerThread.setDaemon(true);
            spinnerThread.start();
        }
    }

    private static void spinnerLoop() {
        while (spinnerMode && !Thread.currentThread().isInterrupted()) {
            synchronized (LOCK) {
                if (!paused && spinnerMode) {
                    updateSpinnerLine();
                }
            }

            try {
                Thread.sleep(100L);
            } catch (InterruptedException interruptEx) {
                Thread.currentThread().interrupt();
                break;
            }
        }
    }

    public static void stopSpinnerInternal() {
        spinnerMode = false;
        spinnerStartTime = 0L;
        if (spinnerThread != null) {
            spinnerThread.interrupt();

            try {
                spinnerThread.join(200L);
            } catch (InterruptedException interruptEx) {
                Thread.currentThread().interrupt();
            }

            spinnerThread = null;
        }
    }

    public static void stopSpinner() {
        synchronized (LOCK) {
            stopSpinnerInternal();
            System.out.print("\r" + " ".repeat(120) + "\r");
            System.out.flush();
        }
    }

    public static void setCurrentTask(String text) {
        synchronized (LOCK) {
            currentTask = text != null ? text : "";
            if (spinnerMode && !paused) {
                updateSpinnerLine();
            }
        }
    }

    public static void setProgressTotal(int count) {
        synchronized (LOCK) {
            progressTotal = count;
            progressCurrent = 0;
            progressItemName = "";
        }
    }

    public static void setProgressItem(int count, String text) {
        synchronized (LOCK) {
            progressCurrent = count;
            progressItemName = text != null ? text : "";
            if (spinnerMode && !paused) {
                updateSpinnerLine();
            }
        }
    }

    public static void advanceProgress(String text) {
        synchronized (LOCK) {
            progressCurrent++;
            progressItemName = text != null ? text : "";
            if (spinnerMode && !paused) {
                updateSpinnerLine();
            }
        }
    }

    public static void resetProgress() {
        synchronized (LOCK) {
            progressTotal = 0;
            progressCurrent = 0;
            progressItemName = "";
        }
    }

    private static void updateSpinnerLine() {
        char len = SPINNER_CHARS[spinnerIndex % SPINNER_CHARS.length];
        spinnerIndex++;
        long seed = 0L;
        if (spinnerStartTime > 0L) {
            seed = (System.currentTimeMillis() - spinnerStartTime) / 1000L;
        }

        StringBuilder sb = new StringBuilder("\r");
        sb.append("\u001b[38;5;147m").append('[').append(len).append(']').append("\u001b[0m");
        sb.append("\u001b[38;5;240m").append(String.format(" [%ds] ", seed)).append("\u001b[0m");
        if (progressTotal > 0) {
            int count = (int) (progressCurrent * 100L / progressTotal);
            int countAlt = progressCurrent * 20 / progressTotal;
            int countNext = spinnerIndex / 2 % 20;
            sb.append("\u001b[38;5;147m").append('[');

            for (int idx = 0; idx < 20; idx++) {
                boolean flag = idx < countAlt;
                boolean flagAlt = Math.abs(idx - countNext) <= 1 && (flag || progressCurrent < progressTotal);
                sb.append(flagAlt ? "\u001b[97m" : "\u001b[38;5;147m");
                sb.append((char) (flag ? '█' : '-'));
            }

            sb.append("\u001b[38;5;147m").append(']').append("\u001b[0m");
            sb.append(String.format(" %3d%% ", count));
            sb.append("\u001b[38;5;240m").append('(').append(progressCurrent).append('/').append(progressTotal).append(')').append("\u001b[0m");
            String text = progressItemName;
            if (!text.isEmpty()) {
                if (text.length() > 50) {
                    text = text.substring(0, 47) + "...";
                }

                sb.append(' ').append(text);
            }
        } else {
            String textAlt = currentTask;
            if (textAlt.length() > 50) {
                textAlt = textAlt.substring(0, 47) + "...";
            }

            sb.append(textAlt);
        }

        int textNext = stripAnsi(sb.toString()).length();
        int countCur = 120 - textNext;
        if (countCur > 0) {
            sb.append(" ".repeat(countCur));
        }

        System.out.print(sb);
        System.out.flush();
    }

    private static String stripAnsi(String text) {
        return text.replaceAll("\u001b\\[[;\\d]*m", "");
    }

    private static void pauseSpinner() {
        if (spinnerMode && !paused) {
            paused = true;
            System.out.print("\r" + " ".repeat(120) + "\r");
            System.out.flush();
        }
    }

    private static void resumeSpinner() {
        if (spinnerMode && paused) {
            paused = false;
        }
    }

    private static void log(String text, String textAlt, String textNext) {
        String textCur = LocalDateTime.now().format(TIME_FORMATTER);
        String entryName = Thread.currentThread().getName();
        System.out
                .println("\u001b[38;5;240m[" + textCur + "] [\u001b[0m" + entryName + "\u001b[38;5;240m] [\u001b[0m" + textAlt + text + "\u001b[38;5;240m] \u001b[0m" + textNext);
    }

    private static void log(String text, String textAlt, String textNext, Throwable ex) {
        log(text, textAlt, textNext);
        if (ex != null) {
            printThrowableRecursive(text, textAlt, ex, "");
        }
    }

    private static void printThrowableRecursive(String text, String textAlt, Throwable ex, String textNext) {
        System.out
                .println(
                        "\u001b[38;5;240m["
                                + LocalDateTime.now().format(TIME_FORMATTER)
                                + "] ["
                                + Thread.currentThread().getName()
                                + "\u001b[38;5;240m] ["
                                + textAlt
                                + text
                                + "\u001b[38;5;240m] \u001b[31m"
                                + textNext
                                + ex
                                + "\u001b[0m"
                );

        for (StackTraceElement stackTraceElement : ex.getStackTrace()) {
            System.out
                    .println(
                            "\u001b[38;5;240m["
                                    + LocalDateTime.now().format(TIME_FORMATTER)
                                    + "] ["
                                    + Thread.currentThread().getName()
                                    + "\u001b[38;5;240m] ["
                                    + textAlt
                                    + text
                                    + "\u001b[38;5;240m] \u001b[31m"
                                    + textNext
                                    + "    at "
                                    + stackTraceElement
                                    + "\u001b[0m"
                    );
        }

        for (Throwable exAlt : ex.getSuppressed()) {
            System.out
                    .println(
                            "\u001b[38;5;240m["
                                    + LocalDateTime.now().format(TIME_FORMATTER)
                                    + "] ["
                                    + Thread.currentThread().getName()
                                    + "\u001b[38;5;240m] ["
                                    + textAlt
                                    + text
                                    + "\u001b[38;5;240m] \u001b[31m"
                                    + textNext
                                    + "Suppressed: "
                                    + exAlt
                                    + "\u001b[0m"
                    );
            printThrowableRecursive(text, textAlt, exAlt, textNext + "    ");
        }

        Throwable exNext = ex.getCause();
        if (exNext != null && exNext != ex) {
            System.out
                    .println(
                            "\u001b[38;5;240m["
                                    + LocalDateTime.now().format(TIME_FORMATTER)
                                    + "] ["
                                    + Thread.currentThread().getName()
                                    + "\u001b[38;5;240m] ["
                                    + textAlt
                                    + text
                                    + "\u001b[38;5;240m] \u001b[31m"
                                    + textNext
                                    + "Caused by: "
                                    + exNext
                                    + "\u001b[0m"
                    );
            printThrowableRecursive(text, textAlt, exNext, textNext + "    ");
        }
    }

    public static void info(String text) {
        synchronized (LOCK) {
            pauseSpinner();
            log("INFO", "\u001b[38;5;147m", text);
            resumeSpinner();
        }
    }

    public static void info(String text, Object... args) {
        synchronized (LOCK) {
            pauseSpinner();
            Throwable ex = extractLastThrowable(args);
            if (ex != null) {
                args = withoutLastArg(args);
                log("INFO", "\u001b[38;5;147m", format(text, args), ex);
            } else {
                log("INFO", "\u001b[38;5;147m", format(text, args));
            }

            resumeSpinner();
        }
    }

    public static void warn(String text) {
        synchronized (LOCK) {
            pauseSpinner();
            log("WARN", "\u001b[33m", text);
            resumeSpinner();
        }
    }

    public static void warn(String text, Object... args) {
        synchronized (LOCK) {
            pauseSpinner();
            Throwable ex = extractLastThrowable(args);
            if (ex != null) {
                args = withoutLastArg(args);
                log("WARN", "\u001b[33m", format(text, args), ex);
            } else {
                log("WARN", "\u001b[33m", format(text, args));
            }

            resumeSpinner();
        }
    }

    public static void error(String text) {
        synchronized (LOCK) {
            pauseSpinner();
            log("ERROR", "\u001b[31m", text);
            resumeSpinner();
        }
    }

    public static void error(String text, Object... args) {
        synchronized (LOCK) {
            pauseSpinner();
            Throwable ex = extractLastThrowable(args);
            if (ex != null) {
                args = withoutLastArg(args);
                log("ERROR", "\u001b[31m", format(text, args), ex);
            } else {
                log("ERROR", "\u001b[31m", format(text, args));
            }

            resumeSpinner();
        }
    }

    public static void error(String text, Throwable ex) {
        synchronized (LOCK) {
            pauseSpinner();
            log("ERROR", "\u001b[31m", text, ex);
            resumeSpinner();
        }
    }

    public static void debug(String text) {
        if (debugEnabled) {
            synchronized (LOCK) {
                pauseSpinner();
                log("DEBUG", "\u001b[38;5;240m", text);
                resumeSpinner();
            }
        }
    }

    public static void debug(String text, Object... args) {
        if (debugEnabled) {
            synchronized (LOCK) {
                pauseSpinner();
                Throwable ex = extractLastThrowable(args);
                if (ex != null) {
                    args = withoutLastArg(args);
                    log("DEBUG", "\u001b[38;5;240m", format(text, args), ex);
                } else {
                    log("DEBUG", "\u001b[38;5;240m", format(text, args));
                }

                resumeSpinner();
            }
        }
    }

    public static void phase(String text) {
        synchronized (LOCK) {
            stopSpinnerInternal();
            System.out.println("\n>>> " + text);
            startSpinner();
        }
    }

    public static void success(String text) {
        synchronized (LOCK) {
            stopSpinner();
            log("INFO", "\u001b[38;5;147m", text);
        }
    }

    private static Throwable extractLastThrowable(Object... args) {
        if (args != null && args.length != 0) {
            Object len = args[args.length - 1];
            return len instanceof Throwable ? (Throwable) len : null;
        } else {
            return null;
        }
    }

    private static Object[] withoutLastArg(Object... args) {
        return args != null && args.length != 0 ? Arrays.copyOf(args, args.length - 1) : new Object[0];
    }

    public static String getThrowableDetail(Throwable ex) {
        if (ex == null) {
            return "null";
        }

        StringBuilder sb = new StringBuilder();
        sb.append(ex.getClass().getSimpleName());
        if (ex.getMessage() != null && !ex.getMessage().isEmpty()) {
            sb.append("[").append(ex.getMessage()).append("]");
        }

        Throwable exAlt = ex.getCause();
        if (exAlt != null && exAlt != ex) {
            sb.append(" <= ").append(exAlt.getClass().getSimpleName());
            if (exAlt.getMessage() != null && !exAlt.getMessage().isEmpty()) {
                sb.append("[").append(exAlt.getMessage()).append("]");
            }
        }

        return sb.toString();
    }

    private static String format(String text, Object... args) {
        if (args != null && args.length != 0) {
            StringBuilder sb = new StringBuilder(text.length() + args.length * 10);
            int count = 0;
            int countAlt = 0;

            while (countAlt < text.length()) {
                int countNext = text.indexOf("{}", countAlt);
                if (countNext == -1 || count >= args.length) {
                    sb.append(text, countAlt, text.length());
                    break;
                }

                sb.append(text, countAlt, countNext);
                sb.append(args[count] != null ? args[count].toString() : "null");
                count++;
                countAlt = countNext + 2;
            }

            return sb.toString();
        } else {
            return text;
        }
    }

    public DateTimeFormatter getTIME_FORMATTER() {
        return TIME_FORMATTER;
    }

    public char[] getSPINNER_CHARS() {
        return SPINNER_CHARS;
    }

    public int getCONSOLE_WIDTH() {
        return 120;
    }

    public int getMAX_TASK_LENGTH() {
        return 50;
    }

    public int getPROGRESS_BAR_WIDTH() {
        return 20;
    }

    public int getSPINNER_INTERVAL_MS() {
        return 100;
    }

    public String getANSI_RESET() {
        return "\u001b[0m";
    }

    public String getANSI_GRAY() {
        return "\u001b[38;5;240m";
    }

    public String getANSI_BLUE() {
        return "\u001b[38;5;147m";
    }

    public String getANSI_YELLOW() {
        return "\u001b[33m";
    }

    public String getANSI_RED() {
        return "\u001b[31m";
    }

    public String getANSI_ACCENT() {
        return "\u001b[38;5;147m";
    }

    public String getANSI_SHINE() {
        return "\u001b[97m";
    }

    public Thread getSpinnerThread() {
        return spinnerThread;
    }

    public void setSpinnerThread(Thread thread) {
        spinnerThread = thread;
    }

    public Object getLOCK() {
        return LOCK;
    }
}
