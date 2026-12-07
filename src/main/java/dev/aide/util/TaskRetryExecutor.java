package dev.aide.util;

import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Map.Entry;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

public final class TaskRetryExecutor {
    private static final long SLOW_TASK_LOG_INTERVAL_MS = 60000L;

    private TaskRetryExecutor() {
    }

    public static <T> void runTaskWithRetry(Collection<T> collection, int count, String text, Consumer<T> consumer) {
        if (collection != null && !collection.isEmpty()) {
            int intSize = collection.size();
            AideLogger.setProgressTotal(intSize);
            int countAlt = resolveWorkerCount(count);
            if (countAlt > 1 && collection.size() > 1) {
                AtomicInteger counter = new AtomicInteger(0);
                ExecutorService executorService = Executors.newFixedThreadPool(countAlt, createDaemonThreadFactory(text));
                ArrayList items = new ArrayList(collection.size());
                ConcurrentHashMap map = new ConcurrentHashMap();
                AtomicInteger atomicInteger = new AtomicInteger(0);

                try {
                    for (Object obj : collection) {
                        items.add(executorService.submit(() -> {
                            String textAlt = formatOutputText(obj, text);
                            int countNext = atomicInteger.incrementAndGet();
                            Thread thread = Thread.currentThread();
                            map.put(thread.getId(), new TaskRetryExecutor.ThreadSnapshot(textAlt, thread.getName(), System.currentTimeMillis()));
                            AideLogger.setProgressItem(counter.get(), formatThreadProgressLine(text, textAlt, countNext, map.size()));

                            try {
                                ((Consumer<Object>) consumer).accept(obj);
                            } catch (Throwable ex) {
                                AideLogger.warn("[{}] task failed: {}", text, AideLogger.getThrowableDetail(ex));
                                if (AideLogger.debugEnabled) {
                                    AideLogger.debug("Stack", ex);
                                }

                                if (isVmLiftFailure(ex)) {
                                    throw ex;
                                }
                            } finally {
                                map.remove(Thread.currentThread().getId());
                            }

                            AideLogger.setProgressItem(counter.incrementAndGet(), formatThreadProgressLine(text, textAlt, atomicInteger.get(), map.size()));
                        }));
                    }

                    boolean[] len = new boolean[items.size()];
                    int intCount = 0;
                    long longTimestamp = System.currentTimeMillis();

                    while (intCount < items.size()) {
                        for (int idx = 0; idx < items.size(); idx++) {
                            if (!len[idx]) {
                                Future future = (Future) items.get(idx);
                                if (future.isDone()) {
                                    try {
                                        future.get();
                                    } catch (InterruptedException interruptEx) {
                                        Thread.currentThread().interrupt();
                                        return;
                                    } catch (ExecutionException exAlt) {
                                        Throwable exNext = exAlt.getCause();
                                        if (exNext instanceof RuntimeException exCur) {
                                            throw exCur;
                                        }

                                        if (exNext instanceof Error error) {
                                            throw error;
                                        }

                                        throw new RuntimeException(exNext);
                                    }

                                    len[idx] = true;
                                    intCount++;
                                }
                            }
                        }

                        if (intCount >= items.size()) {
                            return;
                        }

                        long seed = System.currentTimeMillis();
                        if (seed - longTimestamp >= 60000L) {
                            reportThreadMissing(text, map, seed);
                            longTimestamp = seed;
                        }

                        try {
                            Thread.sleep(1000L);
                        } catch (InterruptedException interruptExAlt) {
                            Thread.currentThread().interrupt();
                            return;
                        }
                    }
                } finally {
                    AideLogger.resetProgress();
                    executorService.shutdown();

                    try {
                        if (!executorService.awaitTermination(30L, TimeUnit.SECONDS)) {
                            executorService.shutdownNow();
                        }
                    } catch (InterruptedException interruptExNext) {
                        executorService.shutdownNow();
                        Thread.currentThread().interrupt();
                    }
                }
            } else {
                int countCur = 0;

                for (Object objAlt : collection) {
                    String textNext = formatOutputText(objAlt, text);
                    AideLogger.setProgressItem(countCur, textNext);

                    try {
                        ((java.util.function.Consumer) consumer).accept(objAlt);
                    } catch (Throwable exPrev) {
                        AideLogger.warn("[{}] task failed: {}", text, AideLogger.getThrowableDetail(exPrev));
                        if (AideLogger.debugEnabled) {
                            AideLogger.debug("Stack", exPrev);
                        }

                        if (isVmLiftFailure(exPrev)) {
                            throw exPrev;
                        }
                    }

                    AideLogger.setProgressItem(++countCur, textNext);
                }

                AideLogger.resetProgress();
            }
        }
    }

    private static String isConcurrentTask(StackTraceElement[] stackTraceElementArray) {
        if (stackTraceElementArray != null && stackTraceElementArray.length != 0) {
            StringBuilder out = new StringBuilder(256);
            int intCount = 0;

            for (StackTraceElement stackTraceElement : stackTraceElementArray) {
                String text = stackTraceElement.getClassName();
                if (!text.startsWith("java.lang.Thread") && !text.startsWith("java.util.concurrent.") && !text.startsWith("aide.ILi.OO1")) {
                    if (intCount++ > 0) {
                        out.append(" <- ");
                    }

                    out.append(text).append('.').append(stackTraceElement.getMethodName()).append(':').append(stackTraceElement.getLineNumber());
                    if (intCount >= 8) {
                        break;
                    }
                }
            }

            return intCount == 0 ? stackTraceElementArray[0].toString() : out.toString();
        } else {
            return "<empty>";
        }
    }

    private static String formatThreadProgressLine(String text, String textAlt, int count, int countAlt) {
        return text + " " + textAlt + " (started=" + count + ", active=" + countAlt + ")";
    }

    private static Thread findThreadById(long value) {
        for (Thread thread : Thread.getAllStackTraces().keySet()) {
            if (thread.getId() == value) {
                return thread;
            }
        }

        return null;
    }

    private static boolean isVmLiftFailure(Throwable error) {
        String errMessage = error.getMessage();
        return errMessage != null && errMessage.contains("VM lift failed");
    }

    public static int resolveWorkerCount(int count) {
        if (count <= 0) {
            int countAlt = Runtime.getRuntime().availableProcessors();
            return Math.max(1, Math.min(16, countAlt));
        } else {
            return Math.max(1, Math.min(64, count));
        }
    }

    private static ThreadFactory createDaemonThreadFactory(String text) {
        AtomicInteger counter = new AtomicInteger(0);
        return runnable -> {
            Thread thread = new Thread(runnable, text + "-" + counter.incrementAndGet());
            thread.setDaemon(true);
            return thread;
        };
    }

    private static void reportThreadMissing(String text, ConcurrentHashMap<Long, TaskRetryExecutor.ThreadSnapshot> map, long seed) {
        for (Entry entry : map.entrySet()) {
            TaskRetryExecutor.ThreadSnapshot threadSnapshot = (TaskRetryExecutor.ThreadSnapshot) entry.getValue();
            long longBound = Math.max(0L, (seed - threadSnapshot.startedAtMs()) / 1000L);
            if (longBound >= 60L) {
                Thread thread = findThreadById((Long) entry.getKey());
                String textAlt = thread == null ? "thread not found" : isConcurrentTask(thread.getStackTrace());
                AideLogger.info("[{}] still processing {} on {}#{} for {}s at {}", text, threadSnapshot.itemName(), threadSnapshot.threadName(), entry.getKey(), longBound, textAlt);
            }
        }
    }

    private static <T> String formatOutputText(T t, String text) {
        try {
            Method method = t.getClass().getMethod("getName");
            if (method.invoke(t) instanceof String textAlt) {
                int count = textAlt.lastIndexOf(47);
                return count >= 0 ? textAlt.substring(count + 1) : textAlt;
            }
        } catch (Exception ex) {
        }

        return text;
    }

    private record ThreadSnapshot(String itemName, String threadName, long startedAtMs) {

    }

}
