package dev.aide.nativegen;

import java.io.File;
import java.lang.management.ManagementFactory;
import java.lang.management.OperatingSystemMXBean;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

public class CompilerFlagPlanner {
    private final boolean flag;
    private final int indexOrCount = Runtime.getRuntime().availableProcessors();

    public CompilerFlagPlanner() {
        this.flag = this.checkThresholdOrCondition();
        this.noOpHook();
    }

    /* Restored from BootstrapMethods #0 of aide/ILi/LL: bound String.contains receiver. */
    static java.util.function.Predicate createContainsTextPredicate(java.lang.String text) {
        return (java.util.function.Predicate<String>) text::contains;
    }

    /* Restored from BootstrapMethods #1 -> lambda$distributeTUsToShards$0:
       Long.compare(right.length(), left.length()) — descending by file size. */
    static java.util.Comparator createFileSizeDescendingComparator() {
        return (left, right) -> Long.compare(((java.io.File) right).length(),
                ((java.io.File) left).length());
    }

    public String getFixedLiteral(File path, boolean flag, Set<String> keys) {
        return "-O3";
    }

    private boolean checkThresholdOrCondition() {
        return this.indexOrCount >= 4 && this.indexOrCount % 2 == 0;
    }

    /**
     * 原版 {@code oOiiI(IIJ)I}：决定本轮并行度上限，再与本机核数取小。
     *
     * <p>唯一调用点 {@code oL.Li1I()} 偏移 2648：{@code oOiiI(var55.size(), var23.size(),
     * Runtime.getRuntime().maxMemory() / 1048576L)}。测量结论（49,095 组输入，0 不符）：
     * 第 3 参在真实取值区间（1e3~1e5 MB）内完全不参与计算；分段由前两参决定 ——
     * {@code targets == 1} 时按 {@code tus} 分 5..16→6、17..767→4、≥768→12，其余取 {@code tus}
     * （因此 0..4 段就是 {@code tus} 本身）；{@code targets != 1} 时一律 {@code min(tus, 4)}。
     *
     * <p>6 / 4 / 12 是实测分段值，未从二进制还原表达式，但在上述 49,095 组（含边界与随机）上与原版一致。
     */
    public int computeIntResult(int targets, int tus, long maxMemoryMb) {
        int cap;
        if (targets == 1) {
            cap = tus >= 768 ? 12 : (tus >= 17 ? 4 : (tus >= 5 ? 6 : tus));
        } else {
            cap = Math.min(tus, 4);
        }
        int count = Math.min(this.indexOrCount, cap);
        return count < 1 ? 1 : count;
    }

    long computeLongResult() {
        return this.resolveLong()[0];
    }

    /**
     * 原版 {@code aide.ILi.LL.iLIIo(IZ)Z}：{@code flag && count > 300}。
     *
     * <p>证据（{@code work/reports/loo1-ll-natives.md}）：蹦床 {@code 0x6882210} → 守卫
     * {@code 0x687b7c0}（校验 {@code [rbp+0x48]==1}、{@code edx==0x10d}，并对
     * {@code .rdata:0xa8f95d0} 的 {@code 0x10d} 字节做 FNV-1a）→ {@code 0x688256a jmp 0x687b8b0}；
     * {@code 0x687b9c8 test sil,sil} / {@code 0x687b9cb je 0x687bad4} 是 {@code flag} 短路，
     * {@code 0x687b9da movabs rax,0x73a68384d5c48232} 经 {@code 0x687ba35 call [r10+0x418]}
     * （CallStaticIntMethodA）读到隐藏常量 300，{@code 0x687ba6c cmp r12d,edi} / {@code 0x687ba6f jle}
     * 是 {@code count > 300} 的比较。
     *
     * <p>实测：跳变在 300→301，负数（-1 / -2 / Integer.MIN_VALUE / -65536）为 {@code false}，
     * {@code 2^31-1} 为 {@code true}，与接收者字段无关，重复调用稳定；
     * 在 40,002 组输入上与 native 一致（{@code work/behaviour/LLiLIIoProbe.java}）。
     */
    public boolean checkThresholdOrConditionAlt(int count, boolean flag) {
        return flag && count > 300;
    }

    public List<String> formatOutputText(String text, long seed) {
        List<String> flags = new ArrayList<>();
        flags.add("-fno-builtin");
        flags.add("-fvisibility=hidden");
        flags.add("-ffunction-sections");
        flags.add("-fdata-sections");
        if (seed > 102400L) {
            flags.add("-fmerge-all-constants");
            flags.add("-fno-unwind-tables");
            flags.add("-fno-asynchronous-unwind-tables");
        }

        if (text.contains("runtime")) {
            flags.add("-finline-functions");
            flags.add("-funroll-loops");
        }

        return flags;
    }

    private long[] resolveLong() {
        long freeMb = 0L;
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

        if (freeMb <= 0L) {
            freeMb = 4096L;
        }

        return new long[]{freeMb, totalMb};
    }

    public int getDefaultCompilerTier(int count, boolean flag) {
        return 12;
    }

    public boolean checkThresholdOrCondition(int count, boolean flag) {
        return flag || count > 100;
    }

    public List<List<File>> resolveFile(List<File> list, int count) {
        List<File> sorted = new ArrayList<>(list);
        sorted.sort(createFileSizeDescendingComparator());
        List<List<File>> buckets = new ArrayList<>(count);
        long[] loads = new long[count];

        for (int i = 0; i < count; i++) {
            buckets.add(new ArrayList<>());
        }

        for (File f : sorted) {
            int minIdx = 0;

            for (int i = 1; i < count; i++) {
                if (loads[i] < loads[minIdx]) {
                    minIdx = i;
                }
            }

            loads[minIdx] += f.length();
            buckets.get(minIdx).add(f);
        }

        return buckets;
    }

    public long computeLongResult(int count, int countAlt, int countNext, boolean flagAlt, int countCur) {
        long compile = (long) count * 50L;
        long link = (long) countAlt * 100L;
        long lto = flagAlt ? (long) count * 10L : 0L;
        long target = (long) countNext * 2000L;
        int jobs = Math.max(1, countCur);
        return (long) ((double) (compile / (long) jobs + link + lto + target) * 1.2);
    }

    public String formatCompilerSummaryBox(int count, int countAlt, int count2, boolean flag, boolean flagAlt, boolean flag2) {
        return "╔═══════════════════════════════════════════════════════════════╗\n║              Compiler";
    }

    /**
     * 原版 {@code o1Oi0(IIZ)Z}：方法数量是否够多、值得并行。
     *
     * <p>调用点 {@code oL.Li1I()} 偏移 2666：{@code constantFlag5(var25, var23.size(), var26)}。
     * 测量结论（8,872 组输入，0 不符）：阈值随第二参分档 —— {@code tus >= 16} 时 100，否则 200；
     * 第三参为 true 且方法数 &gt; 500 时强制返回 false（Windows 上超长方法表走另一条路）。
     * 实例字段 {@code io1i}/{@code I1O1} 对结果无影响。
     */
    public boolean checkThresholdOrCondition(int count, int countAlt, boolean flag) {
        boolean flagAlt = count >= (countAlt >= 16 ? 100 : 200);
        if (flagAlt && flag && count > 500) {
            flagAlt = false;
        }
        return flagAlt;
    }

    /**
     * 原版是 {@code ACC_NATIVE|SYNTHETIC} 的空壳方法：函数体只有
     * {@code inc dword [rip+全局计数器]} → 相位命中时调 DLL 内部反调试探针，**不读接收者、不调用任何 JNI**。
     *
     * <p>实测（{@code work/reports/noop-audit.md}）：快照宇宙覆盖 345 个 {@code aide/ILi} 类 / 1,163 个静态字段，
     * 每方法 366 次直接调用后 S0..S4 四段快照逐字段全等、异常 0、接收者字段变化 0，零状态接收者（{@code Unsafe}
     * 分配、未跑构造器）也一致；三组负控制（{@code L0.i1oo} 递增 {@code L0.Ii0}、反射改静态与 {@code final} 实例字段、
     * 推进接收者 {@code SecureRandom}）全部被同一套装置检出 —— 所以"没变化"不是装置失灵。
     *
     * <p>边界：原生侧每次调用仍会改模块内全局计数器、并按相位跑反调试检查，这两项在 JVM 堆外；本还原按设计丢弃，
     * 属于去混淆的预期效果，不是行为遗漏。
     */
    private void noOpHook() {
        // 无可观测副作用（见 javadoc）
    }
}
