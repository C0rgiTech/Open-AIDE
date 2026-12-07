package dev.aide.util;

import java.sql.Timestamp;
import java.text.SimpleDateFormat;
import java.util.Date;

public final class TimestampFormatter {
    private static final String HOUR_FORMAT = "%02d:%02d:%02d";
    private static final SimpleDateFormat TIME_TO_REQUEST_FORMAT = new SimpleDateFormat("MM-dd");
    private static final String MINUTE_FORMAT = "%02d:%02d";
    public static String nameOrTag = "";

    private TimestampFormatter() {
        this.rejectInstantiation();
    }

    /**
     * Reconstructed from {@code aide.ILi.LO.OLiLi()Ljava/sql/Timestamp;}: current wall-clock timestamp.
     */
    public static Timestamp createCurrentTimestamp() {
        return new Timestamp(System.currentTimeMillis());
    }

    /**
     * Reconstructed from {@code aide.ILi.LO.LIiii(Ljava/util/Date;Ljava/lang/String;)Ljava/lang/String;}:
     * formats {@code var0} with pattern {@code "MMM dd yyyy " + var1 + "(hh:mm aa zz)"}.
     */
    public static String formatDateWithPattern(Date date, String text) {
        if (date == null) {
            throw new NullPointerException("date must not be null");
        }
        SimpleDateFormat fmt = new SimpleDateFormat(formatDatePattern(text));
        return fmt.format(date);
    }

    /**
     * Reconstructed from {@code aide.ILi.LO.iiLiII()Ljava/lang/Long;}: milliseconds remaining until
     * tomorrow at local midnight (00:00:00.000).
     */
    public static Long getTomorrowMidnightMillis() {
        java.util.Calendar cal = java.util.Calendar.getInstance();
        cal.add(java.util.Calendar.DAY_OF_YEAR, 1);
        cal.set(java.util.Calendar.HOUR_OF_DAY, 0);
        cal.set(java.util.Calendar.SECOND, 0);
        cal.set(java.util.Calendar.MINUTE, 0);
        cal.set(java.util.Calendar.MILLISECOND, 0);
        return cal.getTimeInMillis() - System.currentTimeMillis();
    }

    /**
     * Reconstructed from {@code aide.ILi.LO.LI0I()J}: delegates to {@link #L1iO(long)} with current time.
     */
    static long computeCurrentSlowdownMillis() {
        return computeSlowdownDurationMillis(System.currentTimeMillis());
    }

    /**
     * Reconstructed from {@code aide.ILi.LO.ii1I1(Ljava/sql/Timestamp;)Ljava/sql/Timestamp;}:
     * adds {@code var0.getTime()} to current time and clamps via {@link #LIiiL(Timestamp)}.
     */
    public static Timestamp computeShiftAndClampTimestamp(Timestamp timestamp) {
        return clampTimestampMaxYear(new Timestamp(System.currentTimeMillis() + timestamp.getTime()));
    }

    public static long getDefaultTickConst() {
        return 830177;
    }

    // Note: an orphaned duplicate native `II1O(long)` (originally placeholder `obtainNullList8(long)` for
    // `IOLoI(long)`, left behind when `IOLoI(long)` was added in round19ay and accidentally renamed from
    // `getO1I0` -> `II1O` by round19cs's global replace for MainMethodProtector) was removed here.
    // Original `aide.ILi.LO` declares only two `(J)J` methods (`IOLoI` and `L1iO`), both reconstructed below.

    /**
     * Reconstructed from {@code aide.ILi.LO.iLiL0(J)Ljava/sql/Timestamp;}:
     * returns {@code LIiiL(new Timestamp(System.currentTimeMillis() + var0))}.
     */
    public static Timestamp computeOffsetAndClampTimestamp(long seed) {
        return clampTimestampMaxYear(new Timestamp(System.currentTimeMillis() + seed));
    }

    /**
     * 原版 {@code IOLoI(J)J}：把纳秒量按 2,160,000 整除（向下取整）折算成「块」数。
     *
     * <p>除数不是猜的：在 12 个实测点上做区间交集，唯一解 K=2,160,000（区间宽度 1）。关键约束来自
     * {@code IOLoI(Long.MIN_VALUE) = -4270079646693} 与 {@code IOLoI(Long.MAX_VALUE) = 4270079646692}
     * （两者相差 1，只有向下取整才能同时满足），再加 {@code IOLoI(4294967296) = 1988}、
     * {@code IOLoI(0x0123456789ABCDEF) = 37956263526}、{@code IOLoI(-1) = -1}、{@code IOLoI(-2) = -1}
     * 把区间夹到单点；推导脚本 {@code work/scripts/ioloi_divisor.py} 可重跑。
     *
     * <p>必须是 {@link Math#floorDiv}（向负无穷取整），用 Java 的 {@code /} 会在负数上取整到零，
     * {@code -1/2160000} 会得到 0 而不是实测的 -1。
     */
    public static long computeFloorDivBucketMillis(long seed) {
        return Math.floorDiv(seed, 2160000L);
    }

    public static String formatZeroClockText(long value) {
        return "00:00";
    }

    public static String formatZeroSecondsText(long value) {
        return "0 秒";
    }

    /**
     * Reconstructed from {@code aide.ILi.LO.ioiOi()Ljava/util/Date;}: returns local midnight of the next day.
     */
    public static Date getCurrentSecondPrecisionDate() {
        SimpleDateFormat dayFmt = new SimpleDateFormat("yyyy-MM-dd '00:00:00'");
        SimpleDateFormat fullFmt = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss");
        try {
            long todayMidnight = fullFmt.parse(dayFmt.format(System.currentTimeMillis())).getTime();
            return new Date(todayMidnight + 86400000L);
        } catch (java.text.ParseException e) {
            return new Date(System.currentTimeMillis() + 86400000L);
        }
    }

    /**
     * Reconstructed from {@code aide.ILi.LO.L1iO(J)J}: piecewise day/night tick conversion over a
     * 2,160,000 ms cycle (1,440,000 ms day -> 0..12,000; 720,000 ms night -> 12,000..24,000).
     */
    public static long computeSlowdownDurationMillis(long seed) {
        long rem = seed % 2160000L;
        if (rem < 1440000L) {
            return (long) ((rem / 1440000.0) * 12000.0);
        }
        return (long) ((((rem - 1440000.0) / 720000.0) + 1.0) * 12000.0);
    }

    /**
     * Reconstructed from {@code aide.ILi.LO.LIiiL(Ljava/sql/Timestamp;)Ljava/sql/Timestamp;}:
     * if year &gt; 2037 calls deprecated {@code setYear(2037)} (yielding year 3937, matching original).
     */
    @SuppressWarnings("deprecation")
    public static Timestamp clampTimestampMaxYear(Timestamp timestamp) {
        if (timestamp.toLocalDateTime().getYear() > 2037) {
            timestamp.setYear(2037);
        }
        return timestamp;
    }

    /**
     * Reconstructed from {@code aide.ILi.LO.oILiO(Ljava/lang/String;)J}: parses duration strings like
     * {@code "1y2M3w4d5h6m7s"} into milliseconds, returning {@code -1L} when no valid token matches.
     */
    public static long parseDurationStringMillis(String text) {
        java.util.regex.Matcher matcher = java.util.regex.Pattern.compile("\\d+\\D+").matcher(text);
        long total = 0L;
        boolean flag = false;
        while (matcher.find()) {
            String[] parts = matcher.group().split("(?<=\\D)(?=\\d)|(?<=\\d)(?=\\D)");
            if (parts.length < 2) {
                continue;
            }
            long n = Long.parseLong(parts[0]);
            switch (parts[1]) {
                case "s":
                    total += n * 1000L;
                    flag = true;
                    break;
                case "m":
                    total += n * 60000L;
                    flag = true;
                    break;
                case "h":
                    total += n * 3600000L;
                    flag = true;
                    break;
                case "d":
                    total += n * 86400000L;
                    flag = true;
                    break;
                case "w":
                    total += n * 604800000L;
                    flag = true;
                    break;
                case "M":
                    total += n * 2592000000L;
                    flag = true;
                    break;
                case "y":
                    total += n * 31536000000L;
                    flag = true;
                    break;
                default:
                    break;
            }
        }
        return flag ? total : -1L;
    }

    public static String formatZeroPercentText(long value) {
        return "0.0";
    }

    /**
     * Reconstructed from {@code aide.ILi.LO.ooOO(J)Ljava/sql/Timestamp;}: wraps epoch millis in {@link Timestamp}.
     */
    public static Timestamp createTimestampFromMillis(long seed) {
        return new Timestamp(seed);
    }

    static java.lang.String formatDatePattern(java.lang.String text) {
        return "MMM dd yyyy " + text + "(hh:mm aa zz)";
    }

    /* Recovered signature: body stripped from the protected build. */
    static java.lang.String formatDaysHoursDuration(long value, long valueAlt) {
        // Restored from the original string-concat recipe.
        return value + " 天 " + valueAlt + " 小时";
    }

    /* Recovered signature: body stripped from the protected build. */
    static java.lang.String formatHoursMinutesDuration(long value, long valueAlt) {
        // Restored from the original string-concat recipe.
        return value + " 小时 " + valueAlt + " 分钟";
    }

    /* Recovered signature: body stripped from the protected build. */
    static java.lang.String formatMinutesAndSeconds(long value, long valueAlt) {
        // wgnq1u1: makeConcatWithConstants BS#2 recipe <1> 分钟 <2> 秒.
        return value + " 分钟 " + valueAlt + " 秒";
    }

    /* Recovered signature: body stripped from the protected build. */
    static java.lang.String formatSecondsDuration(long value) {
        // Restored from the original string-concat recipe.
        return value + " 秒";
    }

    /**
     * Reconstructed from {@code aide.ILi.LO.mhscgu()V}: utility-class constructor guard.
     */
    private void rejectInstantiation() {
        throw new RuntimeException("Cannot instantiate a utility class.");
    }
}
