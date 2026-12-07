package dev.aide.pass.constenc;

import dev.aide.util.AideLogger;

/**
 * Encryption profile used by the constant-encryption pass.
 *
 * <p>Ordinals follow the original class ({@code aide.ILi.o1}) exactly: LIGHT = 0,
 * MEDIUM = 1, HEAVY = 2, VMP = 3 (javap of the original {@code <clinit>}). The name
 * constants in the original are produced by the token decryptor, so the source order
 * here is the recovered one.
 *
 * <p>The component values also come from that {@code <clinit>}: every enum constant is
 * built with five arguments {@code (boolean useXtea, int xteaRounds, CallerCheck, boolean
 * cacheEnabled, boolean mbaLayer)}. Two of the numbers are literal in the bytecode, two
 * arrive as decrypted tokens; the decrypted values are recorded in
 * {@code work/reports/constdec-probe.json} and {@code project/reports/constant-fold.md}.
 */
public enum EncryptionLevel {
    LIGHT(false, 0, EncryptionLevel.ConstantRangeMode.NONE, true, false),
    MEDIUM(true, 16, EncryptionLevel.ConstantRangeMode.RANGE_ONLY, true, false),
    HEAVY(true, 64, EncryptionLevel.ConstantRangeMode.FULL, true, false),
    VMP(true, 64, EncryptionLevel.ConstantRangeMode.FULL, true, true);

    private final boolean flagSecondary;
    private final boolean flag;
    private final EncryptionLevel.ConstantRangeMode encryptionLevel;
    private final boolean flagTertiary;
    private final int indexOrCount;

    EncryptionLevel(boolean useXtea, int xteaRounds, EncryptionLevel.ConstantRangeMode callerCheck,
                    boolean cacheEnabled, boolean mbaLayer) {
        this.flagTertiary = useXtea;
        this.indexOrCount = xteaRounds;
        this.encryptionLevel = callerCheck;
        this.flagSecondary = cacheEnabled;
        this.flag = mbaLayer;
    }

    /**
     * Parses a configured level name, falling back to the supplied default.
     * Restored from {@code aide.ILi.o1.I0iO0(String, o1)} (bytecode: null/blank guard,
     * trim+toUpperCase, linear scan over {@code values()} comparing {@code name()},
     * then a warning through {@code AideLogger.warn}).
     */
    public static EncryptionLevel warnUnknownLevel(String text, EncryptionLevel fallback) {
        if (text == null || text.isBlank()) {
            return fallback;
        }
        String textAlt = text.trim().toUpperCase();
        for (EncryptionLevel candidate : values()) {
            if (candidate.name().equals(textAlt)) {
                return candidate;
            }
        }
        AideLogger.warn("Unknown const_encrypt.level '{}', falling back to {}", text, fallback);
        return fallback;
    }

    /**
     * Which caller identity check the pass performs for this profile.
     */
    public EncryptionLevel.ConstantRangeMode callerCheck() {
        return this.encryptionLevel;
    }

    /**
     * Whether decrypted constants may be cached for this profile.
     */
    public boolean cacheEnabled() {
        return this.flagSecondary;
    }

    /**
     * Whether the XTEA rounds below are applied.
     */
    public boolean useXtea() {
        return this.flagTertiary;
    }

    public int xteaRounds() {
        return this.indexOrCount;
    }

    /**
     * Whether the MBA layer is applied on top of the XTEA round.
     */
    public boolean mbaLayer() {
        return this.flag;
    }

    /**
     * Caller-check strictness of a profile.
     */
    public enum ConstantRangeMode {
        RANGE_ONLY,
        FULL,
        NONE
    }
}
