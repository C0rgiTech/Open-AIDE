package dev.aide.pass.bytecode;

public interface LegacyObfuscationProfile {
    boolean checkThresholdOrConditionAlt();

    String formatOutputTextAlt();

    String formatOutputText();

    long computeLongResult();

    boolean checkThresholdOrConditionSecondary();

    String formatOutputTextSecondary();

    void computeProcessTargetItem(boolean flag);

    boolean checkThresholdOrCondition();
}
