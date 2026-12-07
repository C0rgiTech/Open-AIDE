package dev.aide.pass.bytecode;

import java.util.List;

public interface LegacyPassOptions {
    List resolveList();

    boolean checkThresholdOrCondition();

    void computeProcessTargetItem(boolean flag);

    void computeProcessTargetItem(List list);

    void computeProcessTargetItem(String text);

    int computeIntResult();
}
