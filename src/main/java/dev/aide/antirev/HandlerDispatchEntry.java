package dev.aide.antirev;

public class HandlerDispatchEntry {
    public final int indexOrCountSecondary;
    public final String nameOrTagSecondary;
    public final String nameOrTag;
    public final int indexOrCountTertiary;
    public final int indexOrCount;

    HandlerDispatchEntry(String text, String textAlt, int count, int countAlt, int countNext) {
        this.nameOrTag = text;
        this.nameOrTagSecondary = textAlt;
        this.indexOrCountTertiary = count;
        this.indexOrCountSecondary = countAlt;
        this.indexOrCount = countNext;
    }
}
