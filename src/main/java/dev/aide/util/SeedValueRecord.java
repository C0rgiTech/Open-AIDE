package dev.aide.util;

public record SeedValueRecord(long value) {

    /* Native helper from the protected build; body lives in the native image. */
    /* Recovered signature: body stripped from the protected build. */
    static int computeRecordHash(SeedValueRecord seedValueRecord) {
        return seedValueRecord.hashCode();
    }

    /* Recovered signature: body stripped from the protected build. */
    static boolean checkRecordEquals(SeedValueRecord seedValueRecord, java.lang.Object obj) {
        return seedValueRecord.equals(obj);
    }
}
