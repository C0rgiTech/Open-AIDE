package dev.aide.model;

@FunctionalInterface
public interface ClassEntryConsumer {
    void computeConsumeClassEntry(String text, ClassMetadataEntry classEntry);
}
