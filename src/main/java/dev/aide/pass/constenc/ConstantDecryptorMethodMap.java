package dev.aide.pass.constenc;

public final class ConstantDecryptorMethodMap {
    public static final String DOUBLE = "p4";
    public static final String INT = "p1";
    public static final String LONG = "p2";
    public static final String STRING = "p0";
    public static final String FLOAT = "p3";

    private ConstantDecryptorMethodMap() {
    }

    static String lookupByEnum(ConstantTokenKind constantTokenKind) {
        return switch (constantTokenKind) {
            case STRING -> "p0";
            case INT -> "p1";
            case LONG -> "p2";
            case FLOAT -> "p3";
            case DOUBLE -> "p4";
        };
    }
}
