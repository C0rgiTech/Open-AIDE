package dev.aide.vm.runtime;

import java.util.Map;

public final class OpcodeWidthMutatorEmitter {
    private OpcodeWidthMutatorEmitter() {
    }

    public static String emitOpcodeWidthMutatorDeclares(long value) {
        return "// Opcode Width Mutator declares\n#define CHIMERA_OWM_MAX_WIDTH 3u\n\n// Width table: maps bytecode position to encoding width (1, 2, or 3).\n// Generated at build time for each method. Falls back to 1 if position\n// exceeds table bounds.\n\nuint8_t chimera_owm_decode(const uint8_t* bc, uint16_t* pc, uint32_t bc_len);\n\n";
    }

    private static String emitVariableWidthOpcodeDecoder(long valueAlt) {
        return "// Variable-width opcode decoder.\n// Reads 1-3 bytes from bc[*pc], advances *pc by the decoded width,\n// and returns the true opcode value.\n//\n// Encoding:\n//   0xxx_xxxx           → 1-byte direct  (high bit clear)\n//   1111_pppp pppp_xxxx → 2-byte prefixed\n//   1110_pppp mix payload → 3-byte double-prefixed\n\nuint8_t chimera_owm_decode(const uint8_t* bc, uint16_t* pc, uint32_t bc_len) {\n    if (*pc >= bc_len) return 0;\n\n    uint8_t first = bc[*pc];\n\n    if ((first & 0x80u) == 0) {\n        // 1-byte direct encoding\n        *pc += 1;\n        return first;\n    }\n\n    if ((first & 0xF0u) == 0xF0u) {\n        // 2-byte prefixed encoding\n        if (*pc + 1 >= bc_len) { *pc += 1; return 0; }\n        uint8_t prefix_nibble = first & 0x0Fu;\n        uint8_t payload = bc[*pc + 1];\n        *pc += 2;\n        return (uint8_t)(payload ^ ((prefix_nibble * 0x9Bu) & 0xFFu));\n    }\n\n    if ((first & 0xF0u) == 0xE0u) {\n        // 3-byte double-prefixed encoding\n        if (*pc + 2 >= bc_len) { *pc += 1; return 0; }\n        uint8_t prefix_nibble = first & 0x0Fu;\n        uint8_t mixer = bc[*pc + 1];\n        uint8_t payload = bc[*pc + 2];\n        *pc += 3;\n        return (uint8_t)(payload ^ mixer ^ ((prefix_nibble * 0x37u) & 0xFFu));\n    }\n\n    // Fallback: treat as 1-byte (should not reach here for valid bytecode)\n    *pc += 1;\n    return first;\n}\n\n";
    }

    public static int[] finalizeSplitMixWord(int count, int countAlt, long seed) {
        long z = seed ^ (long) countAlt;
        z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
        z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
        long h = z ^ (z >>> 31);
        int bucket = (int) (h & 0xFFL) % 5;
        if (bucket >= 3 && (count & 0x80) != 0) {
            if (bucket == 3) {
                int p = (int) ((h >>> 8) & 0xFL);
                int b0 = 0xF0 | p;
                int b1 = count ^ ((p * 0x9B) & 0xFF);
                return new int[]{b0, b1};
            } else {
                int p = (int) ((h >>> 16) & 0xFL);
                int mix = (int) ((h >>> 24) & 0xFFL);
                int b0 = 0xE0 | p;
                int b2 = count ^ mix ^ ((p * 0x37) & 0xFF);
                return new int[]{b0, mix, b2};
            }
        }
        return new int[]{count & 0x7F};
    }

    public static String formatOutputText(Map<Integer, Integer> map, int count) {
        StringBuilder sb = new StringBuilder("{");
        for (int i = 0; i < count; i++) {
            if (i > 0) {
                sb.append(", ");
            }
            sb.append(map.getOrDefault(i, 1));
        }
        sb.append("}");
        return sb.toString();
    }

    public static String emitCSnippet(long valueAlt) {
        return "// Variable-width opcode decoder.\n// Reads 1-3 bytes from bc[*pc], advances *pc by the decoded width,\n// and returns the true opcode value.\n//\n// Encoding:\n//   0xxx_xxxx           → 1-byte direct  (high bit clear)\n//   1111_pppp pppp_xxxx → 2-byte prefixed\n//   1110_pppp mix payload → 3-byte double-prefixed\n\nuint8_t chimera_owm_decode(const uint8_t* bc, uint16_t* pc, uint32_t bc_len) {\n    if (*pc >= bc_len) return 0;\n\n    uint8_t first = bc[*pc];\n\n    if ((first & 0x80u) == 0) {\n        // 1-byte direct encoding\n        *pc += 1;\n        return first;\n    }\n\n    if ((first & 0xF0u) == 0xF0u) {\n        // 2-byte prefixed encoding\n        if (*pc + 1 >= bc_len) { *pc += 1; return 0; }\n        uint8_t prefix_nibble = first & 0x0Fu;\n        uint8_t payload = bc[*pc + 1];\n        *pc += 2;\n        return (uint8_t)(payload ^ ((prefix_nibble * 0x9Bu) & 0xFFu));\n    }\n\n    if ((first & 0xF0u) == 0xE0u) {\n        // 3-byte double-prefixed encoding\n        if (*pc + 2 >= bc_len) { *pc += 1; return 0; }\n        uint8_t prefix_nibble = first & 0x0Fu;\n        uint8_t mixer = bc[*pc + 1];\n        uint8_t payload = bc[*pc + 2];\n        *pc += 3;\n        return (uint8_t)(payload ^ mixer ^ ((prefix_nibble * 0x37u) & 0xFFu));\n    }\n\n    // Fallback: treat as 1-byte (should not reach here for valid bytecode)\n    *pc += 1;\n    return first;\n}\n\n";
    }

    long finalizeSplitMixWord(long value) {
        long z = value;
        z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
        z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
        return z ^ (z >>> 31);
    }

}
