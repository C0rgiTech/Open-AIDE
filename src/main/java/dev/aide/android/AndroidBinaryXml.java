package dev.aide.android;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Extracts the strings stored in Android binary XML ({@code .xml} resources) and in
 * {@code resources.arsc}, without pulling in aapt2 or dexlib2.
 *
 * <p>Component classes are resolved by name at runtime, so their dex names must survive
 * renaming. Rather than fully parsing the binary XML tree, this scanner decodes the
 * resource string pools and keeps every value that looks like a Java class name; the
 * caller intersects those with the classes actually present in the dex. Over-collecting
 * only costs a little obfuscation strength, while missing a name breaks the app.
 */
public final class AndroidBinaryXml {
    private static final int RES_XML_TYPE = 0x0003;
    private static final int RES_STRING_POOL_TYPE = 0x0001;
    private static final int UTF8_FLAG = 1 << 8;
    private static final Pattern CLASS_NAME = Pattern.compile(
            "(?:[A-Za-z_$][A-Za-z0-9_$]*\\.)+[A-Za-z_$][A-Za-z0-9_$]*");
    private static final int MAX_CHUNK_DEPTH = 8;

    private AndroidBinaryXml() {
    }

    public static boolean isBinaryXml(byte[] data) {
        return data != null
                && data.length >= 8
                && (data[0] & 0xFF) == (RES_XML_TYPE & 0xFF)
                && (data[1] & 0xFF) == ((RES_XML_TYPE >>> 8) & 0xFF);
    }

    /**
     * Decodes every string of a binary XML document (or of plain text XML).
     *
     * <p>Pool strings are returned verbatim because callers need values such as
     * {@code ".MainActivity"} that are resolved against the manifest package.
     */
    public static Set<String> strings(byte[] data) {
        Set<String> result = new LinkedHashSet<>();
        if (data == null || data.length == 0) {
            return result;
        }
        if (isBinaryXml(data)) {
            try {
                collectChunks(ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN), 0, data.length, 0, result);
            } catch (RuntimeException ex) {
                // Fall back to the raw scans below; a truncated resource must not fail the run.
                rawScan(data, result);
            }
        } else {
            rawScan(data, result);
        }
        return result;
    }

    /** Scans an arbitrary resource (for example {@code resources.arsc}) for class-like strings. */
    public static Set<String> scanRaw(byte[] data) {
        Set<String> result = new LinkedHashSet<>();
        rawScan(data, result);
        return result;
    }

    private static void rawScan(byte[] data, Set<String> out) {
        scanText(new String(data, StandardCharsets.ISO_8859_1), out);
        scanText(new String(data, StandardCharsets.UTF_16LE), out);
        scanText(new String(data, StandardCharsets.UTF_16BE), out);
    }

    private static void scanText(String text, Set<String> out) {
        Matcher matcher = CLASS_NAME.matcher(text);
        while (matcher.find()) {
            out.add(matcher.group());
        }
    }

    private static void collectChunks(ByteBuffer buffer, int start, int limit, int depth, Set<String> out) {
        if (depth > MAX_CHUNK_DEPTH) {
            return;
        }
        int offset = start;
        while (offset + 8 <= limit) {
            buffer.position(offset);
            int type = buffer.getShort() & 0xFFFF;
            int headerSize = buffer.getShort() & 0xFFFF;
            int size = buffer.getInt();
            if (size < 8 || headerSize < 8 || offset + size > limit || headerSize > size) {
                return;
            }
            if (type == RES_STRING_POOL_TYPE) {
                readStringPool(buffer, offset, headerSize, size, out);
            } else if (headerSize >= 8 && size > headerSize) {
                collectChunks(buffer, offset + headerSize, offset + size, depth + 1, out);
            }
            offset += size;
        }
    }

    private static void readStringPool(ByteBuffer buffer, int chunkStart, int headerSize, int chunkSize, Set<String> out) {
        int header = chunkStart + headerSize;
        if (header + 20 > chunkStart + chunkSize) {
            return;
        }
        buffer.position(chunkStart + 8);
        int stringCount = buffer.getInt();
        int styleCount = buffer.getInt();
        int flags = buffer.getInt();
        int stringsStart = buffer.getInt();
        // stylesStart follows, unused.
        if (stringCount < 0 || styleCount < 0 || stringCount > 1_000_000) {
            return;
        }
        int offsetsStart = header;
        int offsetsEnd = offsetsStart + stringCount * 4;
        if (offsetsEnd > chunkStart + chunkSize) {
            return;
        }
        int dataStart = chunkStart + stringsStart;
        if (stringsStart <= 0 || dataStart >= chunkStart + chunkSize) {
            return;
        }
        int dataEnd = chunkStart + chunkSize;
        boolean utf8 = (flags & UTF8_FLAG) != 0;
        for (int index = 0; index < stringCount; index++) {
            buffer.position(offsetsStart + index * 4);
            int stringOffset = buffer.getInt();
            int position = dataStart + stringOffset;
            if (position < dataStart || position >= dataEnd) {
                continue;
            }
            String value = utf8 ? readUtf8(buffer, position, dataEnd) : readUtf16(buffer, position, dataEnd);
            if (value != null) {
                out.add(value);
            }
        }
    }

    private static String readUtf8(ByteBuffer buffer, int position, int limit) {
        int offset = position;
        if (offset >= limit) {
            return null;
        }
        int utf16Length = buffer.get(offset) & 0xFF;
        offset++;
        if ((utf16Length & 0x80) != 0) {
            if (offset >= limit) {
                return null;
            }
            utf16Length = ((utf16Length & 0x7F) << 8) | (buffer.get(offset) & 0xFF);
            offset++;
        }
        if (offset >= limit) {
            return null;
        }
        int byteLength = buffer.get(offset) & 0xFF;
        offset++;
        if ((byteLength & 0x80) != 0) {
            if (offset >= limit) {
                return null;
            }
            byteLength = ((byteLength & 0x7F) << 8) | (buffer.get(offset) & 0xFF);
            offset++;
        }
        if (byteLength < 0 || offset + byteLength > limit) {
            return null;
        }
        byte[] bytes = new byte[byteLength];
        buffer.position(offset);
        buffer.get(bytes);
        return new String(bytes, StandardCharsets.UTF_8);
    }

    private static String readUtf16(ByteBuffer buffer, int position, int limit) {
        int offset = position;
        if (offset + 2 > limit) {
            return null;
        }
        int length = buffer.getShort(offset) & 0xFFFF;
        offset += 2;
        if ((length & 0x8000) != 0) {
            if (offset + 2 > limit) {
                return null;
            }
            length = ((length & 0x7FFF) << 16) | (buffer.getShort(offset) & 0xFFFF);
            offset += 2;
        }
        if (length < 0 || offset + length * 2L > limit) {
            return null;
        }
        char[] chars = new char[length];
        for (int index = 0; index < length; index++) {
            chars[index] = buffer.getChar(offset + index * 2);
        }
        return new String(chars);
    }
}
