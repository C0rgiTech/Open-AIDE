package dev.aide.android;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AndroidBinaryXmlTest {

    @Test
    void recognizesAndroidArtifactsByExtension() {
        assertTrue(AndroidInputLoader.isAndroidArtifact("app.apk"));
        assertTrue(AndroidInputLoader.isAndroidArtifact("/tmp/classes.DEX"));
        assertFalse(AndroidInputLoader.isAndroidArtifact("app.jar"));
        assertFalse(AndroidInputLoader.isAndroidArtifact(null));
    }

    @Test
    void decodesUtf8StringPoolFromBinaryXml() {
        byte[] xml = binaryXml("com.example.app.MainActivity", ".MainActivity", "res/layout");
        assertTrue(AndroidBinaryXml.isBinaryXml(xml));
        Set<String> strings = AndroidBinaryXml.strings(xml);
        assertTrue(strings.contains("com.example.app.MainActivity"));
        assertTrue(strings.contains(".MainActivity"));
        assertTrue(strings.contains("res/layout"));
    }

    @Test
    void decodesUtf16StringPoolFromBinaryXml() {
        byte[] xml = binaryXml(false, "com.example.app.MyView");
        Set<String> strings = AndroidBinaryXml.strings(xml);
        assertEquals(1, strings.size());
        assertTrue(strings.contains("com.example.app.MyView"));
    }

    private static byte[] binaryXml(String... values) {
        return binaryXml(true, values);
    }

    private static byte[] binaryXml(boolean utf8, String... values) {
        ByteArrayOutputStream data = new ByteArrayOutputStream();
        int[] offsets = new int[values.length];
        for (int index = 0; index < values.length; index++) {
            offsets[index] = data.size();
            byte[] encoded = values[index].getBytes(StandardCharsets.UTF_8);
            if (utf8) {
                writeUtf8Length(data, values[index].length());
                writeUtf8Length(data, encoded.length);
                data.writeBytes(encoded);
                data.write(0);
            } else {
                data.write(values[index].length() & 0xFF);
                data.write((values[index].length() >>> 8) & 0xFF);
                for (char ch : values[index].toCharArray()) {
                    data.write(ch & 0xFF);
                    data.write((ch >>> 8) & 0xFF);
                }
                data.write(0);
                data.write(0);
            }
        }
        int stringsStart = 28 + values.length * 4;
        int poolSize = stringsStart + data.size();
        ByteBuffer pool = ByteBuffer.allocate(poolSize).order(ByteOrder.LITTLE_ENDIAN);
        pool.putShort((short) 0x0001);
        pool.putShort((short) 28);
        pool.putInt(poolSize);
        pool.putInt(values.length);
        pool.putInt(0);
        pool.putInt(utf8 ? 0x100 : 0);
        pool.putInt(stringsStart);
        pool.putInt(0);
        for (int offset : offsets) {
            pool.putInt(offset);
        }
        pool.put(data.toByteArray());

        int total = 8 + poolSize;
        ByteBuffer document = ByteBuffer.allocate(total).order(ByteOrder.LITTLE_ENDIAN);
        document.putShort((short) 0x0003);
        document.putShort((short) 8);
        document.putInt(total);
        document.put(pool.array());
        return document.array();
    }

    private static void writeUtf8Length(ByteArrayOutputStream out, int length) {
        if (length > 0x7F) {
            out.write(((length >>> 8) & 0x7F) | 0x80);
        }
        out.write(length & 0xFF);
    }
}
