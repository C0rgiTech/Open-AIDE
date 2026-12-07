package dev.aide.license;

import dev.aide.Main;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.Locale;
import java.util.Map;

public class SystemFingerprintReader {
    private static boolean computeMatchesTargetPattern(String text) {
        if (text == null) {
            return false;
        }

        String textAlt = text.trim();
        return !textAlt.isEmpty() && !textAlt.contains("无法获取") && !textAlt.contains("无CPU_ID");
    }

    public static String readMachineFingerprint() {
        try {
            String text = emitTextField();
            if (!computeMatchesTargetPattern(text)) {
                throw new IllegalStateException("无法获取处理器 ID");
            } else {
                return readBytesAndMore(text);
            }
        } catch (Exception ex) {
            System.out.println("无法获取处理器 ID，尝试备用方案...");

            try {
                Map map = HardwareIdExtractor.formatOutputText();
                String textAlt = (String) map.get("mac");
                String textNext = (String) map.get("mainboard");
                if (textAlt != null && textNext != null) {
                    String textCur = readBytesAndMore(textAlt + textNext);
                    String utfBytes = Base64.getEncoder().encodeToString(textCur.getBytes(StandardCharsets.UTF_8));
                    return readBytesAndMore(utfBytes);
                } else {
                    throw new Exception("无法获取 MAC 地址或主板序列号");
                }
            } catch (Exception exAlt) {
                System.out.println("备用方案失败，无法获取硬件信息。");
                throw new RuntimeException("硬件信息获取失败，请联系开发者。", exAlt);
            }
        }
    }

    public static String emitTextField() {
        String text = null;
        String textAlt = System.getProperty("os.name").toLowerCase(Locale.ROOT);

        try {
            if (textAlt.contains("win")) {
                text = HardwareIdExtractor.formatOutputTextHelper();
                if (!computeMatchesTargetPattern(text)) {
                    Process process = Runtime.getRuntime().exec("wmic cpu get ProcessorId");
                    BufferedReader inStream = new BufferedReader(new InputStreamReader(process.getInputStream()));

                    String textNext;
                    while ((textNext = inStream.readLine()) != null) {
                        if (!textNext.trim().isEmpty() && !textNext.toLowerCase().contains("processorid")) {
                            text = textNext.trim();
                            break;
                        }
                    }

                    inStream.close();
                }
            } else if (textAlt.contains("linux")) {
                Process processAlt = Runtime.getRuntime().exec(new String[]{"bash", "-c", "cat /proc/cpuinfo | grep 'Serial'"});
                BufferedReader inStreamAlt = new BufferedReader(new InputStreamReader(processAlt.getInputStream()));
                String textCur = inStreamAlt.readLine();
                if (textCur != null && textCur.contains(Main.runtimeMemberNames[5])) {
                    String[] strings = textCur.split(Main.runtimeMemberNames[5]);
                    if (strings.length > 1) {
                        text = strings[1].trim();
                    }
                }

                inStreamAlt.close();
            }
        } catch (Exception ex) {
            System.out.println("错误: " + ex.getMessage());
        }

        return text != null ? text.trim() : "无法获取 CPU ID";
    }

    public static String readBytesAndMore(String text) {
        try {
            MessageDigest md = MessageDigest.getInstance("MD5");
            byte[] utfBytes = md.digest(text.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();

            for (byte bVal : utfBytes) {
                sb.append(String.format("%02x", bVal));
            }

            return sb.toString();
        } catch (NoSuchAlgorithmException algoEx) {
            System.out.println("错误: " + algoEx.getMessage());
            return "";
        }
    }
}
