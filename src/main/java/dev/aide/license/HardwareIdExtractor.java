package dev.aide.license;

import dev.aide.Main;
import org.jetbrains.annotations.NotNull;

import java.io.*;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.util.*;

public class HardwareIdExtractor {
    public static String formatOutputTextSecondary() {
        try {
            StringBuilder sb = new StringBuilder();

            for (String text : formatOutputTextAlt()) {
                InetAddress inetAddress = InetAddress.getByName(text);
                NetworkInterface networkInterface = NetworkInterface.getByInetAddress(inetAddress);
                if (networkInterface != null) {
                    byte[] bytes = networkInterface.getHardwareAddress();
                    if (bytes != null) {
                        StringBuilder out = new StringBuilder();

                        for (int idx = 0; idx < bytes.length; idx++) {
                            if (idx != 0) {
                                out.append("-");
                            }

                            int count = bytes[idx] & 255;
                            String textAlt = Integer.toHexString(count);
                            if (textAlt.length() == 1) {
                                out.append("0").append(textAlt);
                            } else {
                                out.append(textAlt);
                            }
                        }

                        sb.append(out.toString().toUpperCase(Locale.getDefault())).append(",");
                    }
                }
            }

            return !sb.isEmpty() ? sb.substring(0, sb.length() - 1) : null;
        } catch (Exception ex) {
            ex.printStackTrace();
            return null;
        }
    }

    public static Map<String, String> formatOutputText() {
        String text = System.getProperty("os.name").toUpperCase(Locale.getDefault());
        HashMap map = new HashMap();
        if ("LINUX".equals(text)) {
            String textAlt = normalizeTextOrCheckBlank("dmidecode -t processor | grep 'ID'", "ID", Main.runtimeMemberNames[5]);
            String textNext = normalizeTextOrCheckBlank("dmidecode |grep 'Serial Number'", "Serial Number", Main.runtimeMemberNames[5]);
            String textCur = normalizeTextOrCheckBlank("fdisk -l", "Disk identifier", Main.runtimeMemberNames[5]);
            String textPrev = normalizeTextOrCheckBlank("ifconfig -a", "ether", " ");
            map.put("cpuid", textAlt != null ? textAlt.toUpperCase(Locale.getDefault()).replace(" ", "") : "");
            map.put("diskid", textCur != null ? textCur.toUpperCase(Locale.getDefault()).replace(" ", "") : "");
            map.put("mac", textPrev != null ? textPrev.toUpperCase(Locale.getDefault()).replace(" ", "") : "");
            map.put("mainboard", textNext != null ? textNext.toUpperCase(Locale.getDefault()).replace(" ", "") : "");
        } else {
            String textExtra = formatOutputTextHelper();
            String textWork = formatOutputTextExtended();
            String textTemp = writeOutputAndMore("c");
            String textSub = formatOutputTextSecondary();
            map.put("cpuid", textExtra.toUpperCase(Locale.getDefault()).replace(" ", ""));
            map.put("diskid", textTemp.toUpperCase(Locale.getDefault()).replace(" ", ""));
            map.put("mac", textSub != null ? textSub.toUpperCase(Locale.getDefault()).replace(" ", "") : "");
            map.put("mainboard", textWork.toUpperCase(Locale.getDefault()).replace(" ", ""));
        }

        return map;
    }

    @NotNull
    private static FileWriter resolveFileWriterAlt(File file) throws IOException {
        FileWriter fileWriter = new FileWriter(file);
        String text = "Set objWMIService = GetObject(\"winmgmts:\\\\.\\root\\cimv2\")\nSet colItems = objWMIService.ExecQuery _ \n   (\"Select * from Win32_Processor\") \nFor Each objItem in colItems \n    Wscript.Echo objItem.ProcessorId \n    exit for  ' do the first cpu only! \nNext \n";
        fileWriter.write(text);
        return fileWriter;
    }

    @NotNull
    private static FileWriter resolveFileWriter(File file) throws IOException {
        FileWriter fileWriter = new FileWriter(file);
        String text = "Set objWMIService = GetObject(\"winmgmts:\\\\.\\root\\cimv2\")\nSet colItems = objWMIService.ExecQuery _ \n   (\"Select * from Win32_BaseBoard\") \nFor Each objItem in colItems \n    Wscript.Echo objItem.SerialNumber \n    exit for  ' do the first cpu only! \nNext \n";
        fileWriter.write(text);
        return fileWriter;
    }

    public static String formatOutputTextHelper() {
        StringBuilder out = new StringBuilder();

        try {
            File file = File.createTempFile("tmp", ".vbs");
            file.deleteOnExit();
            FileWriter fileWriter = resolveFileWriterAlt(file);
            fileWriter.close();
            String text = file.getPath().replace("%20", " ");
            Process process = Runtime.getRuntime().exec("cscript //NoLogo " + text);
            BufferedReader inStream = new BufferedReader(new InputStreamReader(process.getInputStream()));

            String textAlt;
            while ((textAlt = inStream.readLine()) != null) {
                out.append(textAlt);
            }

            inStream.close();
            file.delete();
        } catch (Exception ex) {
            ex.printStackTrace();
        }

        String textNext = out.toString().trim();
        return textNext.isEmpty() ? "无CPU_ID被读取" : textNext;
    }

    private static List<String> formatOutputTextAlt() throws SocketException {
        ArrayList items = new ArrayList();
        Enumeration enumeration = NetworkInterface.getNetworkInterfaces();

        while (enumeration.hasMoreElements()) {
            NetworkInterface networkInterface = (NetworkInterface) enumeration.nextElement();
            Enumeration enumerationAlt = networkInterface.getInetAddresses();

            while (enumerationAlt.hasMoreElements()) {
                InetAddress inetAddress = (InetAddress) enumerationAlt.nextElement();
                if (inetAddress instanceof Inet4Address && !"127.0.0.1".equals(inetAddress.getHostAddress())) {
                    items.add(inetAddress.getHostAddress());
                }
            }
        }

        return items;
    }

    public static String formatOutputText(String text) {
        try {
            Process process = Runtime.getRuntime().exec(text);
            InputStream inStream = process.getInputStream();
            BufferedReader bufferedReader = new BufferedReader(new InputStreamReader(inStream));
            StringBuilder out = new StringBuilder();
            char[] chars = new char[8192];

            int count;
            while ((count = bufferedReader.read(chars)) != -1) {
                out.append(chars, 0, count);
            }

            inStream.close();
            process.destroy();
            return out.toString();
        } catch (Exception ex) {
            ex.printStackTrace();
            return null;
        }
    }

    public static String formatOutputTextExtended() {
        StringBuilder out = new StringBuilder();

        try {
            File file = File.createTempFile("realhowto", ".vbs");
            file.deleteOnExit();
            FileWriter fileWriter = resolveFileWriter(file);
            fileWriter.close();
            String text = file.getPath().replace("%20", " ");
            Process process = Runtime.getRuntime().exec("cscript //NoLogo " + text);
            BufferedReader inStream = new BufferedReader(new InputStreamReader(process.getInputStream()));

            String textAlt;
            while ((textAlt = inStream.readLine()) != null) {
                out.append(textAlt);
            }

            inStream.close();
        } catch (Exception ex) {
            ex.printStackTrace();
        }

        return out.toString().trim();
    }

    public static String normalizeTextOrCheckBlank(String text, String textAlt, String text2) {
        String textNext = formatOutputText(text);
        if (textNext == null) {
            return null;
        }

        String[] strings = textNext.split("\n");

        for (String textCur : strings) {
            String textPrev = textCur.trim();
            if (textPrev.contains(textAlt)) {
                String[] stringsAlt = textPrev.split(text2);
                if (stringsAlt.length > 1) {
                    return stringsAlt[1];
                }
            }
        }

        return null;
    }

    public static String writeOutputAndMore(String text) {
        StringBuilder out = new StringBuilder();

        try {
            File file = File.createTempFile("realhowto", ".vbs");
            file.deleteOnExit();
            FileWriter fileWriter = new FileWriter(file);
            String textAlt = "Set objFSO = CreateObject(\"Scripting.FileSystemObject\")\nSet colDrives = objFSO.Drives\nSet objDrive = colDrives.item(\""
                    + text
                    + "\")\nWscript.Echo objDrive.SerialNumber";
            fileWriter.write(textAlt);
            fileWriter.close();
            String textNext = file.getPath().replace("%20", " ");
            Process process = Runtime.getRuntime().exec("cscript //NoLogo " + textNext);
            BufferedReader inStream = new BufferedReader(new InputStreamReader(process.getInputStream()));

            String textCur;
            while ((textCur = inStream.readLine()) != null) {
                out.append(textCur);
            }

            inStream.close();
        } catch (Exception ex) {
            ex.printStackTrace();
        }

        return out.toString().trim();
    }

    /* Recovered signature: body stripped from the protected build. */
}
