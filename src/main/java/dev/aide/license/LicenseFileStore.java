package dev.aide.license;

import dev.aide.util.AideLogger;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import javax.swing.*;
import java.awt.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.DosFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;

public final class LicenseFileStore {
    public static final String DEFAULT_PLACEHOLDER = "YOUR_LICENSE_KEY_HERE";
    public static final String STORE_FILE_NAME = "aide.lic";
    public static final String LEGACY_STORE_FILE_NAME = ".aide.json";
    private static final int SALT_BYTES = 16;
    private static final byte[] BINARY_MAGIC = new byte[]{-115, -89, 19, 82, -55, 46, -15, 4};
    private static final int MAX_STORE_BYTES = 65536;
    private static final int BINARY_KDF_ITERATIONS_RANGE = 45000;
    private static final String CIPHER_NAME = "AES-256-GCM";
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final int BINARY_KDF_ITERATIONS_MIN = 140000;
    private static final String VERSION = "1";
    private static final String KDF_ALGORITHM = "PBKDF2WithHmacSHA256";
    private static final int GCM_TAG_BITS = 128;
    private static final int IV_BYTES = 12;
    private static final int KEY_BITS = 256;
    private static final int PAYLOAD_VERSION = 1;
    private static final int MAX_LICENSE_BYTES = 4096;
    private static final String CIPHER_TRANSFORM = "AES/GCM/NoPadding";
    private static final String KEY_CONTEXT = "AideObfuscator local license wrap v1";
    private static final String MAGIC = "AIDE-LIC";
    private static final int KDF_ITERATIONS = 120000;
    private static final int BINARY_VERSION = 2;

    private LicenseFileStore() {
        throw new AssertionError();
    }

    private static String formatOutputText(String text) {
        StringBuilder out = new StringBuilder(text.length() + 8);

        for (int idx = 0; idx < text.length(); idx++) {
            char ch = text.charAt(idx);
            switch (ch) {
                case '\t':
                    out.append("\\t");
                    break;
                case '\n':
                    out.append("\\n");
                    break;
                case '\r':
                    out.append("\\r");
                    break;
                case '"':
                    out.append("\\\"");
                    break;
                case '\\':
                    out.append("\\\\");
                    break;
                default:
                    if (ch < ' ') {
                        out.append(String.format("\\u%04x", Integer.valueOf(ch)));
                    } else {
                        out.append(ch);
                    }
            }
        }

        return out.toString();
    }

    private static byte[] encodeBytePayload(int count, byte[] bytes, Path path, String text, byte[] bytesAlt, byte[] bytesNext, byte[] bytesCur) throws GeneralSecurityException {
        return aesGcmTransform(count, bytes, path, text, bytesAlt, bytesNext, bytesCur, 120000);
    }

    private static SecretKeySpec resolveSecretKeySpec(Path path, String text, byte[] bytes) throws GeneralSecurityException {
        return deriveMachineKey(path, text, bytes, 120000);
    }

    private static String normalizeTextOrCheckBlank(Path path, String text, String textAlt) {
        if (textAlt != null && !textAlt.isEmpty()) {
            AideLogger.warn("License input required: {}", textAlt);
        }

        AideLogger.info("Please enter your AIDE account key.");
        AideLogger.info("It will be saved to {} as a machine-bound encrypted license.", path);

        for (int idx = 1; idx <= 3; idx++) {
            String textNext = renderNoLicenseHtml(textAlt, idx);
            if (textNext == null) {
                textNext = warnConfigIgnored();
            }

            if (checkThresholdOrCondition(textNext)) {
                saveLicenseStore(path, textNext, text);
                return textNext;
            }

            AideLogger.warn("Account key cannot be empty. ({} attempt{} remaining)", 3 - idx, 3 - idx == 1 ? "" : "s");
        }

        throw new IllegalStateException("Account key not provided after 3 attempts. Aborting.");
    }

    private static byte[] buildLicenseHeader(String textAlt, String text2, String text3) {
        String text = "AIDE-LIC|1|AES-256-GCM|PBKDF2WithHmacSHA256|120000|" + textAlt + "|" + text2 + "|" + text3;
        return text.getBytes(StandardCharsets.UTF_8);
    }

    private static LicenseFileStore.LicenseParseResult parseLicenseFormat(Path path, String text, byte[] bytes) {
        try (DataInputStream dataIn = new DataInputStream(new ByteArrayInputStream(bytes))) {
            byte[] len = dataIn.readNBytes(BINARY_MAGIC.length);
            if (!MessageDigest.isEqual(len, BINARY_MAGIC)) {
                return LicenseFileStore.LicenseParseResult.makeEmptyLicenseResult("unsupported license file format");
            }

            int count = dataIn.readUnsignedByte();
            if (count != 2) {
                return LicenseFileStore.LicenseParseResult.makeEmptyLicenseResult("unsupported license file version");
            }

            int countAlt = dataIn.readInt();
            if (countAlt < 140000 || countAlt > 185000) {
                return LicenseFileStore.LicenseParseResult.makeEmptyLicenseResult("unsupported license file KDF iteration count");
            }

            byte[] bytesAlt = encodeBytePayload(dataIn, 16, 16, "salt");
            byte[] bytesNext = encodeBytePayload(dataIn, 12, 12, "iv");
            int countNext = dataIn.readInt();
            if (countNext <= 16 || countNext > 65536) {
                return LicenseFileStore.LicenseParseResult.makeEmptyLicenseResult("license ciphertext length is invalid");
            }

            byte[] bytesCur = dataIn.readNBytes(countNext);
            if (bytesCur.length != countNext || dataIn.available() != 0) {
                return LicenseFileStore.LicenseParseResult.makeEmptyLicenseResult("license file has trailing or truncated data");
            }

            byte[] bytesPrev = aesGcmTransform(2, bytesCur, path, text, bytesAlt, bytesNext, encodeBytePayload(countAlt, bytesAlt, bytesNext), countAlt);
            return checkPayloadVersion(bytesPrev);
        } catch (Exception ex) {
            return LicenseFileStore.LicenseParseResult.makeEmptyLicenseResult("decrypt failed or file was tampered with");
        }
    }

    private static String sha256Bytes(String text) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] utfBytes = md.digest(text.getBytes(StandardCharsets.UTF_8));
            StringBuilder out = new StringBuilder(utfBytes.length * 2);

            for (byte bVal : utfBytes) {
                out.append(String.format("%02x", bVal & 255));
            }

            return out.toString();
        } catch (Exception ex) {
            throw new IllegalStateException("SHA-256 not available", ex);
        }
    }

    private static byte[] aesGcmTransform(int count, byte[] bytes, Path path, String text, byte[] bytesAlt, byte[] bytesNext, byte[] bytesCur, int countAlt) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        SecretKeySpec secretKeySpec = deriveMachineKey(path, text, bytesAlt, countAlt);
        cipher.init(count, secretKeySpec, new GCMParameterSpec(128, bytesNext));
        cipher.updateAAD(bytesCur);
        return cipher.doFinal(bytes);
    }

    private static LicenseFileStore.LicenseParseResult decryptLicenseFile(Path path, String text) {
        if (!Files.isRegularFile(path)) {
            return LicenseFileStore.LicenseParseResult.resolveLicenseParseResult();
        }

        try {
            byte[] bytes = Files.readAllBytes(path);
            if (bytes.length > 65536) {
                return LicenseFileStore.LicenseParseResult.makeEmptyLicenseResult("license file is too large");
            }

            if (hasBinaryMagic(bytes)) {
                return parseLicenseFormat(path, text, bytes);
            }

            LicenseFileStore.LicenseParseResult licenseParseResult = parseLicenseMagic(path, text, new String(bytes, StandardCharsets.UTF_8));
            if (checkThresholdOrCondition(licenseParseResult.license())) {
                AideLogger.warn("Migrating visible JSON license store {} to hardened binary format.", path);
                saveLicenseStore(path, licenseParseResult.license().trim(), text);
            }

            return licenseParseResult;
        } catch (Exception ex) {
            return LicenseFileStore.LicenseParseResult.makeEmptyLicenseResult("decrypt failed or file was tampered with");
        }
    }

    private static void logRemovedLicense(Path path) {
        try {
            Files.deleteIfExists(path);
            AideLogger.warn("Removed rejected license from {}.", path);
        } catch (IOException ioEx) {
            AideLogger.warn("Failed to remove {}: {}", path, ioEx.getMessage());
        }
    }

    private static void warnPosixPermissions(Path path) {
        try {
            Set seen = PosixFilePermissions.fromString("rw-------");
            Files.setPosixFilePermissions(path, seen);
        } catch (UnsupportedOperationException ex) {
        } catch (IOException ioEx) {
            AideLogger.debug("Failed to set POSIX permissions on {}: {}", path, ioEx.getMessage());
        }

        try {
            DosFileAttributeView dosFileAttributeView = Files.getFileAttributeView(path, DosFileAttributeView.class);
            if (dosFileAttributeView != null) {
                dosFileAttributeView.setHidden(true);
            }
        } catch (IOException ioExAlt) {
            AideLogger.debug("Failed to mark {} hidden: {}", path, ioExAlt.getMessage());
        }
    }

    private static byte[] validateCipherLength(int count, byte[] bytes, byte[] bytesAlt, byte[] bytesNext) throws IOException {
        if (bytesNext.length > 0 && bytesNext.length <= 65536) {
            ByteArrayOutputStream byteOut = new ByteArrayOutputStream(BINARY_MAGIC.length + 1 + 4 + bytes.length + bytesAlt.length + bytesNext.length + 16);

            try (DataOutputStream dataOut = new DataOutputStream(byteOut)) {
                dataOut.write(BINARY_MAGIC);
                dataOut.writeByte(2);
                dataOut.writeInt(count);
                dataOut.writeByte(bytes.length);
                dataOut.write(bytes);
                dataOut.writeByte(bytesAlt.length);
                dataOut.write(bytesAlt);
                dataOut.writeInt(bytesNext.length);
                dataOut.write(bytesNext);
            }

            return byteOut.toByteArray();
        } else {
            throw new IllegalArgumentException("ciphertext length is outside the supported range");
        }
    }

    private static byte[] validateLicenseLength(String text) throws IOException {
        byte[] utfBytes = text.getBytes(StandardCharsets.UTF_8);
        if (utfBytes.length > 0 && utfBytes.length <= 4096) {
            ByteArrayOutputStream byteOut = new ByteArrayOutputStream(utfBytes.length + 40);

            try (DataOutputStream dataOut = new DataOutputStream(byteOut)) {
                dataOut.writeByte(1);
                dataOut.writeLong(System.currentTimeMillis());
                dataOut.writeShort(utfBytes.length);
                dataOut.write(utfBytes);
                dataOut.write(randomBytes(8 + RANDOM.nextInt(17)));
            }

            return byteOut.toByteArray();
        } else {
            throw new IllegalArgumentException("license length is outside the supported range");
        }
    }

    private static String warnConfigIgnored() {
        if (System.console() == null) {
            throw new IllegalStateException(
                    "Account key required but no input dialog or interactive console is available. Provide AIDE_LICENSE, -Daide.license=..., or "
                            + userHomePath()
                            + ". The config.json 'license:' value is ignored."
            );
        }

        try {
            char[] chars = System.console().readPassword("Account key: ");
            String text = chars == null ? null : new String(chars).trim();
            if (chars != null) {
                Arrays.fill(chars, '\u0000');
            }

            return text;
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to read license from console: " + ex.getMessage(), ex);
        }
    }

    private static SecretKeySpec deriveMachineKey(Path path, String text, byte[] bytes, int count) throws GeneralSecurityException {
        String textAlt = "AideObfuscator local license wrap v1\u0000"
                + normalizeTextOrCheckBlankSecondary(text)
                + "\u0000"
                + System.getProperty("user.name", "")
                + "\u0000"
                + System.getProperty("user.home", "")
                + "\u0000"
                + System.getProperty("os.name", "")
                + "\u0000"
                + path.toAbsolutePath().normalize();
        char[] chars = textAlt.toCharArray();
        byte[] bytesAlt = null;

        try {
            PBEKeySpec pBEKeySpec = new PBEKeySpec(chars, bytes, count, 256);
            bytesAlt = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(pBEKeySpec).getEncoded();
            return new SecretKeySpec(bytesAlt, "AES");
        } finally {
            Arrays.fill(chars, '\u0000');
            if (bytesAlt != null) {
                Arrays.fill(bytesAlt, (byte) 0);
            }
        }
    }

    private static byte[] encodeBytePayload(DataInputStream dataInputStream, int count, int countAlt, String text) throws IOException {
        int countNext = dataInputStream.readUnsignedByte();
        if (countNext >= count && countNext <= countAlt) {
            byte[] bytes = dataInputStream.readNBytes(countNext);
            if (bytes.length != countNext) {
                throw new IOException(text + " is truncated");
            } else {
                return bytes;
            }
        } else {
            throw new IOException(text + " length is invalid");
        }
    }

    private static boolean hasBinaryMagic(byte[] data) {
        if (data != null && data.length >= BINARY_MAGIC.length + 1) {
            for (int idx = 0; idx < BINARY_MAGIC.length; idx++) {
                if (data[idx] != BINARY_MAGIC[idx]) {
                    return false;
                }
            }

            return true;
        } else {
            return false;
        }
    }

    private static String decodeHtmlEntities(String text) {
        if (text != null && !text.isEmpty()) {
            StringBuilder out = new StringBuilder(text.length() + 16);

            for (int idx = 0; idx < text.length(); idx++) {
                char ch = text.charAt(idx);
                switch (ch) {
                    case '"':
                        out.append("&quot;");
                        break;
                    case '&':
                        out.append("&amp;");
                        break;
                    case '\'':
                        out.append("&#39;");
                        break;
                    case '<':
                        out.append("&lt;");
                        break;
                    case '>':
                        out.append("&gt;");
                        break;
                    default:
                        out.append(ch);
                }
            }

            return out.toString();
        } else {
            return "";
        }
    }

    private static Optional<String> readStoredLicenseText(String text) {
        Path path = resolvePath();
        if (Files.isRegularFile(path) && !Files.isRegularFile(userHomePath())) {
            String textAlt = licenseFileName(path);
            if (checkThresholdOrCondition(textAlt) && !isPlaceholderKey(textAlt)) {
                AideLogger.warn("Migrating legacy plaintext license store {} to encrypted {}.", path, userHomePath());
                saveLicenseStore(userHomePath(), textAlt.trim(), text);

                try {
                    Files.deleteIfExists(path);
                } catch (IOException ioEx) {
                    AideLogger.warn("Failed to remove legacy plaintext store {}: {}", path, ioEx.getMessage());
                }

                return Optional.of(textAlt.trim());
            } else {
                return Optional.empty();
            }
        } else {
            return Optional.empty();
        }
    }

    private static char normaliseChar(char ch) {
        return switch (ch) {
            case '"' -> '"';
            case '/' -> '/';
            case '\\' -> '\\';
            case 'n' -> '\n';
            case 'r' -> '\r';
            case 't' -> '\t';
            default -> ch;
        };
    }

    private static LicenseFileStore.LicenseParseResult checkPayloadVersion(byte[] data) {
        try (DataInputStream dataIn = new DataInputStream(new ByteArrayInputStream(data))) {
            int count = dataIn.readUnsignedByte();
            if (count != 1) {
                return LicenseFileStore.LicenseParseResult.makeEmptyLicenseResult("unsupported license payload version");
            }

            dataIn.readLong();
            int countAlt = dataIn.readUnsignedShort();
            if (countAlt <= 0 || countAlt > 4096) {
                return LicenseFileStore.LicenseParseResult.makeEmptyLicenseResult("license payload length is invalid");
            }

            byte[] bytes = dataIn.readNBytes(countAlt);
            if (bytes.length != countAlt) {
                return LicenseFileStore.LicenseParseResult.makeEmptyLicenseResult("license payload is truncated");
            }

            String text = new String(bytes, StandardCharsets.UTF_8);
            return !checkThresholdOrCondition(text) ? LicenseFileStore.LicenseParseResult.makeEmptyLicenseResult("license payload is empty") : LicenseFileStore.LicenseParseResult.resolveLicenseParseResult(text.trim());
        } catch (Exception ex) {
            return LicenseFileStore.LicenseParseResult.makeEmptyLicenseResult("license payload is invalid");
        }
    }

    private static byte[] requireNonEmpty(String text, String textAlt) {
        if (!checkThresholdOrCondition(text)) {
            throw new IllegalArgumentException(textAlt + " is empty");
        } else {
            return Base64.getDecoder().decode(text);
        }
    }

    private static String normalizeTextOrCheckBlankAlt(String text) {
        return text == null ? "" : text.trim();
    }

    public static Path resolvePath() {
        String text = System.getProperty("user.home");
        if (text == null || text.isEmpty()) {
            text = ".";
        }

        return Paths.get(text, ".aide.json");
    }

    private static String encodeBase64(byte[] data) {
        return Base64.getEncoder().encodeToString(data);
    }

    private static byte[] randomBytes(int count) {
        byte[] bytes = new byte[count];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    public static String readLicenseFromEnv(String text) {
        String textAlt = requireHardwareId(text);
        String textNext = System.getenv("AIDE_LICENSE");
        if (checkThresholdOrCondition(textNext) && !isPlaceholderKey(textNext)) {
            AideLogger.info("License loaded from AIDE_LICENSE env var.");
            return textNext.trim();
        } else {
            String textCur = System.getProperty("aide.license");
            if (checkThresholdOrCondition(textCur) && !isPlaceholderKey(textCur)) {
                AideLogger.info("License loaded from -Daide.license system property.");
                return textCur.trim();
            } else {
                Path path = userHomePath();
                LicenseFileStore.LicenseParseResult licenseParseResult = decryptLicenseFile(path, textAlt);
                if (checkThresholdOrCondition(licenseParseResult.license())) {
                    AideLogger.info("License loaded from {}.", path);
                    return licenseParseResult.license().trim();
                } else {
                    Optional optional = readStoredLicenseText(textAlt);
                    return optional.isPresent() ? (String) optional.get() : normalizeTextOrCheckBlank(path, textAlt, licenseParseResult.message());
                }
            }
        }
    }

    private static String normalizeTextOrCheckBlankSecondary(String text) {
        return text == null ? "" : text.trim().toLowerCase(Locale.ROOT);
    }

    private static String renderNoLicenseHtml(String text, int count) {
        if (GraphicsEnvironment.isHeadless()) {
            return null;
        }

        try {
            JPasswordField jPasswordField = new JPasswordField(34);
            JPanel jPanel = new JPanel(new BorderLayout(0, 8));
            String textAlt = checkThresholdOrCondition(text) ? text.trim() : "No usable local license was found.";
            jPanel.add(new JLabel("<html><body style='width:360px'>" + decodeHtmlEntities(textAlt) + "<br><br>Please enter your AIDE account key:</body></html>"), "North");
            jPanel.add(jPasswordField, "Center");
            int countAlt = JOptionPane.showConfirmDialog(null, jPanel, "AIDE License Verification", 2, -1);
            if (countAlt != 0) {
                throw new IllegalStateException("License input cancelled by user.");
            }

            char[] chars = jPasswordField.getPassword();

            try {
                return chars == null ? "" : new String(chars).trim();
            } finally {
                if (chars != null) {
                    Arrays.fill(chars, '\u0000');
                }
            }
        } catch (HeadlessException ex) {
            return null;
        }
    }

    private static String requireHardwareId(String text) {
        if (!checkThresholdOrCondition(text)) {
            throw new IllegalStateException("Hardware ID is required before reading " + userHomePath() + ".");
        } else {
            return text.trim();
        }
    }

    private static void saveLicenseStore(Path path, String text, String textAlt) {
        try {
            Path pathAlt = path.getParent();
            if (pathAlt != null && !Files.exists(pathAlt)) {
                Files.createDirectories(pathAlt);
            }

            byte[] bytes = randomBytes(16);
            byte[] bytesAlt = randomBytes(12);
            int count = 140000 + RANDOM.nextInt(45001);
            byte[] bytesNext = validateLicenseLength(text);
            byte[] bytesCur = aesGcmTransform(1, bytesNext, path, textAlt, bytes, bytesAlt, encodeBytePayload(count, bytes, bytesAlt), count);
            byte[] bytesPrev = validateCipherLength(count, bytes, bytesAlt, bytesCur);
            Files.write(path, bytesPrev, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE);
            warnPosixPermissions(path);
            AideLogger.success("License saved to " + path + " (machine-bound encrypted store).");
        } catch (Exception ex) {
            AideLogger.warn("Failed to persist encrypted license to {}: {}", path, ex.getMessage());
        }
    }

    private static byte[] encodeBytePayload(int count, byte[] data, byte[] dataAlt) {
        ByteArrayOutputStream byteOut = new ByteArrayOutputStream(64);

        try (DataOutputStream dataOut = new DataOutputStream(byteOut)) {
            dataOut.write(BINARY_MAGIC);
            dataOut.writeByte(2);
            dataOut.writeInt(count);
            dataOut.writeByte(data.length);
            dataOut.write(data);
            dataOut.writeByte(dataAlt.length);
            dataOut.write(dataAlt);
        } catch (IOException ioEx) {
            throw new IllegalStateException("failed to build license envelope AAD", ioEx);
        }

        return byteOut.toByteArray();
    }

    public static void installLicenseFromText(String text, String textAlt) {
        if (checkThresholdOrCondition(text)) {
            String textNext = requireHardwareId(textAlt);
            Path path = userHomePath();
            LicenseFileStore.LicenseParseResult licenseParseResult = decryptLicenseFile(path, textNext);
            if (text.equals(normalizeTextOrCheckBlankAlt(licenseParseResult.license()))) {
                logRemovedLicense(path);
            } else {
                Path pathAlt = resolvePath();
                String textCur = licenseFileName(pathAlt);
                if (text.equals(normalizeTextOrCheckBlankAlt(textCur))) {
                    logRemovedLicense(pathAlt);
                }
            }
        }
    }

    static Map<String, String> normalizeTextOrCheckBlank(String text) {
        HashMap map = new HashMap();
        if (text == null) {
            return map;
        }

        String textAlt = text.trim();
        if (textAlt.startsWith("{") && textAlt.endsWith("}")) {
            textAlt = textAlt.substring(1, textAlt.length() - 1).trim();
            int intCount = 0;

            while (intCount < textAlt.length()) {
                while (intCount < textAlt.length() && (Character.isWhitespace(textAlt.charAt(intCount)) || textAlt.charAt(intCount) == ',')) {
                    intCount++;
                }

                if (intCount >= textAlt.length() || textAlt.charAt(intCount) != '"') {
                    break;
                }

                intCount++;
                StringBuilder out = new StringBuilder();

                while (intCount < textAlt.length() && textAlt.charAt(intCount) != '"') {
                    if (textAlt.charAt(intCount) == '\\' && intCount + 1 < textAlt.length()) {
                        out.append(normaliseChar(textAlt.charAt(intCount + 1)));
                        intCount += 2;
                    } else {
                        out.append(textAlt.charAt(intCount++));
                    }
                }

                if (intCount >= textAlt.length()) {
                    break;
                }

                intCount++;

                while (intCount < textAlt.length() && Character.isWhitespace(textAlt.charAt(intCount))) {
                    intCount++;
                }

                if (intCount >= textAlt.length() || textAlt.charAt(intCount) != ':') {
                    break;
                }

                intCount++;

                while (intCount < textAlt.length() && Character.isWhitespace(textAlt.charAt(intCount))) {
                    intCount++;
                }

                if (intCount >= textAlt.length() || textAlt.charAt(intCount) != '"') {
                    break;
                }

                intCount++;
                StringBuilder sb = new StringBuilder();

                while (intCount < textAlt.length() && textAlt.charAt(intCount) != '"') {
                    if (textAlt.charAt(intCount) == '\\' && intCount + 1 < textAlt.length()) {
                        sb.append(normaliseChar(textAlt.charAt(intCount + 1)));
                        intCount += 2;
                    } else {
                        sb.append(textAlt.charAt(intCount++));
                    }
                }

                if (intCount >= textAlt.length()) {
                    break;
                }

                intCount++;
                map.put(out.toString(), sb.toString());
            }

            return map;
        } else {
            return map;
        }
    }

    private static boolean isPlaceholderKey(String text) {
        return text != null && "YOUR_LICENSE_KEY_HERE".equalsIgnoreCase(text.trim());
    }

    private static LicenseFileStore.LicenseParseResult parseLicenseMagic(Path path, String text, String textAlt) {
        try {
            Map map = normalizeTextOrCheckBlank(textAlt);
            if (!"AIDE-LIC".equals(map.get("magic"))) {
                return LicenseFileStore.LicenseParseResult.makeEmptyLicenseResult("unsupported license file format");
            }

            if (!"1".equals(map.get("version"))) {
                return LicenseFileStore.LicenseParseResult.makeEmptyLicenseResult("unsupported license file version");
            }

            if ("AES-256-GCM".equals(map.get("cipher")) && "PBKDF2WithHmacSHA256".equals(map.get("kdf"))) {
                if (!String.valueOf(120000).equals(map.get("iterations"))) {
                    return LicenseFileStore.LicenseParseResult.makeEmptyLicenseResult("unsupported license file KDF iteration count");
                }

                String textNext = sha256Bytes(normalizeTextOrCheckBlankSecondary(text));
                String textCur = normalizeTextOrCheckBlankAlt((String) map.get("hwid_sha256"));
                if (!MessageDigest.isEqual(textNext.getBytes(StandardCharsets.UTF_8), textCur.getBytes(StandardCharsets.UTF_8))) {
                    return LicenseFileStore.LicenseParseResult.makeEmptyLicenseResult("license file is bound to a different machine");
                }

                String textPrev = normalizeTextOrCheckBlankAlt((String) map.get("salt"));
                String textExtra = normalizeTextOrCheckBlankAlt((String) map.get("iv"));
                byte[] bytes = requireNonEmpty(textPrev, "salt");
                byte[] bytesAlt = requireNonEmpty(textExtra, "iv");
                byte[] bytesNext = requireNonEmpty(normalizeTextOrCheckBlankAlt((String) map.get("ciphertext")), "ciphertext");
                byte[] bytesCur = encodeBytePayload(2, bytesNext, path, text, bytes, bytesAlt, buildLicenseHeader(textCur, textPrev, textExtra));
                Map mapAlt = normalizeTextOrCheckBlank(new String(bytesCur, StandardCharsets.UTF_8));
                String textWork = (String) mapAlt.get("license");
                return !checkThresholdOrCondition(textWork) ? LicenseFileStore.LicenseParseResult.makeEmptyLicenseResult("license payload is empty") : LicenseFileStore.LicenseParseResult.resolveLicenseParseResult(textWork.trim());
            } else {
                return LicenseFileStore.LicenseParseResult.makeEmptyLicenseResult("unsupported license file crypto suite");
            }
        } catch (Exception ex) {
            return LicenseFileStore.LicenseParseResult.makeEmptyLicenseResult("decrypt failed or file was tampered with");
        }
    }

    public static String composeHardwareId(String text, String textAlt) {
        return normalizeTextOrCheckBlank(userHomePath(), requireHardwareId(text), textAlt);
    }

    public static Path userHomePath() {
        String text = System.getProperty("user.home");
        if (text == null || text.isEmpty()) {
            text = ".";
        }

        return Paths.get(text, "aide.lic");
    }

    private static boolean checkThresholdOrCondition(String text) {
        return text != null && !text.trim().isEmpty();
    }

    private static String licenseFileName(Path path) {
        if (!Files.isRegularFile(path)) {
            return "";
        }

        try {
            Map map = normalizeTextOrCheckBlank(Files.readString(path, StandardCharsets.UTF_8));
            return (String) map.get("license");
        } catch (IOException ioEx) {
            AideLogger.warn("Failed to read legacy license store {}: {}", path, ioEx.getMessage());
            return "";
        }
    }

    private record LicenseParseResult(String license, String message) {
        static LicenseFileStore.LicenseParseResult resolveLicenseParseResult(String text) {
            return new LicenseFileStore.LicenseParseResult(text, "");
        }

        static LicenseFileStore.LicenseParseResult makeEmptyLicenseResult(String text) {
            return new LicenseFileStore.LicenseParseResult("", text);
        }

        static LicenseFileStore.LicenseParseResult resolveLicenseParseResult() {
            return new LicenseFileStore.LicenseParseResult("", "");
        }

    }

}
