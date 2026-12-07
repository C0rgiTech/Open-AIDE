package dev.aide.license;

import org.jetbrains.annotations.NotNull;

import javax.net.ssl.*;
import java.io.*;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Map.Entry;
import java.util.stream.Collectors;

public class LicenseApiClient {
    public static final String DEFAULT_API_URL = "https://www.aide.wiki/api.php";
    private static final int DEFAULT_TIMEOUT = 10000;
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String RESPONSE_PUBLIC_KEY_DER_B64 = "MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAljwPF6UyYSkH7RAE1KDKtETSeUJJtY2qVOoGQQeLLWb6+7dglTf8teWzE9QYWSTzzeGAUUFB7tt6tDOvOApmu/iu0iQYtY2oYLbtEaB7z8EeaOaWWQ8HiDsBZqystmeMLQO0a+OYsi+A0pT+xEJ+7btl7m3op9hc9qhukbZBYeZZL6bbAfys1mkKLOKBTSOdZeQT3MmQjvFNVSvKi/+E6ZTvS0bcs/tRFI06S91wpksuVkgAapUAkiP22nrzx831Ef2JFJFkRElnDXEueSxCJivSykYc6hf3E2hbHwvwNi6uk2nZNAhm8D4GTGWTdcjNTZT8aTM2x9qcEYbygFL0NrxxNXBwOJO36UbO6XASRNgtuaU5qjlXcbyn01qBL5vMvlnlVe/RFQonAl+4xb+pmjLvnNS801cDdsRihRoIVED3Rlcpe1y5AbJc5C6udZsm3dHkpzm7x53M+RTqUvkDsF+QExEPdQ7UhEDHm48qbVjaUs4y/uM7f3+ZOzjYioXxAgMBAAE=";
    private static final String CLIENT_PROTOCOL = "aide-license-v4";
    private static final String RESPONSE_SIGNATURE_ALG = "SHA256withRSA";
    private final int indexOrCountSecondary;
    private final boolean flag;
    private final String nameOrTag;
    private final int indexOrCount;
    private HostnameVerifier stateValue;
    private SSLContext stateValueSecondary;

    public LicenseApiClient(int count) {
        this(count, "https://www.aide.wiki/api.php", 10000, false);
    }

    public LicenseApiClient(int count, String text, String textAlt, int countAlt) {
        this(count, textAlt, countAlt * 1000, false);
    }

    public LicenseApiClient(int count, String text, int countAlt) {
        this(count, text, countAlt * 1000, false);
    }

    public LicenseApiClient(int count, String text, String textAlt, int countAlt, boolean flag) {
        this(count, textAlt, countAlt, flag);
    }

    public LicenseApiClient(int count, String text, int countAlt, boolean flag) {
        this.indexOrCount = count;
        this.nameOrTag = text != null && !text.trim().isEmpty() ? text.trim() : "https://www.aide.wiki/api.php";
        this.indexOrCountSecondary = countAlt > 0 ? countAlt : 10000;
        this.flag = flag;
        if (flag) {
            this.computeProcessTargetItem();
        }
    }

    public LicenseApiClient(int count, String text) {
        this(count, "https://www.aide.wiki/api.php", 10000, false);
    }

    private static String parseLicenseV4(String text, int count, int countAlt, String textAlt, String text2, String text3, String text4, String text5, String text6, String text7, String text8, boolean flag, String text9, String text10, String text11) {
        return "aide-license-v4".equalsIgnoreCase(text)
                ? renderTextBlock(
                "code",
                String.valueOf(count),
                "time",
                String.valueOf(countAlt),
                "check",
                textAlt,
                "protocol",
                "aide-license-v4",
                "kami",
                text2,
                "vip",
                text3,
                "session_token",
                text4,
                "encrypt_key",
                text5,
                "nonce",
                text6,
                "server_nonce",
                text7,
                "version",
                text8,
                "force_update",
                flag ? "1" : "0",
                "app_data",
                text9,
                "product_code",
                text10,
                "membership_type",
                text11
        )
                : renderTextBlock(
                "code",
                String.valueOf(count),
                "time",
                String.valueOf(countAlt),
                "check",
                textAlt,
                "kami",
                text2,
                "vip",
                text3,
                "session_token",
                text4,
                "encrypt_key",
                text5,
                "nonce",
                text6,
                "server_nonce",
                text7
        );
    }

    public static LicenseApiClient copyWithDefaults(int count, String text, String textAlt, int countAlt) {
        return new LicenseApiClient(count, textAlt, countAlt, true);
    }

    private static boolean scanCharactersWithBudget(String text, String textAlt) {
        if (text != null && textAlt != null && text.length() == textAlt.length()) {
            int intCount = 0;

            for (int idx = 0; idx < text.length(); idx++) {
                intCount |= text.charAt(idx) ^ textAlt.charAt(idx);
            }

            return intCount == 0;
        } else {
            return false;
        }
    }

    private static boolean verifyRsaSignature(String text, String textAlt) {
        try {
            byte[] bytes = Base64.getDecoder()
                    .decode(
                            "MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAljwPF6UyYSkH7RAE1KDKtETSeUJJtY2qVOoGQQeLLWb6+7dglTf8teWzE9QYWSTzzeGAUUFB7tt6tDOvOApmu/iu0iQYtY2oYLbtEaB7z8EeaOaWWQ8HiDsBZqystmeMLQO0a+OYsi+A0pT+xEJ+7btl7m3op9hc9qhukbZBYeZZL6bbAfys1mkKLOKBTSOdZeQT3MmQjvFNVSvKi/+E6ZTvS0bcs/tRFI06S91wpksuVkgAapUAkiP22nrzx831Ef2JFJFkRElnDXEueSxCJivSykYc6hf3E2hbHwvwNi6uk2nZNAhm8D4GTGWTdcjNTZT8aTM2x9qcEYbygFL0NrxxNXBwOJO36UbO6XASRNgtuaU5qjlXcbyn01qBL5vMvlnlVe/RFQonAl+4xb+pmjLvnNS801cDdsRihRoIVED3Rlcpe1y5AbJc5C6udZsm3dHkpzm7x53M+RTqUvkDsF+QExEPdQ7UhEDHm48qbVjaUs4y/uM7f3+ZOzjYioXxAgMBAAE="
                    );
            PublicKey publicKey = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(bytes));
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initVerify(publicKey);
            signature.update(text.getBytes(StandardCharsets.UTF_8));
            return signature.verify(Base64.getDecoder().decode(textAlt));
        } catch (Exception ex) {
            return false;
        }
    }

    private static String toHexLower() {
        byte[] bytes = new byte[18];
        RANDOM.nextBytes(bytes);
        StringBuilder out = new StringBuilder(bytes.length * 2);

        for (byte bVal : bytes) {
            out.append(String.format("%02x", bVal & 255));
        }

        return out.toString();
    }

    private static String renderTextBlock(String... strings) {
        StringBuilder out = new StringBuilder();

        for (byte idx = 0; idx + 1 < strings.length; idx += 2) {
            if (out.length() > 0) {
                out.append('\n');
            }

            String text = strings[idx + 1] == null ? "" : strings[idx + 1].replace("\r", "").replace("\n", "");
            out.append(strings[idx]).append('=').append(text);
        }

        return out.toString();
    }

    private int computeIntResult(String text) {
        boolean booleanFlag = false;
        boolean flagAlt = false;

        for (int idx = 0; idx < text.length(); idx++) {
            char ch = text.charAt(idx);
            if (flagAlt) {
                flagAlt = false;
            } else if (ch == '\\' && booleanFlag) {
                flagAlt = true;
            } else if (ch == '"') {
                booleanFlag = !booleanFlag;
            } else if (ch == ':' && !booleanFlag) {
                return idx;
            }
        }

        return -1;
    }

    private void computeProcessTargetItem() {
        try {
            TrustManager[] trustManagerArray = new TrustManager[]{new X509TrustManager() {
                @Override
                public X509Certificate[] getAcceptedIssuers() {
                    return new X509Certificate[0];
                }

                @Override
                public void checkClientTrusted(X509Certificate[] x509CertificateArray, String text) {
                }

                @Override
                public void checkServerTrusted(X509Certificate[] x509CertificateArrayAlt, String textAlt) {
                }
            }};
            this.stateValueSecondary = SSLContext.getInstance("TLS");
            this.stateValueSecondary.init(null, trustManagerArray, new SecureRandom());
            this.stateValue = (textNext, sSLSession) -> true;
        } catch (Exception ex) {
            System.err.println("[AideAuth] insecure SSL setup failed: " + ex.getMessage());
        }
    }

    public LicenseApiClient.LicenseServerResponse resolveLicenseServerResponse(String text, String textAlt, int count) {
        if (text != null && !text.trim().isEmpty()) {
            if (textAlt != null && !textAlt.trim().isEmpty()) {
                Exception ex = null;
                int intBound = Math.max(1, count);

                for (int idx = 0; idx < intBound; idx++) {
                    String textNext = toHexLower();

                    try {
                        Map map = this.kamiFieldMap("kmlogon", text.trim(), textAlt.trim(), textNext);
                        String textCur = this.formatOutputText(map);
                        return this.applyCrypto(textCur, textAlt.trim(), textNext);
                    } catch (Exception exAlt) {
                        ex = exAlt;
                        System.err.println("[AideAuth] request failed (" + (idx + 1) + "/" + intBound + "): " + exAlt.getMessage());
                        if (idx < intBound - 1) {
                            try {
                                Thread.sleep(500L * (idx + 1));
                            } catch (InterruptedException interruptEx) {
                                Thread.currentThread().interrupt();
                                break;
                            }
                        }
                    }
                }

                return LicenseApiClient.LicenseServerResponse.createEmptyDescriptor(500, "Network request failed: " + (ex == null ? "unknown" : ex.getMessage()), textAlt);
            } else {
                return LicenseApiClient.LicenseServerResponse.createEmptyDescriptor(154, "Hardware ID is empty", textAlt);
            }
        } else {
            return LicenseApiClient.LicenseServerResponse.createEmptyDescriptor(148, "Account key is empty", textAlt);
        }
    }

    private LicenseApiClient.LicenseServerResponse applyCrypto(String textAlt, String text2, String text3) {
        try {
            Map map = this.isWikiApiUrl(textAlt);
            int count = this.parseIntOrZero((String) map.get("code"), -1);
            String textNext = (java.lang.String) map.getOrDefault("check", "");
            int countAlt = this.parseIntOrZero((String) map.get("time"), 0);
            String textCur = (java.lang.String) map.getOrDefault("protocol", "aide-license-v3");
            String textPrev = (java.lang.String) map.getOrDefault("signature", "");
            String textExtra = (java.lang.String) map.getOrDefault("signature_alg", "");
            Map mapAlt = this.isWikiApiUrl((String) map.get("msg"));
            String textWork = (java.lang.String) mapAlt.getOrDefault("kami", "");
            String textTemp = (java.lang.String) mapAlt.getOrDefault("vip", "0");
            String textSub = this.extractServerErrorMessage((String) map.get("msg"));
            String text = "";
            boolean booleanFlag = false;
            String textInner = "";
            String textOuter = "";
            String signatureToken = "";
            String textFirst = "";
            String textSecond = "";
            String textThird = "";
            String textFourth = "";
            String textFifth = "";
            boolean flagAlt = false;
            String textSixth = (String) mapAlt.get("data");
            if (textSixth != null && textSixth.startsWith("{") && textSixth.endsWith("}")) {
                Map mapNext = this.isWikiApiUrl(textSixth);
                textInner = (String) mapNext.getOrDefault("session_token", "");
                textOuter = (String) mapNext.getOrDefault("encrypt_key", "");
                text = (String) mapNext.getOrDefault("version", "");
                booleanFlag = "true".equalsIgnoreCase((java.lang.String) mapNext.getOrDefault("force_update", "false")) || "1".equals(mapNext.getOrDefault("force_update", "0"));
                signatureToken = (String) mapNext.getOrDefault("app_data", "");
                textThird = (String) mapNext.getOrDefault("product_code", "");
                textFourth = (String) mapNext.getOrDefault("membership_type", "");
                textFifth = (String) mapNext.getOrDefault("membership_name", "");
                textFirst = (String) mapNext.getOrDefault("nonce", "");
                textSecond = (String) mapNext.getOrDefault("server_nonce", "");
                textSub = signatureToken;
            }

            if (count == 200 && !scanCharactersWithBudget(textNext, text2)) {
                return LicenseApiClient.LicenseServerResponse.createEmptyDescriptor(-3, "Response hardware ID mismatch", text2);
            }

            if (count == 200) {
                if (textPrev.isEmpty()) {
                    return LicenseApiClient.LicenseServerResponse.createEmptyDescriptor(-2, "Server response signature is missing", text2);
                }

                if (!"RSA-SHA256".equalsIgnoreCase(textExtra) && !"SHA256withRSA".equalsIgnoreCase(textExtra)) {
                    return LicenseApiClient.LicenseServerResponse.createEmptyDescriptor(-2, "Server response signature algorithm is invalid", text2);
                }

                if (!scanCharactersWithBudget(text3, textFirst)) {
                    return LicenseApiClient.LicenseServerResponse.createEmptyDescriptor(-2, "Response nonce mismatch", text2);
                }

                String textSeventh = parseLicenseV4(textCur, count, countAlt, textNext, textWork, textTemp, textInner, textOuter, textFirst, textSecond, text, booleanFlag, signatureToken, textThird, textFourth);
                flagAlt = verifyRsaSignature(textSeventh, textPrev);
                if (!flagAlt) {
                    return LicenseApiClient.LicenseServerResponse.createEmptyDescriptor(-2, "Server response signature is invalid", text2);
                }
            }

            return new LicenseApiClient.LicenseServerResponse(count == 200, count, textSub, textTemp, text2, textNext, countAlt, text, booleanFlag, textInner, textOuter, signatureToken, flagAlt, textSecond, textThird, textFourth, textFifth, textCur);
        } catch (Exception ex) {
            return LicenseApiClient.LicenseServerResponse.createEmptyDescriptor(-1, "Failed to parse response: " + ex.getMessage(), text2);
        }
    }

    private String nullLiteral(String text) {
        if (text == null) {
            return "";
        }

        text = text.trim();
        if ("null".equals(text)) {
            return "";
        }

        if ((text.startsWith("\"") && text.endsWith("\"") || text.startsWith("'") && text.endsWith("'")) && text.length() >= 2) {
            text = text.substring(1, text.length() - 1);
        }

        return this.normalizeTextOrCheckBlank(text);
    }

    private String normalizeTextOrCheckBlank(String text) {
        if (text != null && !text.isEmpty()) {
            StringBuilder out = new StringBuilder(text.length());
            boolean booleanFlag = false;

            for (int idx = 0; idx < text.length(); idx++) {
                char ch = text.charAt(idx);
                if (booleanFlag) {
                    switch (ch) {
                        case '"':
                            out.append('"');
                            break;
                        case '/':
                            out.append('/');
                            break;
                        case '\\':
                            out.append('\\');
                            break;
                        case 'b':
                            out.append('\b');
                            break;
                        case 'f':
                            out.append('\f');
                            break;
                        case 'n':
                            out.append('\n');
                            break;
                        case 'r':
                            out.append('\r');
                            break;
                        case 't':
                            out.append('\t');
                            break;
                        default:
                            out.append(ch);
                    }

                    booleanFlag = false;
                } else if (ch == '\\') {
                    booleanFlag = true;
                } else {
                    out.append(ch);
                }
            }

            if (booleanFlag) {
                out.append('\\');
            }

            return out.toString();
        } else {
            return text == null ? "" : text;
        }
    }

    public boolean checkThresholdOrCondition() {
        // Restored from the original bytecode (token 4976059243429359789L -> 1):
        // non-zero means the guarded feature is present in this build.
        return true;
    }

    private String formatOutputText(Map<String, String> map) throws Exception {
        byte[] utfBytes = this.formatOutputTextAlt(map).getBytes(StandardCharsets.UTF_8);
        HttpURLConnection httpURLConnection = this.resolveHttpURLConnection();
        httpURLConnection.setConnectTimeout(this.indexOrCountSecondary);
        httpURLConnection.setReadTimeout(this.indexOrCountSecondary);
        httpURLConnection.setRequestMethod("POST");
        httpURLConnection.setDoOutput(true);
        httpURLConnection.setUseCaches(false);
        httpURLConnection.setInstanceFollowRedirects(false);
        httpURLConnection.setRequestProperty("User-Agent", "AideAuthClient/3.0");
        httpURLConnection.setRequestProperty("Accept", "application/json");
        httpURLConnection.setRequestProperty("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8");
        httpURLConnection.setRequestProperty("Content-Length", String.valueOf(utfBytes.length));

        try (OutputStream outStream = httpURLConnection.getOutputStream()) {
            outStream.write(utfBytes);
        }

        int count = httpURLConnection.getResponseCode();
        InputStream inStream = count >= 400 ? httpURLConnection.getErrorStream() : httpURLConnection.getInputStream();
        String text = "";
        if (inStream != null) {
            try (BufferedReader bufferedReader = new BufferedReader(new InputStreamReader(inStream, StandardCharsets.UTF_8))) {
                text = bufferedReader.lines().collect(Collectors.joining("\n"));
            }
        }

        httpURLConnection.disconnect();
        if (count >= 200 && count < 300) {
            return text;
        } else {
            throw new IOException("HTTP " + count + ": " + text);
        }
    }

    private String extractServerErrorMessage(String text) {
        Map map = this.isWikiApiUrl(text);
        String textAlt = (String) map.get("data");
        return textAlt != null && !textAlt.isEmpty() ? textAlt : "Unknown error";
    }

    public LicenseApiClient.LicenseStatusResult validateAccountKeyOnline(String text, String textAlt, int countAlt, String text2) {
        if (text == null || text.trim().isEmpty()) {
            return new LicenseApiClient.LicenseStatusResult(false, 148, "Account key is empty");
        }

        if (textAlt == null || textAlt.trim().isEmpty()) {
            return new LicenseApiClient.LicenseStatusResult(false, 154, "Hardware ID is empty");
        }

        if (countAlt <= 0) {
            return new LicenseApiClient.LicenseStatusResult(false, 154, "Invalid class count");
        }

        String textNext = toHexLower();

        try {
            Map map = this.kamiFieldMap("upload_stats", text.trim(), textAlt.trim(), textNext);
            map.put("class_count", String.valueOf(countAlt));
            map.put("session_token", text2 != null ? text2 : "");
            String textCur = this.formatOutputText(map);
            Map mapAlt = this.isWikiApiUrl(textCur);
            int count = this.parseIntOrZero((String) mapAlt.get("code"), -1);
            String textPrev = this.extractServerErrorMessage((String) mapAlt.get("msg"));
            return new LicenseApiClient.LicenseStatusResult(count == 200, count, textPrev);
        } catch (Exception ex) {
            return new LicenseApiClient.LicenseStatusResult(false, 500, ex.getMessage());
        }
    }

    private Map<String, String> isWikiApiUrl(String text) {
        HashMap map = new HashMap();
        if (text != null && !text.trim().isEmpty()) {
            text = text.trim();
            if (text.startsWith("{") && text.endsWith("}")) {
                String len = text.substring(1, text.length() - 1).trim();
                if (len.isEmpty()) {
                    return map;
                }

                int intCount = 0;
                int count = 0;
                boolean booleanFlag = false;
                boolean flagAlt = false;

                for (int idx = 0; idx < len.length(); idx++) {
                    char ch = len.charAt(idx);
                    if (flagAlt) {
                        flagAlt = false;
                    } else if (ch == '\\' && booleanFlag) {
                        flagAlt = true;
                    } else if (ch == '"') {
                        booleanFlag = !booleanFlag;
                    } else if (!booleanFlag) {
                        if (ch == '{' || ch == '[') {
                            intCount++;
                        } else if (ch == '}' || ch == ']') {
                            intCount--;
                        } else if (ch == ',' && intCount == 0) {
                            this.computeProcessTargetItem(len.substring(count, idx).trim(), map);
                            count = idx + 1;
                        }
                    }
                }

                String textAlt = len.substring(count).trim();
                if (!textAlt.isEmpty()) {
                    this.computeProcessTargetItem(textAlt, map);
                }

                return map;
            } else {
                return map;
            }
        } else {
            return map;
        }
    }

    private Map<String, String> kamiFieldMap(String text, String textAlt, String textNext, String textCur) {
        LinkedHashMap map = new LinkedHashMap();
        map.put("api", text);
        map.put("app", String.valueOf(this.indexOrCount));
        map.put("kami", textAlt != null ? textAlt : "");
        map.put("markcode", textNext != null ? textNext : "");
        map.put("ts", String.valueOf(System.currentTimeMillis() / 1000L));
        map.put("nonce", textCur != null ? textCur : "");
        map.put("client_protocol", "aide-license-v4");
        return map;
    }

    private HttpURLConnection resolveHttpURLConnection() throws IOException {
        URL uRL = new URL(this.nameOrTag);
        HttpURLConnection httpURLConnection = (HttpURLConnection) uRL.openConnection();
        if (httpURLConnection instanceof HttpsURLConnection && this.flag && this.stateValueSecondary != null) {
            HttpsURLConnection httpsURLConnection = (HttpsURLConnection) httpURLConnection;
            httpsURLConnection.setSSLSocketFactory(this.stateValueSecondary.getSocketFactory());
            httpsURLConnection.setHostnameVerifier(this.stateValue);
        }

        return httpURLConnection;
    }

    public LicenseApiClient.LicenseServerResponse resolveLicenseServerResponse(String text, String textAlt) {
        return this.resolveLicenseServerResponse(text, textAlt, 1);
    }

    private String formatOutputTextAlt(Map<String, String> map) throws IOException {
        StringBuilder out = new StringBuilder();

        for (Entry entry : map.entrySet()) {
            if (out.length() > 0) {
                out.append('&');
            }

            out.append(URLEncoder.encode((String) entry.getKey(), StandardCharsets.UTF_8));
            out.append('=');
            out.append(URLEncoder.encode(entry.getValue() == null ? "" : (String) entry.getValue(), StandardCharsets.UTF_8));
        }

        return out.toString();
    }

    private void computeProcessTargetItem(String text, Map<String, String> map) {
        int count = this.computeIntResult(text);
        if (count >= 0) {
            String textAlt = this.nullLiteral(text.substring(0, count).trim());
            String textNext = text.substring(count + 1).trim();
            if ((!textNext.startsWith("{") || !textNext.endsWith("}")) && (!textNext.startsWith("[") || !textNext.endsWith("]"))) {
                map.put(textAlt, this.nullLiteral(textNext));
            } else {
                map.put(textAlt, textNext);
            }
        }
    }

    private int parseIntOrZero(String text, int count) {
        if (text != null && !text.isEmpty()) {
            try {
                return Integer.parseInt(text);
            } catch (NumberFormatException ex) {
                return count;
            }
        } else {
            return count;
        }
    }

    public static class LicenseStatusResult {
        private final String statusMessage;
        private final boolean active;
        private final int statusCode;

        public LicenseStatusResult(boolean flag, int count, String text) {
            this.active = flag;
            this.statusCode = count;
            this.statusMessage = text != null ? text : "";
        }

        public int getStatusCode() {
            return this.statusCode;
        }

        public boolean getActive() {
            return this.active;
        }

        public String getStatusMessage() {
            return this.statusMessage;
        }
    }

    public static class LicenseServerResponse {
        private final String email;
        private final String expiryEpoch;
        private final String expiresAtText;
        private final boolean boundDevice;
        private final String issuedAtText;
        private final String tier;
        private final int statusCode;
        private final String productName;
        private final boolean valid;
        private final String planName;
        private final String message;
        private final int maxUses;
        private final String signatureToken;
        private final String licenseHash;
        private final boolean permanent;
        private final String username;
        private final String licenseType;
        private final String hardwareId;

        public LicenseServerResponse(boolean flag, int count, String text, String textAlt, String text2, String text3, int countAlt, String text4, boolean flagAlt, String text5, String text6, String signatureToken, boolean flag2, String text8, String text9, String text10, String text11, String text12) {
            this.valid = flag;
            this.statusCode = count;
            this.hardwareId = text != null ? text : "";
            this.expiryEpoch = textAlt != null ? textAlt : "0";
            this.email = text2 != null ? text2 : "";
            this.issuedAtText = text3 != null ? text3 : "";
            this.maxUses = countAlt;
            this.planName = text4 != null ? text4 : "";
            this.boundDevice = flagAlt;
            this.tier = text5 != null ? text5 : "";
            this.message = text6 != null ? text6 : "";
            this.signatureToken = signatureToken != null ? signatureToken : "";
            this.permanent = flag2;
            this.licenseHash = text8 != null ? text8 : "";
            this.productName = text9 != null ? text9 : "";
            this.expiresAtText = text10 != null ? text10 : "";
            this.username = text11 != null ? text11 : "";
            this.licenseType = text12 != null ? text12 : "";
        }

        public static LicenseApiClient.LicenseServerResponse createEmptyDescriptor(int count, String text, String textAlt) {
            return new LicenseApiClient.LicenseServerResponse(false, count, text, "0", textAlt, "", 0, "", false, "", "", "", false, "", "", "", "", "");
        }

        public String getTierAlt() {
            return this.tier;
        }

        public String getUsernameAlt() {
            return this.username;
        }

        public String getExpiresAtTextAlt() {
            return this.expiresAtText;
        }

        public boolean getBoundDevice() {
            return this.boundDevice;
        }

        public String getLicenseHash() {
            return this.licenseHash;
        }

        public String getProductName() {
            return this.productName;
        }

        public String getLicenseTypeAlt() {
            return this.licenseType;
        }

        public String getSignatureToken() {
            return this.signatureToken;
        }

        public String getLicenseType() {
            return this.licenseType;
        }

        @NotNull
        @Override
        public String toString() {
            return String.format(
                    "AuthResult{success=%b, code=%d, expire=%s, permanent=%b, version=%s, forceUpdate=%b, membership=%s, signature=%b, hwid=%s}",
                    this.valid,
                    this.statusCode,
                    this.describeValidity(),
                    this.isLegacyClassVersion(),
                    this.planName,
                    this.boundDevice,
                    this.expiresAtText,
                    this.permanent,
                    this.email
            );
        }

        public boolean isLegacyClassVersion() {
            try {
                return "0".equals(this.expiryEpoch) || Long.parseLong(this.expiryEpoch) <= 0L;
            } catch (NumberFormatException ex) {
                return false;
            }
        }

        public String getTier() {
            return this.tier;
        }

        public String getPlanName() {
            return this.planName;
        }

        public String getUsername() {
            return this.username;
        }

        public int getMaxUses() {
            return this.maxUses;
        }

        public String getPlanNameAlt() {
            return this.planName;
        }

        public String getMessageAlt() {
            return this.message;
        }

        public int getStatusCode() {
            return this.statusCode;
        }

        public int countHotEntries() {
            if (this.isLegacyClassVersion()) {
                return -1;
            }

            try {
                long seed = Long.parseLong(this.expiryEpoch);
                long longTimestamp = seed - System.currentTimeMillis() / 1000L;
                return longTimestamp > 0L ? (int) (longTimestamp / 86400L) : 0;
            } catch (NumberFormatException ex) {
                return 0;
            }
        }

        public String getEmail() {
            return this.email;
        }

        public String getHardwareId() {
            return this.hardwareId;
        }

        public String describeValidity() {
            if (this.isLegacyClassVersion()) {
                return "Permanent";
            }

            try {
                long seed = Long.parseLong(this.expiryEpoch);
                Instant instant = Instant.ofEpochSecond(seed);
                DateTimeFormatter dateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault());
                return dateTimeFormatter.format(instant);
            } catch (Exception ex) {
                return "Unknown";
            }
        }

        public boolean isBoundDevice() {
            return this.boundDevice;
        }

        public boolean getValid() {
            return this.valid;
        }

        public boolean isLegacyClassVersionAlt() {
            if (this.isLegacyClassVersion()) {
                return false;
            }

            try {
                long seed = Long.parseLong(this.expiryEpoch);
                return System.currentTimeMillis() / 1000L > seed;
            } catch (NumberFormatException ex) {
                return true;
            }
        }

        public boolean getPermanent() {
            return this.permanent;
        }

        public String getProductNameAlt() {
            return this.productName;
        }

        public String getMessage() {
            return this.message;
        }

        public String getExpiryEpoch() {
            return this.expiryEpoch;
        }

        public String getIssuedAtText() {
            return this.issuedAtText;
        }

        public String getExpiresAtText() {
            return this.expiresAtText;
        }
    }

}
