package dev.aide;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.*;
import java.lang.management.ManagementFactory;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.URL;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.zip.CRC32;

public class JNICLoader {
    public static final int MAGIC_PART = 1312969552;
    public static final int MAGIC_INDEX = 1312967000;
    public static final int MAGIC_INDEX_V2 = 1312966962;
    public static final int MAGIC_RAW_BUNDLE = 1095320654;
    private static final Object lock = new Object();
    private static final List<File> tempFiles = new ArrayList<>();
    private static final ThreadLocal<byte[]> DIRECT_NATIVE_DATA = new ThreadLocal<>();
    private static final boolean IS_ANDROID = checkAndroid();// 29
    private static final int XTEA_ROUNDS = 96;
    private static final long DELTA = 2654435769L;
    private static final int BLOCK_SIZE = 8;
    private static final int MAX_NATIVE_LIBRARY_SIZE = 2080374783;
    private static final String IDX_NAME = "AIDE_IDX_0000000000000000";
    private static volatile boolean loaded = false;// 24
    private static boolean DEBUG = false;// 26
    private static String NBSP_KEY_A = "NBSPKA_00000000000000000000000000000000";// 52
    private static String NBSP_KEY_B = "NBSPKB_00000000000000000000000000000000";// 53
    private static String NBSP_SEED_A = "NBSPSA_000000000000000000000000000000000000000000000000";// 54
    private static String NBSP_SEED_B = "NBSPSB_000000000000000000000000000000000000000000000000";// 55
    private static String NBSP_HMAC_A = "NBSPHA_0000000000000000000000000000000000000000000000000000000000000000";// 56
    private static String NBSP_HMAC_B = "NBSPHB_0000000000000000000000000000000000000000000000000000000000000000";// 57
    private static String NBSP_FRAG_A = "NBSPFA_0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";// 58
    private static String NBSP_FRAG_B = "NBSPFB_0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";// 59
    private static String NBSP_LIC_A = "NBSPLA_0000000000000000000000000000000000000000000000000000000000000000";// 74
    private static String NBSP_LIC_B = "NBSPLB_0000000000000000000000000000000000000000000000000000000000000000";// 75
    private static volatile String NBSP_KEY_RESOLVED;
    private static volatile String NBSP_SEED_RESOLVED;
    private static volatile String NBSP_HMAC_RESOLVED;
    private static volatile String NBSP_FRAG_RESOLVED;
    private static String NBSP_INTG_A = "NBSPIA_0000000000000000000000000000000000000000000000000000000000000000";// 169
    private static String NBSP_INTG_B = "NBSPIB_0000000000000000000000000000000000000000000000000000000000000000";// 170
    private static volatile byte[] NBSP_LIC_RESOLVED;
    private static volatile byte[] NBSP_INTG_RESOLVED;
    private static volatile long TOKEN_PID = -9223372036854775808L;// 174
    private static volatile long TOKEN_SEED;
    private static volatile long[] TOKEN_KEY;

    static {
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {// 1312
            for (File f : tempFiles) {// 1313
                try {
                    if (f.exists()) {// 1314
                        f.delete();
                    }
                } catch (Exception var3) {
                }
            }
        }));// 1316
    }// 1317

    private static String unvault(String a, String b) {
        String ha = a.substring(7);// 85
        String hb = b.substring(7);// 86
        if (ha.length() != hb.length()) {// 87
            throw new IllegalStateException("vault halves length mismatch");// 88
        }

        byte[] av = hexToBytesRaw(ha);// 90
        byte[] bv = hexToBytesRaw(hb);// 91
        byte[] out = new byte[av.length];// 92

        for (int i = 0; i < av.length; i++) {// 93
            int mask = i * 165 + 55 & 0xFF;// 94
            out[i] = (byte) ((av[i] ^ bv[i] ^ mask) & 0xFF);// 95
        }

        StringBuilder sb = new StringBuilder(out.length * 2);// 97

        for (byte by : out) {// 98
            sb.append(String.format("%02X", by & 255));
        }

        return sb.toString();// 99
    }

    private static byte[] hexToBytesRaw(String hex) {
        int len = hex.length();// 103
        byte[] data = new byte[len / 2];// 104

        for (int i = 0; i < len; i += 2) {// 105
            data[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4) + Character.digit(hex.charAt(i + 1), 16));// 106 107
        }

        return data;// 109
    }

    private static String nbspKey() {
        String r = NBSP_KEY_RESOLVED;// 119
        if (r == null) {// 120
            synchronized (lock) {// 121
                r = NBSP_KEY_RESOLVED;// 122
                if (r == null) {// 123
                    NBSP_KEY_RESOLVED = r = unvault(NBSP_KEY_A, NBSP_KEY_B);
                }
            }
        }

        return r;// 126
    }

    private static String nbspSeed() {
        String r = NBSP_SEED_RESOLVED;// 130
        if (r == null) {// 131
            synchronized (lock) {// 132
                r = NBSP_SEED_RESOLVED;// 133
                if (r == null) {// 134
                    NBSP_SEED_RESOLVED = r = unvault(NBSP_SEED_A, NBSP_SEED_B);
                }
            }
        }

        return r;// 137
    }

    private static String nbspHmac() {
        String r = NBSP_HMAC_RESOLVED;// 141
        if (r == null) {// 142
            synchronized (lock) {// 143
                r = NBSP_HMAC_RESOLVED;// 144
                if (r == null) {// 145
                    NBSP_HMAC_RESOLVED = r = unvault(NBSP_HMAC_A, NBSP_HMAC_B);
                }
            }
        }

        return r;// 148
    }

    private static String nbspFrag() {
        String r = NBSP_FRAG_RESOLVED;// 152
        if (r == null) {// 153
            synchronized (lock) {// 154
                r = NBSP_FRAG_RESOLVED;// 155
                if (r == null) {// 156
                    NBSP_FRAG_RESOLVED = r = unvault(NBSP_FRAG_A, NBSP_FRAG_B);
                }
            }
        }

        return r;// 159
    }

    private static byte[] nbspIntegrityDigest() {
        byte[] r = NBSP_INTG_RESOLVED;// 183
        if (r == null) {// 184
            synchronized (lock) {// 185
                r = NBSP_INTG_RESOLVED;// 186
                if (r == null) {// 187
                    String aHex = NBSP_INTG_A.substring(7);// 191
                    String bHex = NBSP_INTG_B.substring(7);// 192
                    boolean placeholder = true;// 193

                    for (int i = 0; i < aHex.length(); i++) {// 194
                        if (aHex.charAt(i) != '0' || bHex.charAt(i) != '0') {// 195
                            placeholder = false;// 196
                            break;
                        }
                    }

                    if (placeholder) {// 199
                        NBSP_INTG_RESOLVED = r = new byte[0];// 200
                    } else {
                        NBSP_INTG_RESOLVED = r = hexToBytesRaw(unvault(NBSP_INTG_A, NBSP_INTG_B));// 202
                    }
                }
            }
        }

        return r.length == 0 ? null : r;// 207
    }

    private static boolean verifySelfIntegrity() {
        byte[] expected = nbspIntegrityDigest();// 222
        if (expected == null) {// 223
            return true;
        }

        try {
            String resourceName = JNICLoader.class.getName().replace('.', '/') + ".class";// 225
            InputStream is = JNICLoader.class.getClassLoader().getResourceAsStream(resourceName);// 226
            if (is == null) {// 227
                return true;
            }

            byte[] selfBytes = readAndClose(is);// 228
            byte[] actual = MessageDigest.getInstance("SHA-256").digest(selfBytes);// 229
            return Arrays.equals(actual, expected);// 230
        } catch (Exception e) {// 231
            return true;// 232
        }
    }

    private static byte[] nbspEmbeddedLicense() {
        byte[] r = NBSP_LIC_RESOLVED;// 244
        if (r == null) {// 245
            synchronized (lock) {// 246
                r = NBSP_LIC_RESOLVED;// 247
                if (r == null) {// 248
                    String aHex = NBSP_LIC_A.substring(7);// 251
                    String bHex = NBSP_LIC_B.substring(7);// 252
                    boolean placeholder = true;// 253

                    for (int i = 0; i < aHex.length(); i++) {// 254
                        if (aHex.charAt(i) != '0' || bHex.charAt(i) != '0') {// 255
                            placeholder = false;// 256
                            break;
                        }
                    }

                    if (placeholder) {// 259
                        NBSP_LIC_RESOLVED = r = new byte[0];// 260
                    } else {
                        NBSP_LIC_RESOLVED = r = hexToBytesRaw(unvault(NBSP_LIC_A, NBSP_LIC_B));// 262
                    }
                }
            }
        }

        return r.length == 0 ? null : r;// 267
    }

    private static boolean checkAndroid() {
        try {
            Class.forName("android.app.Application");// 272
            return true;// 273
        } catch (ClassNotFoundException e) {
            String vmName = System.getProperty("java.vm.name");// 275
            String runtime = System.getProperty("java.runtime.name");// 276
            return vmName != null && vmName.contains("Dalvik") || runtime != null && runtime.toLowerCase().contains("android");// 277 278
        }
    }

    public static void setDebug(boolean debug) {
        DEBUG = debug;// 282
    }

    public static void load(String libName, Class<?> clazz) {
        load(libName, clazz, null);// 284
    }

    public static void load(String libName, Class<?> clazz, File externalDataFile) {
        if (loaded) {// 287
            try {
                registerNatives(clazz, generateToken(clazz));// 288
            } catch (UnsatisfiedLinkError e) {// 289
                throw e;
            }
        } else {
            synchronized (lock) {// 292
                if (loaded) {// 293
                    try {
                        registerNatives(clazz, generateToken(clazz));// 294
                    } catch (UnsatisfiedLinkError e) {// 295
                        System.err.println("[JNICLoader] registerNatives linkage failed: " + e.getMessage());// 296
                        throw new RuntimeException("Native method registration failed", e);// 297
                    }
                } else {
                    try {
                        doLoad(libName, clazz, externalDataFile);// 302
                        loaded = true;// 303
                    } catch (Exception e) {// 304
                        System.err.println("[JNICLoader] FAILED: " + e.getMessage());// 305
                        throw new RuntimeException("Failed to load native library", e);// 306
                    }
                }
            }
        }
    }// 290 299 309

    private static void xteaCTRTransform(byte[] data, int offset, int length, long[] key, long nonce) {
        if (length > 0) {// 314
            try {
                byte[] keyBytes = new byte[16];// 316
                putLong(keyBytes, 0, key[0]);// 317
                putLong(keyBytes, 8, key[1]);// 318
                byte[] iv = new byte[16];// 319
                putLong(iv, 0, nonce);// 320
                putLong(iv, 8, key[0] ^ key[1] ^ nonce);// 321
                Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding");// 322
                cipher.init(1, new SecretKeySpec(keyBytes, "AES"), new IvParameterSpec(iv));// 323
                byte[] out = cipher.update(data, offset, length);// 324
                if (out != null) {// 325
                    System.arraycopy(out, 0, data, offset, out.length);
                }

                out = cipher.doFinal();// 326
                if (out != null && out.length > 0) {// 327
                    System.arraycopy(out, 0, data, offset + length - out.length, out.length);
                }
            } catch (Exception e) {// 328
                throw new RuntimeException("NBSP transform failed", e);// 329
            }
        }
    }// 331

    private static void putLong(byte[] out, int off, long v) {
        out[off] = (byte) (v >>> 56);// 334
        out[off + 1] = (byte) (v >>> 48);// 335
        out[off + 2] = (byte) (v >>> 40);// 336
        out[off + 3] = (byte) (v >>> 32);// 337
        out[off + 4] = (byte) (v >>> 24);// 338
        out[off + 5] = (byte) (v >>> 16);// 339
        out[off + 6] = (byte) (v >>> 8);// 340
        out[off + 7] = (byte) v;// 341
    }// 342

    private static void xteaEncryptBlock(long v, long[] k, byte[] out) {
        int v0 = (int) (v >>> 32);// 345
        int v1 = (int) v;// 346
        int k0 = (int) (k[0] >>> 32);// 347
        int k1 = (int) k[0];// 348
        int k2 = (int) (k[1] >>> 32);// 349
        int k3 = (int) k[1];// 350
        int[] key = new int[]{k0, k1, k2, k3};// 351
        int sum = 0;// 352

        for (int i = 0; i < 96; i++) {// 353
            v0 += (v1 << 4 ^ v1 >>> 5) + v1 ^ sum + key[sum & 3];// 354
            sum = (int) (sum + 2654435769L);// 355
            v1 += (v0 << 4 ^ v0 >>> 5) + v0 ^ sum + key[sum >>> 11 & 3];// 356
        }

        out[0] = (byte) (v0 >>> 24);// 358
        out[1] = (byte) (v0 >>> 16);
        out[2] = (byte) (v0 >>> 8);// 359
        out[3] = (byte) v0;
        out[4] = (byte) (v1 >>> 24);// 360
        out[5] = (byte) (v1 >>> 16);
        out[6] = (byte) (v1 >>> 8);// 361
        out[7] = (byte) v1;
    }// 362

    private static long[] deriveKey(byte[] baseKey16, String className, String loaderClassName, long salt) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");// 366
            md.update(baseKey16);// 367
            if (className != null) {// 368
                md.update(className.getBytes(StandardCharsets.UTF_8));
            }

            if (loaderClassName != null) {// 369
                md.update(loaderClassName.getBytes(StandardCharsets.UTF_8));
            }

            md.update(longToBytes(salt));// 370
            byte[] licenseFragment = readLicenseKeyMaterial();// 376
            if (licenseFragment != null) {// 377
                md.update(new byte[]{65, 73, 68, 69, 45, 76, 73, 67, 45, 70, 82, 65, 71});// 378
                md.update(licenseFragment);// 379
            }

            byte[] machineFragment = readMachineFragment();// 386
            if (machineFragment != null) {// 387
                md.update(new byte[]{65, 73, 68, 69, 45, 77, 65, 67, 72, 45, 70, 82, 65, 71});// 388
                md.update(machineFragment);// 389
            }

            byte[] hash = md.digest();// 391
            return new long[]{bytesToLong(hash, 0), bytesToLong(hash, 8)};// 393 394 395
        } catch (NoSuchAlgorithmException e) {// 396
            throw new RuntimeException("SHA-256 not available", e);// 397
        }
    }

    private static byte[] readLicenseKeyMaterial() {
        String prop = System.getProperty("aide.nbsp.license");// 415
        if (prop == null || prop.isEmpty()) {// 416
            prop = System.getenv("AIDE_NBSP_LICENSE");
        }

        if (prop != null && !prop.isEmpty()) {// 417
            try {
                return MessageDigest.getInstance("SHA-256").digest(prop.getBytes(StandardCharsets.UTF_8));// 419
            } catch (NoSuchAlgorithmException e) {// 420
                return null;// 421
            }
        } else {
            return nbspEmbeddedLicense();// 424
        }
    }

    private static byte[] readMachineFragment() {
        String enabled = System.getProperty("aide.nbsp.bind_machine");// 435
        if (enabled == null || enabled.isEmpty()) {// 436
            enabled = System.getenv("AIDE_NBSP_BIND_MACHINE");
        }

        if (enabled != null && ("1".equals(enabled) || "true".equalsIgnoreCase(enabled))) {// 437
            try {
                MessageDigest md = MessageDigest.getInstance("SHA-256");// 441
                List<String> macs = new ArrayList<>();// 442

                try {
                    Enumeration<NetworkInterface> e = NetworkInterface.getNetworkInterfaces();// 444

                    while (e != null && e.hasMoreElements()) {// 445
                        NetworkInterface nic = e.nextElement();// 446
                        if (nic.isUp() && !nic.isLoopback() && !nic.isVirtual()) {// 447
                            byte[] hw = nic.getHardwareAddress();// 448
                            if (hw != null && hw.length != 0) {// 449
                                StringBuilder sb = new StringBuilder(hw.length * 3);// 450

                                for (byte b : hw) {// 451
                                    sb.append(String.format("%02X:", b & 255));
                                }

                                macs.add(sb.toString());// 452
                            }
                        }
                    }
                } catch (Exception var12) {// 454
                }

                Collections.sort(macs);// 457
                if (macs.isEmpty()) {// 458
                    String host = "";// 459

                    try {
                        host = InetAddress.getLocalHost().getHostName();// 460
                    } catch (Exception var11) {// 461
                    }

                    md.update(("hostname:" + host).getBytes(StandardCharsets.UTF_8));// 462
                } else {
                    for (String m : macs) {// 464
                        md.update(m.getBytes(StandardCharsets.UTF_8));
                    }
                }

                return md.digest();// 466
            } catch (NoSuchAlgorithmException e) {// 467
                return null;// 468
            }
        } else {
            return null;// 438
        }
    }

    private static long[] derivePartKey(long[] masterKey, int partIndex, long partNonce) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");// 474
            md.update(longToBytes(masterKey[0]));// 475
            md.update(longToBytes(masterKey[1]));// 476
            md.update(intToBytes(partIndex));// 477
            md.update(longToBytes(partNonce));// 478
            byte[] hash = md.digest();// 479
            return new long[]{bytesToLong(hash, 0), bytesToLong(hash, 8)};// 481 482 483
        } catch (NoSuchAlgorithmException e) {// 484
            throw new RuntimeException("SHA-256 not available", e);// 485
        }
    }

    private static int crc32(byte[] data, int offset, int length) {
        CRC32 crc = new CRC32();// 490
        crc.update(data, offset, length);// 491
        return (int) crc.getValue();// 492
    }

    private static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);// 496
        } catch (NoSuchAlgorithmException e) {// 497
            throw new RuntimeException("SHA-256 not available", e);
        }
    }

    private static byte[] hmacSha256(byte[] data, byte[] key) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");// 502
            byte[] ipad = new byte[64];// 503
            byte[] opad = new byte[64];// 504
            byte[] k = key.length > 64 ? md.digest(key) : Arrays.copyOf(key, 64);// 505

            for (int i = 0; i < 64; i++) {// 506
                ipad[i] = (byte) (k[i] ^ 54);// 507
                opad[i] = (byte) (k[i] ^ 92);// 508
            }

            md.update(ipad);// 510
            md.update(data);
            byte[] inner = md.digest();// 511
            md.reset();// 512
            md.update(opad);// 513
            md.update(inner);
            return md.digest();// 514
        } catch (NoSuchAlgorithmException e) {// 515
            throw new RuntimeException("SHA-256 not available", e);
        }
    }

    private static long[] rebuildKey(int[][] fragments, long challengeSeed) {
        byte[] raw = new byte[16];// 519

        for (int i = 0; i < 16; i++) {// 520
            raw[i] = (byte) (fragments[i][0] ^ fragments[i][1] ^ fragments[i][2] ^ fragments[i][3]);// 521
        }

        for (int i = 0; i < 8; i++) {// 523
            raw[i] ^= (byte) (challengeSeed >>> i * 8 & 255L);
        }

        long nseed = ~challengeSeed;// 524

        for (int i = 8; i < 16; i++) {// 525
            raw[i] ^= (byte) (nseed >>> (i - 8) * 8 & 255L);
        }

        long[] key = new long[]{(long) (raw[0] & 0xFF) << 24 | (long) (raw[1] & 0xFF) << 16 | (long) (raw[2] & 0xFF) << 8 | raw[3] & 0xFF, 0L};// 526 527
        key[0] |= ((long) (raw[4] & 0xFF) << 24 | (long) (raw[5] & 0xFF) << 16 | (long) (raw[6] & 0xFF) << 8 | raw[7] & 0xFF) << 32;// 529
        key[1] = (long) (raw[8] & 0xFF) << 24 | (long) (raw[9] & 0xFF) << 16 | (long) (raw[10] & 0xFF) << 8 | raw[11] & 0xFF;// 531
        key[1] |= ((long) (raw[12] & 0xFF) << 24 | (long) (raw[13] & 0xFF) << 16 | (long) (raw[14] & 0xFF) << 8 | raw[15] & 0xFF) << 32;// 533
        return key;// 535
    }

    private static long jenkinsHash(String str, long pid, long challengeSeed, long[] key) {
        long hash = challengeSeed;// 539
        if (str != null) {// 540
            byte[] bytes = str.getBytes(StandardCharsets.UTF_8);// 541

            for (byte b : bytes) {// 542
                hash += b & 0xFF;// 543
                hash += hash << 10;// 544
                hash ^= hash >>> 6;// 545
            }
        }

        hash += pid;// 548
        hash += hash << 10;// 549
        hash ^= hash >>> 6;// 550
        hash += hash << 3;// 551
        hash ^= hash >>> 11;// 552
        hash += hash << 15;// 553
        hash ^= key[0];// 554
        hash ^= key[1];// 555
        long bucket = currentTimeBucket();// 562
        return hash ^ bucket * -4417276706812531889L;// 563 564
    }

    private static long currentTimeBucket() {
        return System.currentTimeMillis() / 30000L;// 576
    }

    private static long generateChallengeToken(String className, long pid, long challengeSeed, int[][] keyFragments) {
        if (keyFragments == null) {// 580
            throw new IllegalArgumentException("keyFragments cannot be null");
        }

        long[] key = rebuildKey(keyFragments, challengeSeed);// 581
        return jenkinsHash(className, pid, challengeSeed, key);// 582
    }

    private static byte[] longToBytes(long v) {
        return ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(v).array();// 586
    }

    private static byte[] intToBytes(int v) {
        return ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(v).array();// 590
    }

    private static long bytesToLong(byte[] b, int off) {
        return (long) (b[off] & 0xFF) << 56// 594
                | (long) (b[off + 1] & 0xFF) << 48
                | (long) (b[off + 2] & 0xFF) << 40
                | (long) (b[off + 3] & 0xFF) << 32
                | (long) (b[off + 4] & 0xFF) << 24
                | (long) (b[off + 5] & 0xFF) << 16
                | (long) (b[off + 6] & 0xFF) << 8
                | b[off + 7] & 0xFF;
    }

    private static int bytesToInt(byte[] b, int off) {
        return (b[off] & 0xFF) << 24 | (b[off + 1] & 0xFF) << 16 | (b[off + 2] & 0xFF) << 8 | b[off + 3] & 0xFF;// 605
    }

    private static byte[] loadFromParts(String libName, Class<?> clazz) {
        String selfPackage = getPackagePath(JNICLoader.class);// 612
        if (selfPackage != null) {// 613
            byte[] data = tryLoadPartsFromPrefix(selfPackage, libName, clazz);// 614
            if (data != null) {// 615
                return data;
            }
        }

        String callerPackage = getPackagePath(clazz);// 617
        if (callerPackage != null && !callerPackage.equals(selfPackage)) {// 618
            byte[] data = tryLoadPartsFromPrefix(callerPackage, libName, clazz);// 619
            if (data != null) {// 620
                return data;
            }
        }

        byte[] data = tryLoadPartsFromPrefix("dev/aide/", libName, clazz);// 622
        return data != null ? data : tryLoadPartsFromPrefix("", libName, clazz);// 623 624
    }

    private static String getPackagePath(Class<?> clazz) {
        if (clazz == null) {// 628
            return null;
        }

        Package pkg = clazz.getPackage();// 629
        if (pkg != null) {// 630
            return pkg.getName().replace('.', '/') + "/";
        }

        String name = clazz.getName();// 631
        int lastDot = name.lastIndexOf(46);// 632
        return lastDot > 0 ? name.substring(0, lastDot).replace('.', '/') + "/" : "";// 633 634
    }

    private static byte[] tryLoadPartsFromPrefix(String prefix, String libName, Class<?> clazz) {
        byte[] baseKey = hexToBytes(nbspKey());// 638
        long salt = Long.parseUnsignedLong(nbspSeed().substring(32, 48), 16);// 639
        long[] masterKey = deriveKey(baseKey, JNICLoader.class.getName().replace('/', '.'), null, salt);// 640
        byte[] nonceBytes = hexToBytes(nbspSeed().substring(16, 32));// 641
        long nonce = bytesToLong(nonceBytes, 0);// 642
        String fixedIndexPath = prefix + IDX_NAME;// 644
        byte[] data = loadLibraryFromIndexPath(prefix, fixedIndexPath, libName, clazz, masterKey, nonce);// 645
        if (data != null) {// 646
            return data;
        }

        for (String discovered : discoverIndexResources(prefix, clazz)) {// 648
            if (!fixedIndexPath.equals(discovered)) {// 649
                data = loadLibraryFromIndexPath(prefix, discovered, libName, clazz, masterKey, nonce);// 650
                if (data != null) {// 651
                    return data;
                }
            }
        }

        return null;// 653
    }

    private static byte[] loadLibraryFromIndexPath(String prefix, String idxPath, String libName, Class<?> clazz, long[] masterKey, long nonce) {
        byte[] indexData = loadResourceWithLoader(idxPath, JNICLoader.class.getClassLoader());// 657
        if (indexData == null) {// 658
            indexData = loadResourceWithLoader(idxPath, clazz.getClassLoader());
        }

        if (indexData == null) {// 659
            if (DEBUG) {// 660
                System.err.println("[JNICLoader] NBSP index not found at: " + idxPath);
            }

            return null;// 661
        } else {
            byte[] candidateIndex = Arrays.copyOf(indexData, indexData.length);// 664
            xteaCTRTransform(candidateIndex, 0, candidateIndex.length, masterKey, nonce);// 665
            ByteBuffer idxBuf = ByteBuffer.wrap(candidateIndex);// 667
            if (idxBuf.remaining() < 4) {// 668
                return null;
            }

            int magic = idxBuf.getInt();// 669
            if (magic == 1312966962) {// 670
                return loadTargetLibraryFromV2Index(prefix, libName, clazz, idxBuf, masterKey);// 671
            }

            if (magic != 1312967000) {// 673
                if (DEBUG) {// 674
                    System.err.println("[JNICLoader] NBSP index magic mismatch: " + idxPath);
                }

                return null;// 675
            } else {
                return loadLegacyLibraryFromIndex(prefix, clazz, idxBuf, masterKey);// 677
            }
        }
    }

    private static byte[] loadLegacyLibraryFromIndex(String prefix, Class<?> clazz, ByteBuffer idxBuf, long[] masterKey) {
        int totalParts = idxBuf.getInt();// 681
        int totalSize = idxBuf.getInt();// 682
        int partSize = idxBuf.getInt();// 683
        idxBuf.getLong();// 684
        if (totalParts >= 1 && totalParts <= 10000 && isValidNativeContentLength(totalSize)) {// 686
            List<String> partNames = new ArrayList<>();// 691
            List<Integer> partLens = new ArrayList<>();// 692
            List<Long> partNonces = new ArrayList<>();// 693
            List<Integer> partCrcs = new ArrayList<>();// 694

            for (int i = 0; i < totalParts; i++) {// 696
                if (idxBuf.remaining() < 4) {// 697
                    return null;
                }

                int nameLen = idxBuf.getInt();// 698
                if (nameLen < 0 || nameLen > 1000 || idxBuf.remaining() < nameLen) {// 699
                    return null;
                }

                byte[] nameBytes = new byte[nameLen];// 700
                idxBuf.get(nameBytes);// 701
                partNames.add(prefix + new String(nameBytes, StandardCharsets.UTF_8));// 702
                if (idxBuf.remaining() < 16) {// 703
                    return null;
                }

                partLens.add(idxBuf.getInt());// 704
                partNonces.add(idxBuf.getLong());// 705
                partCrcs.add(idxBuf.getInt());// 706
            }

            if (idxBuf.remaining() < 32) {// 709
                if (DEBUG) {// 710
                    System.err.println("[JNICLoader] NBSP index truncated (missing SHA-256)");
                }

                return null;// 711
            } else {
                byte[] expectedSha = new byte[32];// 713
                idxBuf.get(expectedSha);// 714
                ByteArrayOutputStream baos = new ByteArrayOutputStream(totalSize);// 716

                for (int i = 0; i < totalParts; i++) {// 717
                    byte[] partData = loadResourceWithLoader(partNames.get(i), JNICLoader.class.getClassLoader());// 718
                    if (partData == null) {// 719
                        partData = loadResourceWithLoader(partNames.get(i), clazz.getClassLoader());
                    }

                    if (partData == null) {// 720
                        if (DEBUG) {// 721
                            System.err.println("[JNICLoader] NBSP missing part: " + partNames.get(i));
                        }

                        return null;// 722
                    }

                    if (partData.length < 20) {// 724
                        if (DEBUG) {// 725
                            System.err.println("[JNICLoader] NBSP part too short: " + partNames.get(i));
                        }

                        return null;// 726
                    }

                    ByteBuffer pbuf = ByteBuffer.wrap(partData);// 728
                    if (pbuf.getInt() != 1312969552) {// 729
                        if (DEBUG) {// 730
                            System.err.println("[JNICLoader] NBSP part magic mismatch: " + partNames.get(i));
                        }

                        return null;// 731
                    }

                    int partIndex = pbuf.getInt();// 733
                    long partNonce = pbuf.getLong();// 734
                    int partCrc = pbuf.getInt();// 735
                    int payloadLen = partData.length - 20;// 736
                    if (partIndex != i) {// 737
                        if (DEBUG) {// 738
                            System.err.println("[JNICLoader] NBSP part index mismatch");
                        }

                        return null;// 739
                    }

                    long[] partKey = derivePartKey(masterKey, i, partNonce);// 741
                    xteaCTRTransform(partData, 20, payloadLen, partKey, partNonce);// 742
                    int actualCrc = crc32(partData, 20, payloadLen);// 743
                    if (actualCrc != partCrc) {// 744
                        if (DEBUG) {// 745
                            System.err.println("[JNICLoader] NBSP part CRC mismatch at part " + i);
                        }

                        return null;// 746
                    }

                    baos.write(partData, 20, payloadLen);// 748
                }

                byte[] assembled = baos.toByteArray();// 751
                if (assembled.length != totalSize) {// 752
                    if (DEBUG) {// 753
                        System.err.println("[JNICLoader] NBSP assembled size mismatch");
                    }

                    return null;// 754
                } else {
                    byte[] actualSha = sha256(assembled);// 756
                    if (!Arrays.equals(actualSha, expectedSha)) {// 757
                        if (DEBUG) {// 758
                            System.err.println("[JNICLoader] NBSP SHA-256 integrity check FAILED");
                        }

                        return null;// 759
                    } else {
                        if (DEBUG) {// 761
                            System.out.println("[JNICLoader] NBSP loaded " + totalParts + " parts, total " + totalSize + " bytes");
                        }

                        return assembled;// 762
                    }
                }
            }
        } else {
            if (DEBUG) {// 687
                System.err.println("[JNICLoader] NBSP index sanity check failed");
            }

            return null;// 688
        }
    }

    private static byte[] loadTargetLibraryFromV2Index(String prefix, String libName, Class<?> clazz, ByteBuffer idxBuf, long[] masterKey) {
        if (idxBuf.remaining() < 12) {// 766
            return null;
        }

        int libCount = idxBuf.getInt();// 767
        idxBuf.getLong();// 768
        if (libCount >= 1 && libCount <= 100) {// 769
            String targetName = "libaide_" + detectArch() + "-" + detectPlatform() + getPlatformExt();// 770
            int libIndex = 0;

            while (libIndex < libCount) {
                if (idxBuf.remaining() < 4) {// 772
                    return null;
                }

                int nameLen = idxBuf.getInt();// 773
                if (nameLen >= 0 && nameLen <= 1000 && idxBuf.remaining() >= nameLen + 44) {// 774
                    byte[] nameBytes = new byte[nameLen];// 775
                    idxBuf.get(nameBytes);// 776
                    String name = new String(nameBytes, StandardCharsets.UTF_8);// 777
                    int contentLen = idxBuf.getInt();// 778
                    int partSize = idxBuf.getInt();// 779
                    int partCount = idxBuf.getInt();// 780
                    byte[] expectedSha = new byte[32];// 781
                    idxBuf.get(expectedSha);// 782
                    if (isValidNativeContentLength(contentLen) && partSize > 0 && partCount >= 1 && partCount <= 10000) {// 783
                        List<String> partNames = new ArrayList<>();// 784
                        List<Integer> partLens = new ArrayList<>();// 785
                        List<Long> partNonces = new ArrayList<>();// 786
                        List<Integer> partCrcs = new ArrayList<>();// 787

                        for (int i = 0; i < partCount; i++) {// 788
                            if (idxBuf.remaining() < 4) {// 789
                                return null;
                            }

                            int partNameLen = idxBuf.getInt();// 790
                            if (partNameLen < 0 || partNameLen > 1000 || idxBuf.remaining() < partNameLen + 16) {// 791
                                return null;
                            }

                            byte[] partNameBytes = new byte[partNameLen];// 792
                            idxBuf.get(partNameBytes);// 793
                            partNames.add(prefix + new String(partNameBytes, StandardCharsets.UTF_8));// 794
                            partLens.add(idxBuf.getInt());// 795
                            partNonces.add(idxBuf.getLong());// 796
                            partCrcs.add(idxBuf.getInt());// 797
                        }

                        if (!name.equals(targetName) && !name.equals("lib" + libName + "_" + detectArch() + "-" + detectPlatform() + getPlatformExt())) {// 799
                            libIndex++;// 771
                            continue;
                        }

                        byte[] content = new byte[contentLen];// 800
                        byte[] hmac = new byte[32];// 801
                        int assembledOffset = 0;// 802
                        int expectedTotal = contentLen + hmac.length;// 803
                        int i = 0;

                        while (i < partCount) {
                            byte[] partData = loadResourceWithLoader(partNames.get(i), JNICLoader.class.getClassLoader());// 805
                            if (partData == null) {// 806
                                partData = loadResourceWithLoader(partNames.get(i), clazz.getClassLoader());
                            }

                            if (partData != null && partData.length >= 20) {// 807
                                ByteBuffer pbuf = ByteBuffer.wrap(partData);// 808
                                if (pbuf.getInt() != 1312969552) {// 809
                                    return null;
                                }

                                int partIndex = pbuf.getInt();// 810
                                long partNonce = pbuf.getLong();// 811
                                int partCrc = pbuf.getInt();// 812
                                int payloadLen = partData.length - 20;// 813
                                if (partIndex == i && partNonce == partNonces.get(i) && partCrc == partCrcs.get(i) && payloadLen == partLens.get(i)) {// 814
                                    long[] partKey = derivePartKey(masterKey, libIndex * 4099 + i, partNonce);// 815
                                    xteaCTRTransform(partData, 20, payloadLen, partKey, partNonce);// 816
                                    if (crc32(partData, 20, payloadLen) != partCrc) {// 817
                                        return null;
                                    }

                                    int writeStart = assembledOffset;// 818
                                    int writeEnd = writeStart + payloadLen;// 819
                                    if (writeEnd >= writeStart && writeEnd <= expectedTotal) {// 820
                                        if (writeStart < contentLen) {// 821
                                            int toContent = Math.min(writeEnd, contentLen) - writeStart;// 822
                                            if (toContent > 0) {// 823
                                                System.arraycopy(partData, 20, content, writeStart, toContent);// 824
                                            }
                                        }

                                        if (writeEnd > contentLen) {// 827
                                            int hmacStart = Math.max(writeStart, contentLen) - contentLen;// 828
                                            int payloadStart = Math.max(contentLen - writeStart, 0);// 829
                                            int toHmac = writeEnd - Math.max(writeStart, contentLen);// 830
                                            if (toHmac < 0 || hmacStart < 0 || hmacStart + toHmac > hmac.length) {// 831
                                                return null;
                                            }

                                            System.arraycopy(partData, 20 + payloadStart, hmac, hmacStart, toHmac);// 832
                                        }

                                        assembledOffset = writeEnd;// 834
                                        i++;// 804
                                        continue;
                                    }

                                    return null;
                                }

                                return null;
                            }

                            return null;
                        }

                        if (assembledOffset != expectedTotal) {// 836
                            return null;
                        }

                        if (!Arrays.equals(hmac, hmacSha256(content, hexToBytes(nbspHmac())))) {// 837
                            return null;
                        }

                        if (!Arrays.equals(sha256(content), expectedSha)) {// 838
                            return null;
                        }

                        DIRECT_NATIVE_DATA.set(content);// 839
                        return content;// 840
                    }

                    return null;
                }

                return null;
            }

            return null;// 842
        } else {
            return null;
        }
    }

    private static List<String> discoverIndexResources(String prefix, Class<?> clazz) {
        List<String> indexes = new ArrayList<>();// 846
        collectIndexResources(indexes, prefix, JNICLoader.class);// 847
        collectIndexResources(indexes, prefix, clazz);// 848
        return indexes;// 849
    }

    private static void collectIndexResources(List<String> indexes, String prefix, Class<?> anchor) {
        if (anchor != null) {// 853
            try {
                URL location = anchor.getProtectionDomain().getCodeSource().getLocation();// 855
                if (location == null || !"file".equalsIgnoreCase(location.getProtocol())) {// 856
                    return;
                }

                File file = new File(location.toURI());// 857
                if (!file.isFile()) {// 858
                    return;
                }

                try (JarFile jar = new JarFile(file)) {// 859
                    for (JarEntry entry : Collections.list(jar.entries())) {// 860
                        String name = entry.getName();// 861
                        if (!entry.isDirectory() && name.startsWith(prefix) && name.substring(prefix.length()).startsWith("IDX_") && !indexes.contains(name)) {// 862 863
                            indexes.add(name);
                        }
                    }
                }
            } catch (Exception var11) {// 867
            }
        }
    }// 868

    private static byte[] loadResourceWithLoader(String path, ClassLoader cl) {
        if (cl == null) {// 871
            return null;
        }

        try {
            InputStream is = cl.getResourceAsStream(path);// 873
            if (is != null) {// 874
                if (DEBUG) {// 875
                    System.out.println("[JNICLoader] Found resource: " + path);
                }

                return readAndClose(is);// 876
            }

            if (!path.startsWith("/")) {// 878
                is = cl.getResourceAsStream("/" + path);// 879
                if (is != null) {// 880
                    if (DEBUG) {// 881
                        System.out.println("[JNICLoader] Found resource: /" + path);
                    }

                    return readAndClose(is);// 882
                }
            }
        } catch (IOException var3) {// 885
        }

        return null;// 886
    }

    private static byte[] readAndClose(InputStream is) throws IOException {
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();// 891
            byte[] buffer = new byte[8192];// 892

            int read;
            while ((read = is.read(buffer)) != -1) {// 894
                baos.write(buffer, 0, read);
            }

            return baos.toByteArray();// 895
        } finally {
            is.close();// 897
        }
    }

    private static boolean isValidNativeContentLength(int length) {
        return length >= 0 && length <= 2080374783;// 902
    }

    private static void doLoad(String libName, Class<?> clazz, File externalDataFile) throws Exception {
        if (!verifySelfIntegrity()) {// 910
            throw new UnsatisfiedLinkError("JNICLoader self-integrity check failed");// 911
        }

        byte[] encryptedData = null;// 913
        String loadedFrom = null;// 914
        if (externalDataFile != null && externalDataFile.getParentFile() != null) {// 916
            encryptedData = loadPartsFromDirectory(externalDataFile.getParentFile());// 917
            if (encryptedData != null) {// 918
                loadedFrom = "external_parts";
            }
        }

        if (encryptedData == null) {// 921
            encryptedData = loadFromParts(libName, clazz);// 922
            if (encryptedData != null) {// 923
                loadedFrom = "classpath_parts";
            }
        }

        if (encryptedData == null) {// 926
            for (String path : Arrays.asList(getPackagePath(JNICLoader.class), getPackagePath(clazz), "dev/aide/", "")) {// 927 928 929 933
                if (path != null) {// 934
                    encryptedData = tryLoadSingleFile(path + libName + ".dat", libName);// 935
                    if (encryptedData != null) {// 936
                        loadedFrom = "single:" + path;
                        break;
                    }

                    encryptedData = tryLoadSingleFile(path + "000000000000000000000000000000000000.dat", libName);// 937
                    if (encryptedData != null) {// 938
                        loadedFrom = "single:uuid_in_" + path;
                        break;
                    }
                }
            }
        }

        byte[] directNativeData = DIRECT_NATIVE_DATA.get();// 942
        DIRECT_NATIVE_DATA.remove();// 943
        if (encryptedData == null) {// 945
            List<String> tried = new ArrayList<>();// 946
            String selfPkg = getPackagePath(JNICLoader.class);// 947
            String callerPkg = getPackagePath(clazz);// 948
            if (selfPkg != null) {// 949
                tried.add(selfPkg);
            }

            if (callerPkg != null) {// 950
                tried.add(callerPkg);
            }

            tried.add("dev/aide/");// 951
            tried.add("(root)");// 952
            throw new UnsatisfiedLinkError("Could not find native library data for " + libName + ". Tried paths: " + tried);// 953
        } else {
            if (DEBUG) {// 957
                System.out.println("[JNICLoader] Loaded " + encryptedData.length + " bytes from: " + loadedFrom);
            }

            if (directNativeData != null) {// 959
                if (DEBUG) {// 960
                    System.out.println("[JNICLoader] Extracted native lib via NBSP v2 (" + directNativeData.length + " bytes)");
                }

                loadNativeLibrary(directNativeData, libName);// 961
                long token = generateToken(clazz);// 962

                try {
                    registerNatives(clazz, token);// 964
                    if (DEBUG) {// 965
                        System.out.println("[JNICLoader] registerNatives succeeded for " + clazz.getName());
                    }
                } catch (UnsatisfiedLinkError e) {// 966
                    System.err.println("[JNICLoader] registerNatives failed for " + clazz.getName() + ": " + e.getMessage());// 967
                    throw new RuntimeException("Native registration failed for " + clazz.getName(), e);// 968
                }
            } else {
                byte[] baseKey = hexToBytes(nbspKey());// 973
                byte[] saltBytes = hexToBytes(nbspSeed().substring(32, 48));// 974
                long salt = bytesToLong(saltBytes, 0);// 975
                byte[] nonceBytes = hexToBytes(nbspSeed().substring(16, 32));// 977
                long nonce = bytesToLong(nonceBytes, 0);// 978
                long[] masterKey = deriveKey(baseKey, JNICLoader.class.getName().replace('/', '.'), null, salt);// 979
                if (encryptedData.length < 32) {// 981
                    throw new UnsatisfiedLinkError("NBSP data too short");
                }

                byte[] hmac = new byte[32];// 982
                System.arraycopy(encryptedData, encryptedData.length - 32, hmac, 0, 32);// 983
                byte[] payload = new byte[encryptedData.length - 32];// 984
                System.arraycopy(encryptedData, 0, payload, 0, payload.length);// 985
                xteaCTRTransform(payload, 0, payload.length, masterKey, nonce);// 986
                byte[] expectedHmac = hmacSha256(payload, hexToBytes(nbspHmac()));// 988
                if (!Arrays.equals(hmac, expectedHmac)) {// 989
                    throw new UnsatisfiedLinkError("NBSP HMAC verification failed - data tampered");// 990
                }

                ByteBuffer buf = ByteBuffer.wrap(payload);// 993
                if (buf.remaining() < 4) {// 994
                    throw new UnsatisfiedLinkError("Invalid native library data");
                }

                int count = buf.getInt();// 996
                if (count >= 0 && count <= 100) {// 997
                    byte[] targetLibData = null;// 999
                    String targetLibName = null;// 1000

                    for (int i = 0; i < count && buf.remaining() >= 4; i++) {// 1001 1002
                        int nameLen = buf.getInt();// 1003
                        if (nameLen < 0 || nameLen > 1000 || buf.remaining() < nameLen) {// 1004
                            break;
                        }

                        byte[] nameBytes = new byte[nameLen];// 1005
                        buf.get(nameBytes);// 1006
                        String name = new String(nameBytes, StandardCharsets.UTF_8);// 1007
                        if (buf.remaining() < 4) {// 1008
                            break;
                        }

                        int contentLen = buf.getInt();// 1009
                        if (!isValidNativeContentLength(contentLen)) {// 1010
                            break;
                        }

                        String targetName = "lib" + libName + "_" + detectArch() + "-" + detectPlatform() + getPlatformExt();// 1012
                        if (name.equals(targetName)) {// 1013
                            targetLibData = new byte[contentLen];// 1014
                            buf.get(targetLibData);// 1015
                            targetLibName = name;// 1016
                            break;// 1017
                        }

                        buf.position(buf.position() + contentLen);// 1019
                    }

                    if (targetLibData == null) {// 1023
                        throw new UnsatisfiedLinkError("Native library not found for platform: " + detectPlatform() + "_" + detectArch());// 1024
                    }

                    if (DEBUG) {// 1027
                        System.out.println("[JNICLoader] Extracted native lib: " + targetLibName + " (" + targetLibData.length + " bytes)");
                    }

                    loadNativeLibrary(targetLibData, libName);// 1029
                    long token = generateToken(clazz);// 1030
                    if (DEBUG) {// 1031
                        System.out.println("[JNICLoader] Generated token: 0x" + Long.toHexString(token));
                    }

                    try {
                        registerNatives(clazz, token);// 1034
                        if (DEBUG) {// 1035
                            System.out.println("[JNICLoader] registerNatives succeeded for " + clazz.getName());
                        }
                    } catch (UnsatisfiedLinkError e) {// 1036
                        System.err.println("[JNICLoader] registerNatives failed for " + clazz.getName() + ": " + e.getMessage());// 1037
                        throw new RuntimeException("Native registration failed for " + clazz.getName(), e);// 1038
                    }
                } else {
                    throw new UnsatisfiedLinkError("Invalid library count");
                }
            }
        }
    }// 970 1040

    private static void loadNativeLibrary(byte[] data, String libName) throws IOException {
        cleanupStaleNativeTempFiles(libName);// 1043
        if (IS_ANDROID) {// 1044
            File tempFile = createTempFile(libName, data);// 1045
            loadOnAndroid(tempFile);// 1046
        } else {
            String osName = System.getProperty("os.name", "").toLowerCase();// 1049
            boolean isLinux = osName.contains("linux") || osName.contains("nix");// 1050
            if (isLinux) {// 1051
                File tempFile = createTempFileWithFallback(libName, data);// 1052
                if (tempFile != null) {// 1053
                    wipeAfterLoad(tempFile);// 1054
                    return;// 1055
                }
            }

            File tempFile = createTempFile(libName, data);// 1058
            System.load(tempFile.getAbsolutePath());// 1059
            wipeAfterLoad(tempFile);// 1060
        }
    }// 1047 1061

    private static void wipeAfterLoad(File tempFile) {
        if (tempFile != null) {// 1075
            try {
                String osName = System.getProperty("os.name", "").toLowerCase();// 1077
                boolean isPosix = osName.contains("linux") || osName.contains("nix") || osName.contains("mac") || osName.contains("darwin");// 1078 1079
                if (isPosix) {// 1080
                    tempFile.delete();// 1081
                    return;// 1082
                }

                long len = tempFile.length();// 1084
                if (len > 0L && tempFile.canWrite()) {// 1085
                    try (RandomAccessFile raf = new RandomAccessFile(tempFile, "rw")) {// 1086
                        byte[] junk = new byte[(int) Math.min(4096L, len)];// 1087
                        raf.write(junk, 0, junk.length);// 1088
                    }

                    Thread wipeThread = new Thread(() -> wipeAndDeleteTempFile(tempFile), "aide-native-wipe");// 1090
                    wipeThread.setDaemon(true);// 1091
                    wipeThread.start();// 1092
                    return;
                }

                tempFile.delete();// 1095
            } catch (Throwable var10) {// 1096
            }
        }
    }// 1099

    private static void wipeAndDeleteTempFile(File tempFile) {
        try {
            long len = tempFile.length();// 1103
            if (len > 0L && tempFile.canWrite()) {// 1104
                try (RandomAccessFile raf = new RandomAccessFile(tempFile, "rw")) {// 1105
                    byte[] junk = new byte[65536];// 1106
                    long written = 0L;// 1107

                    while (written < len) {// 1108
                        int chunk = (int) Math.min(junk.length, len - written);// 1109
                        raf.write(junk, 0, chunk);// 1110
                        written += chunk;// 1111
                    }
                }
            }

            tempFile.delete();// 1115
        } catch (Throwable var10) {// 1116
        }
    }// 1117

    private static File createTempFileWithFallback(String libName, byte[] data) throws IOException {
        String uuid = UUID.randomUUID().toString().substring(0, 8);// 1126
        String ext = getPlatformExt();// 1127
        String[] tempDirs = new String[]{
                System.getenv("AIDE_NATIVE_DIR"),// 1129 1130
                "/dev/shm",
                "/var/tmp",
                System.getProperty("java.io.tmpdir"),// 1133
                System.getenv("TEMP"),// 1134
                System.getenv("TMP"),// 1135
                System.getProperty("user.dir"),// 1136
                "."
        };
        List<String> triedDirs = new ArrayList<>();// 1140
        UnsatisfiedLinkError lastError = null;// 1141

        for (String dirPath : tempDirs) {// 1143
            if (dirPath != null) {// 1144
                File dir = new File(dirPath);// 1145
                if (dir.exists() && dir.isDirectory() && dir.canWrite()) {// 1146
                    triedDirs.add(dirPath);// 1148
                    File tempFile = new File(dir, "jni_" + uuid + "_" + libName + ext);// 1149
                    tempFile.deleteOnExit();// 1150
                    FileOutputStream fos = new FileOutputStream(tempFile);// 1152

                    try {
                        fos.write(data);// 1153
                    } catch (Throwable var31) {
                        try {
                            fos.close();
                        } catch (Throwable var30) {
                            var31.addSuppressed(var30);
                        }

                        throw var31;
                    }

                    fos.close();// 1154
                    String osName = System.getProperty("os.name", "").toLowerCase();// 1156
                    if (osName.contains("linux") || osName.contains("nix")) {// 1157
                        tempFile.setExecutable(true);// 1158
                    }

                    try {
                        System.load(tempFile.getAbsolutePath());// 1162
                        tempFiles.add(tempFile);// 1163
                        if (DEBUG) {// 1164
                            System.out.println("[JNICLoader] Native library loaded from: " + tempFile.getAbsolutePath());
                        }

                        return tempFile;// 1165
                    } catch (UnsatisfiedLinkError e) {
                        lastError = e;// 1167
                        String msg = e.getMessage() == null ? "" : e.getMessage();// 1168
                        String msgLower = msg.toLowerCase();// 1169
                        boolean isFatal = msgLower.contains("wrong elf class")// 1172
                                || msgLower.contains("invalid elf header")// 1173
                                || msgLower.contains("file too short")// 1174
                                || msgLower.contains("cannot read file data")// 1175
                                || msgLower.contains("has no machine")// 1176
                                || msgLower.contains("no such file or directory") && msgLower.contains("needed by")// 1177
                                || msgLower.contains("libc.so") && msgLower.contains("no such file or directory");// 1178
                        if (isFatal) {// 1180
                            File diagFile = null;// 1186
                            String[] diagCandidates = new String[]{System.getProperty("java.io.tmpdir"), System.getProperty("user.dir")};// 1187 1188 1189

                            for (String diagDir : diagCandidates) {// 1191
                                if (diagDir != null && !diagDir.isEmpty()) {// 1192
                                    File candidate = new File(diagDir, "failed_native_" + libName + ext);// 1193

                                    try (FileOutputStream fosx = new FileOutputStream(candidate)) {// 1194
                                        fosx.write(data);// 1195
                                        diagFile = candidate;// 1196
                                        break;
                                    } catch (IOException var32) {// 1198
                                    }
                                }
                            }

                            String diagPath = diagFile != null ? diagFile.getAbsolutePath() : "<could not write diagnostic copy>";// 1202 1203 1204
                            System.err.println("[JNICLoader] Fatal native load error. Diagnostic copy: " + diagPath);// 1205
                            throw new UnsatisfiedLinkError(
                                    "Native library is corrupted or has missing dependencies (NOT a noexec issue). Saved diagnostic copy to: "
                                            + diagPath// 1206
                                            + ". Original error: "
                                            + msg
                            );
                        }

                        boolean isNoexec = msgLower.contains("failed to map segment") && msgLower.contains("operation not permitted")// 1213
                                || msgLower.contains("permission denied") && !msgLower.contains("no such file")// 1214
                                || msgLower.contains("text file busy")// 1215
                                || msgLower.contains("cannot open shared object file") && msgLower.contains("operation not permitted");// 1216
                        if (isNoexec) {// 1218
                            if (DEBUG) {// 1219
                                System.err.println("[JNICLoader] Temp dir blocked (noexec): " + dirPath + ", trying next...");
                            }

                            tempFile.delete();// 1220
                        } else {
                            if (DEBUG) {// 1224
                                System.err.println("[JNICLoader] Load failed from " + dirPath + ": " + msg + ", trying next...");
                            }

                            tempFile.delete();// 1225
                        }
                    }
                }
            }
        }

        String lastErrMsg = lastError != null ? lastError.getMessage() : "unknown";// 1229
        throw new IOException(
                "Could not load native library into any temp directory. Tried dirs: "
                        + triedDirs// 1230
                        + ". Last error: "
                        + lastErrMsg
                        + ". Hint: If 'noexec', set AIDE_NATIVE_DIR env var. If error mentions ELF/dependencies, the .so file is corrupted or compiled for wrong architecture. If error mentions 'libc.so', the library was likely compiled for musl but your system uses glibc (or vice versa)."
        );
    }

    private static File createTempFile(String libName, byte[] data) throws IOException {
        String uuid = UUID.randomUUID().toString().substring(0, 8);// 1241
        String ext = getPlatformExt();// 1242
        String[] tempDirs = new String[]{
                System.getProperty("java.io.tmpdir"),// 1243 1244
                System.getenv("TEMP"),// 1245
                System.getenv("TMP"),// 1246
                System.getProperty("user.dir"),// 1247
                "/data/local/tmp",
                "/sdcard/tmp",
                "."
        };
        List<String> failures = new ArrayList<>();// 1252

        for (String dirPath : tempDirs) {// 1253
            if (dirPath != null && !dirPath.isEmpty()) {// 1254
                File dir = new File(dirPath);// 1255
                if (dir.exists() && dir.isDirectory() && dir.canWrite()) {// 1256
                    File tempFile = new File(dir, "jni_" + uuid + "_" + libName + ext);// 1257
                    tempFile.deleteOnExit();// 1258

                    try (FileOutputStream fos = new FileOutputStream(tempFile)) {// 1259
                        fos.write(data);// 1260
                        tempFiles.add(tempFile);// 1261
                        return tempFile;// 1262
                    } catch (IOException e) {// 1263
                        deleteQuietly(tempFile);// 1264
                        failures.add(dir.getAbsolutePath() + ": " + e.getMessage());// 1265
                    }
                }
            }
        }

        throw new IOException("Could not create temp file. Tried dirs: " + failures);// 1268
    }

    private static void cleanupStaleNativeTempFiles(String libName) {
        String ext = getPlatformExt();// 1272
        String[] tempDirs = new String[]{System.getProperty("java.io.tmpdir"), System.getenv("TEMP"), System.getenv("TMP"), System.getProperty("user.dir"), "."};// 1273 1274 1275 1276 1277
        long cutoff = System.currentTimeMillis() - 21600000L;// 1280

        for (String dirPath : tempDirs) {// 1281
            if (dirPath != null && !dirPath.isEmpty()) {// 1282
                File dir = new File(dirPath);// 1283
                if (dir.exists() && dir.isDirectory() && dir.canWrite()) {// 1284
                    File[] files = dir.listFiles((d, name) -> name.startsWith("jni_") && name.endsWith("_" + libName + ext));// 1285
                    if (files != null) {// 1286
                        for (File file : files) {// 1287
                            try {
                                if (file.lastModified() < cutoff) {// 1289
                                    deleteQuietly(file);
                                }
                            } catch (Exception var16) {// 1290
                            }
                        }
                    }
                }
            }
        }
    }// 1293

    private static void deleteQuietly(File file) {
        try {
            if (file != null && file.exists()) {// 1297
                file.delete();
            }
        } catch (Exception var2) {// 1298
        }
    }// 1299

    private static void loadOnAndroid(File libFile) {
        try {
            Class<?> relinker = Class.forName("com.getkeepsafe.relinker.ReLinker");// 1303
            Method load = relinker.getMethod("loadLibrary", String.class);// 1304
            load.invoke(null, libFile.getAbsolutePath());// 1305
        } catch (Exception e) {// 1306
            System.load(libFile.getAbsolutePath());// 1307
        }
    }// 1309

    private static byte[] tryLoadSingleFile(String path, String libName) {
        ClassLoader[] loaders = new ClassLoader[]{
                JNICLoader.class.getClassLoader(), Thread.currentThread().getContextClassLoader(), ClassLoader.getSystemClassLoader()// 1320 1321 1322 1323
        };

        for (ClassLoader cl : loaders) {// 1325
            if (cl != null) {// 1326
                try {
                    InputStream is = cl.getResourceAsStream(path);// 1328
                    if (is == null && !path.startsWith("/")) {// 1329
                        is = cl.getResourceAsStream("/" + path);
                    }

                    if (is != null) {// 1330
                        byte[] data = readAndClose(is);// 1331
                        byte[] rawNative = extractRawNativeBundle(data, libName);// 1332
                        if (rawNative != null) {// 1333
                            DIRECT_NATIVE_DATA.set(rawNative);
                        }

                        return data;// 1334
                    }
                } catch (IOException var10) {// 1336
                }
            }
        }

        return null;// 1338
    }

    private static byte[] extractRawNativeBundle(byte[] data, String libName) {
        if (data != null && data.length >= 8) {// 1342
            try {
                ByteBuffer buf = ByteBuffer.wrap(data);// 1344
                if (buf.getInt() != 1095320654) {// 1345
                    return null;
                }

                int count = buf.getInt();// 1346
                if (count >= 1 && count <= 100) {// 1347
                    String targetName = "libaide_" + detectArch() + "-" + detectPlatform() + getPlatformExt();// 1348
                    String legacyTargetName = "lib" + libName + "_" + detectArch() + "-" + detectPlatform() + getPlatformExt();// 1349
                    int i = 0;

                    while (i < count) {
                        if (buf.remaining() < 4) {// 1351
                            return null;
                        }

                        int nameLen = buf.getInt();// 1352
                        if (nameLen >= 0 && nameLen <= 1000 && buf.remaining() >= nameLen + 36) {// 1353
                            byte[] nameBytes = new byte[nameLen];// 1354
                            buf.get(nameBytes);// 1355
                            String name = new String(nameBytes, StandardCharsets.UTF_8);// 1356
                            int contentLen = buf.getInt();// 1357
                            if (isValidNativeContentLength(contentLen) && buf.remaining() >= 32 + contentLen) {// 1358
                                byte[] expectedSha = new byte[32];// 1359
                                buf.get(expectedSha);// 1360
                                byte[] content = new byte[contentLen];// 1361
                                buf.get(content);// 1362
                                if (!name.equals(targetName) && !name.equals(legacyTargetName)) {// 1363
                                    i++;// 1350
                                    continue;
                                }

                                if (!Arrays.equals(sha256(content), expectedSha)) {// 1364
                                    return null;
                                }

                                return content;// 1365
                            }

                            return null;
                        }

                        return null;
                    }

                    return null;// 1371
                } else {
                    return null;
                }
            } catch (Throwable ignored) {// 1368
                return null;// 1369
            }
        } else {
            return null;
        }
    }

    private static byte[] loadPartsFromDirectory(File dir) {
        if (dir != null && dir.exists() && dir.isDirectory()) {// 1375
            File indexFile = new File(dir, IDX_NAME);// 1376
            if (!indexFile.exists()) {// 1377
                return null;
            }

            try {
                byte[] indexData = Files.readAllBytes(indexFile.toPath());// 1379
                byte[] baseKey = hexToBytes(nbspKey());// 1380
                long salt = Long.parseUnsignedLong(nbspSeed().substring(32, 48), 16);// 1381
                long[] masterKey = deriveKey(baseKey, JNICLoader.class.getName().replace('/', '.'), null, salt);// 1382
                byte[] nonceBytes = hexToBytes(nbspSeed().substring(16, 32));// 1383
                long nonce = bytesToLong(nonceBytes, 0);// 1384
                xteaCTRTransform(indexData, 0, indexData.length, masterKey, nonce);// 1385
                ByteBuffer idxBuf = ByteBuffer.wrap(indexData);// 1387
                if (idxBuf.remaining() >= 4 && idxBuf.getInt() == 1312967000) {// 1388
                    int totalParts = idxBuf.getInt();// 1389
                    int totalSize = idxBuf.getInt();// 1390
                    int partSize = idxBuf.getInt();// 1391
                    idxBuf.getLong();// 1392
                    if (totalParts >= 1 && totalParts <= 10000 && isValidNativeContentLength(totalSize)) {// 1393
                        List<String> partNames = new ArrayList<>();// 1395
                        List<Integer> partLens = new ArrayList<>();// 1396
                        List<Long> partNonces = new ArrayList<>();// 1397
                        List<Integer> partCrcs = new ArrayList<>();// 1398

                        for (int i = 0; i < totalParts; i++) {// 1399
                            int nameLen = idxBuf.getInt();// 1400
                            byte[] nameBytes = new byte[nameLen];// 1401
                            idxBuf.get(nameBytes);// 1402
                            partNames.add(new String(nameBytes, StandardCharsets.UTF_8));// 1403
                            partLens.add(idxBuf.getInt());// 1404
                            partNonces.add(idxBuf.getLong());// 1405
                            partCrcs.add(idxBuf.getInt());// 1406
                        }

                        if (idxBuf.remaining() < 32) {// 1408
                            return null;
                        }

                        byte[] expectedSha = new byte[32];// 1409
                        idxBuf.get(expectedSha);// 1410
                        ByteArrayOutputStream baos = new ByteArrayOutputStream(totalSize);// 1412

                        for (int i = 0; i < totalParts; i++) {// 1413
                            File partFile = new File(dir, partNames.get(i));// 1414
                            if (!partFile.exists()) {// 1415
                                return null;
                            }

                            byte[] partData = Files.readAllBytes(partFile.toPath());// 1416
                            if (partData.length < 20) {// 1417
                                return null;
                            }

                            ByteBuffer pbuf = ByteBuffer.wrap(partData);// 1418
                            if (pbuf.getInt() != 1312969552) {// 1419
                                return null;
                            }

                            int pidx = pbuf.getInt();// 1420
                            long pnonce = pbuf.getLong();// 1421
                            int pcrc = pbuf.getInt();// 1422
                            int payloadLen = partData.length - 20;// 1423
                            long[] partKey = derivePartKey(masterKey, i, pnonce);// 1424
                            xteaCTRTransform(partData, 20, payloadLen, partKey, pnonce);// 1425
                            if (crc32(partData, 20, payloadLen) != pcrc) {// 1426
                                return null;
                            }

                            baos.write(partData, 20, payloadLen);// 1427
                        }

                        byte[] assembled = baos.toByteArray();// 1429
                        return !Arrays.equals(sha256(assembled), expectedSha) ? null : assembled;// 1430 1431
                    } else {
                        return null;
                    }
                } else {
                    return null;
                }
            } catch (Exception e) {// 1432
                return null;// 1433
            }
        } else {
            return null;
        }
    }

    private static byte[] hexToBytes(String hex) {
        int len = hex.length();// 1438
        if (len % 2 != 0) {// 1439
            throw new IllegalArgumentException("Hex string length must be even, got: " + len);
        }

        byte[] data = new byte[len / 2];// 1440

        for (int i = 0; i < len; i += 2) {// 1441
            data[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4) + Character.digit(hex.charAt(i + 1), 16));// 1442 1443
        }

        return data;// 1445
    }

    private static long getPid() {
        String name = ManagementFactory.getRuntimeMXBean().getName();// 1449
        int at = name.indexOf(64);// 1450
        return at > 0 ? Long.parseLong(name.substring(0, at)) : 0L;// 1451
    }

    private static long generateToken(Class<?> clazz) {
        try {
            String className = clazz.getName();// 1456
            long pid = getPid();// 1457
            byte[] seedBytes = hexToBytes(nbspSeed().substring(0, 16));// 1458
            long seed = bytesToLong(seedBytes, 0);// 1459
            int[][] frags = parseKeyFragments(nbspFrag());// 1460
            return generateChallengeToken(className, pid, seed, frags);// 1461
        } catch (Exception e) {// 1462
            return 0L;// 1463
        }
    }

    private static int[][] parseKeyFragments(String hex) {
        if (hex == null) {// 1468
            return null;
        }

        String data = hex.startsWith("NBSP_FRAG_") ? hex.substring(10) : hex;// 1471
        if (data.length() != 128) {// 1472
            return null;
        }

        int[][] frags = new int[16][4];// 1473

        for (int i = 0; i < 64; i++) {// 1474
            int val = Integer.parseInt(data.substring(i * 2, i * 2 + 2), 16);// 1475
            frags[i / 4][i % 4] = val;// 1476
        }

        return frags;// 1478
    }

    private static String detectPlatform() {
        String os = System.getProperty("os.name").toLowerCase();// 1482
        if (os.contains("win")) {// 1483
            return "windows";
        } else if (os.contains("mac")) {// 1484
            return "macos";
        } else {
            return IS_ANDROID ? "android" : "linux-gnu";// 1485 1486
        }
    }

    private static String detectArch() {
        String arch = System.getProperty("os.arch").toLowerCase();// 1490
        if (!arch.contains("amd64") && (!arch.contains("64") || arch.contains("aarch64"))) {// 1491
            if (arch.equals("aarch64") || arch.equals("arm64")) {// 1492
                return "aarch64";
            } else {
                return arch.contains("arm") ? "arm" : "x86";// 1493 1494
            }
        } else {
            return "x86_64";
        }
    }

    private static String getPlatformExt() {
        String platform = detectPlatform();// 1498
        if ("windows".equals(platform)) {// 1499
            return ".dll";
        } else {
            return "macos".equals(platform) ? ".dylib" : ".so";// 1500 1501
        }
    }

    private static native void registerNatives(Class<?> var0, long var1);
}
