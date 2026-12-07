package dev.aide.nativegen;

import dev.aide.Main;
import dev.aide.ObfuscatorConfig;
import dev.aide.model.ClassMetadataEntry;
import dev.aide.model.MethodAccessFlags;
import dev.aide.model.ObfuscationMemberRegistry;
import dev.aide.pass.bytecode.MemberRenamerPass;
import dev.aide.pass.bytecode.TrampolineObfuscationPass;
import dev.aide.util.AideLogger;
import dev.aide.util.AntWildcardMatcher;
import dev.aide.util.TaskRetryExecutor;
import org.objectweb.asm.*;
import org.objectweb.asm.commons.ClassRemapper;
import org.objectweb.asm.commons.Remapper;
import org.objectweb.asm.tree.*;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.BasicInterpreter;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.*;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;
import java.util.Map.Entry;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.CRC32;

public class NativeProtectionPipeline {
    private static final int MAGIC_PART = 1312969552;
    private static final String CONST_ENCRYPT_CHUNK_MARKER = "__AIDE_CONSTENCRYPT_CHUNK__";
    private static final long DELTA = 2654435769L;
    private static final int MAGIC_INDEX_V2 = 1312966962;
    private static final int MAGIC_RAW_BUNDLE = 1095320654;
    private static final int NATIVE_PACK_CRYPTO_CHUNK_SIZE = 1048576;
    private static final int NATIVE_PACK_HMAC_LENGTH = 32;
    private static final int XTEA_ROUNDS = 96;
    private static final int NATIVE_PACK_IO_BUFFER_SIZE = 1048576;
    private static final int MAGIC_INDEX = 1312967000;
    private static final int BLOCK_SIZE = 8;
    private final Map<String, String> stringMappings;
    private final AtomicBoolean closedFlag;
    private final NativeCompilationSession compilationSession;
    private final Set<String> processedClassNames;
    private final AntWildcardMatcher filterMatcher;
    private final String runtimeSymbolPrefix;
    private final Map<String, String> reverseClassMappings;
    private final Set<ClassMetadataEntry> protectedClasses;
    private final Set<String> generatedNativeClasses = ConcurrentHashMap.newKeySet();
    private final Main main;
    private long cacheTimestamp;
    private String resourcePrefix;
    private String nameOrTag;
    private long buildSessionSeed;
    private String jnicLoaderBinaryName;
    private byte[] digestBytes;
    private String loaderMethodName;
    private byte[] machineKeyMaterial;
    private int nativeMethodCounter;
    private byte[] encryptedPackKey;
    private String loaderLibraryMethodName;
    private boolean packKeyInitialized;
    private long encryptionNonceSeed;
    private String resourceIndexName;
    private int[][] packKeySchedule;

    public NativeProtectionPipeline(Main aideObfuscator, Map<String, String> map) {
        this.protectedClasses = ConcurrentHashMap.newKeySet();
        this.processedClassNames = ConcurrentHashMap.newKeySet();
        this.resourcePrefix = "";
        this.closedFlag = new AtomicBoolean(false);
        this.loaderMethodName = "load";
        this.loaderLibraryMethodName = "loadLibrary";
        this.runtimeSymbolPrefix = "r" + Long.toUnsignedString(new SecureRandom().nextLong(), 36).replace('-', '_');
        this.main = aideObfuscator;
        this.compilationSession = new NativeCompilationSession(this);
        this.stringMappings = new HashMap<>(map);
        this.reverseClassMappings = new HashMap<>();

        for (Entry entry : map.entrySet()) {
            this.reverseClassMappings.put((String) entry.getValue(), (String) entry.getKey());
        }

        this.filterMatcher = AntWildcardMatcher.resolveAntWildcardMatcher(aideObfuscator.getConfig().data.filters, aideObfuscator.getConfig().data.nativeConfig.filters, true);
        this.nameOrTag = aideObfuscator.getConfig().getJnicLoaderInternalName();
        this.jnicLoaderBinaryName = aideObfuscator.getConfig().getJnicLoaderBinaryName();
    }

    public NativeProtectionPipeline(Main obfuscator) {
        this(obfuscator, new HashMap<>());
    }

    private static void writeBigEndianLongInto(byte[] data, int count, long value) {
        data[count] = (byte) (value >>> 56);
        data[count + 1] = (byte) (value >>> 48);
        data[count + 2] = (byte) (value >>> 40);
        data[count + 3] = (byte) (value >>> 32);
        data[count + 4] = (byte) (value >>> 24);
        data[count + 5] = (byte) (value >>> 16);
        data[count + 6] = (byte) (value >>> 8);
        data[count + 7] = (byte) value;
    }

    private static byte[] longToBytesBigEndian(long value) {
        return ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(value).array();
    }

    private static NativeProtectionPipeline.Sha256HmacPair computeShasum(File file, byte[] bytes) throws IOException {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            MessageDigest mdAlt = MessageDigest.getInstance("SHA-256");
            MessageDigest mdNext = MessageDigest.getInstance("SHA-256");
            byte[][] bytesAlt = splitHmacKey(bytes);
            mdAlt.update(bytesAlt[0]);

            try (BufferedInputStream bufferedInputStream = new BufferedInputStream(new FileInputStream(file), 1048576)) {
                byte[] bytesNext = new byte[1048576];

                int count;
                while ((count = bufferedInputStream.read(bytesNext)) != -1) {
                    md.update(bytesNext, 0, count);
                    mdAlt.update(bytesNext, 0, count);
                }
            }

            mdNext.update(bytesAlt[1]);
            mdNext.update(mdAlt.digest());
            return new NativeProtectionPipeline.Sha256HmacPair(md.digest(), mdNext.digest());
        } catch (Exception ex) {
            throw new RuntimeException("SHA-256 not available", ex);
        }
    }

    private static long readLongBigEndian(byte[] data, int count) {
        return (long) (data[count] & 0xFF) << 56
                | (long) (data[count + 1] & 0xFF) << 48
                | (long) (data[count + 2] & 0xFF) << 40
                | (long) (data[count + 3] & 0xFF) << 32
                | (long) (data[count + 4] & 0xFF) << 24
                | (long) (data[count + 5] & 0xFF) << 16
                | (long) (data[count + 6] & 0xFF) << 8
                | data[count + 7] & 0xFF;
    }

    private static boolean isInjectionTarget(String text) {
        if (text == null) {
            return false;
        }

        String textAlt = text.replace('/', '.');
        return textAlt.startsWith("aide.ILi.Loo")
                || textAlt.startsWith("aide.ILi.NativeAssetRemapper")
                || textAlt.startsWith("aide.ILi.oL")
                || textAlt.startsWith("aide.ILi.IoO")
                || textAlt.startsWith("aide.ILi.o")
                || textAlt.startsWith("aide.ILi.OOi")
                || textAlt.startsWith("dev.aide.constencrypt.")
                || textAlt.startsWith("aide.ILi.LL0")
                || textAlt.startsWith("aide.ILi.iii")
                || textAlt.startsWith("aide.ILi.i0i")
                || textAlt.startsWith("aide.ILi.iOOO")
                || textAlt.startsWith("aide.ILi.o0")
                || textAlt.startsWith("aide.ILi.Oi1")
                || textAlt.startsWith("aide.ILi.i0")
                || textAlt.startsWith("aide.ILi.iiiI")
                || textAlt.startsWith("aide.ILi.ii00")
                || textAlt.startsWith("aide.ILi.oi")
                || textAlt.startsWith("dev.aide.utils.asm.")
                || textAlt.startsWith("aide.ILi.ii1")
                || textAlt.startsWith("aide.ILi.OO1");
    }

    private static boolean isLoaderVerified(String text, String textAlt) {
        if (text != null && textAlt != null) {
            String textNext = text.replace('.', '/');
            if (!"aide/ILi/iL0".equals(textNext) || !"verifyWithRetry".equals(textAlt) && !"verify".equals(textAlt) && !"uploadStats".equals(textAlt)) {
                return !"aide/ILi/O".equals(textNext)
                        ? "aide/ILi/I1O".equals(textNext)
                        && (
                        "getLicense".equals(textAlt)
                                || "setLicense".equals(textAlt)
                                || "getLicenseAuthApiUrl".equals(textAlt)
                                || "getLicenseAuthTimeoutMillis".equals(textAlt)
                )
                        : "verifyLicense".equals(textAlt)
                        || "handleVerificationOutcome".equals(textAlt)
                        || "createAuthClient".equals(textAlt)
                        || "firstNonBlank".equals(textAlt)
                        || "uploadProcessedClassCount".equals(textAlt)
                        || "processAppData".equals(textAlt)
                        || "hasRequiredParts".equals(textAlt)
                        || "parseJsonObjectStringValues".equals(textAlt)
                        || "parseJsonObjectArrayValue".equals(textAlt)
                        || "parseJsonStringArray".equals(textAlt)
                        || "stripJsonQuotes".equals(textAlt)
                        || "isVersionOutdated".equals(textAlt)
                        || "parseVersionPart".equals(textAlt);
            } else {
                return true;
            }
        } else {
            return false;
        }
    }

    private static boolean computeMatchesTargetPatternAlt(String text) {
        if (text == null) {
            return false;
        }

        String textAlt = text.replace('.', '/');
        return textAlt.startsWith("dev/aide/utils/license/");
    }

    private static boolean hasNestedOutput(MethodAccessFlags output, String text, String textArg) {
        if (output != null && output.getOwnerClass() != null && output.getOwnerClass().getClassNode() != null) {
            ClassNode classNode = output.getOwnerClass().getClassNode();
            if ((classNode.access & 16384) == 0) {
                return false;
            } else {
                return "values".equals(text) && textArg != null && textArg.startsWith("()[L") && textArg.endsWith(";")
                        ? true
                        : "valueOf".equals(text) && textArg != null && textArg.startsWith("(Ljava/lang/String;)L") && textArg.endsWith(";");
            }
        } else {
            return false;
        }
    }

    private static String[] formatOutputText(String text) {
        int len = text.length() / 2;
        byte[] bytes = new byte[len];

        for (int idx = 0; idx < len; idx++) {
            bytes[idx] = (byte) ((Character.digit(text.charAt(idx * 2), 16) << 4) + Character.digit(text.charAt(idx * 2 + 1), 16));
        }

        byte[] bytesAlt = new byte[len];
        byte[] bytesNext = new byte[len];
        SecureRandom secureRandom = new SecureRandom();
        secureRandom.nextBytes(bytesAlt);

        for (int idxAlt = 0; idxAlt < len; idxAlt++) {
            int count = idxAlt * 165 + 55 & 0xFF;
            bytesNext[idxAlt] = (byte) ((bytesAlt[idxAlt] ^ bytes[idxAlt] ^ count) & 0xFF);
        }

        StringBuilder out = new StringBuilder(len * 2);
        StringBuilder sb = new StringBuilder(len * 2);

        for (int idxNext = 0; idxNext < len; idxNext++) {
            out.append(String.format("%02X", bytesAlt[idxNext] & 255));
            sb.append(String.format("%02X", bytesNext[idxNext] & 255));
        }

        return new String[]{out.toString(), sb.toString()};
    }

    private static void encryptBlockWithCipher(byte[] data, int count, int countAlt, long[] numbers, long value) {
        if (countAlt > 0) {
            try {
                byte[] bytes = new byte[16];
                writeBigEndianLongInto(bytes, 0, numbers[0]);
                writeBigEndianLongInto(bytes, 8, numbers[1]);
                byte[] bytesAlt = new byte[16];
                writeBigEndianLongInto(bytesAlt, 0, value);
                writeBigEndianLongInto(bytesAlt, 8, numbers[0] ^ numbers[1] ^ value);
                Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding");
                cipher.init(1, new SecretKeySpec(bytes, "AES"), new IvParameterSpec(bytesAlt));
                byte[] bytesNext = new byte[Math.min(1048576, countAlt)];
                int countNext = count;
                int countCur = count;
                int countPrev = countAlt;

                while (countPrev > 0) {
                    int intBound = Math.min(bytesNext.length, countPrev);
                    int countExtra = cipher.update(data, countNext, intBound, bytesNext, 0);
                    if (countExtra > 0) {
                        System.arraycopy(bytesNext, 0, data, countCur, countExtra);
                        countCur += countExtra;
                    }

                    countNext += intBound;
                    countPrev -= intBound;
                }

                int countWork = cipher.doFinal(bytesNext, 0);
                if (countWork > 0) {
                    System.arraycopy(bytesNext, 0, data, countCur, countWork);
                    countCur += countWork;
                }

                if (countCur != count + countAlt) {
                    throw new IllegalStateException("NBSP transform length mismatch: " + (countCur - count) + " != " + countAlt);
                }
            } catch (Exception ex) {
                throw new RuntimeException("NBSP transform failed", ex);
            }
        }
    }

    private static long[] deriveKeyWords(long[] numbers, int count, long value) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(longToBytesBigEndian(numbers[0]));
            md.update(longToBytesBigEndian(numbers[1]));
            md.update(encodeBigEndianInt(count));
            md.update(longToBytesBigEndian(value));
            byte[] digestBytesAlt = md.digest();
            return new long[]{readLongBigEndian(digestBytesAlt, 0), readLongBigEndian(digestBytesAlt, 8)};
        } catch (Exception ex) {
            throw new RuntimeException("SHA-256 not available", ex);
        }
    }

    private static void buildXteaRoundWords(long value, long[] numbers, byte[] data) {
        int count = (int) (value >>> 32);
        int countAlt = (int) value;
        int countNext = (int) (numbers[0] >>> 32);
        int countCur = (int) numbers[0];
        int countPrev = (int) (numbers[1] >>> 32);
        int countExtra = (int) numbers[1];
        int[] intArray = new int[]{countNext, countCur, countPrev, countExtra};
        int intCount = 0;

        for (int idx = 0; idx < 96; idx++) {
            count += (countAlt << 4 ^ countAlt >>> 5) + countAlt ^ intCount + intArray[intCount & 3];
            intCount = (int) (intCount + 2654435769L);
            countAlt += (count << 4 ^ count >>> 5) + count ^ intCount + intArray[intCount >>> 11 & 3];
        }

        data[0] = (byte) (count >>> 24);
        data[1] = (byte) (count >>> 16);
        data[2] = (byte) (count >>> 8);
        data[3] = (byte) count;
        data[4] = (byte) (countAlt >>> 24);
        data[5] = (byte) (countAlt >>> 16);
        data[6] = (byte) (countAlt >>> 8);
        data[7] = (byte) countAlt;
    }

    private static byte[] encodeBigEndianInt(int count) {
        return ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(count).array();
    }

    private static void patchFileAt(RandomAccessFile randomAccessFile, long seed, byte[] bytes, long seedAlt, byte[] bytesAlt, int count, int countAlt) throws IOException {
        int intCount = 0;
        if (seedAlt < seed) {
            int intBound = (int) Math.min(countAlt, seed - seedAlt);
            randomAccessFile.seek(seedAlt);
            randomAccessFile.readFully(bytesAlt, count, intBound);
            intCount += intBound;
        }

        int countNext = countAlt - intCount;
        if (countNext > 0) {
            long seedNext = seedAlt + intCount - seed;
            if (seedNext < 0L || seedNext > bytes.length || seedNext + countNext > bytes.length) {
                throw new EOFException("NBSP logical range exceeds HMAC trailer");
            }

            System.arraycopy(bytes, (int) seedNext, bytesAlt, count + intCount, countNext);
        }
    }

    private static boolean hasIndexMarker(List<FieldNode> items) {
        boolean booleanFlag = false;
        boolean flag = false;
        boolean flagAlt = false;
        boolean flagNext = false;
        boolean flagCur = false;
        boolean flagPrev = false;
        boolean flagExtra = false;

        for (FieldNode fieldNode : items) {
            switch (fieldNode.name) {
                case "IDX_NAME":
                    booleanFlag = true;
                    break;
                case "NBSP_KEY_A":
                    flag = true;
                    break;
                case "NBSP_KEY_B":
                    flagAlt = true;
                    break;
                case "NBSP_HMAC_A":
                    flagNext = true;
                    break;
                case "NBSP_HMAC_B":
                    flagCur = true;
                    break;
                case "NBSP_FRAG_A":
                    flagPrev = true;
                    break;
                case "NBSP_FRAG_B":
                    flagExtra = true;
            }
        }

        return booleanFlag && flag && flagAlt && flagNext && flagCur && flagPrev && flagExtra;
    }

    private static int crc32OfRange(byte[] data, int count, int countAlt) {
        CRC32 cRC32 = new CRC32();
        cRC32.update(data, count, countAlt);
        return (int) cRC32.getValue();
    }

    private static byte[] hmacSha256(byte[] data, byte[] dataAlt) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[][] bytes = splitHmacKey(dataAlt);
            byte[] bytesAlt = bytes[0];
            byte[] bytesNext = bytes[1];
            md.update(bytesAlt);
            md.update(data);
            byte[] digestBytesAlt = md.digest();
            md.reset();
            md.update(bytesNext);
            md.update(digestBytesAlt);
            return md.digest();
        } catch (Exception ex) {
            throw new RuntimeException("SHA-256 not available", ex);
        }
    }

    private static byte[] sha256Bytes(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (Exception ex) {
            throw new RuntimeException("SHA-256 not available", ex);
        }
    }

    private static byte[][] splitHmacKey(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digestBytesAlt = data.length > 64 ? md.digest(data) : Arrays.copyOf(data, 64);
            if (digestBytesAlt.length < 64) {
                digestBytesAlt = Arrays.copyOf(digestBytesAlt, 64);
            }

            byte[] bytes = new byte[64];
            byte[] bytesAlt = new byte[64];

            for (int idx = 0; idx < 64; idx++) {
                bytes[idx] = (byte) (digestBytesAlt[idx] ^ 54);
                bytesAlt[idx] = (byte) (digestBytesAlt[idx] ^ 92);
            }

            return new byte[][]{bytes, bytesAlt};
        } catch (Exception ex) {
            throw new RuntimeException("SHA-256 not available", ex);
        }
    }

    private boolean isEnumValue(String text, String textAlt) {
        if (text != null && textAlt != null) {
            String textNext = text.replace('.', '/');
            ClassMetadataEntry classEntry = null;
            if (this.main.classes.containsKey(textNext)) {
                classEntry = this.main.classes.get(textNext);
            } else if (this.main.classpath.containsKey(textNext)) {
                classEntry = this.main.classpath.get(textNext);
            } else {
                for (Entry entry : this.main.classes.entrySet()) {
                    String textCur = this.reverseClassMappings.getOrDefault(entry.getKey(), (String) entry.getKey());
                    if (textCur.equals(textNext) || textCur.equals(text)) {
                        classEntry = (ClassMetadataEntry) entry.getValue();
                        break;
                    }
                }
            }

            if (classEntry != null) {
                ClassNode classNode = classEntry.getClassNode();
                boolean flag = (classNode.access & 512) != 0;
                boolean flagAlt = (classNode.access & 16384) != 0;
                if (flag && ("values".equals(textAlt) || "valueOf".equals(textAlt))) {
                    AideLogger.warn("Invalid trampoline: interface {} does not have method {}", text, textAlt);
                    return true;
                }

                if (!flagAlt && ("values".equals(textAlt) || "valueOf".equals(textAlt))) {
                    AideLogger.warn("Invalid trampoline: non-enum class {} does not have method {}", text, textAlt);
                    return true;
                }

                boolean booleanFlag = false;

                for (MethodAccessFlags methodEntry : classEntry.getMethods()) {
                    if (textAlt.equals(methodEntry.getMethodName()) || textAlt.equals(methodEntry.getMethodNode().name)) {
                        booleanFlag = true;
                        break;
                    }
                }

                if (Main.runtimeMemberNames[0].equals(textAlt) || Main.runtimeMemberNames[1].equals(textAlt)) {
                    booleanFlag = true;
                }

                if (!booleanFlag) {
                    AideLogger.warn("Invalid trampoline: method {} not found in {}, skipping native ensureInit", textAlt, text);
                    return true;
                }
            } else if ("values".equals(textAlt) || "valueOf".equals(textAlt)) {
                AideLogger.warn("Invalid trampoline: target class {} not loaded for method {}, skipping", text, textAlt);
                return true;
            }

            return false;
        } else {
            return true;
        }
    }

    private boolean isEligibleMethodOrInsn(MethodNode methodNode) {
        int intCount = 0;
        int count = 0;
        int countAlt = 0;

        for (AbstractInsnNode idx = methodNode.instructions.getFirst(); idx != null; idx = idx.getNext()) {
            int intOpcode = idx.getOpcode();
            if (intOpcode >= 0) {
                if (this.isSingleByteOpcodeRange(intOpcode)) {
                    countAlt++;
                }

                if (idx instanceof MethodInsnNode) {
                    count++;
                }

                if (intOpcode == 187 || intOpcode == 189 || intOpcode == 192 || intOpcode == 193 || intOpcode == 180 || intOpcode == 181 || intOpcode == 185 || intOpcode == 182) {
                    intCount++;
                }
            }
        }

        return intCount + count >= 8 && countAlt < intCount;
    }

    private boolean isLargeMethod(MethodAccessFlags output) {
        MethodNode methodNode = output.getMethodNode();
        if (methodNode.instructions.size() > 15) {
            return false;
        }

        if ((methodNode.access & 256) != 0) {
            return false;
        }

        boolean booleanFlag = false;

        for (AbstractInsnNode idx = methodNode.instructions.getFirst(); idx != null; idx = idx.getNext()) {
            if (idx instanceof MethodInsnNode methodInsn && ObfuscationMemberRegistry.computeMatchesTargetPattern(methodInsn.owner, methodInsn.name, methodInsn.desc)) {
                booleanFlag = true;
                break;
            }
        }

        return booleanFlag;
    }

    private boolean rejectOwnedContext(ClassMetadataEntry context, boolean flag) {
        String name = context.getName();
        if (this.hasConstEncryptChunkField(context)) {
            return false;
        }

        if (name.contains("$$Lambda$") || name.contains("$Lambda")) {
            return false;
        }

        if ((context.getClassNode().access & 512) != 0) {
            return false;
        }

        if (this.main.getConfig().data.preInjection.enable && this.main.getNativeAssetRemapper() != null) {
            if (NativeAssetRemapper.isLegacyAideClass(name)) {
                return false;
            }

            if (this.main.getNativeAssetRemapper().computeMatchesTargetPattern(name)) {
                return false;
            }
        }

        String text = this.main.getConfig().config$getEncryptionMasterName();
        String textAlt = this.main.getConfig().getEncryptionServiceInternalName();
        if (!name.equals(text) && !name.equals(textAlt) && !name.startsWith(text + Main.runtimeMemberNames[3])) {
            String textNext = this.reverseClassMappings.getOrDefault(name, name);
            return textNext.equals(text) || textNext.equals(textAlt) || textNext.startsWith(text + Main.runtimeMemberNames[3]) ? false : !this.main.getConfig().data.preInjection.enable || !NativeAssetRemapper.isLegacyAideClass(textNext);
        } else {
            return false;
        }
    }

    private byte[] extractClassBytesWithDescriptor(byte[] data, String text, String textAlt, String[] parts) {
        ClassReader cr = new ClassReader(data);
        cr.accept(new NativeProtectionPipeline.NativeMethodLookupVisitor(text, parts), 0);
        if (parts != null && parts[0] != null && !parts[0].equals(textAlt)) {
            AideLogger.info("Resolved native method by desc {}: {} -> {}", text, parts[0], textAlt);
            return this.emitGeneratedClassAlt(data, parts[0], textAlt);
        } else {
            return data;
        }
    }

    private boolean isNativeLibraryPath(String text) {
        if (text == null) {
            return false;
        }

        String textAlt = text.toLowerCase();
        return textAlt.endsWith(".dll") || textAlt.endsWith(".so") || textAlt.endsWith(".dylib") || textAlt.contains(".so.");
    }

    private void reflectMethodHandle(String text, String textAlt) {
        int intCount = 0;

        for (ClassMetadataEntry classEntry : new ArrayList<>(this.main.classes.values())) {
            ClassNode classNode = classEntry.getClassNode();
            if (classNode.fields != null) {
                boolean flag = false;

                for (FieldNode fieldNode : classNode.fields) {
                    if ("targetMethod".equals(fieldNode.name) && "Ljava/lang/reflect/Method;".equals(fieldNode.desc)) {
                        flag = true;
                        break;
                    }
                }

                if (flag) {
                    boolean booleanFlag = false;

                    label68:
                    for (MethodNode methodNode : classNode.methods) {
                        if (methodNode.instructions != null) {
                            for (AbstractInsnNode insn : methodNode.instructions) {
                                if (insn instanceof LdcInsnNode ldcInsn && text.equals(ldcInsn.cst)) {
                                    booleanFlag = true;
                                    break label68;
                                }
                            }
                        }
                    }

                    if (booleanFlag) {
                        byte[] rawBytes = this.emitGeneratedClass(classEntry.toByteArray(), text, textAlt);
                        ClassReader cr = new ClassReader(rawBytes);
                        ClassMetadataEntry classEntryAlt = new ClassMetadataEntry(cr, false, rawBytes);
                        this.main.classes.put(classEntry.getName(), classEntryAlt);
                        intCount++;
                    }
                }
            }
        }

        if (intCount > 0) {
            AideLogger.info("Updated {} trampoline(s): {} -> {}", intCount, text, textAlt);
        }
    }

    private boolean hasFieldAnnotations(ClassMetadataEntry context) {
        return context.getClassNode() != null && context.getClassNode().fields != null && hasIndexMarker(context.getClassNode().fields);
    }

    private List<MethodAccessFlags> isInterfaceFlag(ClassMetadataEntry context, MethodAccessFlags output) {
        String entryName = context.getName() + Main.runtimeMemberNames[4] + output.getMethodName() + output.getMethodDescriptor();
        if (this.generatedNativeClasses.contains(entryName)) {
            return List.of();
        }

        if ((context.getClassNode().access & 512) != 0) {
            return List.of();
        }

        boolean entryNameAlt = ObfuscationMemberRegistry.computeMatchesTargetPattern(context.getName(), output.getMethodNode().name, output.getMethodNode().desc);
        if (!entryNameAlt && (output.getMethodNode().access & 64) != 0 && !this.computeMatchesTargetPattern()) {
            return List.of();
        }

        String entryNameNext = context.getName();
        if (entryNameNext.contains("/")) {
            entryNameNext = entryNameNext.substring(entryNameNext.lastIndexOf(47) + 1);
        }

        AideLogger.setCurrentTask("Native: " + entryNameNext + Main.runtimeMemberNames[4] + output.getMethodName());
        if ("ensureInit".equals(output.getMethodNode().name) && this.shouldSkipClass(context.getName())) {
            TrampolineObfuscationPass trampolineObfuscationPass = this.main.getTrampolinePass();
            if (trampolineObfuscationPass != null) {
                TrampolineObfuscationPass.TrampolineTargetEntry entryNameCur = trampolineObfuscationPass.lookupTrampolineTarget(context.getName());
                if (entryNameCur != null) {
                    if (this.isEnumValue(entryNameCur.getTrampolineClassName(), entryNameCur.getKeyToken())) {
                        AideLogger.warn("Skipping invalid trampoline ensureInit for {} -> {}.{} (target invalid)", context.getName(), entryNameCur.getTrampolineClassName(), entryNameCur.getKeyToken());
                        return List.of();
                    }

                    this.compilationSession.renderThroughDelegate(context, output, entryNameCur.getTrampolineClassName(), entryNameCur.getKeyToken(), entryNameCur.getTrampolineMethodName(), entryNameCur.getStaticTarget());
                    this.stripMethodBody(output);
                    this.generatedNativeClasses.add(entryName);
                    return List.of();
                }
            }
        }

        List items = ObfuscationMemberRegistry.computeMatchesTargetPatternAlt(context.getName(), output.getMethodNode().name, output.getMethodNode().desc) ? List.of() : this.transformInstructions(context, output);

        for (MethodAccessFlags methodEntry : ((java.util.Collection<MethodAccessFlags>) items)) {
            this.compilationSession.getCodegenSupport().recordJoinedSignature(context.getName(), methodEntry.getMethodNode().name, methodEntry.getMethodNode().desc);
            if (!this.registerNativeMethod(context, methodEntry)) {
                return List.of();
            }
        }

        String text = this.compilationSession.formatOutputText(context, output);
        if (text != null && !text.isEmpty()) {
            AideLogger.debug("Native method registered for C generation: {}.{}{}", context.getName(), output.getMethodNode().name, output.getMethodNode().desc);
            this.stripMethodBody(output);
            this.generatedNativeClasses.add(entryName);
            return items;
        } else {
            this.compilationSession.getMethodRegistry().computeUnregisterMember(context.getName(), output.getMethodNode().name, output.getMethodNode().desc);
            AideLogger.warn("Native code generation returned empty for {}, skipping native obfuscation.", entryName);
            return List.of();
        }
    }

    private void logLoaderTemplate(ClassMetadataEntry classEntry, ConcurrentHashMap<String, ClassMetadataEntry> map) {
        if (this.closedFlag.compareAndSet(false, true)) {
            byte[] bytes = null;
            if (this.main.getConfig().data.preInjection.enable && this.main.getNativeAssetRemapper() != null) {
                ClassMetadataEntry classEntryAlt = this.resolveClassMetadataEntry();
                if (classEntryAlt != null) {
                    AideLogger.info("Pre-injection: Loaded JNICLoader template: {}", classEntryAlt.getName());
                    byte[] rawBytes = classEntryAlt.toByteArray();
                    bytes = this.replaceNbspVault(rawBytes);
                }
            }

            if (bytes == null) {
                try {
                    String text = "/" + this.nameOrTag + ".class";
                    InputStream in = this.getClass().getResourceAsStream(text);
                    if (in == null) {
                        in = this.getClass().getResourceAsStream("/aide/ILi/iiI.class");
                    }

                    // The template ships as dev/aide/JNICLoader, which is not necessarily the
                    // configured loader package; fall back to that canonical location before
                    // giving up and synthesising a method-less stub.
                    if (in == null) {
                        in = this.getClass().getResourceAsStream("/" + NativeAssetRemapper.ORIGINAL_LOADER_NAME + ".class");
                    }

                    if (in != null) {
                        AideLogger.info("Loaded JNICLoader from classpath");
                        bytes = this.replaceNbspVault(this.readStreamFully(in));
                    } else {
                        byte[] bytesAlt = NativeAssetRemapper.readStreamBytes(this.getClass(), "/binaries/aide-loader.bin", "dev/aide/JNICLoader.class");
                        if (bytesAlt == null) {
                            AideLogger.warn("JNICLoader.class not found, generating dynamically...");
                            byte[] bytesNext = this.emitGeneratedClass(this.nameOrTag);
                            ClassMetadataEntry classReader = ClassMetadataEntry.createClassAnalyzer(new ClassReader(bytesNext), bytesNext);
                            classReader.getClassNode().version = 52;
                            map.put(this.nameOrTag, classReader);
                            return;
                        }

                        AideLogger.info("Loaded JNICLoader from aide-loader.bin");
                        bytes = this.replaceNbspVault(bytesAlt);
                    }
                } catch (Exception ex) {
                    AideLogger.error("Failed to inject {}", this.jnicLoaderBinaryName, ex);
                    return;
                }
            }

            if (bytes != null) {
                try {
                    bytes = this.emitGeneratedClass(bytes, this.nameOrTag);
                    ClassMetadataEntry classReaderAlt = ClassMetadataEntry.createClassAnalyzer(new ClassReader(bytes), bytes);
                    classReaderAlt.getClassNode().version = 52;
                    map.put(this.nameOrTag, classReaderAlt);
                    this.renameMethodRefs(classReaderAlt);
                } catch (Exception exAlt) {
                    AideLogger.error("Failed to create loader wrapper", exAlt);
                }
            }
        }

        InsnList insns = new InsnList();
        String textAlt = this.main.sessionSecondaryId.toString().replace("-", "");
        insns.add(new LdcInsnNode(textAlt));
        insns.add(new LdcInsnNode(Type.getObjectType(classEntry.getName())));
        insns.add(new MethodInsnNode(184, this.nameOrTag, this.loaderMethodName, "(Ljava/lang/String;Ljava/lang/Class;)V", false));
        MethodNode methodNode = classEntry.hasMethodWithName(Main.runtimeMemberNames[0], Main.runtimeMemberNames[2]);
        if (methodNode == null) {
            methodNode = new MethodNode(8, Main.runtimeMemberNames[0], Main.runtimeMemberNames[2], null, null);
            classEntry.registerFieldNode(methodNode);
            methodNode.instructions.add(insns);
            methodNode.instructions.add(new InsnNode(177));
        } else {
            methodNode.instructions.insert(insns);
        }

        if (methodNode.maxLocals < 2) {
            methodNode.maxLocals = 2;
        }

        if (methodNode.maxStack < 2) {
            methodNode.maxStack = 2;
        }
    }

    private boolean hasUntouchedInstructions(ClassMetadataEntry context) {
        for (MethodAccessFlags methodEntry : context.getMethods()) {
            int count = methodEntry.getMethodNode().access;
            if ((count & 1024) == 0 && (count & 256) == 0 && methodEntry.getMethodNode().instructions != null && methodEntry.getMethodNode().instructions.size() != 0) {
                String text = methodEntry.getMethodName();
                return true;
            }
        }

        return false;
    }

    private boolean hasConstEncryptChunkField(ClassMetadataEntry context) {
        if (context != null && context.getClassNode() != null && context.getClassNode().fields != null) {
            for (FieldNode fieldNode : context.getClassNode().fields) {
                if ("__AIDE_CONSTENCRYPT_CHUNK__".equals(fieldNode.name)) {
                    return true;
                }
            }

            return false;
        } else {
            return false;
        }
    }

    private boolean hasTryCatch(MethodNode methodNode) {
        int intCount = 0;
        int count = 0;

        for (AbstractInsnNode idx = methodNode.instructions.getFirst(); idx != null; idx = idx.getNext()) {
            int intOpcode = idx.getOpcode();
            if (intOpcode >= 0) {
                if (this.isSingleByteOpcodeRange(intOpcode)) {
                    intCount++;
                }

                if (idx instanceof MethodInsnNode) {
                    count++;
                }
            }
        }

        return intCount >= 8 && intCount >= count;
    }

    private String prefixOrKeepMarker(String text) {
        return text.isEmpty() ? this.resourceIndexName : text + this.resourceIndexName;
    }

    private File readNonBlankName(ObfuscatorConfig config) {
        String text = config.data.nativeConfig.exportLibraries.dir;
        if (text != null && !text.isBlank()) {
            return new File(text);
        }

        File file = new File(config.data.outputJarPath);
        File fileAlt = file.getParentFile();
        if (fileAlt == null) {
            fileAlt = new File(".");
        }

        return new File(fileAlt, "native-libraries");
    }

    private String resolveProtectorOutput(MethodAccessFlags output) {
        MethodNode methodNode = output.getMethodNode();
        String entryName = output.getOwnerClass().getName();
        String text = this.reverseClassMappings.getOrDefault(entryName, entryName);
        MemberRenamerPass memberRenamerPass = this.main.getPrimaryRenamerPass();
        if (memberRenamerPass != null) {
            String textAlt = methodNode.name;
            String descriptor = methodNode.desc;

            for (Entry entry : memberRenamerPass.getPackageMappings().entrySet()) {
                if (textAlt.equals(entry.getValue())) {
                    String textNext = (String) entry.getKey();
                    String textCur = text + Main.runtimeMemberNames[4];
                    if (textNext.startsWith(textCur) && textNext.endsWith(descriptor)) {
                        String len = textNext.substring(textCur.length(), textNext.length() - descriptor.length());
                        if (!len.isEmpty()) {
                            return len;
                        }
                    }
                }
            }
        }

        return output.getMethodName();
    }

    private boolean isSingleByteOpcodeRange(int count) {
        return switch (count) {
            case 96, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116,
                 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 128, 129, 130, 131, 132, 133, 134, 135, 136,
                 137, 138, 139, 140, 141, 142, 143, 144 -> true;
            default -> false;
        };
    }

    public void computeProcessTargetItem(ObfuscatorConfig config) {
        String text = "";
        if (this.nameOrTag.contains("/")) {
            text = this.nameOrTag.substring(0, this.nameOrTag.lastIndexOf(47) + 1);
        }

        AideLogger.info("Preparing to save JAR with {} resources", this.main.resources.size());
        int intCount = 0;

        for (Entry entry : this.main.resources.entrySet()) {
            if (((String) entry.getKey()).startsWith(text)
                    || ((String) entry.getKey()).endsWith(".dat")
                    || ((String) entry.getKey()).endsWith(".ide")
                    || ((String) entry.getKey()).endsWith(".idx")) {
                AideLogger.debug("  -> Native resource: {} ({} bytes)", entry.getKey(), ((byte[]) entry.getValue()).length);
                intCount++;
            }
        }

        if (intCount == 0 && config.data.nativeConfig.enable) {
            AideLogger.error("WARNING: No native resources found before saving JAR!");
        } else {
            AideLogger.info("Found {} native resources ready for packaging", intCount);
        }
    }

    private boolean analyzeFrame(MethodAccessFlags output, String text) {
        if (output == null) {
            return false;
        }

        MethodNode methodNode = output.getMethodNode();
        if (methodNode != null && methodNode.instructions != null) {
            String textAlt = output.getMethodName();
            String textNext = output.getMethodDescriptor();
            if (textAlt == null || textNext == null || text == null) {
                return false;
            }

            if (text.contains("/T_") && text.contains("_")) {
                return this.applyCrypto(output);
            }

            if (!Main.runtimeMemberNames[0].equals(textAlt) && !Main.runtimeMemberNames[1].equals(textAlt)) {
                String textCur = this.resolveProtectorOutput(text, output);
                boolean flag = this.computeMatchesTargetPattern();
                if (isLoaderVerified(text, textCur) && !flag) {
                    return false;
                }

                int count = methodNode.access;
                boolean entryName = ObfuscationMemberRegistry.computeMatchesTargetPattern(output.getOwnerClass().getName(), methodNode.name, methodNode.desc);
                if (!entryName && (count & 64) != 0 && !flag) {
                    return false;
                }

                if (!entryName && textAlt.startsWith("lambda$") && !flag) {
                    return false;
                }

                if (!entryName && hasNestedOutput(output, textAlt, textNext) && !flag) {
                    return false;
                }

                if (ObfuscationMemberRegistry.computeMatchesTargetPattern(output.getOwnerClass().getName(), methodNode.name, methodNode.desc)) {
                    if (methodNode.instructions.size() == 0) {
                        return false;
                    }

                    if (this.dispatchOnOpcode(methodNode)) {
                        return false;
                    }

                    if (this.scanLabelNodesAlt(methodNode)) {
                        return false;
                    }

                    try {
                        new Analyzer<>(new BasicInterpreter()).analyze(text, methodNode);
                        return true;
                    } catch (Exception ex) {
                        AideLogger.debug("Native method failed stack analysis: {}.{} — {} ({})", text, textAlt, ex.getMessage(), ex.getClass().getSimpleName());
                        return false;
                    }
                } else if ("decrypt".equals(textAlt) && "(Ljava/lang/String;)Ljava/lang/String;".equals(textNext) && (count & 2) != 0 && (count & 8) != 0) {
                    return false;
                } else if ("findClass".equals(textAlt) && "(Ljava/lang/String;)Ljava/lang/Class;".equals(textNext)) {
                    return false;
                } else if ("getResourceAsStream".equals(textAlt) && "(Ljava/lang/String;)Ljava/io/InputStream;".equals(textNext)) {
                    return false;
                } else if ((count & 1024) != 0 || (count & 256) != 0) {
                    return false;
                } else if (methodNode.instructions.size() == 0) {
                    return false;
                } else if (this.dispatchOnOpcode(methodNode)) {
                    this.processedClassNames.add(textAlt);
                    return false;
                } else if (this.isSyntheticMethod(methodNode, textAlt, textNext) && !this.main.getConfig().data.nativeConfig.vm.enable) {
                    return false;
                } else if (this.containsStackTraceInspection(methodNode) && !flag) {
                    return false;
                } else if (this.scanLabelNodesAlt(methodNode) && !flag) {
                    return false;
                } else if (!this.filterMatcher.matchesMethodByName(text, methodNode)) {
                    return false;
                } else {
                    return this.isEligibleMethodOrInsn(methodNode, textAlt, textNext) && !this.main.getConfig().data.nativeConfig.vm.enable ? false : !this.isLargeMethod(output);
                }
            } else {
                return false;
            }
        } else {
            return false;
        }
    }

    private List<MethodAccessFlags> transformInstructions(ClassMetadataEntry context, MethodAccessFlags output) {
        InsnList insns = output.getMethodNode().instructions;
        if (insns != null && insns.size() != 0) {
            ArrayList items = new ArrayList();

            for (AbstractInsnNode idx = insns.getFirst(); idx != null; idx = idx.getNext()) {
                if (idx instanceof InvokeDynamicInsnNode) {
                    items.add((InvokeDynamicInsnNode) idx);
                }
            }

            if (items.isEmpty()) {
                return List.of();
            }

            ArrayList len = new ArrayList(items.size());

            for (InvokeDynamicInsnNode invokeDynamicInsnNode : ((java.util.Collection<InvokeDynamicInsnNode>) items)) {
                String name = ObfuscationMemberRegistry.formatOutputText(context.getName(), invokeDynamicInsnNode.desc, invokeDynamicInsnNode.hashCode());

                while (context.hasMethodWithName(name, invokeDynamicInsnNode.desc) != null) {
                    name = ObfuscationMemberRegistry.formatOutputText(context.getName(), invokeDynamicInsnNode.desc, name.hashCode());
                }

                boolean flag = this.isStringConcatFactory(invokeDynamicInsnNode);
                MethodNode methodNode = new MethodNode(4104, name, invokeDynamicInsnNode.desc, null, null);
                InsnList insnsAlt = methodNode.instructions;
                Type[] types = Type.getArgumentTypes(invokeDynamicInsnNode.desc);
                int intCount = 0;

                for (Type typeAlt : types) {
                    insnsAlt.add(new VarInsnNode(typeAlt.getOpcode(21), intCount));
                    intCount += typeAlt.getSize();
                }

                insnsAlt.add(invokeDynamicInsnNode.clone(null));
                Type type = Type.getReturnType(invokeDynamicInsnNode.desc);
                insnsAlt.add(new InsnNode(type.getOpcode(172)));
                methodNode.maxLocals = intCount;
                methodNode.maxStack = Math.max(intCount, 1);
                context.registerFieldNode(methodNode);
                ObfuscationMemberRegistry.computeProcessTargetItemAlt(context.getName(), name, invokeDynamicInsnNode.desc);
                MethodNode methodNodeAlt = context.hasMethodWithName(name, invokeDynamicInsnNode.desc);
                if (flag && methodNodeAlt != null) {
                    len.add(MethodAccessFlags.createMethodAnalyzer(methodNodeAlt, context));
                }

                insns.set(invokeDynamicInsnNode, new MethodInsnNode(184, context.getName(), name, invokeDynamicInsnNode.desc, false));
            }

            return len;
        } else {
            return List.of();
        }
    }

    private boolean shouldSkipClass(String text) {
        if (this.parseTypeMarkerSuffix(text)) {
            return true;
        }

        String textAlt = this.reverseClassMappings.get(text);
        if (this.parseTypeMarkerSuffix(textAlt)) {
            return true;
        }

        TrampolineObfuscationPass trampolineObfuscationPass = this.main.getTrampolinePass();
        return trampolineObfuscationPass != null && trampolineObfuscationPass.lookupTrampolineTarget(text) != null;
    }

    private boolean isEligibleMethodOrInsnAlt(MethodNode methodNode) {
        for (AbstractInsnNode idx = methodNode.instructions.getFirst(); idx != null; idx = idx.getNext()) {
            int intOpcode = idx.getOpcode();
            if (intOpcode >= 0) {
                switch (intOpcode) {
                    case 168:
                    case 169:
                        return true;
                }
            }
        }

        return false;
    }

    private String normalizeTextOrCheckBlank(String text, String textAlt) {
        String textNext = text.isEmpty() ? "" : text;
        return textNext + this.resourcePrefix + textAlt;
    }

    private String windowsArchTriplet(String text) {
        String textAlt = switch (text) {
            case "WINDOWS_X86_64" -> "x86_64-windows";
            case "LINUX_X86_64" -> "x86_64-linux-gnu";
            case "MACOS_X86_64" -> "x86_64-macos";
            case "MACOS_ARM64" -> "aarch64-macos";
            case "ANDROID_ARM64" -> "aarch64-linux-android";
            case "ANDROID_ARM32" -> "arm-linux-androideabi";
            case "ANDROID_X86" -> "x86-linux-android";
            case "ANDROID_X86_64" -> "x86_64-linux-android";
            default -> text.toLowerCase().replace("_", "-");
        };
        String textNext;
        if (text.startsWith("WINDOWS")) {
            textNext = ".dll";
        } else if (text.startsWith("MACOS")) {
            textNext = ".dylib";
        } else {
            textNext = ".so";
        }

        return "libaide_" + textAlt + textNext;
    }

    public void runNativeObfuscation() {
        AideLogger.info("Starting Native obfuscation...");
        if (this.main.getRenamerPass() != null) {
            Map<String, String> map = this.main.getRenamerPass().getClassNameMappings();

            for (Map.Entry<String, String> entry : map.entrySet()) {
                this.stringMappings.putIfAbsent((String) entry.getKey(), (String) entry.getValue());
                this.reverseClassMappings.putIfAbsent((String) entry.getValue(), (String) entry.getKey());
            }

            AideLogger.info("Loaded {} class mappings from Renamer", map.size());
            if (this.main.getPrimaryRenamerPass() != null) {
                Map<String, String> mapAlt = this.main.getPrimaryRenamerPass().getClassNameMappings();

                for (Map.Entry<String, String> entryAlt : mapAlt.entrySet()) {
                    this.stringMappings.putIfAbsent((String) entryAlt.getKey(), (String) entryAlt.getValue());
                    this.reverseClassMappings.putIfAbsent((String) entryAlt.getValue(), (String) entryAlt.getKey());
                }

                AideLogger.info("Loaded {} class mappings from Trampoline Renamer", mapAlt.size());
            }

            if (this.main.getConfig().data.preInjection.enable && this.main.getNativeAssetRemapper() != null) {
                String text = this.main.getNativeAssetRemapper().internalToBinaryName();
                if (text != null && !text.isEmpty() && !text.equals(this.nameOrTag)) {
                    if (!text.contains("/")) {
                        text = text.replace('.', '/');
                    }

                    this.nameOrTag = text;
                    this.jnicLoaderBinaryName = this.nameOrTag.replace('/', '.');
                    AideLogger.info("Pre-injection: LOADER_CLASS updated to: {}", this.nameOrTag);
                }
            }

            String textAlt = null;
            if (map.containsKey("aide/ILi/iiI")) {
                textAlt = (String) map.get("aide/ILi/iiI");
            } else if (map.containsKey("aide.ILi.iiI")) {
                textAlt = (String) map.get("aide.ILi.iiI");
            } else {
                for (Entry entryNext : this.main.classes.entrySet()) {
                    if (this.hasFieldAnnotations((ClassMetadataEntry) entryNext.getValue())) {
                        textAlt = (String) entryNext.getKey();
                        AideLogger.info("LOADER_CLASS recovered from class signature: {}", textAlt);
                        break;
                    }
                }
            }

            if (textAlt != null && !textAlt.isEmpty()) {
                String textNext = textAlt.contains("/") ? textAlt : textAlt.replace('.', '/');
                if (!textNext.equals(this.nameOrTag)) {
                    this.nameOrTag = textNext;
                    this.jnicLoaderBinaryName = this.nameOrTag.replace('/', '.');
                    AideLogger.info("LOADER_CLASS synced to Renamer mapping: {}", this.nameOrTag);
                }
            }
        }

        this.compilationSession.getStackVmEmitter().setMethodMap(this.transformInstructions());
        if (!this.nameOrTag.contains("/")) {
            this.nameOrTag = this.nameOrTag.replace('.', '/');
        }

        this.compilationSession.getShardManager().setLoaderClassOverrideAlt(this.nameOrTag);
        int intSize = this.main.resources.size();
        AideLogger.info("Resources before Native processing: {}", intSize);
        SecureRandom secureRandom = new SecureRandom();
        this.machineKeyMaterial = new byte[16];
        secureRandom.nextBytes(this.machineKeyMaterial);
        this.encryptionNonceSeed = secureRandom.nextLong();
        this.buildSessionSeed = secureRandom.nextLong();
        this.cacheTimestamp = secureRandom.nextLong();
        this.digestBytes = new byte[32];
        secureRandom.nextBytes(this.digestBytes);
        this.packKeySchedule = new int[16][4];

        for (int idx = 0; idx < 16; idx++) {
            for (int idxAlt = 0; idxAlt < 4; idxAlt++) {
                this.packKeySchedule[idx][idxAlt] = secureRandom.nextInt(256);
            }
        }

        this.compilationSession.getShardManager().setStringPoolTokens(this.packKeySchedule, this.encryptionNonceSeed);
        this.resourceIndexName = "IDX_" + this.randomHexToken(20);
        if (this.main.config.data.randomizeNativeResourcePrefix) {
            this.resourcePrefix = this.randomHexToken(10) + "/";
            AideLogger.info("NBSP: randomized native resource prefix enabled.");
        } else {
            this.resourcePrefix = "";
        }

        this.nativeMethodCounter = 0;
        AtomicInteger counter = new AtomicInteger(0);
        AtomicInteger atomicInteger = new AtomicInteger(0);
        AtomicInteger atomicIntegerAlt = new AtomicInteger(0);
        ConcurrentHashMap mapNext = new ConcurrentHashMap();
        ArrayList<ClassMetadataEntry> items = new ArrayList<>(this.main.classes.values());
        TaskRetryExecutor.runTaskWithRetry(items, this.main.getConfig().data.parallelThreads, "Native", classEntry -> {
            String entryName = classEntry.getName();
            boolean flag = this.shouldSkipClass(entryName);
            String textCur = this.reverseClassMappings.getOrDefault(entryName, entryName);
            if (flag) {
                if (!this.applyCrypto(classEntry)) {
                    this.processedClassNames.add(entryName);
                    return;
                }
            } else if (!this.shouldSkipNative(classEntry, textCur)) {
                this.processedClassNames.add(entryName);
                return;
            }

            if (this.rejectOwnedContext(classEntry, flag)) {
                boolean flagAlt = false;
                ArrayList list = new ArrayList<>(classEntry.getMethods());

                for (MethodAccessFlags methodEntry : ((java.util.Collection<MethodAccessFlags>) list)) {
                    if (this.analyzeFrameWhenPresent(classEntry, methodEntry, flag, textCur)) {
                        this.compilationSession.getCodegenSupport().recordJoinedSignature(classEntry.getName(), methodEntry.getMethodNode().name, methodEntry.getMethodNode().desc);
                    }
                }

                list.sort(Comparator.comparingInt(this::inspectMethodContent));

                for (int idxNext = 0; idxNext < list.size(); idxNext++) {
                    MethodAccessFlags methodEntryAlt = (MethodAccessFlags) list.get(idxNext);
                    if (flag ? this.applyCrypto(methodEntryAlt) : this.analyzeFrame(methodEntryAlt, textCur) && this.filterMatcher.matchesMethodByName(textCur, methodEntryAlt.getMethodNode())) {
                        List listAlt = this.isInterfaceFlag(classEntry, methodEntryAlt);
                        if (!listAlt.isEmpty()) {
                            for (MethodAccessFlags methodEntryNext : ((java.util.Collection<MethodAccessFlags>) listAlt)) {
                                if (this.analyzeFrameWhenPresent(classEntry, methodEntryNext, flag, textCur)) {
                                    this.compilationSession.getCodegenSupport().recordJoinedSignature(classEntry.getName(), methodEntryNext.getMethodNode().name, methodEntryNext.getMethodNode().desc);
                                }
                            }

                            list.addAll(listAlt);
                        }

                        flagAlt = true;
                        atomicInteger.incrementAndGet();
                    }
                }

                if (flagAlt) {
                    counter.incrementAndGet();
                    if (flag) {
                        atomicIntegerAlt.incrementAndGet();
                    }

                    this.protectedClasses.add(classEntry);
                    synchronized (this) {
                        this.logLoaderTemplate(classEntry, mapNext);
                    }
                }
            }
        });
        if (!this.processedClassNames.isEmpty()) {
            AideLogger.debug("Skipping classes (filtered): [" + String.join(", ", this.processedClassNames) + "]");
            this.processedClassNames.clear();
        }

        AideLogger.info("Native processing: {} classes ({} trampolines), {} methods processed", counter.get(), atomicIntegerAlt.get(), atomicInteger.get());
        int count = this.compilationSession.getStackVmEmitter().readCachedCounterAlt();
        int countAlt = this.compilationSession.getStackVmEmitter().getCompiledMethodCount();
        int countNext = this.compilationSession.getDfvmEmitter().getCompiledDfvmCount();
        int countCur = this.compilationSession.getDfvmEmitter().getInstructionCounter();
        int countPrev = this.compilationSession.getRegVmEmitter().getCompiledMethodCount();
        int countExtra = this.compilationSession.getRegVmEmitter().readCachedCounterAsInt();
        int countWork = this.compilationSession.getDfgEmitter().readCachedCounterAsInt();
        int countTemp = this.compilationSession.getDfgEmitter().getEmittedMethodCount();
        int countSub = this.compilationSession.getVflagsEmitter().readCachedCounter();
        int countInner = this.compilationSession.getVflagsEmitter().getLocalCounter();
        int countOuter = count + countNext + countPrev + countWork + countSub;
        int countAux = countAlt + countCur + countExtra + countTemp + countInner;
        if (countOuter > 0 || countAux > 0) {
            AideLogger.info(
                    "VM virtualization: {} method(s) lifted across all VM backends ({} skipped); RegVM={}, StackVMB={}, RegVM8={}, DataFlowVM={}, VirtualFlagsVM={}",
                    countOuter,
                    countAux,
                    count,
                    countNext,
                    countPrev,
                    countWork,
                    countSub
            );
            AideLogger.info("VM skipped by backend: RegVM={}, StackVMB={}, RegVM8={}, DataFlowVM={}, VirtualFlagsVM={}", countAlt, countCur, countExtra, countTemp, countInner);
            AideLogger.info(
                    "VM RegVM details: bytecode={}B, opcodes={}, bridges={}, strictNoBridge={}, encrypted={}, bridgeRatio={}/{}",
                    this.compilationSession.getStackVmEmitter().readCachedCounter(),
                    this.compilationSession.getStackVmEmitter().getEmittedBytecodeBytes(),
                    this.compilationSession.getStackVmEmitter().getEmittedInstructionsCount(),
                    this.compilationSession.getStackVmEmitter().getUnsupportedMethodCount(),
                    this.compilationSession.getStackVmEmitter().readCachedCounterHelper(),
                    this.compilationSession.getStackVmEmitter().getEmittedInstructionsCount(),
                    this.compilationSession.getStackVmEmitter().getEmittedBytecodeBytes()
            );
            AideLogger.info(
                    "VM static inline: {} succeeded out of {} same-class candidate(s) (snapshotMiss={}, shapeReject={}, emitFail={}, rejectedOpcodes={})",
                    this.compilationSession.getStackVmEmitter().getProcessedMethodCount(),
                    this.compilationSession.getStackVmEmitter().getFallbackMethodCount(),
                    this.compilationSession.getStackVmEmitter().getInlinedMethodCount(),
                    this.compilationSession.getStackVmEmitter().readCachedCounterSecondary(),
                    this.compilationSession.getStackVmEmitter().getUnsupportedOpcodeCount(),
                    this.compilationSession.getStackVmEmitter().joinInstanceNames()
            );
            AideLogger.info(
                    "Same-class direct native: {} hit(s) out of {} candidate(s); primitive fast-core: {} method(s)",
                    this.compilationSession.getCodegenSupport().getProcessedMethodCount(),
                    this.compilationSession.getCodegenSupport().getFallbackMethodCount(),
                    this.compilationSession.getCodegenSupport().readCachedCounter()
            );
        }

        this.main.classes.putAll(mapNext);
        this.emitCountLabel();
        this.compilationSession.runWithFailurePath();
        AideLogger.setCurrentTask("Ready");
        File file = new File(this.main.tempWorkingDir, this.main.sessionPrimaryId + ".c");
        if (file.exists() && file.length() > 0L) {
            File fileAlt = new File(this.main.getConfig().data.outputJarPath);
            File fileNext = fileAlt.getParentFile();
            if (fileNext == null) {
                fileNext = new File(Main.runtimeMemberNames[4]);
            }

            if (!fileNext.exists()) {
                fileNext.mkdirs();
            }
        }

        try (InputStream in = this.getClass().getResourceAsStream("/" + Main.runtimeMemberNames[8])) {
            if (in != null) {
                Files.copy(in, new File(this.main.tempWorkingDir, Main.runtimeMemberNames[8]).toPath(), StandardCopyOption.REPLACE_EXISTING);
            } else {
                AideLogger.warn("jni.h not found in resources.");
            }
        } catch (IOException ioEx) {
            AideLogger.error("Failed to extract jni.h: {}", ioEx.getMessage());
        }

        File fileCur = new File(this.main.tempWorkingDir, this.main.sessionPrimaryId + ".c");
        if (fileCur.exists() && fileCur.length() > 0L) {
            List listNext = this.main.config.data.nativeConfig.targetPlatforms;
            if (listNext == null || listNext.isEmpty()) {
                listNext = Arrays.asList("WINDOWS_X86_64", "LINUX_X86_64", "MACOS_X86_64", "MACOS_ARM64", "ANDROID_ARM64");
            }

            List listCur = this.compilationSession.getShardManager().collectCandidateFiles();
            if (listCur.isEmpty()) {
                listCur = Collections.singletonList(fileCur);
            }

            File filePrev = this.resolveExportDir();
            int len = this.compilationSession.getMethodRegistry().copyGroupEntries().size();
            boolean flagNext = System.getProperty("os.name", "").toLowerCase().contains("win");
            CompilerFlagPlanner compilerFlagPlanner = new CompilerFlagPlanner();
            int lenAlt = compilerFlagPlanner.computeIntResult(listNext.size(), listCur.size(), Runtime.getRuntime().maxMemory() / 1048576L);
            boolean lenNext = compilerFlagPlanner.checkThresholdOrCondition(len, listCur.size(), flagNext);
            boolean flagCur = compilerFlagPlanner.checkThresholdOrConditionAlt(len, this.main.getConfig().data.nativeConfig.compile.contentCache);
            int countFirst = this.main.getConfig().data.nativeConfig.compile.jobs > 0 ? this.main.getConfig().data.nativeConfig.compile.jobs : lenAlt;
            boolean flagPrev = this.main.getConfig().data.nativeConfig.compile.ccache || lenNext;
            boolean flagExtra = this.main.getConfig().data.nativeConfig.compile.contentCache || flagCur;
            AideLogger.info("Starting parallel compilation: {} targets × {} TUs (methods={}, jobs={})", listNext.size(), listCur.size(), len, countFirst);
            long longTimestamp = System.currentTimeMillis();
            boolean flagWork = NativeToolchain.compile(
                    listCur,
                    this.main.tempWorkingDir,
                    listNext,
                    this.main.getConfig().data.nativeConfig.zig,
                    this.main.getConfig().data.nativeConfig.glibcVersion,
                    this.main.getConfig().data.nativeConfig.compile.optLevel,
                    countFirst,
                    flagExtra,
                    flagPrev,
                    this.main.getConfig().data.nativeLtoEnabled,
                    filePrev
            );
            if (!flagWork) {
                throw new IllegalStateException("Native compilation failed for one or more configured targets: " + listNext);
            }

            AideLogger.info("Compilation phase completed in {}ms", System.currentTimeMillis() - longTimestamp);
            this.reportNoLibraries(this.main.tempWorkingDir, listNext);
        } else {
            AideLogger.error("Native source file not found or empty: {}", fileCur.getAbsolutePath());
        }
    }

    private Map<String, MethodNode> transformInstructions() {
        ConcurrentHashMap map = new ConcurrentHashMap();

        for (ClassMetadataEntry classEntry : this.main.classes.values()) {
            for (MethodAccessFlags methodEntry : classEntry.getMethods()) {
                MethodNode methodNode = methodEntry.getMethodNode();
                if (methodNode != null && methodNode.instructions != null && methodNode.instructions.size() != 0) {
                    int count = methodNode.access;
                    Type type = Type.getReturnType(methodNode.desc);
                    Type[] types = Type.getArgumentTypes(methodNode.desc);
                    if ((count & 8) != 0 && (count & 1312) == 0 && type.getSort() == 0 && types.length == 0 && methodNode.instructions.size() <= 384) {
                        MethodNode methodNodeAlt = new MethodNode(
                                589824, methodNode.access, methodNode.name, methodNode.desc, methodNode.signature, methodNode.exceptions == null ? null : methodNode.exceptions.toArray(new String[0])
                        );
                        HashMap mapAlt = new HashMap();

                        for (AbstractInsnNode insn : methodNode.instructions) {
                            if (insn instanceof LabelNode label) {
                                mapAlt.put(label, new LabelNode());
                            }
                        }

                        for (AbstractInsnNode insnAlt : methodNode.instructions) {
                            methodNodeAlt.instructions.add(insnAlt.clone(mapAlt));
                        }

                        if (methodNode.tryCatchBlocks != null) {
                            for (TryCatchBlockNode tryCatch : methodNode.tryCatchBlocks) {
                                methodNodeAlt.tryCatchBlocks
                                        .add(
                                                new TryCatchBlockNode(
                                                        (LabelNode) mapAlt.get(tryCatch.start), (LabelNode) mapAlt.get(tryCatch.end), (LabelNode) mapAlt.get(tryCatch.handler), tryCatch.type
                                                )
                                        );
                            }
                        }

                        methodNodeAlt.maxLocals = methodNode.maxLocals;
                        methodNodeAlt.maxStack = methodNode.maxStack;
                        map.put(classEntry.getName() + Main.runtimeMemberNames[4] + methodNode.name + methodNode.desc, methodNodeAlt);
                        map.put(classEntry.getName() + Main.runtimeMemberNames[4] + methodEntry.getMethodName() + methodEntry.getMethodDescriptor(), methodNodeAlt);
                        String entryName = this.reverseClassMappings.getOrDefault(classEntry.getName(), classEntry.getName());
                        map.put(entryName + Main.runtimeMemberNames[4] + methodEntry.getMethodName() + methodEntry.getMethodDescriptor(), methodNodeAlt);
                    }
                }
            }
        }

        return map;
    }

    private String randomHexToken(int count) {
        String text = UUID.randomUUID().toString().replace("-", "");

        while (text.length() < count) {
            text = text + UUID.randomUUID().toString().replace("-", "");
        }

        return text.substring(0, count);
    }

    private byte[] readStreamFully(InputStream in) throws IOException {
        ByteArrayOutputStream byteOut = new ByteArrayOutputStream();
        byte[] bytes = new byte[8192];

        int count;
        while ((count = in.read(bytes)) != -1) {
            byteOut.write(bytes, 0, count);
        }

        return byteOut.toByteArray();
    }

    private boolean analyzeFrameWhenPresent(ClassMetadataEntry context, MethodAccessFlags output, boolean flag, String text) {
        if (output == null || output.getMethodNode() == null) {
            return false;
        } else {
            return flag ? false : this.analyzeFrame(output, text) && this.filterMatcher.matchesMethodByName(text, output.getMethodNode());
        }
    }

    private boolean containsTypeInstruction(MethodNode methodNode) {
        for (AbstractInsnNode idx = methodNode.instructions.getFirst(); idx != null; idx = idx.getNext()) {
            if (idx instanceof MethodInsnNode methodInsn && "java/lang/Class".equals(methodInsn.owner)) {
                String text = methodInsn.name;
                if ("getDeclaredMethod".equals(text)
                        || "getMethod".equals(text)
                        || "getDeclaredField".equals(text)
                        || "getField".equals(text)
                        || "getDeclaredConstructor".equals(text)
                        || "getConstructor".equals(text)) {
                    return true;
                }
            }
        }

        return false;
    }

    private boolean scanLabelNodes(MethodNode methodNode) {
        if (methodNode.instructions != null && methodNode.instructions.size() != 0) {
            IdentityHashMap identityHashMap = new IdentityHashMap();
            int intCount = 0;

            for (AbstractInsnNode idx = methodNode.instructions.getFirst(); idx != null; intCount++) {
                if (idx instanceof LabelNode label) {
                    identityHashMap.put(label, intCount);
                }

                idx = idx.getNext();
            }

            intCount = 0;

            for (AbstractInsnNode idxAlt = methodNode.instructions.getFirst(); idxAlt != null; intCount++) {
                if (idxAlt instanceof JumpInsnNode jumpInsn) {
                    Integer integer = (Integer) identityHashMap.get(jumpInsn.label);
                    if (integer != null && integer <= intCount) {
                        return true;
                    }
                } else if (idxAlt instanceof IincInsnNode) {
                    return true;
                }

                idxAlt = idxAlt.getNext();
            }

            return false;
        } else {
            return false;
        }
    }

    public Main getMain() {
        return this.main;
    }

    private long[] deriveArtifactHmacKeys(byte[] data, String text, String textAlt, long value) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(data);
            if (text != null) {
                md.update(text.getBytes(StandardCharsets.UTF_8));
            }

            if (textAlt != null) {
                md.update(textAlt.getBytes(StandardCharsets.UTF_8));
            }

            md.update(longToBytesBigEndian(value));
            byte[] bytes = this.deriveMachinePackKey();
            if (bytes != null) {
                md.update(new byte[]{65, 73, 68, 69, 45, 76, 73, 67, 45, 70, 82, 65, 71});
                md.update(bytes);
            }

            byte[] digestBytesAlt = md.digest();
            return new long[]{readLongBigEndian(digestBytesAlt, 0), readLongBigEndian(digestBytesAlt, 8)};
        } catch (Exception ex) {
            throw new RuntimeException("SHA-256 not available", ex);
        }
    }

    private void renameMethodRefs(ClassMetadataEntry context) {
        if (context != null && context.getClassNode() != null && context.getClassNode().methods != null) {
            String text = "(Ljava/lang/String;Ljava/lang/Class;)V";
            String textAlt = "(Ljava/lang/String;Ljava/lang/Class;Ljava/io/File;)V";

            for (MethodNode methodNode : context.getClassNode().methods) {
                if ((methodNode.access & 8) != 0 && (methodNode.access & 1) != 0) {
                    if (text.equals(methodNode.desc)) {
                        if (!"load".equals(methodNode.name)) {
                            this.loaderMethodName = methodNode.name;
                            AideLogger.info("Resolved JNICLoader.load() -> {}", methodNode.name);
                        }
                    } else if (textAlt.equals(methodNode.desc) && !"loadLibrary".equals(methodNode.name)) {
                        this.loaderLibraryMethodName = methodNode.name;
                        AideLogger.info("Resolved JNICLoader.loadLibrary() -> {}", methodNode.name);
                    }
                }
            }
        } else {
            AideLogger.warn("Cannot resolve loader method names: JNICLoader methods not available");
        }
    }

    private boolean isStringConcatFactory(InvokeDynamicInsnNode invokeDynamicInsnNode) {
        if ("makeConcatWithConstants".equals(invokeDynamicInsnNode.name)
                && invokeDynamicInsnNode.bsm != null
                && "java/lang/invoke/StringConcatFactory".equals(invokeDynamicInsnNode.bsm.getOwner())
                && Type.getReturnType(invokeDynamicInsnNode.desc).getSort() == 10
                && "java/lang/String".equals(Type.getReturnType(invokeDynamicInsnNode.desc).getInternalName())
                && invokeDynamicInsnNode.bsmArgs != null
                && invokeDynamicInsnNode.bsmArgs.length != 0
                && invokeDynamicInsnNode.bsmArgs[0] instanceof String text) {
            Type[] types = Type.getArgumentTypes(invokeDynamicInsnNode.desc);
            int intCount = 0;

            for (int idx = 0; idx < text.length(); idx++) {
                char ch = text.charAt(idx);
                if (ch == 1) {
                    intCount++;
                } else if (ch == 2 || ch == 0 || ch > 127) {
                    return false;
                }
            }

            if (intCount != types.length) {
                return false;
            }

            for (Type type : types) {
                if (!this.isSupportedTypeShape(type)) {
                    return false;
                }
            }

            return true;
        } else {
            return false;
        }
    }

    private boolean isSupportedTypeShape(Type type) {
        return switch (type.getSort()) {
            case 3, 4, 5, 7, 8, 10 -> true;
            default -> false;
        };
    }

    private byte[] emitGeneratedClass(byte[] data, String text) {
        Map map = this.getStringMappings();
        ClassReader cr = new ClassReader(data);
        String textAlt = cr.getClassName();
        ClassWriter cw = new ClassWriter(1);
        ClassRemapper classRemapper = new ClassRemapper(cw, new NativeProtectionPipeline.ClassHierarchyRemapper(map, textAlt, text));
        cr.accept(classRemapper, 8);
        return cw.toByteArray();
    }

    private boolean applyCrypto(ClassMetadataEntry context) {
        if ((context.getClassNode().access & 512) != 0) {
            return false;
        }

        boolean booleanFlag = false;

        for (MethodAccessFlags methodEntry : context.getMethods()) {
            String text = methodEntry.getMethodNode().name;
            if (!"decrypt".equals(text) && !Main.runtimeMemberNames[1].equals(text) && !Main.runtimeMemberNames[0].equals(text) && !this.isEligibleMethodOrInsnAlt(methodEntry.getMethodNode())) {
                booleanFlag = true;
            }
        }

        return booleanFlag;
    }

    private byte[] emitGeneratedClass(byte[] data, String text, String textAlt) {
        ClassReader cr = new ClassReader(data);
        ClassWriter cw = new ClassWriter(1);
        NativeProtectionPipeline.LdcStringReplaceClassVisitor ldcStringReplaceClassVisitor = new NativeProtectionPipeline.LdcStringReplaceClassVisitor(cw, text, textAlt);
        cr.accept(ldcStringReplaceClassVisitor, 8);
        return cw.toByteArray();
    }

    private void appendDatSuffix(List<File> list) throws IOException {
        String text = "";
        if (this.nameOrTag.contains("/")) {
            text = this.nameOrTag.substring(0, this.nameOrTag.lastIndexOf(47) + 1);
        }

        String textAlt = this.main.sessionSecondaryId.toString().replace("-", "");
        ByteArrayOutputStream byteOut = new ByteArrayOutputStream();

        try (DataOutputStream dataOut = new DataOutputStream(byteOut)) {
            dataOut.writeInt(1095320654);
            dataOut.writeInt(list.size());

            for (File file : list) {
                byte[] utfBytes = file.getName().getBytes(StandardCharsets.UTF_8);
                byte[] bytes = Files.readAllBytes(file.toPath());
                dataOut.writeInt(utfBytes.length);
                dataOut.write(utfBytes);
                dataOut.writeInt(bytes.length);
                dataOut.write(sha256Bytes(bytes));
                dataOut.write(bytes);
            }
        }

        String textNext = text + textAlt + ".dat";
        this.main.resources.put(textNext, byteOut.toByteArray());
        AideLogger.info("NBSP disabled: embedded raw native bundle resource {} ({} bytes)", textNext, byteOut.size());
    }

    private File resolveExportDir() {
        File file = new File(this.main.getConfigPath()).getAbsoluteFile();
        File fileAlt = file.getParentFile();
        if (fileAlt == null) {
            fileAlt = new File(System.getProperty("user.dir", Main.runtimeMemberNames[4]));
        }

        File fileNext = new File(fileAlt, ".aide-zig-cache");
        if (!fileNext.exists() && !fileNext.mkdirs()) {
            File fileCur = new File(this.main.getConfig().data.outputJarPath).getAbsoluteFile();
            File filePrev = fileCur.getParentFile();
            if (filePrev != null && (filePrev.isDirectory() || filePrev.mkdirs())) {
                fileNext = new File(filePrev, ".aide-zig-cache");
            }
        }

        return fileNext;
    }

    private boolean dispatchOnOpcode(MethodNode methodNode) {
        for (AbstractInsnNode idx = methodNode.instructions.getFirst(); idx != null; idx = idx.getNext()) {
            int intOpcode = idx.getOpcode();
            if (intOpcode >= 0) {
                switch (intOpcode) {
                    case 168:
                    case 169:
                        return true;
                }
            }
        }

        return false;
    }

    private boolean computeMatchesTargetPatternSecondary(String text) {
        String textAlt = text == null ? "" : text.toLowerCase();
        return textAlt.startsWith("get")
                || textAlt.startsWith("is")
                || textAlt.startsWith("set")
                || textAlt.startsWith("to")
                || textAlt.equals("accept")
                || textAlt.equals("visit")
                || textAlt.equals("apply")
                || textAlt.equals("compare")
                || textAlt.equals("equals")
                || textAlt.equals("hashcode")
                || textAlt.equals("ordinal")
                || textAlt.equals("name")
                || textAlt.startsWith("valueof")
                || textAlt.startsWith("values");
    }

    private void emitCountLabel() {
        String text = this.nameOrTag == null ? "" : this.nameOrTag.replace('.', '/');
        if (!text.isEmpty()) {
            ClassMetadataEntry classEntry = this.main.classes.get(text);
            ArrayList items = new ArrayList();

            for (java.util.Map.Entry entry : new java.util.ArrayList<java.util.Map.Entry>(this.main.classes.entrySet())) {
                ClassMetadataEntry classEntryAlt = (ClassMetadataEntry) entry.getValue();
                if (classEntryAlt != null && this.hasFieldAnnotations(classEntryAlt)) {
                    String textAlt = ((String) entry.getKey()).replace('.', '/');
                    String name = classEntryAlt.getName();
                    if (text.equals(textAlt)) {
                        classEntry = classEntryAlt;
                    } else {
                        if (classEntry == null && text.equals(name)) {
                            this.main.classes.put(text, classEntryAlt);
                            classEntry = classEntryAlt;
                        }

                        items.add((String) entry.getKey());
                    }
                }
            }

            int intCount = 0;

            for (String textNext : ((java.util.Collection<java.lang.String>) items)) {
                if (!text.equals(textNext.replace('.', '/')) && this.main.classes.remove(textNext) != null) {
                    intCount++;
                }
            }

            if (intCount > 0) {
                AideLogger.info("Removed {} stale JNICLoader class entr{} to keep loader identity unique: {}", intCount, intCount == 1 ? "y" : "ies", text);
            }
        }
    }

    private byte[] emitGeneratedClassAlt(byte[] data, String text, String textAlt) {
        if (text.equals(textAlt)) {
            return data;
        }

        ClassReader cr = new ClassReader(data);
        ClassWriter cw = new ClassWriter(1);
        NativeProtectionPipeline.MethodNameReplaceClassVisitor methodNameReplaceClassVisitor = new NativeProtectionPipeline.MethodNameReplaceClassVisitor(cw, text, textAlt);
        cr.accept(methodNameReplaceClassVisitor, 8);
        return cw.toByteArray();
    }

    private boolean shouldSkipNative(ClassMetadataEntry context, String text) {
        if (this.hasConstEncryptChunkField(context)) {
            return false;
        } else if (this.main.getConfig().data.preInjection.enable && NativeAssetRemapper.isLegacyAideClass(text)) {
            return false;
        } else if (!this.computeMatchesTargetPattern() && isInjectionTarget(text)) {
            return false;
        } else {
            return !this.computeMatchesTargetPattern() && computeMatchesTargetPatternAlt(text) ? false : this.filterMatcher.isOptionEnabled(text);
        }
    }

    private byte[] deriveMachinePackKey() {
        if (this.packKeyInitialized) {
            return this.encryptedPackKey;
        }

        this.packKeyInitialized = true;

        try {
            String text = this.main.config.data.licenseKey;
            if (text != null && !text.isEmpty() && !"YOUR_LICENSE_KEY_HERE".equalsIgnoreCase(text.trim())) {
                this.encryptedPackKey = MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8));
            } else {
                this.encryptedPackKey = null;
            }
        } catch (Exception ex) {
            this.encryptedPackKey = null;
        }

        return this.encryptedPackKey;
    }

    private boolean scanLabelNodesAlt(MethodNode methodNode) {
        for (AbstractInsnNode idx = methodNode.instructions.getFirst(); idx != null; idx = idx.getNext()) {
            if (idx instanceof TypeInsnNode typeInsn) {
                String descriptor = typeInsn.desc;
                if (this.computeMatchesTargetPattern(descriptor)) {
                    return true;
                }
            } else if (idx instanceof MethodInsnNode methodInsn) {
                if (this.computeMatchesTargetPattern(methodInsn.owner) || methodInsn.desc.contains("java/util/concurrent/") || methodInsn.owner.equals("java/lang/Thread")) {
                    return true;
                }
            } else if (idx instanceof FieldInsnNode fieldInsn && (this.computeMatchesTargetPattern(fieldInsn.owner) || fieldInsn.desc.contains("java/util/concurrent/"))) {
                return true;
            }
        }

        return false;
    }

    private boolean isSyntheticMethod(MethodNode methodNode, String text, String textAlt) {
        return this.scanLabelNodes(methodNode) && this.hasTryCatch(methodNode);
    }

    private void reportNoLibraries(File path, List<String> itemsAlt) {
        File[] files = path.listFiles();
        if (files != null) {
            try (
                    ByteArrayOutputStream byteOut = new ByteArrayOutputStream();
                    DataOutputStream dataOut = new DataOutputStream(byteOut);
            ) {
                ArrayList items = new ArrayList();

                for (File file : files) {
                    String name = file.getName();
                    if (this.isNativeLibraryPath(name)) {
                        items.add(file);
                    }
                }

                if (items.isEmpty()) {
                    throw new IllegalStateException("Native compilation produced no loadable libraries in " + path.getAbsolutePath());
                }

                this.exportNativeLibraries(items);
                if (this.main.getConfig().data.nativeLibrarySizeEnforced) {
                    long[] longArray = this.deriveArtifactHmacKeys(this.machineKeyMaterial, this.jnicLoaderBinaryName, null, this.cacheTimestamp);
                    int count = this.main.getConfig().data.nativeMaxLibraryBytes;
                    this.rejectOversizeLibrary(items, count, longArray);
                    AideLogger.info("Generated encrypted native library package with {} libraries for {} platforms", items.size(), itemsAlt.size());
                } else {
                    this.appendDatSuffix(items);
                    AideLogger.info("Generated raw native library bundle with {} libraries for {} platforms (NBSP disabled)", items.size(), itemsAlt.size());
                }
            } catch (IOException ioEx) {
                AideLogger.error("Failed to pack native libraries: {}", ioEx.getMessage());
            }
        }
    }

    private byte[] emitGeneratedClass(String text) {
        ClassWriter cw = new ClassWriter(3);
        cw.visit(52, 17, text, null, Main.runtimeMemberNames[7], null);
        cw.visitField(10, "loaded", "Z", null, null).visitEnd();
        MethodVisitor mv = cw.visitMethod(8, Main.runtimeMemberNames[0], Main.runtimeMemberNames[2], null, null);
        mv.visitCode();
        mv.visitInsn(3);
        mv.visitFieldInsn(179, text, "loaded", "Z");
        mv.visitInsn(177);
        mv.visitMaxs(1, 0);
        mv.visitEnd();
        MethodVisitor mvAlt = cw.visitMethod(2, Main.runtimeMemberNames[1], Main.runtimeMemberNames[2], null, null);
        mvAlt.visitCode();
        mvAlt.visitVarInsn(25, 0);
        mvAlt.visitMethodInsn(183, Main.runtimeMemberNames[7], Main.runtimeMemberNames[1], Main.runtimeMemberNames[2], false);
        mvAlt.visitInsn(177);
        mvAlt.visitMaxs(1, 1);
        mvAlt.visitEnd();
        MethodVisitor mvNext = cw.visitMethod(266, this.runtimeSymbolPrefix, "(Ljava/lang/Class;J)V", null, null);
        mvNext.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    public Map<String, String> getStringMappings() {
        return this.stringMappings;
    }

    private void stripMethodBody(MethodAccessFlags output) {
        MethodNode methodNode = output.getMethodNode();
        methodNode.access |= 256;
        if (methodNode.instructions != null) {
            methodNode.instructions.clear();
        }

        if (methodNode.tryCatchBlocks != null) {
            methodNode.tryCatchBlocks.clear();
        }

        if (methodNode.localVariables != null) {
            methodNode.localVariables.clear();
        }

        if (methodNode.visibleLocalVariableAnnotations != null) {
            methodNode.visibleLocalVariableAnnotations.clear();
        }

        if (methodNode.invisibleLocalVariableAnnotations != null) {
            methodNode.invisibleLocalVariableAnnotations.clear();
        }
    }

    public Set<String> getClassFilterSet() {
        return new HashSet<>(this.generatedNativeClasses);
    }

    private boolean containsStackTraceInspection(MethodNode methodNode) {
        for (AbstractInsnNode idx = methodNode.instructions.getFirst(); idx != null; idx = idx.getNext()) {
            if (idx instanceof MethodInsnNode methodInsn) {
                if ("java/lang/Throwable".equals(methodInsn.owner) && "getStackTrace".equals(methodInsn.name)) {
                    return true;
                }

                if ("java/lang/StackTraceElement".equals(methodInsn.owner) && "getMethodName".equals(methodInsn.name)) {
                    return true;
                }
            }
        }

        return false;
    }

    private byte[] rewriteClassBytes(byte[] data, String text, String textAlt) {
        ClassReader cr = new ClassReader(data);
        ClassWriter cw = new ClassWriter(1);
        NativeProtectionPipeline.ConstantReplaceClassVisitor constantReplaceClassVisitor = new NativeProtectionPipeline.ConstantReplaceClassVisitor(cw, text, textAlt);
        cr.accept(constantReplaceClassVisitor, 8);
        return cw.toByteArray();
    }

    private boolean parseTypeMarkerSuffix(String text) {
        if (text != null && text.contains("/T_")) {
            int count = text.lastIndexOf("/T_");
            if (count > 0 && count + 3 < text.length()) {
                String textAlt = text.substring(count + 3);
                String[] strings = textAlt.split("_");
                if (strings.length >= 2) {
                    try {
                        Integer.parseInt(strings[0]);
                        return true;
                    } catch (NumberFormatException ex) {
                        return false;
                    }
                } else {
                    return false;
                }
            } else {
                return false;
            }
        } else {
            return false;
        }
    }

    private void rejectOversizeLibrary(List<File> list, int count, long[] longArray) throws IOException {
        String text = "";
        if (this.nameOrTag.contains("/")) {
            text = this.nameOrTag.substring(0, this.nameOrTag.lastIndexOf(47) + 1);
        }

        SecureRandom secureRandom = new SecureRandom();
        ByteArrayOutputStream byteOut = new ByteArrayOutputStream();
        int intCount = 0;

        try (DataOutputStream dataOut = new DataOutputStream(byteOut)) {
            dataOut.writeInt(1312966962);
            dataOut.writeInt(list.size());
            dataOut.writeLong(this.cacheTimestamp);

            for (int idx = 0; idx < list.size(); idx++) {
                File file = (File) list.get(idx);
                long seed = Files.size(file.toPath());
                long seedAlt = seed + 32L;
                if (seed > 2147483647L || seedAlt > 2147483647L) {
                    throw new IOException("Native library is too large for NBSP V2 index: " + file.getAbsolutePath() + " (" + seed + " bytes)");
                }

                NativeProtectionPipeline.Sha256HmacPair sha256HmacPair = computeShasum(file, this.digestBytes);
                byte[] bytes = sha256HmacPair.hmac();
                int countAlt = (int) seedAlt;
                int countNext = count > 0 && count < countAlt ? count : countAlt;
                int countCur = Math.max(1, (int) ((seedAlt + countNext - 1L) / countNext));
                byte[] utfBytes = file.getName().getBytes(StandardCharsets.UTF_8);
                dataOut.writeInt(utfBytes.length);
                dataOut.write(utfBytes);
                dataOut.writeInt((int) seed);
                dataOut.writeInt(countNext);
                dataOut.writeInt(countCur);
                dataOut.write(sha256HmacPair.sha256());

                try (RandomAccessFile randomAccessFile = new RandomAccessFile(file, "r")) {
                    for (int idxAlt = 0; idxAlt < countCur; idxAlt++) {
                        String textAlt = this.randomHexToken(20);
                        long seedNext = secureRandom.nextLong();
                        long seedCur = (long) idxAlt * countNext;
                        int intBound = (int) Math.min(countNext, seedAlt - seedCur);
                        byte[] utfBytesAlt = (this.resourcePrefix + textAlt).getBytes(StandardCharsets.UTF_8);
                        byte[] bytesAlt = new byte[20 + intBound];
                        patchFileAt(randomAccessFile, seed, bytes, seedCur, bytesAlt, 20, intBound);
                        int countPrev = crc32OfRange(bytesAlt, 20, intBound);
                        dataOut.writeInt(utfBytesAlt.length);
                        dataOut.write(utfBytesAlt);
                        dataOut.writeInt(intBound);
                        dataOut.writeLong(seedNext);
                        dataOut.writeInt(countPrev);
                        ByteBuffer.wrap(bytesAlt).putInt(1312969552).putInt(idxAlt).putLong(seedNext).putInt(countPrev);
                        long[] longArrayAlt = deriveKeyWords(longArray, idx * 4099 + idxAlt, seedNext);
                        encryptBlockWithCipher(bytesAlt, 20, intBound, longArrayAlt, seedNext);
                        String textNext = this.normalizeTextOrCheckBlank(text, textAlt);
                        this.main.resources.put(textNext, bytesAlt);
                    }
                }

                intCount += countCur;
            }
        }

        byte[] rawBytes = byteOut.toByteArray();
        encryptBlockWithCipher(rawBytes, 0, rawBytes.length, longArray, this.buildSessionSeed);
        String textCur = this.prefixOrKeepMarker(text);
        this.main.resources.put(textCur, rawBytes);
        AideLogger.info("NBSP: Splitting native libraries into {} encrypted parts", intCount);
        AideLogger.info("NBSP: Created encrypted index: {} ({} bytes)", textCur, rawBytes.length);
    }

    private boolean computeMatchesTargetPattern() {
        return this.main != null
                && this.main.classes != null
                && this.main.classes.containsKey("aide/ILi/O")
                && this.main.classes.containsKey("aide/ILi/oL")
                && this.main.classes.containsKey("aide/ILi/LL0");
    }

    private boolean checkEncryptLicense(String text) {
        String textAlt = text == null ? "" : text.toLowerCase();
        return textAlt.contains("encrypt")
                || textAlt.contains("decrypt")
                || textAlt.contains("license")
                || textAlt.contains("verify")
                || textAlt.contains("auth")
                || textAlt.contains("token")
                || textAlt.contains("key")
                || textAlt.contains("secret")
                || textAlt.contains("sign")
                || textAlt.contains("hash")
                || textAlt.contains("parse")
                || textAlt.contains("check");
    }

    private ClassMetadataEntry resolveClassMetadataEntry() {
        String text = this.main.getNativeAssetRemapper().internalToBinaryName();
        if (text != null && !text.isEmpty()) {
            ClassMetadataEntry classEntry = this.main.classes.get(text);
            if (classEntry != null) {
                return classEntry;
            }
        }

        ClassMetadataEntry classEntryAlt = this.main.classes.get("aide/ILi/iiI");
        if (classEntryAlt != null) {
            return classEntryAlt;
        }

        for (Entry entry : this.main.classes.entrySet()) {
            if (this.hasFieldAnnotations((ClassMetadataEntry) entry.getValue())) {
                return (ClassMetadataEntry) entry.getValue();
            }
        }

        return null;
    }

    private void deriveRandomNonce(byte[] data, String textAlt, int count, long[] numbers) {
        String text = "";
        if (this.nameOrTag.contains("/")) {
            text = this.nameOrTag.substring(0, this.nameOrTag.lastIndexOf(47) + 1);
        }

        ArrayList items = new ArrayList();
        ArrayList list = new ArrayList();
        SecureRandom secureRandom = new SecureRandom();
        int countAlt;
        if (count > 0 && count < data.length) {
            countAlt = (data.length + count - 1) / count;

            for (int idx = 0; idx < countAlt; idx++) {
                items.add(this.randomHexToken(20));
                list.add(secureRandom.nextLong());
            }
        } else {
            countAlt = 1;
            count = data.length;
            items.add(this.randomHexToken(20));
            list.add(secureRandom.nextLong());
        }

        AideLogger.info("NBSP: Splitting native library into {} encrypted parts", countAlt);
        ByteArrayOutputStream byteOut = new ByteArrayOutputStream();

        try (DataOutputStream dataOut = new DataOutputStream(byteOut)) {
            dataOut.writeInt(1312967000);
            dataOut.writeInt(countAlt);
            dataOut.writeInt(data.length);
            dataOut.writeInt(count);
            dataOut.writeLong(this.cacheTimestamp);

            for (int idxAlt = 0; idxAlt < countAlt; idxAlt++) {
                byte[] utfBytes = (this.resourcePrefix + (String) items.get(idxAlt)).getBytes(StandardCharsets.UTF_8);
                dataOut.writeInt(utfBytes.length);
                dataOut.write(utfBytes);
                int countNext = idxAlt * count;
                int intBound = Math.min(count, data.length - countNext);
                dataOut.writeInt(intBound);
                dataOut.writeLong((Long) list.get(idxAlt));
                dataOut.writeInt(crc32OfRange(data, countNext, intBound));
            }

            dataOut.write(sha256Bytes(data));
        } catch (IOException ioEx) {
            throw new RuntimeException("NBSP index build failed", ioEx);
        }

        byte[] rawBytes = byteOut.toByteArray();
        encryptBlockWithCipher(rawBytes, 0, rawBytes.length, numbers, this.buildSessionSeed);
        String textNext = this.prefixOrKeepMarker(text);
        this.main.resources.put(textNext, rawBytes);
        AideLogger.info("NBSP: Created encrypted index: {} ({} bytes)", textNext, rawBytes.length);

        for (int idxNext = 0; idxNext < countAlt; idxNext++) {
            int countCur = idxNext * count;
            int intBound = Math.min(count, data.length - countCur);
            byte[] bytes = new byte[20 + intBound];
            ByteBuffer.wrap(bytes).putInt(1312969552).putInt(idxNext).putLong((Long) list.get(idxNext)).putInt(crc32OfRange(data, countCur, intBound));
            System.arraycopy(data, countCur, bytes, 20, intBound);
            long[] longArray = deriveKeyWords(numbers, idxNext, (Long) list.get(idxNext));
            encryptBlockWithCipher(bytes, 20, intBound, longArray, (Long) list.get(idxNext));
            String textCur = this.normalizeTextOrCheckBlank(text, (String) items.get(idxNext));
            this.main.resources.put(textCur, bytes);
        }
    }

    private boolean computeMatchesTargetPattern(String text) {
        return text != null && text.startsWith("java/util/concurrent/");
    }

    private boolean isEligibleMethodOrInsn(MethodNode methodNode, String text, String textAlt) {
        if (this.main.getConfig().data.nativeConfig.filters != null && !this.main.getConfig().data.nativeConfig.filters.isEmpty()) {
            return false;
        } else if (this.checkEncryptLicense(text)) {
            return false;
        } else {
            int intSize = methodNode.instructions.size();
            Type type = Type.getReturnType(textAlt);
            Type[] types = Type.getArgumentTypes(textAlt);
            if (intSize <= 24) {
                return true;
            } else if (intSize <= 80 && types.length <= 2 && this.computeMatchesTargetPatternSecondary(text)) {
                return true;
            } else {
                return intSize <= 96 && this.scanLabelNodes(methodNode) && !this.hasTryCatch(methodNode) ? true : intSize <= 120 && type.getSort() != 0 && this.isEligibleMethodOrInsn(methodNode);
            }
        }
    }

    private boolean applyCrypto(MethodAccessFlags output) {
        String text = output.getMethodNode().name;
        String descriptor = output.getMethodNode().desc;
        String textAlt = this.resolveProtectorOutput(output);
        int count = output.getMethodNode().access;
        if (Main.runtimeMemberNames[1].equals(textAlt) || Main.runtimeMemberNames[0].equals(textAlt)) {
            return false;
        } else if (("decrypt".equals(textAlt) || "d".equals(textAlt)) && "(Ljava/lang/String;I)Ljava/lang/String;".equals(descriptor) && (count & 2) != 0 && (count & 8) != 0) {
            return false;
        } else if ("ensureInit".equals(textAlt) || "invoke".equals(textAlt)) {
            return false;
        } else if ("verify".equals(textAlt)) {
            return !this.isEligibleMethodOrInsnAlt(output.getMethodNode());
        } else if ((count & 1024) != 0 || (count & 256) != 0) {
            return false;
        } else {
            return this.isEligibleMethodOrInsnAlt(output.getMethodNode()) ? false : output.getMethodNode().instructions.size() > 0;
        }
    }

    private int inspectMethodContent(MethodAccessFlags output) {
        if (output != null && output.getMethodNode() != null) {
            MethodNode methodNode = output.getMethodNode();
            int count = methodNode.access;
            Type type = Type.getReturnType(methodNode.desc);
            Type[] types = Type.getArgumentTypes(methodNode.desc);
            return (count & 8) != 0 && type.getSort() == 0 && types.length <= 1 && methodNode.instructions != null && methodNode.instructions.size() <= 64
                    ? 0
                    : Math.min(999, methodNode.instructions == null ? 999 : methodNode.instructions.size());
        } else {
            return 1000;
        }
    }

    public NativeCompilationSession getCompilationSession() {
        return this.compilationSession;
    }

    private String resolveProtectorOutput(String text, MethodAccessFlags output) {
        MemberRenamerPass memberRenamerPass = this.main.getRenamerPass();
        if (memberRenamerPass != null && output != null && output.getMethodNode() != null) {
            Map map = memberRenamerPass.getPackageMappings();
            if (map != null && !map.isEmpty()) {
                String textAlt = output.getMethodNode().name;
                String descriptor = output.getMethodNode().desc;

                for (java.util.Map.Entry entry : ((java.util.Map<?, ?>) map.entrySet()).entrySet()) {
                    String textNext = (String) entry.getKey();
                    if (((String) entry.getValue()).equals(textAlt) && textNext.startsWith(text + Main.runtimeMemberNames[4]) && textNext.endsWith(descriptor)) {
                        int len = text.length() + Main.runtimeMemberNames[4].length();
                        int lenAlt = textNext.length() - descriptor.length();
                        if (lenAlt >= len) {
                            return textNext.substring(len, lenAlt);
                        }
                    }
                }

                return output.getMethodName();
            } else {
                return output.getMethodName();
            }
        } else {
            return output == null ? null : output.getMethodName();
        }
    }

    private boolean registerNativeMethod(ClassMetadataEntry context, MethodAccessFlags output) {
        String entryName = context.getName() + Main.runtimeMemberNames[4] + output.getMethodName() + output.getMethodDescriptor();
        if (this.generatedNativeClasses.contains(entryName)) {
            return true;
        } else {
            String text = this.compilationSession.formatOutputText(context, output);
            if (text != null && !text.isEmpty()) {
                this.stripMethodBody(output);
                this.generatedNativeClasses.add(entryName);
                return true;
            } else {
                this.compilationSession.getMethodRegistry().computeUnregisterMember(context.getName(), output.getMethodNode().name, output.getMethodNode().desc);
                AideLogger.warn("Native code generation returned empty for {}, skipping native obfuscation.", entryName);
                return false;
            }
        }
    }

    private void exportNativeLibraries(List<File> items) {
        ObfuscatorConfig config = this.main.getConfig();
        if (config.data.nativeConfig.exportLibraries.enable) {
            File file = this.readNonBlankName(config);
            if (!file.exists() && !file.mkdirs()) {
                AideLogger.warn("Failed to create native export directory: {}", file.getAbsolutePath());
            } else {
                int intCount = 0;

                for (File fileAlt : items) {
                    try {
                        Files.copy(fileAlt.toPath(), new File(file, fileAlt.getName()).toPath(), StandardCopyOption.REPLACE_EXISTING);
                        intCount++;
                    } catch (IOException ioEx) {
                        AideLogger.warn("Failed to export native library {}: {}", fileAlt.getName(), ioEx.getMessage());
                    }
                }

                AideLogger.info("Exported {} native library file(s) to {}", intCount, file.getAbsolutePath());
            }
        }
    }

    private byte[] replaceNbspVault(byte[] data) {
        byte[] bytes = data;
        StringBuilder out = new StringBuilder();

        for (byte bVal : this.machineKeyMaterial) {
            out.append(String.format("%02X", bVal));
        }

        StringBuilder sb = new StringBuilder();

        for (byte bValAlt : this.digestBytes) {
            sb.append(String.format("%02X", bValAlt));
        }

        String text = String.format("%016X%016X%016X", this.encryptionNonceSeed, this.buildSessionSeed, this.cacheTimestamp);
        StringBuilder sbAlt = new StringBuilder();

        for (int idx = 0; idx < 16; idx++) {
            for (int idxAlt = 0; idxAlt < 4; idxAlt++) {
                sbAlt.append(String.format("%02X", this.packKeySchedule[idx][idxAlt] & 0xFF));
            }
        }

        String[] textAlt = formatOutputText(out.toString());
        bytes = this.rewriteClassBytes(bytes, "NBSPKA_00000000000000000000000000000000", "NBSPKA_" + textAlt[0]);
        bytes = this.rewriteClassBytes(bytes, "NBSPKB_00000000000000000000000000000000", "NBSPKB_" + textAlt[1]);
        String[] strings = formatOutputText(text);
        bytes = this.rewriteClassBytes(bytes, "NBSPSA_000000000000000000000000000000000000000000000000", "NBSPSA_" + strings[0]);
        bytes = this.rewriteClassBytes(bytes, "NBSPSB_000000000000000000000000000000000000000000000000", "NBSPSB_" + strings[1]);
        String[] textNext = formatOutputText(sb.toString());
        bytes = this.rewriteClassBytes(bytes, "NBSPHA_0000000000000000000000000000000000000000000000000000000000000000", "NBSPHA_" + textNext[0]);
        bytes = this.rewriteClassBytes(bytes, "NBSPHB_0000000000000000000000000000000000000000000000000000000000000000", "NBSPHB_" + textNext[1]);
        String[] textCur = formatOutputText(sbAlt.toString());
        bytes = this.rewriteClassBytes(
                bytes,
                "NBSPFA_0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                "NBSPFA_" + textCur[0]
        );
        bytes = this.rewriteClassBytes(
                bytes,
                "NBSPFB_0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                "NBSPFB_" + textCur[1]
        );

        try {
            String textPrev = this.main.config.data.licenseKey;
            if (textPrev != null && !textPrev.isEmpty() && !"YOUR_LICENSE_KEY_HERE".equalsIgnoreCase(textPrev.trim())) {
                byte[] md = MessageDigest.getInstance("SHA-256").digest(textPrev.getBytes(StandardCharsets.UTF_8));
                StringBuilder sbNext = new StringBuilder(md.length * 2);

                for (byte bValNext : md) {
                    sbNext.append(String.format("%02X", bValNext & 255));
                }

                String[] textExtra = formatOutputText(sbNext.toString());
                bytes = this.rewriteClassBytes(bytes, "NBSPLA_0000000000000000000000000000000000000000000000000000000000000000", "NBSPLA_" + textExtra[0]);
                bytes = this.rewriteClassBytes(bytes, "NBSPLB_0000000000000000000000000000000000000000000000000000000000000000", "NBSPLB_" + textExtra[1]);
                AideLogger.info("Embedded license fragment into NBSP_LIC vault.");
            }
        } catch (Exception ex) {
            AideLogger.warn("Failed to embed NBSP license fragment: {}", ex.getMessage());
        }

        bytes = this.rewriteClassBytes(bytes, "aide.ILi.iiI", this.jnicLoaderBinaryName);
        if (this.resourceIndexName != null) {
            bytes = this.rewriteClassBytes(bytes, "AIDE_IDX_0000000000000000", this.resourceIndexName);
        }

        String textWork = this.main.sessionSecondaryId.toString().replace("-", "");
        bytes = this.rewriteClassBytes(bytes, "00000000000000000000000000000000", textWork);
        String[] stringsAlt = new String[1];
        bytes = this.extractClassBytesWithDescriptor(bytes, "(Ljava/lang/Class;J)V", this.runtimeSymbolPrefix, stringsAlt);
        this.reflectMethodHandle(stringsAlt[0] != null ? stringsAlt[0] : "registerNatives", this.runtimeSymbolPrefix);
        this.compilationSession.getShardManager().setRegistrationMethodName(this.runtimeSymbolPrefix);
        return this.emitGeneratedClass(bytes, this.nameOrTag);
    }

    private static final class StringConstRemapMethodVisitor extends MethodVisitor {
        private final String nameOrTagSecondary;
        private final String nameOrTag;

        StringConstRemapMethodVisitor(MethodVisitor mvAlt, String text, String textAlt) {
            super(589824, mvAlt);
            this.nameOrTag = text;
            this.nameOrTagSecondary = textAlt;
        }

        @Override
        public void visitLdcInsn(Object input) {
            super.visitLdcInsn(this.nameOrTag.equals(input) ? this.nameOrTagSecondary : input);
        }
    }

    private static final class NativeMethodLookupVisitor extends ClassVisitor {
        private final String[] stringTable;
        private final String nameOrTag;

        NativeMethodLookupVisitor(String text, String[] strings) {
            super(589824, null);
            this.nameOrTag = text;
            this.stringTable = strings;
        }

        @Override
        public MethodVisitor visitMethod(int count, String text, String textAlt, String text2, String[] parts) {
            if (this.nameOrTag.equals(textAlt) && (count & 256) != 0 && this.stringTable != null) {
                this.stringTable[0] = text;
            }

            return null;
        }
    }

    private static final class LdcStringReplaceMethodVisitor extends MethodVisitor {
        private final String nameOrTag;
        private final String nameOrTagSecondary;

        LdcStringReplaceMethodVisitor(MethodVisitor mvAlt, String text, String textAlt) {
            super(589824, mvAlt);
            this.nameOrTagSecondary = text;
            this.nameOrTag = textAlt;
        }

        @Override
        public void visitLdcInsn(Object input) {
            super.visitLdcInsn(this.nameOrTagSecondary.equals(input) ? this.nameOrTag : input);
        }

        /**
         * javac folds constant string concatenation into an {@code invokedynamic} bootstrap recipe
         * instead of a plain {@code LDC}. Templates such as {@code prefix + "AIDE_IDX_..."} must be
         * rewritten there too, otherwise injected placeholders survive into the output class.
         */
        @Override
        public void visitInvokeDynamicInsn(String name, String descriptor, Handle bootstrap, Object... bootstrapArgs) {
            Object[] replaced = new Object[bootstrapArgs.length];

            for (int idx = 0; idx < bootstrapArgs.length; idx++) {
                Object arg = bootstrapArgs[idx];
                if (arg instanceof String text) {
                    replaced[idx] = text.contains(this.nameOrTagSecondary)
                            ? text.replace(this.nameOrTagSecondary, this.nameOrTag)
                            : text;
                } else {
                    replaced[idx] = arg;
                }
            }

            super.visitInvokeDynamicInsn(name, descriptor, bootstrap, replaced);
        }
    }

    private static final class ClassHierarchyRemapper extends Remapper {
        private final String nameOrTag;
        private final Map<String, String> mappings;
        private final String nameOrTagSecondary;

        ClassHierarchyRemapper(Map<String, String> map, String text, String textAlt) {
            this.mappings = map;
            this.nameOrTag = text;
            this.nameOrTagSecondary = textAlt;
        }

        @Override
        public String map(String text) {
            if (this.nameOrTag != null && this.nameOrTag.equals(text)) {
                return this.nameOrTagSecondary;
            }

            String textAlt = text.replace('/', '.');
            String textNext = this.mappings.get(textAlt);
            return textNext != null ? textNext.replace('.', '/') : text;
        }
    }

    private static final class MethodNameReplaceClassVisitor extends ClassVisitor {
        private final String nameOrTag;
        private final String nameOrTagSecondary;

        MethodNameReplaceClassVisitor(ClassVisitor cvAlt, String text, String textAlt) {
            super(589824, cvAlt);
            this.nameOrTagSecondary = text;
            this.nameOrTag = textAlt;
        }

        @Override
        public MethodVisitor visitMethod(int count, String text, String textAlt, String text2, String[] parts) {
            String textNext = this.nameOrTagSecondary.equals(text) ? this.nameOrTag : text;
            return new NativeProtectionPipeline.MethodInsnNameReplaceVisitor(super.visitMethod(count, textNext, textAlt, text2, parts), this.nameOrTagSecondary, this.nameOrTag);
        }
    }

    private static final class LdcStringReplaceClassVisitor extends ClassVisitor {
        private final String nameOrTagSecondary;
        private final String nameOrTag;

        LdcStringReplaceClassVisitor(ClassVisitor cvAlt, String text, String textAlt) {
            super(589824, cvAlt);
            this.nameOrTagSecondary = text;
            this.nameOrTag = textAlt;
        }

        @Override
        public MethodVisitor visitMethod(int count, String text, String textAlt, String text2, String[] parts) {
            return new NativeProtectionPipeline.StringConstRemapMethodVisitor(super.visitMethod(count, text, textAlt, text2, parts), this.nameOrTagSecondary, this.nameOrTag);
        }
    }

    // Original aide/ILi/oL$iLOI is a plain record (byte[] sha256, byte[] hmac) with
    // javac-generated members (javap: ObjectMethods bootstrap); component name restored.
    private record Sha256HmacPair(byte[] sha256, byte[] hmac) {
    }

    private static final class MethodInsnNameReplaceVisitor extends MethodVisitor {
        private final String nameOrTag;
        private final String nameOrTagSecondary;

        MethodInsnNameReplaceVisitor(MethodVisitor mvAlt, String text, String textAlt) {
            super(589824, mvAlt);
            this.nameOrTag = text;
            this.nameOrTagSecondary = textAlt;
        }

        @Override
        public void visitMethodInsn(int count, String text, String textAlt, String text2, boolean flag) {
            String textNext = this.nameOrTag.equals(textAlt) ? this.nameOrTagSecondary : textAlt;
            super.visitMethodInsn(count, text, textNext, text2, flag);
        }
    }

    private static final class ConstantReplaceClassVisitor extends ClassVisitor {
        private final String nameOrTag;
        private final String nameOrTagSecondary;

        ConstantReplaceClassVisitor(ClassVisitor cvAlt, String text, String textAlt) {
            super(589824, cvAlt);
            this.nameOrTagSecondary = text;
            this.nameOrTag = textAlt;
        }

        @Override
        public MethodVisitor visitMethod(int count, String text, String textAlt, String text2, String[] parts) {
            return new NativeProtectionPipeline.LdcStringReplaceMethodVisitor(super.visitMethod(count, text, textAlt, text2, parts), this.nameOrTagSecondary, this.nameOrTag);
        }

        @Override
        public FieldVisitor visitField(int count, String text, String textAlt, String text2, Object input) {
            Object obj = this.nameOrTagSecondary.equals(input) ? this.nameOrTag : input;
            return super.visitField(count, text, textAlt, text2, obj);
        }
    }

    /* Recovered signature: body stripped from the protected build. */
    /* Recovered signature: body stripped from the protected build. */
}
