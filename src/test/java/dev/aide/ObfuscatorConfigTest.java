package dev.aide;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import dev.aide.pass.constenc.EncryptionLevel;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ObfuscatorConfigTest {
    @TempDir
    Path tempDir;

    private int fileCounter;

    private ObfuscatorConfig load(String json) throws IOException {
        Path file = tempDir.resolve("config-" + (++fileCounter) + ".json");
        Files.writeString(file, json);
        return new ObfuscatorConfig(file.toString());
    }

    private ObfuscatorConfig loadDefault() {
        return new ObfuscatorConfig(tempDir.resolve("config.json").toString());
    }

    @Test
    void writesDefaultFileFromTheModel() throws IOException {
        ObfuscatorConfig config = loadDefault();
        Path file = config.data.configFile.toPath();
        assertTrue(Files.exists(file));

        JsonObject root = JsonParser.parseString(Files.readString(file)).getAsJsonObject();
        for (String section : new String[] {
                "license_auth", "pre_injection", "member_shuffler",
                "control_flow_flattening", "const_encrypt", "native_config",
                "renamer", "local_var_type_confuser", "fake_inheritance",
                "junk_code", "string_builder_confuser", "reflection_trampoline",
                "debug_info_stripper", "method_protection", "audit", "anti_agent"}) {
            assertTrue(root.has(section), "missing default section " + section);
        }
        JsonObject vm = root.getAsJsonObject("native_config").getAsJsonObject("vm");
        assertTrue(vm.has("strict_lift"), "strict_lift must be in the example config");
        assertTrue(vm.getAsJsonObject("chimera3").has("guard_page"));

        assertEquals("./input.jar", config.data.inputJarPath);
        assertEquals("./output.jar", config.data.outputJarPath);
        assertEquals(255, config.data.nativeConfig.vm.maxRegisters);
        assertEquals(131072, config.data.nativeConfig.vm.maxBytecodeSize);
        assertEquals(5, config.data.controlFlowFlattening.opaqueComplexity);
        assertTrue(config.data.constEncrypt.enable);
        assertTrue(config.data.constEncrypt.encryptArrays);
        assertTrue(config.data.nativeConfig.vm.encryptedBytecode);
        assertTrue(config.data.nativeConfig.vm.chimera3.guardPage);
        assertEquals(EncryptionLevel.MEDIUM, config.data.constEncryptLevel);
        assertTrue(config.data.preInjection.enable);
        assertTrue(config.data.audit.enable);
        assertFalse(config.data.methodProtection.enable);
        assertTrue(config.data.methodProtection.constructor);
        assertTrue(config.data.methodProtection.clinit);
    }

    @Test
    void defaultFileRoundTripsThroughGson() throws IOException {
        ObfuscatorConfig first = loadDefault();
        Path copy = tempDir.resolve("copy.json");
        Files.writeString(copy, ObfuscatorConfig.GSON.toJson(first.data));
        ObfuscatorConfig second = new ObfuscatorConfig(copy.toString());

        assertEquals(ObfuscatorConfig.GSON.toJson(first.data), ObfuscatorConfig.GSON.toJson(second.data));
        assertEquals(EncryptionLevel.MEDIUM, second.data.constEncryptLevel);
    }

    @Test
    void missingKeysKeepTheInitializedDefaults() throws IOException {
        ObfuscatorConfig config = load("{}");

        assertEquals("./input.jar", config.data.inputJarPath);
        assertEquals("./output.jar", config.data.outputJarPath);
        assertEquals(255, config.data.nativeConfig.vm.maxRegisters);
        assertEquals(131072, config.data.nativeConfig.vm.maxBytecodeSize);
        assertEquals(2, config.data.fakeInheritance.count);
        assertEquals(0.25D, config.data.fakeInheritance.ratio);
        assertEquals(3, config.data.localVarTypeConfuser.maxPromotions);
        assertNull(config.data.constEncryptLevel);
        assertFalse(config.data.constEncrypt.enable);
        assertFalse(config.data.nativeConfig.enable);
    }

    @Test
    void coercesStringBooleansAndNumbers() throws IOException {
        ObfuscatorConfig config = load("""
                {
                  "native_config": {
                    "vm": {
                      "enable": "true",
                      "max_registers": "42",
                      "padding_min": "7"
                    }
                  },
                  "control_flow_flattening": {
                    "ratio": "0.75"
                  }
                }
                """);

        assertTrue(config.data.nativeConfig.vm.enable);
        assertEquals(42, config.data.nativeConfig.vm.maxRegisters);
        assertEquals(7, config.data.nativeConfig.vm.paddingMin);
        assertEquals(0.75D, config.data.controlFlowFlattening.ratio);
    }

    @Test
    void supportsLegacyKeySpellings() throws IOException {
        ObfuscatorConfig config = load("""
                {
                  "string_concat": {
                    "enable": true,
                    "ratio": 0.4
                  },
                  "local_var_type_confuser": {
                    "max_per_method": 9
                  },
                  "fake_inheritance": {
                    "interface_count": 7,
                    "injection_ratio": 0.8
                  },
                  "debug_info_stripper": {
                    "source_file": true,
                    "line_numbers": true,
                    "inner_classes": true
                  },
                  "reflection_trampoline": {
                    "threshold": 5
                  },
                  "method_protection": {
                    "override": false
                  }
                }
                """);

        assertTrue(config.data.stringConcat.enable);
        assertEquals(0.4D, config.data.stringConcat.ratio);
        assertEquals(9, config.data.localVarTypeConfuser.maxPromotions);
        assertEquals(7, config.data.fakeInheritance.count);
        assertEquals(0.8D, config.data.fakeInheritance.ratio);
        assertTrue(config.data.debugInfoStripper.stripSourceFile);
        assertTrue(config.data.debugInfoStripper.stripLineNumbers);
        assertTrue(config.data.debugInfoStripper.stripInnerClasses);
        assertEquals(5, config.data.reflectionTrampoline.minMethodParams);
        assertFalse(config.data.methodProtection.protectOverrides);
    }

    @Test
    void nonArrayBecomesEmptyStringList() throws IOException {
        ObfuscatorConfig config = load("""
                {
                  "filters": "not-a-list",
                  "native_config": {
                    "filters": null
                  }
                }
                """);

        assertNotNull(config.data.filters);
        assertTrue(config.data.filters.isEmpty());
        assertNotNull(config.data.nativeConfig.filters);
        assertTrue(config.data.nativeConfig.filters.isEmpty());
    }

    @Test
    void explicitNullSectionKeepsDefaults() throws IOException {
        ObfuscatorConfig config = load("""
                {
                  "input": null,
                  "native_config": {
                    "vm": null,
                    "enable": true,
                    "zig": null
                  },
                  "renamer": null
                }
                """);

        assertEquals("./input.jar", config.data.inputJarPath);
        assertTrue(config.data.nativeConfig.enable);
        assertEquals(255, config.data.nativeConfig.vm.maxRegisters);
        assertEquals("./zig/zig.exe", config.data.nativeConfig.zig);
        assertTrue(config.data.renamer.enable);
        assertEquals("", config.data.renamer.prefixName);
    }

    @Test
    void invalidSectionFallsBackWithoutLosingTheRestOfTheFile() throws IOException {
        ObfuscatorConfig config = load("""
                {
                  "input": "custom.jar",
                  "native_config": "not-an-object",
                  "renamer": {
                    "enable": false
                  }
                }
                """);

        assertEquals("custom.jar", config.data.inputJarPath);
        assertFalse(config.data.renamer.enable);
        assertEquals(255, config.data.nativeConfig.vm.maxRegisters);
        assertEquals("./zig/zig.exe", config.data.nativeConfig.zig);
    }

    @Test
    void arbitraryKeyAccessorsUseTheParsedTree() throws IOException {
        ObfuscatorConfig config = load("""
                {
                  "anti_agent": {
                    "strict": true,
                    "error_message": "stop"
                  }
                }
                """);

        assertTrue(config.getBooleanValue("anti_agent.strict", false));
        assertFalse(config.getBooleanValue("anti_agent.missing", false));
        assertEquals("stop", config.getStringValue("anti_agent.error_message", "fallback"));
        assertEquals("fallback", config.getStringValue("anti_agent.missing", "fallback"));
    }

    @Test
    void unknownEncryptionLevelFallsBackToNull() throws IOException {
        ObfuscatorConfig config = load("""
                {
                  "const_encrypt": {
                    "level": "bogus"
                  }
                }
                """);

        assertNull(config.data.constEncryptLevel);
    }

    @Test
    void derivedNamesAndProtectionFlagsUseTheDataObject() throws IOException {
        ObfuscatorConfig config = load("""
                {
                  "native_config": {
                    "loader": {
                      "path": "a/b/"
                    }
                  },
                  "method_protection": {
                    "enable": true,
                    "constructor": false,
                    "clinit": true
                  },
                  "anti_agent": {
                    "enable": true
                  },
                  "audit": {
                    "enable": false
                  }
                }
                """);

        assertEquals("a/b/JNICLoader", config.getJnicLoaderInternalName());
        assertEquals("a.b.JNICLoader", config.getJnicLoaderBinaryName());
        assertFalse(config.isConstructorProtectionEnabled());
        assertTrue(config.isClinitProtectionEnabled());
        assertTrue(config.isAntiAgentEnabled());
        assertFalse(config.isAuditEnabled());
    }
}
