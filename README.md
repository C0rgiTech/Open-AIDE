# Aide Obfuscator 1.2.1 open-sourced by clanker

Rebuilt from `aide-obfuscator.jar`
(SHA-256 `CDA4454D06C5D6B366FA9671AE8530523BCB4388BB9C6A7051ED05B15359ACA1`).

## Requirements

| Component | Requirement |
| --- | --- |
| JDK | 17 (`maven.compiler.source/target = 17`) |
| Maven | bundled Wrapper (`./mvnw`, `mvnw.cmd`), Maven 3.9.11 |
| OS | Any (zig-compatible recommended for native obfuscation support) |
| IDE | IntelliJ IDEA — For maven project development |

## Build and verify

```powershell
.\mvnw.cmd clean verify
```

```bash
./mvnw clean verify
```

Config system uses JSON exclusively (Gson); legacy YAML files are converted with `tools/yaml_to_json.py`.

## Android support

Inputs whose name ends in `.apk` or `.dex` are read with
[dex2jar](https://github.com/pxb1988/dex2jar) (`de.femtopedia.dex2jar:dex-translator`):
every root-level `classes*.dex` entry is converted to JVM classes, the rest of the APK is
kept as resources. The normal dex-level passes (renamer, control-flow flattening, constant
encryption, ...) then run on those classes, and the result is written back with the Android
SDK `d8` tool, so dalvik bytecode is not hand-assembled and smali/dexlib2 is not involved.

```bash
java -jar aide-obfuscator.jar config.json
```

```json
{
  "input": "./app.apk",
  "output": "./app-obfuscated.apk",
  "android": {
    "enable": true,
    "d8_path": "",
    "android_jar_path": "",
    "min_api": 21,
    "preserved_classes": [],
    "preserve_manifest_classes": true,
    "sign": {
      "enable": false,
      "keystore": "",
      "alias": "",
      "store_password_env": "AIDE_ANDROID_STORE_PASS",
      "key_password_env": "AIDE_ANDROID_KEY_PASS"
    }
  }
}
```

* `d8` and `android.jar` are auto-detected from `android.d8_path` / `android.android_jar_path`,
  `AIDE_D8` / `AIDE_ANDROID_JAR`, `ANDROID_HOME` / `ANDROID_SDK_ROOT`, the usual SDK
  install locations, and `PATH`. The Android SDK build-tools are therefore required for
  output, but not for jar input.
* A `.dex` input produces a `.dex` output (set `output` to a `.dex` path); an `.apk` input
  produces a rebuilt APK. Multiple dex files are emitted when `d8` has to split.
* Classes the platform resolves by name are never renamed: everything referenced from
  `AndroidManifest.xml` / resource XML (including relative names such as `.MainActivity`),
  `android.preserved_classes`, fields such as `CREATOR`/`serialVersionUID`, and overridable
  instance methods of classes whose superclass/interface is outside the input (framework
  callbacks such as `Activity.onCreate`).
* `native_config` (JNI/Zig) is skipped for Android inputs with a warning: its loader targets
  desktop JVM `System.loadLibrary` and does not package `.so` files per ABI. Dex-level
  passes still apply.
* Output APKs are unsigned unless `android.sign.enable` is set; passwords are read from the
  configured environment variables, never from the JSON file. `resources.arsc` and `lib/**/*.so`
  entries are written uncompressed and aligned so `zipalign`/installation checks pass.

# Todo:

fix antidebug blocking renaming itself to javaagent.jar.

understand anti-agent option and diagnose jiyu's brain damage level 

# Fun facts

Developer used Claude to argue with critics(used logical flaws, very dumb).

It's based on sharkpika's JNIC(JNIC.dev obfuscator's unofficial AI recreation).

The website linked its discussion QQ group, but the group just have all-mute enabled(except owner/admins).

This version includes some fixes and ports, that does not matche the original AIDE 1.2.1 public version's behaviour,
we're trying our best to fix it, open an issue to let us know if something should be fixed.

AIDE's main contributor was Claude(controlled by JiYu), and JiYu seems braindead enough tough it allows claude to hard-code
obfuscated class names in plaintext sitting inside constant pool.

# Contributions

## Native deobfuscation

Gemini 4 Neon(Controlled by yuxing)
Kimi version unknown(Controlled by yuxing)

## Constant encryption

I forgot(Controlled by a114)

## Config system YAML to JSON (not present in original AIDE 1.2.1)

deepseek v4 flash(Controlled by a114)

## Licensing checks removal and runtime member names recovery

a114(With a little help from degraded ChatGPT)

# Known bugs(open an issue if you have, but please contact me if you've found serious security issues)

## prevents you from renaming itself to javaagent.jar, but allowing javaagent attached

> Now it can detect javaagents(bug caused by jiyu's degraded claude, fixed by a114 using Google Gemini).

## ai_adversarial injects code comments with junk variable names that appears being stripped and doesn't work

> So dumb, just treat it as a free dust collector(free lung protector, huge thanks to JiYu).

## Does not rename methods/fields being accessed using reflection

> Keeping it as a feature™
 
## Configuration missing some keys

> Fixed by using GSON's JSON serialization & deserialization.

## Renames `$assertionsDisabled` field.

> Fixed by changing `shouldRename` method.

## Original AIDE 1.2.1 bundled android stuffs and never used

> Fixed by implementing android support

## 53a4c7a8 does not apply current JVM's setup to dex tools

> Fixed in the commit mentioning this.