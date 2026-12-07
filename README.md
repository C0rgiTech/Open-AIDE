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