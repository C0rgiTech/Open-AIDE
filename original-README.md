# Aide Obfuscator

> Java 字节码混淆、Native 化与 VM 保护工具  
> 作者：季雨 (J.Rain) | QQ: 1320510756 | GitHub: [ttvar](https://github.com/ttvar) | 官网: [aide.wiki](http://aide.wiki)

---

## 重要声明

本工具仅用于保护你拥有合法权利的 Java 应用、插件或服务端程序。请勿用于未授权软件、恶意程序、盗版分发或其他非法用途。

---

## 当前发布包

当前目录是一个可直接运行的发布包，已包含：

```text
release 202606221911/
├─ aide-obfuscator.jar          # 混淆器主程序
├─ config.yml                   # 普通 Java 项目示例配置
├─ spigot.yml                   # Spigot / Paper 插件示例配置
├─ run.bat                      # 使用 config.yml 运行
├─ run - spigot.bat             # 使用 spigot.yml 运行
├─ input/                       # 待混淆输入 JAR
│  ├─ obf-tester.jar
│  └─ Cubix-1.0.8.jar
└─ out/                         # 输出目录
   └─ native/                   # 导出的 Native 库
```

版本信息：

| 项目 | 值 |
| --- | --- |
| Aide Obfuscator | `1.2.1` |
| 运行 JDK | `17+` |
| 当前示例目标 | `WINDOWS_X86_64`，普通配置另包含 `LINUX_X86_64` |
| Native 编译器 | Zig |

---

## 系统要求

| 组件 | 要求 | 说明 |
| --- | --- | --- |
| 操作系统 | Windows 10 / Windows Server 2016 或更高 | 当前混淆器主程序建议在 Windows 上运行 |
| JDK | JDK 17+ | 运行混淆器需要 JDK 17，不建议使用 JDK 8/11 启动 |
| Zig | 0.13.0+ | 用于编译 Native 保护代码 |
| 内存 | 4 GB+ | 大项目建议 8 GB 或更高 |

检查 Java：

```powershell
java -version
```

检查 Zig：

```powershell
zig version
```

默认配置中 Zig 路径为：

```yaml
native_config:
  zig: C:/zig/zig.exe
```

如果你的 Zig 不在这个位置，请修改 `config.yml` 或 `spigot.yml` 中的 `native_config.zig`。

---

## 快速开始

### 普通 Java 项目

1. 将待混淆的 JAR 放入 `input/`。
2. 修改 `config.yml`：

```yaml
input: ./input/your-app.jar
output: ./out/your-app.jar
```

3. 双击 `run.bat`，或在当前目录执行：

```powershell
java -jar aide-obfuscator.jar -c config.yml
```

4. 混淆后的 JAR 会输出到 `out/`。

当前示例配置：

```yaml
input: ./input/obf-tester.jar
output: ./out/obf-tester.jar
```

### Spigot / Paper 插件

1. 将插件 JAR 放入 `input/`。
2. 修改 `spigot.yml`：

```yaml
input: ./input/YourPlugin.jar
output: ./out/YourPlugin.jar
```

3. 修改全局过滤器中的插件包名：

```yaml
filters:
  - +cn.ng.block.**
  - -cn.ng.block.libs.**
```

将 `cn.ng.block` 替换成你的插件主包名。

4. 双击 `run - spigot.bat`，或执行：

```powershell
java -jar aide-obfuscator.jar -c spigot.yml
```

Spigot / Paper 插件配置已默认保留生命周期方法：

```yaml
renamer:
  filters:
    - -** void onEnable()
    - -** void onDisable()
    - -** void onLoad()
```

同时会适配 `plugin.yml`：

```yaml
renamer:
  adapt:
    resources:
      - META-INF/MANIFEST.MF
      - plugin.yml
```

---

## 核心保护能力

| 功能 | 说明 |
| --- | --- |
| Native 混淆 | 将 Java 方法转换为 C/JNI 代码并编译为平台 Native 库 |
| VM 保护 | 将合格方法提升到加密 VM 字节码中执行，降低静态还原价值 |
| 加密 VM 字节码 | VM 字节码使用缓存指针调度、完整性检查与 MBA 解密链 |
| 常量加密 | 字符串、数字、数组常量加密，运行时动态恢复 |
| JNI 语义收敛 | 对热路径减少不必要 JNI 调用，避免泄露过多 Java 语义 |
| 反射跳板 | 通过跳板隐藏敏感调用链 |
| 重命名 | 类、方法、字段、参数、局部变量重命名 |
| 控制流混淆 | 对合格方法进行控制流扁平化和不透明谓词扰乱 |
| StringBuilder 混淆 | 扰乱字符串拼接链与常量拼接形态 |
| Fake Inheritance | 注入虚假继承/接口关系，干扰类型分析 |
| Anti-Agent / Anti-Analysis | 检测 Java Agent、JDWP、JVMTI、调试器等分析环境 |
| Native 壳 | 支持 Native 资源封装、导出库、反 dump 等保护 |

---

## 性能说明

本版本针对标准 Java 字符串拼接热路径做了通用优化，不依赖测试类名、方法名或 benchmark 指纹。

优化点包括：

- 标准 `StringConcatFactory.makeConcatWithConstants` 可在 Native 侧直接处理。
- 简单 `String + ASCII literal` 形态使用 `GetStringRegion + NewString`，减少 `StringBuilder` 对象创建和多次 JNI 调用。
- 拼接字面量仍以加密 C 字符串形式保存，使用后擦除。
- 不使用语义摘要、输出伪造或针对测试目标的特殊分支。
- 保持 Native / VM 覆盖策略，热循环优先走更适合性能的 VM AOT 路径。

如果运行 `JavaObfuscatorTest`，`Pool` 偶发失败通常与线程调度和短 sleep 时间窗有关，不代表 Native/VM 语义错误；真正需要关注的是是否出现异常、反射测试是否通过以及 Efficiency 是否稳定在目标范围内。

---

## 关键配置说明

### Native 目标平台

```yaml
native_config:
  target_platforms:
    - WINDOWS_X86_64
    - LINUX_X86_64
```

按需保留目标平台即可。平台越多，编译时间和输出体积越大。

### 编译优化

```yaml
native_config:
  compile:
    opt_level: -O2
    thin_lto: true
    ccache: true
    content_cache: true
    auto_optimize: true
```

建议保持 `-O2` 与 `thin_lto: true`。如果优先保护强度，不建议启用 aggressive size 优化来压体积。

### VM 保护

```yaml
native_config:
  vm:
    enable: true
    encrypted_bytecode: true
    enhanced_obfuscation: true
    per_op_anti_debug: true
    timing_checks: true
    stack_integrity_checks: true
```

这些选项建议保持开启。关闭 VM 或加密会明显降低壳强度。

### 常量加密

```yaml
const_encrypt:
  enable: true
  level: vmp
  encrypt_numbers: true
  encrypt_strings: true
  encrypt_arrays: true
```

`level: vmp` 适合高强度保护场景，体积和运行时开销会高于轻量级配置。

### 过滤规则

过滤器常用写法：

```yaml
filters:
  - +com.example.**
  - -com.example.libs.**
```

含义：

| 规则 | 说明 |
| --- | --- |
| `+com.example.**` | 包含该包及子包 |
| `-com.example.libs.**` | 排除第三方库或不应处理的包 |
| `+**` | 尽可能处理所有类 |

建议排除第三方库、平台 API、运行时框架和插件服务端 API。

---

## 常见问题

### 1. 提示 Zig compiler not found

检查 `native_config.zig` 是否指向真实存在的 `zig.exe`。

```yaml
native_config:
  zig: C:/zig/zig.exe
```

也可以将 Zig 加入系统 `PATH` 后改为：

```yaml
native_config:
  zig: zig
```

### 2. Native 编译报 lld error

常见原因：

- Zig 版本过旧或路径错误。
- 目标平台和本机环境不匹配。
- 系统缺少 Visual C++ Redistributable。
- 输入 JAR 中存在非常规字节码，需要缩小过滤范围定位。

建议先用单平台 `WINDOWS_X86_64` 验证，再增加其他平台。

### 3. 运行混淆后 JAR 报 UnsatisfiedLinkError

检查：

- 输出 JAR 内是否包含 `libaide_*.dll` / `libaide_*.so`。
- 当前系统是否匹配 `target_platforms`。
- 是否被杀毒软件隔离临时 Native 库。
- 是否修改过 `loader.path` 或资源路径。

### 4. 运行时报 protected VM execution failed

这通常表示 VM 保护路径出现异常或使用了旧构建生成产物。处理步骤：

1. 确认使用的是当前 release 中的 `aide-obfuscator.jar`。
2. 删除旧的 `out/` 产物后重新混淆。
3. 保持 `native_config.vm` 配置完整，不要混用旧配置片段。
4. 如果仍复现，保留输入 JAR、配置文件、混淆日志和输出 JAR 进行定位。

### 5. Spigot / Paper 插件加载失败

重点检查：

- `plugin.yml` 是否被适配。
- 主类包名是否包含在 `filters` 中。
- `onEnable`、`onDisable`、`onLoad` 是否被排除重命名。
- Bukkit、Spigot、Paper、依赖库包是否被排除。

建议从 `spigot.yml` 开始改，不要直接使用普通项目的 `config.yml`。

---

## 建议工作流

1. 先只处理自己的业务包，排除第三方库。
2. 首轮开启 Native、VM、常量加密和重命名，确认功能正确。
3. 再逐步增加控制流、Fake Inheritance、StringBuilder 混淆等强度项。
4. 每轮保留输入 JAR、配置、输出 JAR 和日志，方便回归定位。
5. 发布前在目标机器上做完整启动、核心功能和压力测试。

---

## 许可证与作者

- 作者：季雨 (J.Rain)
- QQ：1320510756
- 官网：http://www.aide.wiki/
- GitHub：https://github.com/ttvar
- 版本：`1.2.1`

---

> Protected by Aide Obfuscator

