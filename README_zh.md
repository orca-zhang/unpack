![Unpack — 看清每一层](docs/assets/hero-zh.svg)

<p align="center">
  <strong>可执行文件壳分析 · Rust 核心 · Go SDK</strong><br/>
  <a href="README.md">English</a> · <a href="README_zh.md">中文</a>
</p>

<p align="center">
  <a href="#features">功能</a> · <a href="#quick-start">快速开始</a> ·
  <a href="#formats">支持格式</a> · <a href="#performance">性能</a> ·
  <a href="#go-sdk">Go SDK</a> · <a href="docs/REFERENCE_zh.md">详细文档</a>
</p>

Unpack 用于识别可执行文件的壳、解码压缩载荷，并逐层记录处理结果。提供命令行、Rust 库和兼容原接口的 Go SDK。

<a id="features"></a>

## 功能

| 识别 | 解码 | 追踪 | 集成 |
| --- | --- | --- | --- |
| 110 种内置格式 | 6 个原生解码器 + UPX | 多层处理与识别依据 | Rust / Go / CLI |

![功能流程](docs/charts/workflow-zh.svg)

<a id="quick-start"></a>

## 快速开始

需要 Rust 1.85+，在仓库目录内执行：

```sh
cargo install --path . --locked
unpack detect --json testdata/upx/pe32.packed
unpack testdata/upx/pe32.packed output.exe
```

一句话调用：用一个字符串描述要做的事（中英文皆可），也支持管道输入：

```sh
unpack '解包 "packed.exe" 到 "restored.exe" json'
unpack '识别 "app.exe" 是什么壳'
unpack 'unpack "packed.exe" to "restored.exe" as json'
echo 'detect "app.exe" as json' | unpack
```

解包 UPX 文件还需安装[官方 UPX](https://upx.github.io/)。处理过程中不会执行待分析的程序。

更多参数和环境配置见[命令行说明](docs/REFERENCE_zh.md#cli)。

### 演示

识别格式 → 解开 GZIP / XZ / UPX 三层 → 校验结果。

![真实样本的识别、三层解包与 SHA-256 校验演示](docs/assets/demo-zh.gif)

<a id="formats"></a>

## 支持格式

![格式支持分布](docs/charts/support-zh.svg)

**原生解码**直接还原压缩内容；**静态恢复**仅修补 PE 入口和结构，不保证程序可运行；**仅识别**不提供解包。

### 完整解码（7）

|  |  |  |
| :---: | :---: | :---: |
| [**GZIP**](https://www.gzip.org/)<br/><sub>`gzip`</sub> | [**ZLIB**](https://zlib.net/)<br/><sub>`zlib`</sub> | [**XZ**](https://tukaani.org/xz/)<br/><sub>`xz`</sub> |
| [**LZMA**](https://www.7-zip.org/sdk.html)<br/><sub>`lzma`</sub> | [**AP32**](https://ibsensoftware.com/products_aPLib.html)<br/><sub>`AP32`</sub> | [**UPX**](https://upx.github.io/)<br/><sub>`UPX0` `UPX1`</sub> |
| **RLPack**<br/><sub>`.rlpack` `RLPack`</sub> |  |  |

此外，命中真实加载桩时，**FSG 1.33**（aPLib）、**ASPack 2.1/2.12**（规范霍夫曼 + LZ77 + E8/E9 反过滤）和 **MPRESS 1.05–2.19**（LZMAT/LZMA1 + E8/E9 反过滤）也会自动走原生解码；旧版合成样本仍回退到静态 PE 恢复。

### 静态 PE 恢复（59）

需通过 `--recover`（CLI）或 `AllowRecovery: true`（SDK）显式开启，仅修补 PE 入口、节区权限与导入表结构，不保证程序可直接运行。

|  |  |  |  |  |
| :---: | :---: | :---: | :---: | :---: |
| [**ASPack**](https://www.aspack.com/)<br/><sub>`.aspack` `.adata`</sub> | **FSG**<br/><sub>`FSG!` `FSG2`</sub> | **WinUpack**<br/><sub>`.upx0` `.upx1`</sub> | [**Petite**](https://www.un4seen.com/petite/)<br/><sub>`.petite` `petite`</sub> | **PESpin**<br/><sub>`.pespin` `pespin`</sub> |
| **Armadillo**<br/><sub>`.armadil` `.EPACK`</sub> | [**Themida**](https://www.oreans.com/themida.php)<br/><sub>`.themida` `Themida`</sub> | [**PECompact**](https://bitsum.com/pecompact/)<br/><sub>`.pec` `.PEC`</sub> | **NSPack**<br/><sub>`.nsp0` `.nsp1`</sub> | [**MPRESS**](https://www.matcode.com/mpress.htm)<br/><sub>`.MPRESS` `.mpress`</sub> |
| **MEW**<br/><sub>`MEW` `MEW11`</sub> | [**PELock**](https://www.pelock.com/)<br/><sub>`.pelock` `PELOCKnt`</sub> | [**PEBundle**](https://bitsum.com/)<br/><sub>`.pebundl` `PEBundle`</sub> | **Yoda**<br/><sub>`.yP` `.yC`</sub> | **ExeStealth**<br/><sub>`.exesteal` `ExeStealth`</sub> |
| [**MoleBox**](https://www.molebox.com/)<br/><sub>`.molebox` `MoleBox`</sub> | **Morphine**<br/><sub>`.morphin` `Morphine`</sub> | **eXPressor**<br/><sub>`.exp` `eXPressor`</sub> | **Shrinker**<br/><sub>`.shrink` `Shrinker`</sub> | **PE-Armor**<br/><sub>`.pearmor` `PE-Armor`</sub> |
| **PCShrink**<br/><sub>`.pcshrin` `PCShrink`</sub> | **Wwpack32**<br/><sub>`.wwpack` `WWPack32`</sub> | **NeoLite**<br/><sub>`.neolite` `NeoLite`</sub> | **Telock**<br/><sub>`.telock` `tElock`</sub> | **PE-PACK**<br/><sub>`.pepack` `PE-PACK`</sub> |
| **Crypter**<br/><sub>`.crypter` `Crypter`</sub> | **Virogen**<br/><sub>`.virogen` `Virogen`</sub> | **ACProtect**<br/><sub>`.acprote` `ACProtect`</sub> | **PE-Crypt**<br/><sub>`.pecrypt` `PE-Crypt`</sub> | [**BeRoEXEPacker**](https://github.com/BeRo1985/beroexepacker)<br/><sub>`.bero` `BeRoEXEPacker`</sub> |
| [**Crinkler**](https://www.crinkler.net/)<br/><sub>`.crinkle` `Crinkler`</sub> | **Packman**<br/><sub>`.packman` `Packman`</sub> | **PE-Scrambler**<br/><sub>`.pescram` `PE-Scrambler`</sub> | **KByS**<br/><sub>`.kbys` `KByS`</sub> | **XComp**<br/><sub>`XComp` `XPack`</sub> |
| **AHPack**<br/><sub>`.ahpack` `AHPack`</sub> | **CExe**<br/><sub>`.cexe` `CExe`</sub> | **PKLITE32**<br/><sub>`.pklite` `PKLITE32`</sub> | **DePack**<br/><sub>`.depack` `DePack`</sub> | **Beria**<br/><sub>`.beria` `Beria`</sub> |
| **WinLite**<br/><sub>`.winlite` `WinLite`</sub> | **PE-X**<br/><sub>`.pex` `PE-X`</sub> | **StealthPE**<br/><sub>`.stealth` `StealthPE`</sub> | **VGCrypt**<br/><sub>`.vgcrypt` `VGCrypt`</sub> | **UPX-Scrambler**<br/><sub>`.upxsc` `UPX-Scrambler`</sub> |
| **ExeFog**<br/><sub>`.exefog` `ExeFog`</sub> | **nPack**<br/><sub>`.npack` `nPack`</sub> | **yzPack**<br/><sub>`.yzpack` `yzPack`</sub> | **Exe32Pack**<br/><sub>`.exe32` `Exe32Pack`</sub> | **PE-Diminisher**<br/><sub>`.pedim` `PE-Diminisher`</sub> |
| **ASProtect**<br/><sub>`.aspr` `.adata`</sub> | **Shrink32**<br/><sub>`.shk32` `Shrink32`</sub> | **ExeShield**<br/><sub>`.eshield` `ExeShield`</sub> | **SimplePack**<br/><sub>`.spack` `SimplePack`</sub> | **UPX-Lock**<br/><sub>`.upxlock` `UPX-Lock`</sub> |
| **PE-Guard**<br/><sub>`.peguard` `PE-Guard`</sub> | **WinKripter**<br/><sub>`.wkript` `WinKripter`</sub> | **Cryptor**<br/><sub>`.cryptor` `Cryptor`</sub> | **MoleBox-Pro**<br/><sub>`.mbpro` `MoleBoxPro`</sub> |  |

### 仅识别（44）

商业虚拟机保护器、.NET 混淆器、脚本/Python 打包器、安装器与 DRM 保护系统。

|  |  |  |  |  |
| :---: | :---: | :---: | :---: | :---: |
| [**VMProtect**](https://vmpsoft.com/)<br/><sub>`.vmp0` `.vmp1`</sub> | [**Enigma**](https://enigmaprotector.com/)<br/><sub>`.enigma1` `.enigma2`</sub> | [**Obsidium**](https://www.obsidium.de/)<br/><sub>`.obsidiu` `Obsidium`</sub> | [**ConfuserEx**](https://github.com/yck1509/ConfuserEx)<br/><sub>`ConfuserEx` `Confuser.Core`</sub> | [**PyInstaller**](https://pyinstaller.org/)<br/><sub>`PyInstaller`</sub> |
| [**.NET Reactor**](https://www.eziriz.com/dotnet_reactor.htm)<br/><sub>`.NET Reactor` `Ezriz`</sub> | [**SmartAssembly**](https://www.red-gate.com/products/smartassembly/)<br/><sub>`SmartAssembly`</sub> | [**Babel Obfuscator**](https://www.babelfor.net/)<br/><sub>`BabelObfuscator` `Babel.Obfuscator`</sub> | **Safengine**<br/><sub>`.sedata` `Safengine`</sub> | [**kkrunchy**](https://github.com/farbrausch/kkrunchy)<br/><sub>`kkrunchy` `kkrunchy`</sub> |
| [**NSIS**](https://nsis.sourceforge.io/)<br/><sub>`.ndata` `NullsoftInst`</sub> | [**Inno Setup**](https://jrsoftware.org/isinfo.php)<br/><sub>`Inno Setup`</sub> | [**Eazfuscator**](https://www.gapotchenko.com/eazfuscator.net)<br/><sub>`Eazfuscator.NET`</sub> | [**Dotfuscator**](https://www.preemptive.com/products/dotfuscator/overview/)<br/><sub>`Dotfuscator`</sub> | [**AutoIt**](https://www.autoitscript.com/)<br/><sub>`AU3!EA06` `AutoIt`</sub> |
| [**BoxedApp**](https://www.boxedapp.com/)<br/><sub>`.boxed` `BoxedApp`</sub> | [**CodeVirtualizer**](https://www.oreans.com/codevirtualizer.php)<br/><sub>`.cv` `CodeVirtualizer`</sub> | [**Il2Cpp**](https://docs.unity3d.com/Manual/IL2CPP.html)<br/><sub>`global-metadata.dat` `il2cpp`</sub> | [**Obfuscar**](https://github.com/obfuscar/obfuscar)<br/><sub>`Obfuscar`</sub> | [**Agile.NET**](https://www.secureteam.net/)<br/><sub>`Agile.NET` `AgileDotNet`</sub> |
| **Xenocode**<br/><sub>`Xenocode`</sub> | [**Denuvo**](https://irdeto.com/denuvo/)<br/><sub>`.denuvo` `Denuvo`</sub> | **SecuROM**<br/><sub>`.securom` `SecuROM`</sub> | [**Nuitka**](https://nuitka.net/)<br/><sub>`__nuitka__` `nuitka`</sub> | [**StarForce**](https://www.star-force.com/)<br/><sub>`.sforce` `StarForce`</sub> |
| **ZProtect**<br/><sub>`.zprotec` `ZProtect`</sub> | [**cx_Freeze**](https://cx-freeze.readthedocs.io/)<br/><sub>`cx_Freeze`</sub> | [**CryptoObfuscator**](https://www.ssware.com/cryptoobfuscator/obfuscator-net.htm)<br/><sub>`CryptoObfuscator`</sub> | [**Skater**](https://www.rustemsoft.com/skater.htm)<br/><sub>`Skater .NET`</sub> | [**Spices.Net**](https://www.9rays.net/products/Spices.Net/)<br/><sub>`Spices.Net`</sub> |
| **Goliath.NET**<br/><sub>`Goliath.NET`</sub> | **Phoenix Protector**<br/><sub>`Phoenix Protector`</sub> | **Rummage**<br/><sub>`Rummage`</sub> | [**Py2Exe**](https://www.py2exe.org/)<br/><sub>`PY2EXE` `py2exe`</sub> | [**PyArmor**](https://github.com/dashingsoft/pyarmor)<br/><sub>`pyarmor` `__pyarmor__`</sub> |
| [**EnigmaVB**](https://enigmaprotector.com/en/aboutvb.html)<br/><sub>`EnigmaVB` `Enigma Virtual Box`</sub> | **DotNetPatcher**<br/><sub>`DotNetPatcher`</sub> | **CodeWall**<br/><sub>`CodeWall`</sub> | [**ILProtector**](https://www.vgrsoft.net/Products/ILProtector)<br/><sub>`ILProtector`</sub> | [**InstallShield**](https://www.revenera.com/install/products/installshield)<br/><sub>`InstallShield`</sub> |
| **SmartInstall**<br/><sub>`Smart Install Maker`</sub> | [**WiX**](https://wixtoolset.org/)<br/><sub>`.wixburn` `WiX Burn`</sub> | [**Electron**](https://www.electronjs.org/)<br/><sub>`electron.asar`</sub> | [**Tauri**](https://v2.tauri.app/)<br/><sub>`__tauri__`</sub> |  |

“—”表示未验证具体发行版；签名和节名不代表厂商版本。[完整版本明细 →](docs/REFERENCE_zh.md#versions)

ASPack 2.42/OTHER 目前仅有合成布局测试；真实旧壳样本还验证无法可靠恢复时会明确报错。

<a id="performance"></a>

## 性能

![识别耗时、AP32 解码与 Go SDK 分配量](docs/charts/overview-zh.svg)

数据来自 Apple M4 Pro 上的本机微基准，不含文件 I/O、进程启动和完整解包。
[测量方法、详细图表与原始数据 →](docs/REPORT.md)

分配量面板保留的是旧 RPC SDK 的历史数据；当前 cgo SDK 会将 Rust 输出复制到 Go 一次。

## Go SDK

同时支持 **purego**（`CGO_ENABLED=0`，运行时通过 `UNPACK_LIB` 或 `native/<os>-<arch>/` 加载 Rust `cdylib` 动态库）与 **cgo**（`CGO_ENABLED=1`，静态链接 `libunpack.a`）。需要 Go 1.21.5+ 与 Rust：

```sh
# purego（Go 构建期无需 C 编译器）：
cargo build --release --locked
CGO_ENABLED=0 go build ./examples/go

# cgo（静态库嵌入 Go 二进制）：
python3 scripts/build_go_sdk.py  # 或 make sdk / go generate .
go build ./examples/go
```

Rust 核心会编译进 Go 应用，运行时无需 `unpack` 程序。UPX 解包仍需官方 UPX。
[构建与平台说明 →](docs/REFERENCE_zh.md#go-sdk)

```go
package main

import (
    "fmt"
    "github.com/orca-zhang/unpack"
    _ "github.com/orca-zhang/unpack/drivers"
)

func main() {
    result, err := unpack.UnpackAll("packed.exe")
    if err != nil { panic(err) }
    for _, layer := range result.History {
        fmt.Println(layer.PackerName, layer.Support)
    }
    for _, warning := range result.Warnings { fmt.Println(warning) }
}
```

旧 Go 接口默认允许静态恢复，CLI 默认关闭。严格模式、驱动注册和其他选项见 [SDK 文档](docs/REFERENCE_zh.md#go-sdk)。

Rust 库用法见 [Rust 示例](examples/basic.rs)，完整 Go 示例见 [examples/go](examples/go/main.go)。

## 更多文档

- [版本明细、命令行参数与 SDK 选项](docs/REFERENCE_zh.md)
- [性能报告](docs/REPORT.md)
- [测试样本与生成方法](testdata/README.md)

## 目录结构

| 路径 | 内容 |
| --- | --- |
| [rust/](rust/) | Rust 核心与命令行 |
| [drivers/](drivers/) | 全部 22 种 Go 格式驱动及统一注册入口 |
| [native/](native/) | Go SDK 使用的 C 头文件与生成的 Rust 静态库 |
| [internal/](internal/) | Go 测试共用工具 |
| [examples/](examples/) | Rust、Go 使用示例 |
| [tests/](tests/) | Rust 集成测试；Go 测试与对应包放在一起 |
| [testdata/](testdata/) | 统一存放测试样本、清单与来源说明 |
| [scripts/](scripts/) | 构建、样本生成、基准测试和图表工具 |
| [skills/](skills/) | Agent 技能定义（`SKILL.md`），用于提升 CLI 调用确定性 |
| [docs/](docs/) | 参考文档、性能报告与图片 |

Go SDK 源码及 Cargo、Go 配置保留在根目录，方便使用标准构建命令。
单独导入 Go 驱动时使用 `github.com/orca-zhang/unpack/drivers/upx` 这样的路径。

## 许可证

[MIT](LICENSE)。官方 UPX 作为独立程序使用，适用其自己的许可证。
