![Unpack — see through every layer](docs/assets/hero.svg)

<p align="center">
  <strong>Executable packer analysis · Rust core · Go SDK</strong><br/>
  <a href="README.md">English</a> · <a href="README_zh.md">中文</a>
</p>

<p align="center">
  <a href="#features">Features</a> · <a href="#quick-start">Quick start</a> ·
  <a href="#formats">Formats</a> · <a href="#performance">Performance</a> ·
  <a href="#go-sdk">Go SDK</a> · <a href="docs/REFERENCE.md">Documentation</a>
</p>

Unpack detects executable packers, decodes compressed payloads and records each layer.
Use it through the CLI, Rust library or compatible Go SDK.

<a id="features"></a>

## Features

| Inspect | Decode | Trace | Integrate |
| --- | --- | --- | --- |
| 110 built-in formats | 6 native decoders + UPX | Recursive layers and detection evidence | Rust / Go / CLI |

![Feature flow](docs/charts/workflow.svg)

<a id="quick-start"></a>

## Quick start

Requires Rust 1.85+. Run from the repository directory:

```sh
cargo install --path . --locked
unpack detect --json testdata/upx/pe32.packed
unpack testdata/upx/pe32.packed output.exe
```

One-liner: describe the task in a single string (English or Chinese), or pipe it in:

```sh
unpack 'unpack "packed.exe" to "restored.exe" as json'
unpack 'what packer is "app.exe"'
unpack '解包 "a.exe" 到 "b.exe"'
echo 'detect "app.exe" as json' | unpack
```

UPX unpacking also requires [official UPX](https://upx.github.io/). Analyzed executables are never run.

See the [CLI reference](docs/REFERENCE.md#cli) for more options and configuration.

### Demo

Detect the format → decode GZIP / XZ / UPX layers → verify the result.

![Real CLI demo: detection, three-layer unpacking and SHA-256 verification](docs/assets/demo.gif)

<a id="formats"></a>

## Supported formats

![Format support distribution](docs/charts/support.svg)

**Native decode** restores compressed content. **Static recovery** repairs PE entry points
and structure without guaranteeing runnable output. **Detect only** does not unpack.

### Full decode (7)

|  |  |  |
| :---: | :---: | :---: |
| [**GZIP**](https://www.gzip.org/)<br/><sub>`gzip`</sub> | [**ZLIB**](https://zlib.net/)<br/><sub>`zlib`</sub> | [**XZ**](https://tukaani.org/xz/)<br/><sub>`xz`</sub> |
| [**LZMA**](https://www.7-zip.org/sdk.html)<br/><sub>`lzma`</sub> | [**AP32**](https://ibsensoftware.com/products_aPLib.html)<br/><sub>`AP32`</sub> | [**UPX**](https://upx.github.io/)<br/><sub>`UPX0` `UPX1`</sub> |
| **RLPack**<br/><sub>`.rlpack` `RLPack`</sub> |  |  |

In addition, **FSG 1.33** (aPLib), **ASPack 2.1/2.12** (Huffman+LZ77 + E8/E9 unfilter), and **MPRESS 1.05–2.19** (LZMAT/LZMA1 + E8/E9 unfilter) automatically use native decoding when their real loader stubs are matched; legacy synthetic fixtures continue to fall back to static PE recovery.

### Static PE recovery (59)

Explicit opt-in via `--recover` (CLI) or `AllowRecovery: true` (SDK). Repairs PE entry points, section flags and import metadata without guaranteeing runnable output.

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

### Detection only (44)

Commercial VM protectors, .NET obfuscators, script/Python bundlers, installers and DRM systems.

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

“—” means the exact vendor release is unverified. Signatures and section names are
not vendor versions. ASPack 2.42/OTHER have synthetic layout coverage; real legacy
samples also verify conservative rejection of unsupported recovery. [Full version details →](docs/REFERENCE.md#versions)

<a id="performance"></a>

## Performance

![Detection latency, AP32 decoding and Go SDK allocations](docs/charts/overview.svg)

Local Apple M4 Pro microbenchmarks; excludes file I/O, process startup and end-to-end unpacking.
The allocation panel records the former RPC SDK; the current cgo SDK copies Rust output into Go once.
[Methodology, detailed charts and raw data →](docs/REPORT.md)

## Go SDK

Supports both **purego** (`CGO_ENABLED=0`, loads the Rust `cdylib` at runtime via `UNPACK_LIB` or `native/<os>-<arch>/`) and **cgo** (`CGO_ENABLED=1`, statically links `libunpack.a`). Requires Go 1.21.5+ and Rust at build time:

```sh
# purego (no C compiler required at Go build time):
cargo build --release --locked
CGO_ENABLED=0 go build ./examples/go

# cgo (static library embedded into the Go binary):
python3 scripts/build_go_sdk.py  # or: make sdk / go generate .
go build ./examples/go
```

The Go application contains the Rust core; no `unpack` executable is needed at runtime.
UPX unpacking still requires official UPX. [Build and platform details →](docs/REFERENCE.md#go-sdk)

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

Legacy Go calls allow static recovery by default; the CLI does not. See the
[SDK reference](docs/REFERENCE.md#go-sdk) for strict mode, registration and other options.

For more examples, see the [Rust example](examples/basic.rs) and [Go example](examples/go/main.go).

## Documentation

- [Version details, CLI flags and SDK options](docs/REFERENCE.md)
- [Benchmark report](docs/REPORT.md)
- [Test fixtures and regeneration](testdata/README.md)

## Repository layout

| Path | Contents |
| --- | --- |
| [rust/](rust/) | Rust core and CLI |
| [drivers/](drivers/) | All 22 Go format drivers and their registration entry point |
| [native/](native/) | C header and generated Rust libraries for the Go SDK |
| [internal/](internal/) | Shared Go test helpers |
| [examples/](examples/) | Rust and Go usage examples |
| [tests/](tests/) | Rust integration tests; Go tests live beside their packages |
| [testdata/](testdata/) | Shared fixtures, manifests and provenance |
| [scripts/](scripts/) | Build, fixture, benchmark and chart tools |
| [skills/](skills/) | Agent skill definition (`SKILL.md`) for deterministic CLI invocation |
| [docs/](docs/) | Reference docs, benchmark reports and images |

Go SDK sources and Cargo/Go manifests stay at the root for standard build commands.
Individual Go drivers use paths such as `github.com/orca-zhang/unpack/drivers/upx`.

## License

[MIT](LICENSE). Official UPX is a separate executable with its own license.
