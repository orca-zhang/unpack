use crate::{Error, Result, pe::Pe};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Support {
    Unpack,
    Recovery,
    DetectOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Detection {
    pub name: String,
    // Compatibility IDs match the original Go constants; these are not vendor version numbers.
    pub version: u32,
    pub support: Support,
    pub evidence: String,
}

#[derive(Debug, Serialize)]
pub struct Format {
    pub name: &'static str,
    pub support: Support,
    pub sections: &'static [&'static str],
    pub signatures: &'static [&'static str],
}

pub const FORMATS: &[Format] = &[
    Format {
        name: "GZIP",
        support: Support::Unpack,
        sections: &[],
        signatures: &[],
    },
    Format {
        name: "ZLIB",
        support: Support::Unpack,
        sections: &[],
        signatures: &[],
    },
    Format {
        name: "XZ",
        support: Support::Unpack,
        sections: &[],
        signatures: &[],
    },
    Format {
        name: "LZMA",
        support: Support::Unpack,
        sections: &[],
        signatures: &[],
    },
    Format {
        name: "AP32",
        support: Support::Unpack,
        sections: &[],
        signatures: &["AP32"],
    },
    Format {
        name: "UPX",
        support: Support::Unpack,
        sections: &[
            "UPX0", "UPX1", "UPX2", "UPX3", ".UPX0", ".UPX1", ".UPX2", "upx0", "upx1",
        ],
        signatures: &["UPX!"],
    },
    Format {
        name: "ASPack",
        support: Support::Recovery,
        sections: &[".aspack", ".adata", ".aspack1", ".aspack2"],
        signatures: &["ASPack", "ASPACK"],
    },
    Format {
        name: "FSG",
        support: Support::Recovery,
        sections: &[],
        signatures: &["FSG!", "FSG2"],
    },
    Format {
        name: "WinUpack",
        support: Support::Recovery,
        sections: &[".upx0", ".upx1"],
        signatures: &["WinUpack", "UPack", "WinUpack!"],
    },
    Format {
        name: "Petite",
        support: Support::Recovery,
        sections: &[".petite", "petite", "PETITE"],
        signatures: &["Petite", "petite", "PETITE"],
    },
    Format {
        name: "PESpin",
        support: Support::Recovery,
        sections: &[".pespin", "pespin", "PESpin", "PESPIN"],
        signatures: &["PESpin", "PESPIN"],
    },
    Format {
        name: "Armadillo",
        support: Support::Recovery,
        sections: &[".armadil", ".EPACK", "EPACK"],
        signatures: &["Armadillo", "ARMADILLO", "armadillo"],
    },
    Format {
        name: "Themida",
        support: Support::Recovery,
        sections: &[".themida", "Themida", "THEMIDA", ".winlice"],
        signatures: &["Themida", "THEMIDA", "themida", "WinLicense"],
    },
    Format {
        name: "PECompact",
        support: Support::Recovery,
        sections: &[".pec", ".PEC", "PEC", ".pec2", ".PEC2", ".pec1"],
        signatures: &["PECompact", "PECompact2", "PEC2", "PEC1"],
    },
    Format {
        name: "NSPack",
        support: Support::Recovery,
        sections: &[
            ".nsp0", ".nsp1", ".nsp2", ".NSP0", ".NSP1", ".NSP2", "NSP0", "NSP1",
        ],
        signatures: &["NSPack", "NSPACK", "nspack"],
    },
    Format {
        name: "MPRESS",
        support: Support::Recovery,
        sections: &[".MPRESS", ".mpress", "MPRESS", ".MPRESS1", ".MPRESS2"],
        signatures: &["MPRESS", "MPRESS1", "MPRESS2"],
    },
    Format {
        name: "VMProtect",
        support: Support::DetectOnly,
        sections: &[".vmp0", ".vmp1", ".vmp2", ".vmp3", ".vmp", "VMP0", "VMP1"],
        signatures: &["VMProtect"],
    },
    Format {
        name: "Enigma",
        support: Support::DetectOnly,
        sections: &[".enigma1", ".enigma2", ".enigma"],
        signatures: &["Enigma Protector", "The Enigma Protector"],
    },
    Format {
        name: "MEW",
        support: Support::Recovery,
        sections: &["MEW"],
        signatures: &["MEW11", "MEW 11"],
    },
    Format {
        name: "PELock",
        support: Support::Recovery,
        sections: &[".pelock", "PELOCKnt"],
        signatures: &["PELock", "PELOCK"],
    },
    Format {
        name: "PEBundle",
        support: Support::Recovery,
        sections: &[".pebundl"],
        signatures: &["PEBundle"],
    },
    Format {
        name: "Yoda",
        support: Support::Recovery,
        sections: &[".yP", ".yC"],
        signatures: &["yoda's Protector", "yoda's Crypter"],
    },
    Format {
        name: "Obsidium",
        support: Support::DetectOnly,
        sections: &[".obsidiu"],
        signatures: &["Obsidium"],
    },
    Format {
        name: "RLPack",
        support: Support::Unpack,
        sections: &[".rlpack", ".RLPack"],
        signatures: &["RLPack"],
    },
    Format {
        name: "ConfuserEx",
        support: Support::DetectOnly,
        sections: &[],
        signatures: &["ConfuserEx", "Confuser.Core"],
    },
    Format {
        name: "PyInstaller",
        support: Support::DetectOnly,
        sections: &[],
        signatures: &["PyInstaller", "MEI\x0c\x0b\x0a\x0b\x0e"],
    },
    Format {
        name: ".NET Reactor",
        support: Support::DetectOnly,
        sections: &[],
        signatures: &[".NET Reactor", "Ezriz"],
    },
    Format {
        name: "SmartAssembly",
        support: Support::DetectOnly,
        sections: &[],
        signatures: &["SmartAssembly"],
    },
    Format {
        name: "Babel Obfuscator",
        support: Support::DetectOnly,
        sections: &[],
        signatures: &["BabelObfuscator", "Babel.Obfuscator"],
    },
    Format {
        name: "Safengine",
        support: Support::DetectOnly,
        sections: &[".sedata"],
        signatures: &["Safengine", "Shielden"],
    },
    Format {
        name: "kkrunchy",
        support: Support::DetectOnly,
        sections: &["kkrunchy"],
        signatures: &["kkrunchy"],
    },
    Format {
        name: "ExeStealth",
        support: Support::Recovery,
        sections: &[".exesteal"],
        signatures: &["ExeStealth"],
    },
    Format {
        name: "MoleBox",
        support: Support::Recovery,
        sections: &[".molebox"],
        signatures: &["MoleBox"],
    },
    Format {
        name: "Morphine",
        support: Support::Recovery,
        sections: &[".morphin"],
        signatures: &["Morphine"],
    },
    Format {
        name: "eXPressor",
        support: Support::Recovery,
        sections: &[".exp"],
        signatures: &["eXPressor"],
    },
    Format {
        name: "Shrinker",
        support: Support::Recovery,
        sections: &[".shrink"],
        signatures: &["Shrinker"],
    },
    Format {
        name: "PE-Armor",
        support: Support::Recovery,
        sections: &[".pearmor"],
        signatures: &["PE-Armor"],
    },
    Format {
        name: "NSIS",
        support: Support::DetectOnly,
        sections: &[".ndata"],
        signatures: &["NullsoftInst"],
    },
    Format {
        name: "Inno Setup",
        support: Support::DetectOnly,
        sections: &[],
        signatures: &["Inno Setup"],
    },
    Format {
        name: "PCShrink",
        support: Support::Recovery,
        sections: &[".pcshrin"],
        signatures: &["PCShrink"],
    },
    Format {
        name: "Wwpack32",
        support: Support::Recovery,
        sections: &[".wwpack"],
        signatures: &["WWPack32"],
    },
    Format {
        name: "NeoLite",
        support: Support::Recovery,
        sections: &[".neolite"],
        signatures: &["NeoLite"],
    },
    Format {
        name: "Telock",
        support: Support::Recovery,
        sections: &[".telock"],
        signatures: &["tElock"],
    },
    Format {
        name: "Eazfuscator",
        support: Support::DetectOnly,
        sections: &[],
        signatures: &["Eazfuscator.NET"],
    },
    Format {
        name: "Dotfuscator",
        support: Support::DetectOnly,
        sections: &[],
        signatures: &["Dotfuscator"],
    },
    Format {
        name: "AutoIt",
        support: Support::DetectOnly,
        sections: &[],
        signatures: &["AU3!EA06", "AutoIt"],
    },
    Format {
        name: "PE-PACK",
        support: Support::Recovery,
        sections: &[".pepack"],
        signatures: &["PE-PACK"],
    },
    Format {
        name: "Crypter",
        support: Support::Recovery,
        sections: &[".crypter"],
        signatures: &["Crypter"],
    },
    Format {
        name: "Virogen",
        support: Support::Recovery,
        sections: &[".virogen"],
        signatures: &["Virogen"],
    },
    Format {
        name: "ACProtect",
        support: Support::Recovery,
        sections: &[".acprote"],
        signatures: &["ACProtect"],
    },
    Format {
        name: "BoxedApp",
        support: Support::DetectOnly,
        sections: &[".boxed"],
        signatures: &["BoxedApp"],
    },
    Format {
        name: "CodeVirtualizer",
        support: Support::DetectOnly,
        sections: &[".cv"],
        signatures: &["CodeVirtualizer"],
    },
    Format {
        name: "Il2Cpp",
        support: Support::DetectOnly,
        sections: &[],
        signatures: &["global-metadata.dat", "il2cpp"],
    },
    Format {
        name: "PE-Crypt",
        support: Support::Recovery,
        sections: &[".pecrypt"],
        signatures: &["PE-Crypt"],
    },
    Format {
        name: "BeRoEXEPacker",
        support: Support::Recovery,
        sections: &[".bero"],
        signatures: &["BeRoEXEPacker"],
    },
    Format {
        name: "Crinkler",
        support: Support::Recovery,
        sections: &[".crinkle"],
        signatures: &["Crinkler"],
    },
    Format {
        name: "Packman",
        support: Support::Recovery,
        sections: &[".packman"],
        signatures: &["Packman"],
    },
    Format {
        name: "Obfuscar",
        support: Support::DetectOnly,
        sections: &[],
        signatures: &["Obfuscar"],
    },
    Format {
        name: "Agile.NET",
        support: Support::DetectOnly,
        sections: &[],
        signatures: &["Agile.NET", "AgileDotNet"],
    },
    Format {
        name: "Xenocode",
        support: Support::DetectOnly,
        sections: &[],
        signatures: &["Xenocode"],
    },
    Format {
        name: "PE-Scrambler",
        support: Support::Recovery,
        sections: &[".pescram"],
        signatures: &["PE-Scrambler"],
    },
    Format {
        name: "KByS",
        support: Support::Recovery,
        sections: &[".kbys"],
        signatures: &["KByS"],
    },
    Format {
        name: "XComp",
        support: Support::Recovery,
        sections: &[],
        signatures: &["XComp", "XPack"],
    },
    Format {
        name: "AHPack",
        support: Support::Recovery,
        sections: &[".ahpack"],
        signatures: &["AHPack"],
    },
    Format {
        name: "Denuvo",
        support: Support::DetectOnly,
        sections: &[".denuvo"],
        signatures: &["Denuvo"],
    },
    Format {
        name: "SecuROM",
        support: Support::DetectOnly,
        sections: &[".securom"],
        signatures: &["SecuROM"],
    },
    Format {
        name: "Nuitka",
        support: Support::DetectOnly,
        sections: &[],
        signatures: &["__nuitka__", "nuitka"],
    },
    Format {
        name: "CExe",
        support: Support::Recovery,
        sections: &[".cexe"],
        signatures: &["CExe"],
    },
    Format {
        name: "PKLITE32",
        support: Support::Recovery,
        sections: &[".pklite"],
        signatures: &["PKLITE32"],
    },
    Format {
        name: "DePack",
        support: Support::Recovery,
        sections: &[".depack"],
        signatures: &["DePack"],
    },
    Format {
        name: "Beria",
        support: Support::Recovery,
        sections: &[".beria"],
        signatures: &["Beria"],
    },
    Format {
        name: "StarForce",
        support: Support::DetectOnly,
        sections: &[".sforce"],
        signatures: &["StarForce"],
    },
    Format {
        name: "ZProtect",
        support: Support::DetectOnly,
        sections: &[".zprotec"],
        signatures: &["ZProtect"],
    },
    Format {
        name: "cx_Freeze",
        support: Support::DetectOnly,
        sections: &[],
        signatures: &["cx_Freeze"],
    },
    Format {
        name: "WinLite",
        support: Support::Recovery,
        sections: &[".winlite"],
        signatures: &["WinLite"],
    },
    Format {
        name: "PE-X",
        support: Support::Recovery,
        sections: &[".pex"],
        signatures: &["PE-X"],
    },
    Format {
        name: "StealthPE",
        support: Support::Recovery,
        sections: &[".stealth"],
        signatures: &["StealthPE"],
    },
    Format {
        name: "VGCrypt",
        support: Support::Recovery,
        sections: &[".vgcrypt"],
        signatures: &["VGCrypt"],
    },
    Format {
        name: "CryptoObfuscator",
        support: Support::DetectOnly,
        sections: &[],
        signatures: &["CryptoObfuscator"],
    },
    Format {
        name: "Skater",
        support: Support::DetectOnly,
        sections: &[],
        signatures: &["Skater .NET"],
    },
    Format {
        name: "Spices.Net",
        support: Support::DetectOnly,
        sections: &[],
        signatures: &["Spices.Net"],
    },
    Format {
        name: "UPX-Scrambler",
        support: Support::Recovery,
        sections: &[".upxsc"],
        signatures: &["UPX-Scrambler"],
    },
    Format {
        name: "ExeFog",
        support: Support::Recovery,
        sections: &[".exefog"],
        signatures: &["ExeFog"],
    },
    Format {
        name: "nPack",
        support: Support::Recovery,
        sections: &[".npack"],
        signatures: &["nPack"],
    },
    Format {
        name: "yzPack",
        support: Support::Recovery,
        sections: &[".yzpack"],
        signatures: &["yzPack"],
    },
    Format {
        name: "Goliath.NET",
        support: Support::DetectOnly,
        sections: &[],
        signatures: &["Goliath.NET"],
    },
    Format {
        name: "Phoenix Protector",
        support: Support::DetectOnly,
        sections: &[],
        signatures: &["Phoenix Protector"],
    },
    Format {
        name: "Rummage",
        support: Support::DetectOnly,
        sections: &[],
        signatures: &["Rummage"],
    },
    Format {
        name: "Exe32Pack",
        support: Support::Recovery,
        sections: &[".exe32"],
        signatures: &["Exe32Pack"],
    },
    Format {
        name: "PE-Diminisher",
        support: Support::Recovery,
        sections: &[".pedim"],
        signatures: &["PE-Diminisher"],
    },
    Format {
        name: "ASProtect",
        support: Support::Recovery,
        sections: &[".aspr", ".adata"],
        signatures: &["ASProtect"],
    },
    Format {
        name: "Shrink32",
        support: Support::Recovery,
        sections: &[".shk32"],
        signatures: &["Shrink32"],
    },
    Format {
        name: "ExeShield",
        support: Support::Recovery,
        sections: &[".eshield"],
        signatures: &["ExeShield"],
    },
    Format {
        name: "SimplePack",
        support: Support::Recovery,
        sections: &[".spack"],
        signatures: &["SimplePack"],
    },
    Format {
        name: "Py2Exe",
        support: Support::DetectOnly,
        sections: &[],
        signatures: &["PY2EXE", "py2exe"],
    },
    Format {
        name: "PyArmor",
        support: Support::DetectOnly,
        sections: &[],
        signatures: &["pyarmor", "__pyarmor__"],
    },
    Format {
        name: "EnigmaVB",
        support: Support::DetectOnly,
        sections: &[],
        signatures: &["EnigmaVB", "Enigma Virtual Box"],
    },
    Format {
        name: "DotNetPatcher",
        support: Support::DetectOnly,
        sections: &[],
        signatures: &["DotNetPatcher"],
    },
    Format {
        name: "CodeWall",
        support: Support::DetectOnly,
        sections: &[],
        signatures: &["CodeWall"],
    },
    Format {
        name: "ILProtector",
        support: Support::DetectOnly,
        sections: &[],
        signatures: &["ILProtector"],
    },
    Format {
        name: "UPX-Lock",
        support: Support::Recovery,
        sections: &[".upxlock"],
        signatures: &["UPX-Lock"],
    },
    Format {
        name: "PE-Guard",
        support: Support::Recovery,
        sections: &[".peguard"],
        signatures: &["PE-Guard"],
    },
    Format {
        name: "WinKripter",
        support: Support::Recovery,
        sections: &[".wkript"],
        signatures: &["WinKripter"],
    },
    Format {
        name: "Cryptor",
        support: Support::Recovery,
        sections: &[".cryptor"],
        signatures: &["Cryptor"],
    },
    Format {
        name: "MoleBox-Pro",
        support: Support::Recovery,
        sections: &[".mbpro"],
        signatures: &["MoleBoxPro"],
    },
    Format {
        name: "InstallShield",
        support: Support::DetectOnly,
        sections: &[],
        signatures: &["InstallShield"],
    },
    Format {
        name: "SmartInstall",
        support: Support::DetectOnly,
        sections: &[],
        signatures: &["Smart Install Maker"],
    },
    Format {
        name: "WiX",
        support: Support::DetectOnly,
        sections: &[".wixburn"],
        signatures: &["WiX Burn"],
    },
    Format {
        name: "Electron",
        support: Support::DetectOnly,
        sections: &[],
        signatures: &["electron.asar"],
    },
    Format {
        name: "Tauri",
        support: Support::DetectOnly,
        sections: &[],
        signatures: &["__tauri__"],
    },
];

fn contains(data: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && memchr::memmem::find(data, needle).is_some()
}

pub fn detect(data: &[u8]) -> Result<Option<Detection>> {
    detect_format(data, None)
}

pub fn detect_format(data: &[u8], format: Option<&str>) -> Result<Option<Detection>> {
    detect_filtered(data, format, None)
}

pub fn detect_filtered(
    data: &[u8],
    format: Option<&str>,
    allowed: Option<&[String]>,
) -> Result<Option<Detection>> {
    if let Some(name) = format {
        find_format(name)?;
    }
    if let Some(names) = allowed {
        for name in names {
            find_format(name)?;
        }
    }
    if let Some(name) = crate::compression::identify(data, format)? {
        if format.is_none_or(|requested| requested == name)
            && allowed.is_none_or(|names| names.iter().any(|n| n == name))
        {
            return Ok(Some(Detection {
                name: name.into(),
                version: 1,
                support: Support::Unpack,
                evidence: format!("{name} payload header"),
            }));
        }
        return Ok(None);
    }
    if data.starts_with(b"AP32") {
        crate::aplib::Header::parse(data)?;
        if format.is_none_or(|name| name == "AP32")
            && allowed.is_none_or(|names| names.iter().any(|n| n == "AP32"))
        {
            return Ok(Some(Detection {
                name: "AP32".into(),
                version: 1,
                support: Support::Unpack,
                evidence: "AP32 container header".into(),
            }));
        }
        return Ok(None);
    }
    let pe = if data.starts_with(b"MZ") {
        Some(Pe::parse(data)?)
    } else {
        None
    };
    let other_executable = if data.starts_with(b"\x7fELF") {
        validate_elf(data)?;
        true
    } else if crate::macho::has_magic(data) {
        crate::macho::validate(data)?;
        true
    } else {
        false
    };
    if pe.is_none() && !other_executable {
        return Ok(None);
    }
    // Check RLPack loader stub before generic section names so fake `.UPX1` decoys are not misclassified.
    if let Some(pe) = &pe {
        if format.is_none_or(|name| name == "RLPack")
            && allowed.is_none_or(|names| names.iter().any(|n| n == "RLPack"))
        {
            if let Some(evidence) = crate::rlpack::detect(data, pe) {
                return Ok(Some(Detection {
                    name: "RLPack".into(),
                    version: 1,
                    support: Support::Unpack,
                    evidence: evidence.into(),
                }));
            }
        }
        if format.is_none_or(|name| name == "FSG")
            && allowed.is_none_or(|names| names.iter().any(|n| n == "FSG"))
        {
            if let Some(evidence) = crate::fsg::detect(data, pe) {
                return Ok(Some(Detection {
                    name: "FSG".into(),
                    version: 1,
                    support: Support::Unpack,
                    evidence: evidence.into(),
                }));
            }
        }
        if format.is_none_or(|name| name == "ASPack")
            && allowed.is_none_or(|names| names.iter().any(|n| n == "ASPack"))
        {
            if let Some(evidence) = crate::aspack::detect_native(data, pe) {
                let version = crate::aspack::identify(pe.entry_code(data).unwrap_or(&[]))?
                    .map_or(1, |layout| layout.id);
                return Ok(Some(Detection {
                    name: "ASPack".into(),
                    version,
                    support: Support::Unpack,
                    evidence: evidence.into(),
                }));
            }
        }
        if format.is_none_or(|name| name == "MPRESS")
            && allowed.is_none_or(|names| names.iter().any(|n| n == "MPRESS"))
        {
            if let Some(evidence) = crate::mpress::detect(data, pe) {
                return Ok(Some(Detection {
                    name: "MPRESS".into(),
                    version: 1,
                    support: Support::Unpack,
                    evidence: evidence.into(),
                }));
            }
        }
    }
    let head = &data[..data.len().min(65536)];
    let tail = &data[data.len().saturating_sub(1024)..];
    // Strong section evidence is checked before string evidence, in stable priority order.
    for sections in [true, false] {
        for f in FORMATS {
            if f.name == "AP32"
                || crate::compression::NAMES.contains(&f.name)
                || format.is_some_and(|name| name != f.name)
                || allowed.is_some_and(|names| !names.iter().any(|n| n == f.name))
                || (pe.is_none() && f.name != "UPX")
            {
                continue;
            }
            if sections {
                if let Some(pe) = &pe {
                    if let Some(s) = pe
                        .sections
                        .iter()
                        .find(|s| f.sections.contains(&s.name.as_str()))
                    {
                        let version = if f.name == "ASPack" {
                            crate::aspack::identify(pe.entry_code(data).unwrap_or(&[]))?
                                .map_or(0, |layout| layout.id)
                        } else {
                            1
                        };
                        if version != 0 {
                            return Ok(Some(Detection {
                                name: f.name.into(),
                                version,
                                support: f.support,
                                evidence: format!("section {}", s.name),
                            }));
                        }
                    }
                }
            } else {
                for (i, sig) in f.signatures.iter().enumerate() {
                    if contains(head, sig.as_bytes()) || contains(tail, sig.as_bytes()) {
                        return Ok(Some(Detection {
                            name: f.name.into(),
                            version: (i + 1) as u32,
                            support: f.support,
                            evidence: format!("signature {sig}"),
                        }));
                    }
                }
            }
        }
    }
    Ok(None)
}

pub fn find_format(name: &str) -> Result<&'static Format> {
    FORMATS
        .iter()
        .find(|f| f.name == name)
        .ok_or_else(|| Error::invalid(format!("unknown packer: {name}")))
}

fn validate_elf(data: &[u8]) -> Result<()> {
    use crate::pe::bytes;
    let identity = bytes(data, 0, 16)?;
    let is64 = match identity[4] {
        1 => false,
        2 => true,
        _ => return Err(Error::invalid("invalid ELF class")),
    };
    let little = match identity[5] {
        1 => true,
        2 => false,
        _ => return Err(Error::invalid("invalid ELF encoding")),
    };
    if identity[6] != 1 {
        return Err(Error::invalid("invalid ELF version"));
    }
    let header = if is64 { 64 } else { 52 };
    bytes(data, 0, header)?;
    let read16 = |offset| -> Result<u16> {
        let value = bytes(data, offset, 2)?.try_into().unwrap();
        Ok(if little {
            u16::from_le_bytes(value)
        } else {
            u16::from_be_bytes(value)
        })
    };
    let size_offset = if is64 { 52 } else { 40 };
    if read16(size_offset)? as usize != header {
        return Err(Error::invalid("invalid ELF header size"));
    }
    let offset = if is64 {
        let value = bytes(data, 32, 8)?.try_into().unwrap();
        if little {
            u64::from_le_bytes(value)
        } else {
            u64::from_be_bytes(value)
        }
    } else {
        let value = bytes(data, 28, 4)?.try_into().unwrap();
        u64::from(if little {
            u32::from_le_bytes(value)
        } else {
            u32::from_be_bytes(value)
        })
    };
    let offset = usize::try_from(offset).map_err(|_| Error::invalid("ELF offset overflow"))?;
    let count = read16(size_offset + 4)? as usize;
    let entry_size = read16(size_offset + 2)? as usize;
    if count == 0 || count > 4096 || entry_size != if is64 { 56 } else { 32 } {
        return Err(Error::invalid("invalid ELF program headers"));
    }
    bytes(data, offset, count * entry_size)?;
    Ok(())
}
