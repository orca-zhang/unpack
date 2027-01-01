//! RLPack (Full Edition) detection and static unpacking.
//!
//! Supports:
//! - LZMA1 (`lc=8, lp=0, pb=2`) stubs (e.g. RLPack 1.5), including decoy `.UPX1` entry stubs.
//! - aPLib stubs (e.g. RLPack 1.41 `.RLPack` / `.packed`), reusing `crate::aplib::decompress_stream`.
use crate::{
    Error, Result, aplib,
    pe::{Pe, put32, u32le},
};

/// `pushad; call $+5; add esp, 4; mov ebp, [esp-4]`
const RLPACK_PROLOGUE: &[u8] = &[
    0x60, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x83, 0xc4, 0x04, 0x8b, 0x6c, 0x24, 0xfc,
];

/// RLPack's embedded LZMA1 initializer: `mov eax, 0x400; xor edx, edx; mov ecx, 0x30736; rep stosd`
const RLPACK_LZMA_INIT: &[u8] = &[
    0xb8, 0x00, 0x04, 0x00, 0x00, 0x33, 0xd2, 0xb9, 0x36, 0x07, 0x03, 0x00, 0xf3, 0xab,
];

/// RLPack 1.41's embedded aPLib (`aP_depack_asm`) prologue.
const RLPACK_APLIB_SIG: &[u8] = &[
    0x60, 0x8b, 0x74, 0x24, 0x24, 0x8b, 0x7c, 0x24, 0x28, 0xfc, 0xb2, 0x80, 0x33, 0xdb, 0xa4, 0xb3,
    0x02,
];

const LZMA_LC: usize = 8;
const LZMA_LP: usize = 0;
const LZMA_PB: usize = 2;
const LZMA_POS_MASK: usize = (1 << LZMA_PB) - 1;
const LZMA_NUM_PROBS: usize = 1846 + (768 << (LZMA_LC + LZMA_LP));
const MAX_SECTIONS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StubCodec {
    Lzma1,
    Aplib,
}

#[derive(Debug, Clone)]
pub struct StubLayout {
    pub stub_rva: u32,
    pub data_disp: u32,
    pub table_disp: u32,
    pub fake_upx: bool,
    pub codec: StubCodec,
}

/// Locate the real RLPack stub starting from the PE entry point.
/// Returns `Some(StubLayout)` if a valid RLPack stub signature is found.
pub fn locate(data: &[u8], pe: &Pe) -> Option<StubLayout> {
    let ep_rva = pe.entry;
    let ep_off = pe.offset(ep_rva).ok()?;
    let ep_bytes = data.get(ep_off..)?;

    let (stub_rva, fake_upx) = if ep_bytes.starts_with(RLPACK_PROLOGUE) {
        (ep_rva, false)
    } else if let Some(target) = follow_fake_upx_stub(ep_bytes, ep_rva) {
        let t_off = pe.offset(target).ok()?;
        if data.get(t_off..)?.starts_with(RLPACK_PROLOGUE) {
            (target, true)
        } else {
            return None;
        }
    } else {
        return None;
    };

    let stub_off = pe.offset(stub_rva).ok()?;
    let stub = data.get(stub_off..)?;
    if stub.len() < 0x80 {
        return None;
    }

    // Call right after RLPACK_PROLOGUE unpacks the inner RLPack stub/metadata.
    if stub.get(13) != Some(&0xe8) {
        return None;
    }
    let init_rel = u32le(stub, 14).ok()? as i32;
    let init_rva = (i64::from(stub_rva) + 18 + i64::from(init_rel)) as u32;
    let init_off = pe.offset(init_rva).ok()?;
    let init_code = data.get(init_off..init_off.checked_add(0x60)?)?;

    // Find `lea ebx, [ebp + decomp_disp]` (8d 9d <disp>) and `lea eax, [ebp + data_disp]` (8d 85 <disp>)
    let decomp_disp = find_lea_ebp(init_code, 0x9d)?;
    let data_disp = find_lea_ebp(init_code, 0x85)?;

    // Verify `ebp = stub_rva + 6` points to either RLPack's LZMA1 decoder or aPLib decoder.
    let ebp_rva = stub_rva.checked_add(6)?;
    let decomp_rva = ebp_rva.checked_add(decomp_disp)?;
    let decomp_off = pe.offset(decomp_rva).ok()?;
    let decomp_head = data.get(decomp_off..decomp_off.checked_add(0x40)?)?;
    let codec = if memchr::memmem::find(decomp_head, RLPACK_LZMA_INIT).is_some() {
        StubCodec::Lzma1
    } else if decomp_head.starts_with(RLPACK_APLIB_SIG) {
        StubCodec::Aplib
    } else {
        return None;
    };

    // Find `lea esi, [ebp + table_disp]` (8d b5 <disp>) in the main stub.
    let table_disp = find_lea_ebp(stub.get(..0x80)?, 0xb5)?;
    if table_disp < data_disp {
        return None;
    }

    // Verify compressed stub offset is inside file-backed data.
    let data_rva = ebp_rva.checked_add(data_disp)?;
    pe.offset(data_rva).ok()?;

    Some(StubLayout {
        stub_rva,
        data_disp,
        table_disp,
        fake_upx,
        codec,
    })
}

/// Returns detection evidence if the PE file is packed with RLPack.
pub fn detect(data: &[u8], pe: &Pe) -> Option<&'static str> {
    let layout = locate(data, pe)?;
    match (layout.codec, layout.fake_upx) {
        (StubCodec::Lzma1, true) => Some("RLPack stub behind decoy UPX entry"),
        (StubCodec::Lzma1, false) => Some("RLPack LZMA1 loader stub"),
        (StubCodec::Aplib, true) => Some("RLPack aPLib stub behind decoy UPX entry"),
        (StubCodec::Aplib, false) => Some("RLPack aPLib loader stub"),
    }
}

/// Follow a decoy UPX stub of the form:
/// `60 be <imm32> 8d be <imm32> 57 83 cd ff eb <rel8> ... 58 61 [90] e9 <rel32>`
fn follow_fake_upx_stub(code: &[u8], base_rva: u32) -> Option<u32> {
    if code.len() < 0x20 {
        return None;
    }
    if code[0] != 0x60 || code[1] != 0xbe || code[6] != 0x8d || code[7] != 0xbe {
        return None;
    }
    if code[12] != 0x57 || code[13..16] != [0x83, 0xcd, 0xff] || code[16] != 0xeb {
        return None;
    }
    let rel8 = code[17] as i8 as i32;
    let next = (18i32 + rel8) as usize;
    let tail = code.get(next..next.checked_add(8)?)?;
    // Match `pop eax; popad; [nop;] jmp rel32`
    let jmp_off = if tail[0] == 0x58 && tail[1] == 0x61 && tail[2] == 0xe9 {
        2
    } else if tail[0] == 0x58 && tail[1] == 0x61 && tail[2] == 0x90 && tail[3] == 0xe9 {
        3
    } else {
        return None;
    };
    let rel32 = u32le(tail, jmp_off + 1).ok()? as i32;
    let target = i64::from(base_rva) + next as i64 + jmp_off as i64 + 5 + i64::from(rel32);
    u32::try_from(target).ok()
}

fn find_lea_ebp(code: &[u8], modrm: u8) -> Option<u32> {
    for i in 0..code.len().saturating_sub(5) {
        if code[i] == 0x8d && code[i + 1] == modrm {
            return u32le(code, i + 2).ok();
        }
    }
    None
}

/// Statically unpack an RLPack (Full Edition) PE32 executable by:
/// 1. Decompressing the inner RLPack stub/metadata with LZMA1 (`lc=8, lp=0, pb=2`).
/// 2. Reading the `(src_rva, dst_rva)` section table and OEP sentinel `(0, oep)`.
/// 3. Decompressing every packed section into a clean PE image with restored OEP.
pub fn unpack(data: &[u8], max_size: usize) -> Result<Vec<u8>> {
    let pe = Pe::parse(data)?;
    if pe.is_64 {
        return Err(Error::unsupported(
            "RLPack 64-bit unpacking is not supported",
        ));
    }
    let layout = locate(data, &pe)
        .ok_or_else(|| Error::invalid("RLPack loader stub not found or unsupported variant"))?;

    let ebp_rva = layout
        .stub_rva
        .checked_add(6)
        .ok_or_else(|| Error::invalid("RLPack stub RVA overflow"))?;
    let data_rva = ebp_rva
        .checked_add(layout.data_disp)
        .ok_or_else(|| Error::invalid("RLPack compressed stub RVA overflow"))?;
    let data_off = pe.offset(data_rva)?;

    let stub_cap = max_size.min(0x80_000);
    let inner_stub = match layout.codec {
        StubCodec::Lzma1 => lzma_decode_rlpack(&data[data_off..], stub_cap)?,
        StubCodec::Aplib => aplib::decompress_stream(&data[data_off..], stub_cap)?.0,
    };

    let table_off = (layout.table_disp - layout.data_disp) as usize;
    if table_off >= inner_stub.len() {
        return Err(Error::invalid("RLPack section table outside inner stub"));
    }

    let mut sections: Vec<(u32, u32)> = Vec::new();
    let mut oep = None;
    let mut cursor = table_off;
    for _ in 0..MAX_SECTIONS {
        let src_rva = u32le(&inner_stub, cursor)?;
        let dst_rva = u32le(&inner_stub, cursor + 4)?;
        cursor += 8;
        if src_rva == 0 {
            oep = Some(dst_rva);
            break;
        }
        sections.push((src_rva, dst_rva));
    }

    let mut oep = oep.ok_or_else(|| Error::invalid("RLPack section table missing OEP sentinel"))?;
    if sections.is_empty() {
        return Err(Error::invalid("RLPack section table is empty"));
    }
    let min_dst_rva = sections.iter().map(|&(_, d)| d).min().unwrap_or(0x1000);
    if oep == 0 {
        oep = min_dst_rva;
    }

    // Decompress all sections and determine the total virtual image span.
    let mut decoded: Vec<(u32, Vec<u8>)> = Vec::with_capacity(sections.len());
    let mut total_bytes = 0usize;
    let mut max_end_rva = oep;
    for (src_rva, dst_rva) in sections {
        let src_off = pe.offset(src_rva)?;
        let remaining = max_size.saturating_sub(total_bytes);
        if remaining == 0 {
            return Err(Error::limit("RLPack unpacked output exceeds size limit"));
        }
        let buf = match layout.codec {
            StubCodec::Lzma1 => lzma_decode_rlpack(&data[src_off..], remaining)?,
            StubCodec::Aplib => aplib::decompress_stream(&data[src_off..], remaining)?.0,
        };
        total_bytes = total_bytes
            .checked_add(buf.len())
            .filter(|&v| v <= max_size)
            .ok_or_else(|| Error::limit("RLPack unpacked output exceeds size limit"))?;
        let end_rva = dst_rva
            .checked_add(
                u32::try_from(buf.len())
                    .map_err(|_| Error::limit("RLPack section size overflow"))?,
            )
            .ok_or_else(|| Error::invalid("RLPack section RVA overflow"))?;
        if end_rva > max_end_rva {
            max_end_rva = end_rva;
        }
        decoded.push((dst_rva, buf));
    }

    // Apply E8/E9 unfilter, restore stolen instructions (v1.5), and statically
    // reconstruct the hashed Import Directory when host DLLs exist (both v1.41 & v1.5).
    let mut rebuilt_imports: Option<(u32, u32)> = None;
    let image_base = u32::try_from(pe.image_base).unwrap_or(0x0040_0000);
    // 1. Undo RLPack's E8/E9 call/jmp filter on the code section.
    if let Some((_, code_buf)) = decoded.iter_mut().find(|(rva, _)| *rva == min_dst_rva) {
        unfilter_rlpack_e8e9(code_buf);
        // If `min_dst_rva` starts with `push 0; call rel32` (WinMain stub), use it as real OEP.
        if code_buf.len() >= 7 && code_buf[0] == 0x6a && code_buf[1] == 0x00 && code_buf[2] == 0xe8
        {
            oep = min_dst_rva;
        }
    }
    // 2. For RLPack 1.5 (LZMA1), restore stolen/emulated instructions from `[ebp + 0x67a6]`.
    if layout.codec == StubCodec::Lzma1
        && let Ok(api_tbl_rva) = u32le(&inner_stub, 0x67a6usize.saturating_sub(0x0bc0))
        && api_tbl_rva != 0
        && let Ok(api_off) = pe.offset(api_tbl_rva)
        && let Ok(api_tbl) = lzma_decode_rlpack(&data[api_off..], 0x10_000)
    {
        restore_stolen_instructions(&mut decoded, &api_tbl, image_base);
    }
    // 3. Decrypt, decompress, resolve API hashes, and write a standard Import Directory.
    if let Ok(stub_off) = pe.offset(layout.stub_rva) {
        rebuilt_imports = rebuild_rlpack_imports(
            layout.codec,
            &data[stub_off..],
            &inner_stub,
            table_off,
            &mut decoded,
        );
    }

    // Build a clean PE image:
    // Keep original DOS/NT headers and preserve any resource section past decoded regions.
    let file_align = u32le(data, pe.optional + 36)?.max(0x200) as usize;
    let sect_align = u32le(data, pe.optional + 32)?.max(0x1000) as usize;
    let min_decoded_rva = decoded.iter().map(|(r, _)| *r).min().unwrap_or(0x1000);

    // Check if there is a resource directory inside the original PE to keep intact.
    let res_dir = if pe.directory_count > 2 {
        let r_rva = u32le(data, pe.directories + 16).unwrap_or(0);
        let r_size = u32le(data, pe.directories + 20).unwrap_or(0);
        if r_rva != 0 && r_size != 0 && r_rva >= max_end_rva {
            pe.offset(r_rva)
                .ok()
                .and_then(|off| data.get(off..off.checked_add(r_size as usize)?))
                .map(|slice| (r_rva, slice))
        } else {
            None
        }
    } else {
        None
    };

    // Lay out output image flatly using aligned raw offsets matching section RVAs where possible.
    let sect_count = decoded.len() + usize::from(res_dir.is_some());
    let pe_off = u32le(data, 0x3c)? as usize;
    let opt_size = u16::from_le_bytes([data[pe_off + 20], data[pe_off + 21]]) as usize;
    let sect_table = pe.optional + opt_size;
    let min_headers = sect_table
        .checked_add(sect_count * 40)
        .ok_or_else(|| Error::invalid("RLPack header size overflow"))?;
    let headers_size = align_up(pe.headers_size.max(min_headers as u32) as usize, file_align);

    let mut output = vec![0u8; headers_size];
    output[..pe.headers_size as usize].copy_from_slice(&data[..pe.headers_size as usize]);

    let mut new_sections: Vec<(String, u32, u32, u32, u32, u32)> = Vec::new(); // (name, vsize, rva, rsize, roff, chars)
    let mut next_raw = headers_size;
    let mut size_of_image = align_up(min_decoded_rva as usize, sect_align);

    for (idx, (dst_rva, buf)) in decoded.iter().enumerate() {
        let raw_off = next_raw;
        let raw_size = align_up(buf.len(), file_align);
        let end = raw_off
            .checked_add(raw_size)
            .filter(|&v| v <= max_size)
            .ok_or_else(|| Error::limit("RLPack rebuilt image exceeds size limit"))?;
        output.resize(end, 0);
        output[raw_off..raw_off + buf.len()].copy_from_slice(buf);
        next_raw = end;

        let virt_end = align_up(*dst_rva as usize + buf.len(), sect_align);
        if virt_end > size_of_image {
            size_of_image = virt_end;
        }
        let is_code = oep >= *dst_rva && oep < *dst_rva + buf.len() as u32;
        let name = if is_code {
            ".text".to_string()
        } else {
            format!(".rlp{idx}")
        };
        let chars = if is_code { 0x6000_0020 } else { 0xc000_0040 };
        new_sections.push((
            name,
            buf.len() as u32,
            *dst_rva,
            raw_size as u32,
            raw_off as u32,
            chars,
        ));
    }

    let mut new_res_rva = 0u32;
    let mut new_res_size = 0u32;
    if let Some((r_rva, r_slice)) = res_dir {
        let raw_off = next_raw;
        let raw_size = align_up(r_slice.len(), file_align);
        let end = raw_off
            .checked_add(raw_size)
            .filter(|&v| v <= max_size)
            .ok_or_else(|| Error::limit("RLPack rebuilt image exceeds size limit"))?;
        output.resize(end, 0);
        output[raw_off..raw_off + r_slice.len()].copy_from_slice(r_slice);
        let virt_end = align_up(r_rva as usize + r_slice.len(), sect_align);
        if virt_end > size_of_image {
            size_of_image = virt_end;
        }
        new_res_rva = r_rva;
        new_res_size = r_slice.len() as u32;
        new_sections.push((
            ".rsrc".to_string(),
            r_slice.len() as u32,
            r_rva,
            raw_size as u32,
            raw_off as u32,
            0x4000_0040,
        ));
    }

    let sect_count = new_sections.len();

    // Write NumberOfSections.
    output[pe_off + 6..pe_off + 8].copy_from_slice(&(sect_count as u16).to_le_bytes());
    // Write AddressOfEntryPoint (OEP), SizeOfImage, SizeOfHeaders, CheckSum=0.
    put32(&mut output, pe.optional + 16, oep)?;
    put32(&mut output, pe.optional + 56, size_of_image as u32)?;
    put32(&mut output, pe.optional + 60, headers_size as u32)?;
    put32(&mut output, pe.optional + 64, 0)?;
    // Update Resource directory if preserved.
    if pe.directory_count > 2 {
        put32(&mut output, pe.directories + 16, new_res_rva)?;
        put32(&mut output, pe.directories + 20, new_res_size)?;
    }
    // Restore rebuilt Import Directory if resolved, otherwise clear packed directory.
    if pe.directory_count > 1 {
        let (imp_rva, imp_size) = rebuilt_imports.unwrap_or((0, 0));
        put32(&mut output, pe.directories + 8, imp_rva)?;
        put32(&mut output, pe.directories + 12, imp_size)?;
    }

    // Write section headers.
    let old_table_end = sect_table + pe.sections.len().max(sect_count) * 40;
    if old_table_end <= headers_size {
        output[sect_table..old_table_end].fill(0);
    }
    for (i, (name, vsize, rva, rsize, roff, chars)) in new_sections.into_iter().enumerate() {
        let h = sect_table + i * 40;
        let nb = name.as_bytes();
        let copy_len = nb.len().min(8);
        output[h..h + copy_len].copy_from_slice(&nb[..copy_len]);
        put32(&mut output, h + 8, vsize)?;
        put32(&mut output, h + 12, rva)?;
        put32(&mut output, h + 16, rsize)?;
        put32(&mut output, h + 20, roff)?;
        put32(&mut output, h + 36, chars)?;
    }

    // Verify rebuilt PE parses cleanly and OEP points to an executable section.
    let rebuilt = Pe::parse(&output)?;
    if rebuilt.offset(oep).is_err()
        || rebuilt
            .section_at(oep)
            .is_none_or(|s| s.flags & 0x2000_0020 == 0)
    {
        return Err(Error::invalid(
            "RLPack rebuilt OEP is not inside a code section",
        ));
    }

    Ok(output)
}

/// Undo RLPack's E8/E9 relative call/jmp filter (`e8/e9 01 00 <hi> <lo>`).
fn unfilter_rlpack_e8e9(buf: &mut [u8]) {
    let mut i = 0usize;
    while i + 5 <= buf.len() {
        let op = buf[i];
        if (op == 0xe8 || op == 0xe9) && buf[i + 1] == 0x01 {
            let tgt = u32::from_be_bytes([0, buf[i + 2], buf[i + 3], buf[i + 4]]) as usize;
            if tgt < buf.len() {
                let rel = (tgt as u32).wrapping_sub((i + 5) as u32);
                buf[i + 1..i + 5].copy_from_slice(&rel.to_le_bytes());
                i += 5;
                continue;
            }
        }
        i += 1;
    }
}

/// Restore RLPack 1.5's stolen/emulated instructions back into decoded sections.
fn restore_stolen_instructions(decoded: &mut [(u32, Vec<u8>)], api_tbl: &[u8], image_base: u32) {
    let count = api_tbl.len() / 12;
    for idx in 0..count {
        let base = idx * 12;
        let Ok(rva) = u32le(api_tbl, base) else {
            break;
        };
        let Ok(typ) = u32le(api_tbl, base + 4) else {
            break;
        };
        let Ok(tgt) = u32le(api_tbl, base + 8) else {
            break;
        };
        let va = image_base.wrapping_add(tgt);
        let patch: [u8; 6];
        let patch_len = match typ {
            1 => {
                patch = [
                    0x68,
                    va.to_le_bytes()[0],
                    va.to_le_bytes()[1],
                    va.to_le_bytes()[2],
                    va.to_le_bytes()[3],
                    0,
                ];
                5
            }
            3 | 16 => {
                patch = [
                    0xa1,
                    va.to_le_bytes()[0],
                    va.to_le_bytes()[1],
                    va.to_le_bytes()[2],
                    va.to_le_bytes()[3],
                    0,
                ];
                5
            }
            8 => {
                patch = [
                    0xff,
                    0x35,
                    va.to_le_bytes()[0],
                    va.to_le_bytes()[1],
                    va.to_le_bytes()[2],
                    va.to_le_bytes()[3],
                ];
                6
            }
            17 => {
                patch = [
                    0xb8,
                    tgt.to_le_bytes()[0],
                    tgt.to_le_bytes()[1],
                    tgt.to_le_bytes()[2],
                    tgt.to_le_bytes()[3],
                    0,
                ];
                5
            }
            18 => {
                patch = [
                    0xbb,
                    tgt.to_le_bytes()[0],
                    tgt.to_le_bytes()[1],
                    tgt.to_le_bytes()[2],
                    tgt.to_le_bytes()[3],
                    0,
                ];
                5
            }
            19 => {
                patch = [
                    0xb9,
                    tgt.to_le_bytes()[0],
                    tgt.to_le_bytes()[1],
                    tgt.to_le_bytes()[2],
                    tgt.to_le_bytes()[3],
                    0,
                ];
                5
            }
            22 => {
                patch = [
                    0x8b,
                    0x1d,
                    va.to_le_bytes()[0],
                    va.to_le_bytes()[1],
                    va.to_le_bytes()[2],
                    va.to_le_bytes()[3],
                ];
                6
            }
            26 => {
                patch = [
                    0x05,
                    tgt.to_le_bytes()[0],
                    tgt.to_le_bytes()[1],
                    tgt.to_le_bytes()[2],
                    tgt.to_le_bytes()[3],
                    0,
                ];
                5
            }
            _ => continue,
        };
        if let Some((sec_rva, buf)) = decoded
            .iter_mut()
            .find(|(sr, b)| rva >= *sr && ((rva - *sr) as usize) + patch_len <= b.len())
        {
            let off = (rva - *sec_rva) as usize;
            buf[off..off + patch_len].copy_from_slice(&patch[..patch_len]);
        }
    }
}

#[cfg(windows)]
fn rlpack_api_hash(name: &[u8]) -> u32 {
    let mut h = 0u32;
    for &b in name {
        h = h.rotate_left(7);
        h ^= u32::from(b);
    }
    h
}

/// Statically read a Windows DLL export table from `System32` (never executing the DLL)
/// and map `rlpack_api_hash(name) -> name`.
#[cfg(windows)]
fn load_system_dll_exports(dll_name: &str) -> Option<std::collections::HashMap<u32, String>> {
    let sys_root = std::env::var_os("SystemRoot")?;
    let path = std::path::PathBuf::from(sys_root)
        .join("System32")
        .join(dll_name);
    let data = std::fs::read(path).ok()?;
    let pe = Pe::parse(&data).ok()?;
    if pe.directory_count == 0 {
        return None;
    }
    let exp_rva = u32le(&data, pe.directories).ok()?;
    if exp_rva == 0 {
        return None;
    }
    let eo = pe.offset(exp_rva).ok()?;
    let num_names = u32le(&data, eo + 24).ok()? as usize;
    let names_rva = u32le(&data, eo + 32).ok()?;
    let no = pe.offset(names_rva).ok()?;
    let mut map = std::collections::HashMap::with_capacity(num_names);
    for i in 0..num_names {
        let nr = u32le(&data, no + i * 4).ok()?;
        let po = pe.offset(nr).ok()?;
        let tail = data.get(po..)?;
        let end = tail.iter().position(|&b| b == 0)?;
        let name = &tail[..end];
        map.insert(
            rlpack_api_hash(name),
            String::from_utf8_lossy(name).into_owned(),
        );
    }
    Some(map)
}

#[cfg(not(windows))]
fn load_system_dll_exports(_dll_name: &str) -> Option<std::collections::HashMap<u32, String>> {
    None
}

/// Decrypt, decompress, resolve hashed APIs, and write a standard PE32 Import Directory
/// into the section holding the original IAT thunks.
fn rebuild_rlpack_imports(
    codec: StubCodec,
    outer_stub: &[u8],
    inner_stub: &[u8],
    table_off: usize,
    decoded: &mut [(u32, Vec<u8>)],
) -> Option<(u32, u32)> {
    let (key_len, iat_len_off, mask) = match codec {
        StubCodec::Lzma1 => {
            let mut m = 0u32;
            let m_start = 0x506ausize.checked_sub(0x0bc0)?;
            let m_end = 0x5403usize.checked_sub(0x0bc0)?;
            for &b in inner_stub.get(m_start..m_end)? {
                m ^= u32::from(b);
                m = m.rotate_left(7);
            }
            (0x3a1usize, 0x64c3usize, m)
        }
        StubCodec::Aplib => {
            // Find `pushad; lea eax, [ebp-6]; mov ecx, <key_len>` inside the inner stub.
            let dec_pos = memchr::memmem::find(inner_stub, &[0x60, 0x8d, 0x45, 0xfa, 0xb9])?;
            let klen = u32le(inner_stub, dec_pos + 5).ok()? as usize;
            // In RLPack 1.41, compressed IAT length sits at `table_off + 0x30` (after section pairs + sentinel + api count).
            (klen, table_off.checked_add(0x30)?, 0u32)
        }
    };

    // 1. Key = rolling hash of first `key_len` bytes of outer stub.
    let mut key = 0u32;
    for &b in outer_stub.get(..key_len)? {
        key = key.rotate_left(7);
        key ^= u32::from(b);
    }
    let iat_len = u32le(inner_stub, iat_len_off).ok()? as usize;
    let enc_start = iat_len_off.checked_add(4)?;
    let mut enc = inner_stub
        .get(enc_start..enc_start.checked_add(iat_len)?)?
        .to_vec();
    for b in &mut enc {
        *b ^= key as u8;
        key = key.rotate_left(3);
    }
    let iat = match codec {
        StubCodec::Lzma1 => lzma_decode_rlpack(&enc, 0x10_000).ok()?,
        StubCodec::Aplib => aplib::decompress_stream(&enc, 0x10_000).ok()?.0,
    };

    // 3. Parse DLL list until 0x01 sentinel.
    let mut pos = 0usize;
    let mut dlls = Vec::new();
    while *iat.get(pos)? != 1 {
        let tail = iat.get(pos..)?;
        let end = tail.iter().position(|&b| b == 0)?;
        dlls.push(String::from_utf8_lossy(&tail[..end]).into_owned());
        pos += end + 1;
    }
    pos += 1;

    // 4. Resolve every API hash against system DLL export tables.
    let mut imports: Vec<(String, u32, Vec<String>)> = Vec::with_capacity(dlls.len());
    for dll in dlls {
        let ft_rva = u32le(&iat, pos).ok()?;
        pos += 4;
        let exports = load_system_dll_exports(&dll)?;
        let mut funcs = Vec::new();
        loop {
            let raw_h = u32le(&iat, pos).ok()?;
            pos += 4;
            if raw_h == 0 {
                break;
            }
            let name = exports.get(&(raw_h ^ mask))?.clone();
            funcs.push(name);
        }
        imports.push((dll, ft_rva, funcs));
    }
    if imports.is_empty() {
        return None;
    }

    // 5. Place the rebuilt Import Directory + strings inside the section owning the first FT_RVA.
    let first_ft = imports[0].1;
    let (sec_rva, sec_buf) = decoded
        .iter_mut()
        .find(|(sr, b)| first_ft >= *sr && ((first_ft - *sr) as usize) < b.len())?;
    let idata_rva = *sec_rva;
    let desc_rva = idata_rva.checked_add(0x100)?;
    let imp_size = ((imports.len() + 1) * 20) as u32;
    let mut cur_str_rva = desc_rva.checked_add(imp_size)?;

    // Ensure there is enough room in the section for descriptors + strings.
    let needed: usize = imports
        .iter()
        .map(|(d, _, fs)| d.len() + 1 + fs.iter().map(|f| f.len() + 4).sum::<usize>())
        .sum();
    if (cur_str_rva - idata_rva) as usize + needed > sec_buf.len() {
        return None;
    }

    for (di, (dll, ft_rva, funcs)) in imports.iter().enumerate() {
        let dll_rva = cur_str_rva;
        let o_dll = (dll_rva - idata_rva) as usize;
        let db = dll.as_bytes();
        sec_buf[o_dll..o_dll + db.len()].copy_from_slice(db);
        sec_buf[o_dll + db.len()] = 0;
        cur_str_rva += db.len() as u32 + 1;

        let d_off = (desc_rva - idata_rva) as usize + di * 20;
        put32(sec_buf, d_off, 0).ok()?;
        put32(sec_buf, d_off + 4, 0).ok()?;
        put32(sec_buf, d_off + 8, 0).ok()?;
        put32(sec_buf, d_off + 12, dll_rva).ok()?;
        put32(sec_buf, d_off + 16, *ft_rva).ok()?;

        let ft_off = ft_rva.checked_sub(idata_rva)? as usize;
        for (fi, fn_name) in funcs.iter().enumerate() {
            let hn_rva = cur_str_rva;
            let o_hn = (hn_rva - idata_rva) as usize;
            let fb = fn_name.as_bytes();
            sec_buf[o_hn] = 0;
            sec_buf[o_hn + 1] = 0;
            sec_buf[o_hn + 2..o_hn + 2 + fb.len()].copy_from_slice(fb);
            sec_buf[o_hn + 2 + fb.len()] = 0;
            cur_str_rva += fb.len() as u32 + 3;
            if cur_str_rva & 1 != 0 {
                cur_str_rva += 1;
            }
            put32(sec_buf, ft_off + fi * 4, hn_rva).ok()?;
        }
        put32(sec_buf, ft_off + funcs.len() * 4, 0).ok()?;
    }
    let term_off = (desc_rva - idata_rva) as usize + imports.len() * 20;
    sec_buf[term_off..term_off + 20].fill(0);

    Some((desc_rva, imp_size))
}

fn align_up(value: usize, align: usize) -> usize {
    if align <= 1 {
        value
    } else {
        let rem = value % align;
        if rem == 0 {
            value
        } else {
            value + (align - rem)
        }
    }
}

/// Bounds-checked LZMA1 decoder matching RLPack's embedded parameters (`lc=8, lp=0, pb=2`).
pub fn lzma_decode_rlpack(src: &[u8], max_out: usize) -> Result<Vec<u8>> {
    if src.len() < 5 {
        return Err(Error::invalid("truncated RLPack LZMA1 stream"));
    }
    let mut probs = vec![1024u32; LZMA_NUM_PROBS];
    let mut idx = 0usize;
    let mut code = 0u32;
    for _ in 0..5 {
        code = (code << 8) | u32::from(src[idx]);
        idx += 1;
    }
    let mut range = 0xffff_ffffu32;

    #[inline(always)]
    fn norm(src: &[u8], idx: &mut usize, range: &mut u32, code: &mut u32) -> Result<()> {
        if *range < 0x0100_0000 {
            let b = *src
                .get(*idx)
                .ok_or_else(|| Error::invalid("truncated RLPack LZMA1 stream"))?;
            *idx += 1;
            *range <<= 8;
            *code = (*code << 8) | u32::from(b);
        }
        Ok(())
    }

    #[inline(always)]
    fn decode_bit(
        src: &[u8],
        idx: &mut usize,
        range: &mut u32,
        code: &mut u32,
        probs: &mut [u32],
        pi: usize,
    ) -> Result<u32> {
        norm(src, idx, range, code)?;
        let prob = probs[pi];
        let bound = (*range >> 11).wrapping_mul(prob);
        if *code < bound {
            *range = bound;
            probs[pi] = prob + ((2048 - prob) >> 5);
            Ok(0)
        } else {
            *range -= bound;
            *code -= bound;
            probs[pi] = prob - (prob >> 5);
            Ok(1)
        }
    }

    fn bit_tree(
        src: &[u8],
        idx: &mut usize,
        range: &mut u32,
        code: &mut u32,
        probs: &mut [u32],
        base: usize,
        num_bits: usize,
    ) -> Result<usize> {
        let mut m = 1usize;
        for _ in 0..num_bits {
            m = (m << 1) | decode_bit(src, idx, range, code, probs, base + m)? as usize;
        }
        Ok(m - (1 << num_bits))
    }

    fn bit_tree_rev(
        src: &[u8],
        idx: &mut usize,
        range: &mut u32,
        code: &mut u32,
        probs: &mut [u32],
        base: usize,
        num_bits: usize,
    ) -> Result<usize> {
        let mut m = 1usize;
        let mut sym = 0usize;
        for i in 0..num_bits {
            let b = decode_bit(src, idx, range, code, probs, base + m)? as usize;
            m = (m << 1) | b;
            sym |= b << i;
        }
        Ok(sym)
    }

    fn decode_len(
        src: &[u8],
        idx: &mut usize,
        range: &mut u32,
        code: &mut u32,
        probs: &mut [u32],
        base: usize,
        pos_state: usize,
    ) -> Result<usize> {
        if decode_bit(src, idx, range, code, probs, base)? == 0 {
            bit_tree(src, idx, range, code, probs, base + 2 + (pos_state << 3), 3)
        } else if decode_bit(src, idx, range, code, probs, base + 1)? == 0 {
            Ok(8 + bit_tree(
                src,
                idx,
                range,
                code,
                probs,
                base + 130 + (pos_state << 3),
                3,
            )?)
        } else {
            Ok(16 + bit_tree(src, idx, range, code, probs, base + 258, 8)?)
        }
    }

    let mut out = Vec::new();
    let mut state = 0usize;
    let (mut rep0, mut rep1, mut rep2, mut rep3) = (1usize, 1usize, 1usize, 1usize);
    let mut prev = 0u8;

    loop {
        let ps = out.len() & LZMA_POS_MASK;
        if decode_bit(
            src,
            &mut idx,
            &mut range,
            &mut code,
            &mut probs,
            (state << 4) + ps,
        )? == 0
        {
            if out.len() >= max_out {
                return Err(Error::limit("RLPack LZMA1 output exceeds size limit"));
            }
            let prob_base = 1846 + (prev as usize) * 768;
            let mut sym = 1usize;
            if state >= 7 {
                let mut match_byte = out
                    .len()
                    .checked_sub(rep0)
                    .and_then(|pos| out.get(pos))
                    .copied()
                    .unwrap_or(0);
                while sym < 0x100 {
                    let match_bit = ((match_byte >> 7) & 1) as usize;
                    match_byte <<= 1;
                    let b = decode_bit(
                        src,
                        &mut idx,
                        &mut range,
                        &mut code,
                        &mut probs,
                        prob_base + ((1 + match_bit) << 8) + sym,
                    )? as usize;
                    sym = (sym << 1) | b;
                    if match_bit != b {
                        break;
                    }
                }
            }
            while sym < 0x100 {
                sym = (sym << 1)
                    | decode_bit(
                        src,
                        &mut idx,
                        &mut range,
                        &mut code,
                        &mut probs,
                        prob_base + sym,
                    )? as usize;
            }
            prev = sym as u8;
            out.push(prev);
            state = if state < 4 {
                0
            } else if state < 10 {
                state - 3
            } else {
                state - 6
            };
        } else {
            let length;
            if decode_bit(
                src,
                &mut idx,
                &mut range,
                &mut code,
                &mut probs,
                192 + state,
            )? == 1
            {
                if decode_bit(
                    src,
                    &mut idx,
                    &mut range,
                    &mut code,
                    &mut probs,
                    204 + state,
                )? == 0
                {
                    if decode_bit(
                        src,
                        &mut idx,
                        &mut range,
                        &mut code,
                        &mut probs,
                        240 + (state << 4) + ps,
                    )? == 0
                    {
                        state = if state < 7 { 9 } else { 11 };
                        let pos = out
                            .len()
                            .checked_sub(rep0)
                            .ok_or_else(|| Error::invalid("invalid RLPack LZMA1 short rep"))?;
                        if out.len() >= max_out {
                            return Err(Error::limit("RLPack LZMA1 output exceeds size limit"));
                        }
                        prev = out[pos];
                        out.push(prev);
                        continue;
                    }
                } else {
                    let dist = if decode_bit(
                        src,
                        &mut idx,
                        &mut range,
                        &mut code,
                        &mut probs,
                        216 + state,
                    )? == 0
                    {
                        rep1
                    } else {
                        let d = if decode_bit(
                            src,
                            &mut idx,
                            &mut range,
                            &mut code,
                            &mut probs,
                            228 + state,
                        )? == 0
                        {
                            rep2
                        } else {
                            let d = rep3;
                            rep3 = rep2;
                            d
                        };
                        rep2 = rep1;
                        d
                    };
                    rep1 = rep0;
                    rep0 = dist;
                }
                length =
                    decode_len(src, &mut idx, &mut range, &mut code, &mut probs, 1332, ps)? + 2;
                state = if state < 7 { 8 } else { 11 };
            } else {
                rep3 = rep2;
                rep2 = rep1;
                rep1 = rep0;
                length = decode_len(src, &mut idx, &mut range, &mut code, &mut probs, 818, ps)? + 2;
                state = if state < 7 { 7 } else { 10 };
                let len_to_pos = (length - 2).min(3);
                let pos_slot = bit_tree(
                    src,
                    &mut idx,
                    &mut range,
                    &mut code,
                    &mut probs,
                    432 + (len_to_pos << 6),
                    6,
                )?;
                let dist: u32 = if pos_slot >= 4 {
                    let num_direct = (pos_slot >> 1) - 1;
                    let mut d = ((2u32 | (pos_slot as u32 & 1)) << num_direct) as u32;
                    if pos_slot < 14 {
                        d = d.wrapping_add(bit_tree_rev(
                            src,
                            &mut idx,
                            &mut range,
                            &mut code,
                            &mut probs,
                            688 + d as usize - pos_slot - 1,
                            num_direct,
                        )? as u32);
                    } else {
                        let rem = num_direct - 4;
                        let mut t = 0u32;
                        for _ in 0..rem {
                            norm(src, &mut idx, &mut range, &mut code)?;
                            range >>= 1;
                            t <<= 1;
                            if code >= range {
                                code -= range;
                                t |= 1;
                            }
                        }
                        d = d.wrapping_add(t << 4);
                        d = d.wrapping_add(bit_tree_rev(
                            src, &mut idx, &mut range, &mut code, &mut probs, 802, 4,
                        )? as u32);
                    }
                    d
                } else {
                    pos_slot as u32
                };
                if dist == u32::MAX {
                    return Ok(out);
                }
                rep0 = (dist as usize)
                    .checked_add(1)
                    .ok_or_else(|| Error::invalid("invalid RLPack LZMA1 distance"))?;
            }

            if rep0 == 0 || rep0 > out.len() {
                return Err(Error::invalid("invalid RLPack LZMA1 back-reference"));
            }
            if out.len().saturating_add(length) > max_out {
                return Err(Error::limit("RLPack LZMA1 output exceeds size limit"));
            }
            for _ in 0..length {
                let b = out[out.len() - rep0];
                out.push(b);
            }
            prev = *out.last().unwrap();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lzma_rlpack_rejects_truncated_stream() {
        assert!(lzma_decode_rlpack(&[], 64).is_err());
        assert!(lzma_decode_rlpack(&[0, 1, 2, 3], 64).is_err());
    }

    #[test]
    fn fake_upx_helper_rejects_non_decoy_stub() {
        assert!(follow_fake_upx_stub(&[0x60; 0x30], 0x1000).is_none());
        assert!(follow_fake_upx_stub(&[], 0x1000).is_none());
    }
}
