//! MPRESS 1.x / 2.x detection and native LZMAT / LZMA1 unpacking.
//!
//! Supports all real MPRESS PE32 variants exercised by `testdata/retdec/`:
//! - LZMAT (`1.05`, `1.27`, `2.05`, `2.19`, `2.19-msvc-lzmat`)
//! - LZMA1 (`2.19-msvc-lzma`), reusing the existing `lzma-rust2` dependency.
use crate::{
    Error, Result,
    pe::{Pe, put32, u16le, u32le},
};
use std::io::Read;

/// Standard MPRESS PE32 entry prologue:
/// `pushad; call $+5; pop eax; add eax, <disp32>; mov esi, [eax]; add esi, eax; sub eax, eax; mov edi, esi; lodsw; shl eax, 12`
const MPRESS_PROLOGUE: &[u8] = &[0x60, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x58, 0x05];
const MPRESS_BODY: &[u8] = &[
    0x8b, 0x30, 0x03, 0xf0, 0x2b, 0xc0, 0x8b, 0xfe, 0x66, 0xad, 0xc1, 0xe0, 0x0c,
];
/// Stub marker for LZMA1 decoding (`mov ecx, eax; and cl, 0xf0; and al, 0x0f; shl ecx, 12; mov ch, al; lodsb`).
const MPRESS_LZMA_SIG: &[u8] = &[
    0x8b, 0xc8, 0x80, 0xe1, 0xf0, 0x24, 0x0f, 0xc1, 0xe1, 0x0c, 0x8a, 0xe8, 0xac,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    Lzmat,
    Lzma1,
}

#[derive(Debug, Clone)]
pub struct MpressLayout {
    pub codec: Codec,
    pub payload_rva: u32,
    pub oep_rva: Option<u32>,
}

/// Detect a real MPRESS 1.x/2.x PE32 executable from its entry stub and `.MPRESS1` section.
pub fn locate(data: &[u8], pe: &Pe) -> Option<MpressLayout> {
    if pe.is_64 {
        return None;
    }
    let ep_off = pe.offset(pe.entry).ok()?;
    let stub = data.get(ep_off..ep_off.checked_add(0x60)?)?;
    if !stub.starts_with(MPRESS_PROLOGUE) || !stub.get(12..)?.starts_with(MPRESS_BODY) {
        return None;
    }
    let disp = u32le(stub, 8).ok()? as i32;
    let ptr_rva = (i64::from(pe.entry) + 6 + i64::from(disp)) as u32;
    let ptr_off = pe.offset(ptr_rva).ok()?;
    let delta = u32le(data, ptr_off).ok()? as i32;
    let payload_rva = u32::try_from(i64::from(ptr_rva) + i64::from(delta)).ok()?;

    // Ensure payload_rva resolves to a file-backed section with the 6-byte `(pages: u16, packed: u32)` header.
    let hdr_off = pe.offset(payload_rva).ok()?;
    data.get(hdr_off..hdr_off.checked_add(6)?)?;

    let codec = if memchr::memmem::find(stub, MPRESS_LZMA_SIG).is_some() {
        Codec::Lzma1
    } else {
        Codec::Lzmat
    };

    // Try extracting the OEP jump right before the delta pointer (`e9 <rel32>` at `ptr_rva - 5`).
    let oep_rva = ptr_rva
        .checked_sub(5)
        .and_then(|jmp_rva| {
            let off = pe.offset(jmp_rva).ok()?;
            if data.get(off) != Some(&0xe9) {
                return None;
            }
            let rel = u32le(data, off + 1).ok()? as i32;
            u32::try_from(i64::from(jmp_rva) + 5 + i64::from(rel)).ok()
        })
        .filter(|&rva| rva >= payload_rva);

    Some(MpressLayout {
        codec,
        payload_rva,
        oep_rva,
    })
}

pub fn detect(data: &[u8], pe: &Pe) -> Option<&'static str> {
    match locate(data, pe)?.codec {
        Codec::Lzmat => Some("MPRESS LZMAT loader stub"),
        Codec::Lzma1 => Some("MPRESS LZMA1 loader stub"),
    }
}

/// Statically unpack an MPRESS 1.x / 2.x PE32 executable.
pub fn unpack(data: &[u8], max_size: usize) -> Result<Vec<u8>> {
    let pe = Pe::parse(data)?;
    let layout = locate(data, &pe).ok_or_else(|| {
        Error::unsupported("MPRESS: unsupported stub layout for native unpacking")
    })?;

    let hdr_off = pe.offset(layout.payload_rva)?;
    let pages = u16le(data, hdr_off)? as usize;
    let packed_size = u32le(data, hdr_off + 2)? as usize;
    let unpacked_size = pages
        .checked_shl(12)
        .filter(|&v| v > 0 && v <= max_size)
        .ok_or_else(|| Error::limit("MPRESS unpacked size exceeds limit"))?;
    let payload_sec = pe
        .section_at(layout.payload_rva)
        .ok_or_else(|| Error::invalid("MPRESS payload outside sections"))?;
    let compressed = data
        .get(hdr_off + 6..hdr_off + 6 + packed_size)
        .ok_or_else(|| Error::invalid("MPRESS compressed stream truncated"))?;

    let mut unpacked = match layout.codec {
        Codec::Lzmat => lzmat_decode(compressed, unpacked_size)?,
        Codec::Lzma1 => lzma_decode_mpress(compressed, unpacked_size)?,
    };
    if unpacked.len() != unpacked_size {
        unpacked.resize(unpacked_size, 0);
    }

    // Undo MPRESS's E8/E9 relative CALL/JMP filter across the unpacked section.
    unfilter_e8e9(&mut unpacked);

    // Rebuild the PE image: replace `.MPRESS1`'s raw bytes with the unpacked payload,
    // drop `.MPRESS2`, keep any trailing sections (e.g. `.rsrc`), and update EP if verified.
    let file_align = u32le(data, pe.optional + 36)?.max(0x200) as usize;
    let sect_align = u32le(data, pe.optional + 32)?.max(0x1000) as usize;
    let headers_size = align_up(pe.headers_size as usize, file_align);
    let pe_off = u32le(data, 0x3c)? as usize;
    let opt_size = u16::from_le_bytes([data[pe_off + 20], data[pe_off + 21]]) as usize;
    let sect_table = pe.optional + opt_size;

    let mut output = vec![0u8; headers_size];
    output[..pe.headers_size as usize].copy_from_slice(&data[..pe.headers_size as usize]);
    let old_table_end = sect_table + pe.sections.len() * 40;
    if old_table_end <= headers_size {
        output[sect_table..old_table_end].fill(0);
    }

    let mut kept = Vec::new();
    let mut next_raw = headers_size;
    let mut size_of_image = align_up(payload_sec.rva as usize, sect_align);

    for sec in &pe.sections {
        if sec.header == payload_sec.header {
            let raw_size = align_up(unpacked.len(), file_align);
            let end = next_raw
                .checked_add(raw_size)
                .filter(|&v| v <= max_size)
                .ok_or_else(|| Error::limit("MPRESS rebuilt image exceeds size limit"))?;
            output.resize(end, 0);
            output[next_raw..next_raw + unpacked.len()].copy_from_slice(&unpacked);
            let virt_end = align_up(sec.rva as usize + unpacked.len(), sect_align);
            if virt_end > size_of_image {
                size_of_image = virt_end;
            }
            kept.push((
                ".text".to_string(),
                unpacked.len() as u32,
                sec.rva,
                raw_size as u32,
                next_raw as u32,
                0xe000_0020,
            ));
            next_raw = end;
        } else if sec.name.eq_ignore_ascii_case(".MPRESS2") {
            continue;
        } else if sec.size > 0 {
            let src = data
                .get(sec.offset as usize..sec.offset as usize + sec.size as usize)
                .ok_or_else(|| Error::invalid("MPRESS trailing section truncated"))?;
            let raw_size = align_up(src.len(), file_align);
            let end = next_raw
                .checked_add(raw_size)
                .filter(|&v| v <= max_size)
                .ok_or_else(|| Error::limit("MPRESS rebuilt image exceeds size limit"))?;
            output.resize(end, 0);
            output[next_raw..next_raw + src.len()].copy_from_slice(src);
            let virt_end = align_up(
                sec.rva as usize + sec.virtual_size.max(src.len() as u32) as usize,
                sect_align,
            );
            if virt_end > size_of_image {
                size_of_image = virt_end;
            }
            kept.push((
                sec.name.clone(),
                sec.virtual_size,
                sec.rva,
                raw_size as u32,
                next_raw as u32,
                sec.flags,
            ));
            next_raw = end;
        }
    }

    let oep = layout
        .oep_rva
        .filter(|&rva| rva >= payload_sec.rva && rva < payload_sec.rva + unpacked.len() as u32)
        .unwrap_or(payload_sec.rva);

    for (i, (name, vsize, rva, rsize, roff, chars)) in kept.iter().enumerate() {
        let h = sect_table + i * 40;
        let nb = name.as_bytes();
        output[h..h + nb.len().min(8)].copy_from_slice(&nb[..nb.len().min(8)]);
        put32(&mut output, h + 8, *vsize)?;
        put32(&mut output, h + 12, *rva)?;
        put32(&mut output, h + 16, *rsize)?;
        put32(&mut output, h + 20, *roff)?;
        put32(&mut output, h + 36, *chars)?;
    }

    output[pe_off + 6..pe_off + 8].copy_from_slice(&(kept.len() as u16).to_le_bytes());
    put32(&mut output, pe.optional + 16, oep)?;
    put32(&mut output, pe.optional + 56, size_of_image as u32)?;
    put32(&mut output, pe.optional + 64, 0)?;
    if pe.directory_count > 1 {
        put32(&mut output, pe.directories + 8, 0)?;
        put32(&mut output, pe.directories + 12, 0)?;
    }

    Pe::parse(&output)?;
    Ok(output)
}

fn lzma_decode_mpress(src: &[u8], expected: usize) -> Result<Vec<u8>> {
    if src.len() < 2 {
        return Err(Error::invalid("truncated MPRESS LZMA1 header"));
    }
    let lc = u32::from(src[0] & 0x0f);
    let lp = u32::from(src[0] >> 4);
    let pb = u32::from(src[1]);
    if lc + lp > 4 || pb > 4 {
        return Err(Error::invalid("invalid MPRESS LZMA1 properties"));
    }
    let props = ((pb * 5 + lp) * 9 + lc) as u8;
    let mut reader =
        lzma_rust2::LzmaReader::new_with_props(&src[2..], expected as u64, props, 1 << 23, None)
            .map_err(|e| Error::invalid(format!("MPRESS LZMA1 init failed: {e}")))?;
    let mut out = Vec::with_capacity(expected.min(65536));
    (&mut reader)
        .take(expected as u64)
        .read_to_end(&mut out)
        .map_err(|e| Error::invalid(format!("MPRESS LZMA1 decode failed: {e}")))?;
    Ok(out)
}

fn unfilter_e8e9(buf: &mut [u8]) {
    let limit = buf.len().saturating_sub(5);
    let mut i = 0usize;
    while i < limit {
        let op = buf[i];
        i += 1;
        if (op & 0xfe) != 0xe8 {
            continue;
        }
        let val = u32::from_le_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]) as i32;
        if val >= 0 {
            if (val as usize) < limit {
                let adj = (val as usize).wrapping_sub(i.wrapping_sub(1)) as u32;
                buf[i..i + 4].copy_from_slice(&adj.to_le_bytes());
            }
        } else if (i as i64) + i64::from(val) >= 0 {
            let adj = val.wrapping_add(limit as i32) as u32;
            buf[i..i + 4].copy_from_slice(&adj.to_le_bytes());
        }
        i += 4;
    }
}

/// Bounds-checked LZMAT decoder matching MPRESS 1.05..2.19 (Vitaly Evseenko's LZMAT format).
pub fn lzmat_decode(src: &[u8], max_out: usize) -> Result<Vec<u8>> {
    if src.is_empty() || max_out == 0 {
        return Ok(Vec::new());
    }
    let get_u8 = |pos: usize| src.get(pos).copied().unwrap_or(0);
    let get_u16 = |pos: usize| u16::from_le_bytes([get_u8(pos), get_u8(pos + 1)]);
    let get_u32 = |pos: usize| {
        u32::from_le_bytes([
            get_u8(pos),
            get_u8(pos + 1),
            get_u8(pos + 2),
            get_u8(pos + 3),
        ])
    };

    let mut out = Vec::with_capacity(max_out.min(65536));
    let mut si = 0usize;
    out.push(src[si]);
    si += 1;
    let mut half = 0usize;

    while out.len() < max_out && si < src.len() {
        let tag = if half != 0 {
            (get_u8(si) >> 4) | (get_u8(si + 1) << 4)
        } else {
            get_u8(si)
        };
        si += 1;

        for bit_idx in 0..8 {
            if out.len() >= max_out || si >= src.len() {
                break;
            }
            if (tag & (0x80 >> bit_idx)) == 0 {
                let b = if half != 0 {
                    (get_u8(si) >> 4) | (get_u8(si + 1) << 4)
                } else {
                    get_u8(si)
                };
                si += 1;
                out.push(b);
            } else {
                let mut val = get_u32(si);
                if half != 0 {
                    val >>= 4;
                }
                val &= 0x000f_ffff;
                si += 1;

                let dist = if out.len() < 0x801 {
                    let d = (val >> 1) as usize;
                    if (val & 1) != 0 {
                        si += half;
                        half ^= 1;
                        (d & 0x7ff) + 0x81
                    } else {
                        (d & 0x7f) + 1
                    }
                } else {
                    let code = val & 3;
                    let d = (val >> 2) as usize;
                    match code {
                        0 => (d & 0x3f) + 1,
                        1 => {
                            si += half;
                            half ^= 1;
                            (d & 0x3ff) + 0x41
                        }
                        2 => {
                            si += 1;
                            (d & 0x3fff) + 0x441
                        }
                        _ => {
                            si += half + 1;
                            half ^= 1;
                            (d & 0x3ffff) + 0x4441
                        }
                    }
                };

                let mut lval = get_u16(si) as u32;
                if half != 0 {
                    lval >>= 4;
                }
                lval &= 0xfff;
                si += half;
                half ^= 1;

                let len_low = lval & 0x0f;
                let ln = if len_low != 0x0f {
                    (len_low + 3) as usize
                } else {
                    si += 1;
                    if lval != 0xfff {
                        let b = if half != 0 {
                            (get_u8(si - 1) >> 4) | (get_u8(si) << 4)
                        } else {
                            get_u8(si - 1)
                        };
                        b as usize + 0x12
                    } else {
                        let w = if half != 0 {
                            (get_u32(si) >> 4) & 0xffff
                        } else {
                            u32::from(get_u16(si))
                        };
                        si += 2;
                        let n = w as usize + 0x111;
                        if n == 0x10110 {
                            break;
                        }
                        n
                    }
                };

                if dist == 0 || dist > out.len() {
                    return Err(Error::invalid("invalid MPRESS LZMAT back-reference"));
                }
                for _ in 0..ln {
                    if out.len() >= max_out {
                        break;
                    }
                    let b = out[out.len() - dist];
                    out.push(b);
                }
            }
        }
    }
    Ok(out)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lzmat_handles_empty_and_rejects_bad_distance() {
        assert!(lzmat_decode(&[], 64).unwrap().is_empty());
        assert!(lzmat_decode(&[0x41, 0xff, 0xff, 0xff, 0xff], 64).is_err());
    }

    #[test]
    fn unfilter_handles_short_buffers() {
        let mut small = [0xe8u8, 0x01, 0x02];
        unfilter_e8e9(&mut small);
        assert_eq!(small, [0xe8, 0x01, 0x02]);
    }
}
