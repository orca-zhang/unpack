//! RLPack (Full Edition) detection and static LZMA1 unpacking.
//!
//! Supports both direct RLPack entry stubs and fake-UPX-wrapped RLPack stubs
//! (where `.UPX1` section names and a decoy UPX stub jump into the real RLPack
//! loader stub).
use crate::{
    Error, Result,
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

const LZMA_LC: usize = 8;
const LZMA_LP: usize = 0;
const LZMA_PB: usize = 2;
const LZMA_POS_MASK: usize = (1 << LZMA_PB) - 1;
const LZMA_NUM_PROBS: usize = 1846 + (768 << (LZMA_LC + LZMA_LP));
const MAX_SECTIONS: usize = 64;

#[derive(Debug, Clone)]
pub struct StubLayout {
    pub stub_rva: u32,
    pub data_disp: u32,
    pub table_disp: u32,
    pub fake_upx: bool,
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

    // Call right after RLPACK_PROLOGUE unpacks the inner RLPack stub/metadata via LZMA1.
    if stub.get(13) != Some(&0xe8) {
        return None;
    }
    let init_rel = u32le(stub, 14).ok()? as i32;
    let init_rva = (i64::from(stub_rva) + 18 + i64::from(init_rel)) as u32;
    let init_off = pe.offset(init_rva).ok()?;
    let init_code = data.get(init_off..init_off.checked_add(0x60)?)?;

    // Find `lea ebx, [ebp + lzma_disp]` (8d 9d <disp>) and `lea eax, [ebp + data_disp]` (8d 85 <disp>)
    let lzma_disp = find_lea_ebp(init_code, 0x9d)?;
    let data_disp = find_lea_ebp(init_code, 0x85)?;

    // Verify `ebp = stub_rva + 6` points to RLPack's lc=8, lp=0, pb=2 LZMA1 decoder.
    let ebp_rva = stub_rva.checked_add(6)?;
    let lzma_rva = ebp_rva.checked_add(lzma_disp)?;
    let lzma_off = pe.offset(lzma_rva).ok()?;
    let lzma_head = data.get(lzma_off..lzma_off.checked_add(0x40)?)?;
    memchr::memmem::find(lzma_head, RLPACK_LZMA_INIT)?;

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
    })
}

/// Returns detection evidence if the PE file is packed with RLPack.
pub fn detect(data: &[u8], pe: &Pe) -> Option<&'static str> {
    let layout = locate(data, pe)?;
    if layout.fake_upx {
        Some("RLPack stub behind decoy UPX entry")
    } else {
        Some("RLPack LZMA1 loader stub")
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
    let inner_stub = lzma_decode_rlpack(&data[data_off..], stub_cap)?;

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

    let oep = oep.ok_or_else(|| Error::invalid("RLPack section table missing OEP sentinel"))?;
    if sections.is_empty() {
        return Err(Error::invalid("RLPack section table is empty"));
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
        let buf = lzma_decode_rlpack(&data[src_off..], remaining)?;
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
    // Clear packed Import directory (RLPack compresses/redirects IAT inside the stub).
    if pe.directory_count > 1 {
        put32(&mut output, pe.directories + 8, 0)?;
        put32(&mut output, pe.directories + 12, 0)?;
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
