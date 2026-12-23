//! FSG 1.33 detection and native aPLib unpacking.
//!
//! Reuses the existing bounds-checked `crate::aplib::decompress_stream` decoder
//! to unpack concatenated FSG 1.33 section streams and restore the PE image and OEP.
use crate::{
    Error, Result, aplib,
    pe::{Pe, put32, u32le},
};

/// Signature immediately after `mov esi, <table_va>` in FSG 1.33 stubs:
/// `lodsd; xchg eax, ebx; lodsd; xchg eax, edi; lodsd; push esi; xchg eax, esi; mov dl, 0x80; movsb`
const FSG133_STUB_SIG: &[u8] = &[0xad, 0x93, 0xad, 0x97, 0xad, 0x56, 0x96, 0xb2, 0x80, 0xa4];

/// End-of-table jump to OEP in FSG 1.33: `dec byte ptr [esi]; je <rel32>`
const FSG133_OEP_JMP: &[u8] = &[0xfe, 0x0e, 0x0f, 0x84];

const MAX_CHUNKS: usize = 64;

#[derive(Debug, Clone)]
pub struct FsgLayout {
    pub table_rva: u32,
    pub oep_rva: u32,
}

/// Locate an FSG 1.33 aPLib loader stub at the PE entry point.
pub fn locate(data: &[u8], pe: &Pe) -> Option<FsgLayout> {
    if pe.is_64 {
        return None;
    }
    let ep_off = pe.offset(pe.entry).ok()?;
    let stub = data.get(ep_off..ep_off.checked_add(0xc0)?)?;

    // `mov esi, <table_va>` (be <u32>) followed by FSG133_STUB_SIG
    if stub.first() != Some(&0xbe) || !stub.get(5..)?.starts_with(FSG133_STUB_SIG) {
        return None;
    }
    let table_va = u32le(stub, 1).ok()?;
    let table_rva = u64::from(table_va)
        .checked_sub(pe.image_base)
        .and_then(|v| u32::try_from(v).ok())?;
    let table_off = pe.offset(table_rva).ok()?;
    // Table must have at least helper ptr, first dst VA, and src VA.
    data.get(table_off..table_off.checked_add(12)?)?;

    // Find `dec byte ptr [esi]; je <rel32>` in stub to extract exact OEP.
    let jz_pos = memchr::memmem::find(stub, FSG133_OEP_JMP)?;
    let rel32 = u32le(stub, jz_pos + 4).ok()? as i32;
    let oep_rva_i64 = i64::from(pe.entry) + (jz_pos as i64 + 2) + 6 + i64::from(rel32);
    let oep_rva = u32::try_from(oep_rva_i64).ok()?;

    Some(FsgLayout { table_rva, oep_rva })
}

/// Returns detection evidence if the PE file is packed with FSG 1.33.
pub fn detect(data: &[u8], pe: &Pe) -> Option<&'static str> {
    locate(data, pe).map(|_| "FSG 1.33 aPLib loader stub")
}

/// Statically unpack an FSG 1.33 PE32 executable using `crate::aplib::decompress_stream`.
pub fn unpack(data: &[u8], max_size: usize) -> Result<Vec<u8>> {
    let pe = Pe::parse(data)?;
    let layout = locate(data, &pe)
        .ok_or_else(|| Error::unsupported("FSG: unsupported stub layout for native unpacking"))?;

    let table_off = pe.offset(layout.table_rva)?;
    let first_dst_va = u32le(data, table_off + 4)?;
    let src_va = u32le(data, table_off + 8)?;

    let va_to_rva = |va: u32| -> Result<u32> {
        u64::from(va)
            .checked_sub(pe.image_base)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| Error::invalid("FSG address below ImageBase"))
    };

    let mut dst_rvas = vec![va_to_rva(first_dst_va)?];
    let mut cursor = table_off + 12;
    for _ in 0..MAX_CHUNKS {
        let entry = u32le(data, cursor)?;
        cursor += 4;
        if entry == 0 {
            break;
        }
        // FSG sets bit 0 on continuation entries that keep reading the same aPLib stream.
        dst_rvas.push(va_to_rva(entry & !1)?);
    }

    let src_rva = va_to_rva(src_va)?;
    let mut src_pos = pe.offset(src_rva)?;
    let mut decoded: Vec<(u32, Vec<u8>)> = Vec::with_capacity(dst_rvas.len());
    let mut total_bytes = 0usize;

    for dst_rva in dst_rvas {
        let remaining = max_size.saturating_sub(total_bytes);
        if remaining == 0 {
            return Err(Error::limit("FSG unpacked output exceeds size limit"));
        }
        let slice = data
            .get(src_pos..)
            .ok_or_else(|| Error::invalid("FSG compressed stream truncated"))?;
        let (chunk, consumed) = aplib::decompress_stream(slice, remaining)?;
        src_pos = src_pos
            .checked_add(consumed)
            .ok_or_else(|| Error::invalid("FSG stream offset overflow"))?;
        total_bytes = total_bytes
            .checked_add(chunk.len())
            .filter(|&v| v <= max_size)
            .ok_or_else(|| Error::limit("FSG unpacked output exceeds size limit"))?;
        decoded.push((dst_rva, chunk));
    }

    let file_align = u32le(data, pe.optional + 36)?.max(0x200) as usize;
    let sect_align = u32le(data, pe.optional + 32)?.max(0x1000) as usize;
    let pe_off = u32le(data, 0x3c)? as usize;
    let opt_size = u16::from_le_bytes([data[pe_off + 20], data[pe_off + 21]]) as usize;
    let sect_table = pe.optional + opt_size;
    let sect_count = decoded.len();
    let min_headers = sect_table
        .checked_add(sect_count * 40)
        .ok_or_else(|| Error::invalid("FSG header size overflow"))?;
    let headers_size = align_up(pe.headers_size.max(min_headers as u32) as usize, file_align);

    let mut output = vec![0u8; headers_size];
    output[..pe.headers_size as usize].copy_from_slice(&data[..pe.headers_size as usize]);

    let min_rva = decoded.iter().map(|(r, _)| *r).min().unwrap_or(0x1000);
    let mut size_of_image = align_up(min_rva as usize, sect_align);
    let mut next_raw = headers_size;

    // Clear old section headers.
    let old_table_end = sect_table + pe.sections.len().max(sect_count) * 40;
    if old_table_end <= headers_size {
        output[sect_table..old_table_end].fill(0);
    }

    for (i, (dst_rva, buf)) in decoded.iter().enumerate() {
        let raw_off = next_raw;
        let raw_size = align_up(buf.len(), file_align);
        let end = raw_off
            .checked_add(raw_size)
            .filter(|&v| v <= max_size)
            .ok_or_else(|| Error::limit("FSG rebuilt image exceeds size limit"))?;
        output.resize(end, 0);
        output[raw_off..raw_off + buf.len()].copy_from_slice(buf);
        next_raw = end;

        let virt_end = align_up(*dst_rva as usize + buf.len(), sect_align);
        if virt_end > size_of_image {
            size_of_image = virt_end;
        }
        let is_code = layout.oep_rva >= *dst_rva && layout.oep_rva < *dst_rva + buf.len() as u32;
        let name = if is_code {
            ".text".to_string()
        } else {
            format!(".fsg{i}")
        };
        let chars = if is_code { 0x6000_0020 } else { 0xc000_0040 };
        let h = sect_table + i * 40;
        let nb = name.as_bytes();
        output[h..h + nb.len().min(8)].copy_from_slice(&nb[..nb.len().min(8)]);
        put32(&mut output, h + 8, buf.len() as u32)?;
        put32(&mut output, h + 12, *dst_rva)?;
        put32(&mut output, h + 16, raw_size as u32)?;
        put32(&mut output, h + 20, raw_off as u32)?;
        put32(&mut output, h + 36, chars)?;
    }

    output[pe_off + 6..pe_off + 8].copy_from_slice(&(sect_count as u16).to_le_bytes());
    // Clear FSG's `FSG!` marker stored in COFF TimeDateStamp.
    if output.get(pe_off + 8..pe_off + 12) == Some(b"FSG!") {
        put32(&mut output, pe_off + 8, 0)?;
    }
    put32(&mut output, pe.optional + 16, layout.oep_rva)?;
    put32(&mut output, pe.optional + 56, size_of_image as u32)?;
    put32(&mut output, pe.optional + 60, headers_size as u32)?;
    put32(&mut output, pe.optional + 64, 0)?;
    if pe.directory_count > 1 {
        put32(&mut output, pe.directories + 8, 0)?;
        put32(&mut output, pe.directories + 12, 0)?;
    }

    let rebuilt = Pe::parse(&output)?;
    if rebuilt.offset(layout.oep_rva).is_err()
        || rebuilt
            .section_at(layout.oep_rva)
            .is_none_or(|s| s.flags & 0x2000_0020 == 0)
    {
        return Err(Error::invalid(
            "FSG rebuilt OEP is not inside a code section",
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fsg_rejects_non_pe_input() {
        assert!(unpack(b"not a pe", 1024).is_err());
    }
}
