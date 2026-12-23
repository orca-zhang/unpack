//! ASPack layouts and native ASPack 2.1 Huffman+LZ77 unpacking.
use crate::{
    Error, Result,
    pe::{Pe, put32, u32le},
};

#[derive(Debug)]
pub struct Layout {
    pub id: u32,
    pub name: &'static str,
    pub signature: usize,
    pub oep: usize,
    pub blocks: Option<usize>,
}

pub const LAYOUTS: &[Layout] = &[
    // In 2.1 the RET at 0x502 overlaps the old guessed 0x500 table. It is not a block count.
    Layout {
        id: 1,
        name: "2.1 layout",
        signature: 0x4fd,
        oep: 0x4f4,
        blocks: None,
    },
    Layout {
        id: 2,
        name: "2.12 layout",
        signature: 0x3b9,
        oep: 0x748,
        blocks: Some(0x57c),
    },
    Layout {
        id: 3,
        name: "OTHER (0x41f) layout",
        signature: 0x41f,
        oep: 0x7a4,
        blocks: Some(0x5d8),
    },
    Layout {
        id: 4,
        name: "2.42 layout",
        signature: 0x42b,
        oep: 0x7b0,
        blocks: Some(0x5e4),
    },
];

pub fn identify(code: &[u8]) -> Result<Option<&'static Layout>> {
    let mut candidates = LAYOUTS.iter().filter(|layout| {
        code.get(layout.signature..layout.signature + 6) == Some(b"\x68\0\0\0\0\xc3")
    });
    let found = candidates.next();
    if candidates.next().is_some() {
        return Err(Error::invalid("ambiguous ASPack version markers"));
    }
    Ok(found)
}

pub fn layout(id: u32) -> Result<&'static Layout> {
    LAYOUTS
        .iter()
        .find(|layout| layout.id == id)
        .ok_or_else(|| Error::unsupported("unknown ASPack recovery layout"))
}

const LEN_BASE: [usize; 28] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128,
    160, 192, 224,
];
const LEN_EXTRA: [u32; 28] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5,
];
const DIST_EXTRA: [u32; 58] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14, 15, 15, 16, 16, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 18, 18, 18,
    18, 18, 18, 18, 18,
];
const NUM_MAIN_SYMS: usize = 0x2d1; // 721: 0..256 literals, 256..720 match codes, 720 end-of-block
const NUM_LEN_SYMS: usize = 0x1c; // 28
const NUM_ALIGN_SYMS: usize = 0x08; // 8
const NUM_TOTAL_SYMS: usize = NUM_MAIN_SYMS + NUM_LEN_SYMS + NUM_ALIGN_SYMS; // 0x2f5 (757)
const MAX_HUFF_BITS: usize = 15;
const EXTRA_BITS_SIG: &[u8] = &[0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4];

#[derive(Debug, Clone)]
pub struct NativeLayout {
    pub oep_rva: u32,
    pub filter_marker: u8,
    pub blocks: Vec<(u32, u32)>, // (rva, unpacked_size)
}

/// Detect a real ASPack 2.1 or 2.12 executable with a verifiable Huffman+LZ77 stub,
/// E8/E9 filter marker, OEP RVA, and section block table.
pub fn locate_native(data: &[u8], pe: &Pe) -> Option<NativeLayout> {
    if pe.is_64 {
        return None;
    }
    if !pe.sections.iter().any(|s| s.name == ".aspack") {
        return None;
    }
    let ep_off = pe.offset(pe.entry).ok()?;
    let stub = data.get(ep_off..ep_off.checked_add(0x800)?)?;

    if memchr::memmem::find(stub, EXTRA_BITS_SIG).is_none() {
        return None;
    }

    // Extract the E8/E9 CALL/JMP filter marker byte from `cmp al, 0xe8 ... cmp byte ptr [esi], <marker>`.
    let e8_pos = memchr::memmem::find(stub, &[0x3c, 0xe8])?;
    let search = stub.get(e8_pos..e8_pos.checked_add(0x24)?)?;
    let marker_pos = memchr::memmem::find(search, &[0x80, 0x3e])?;
    let filter_marker = *search.get(marker_pos + 2)?;

    let (oep_rva, mut cursor) = if stub.get(0x4fd..0x503) == Some(b"\x68\0\0\0\0\xc3") {
        // ASPack 2.1: OEP RVA at `stub + 0xd1`, `(rva, unpacked_size)` table at `stub + 0xdd`.
        (u32le(stub, 0xd1).ok()?, 0xddusize)
    } else if stub.get(0x3b9..0x3bf) == Some(b"\x68\0\0\0\0\xc3") {
        // ASPack 2.12: `mov eax, <oep_rva>; push eax; add eax, [ebp + disp]` right before `stub + 0x3b9`,
        // and `(rva, unpacked_size)` table at `stub + 0x57b`.
        let window = stub.get(0x379..0x3b9)?;
        let pat_pos = memchr::memmem::find(window, &[0x50, 0x03, 0x85])?;
        if pat_pos < 5 || window[pat_pos - 5] != 0xb8 {
            return None;
        }
        (u32le(window, pat_pos - 4).ok()?, 0x57busize)
    } else {
        return None;
    };

    if oep_rva == 0 || pe.section_at(oep_rva).is_none() {
        return None;
    }
    let mut blocks = Vec::new();
    for _ in 0..32 {
        let rva = u32le(stub, cursor).ok()?;
        let size = u32le(stub, cursor + 4).ok()?;
        cursor += 8;
        if rva == 0 && size == 0 {
            break;
        }
        if size == 0 || pe.section_at(rva).is_none() {
            return None;
        }
        blocks.push((rva, size));
    }
    if blocks.is_empty() {
        return None;
    }
    Some(NativeLayout {
        oep_rva,
        filter_marker,
        blocks,
    })
}

pub fn detect_native(data: &[u8], pe: &Pe) -> Option<&'static str> {
    locate_native(data, pe).map(|_| "ASPack 2.1/2.12 Huffman+LZ77 loader stub")
}

/// Statically unpack an ASPack 2.1 PE32 executable, restoring packed sections,
/// applying the E8/E9 CALL/JMP unfilter, and setting the OEP.
pub fn unpack_native(data: &[u8], max_size: usize) -> Result<Vec<u8>> {
    let pe = Pe::parse(data)?;
    let native = locate_native(data, &pe)
        .ok_or_else(|| Error::unsupported("ASPack: unsupported stub layout for native unpacking"))?;

    let mut output = data.to_vec();
    let mut total_unpacked = 0usize;
    // Map each target `(rva, size)` block onto the file, expanding the section raw size as needed.
    // To keep RVAs and section headers clean, collect all section replacements first.
    let mut decoded_blocks: Vec<(u32, Vec<u8>)> = Vec::with_capacity(native.blocks.len());
    for (rva, expected_size) in native.blocks {
        let expected = expected_size as usize;
        if expected == 0 || expected > max_size {
            return Err(Error::limit("ASPack block size exceeds limit"));
        }
        total_unpacked = total_unpacked
            .checked_add(expected)
            .filter(|&v| v <= max_size)
            .ok_or_else(|| Error::limit("ASPack total output exceeds size limit"))?;
        let src_off = pe.offset(rva)?;
        let section = pe
            .section_at(rva)
            .ok_or_else(|| Error::invalid("ASPack block outside sections"))?;
        let sec_end = (section.offset as usize)
            .checked_add(section.size as usize)
            .ok_or_else(|| Error::invalid("ASPack section end overflow"))?;
        let src = data
            .get(src_off..sec_end)
            .ok_or_else(|| Error::invalid("ASPack compressed block truncated"))?;
        let mut buf = decompress_huff_lz(src, expected)?;
        // ASPack applies the E8/E9 filter to the code section containing OEP.
        if native.oep_rva >= rva && native.oep_rva < rva + expected_size {
            unfilter_e8e9(&mut buf, native.filter_marker);
        }
        decoded_blocks.push((rva, buf));
    }

    // Rebuild the PE image preserving original section headers (dropping `.aspack` / `.data` tail)
    // and expanding raw sizes so every decoded block is cleanly file-backed at its original RVA.
    let file_align = u32le(data, pe.optional + 36)?.max(0x200) as usize;
    let headers_size = align_up(pe.headers_size as usize, file_align);
    let pe_off = u32le(data, 0x3c)? as usize;
    let opt_size = u16::from_le_bytes([data[pe_off + 20], data[pe_off + 21]]) as usize;
    let sect_table = pe.optional + opt_size;

    let keep_sections: Vec<_> = pe
        .sections
        .iter()
        .filter(|s| {
            s.name != ".aspack"
                && !(s.name == ".adata" && s.size == 0)
                && !(s.name == ".data" && s.size == 0)
        })
        .cloned()
        .collect();
    if keep_sections.is_empty() {
        return Err(Error::invalid("ASPack: no target sections left after unpacking"));
    }

    output.clear();
    output.resize(headers_size, 0);
    output[..pe.headers_size as usize].copy_from_slice(&data[..pe.headers_size as usize]);
    let old_table_end = sect_table + pe.sections.len() * 40;
    if old_table_end <= headers_size {
        output[sect_table..old_table_end].fill(0);
    }

    let mut next_raw = headers_size;
    for (i, sec) in keep_sections.iter().enumerate() {
        let base_raw_len = if sec.size > 0 {
            sec.size as usize
        } else {
            0
        };
        // Start with existing raw bytes (for partially packed sections like `.rsrc`).
        let mut sec_bytes = if base_raw_len > 0 {
            data.get(sec.offset as usize..sec.offset as usize + base_raw_len)
                .map(|b| b.to_vec())
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        // Overlay every decoded block belonging to this section.
        for (block_rva, block_data) in &decoded_blocks {
            if *block_rva >= sec.rva
                && *block_rva - sec.rva < sec.virtual_size.max(sec.size)
            {
                let rel = (*block_rva - sec.rva) as usize;
                let end = rel
                    .checked_add(block_data.len())
                    .filter(|&v| v <= max_size)
                    .ok_or_else(|| Error::limit("ASPack section exceeds size limit"))?;
                if sec_bytes.len() < end {
                    sec_bytes.resize(end, 0);
                }
                sec_bytes[rel..end].copy_from_slice(block_data);
            }
        }
        let raw_size = if sec_bytes.is_empty() {
            0
        } else {
            align_up(sec_bytes.len(), file_align)
        };
        let raw_off = next_raw;
        if raw_size > 0 {
            let end = raw_off
                .checked_add(raw_size)
                .filter(|&v| v <= max_size)
                .ok_or_else(|| Error::limit("ASPack rebuilt PE exceeds size limit"))?;
            output.resize(end, 0);
            output[raw_off..raw_off + sec_bytes.len()].copy_from_slice(&sec_bytes);
            next_raw = end;
        }
        let is_code = native.oep_rva >= sec.rva
            && native.oep_rva < sec.rva + sec.virtual_size.max(raw_size as u32);
        let flags = if is_code {
            sec.flags | 0x6000_0020
        } else {
            sec.flags | 0x4000_0000
        };
        let h = sect_table + i * 40;
        let nb = sec.name.as_bytes();
        output[h..h + nb.len().min(8)].copy_from_slice(&nb[..nb.len().min(8)]);
        put32(&mut output, h + 8, sec.virtual_size.max(raw_size as u32))?;
        put32(&mut output, h + 12, sec.rva)?;
        put32(&mut output, h + 16, raw_size as u32)?;
        put32(&mut output, h + 20, raw_off as u32)?;
        put32(&mut output, h + 36, flags)?;
    }

    output[pe_off + 6..pe_off + 8].copy_from_slice(&(keep_sections.len() as u16).to_le_bytes());
    put32(&mut output, pe.optional + 16, native.oep_rva)?;
    put32(&mut output, pe.optional + 64, 0)?;

    let rebuilt = Pe::parse(&output)?;
    if rebuilt.offset(native.oep_rva).is_err()
        || !rebuilt
            .section_at(native.oep_rva)
            .is_some_and(|s| s.flags & 0x2000_0020 != 0)
    {
        return Err(Error::invalid("ASPack rebuilt OEP is not inside a code section"));
    }
    Ok(output)
}

fn unfilter_e8e9(buf: &mut [u8], marker: u8) {
    let mut i = 0usize;
    while i + 5 <= buf.len() {
        let b = buf[i];
        if (b == 0xe8 || b == 0xe9) && buf[i + 1] == marker {
            let raw = u32::from_le_bytes([buf[i + 1], buf[i + 2], buf[i + 3], buf[i + 4]]);
            let val = (raw >> 8).wrapping_sub(i as u32);
            buf[i + 1..i + 5].copy_from_slice(&val.to_le_bytes());
            i += 5;
        } else {
            i += 1;
        }
    }
}

fn align_up(value: usize, align: usize) -> usize {
    if align <= 1 {
        value
    } else {
        let rem = value % align;
        if rem == 0 { value } else { value + (align - rem) }
    }
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u32,
    avail: u32, // unused high bits (0..=32)
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            buf: 0,
            avail: 32,
        }
    }

    #[inline(always)]
    fn refill(&mut self) {
        while self.avail >= 8 {
            let b = self.data.get(self.pos).copied().unwrap_or(0);
            self.pos += 1;
            self.buf = (self.buf << 8) | u32::from(b);
            self.avail -= 8;
        }
    }

    #[inline(always)]
    fn read_bits(&mut self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        self.refill();
        let shift = 32 - self.avail - n;
        let mask = if n == 32 { u32::MAX } else { (1u32 << n) - 1 };
        let val = (self.buf >> shift) & mask;
        self.avail += n;
        val
    }
}

struct HuffTable {
    max_len: usize,
    /// Per-bit-length canonical codes: `(start_code, count, first_symbol_index)`
    counts: [u32; MAX_HUFF_BITS + 1],
    first_code: [u32; MAX_HUFF_BITS + 1],
    first_sym: [usize; MAX_HUFF_BITS + 1],
    symbols: Vec<u16>,
}

impl HuffTable {
    fn build(lens: &[u8]) -> Result<Self> {
        let mut counts = [0u32; MAX_HUFF_BITS + 1];
        let mut max_len = 0usize;
        for &l in lens {
            let li = l as usize;
            if li > MAX_HUFF_BITS {
                return Err(Error::invalid("ASPack Huffman code length overflow"));
            }
            if li > 0 {
                counts[li] += 1;
                if li > max_len {
                    max_len = li;
                }
            }
        }
        let mut first_code = [0u32; MAX_HUFF_BITS + 1];
        let mut first_sym = [0usize; MAX_HUFF_BITS + 1];
        let mut code = 0u32;
        let mut total = 0usize;
        for bits in 1..=MAX_HUFF_BITS {
            code = (code + counts[bits - 1]) << 1;
            first_code[bits] = code;
            first_sym[bits] = total;
            total += counts[bits] as usize;
        }
        let mut offsets = first_sym;
        let mut symbols = vec![0u16; total];
        for (sym, &l) in lens.iter().enumerate() {
            let li = l as usize;
            if li > 0 {
                symbols[offsets[li]] = sym as u16;
                offsets[li] += 1;
            }
        }
        Ok(Self {
            max_len,
            counts,
            first_code,
            first_sym,
            symbols,
        })
    }

    #[inline(always)]
    fn decode(&self, bits: &mut BitReader<'_>) -> Result<usize> {
        bits.refill();
        for len in 1..=self.max_len {
            let count = self.counts[len];
            if count == 0 {
                continue;
            }
            let shift = 32 - bits.avail - len as u32;
            let c = (bits.buf >> shift) & ((1u32 << len) - 1);
            let fc = self.first_code[len];
            if c >= fc && c - fc < count {
                bits.avail += len as u32;
                let idx = self.first_sym[len] + (c - fc) as usize;
                return Ok(self.symbols[idx] as usize);
            }
        }
        Err(Error::invalid("invalid ASPack Huffman code"))
    }
}

/// Bounds-checked ASPack 2.1 / 2.12 canonical Huffman + LZ77 decompressor.
pub fn decompress_huff_lz(src: &[u8], expected: usize) -> Result<Vec<u8>> {
    let mut dist_base = [0usize; 58];
    let mut cur = 0usize;
    for (i, &e) in DIST_EXTRA.iter().enumerate() {
        dist_base[i] = cur;
        cur += 1usize << e;
    }

    let mut bits = BitReader::new(src);
    let mut prev_lens = [0u8; NUM_TOTAL_SYMS];
    let mut rep = [0usize; 3];
    let mut out = Vec::with_capacity(expected.min(65536));

    let read_tables = |bits: &mut BitReader<'_>, prev: &mut [u8; NUM_TOTAL_SYMS]| -> Result<(HuffTable, HuffTable, HuffTable, bool)> {
        if bits.read_bits(1) == 0 {
            prev.fill(0);
        }
        let mut pre_lens = [0u8; 19];
        for p in &mut pre_lens {
            *p = bits.read_bits(4) as u8;
        }
        let pre = HuffTable::build(&pre_lens)?;
        let mut lens = [0u8; NUM_TOTAL_SYMS];
        let mut i = 0usize;
        while i < NUM_TOTAL_SYMS {
            let s = pre.decode(bits)?;
            if s < 16 {
                lens[i] = (prev[i].wrapping_add(s as u8)) & 0x0f;
                i += 1;
            } else if s == 16 {
                let cnt = bits.read_bits(2) as usize + 3;
                if i == 0 || i + cnt > NUM_TOTAL_SYMS {
                    return Err(Error::invalid("invalid ASPack Huffman RLE repeat"));
                }
                let v = lens[i - 1];
                for _ in 0..cnt {
                    lens[i] = v;
                    i += 1;
                }
            } else {
                let cnt = if s == 17 {
                    bits.read_bits(3) as usize + 3
                } else {
                    bits.read_bits(7) as usize + 11
                };
                if i + cnt > NUM_TOTAL_SYMS {
                    return Err(Error::invalid("invalid ASPack Huffman zero RLE"));
                }
                for _ in 0..cnt {
                    lens[i] = 0;
                    i += 1;
                }
            }
        }
        *prev = lens;
        let t1 = HuffTable::build(&lens[..NUM_MAIN_SYMS])?;
        let t2 = HuffTable::build(&lens[NUM_MAIN_SYMS..NUM_MAIN_SYMS + NUM_LEN_SYMS])?;
        let align_slice = &lens[NUM_MAIN_SYMS + NUM_LEN_SYMS..];
        let t3 = HuffTable::build(align_slice)?;
        let use_t3 = !align_slice.iter().all(|&l| l == 3);
        Ok((t1, t2, t3, use_t3))
    };

    let (mut t1, mut t2, mut t3, mut use_t3) = read_tables(&mut bits, &mut prev_lens)?;
    while out.len() < expected {
        let sym = t1.decode(&mut bits)?;
        if sym < 256 {
            out.push(sym as u8);
        } else if sym == 0x2d0 {
            let next = read_tables(&mut bits, &mut prev_lens)?;
            t1 = next.0;
            t2 = next.1;
            t3 = next.2;
            use_t3 = next.3;
        } else {
            let code = sym - 256;
            let len_slot = code & 7;
            let dist_slot = code >> 3;
            if dist_slot >= DIST_EXTRA.len() {
                return Err(Error::invalid("invalid ASPack distance slot"));
            }
            let mut length = len_slot + 2;
            if len_slot == 7 {
                let ls2 = t2.decode(&mut bits)?;
                if ls2 >= LEN_BASE.len() {
                    return Err(Error::invalid("invalid ASPack length symbol"));
                }
                length += LEN_BASE[ls2] + bits.read_bits(LEN_EXTRA[ls2]) as usize;
            }
            let de = DIST_EXTRA[dist_slot];
            let mut dist = dist_base[dist_slot]
                + if use_t3 && de >= 3 {
                    ((bits.read_bits(de - 3) as usize) << 3) + t3.decode(&mut bits)?
                } else {
                    bits.read_bits(de) as usize
                };
            if dist == 0 {
                dist = rep[0];
            } else if dist < 3 {
                let d = rep[dist];
                rep[dist] = rep[0];
                rep[0] = d;
                dist = d;
            } else {
                dist -= 3;
                rep[2] = rep[1];
                rep[1] = rep[0];
                rep[0] = dist;
            }
            let offset = dist
                .checked_add(1)
                .ok_or_else(|| Error::invalid("ASPack distance overflow"))?;
            if offset > out.len() {
                return Err(Error::invalid("invalid ASPack back-reference"));
            }
            if length > expected - out.len() {
                // ASPack may emit a match that slightly reaches the end of the padded buffer.
                length = expected - out.len();
            }
            for _ in 0..length {
                let b = out[out.len() - offset];
                out.push(b);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unfilter_e8e9_restores_relative_target() {
        // At offset 0x146, marker 0x15 + encoded 0x00431f -> 0x00431f - 0x146 = 0x000041d9
        let mut buf = vec![0x90u8; 0x150];
        buf[0x146..0x14b].copy_from_slice(&[0xe9, 0x15, 0x1f, 0x43, 0x00]);
        unfilter_e8e9(&mut buf, 0x15);
        assert_eq!(&buf[0x146..0x14b], &[0xe9, 0xd9, 0x41, 0x00, 0x00]);
    }

    #[test]
    fn huff_lz_rejects_empty_huffman_table() {
        assert!(decompress_huff_lz(&[0u8; 16], 0).is_err());
    }
}
