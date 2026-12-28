//! CENC / CBCS / CBC1 / CENS MP4 segment decryptor.
//!
//! Ports `MP4Decrypter` from `drm/decrypter.py`.

use std::collections::HashMap;

use tracing::warn;

use super::mp4_atom::{Mp4Atom, Mp4Parser};

/// Budget per decrypt call for `senc` samples that consume no input bytes
/// (constant IV, no sub-samples). Protects against tiny boxes that expand into
/// huge sample lists.
const MAX_SENC_SAMPLES: u32 = 100_000;
/// An `mdat` is decrypted at most this many times over.
const MAX_DECRYPT_PASSES: usize = 2;
const OVERLAPPING_RUNS: &str = "Sample runs overlap: refusing to decrypt the same data repeatedly";

// ---------------------------------------------------------------------------
// Sample auxiliary data
// ---------------------------------------------------------------------------

/// Per-sample encryption info parsed from a `senc` box.
#[derive(Debug, Clone)]
pub struct SampleInfo {
    pub is_encrypted: bool,
    /// Initialization vector (8 or 16 bytes).
    pub iv: Vec<u8>,
    /// Sub-sample list: (clear_bytes, encrypted_bytes).
    pub sub_samples: Vec<(u16, u32)>,
}

// ---------------------------------------------------------------------------
// Per-track info (collected during moof processing)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct TrunRun {
    data_offset: Option<i32>,
    sample_count: u32,
    sample_sizes: Vec<u32>,
}

#[derive(Debug, Clone)]
struct TrackInfo {
    data_offset: i32,
    sample_sizes: Vec<u32>,
    runs: Vec<TrunRun>,
    sample_info: Vec<SampleInfo>,
    key: Option<Vec<u8>>,
    default_sample_size: u32,
    crypt_byte_block: u8,
    skip_byte_block: u8,
    constant_iv: Option<Vec<u8>>,
}

// ---------------------------------------------------------------------------
// Encryption scheme
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EncScheme {
    Cenc, // AES-CTR, full sample
    Cens, // AES-CTR, pattern
    Cbc1, // AES-CBC, full sample
    Cbcs, // AES-CBC, pattern
}

impl EncScheme {
    fn from_bytes(b: &[u8]) -> Self {
        match b {
            b"cbcs" => Self::Cbcs,
            b"cbc1" => Self::Cbc1,
            b"cens" => Self::Cens,
            _ => Self::Cenc,
        }
    }
}

// ---------------------------------------------------------------------------
// MP4Decrypter
// ---------------------------------------------------------------------------

pub struct Mp4Decrypter {
    key_map: HashMap<Vec<u8>, Vec<u8>>,
    // State accumulated during moof / stsd processing
    encryption_scheme: EncScheme,
    default_iv_size: usize,
    crypt_byte_block: u8,
    skip_byte_block: u8,
    constant_iv: Option<Vec<u8>>,
    default_sample_size: u32,
    trun_sample_sizes: Vec<u32>,
    current_sample_info: Vec<SampleInfo>,
    senc_sample_budget: u32,
    senc_budget_warned: bool,
    total_encryption_overhead: usize,
    sidx_moof_overheads: Vec<usize>,
    trex_default_sample_size: HashMap<u32, u32>,
    track_infos: Vec<TrackInfo>,
    track_encryption_settings: HashMap<u32, TrackSettings>,
    extracted_kids: HashMap<u32, Vec<u8>>,
    current_track_id: u32,
    /// Set when sample runs overlap so much that decryption was abandoned.
    overlapping_runs: bool,
}

#[derive(Debug, Clone)]
struct TrackSettings {
    crypt_byte_block: u8,
    skip_byte_block: u8,
    constant_iv: Option<Vec<u8>>,
    iv_size: usize,
}

impl Mp4Decrypter {
    pub fn new(key_map: HashMap<Vec<u8>, Vec<u8>>) -> Self {
        Self {
            key_map,
            encryption_scheme: EncScheme::Cenc,
            default_iv_size: 8,
            crypt_byte_block: 0,
            skip_byte_block: 0,
            constant_iv: None,
            default_sample_size: 0,
            trun_sample_sizes: Vec::new(),
            current_sample_info: Vec::new(),
            senc_sample_budget: MAX_SENC_SAMPLES,
            senc_budget_warned: false,
            total_encryption_overhead: 0,
            sidx_moof_overheads: Vec::new(),
            trex_default_sample_size: HashMap::new(),
            track_infos: Vec::new(),
            track_encryption_settings: HashMap::new(),
            extracted_kids: HashMap::new(),
            current_track_id: 0,
            overlapping_runs: false,
        }
    }

    // -----------------------------------------------------------------------
    // Public entry points
    // -----------------------------------------------------------------------

    /// Decrypt a combined init+segment buffer.
    pub fn decrypt_segment(&mut self, combined: &[u8], include_init: bool) -> Vec<u8> {
        self.senc_sample_budget = MAX_SENC_SAMPLES;
        self.senc_budget_warned = false;
        let mut parser = Mp4Parser::new(combined.to_vec());
        let atoms = parser.list_atoms();

        // sidx usually precedes the moof(s) it describes; record each moof's
        // encryption overhead so sidx references can be adjusted.
        let moof_overheads: Vec<usize> = atoms
            .iter()
            .filter(|a| a.atom_type == *b"moof")
            .map(Self::moof_encryption_overhead)
            .collect();
        let first_moof_overhead = moof_overheads.first().copied().unwrap_or(0);
        self.sidx_moof_overheads = moof_overheads;
        self.total_encryption_overhead = first_moof_overhead;

        let init_types: [&[u8; 4]; 2] = [b"ftyp", b"moov"];
        let mut out = Vec::new();
        for atom in &atoms {
            if !include_init && init_types.contains(&&atom.atom_type) {
                if atom.atom_type == *b"moov" {
                    let _ = self.process_moov(atom);
                }
                continue;
            }
            let processed = match &atom.atom_type {
                b"moov" => self.process_moov(atom),
                b"moof" => self.process_moof(atom),
                b"sidx" => self.process_sidx(atom),
                b"mdat" => self.decrypt_mdat(atom),
                _ => atom.clone(),
            };
            out.extend_from_slice(&processed.pack());
        }
        out
    }

    /// Process only the init segment (remove encryption boxes from moov).
    pub fn process_init_only(&mut self, init: &[u8]) -> Vec<u8> {
        self.senc_sample_budget = MAX_SENC_SAMPLES;
        self.senc_budget_warned = false;
        let mut parser = Mp4Parser::new(init.to_vec());
        let atoms = parser.list_atoms();

        let mut out = Vec::new();
        for atom in &atoms {
            if atom.atom_type == *b"moov" {
                out.extend_from_slice(&self.process_moov(atom).pack());
            } else {
                out.extend_from_slice(&atom.pack());
            }
        }
        out
    }

    // -----------------------------------------------------------------------
    // Atom dispatch
    // -----------------------------------------------------------------------

    fn process_atom(&mut self, atom: &Mp4Atom) -> Mp4Atom {
        match &atom.atom_type {
            b"moov" => self.process_moov(atom),
            b"moof" => self.process_moof(atom),
            b"sidx" => self.process_sidx(atom),
            b"mdat" => self.decrypt_mdat(atom),
            _ => atom.clone(),
        }
    }

    // -----------------------------------------------------------------------
    // moov processing
    // -----------------------------------------------------------------------

    fn process_moov(&mut self, moov: &Mp4Atom) -> Mp4Atom {
        let children = Mp4Parser::children_of(&moov.data);
        let mut new_data = Vec::new();
        for child in &children {
            if child.atom_type == *b"trak" {
                let new_trak = self.process_trak(child);
                new_data.extend_from_slice(&new_trak.pack());
            } else if child.atom_type == *b"mvex" {
                self.parse_mvex(child);
                new_data.extend_from_slice(&child.pack());
            } else if child.atom_type != *b"pssh" {
                new_data.extend_from_slice(&child.pack());
            }
        }
        Mp4Atom::new(*b"moov", new_data)
    }

    fn parse_mvex(&mut self, mvex: &Mp4Atom) {
        for child in Mp4Parser::children_of(&mvex.data) {
            if child.atom_type == *b"trex" && child.data.len() >= 20 {
                let track_id = u32::from_be_bytes(child.data[4..8].try_into().unwrap_or([0; 4]));
                let default_sample_size =
                    u32::from_be_bytes(child.data[16..20].try_into().unwrap_or([0; 4]));
                self.trex_default_sample_size
                    .insert(track_id, default_sample_size);
            }
        }
    }

    fn process_trak(&mut self, trak: &Mp4Atom) -> Mp4Atom {
        let children = Mp4Parser::children_of(&trak.data);

        // First pass: find track ID from tkhd
        for child in &children {
            if child.atom_type == *b"tkhd" {
                if let Some(&version) = child.data.first() {
                    let id_offset = if version == 0 { 12 } else { 20 };
                    if child.data.len() >= id_offset + 4 {
                        self.current_track_id = u32::from_be_bytes(
                            child.data[id_offset..id_offset + 4]
                                .try_into()
                                .unwrap_or([0; 4]),
                        );
                    }
                }
                break;
            }
        }

        // Second pass: process atoms
        let mut new_data = Vec::new();
        for child in &children {
            if child.atom_type == *b"mdia" {
                new_data.extend_from_slice(&self.process_mdia(child).pack());
            } else {
                new_data.extend_from_slice(&child.pack());
            }
        }
        Mp4Atom::new(*b"trak", new_data)
    }

    fn process_mdia(&mut self, mdia: &Mp4Atom) -> Mp4Atom {
        let mut new_data = Vec::new();
        for child in Mp4Parser::children_of(&mdia.data) {
            if child.atom_type == *b"minf" {
                new_data.extend_from_slice(&self.process_minf(&child).pack());
            } else {
                new_data.extend_from_slice(&child.pack());
            }
        }
        Mp4Atom::new(*b"mdia", new_data)
    }

    fn process_minf(&mut self, minf: &Mp4Atom) -> Mp4Atom {
        let mut new_data = Vec::new();
        for child in Mp4Parser::children_of(&minf.data) {
            if child.atom_type == *b"stbl" {
                new_data.extend_from_slice(&self.process_stbl(&child).pack());
            } else {
                new_data.extend_from_slice(&child.pack());
            }
        }
        Mp4Atom::new(*b"minf", new_data)
    }

    fn process_stbl(&mut self, stbl: &Mp4Atom) -> Mp4Atom {
        let mut new_data = Vec::new();
        for child in Mp4Parser::children_of(&stbl.data) {
            if child.atom_type == *b"stsd" {
                new_data.extend_from_slice(&self.process_stsd(&child).pack());
            } else {
                new_data.extend_from_slice(&child.pack());
            }
        }
        Mp4Atom::new(*b"stbl", new_data)
    }

    fn process_stsd(&mut self, stsd: &Mp4Atom) -> Mp4Atom {
        if stsd.data.len() < 8 {
            return stsd.clone();
        }
        let entry_count = u32::from_be_bytes(stsd.data[4..8].try_into().unwrap_or([0; 4]));
        let mut new_data = stsd.data[..8].to_vec();

        let mut parser = Mp4Parser::new(stsd.data[8..].to_vec());
        for _ in 0..entry_count {
            let Some(entry) = parser.read_atom() else {
                break;
            };
            let processed = self.process_sample_entry(&entry);
            new_data.extend_from_slice(&processed.pack());
        }
        Mp4Atom::new(*b"stsd", new_data)
    }

    fn process_sample_entry(&mut self, entry: &Mp4Atom) -> Mp4Atom {
        // Clear (non-enca/encv) sample entries must stay byte-identical.
        if &entry.atom_type != b"enca" && &entry.atom_type != b"encv" {
            return entry.clone();
        }
        // Fixed-field size depends on sample entry type
        let fixed_size: usize = match &entry.atom_type {
            b"enca" => 28,
            b"encv" => 78,
            _ => 16,
        };

        if entry.data.len() < fixed_size {
            return entry.clone();
        }

        let mut new_data = entry.data[..fixed_size.min(entry.data.len())].to_vec();
        let mut codec_format: Option<[u8; 4]> = None;

        let mut parser = Mp4Parser::new(entry.data[fixed_size..].to_vec());
        for child in parser.list_atoms() {
            match &child.atom_type {
                b"sinf" => {
                    codec_format = self.extract_codec_format(&child);
                }
                b"schi" | b"tenc" | b"schm" => { /* skip */ }
                _ => new_data.extend_from_slice(&child.pack()),
            }
        }

        let new_type = codec_format.unwrap_or(entry.atom_type);
        Mp4Atom::new(new_type, new_data)
    }

    fn extract_codec_format(&mut self, sinf: &Mp4Atom) -> Option<[u8; 4]> {
        let mut codec_format: Option<[u8; 4]> = None;
        for child in Mp4Parser::children_of(&sinf.data) {
            match &child.atom_type {
                b"frma" if child.data.len() >= 4 => {
                    let mut t = [0u8; 4];
                    t.copy_from_slice(&child.data[..4]);
                    codec_format = Some(t);
                }
                b"schm" => self.parse_schm(&child),
                b"schi" => {
                    for schi_child in Mp4Parser::children_of(&child.data) {
                        if schi_child.atom_type == *b"tenc" {
                            self.parse_tenc(&schi_child);
                        }
                    }
                }
                _ => {}
            }
        }
        codec_format
    }

    fn parse_schm(&mut self, schm: &Mp4Atom) {
        if schm.data.len() >= 8 {
            let scheme_type = &schm.data[4..8];
            self.encryption_scheme = EncScheme::from_bytes(scheme_type);
        }
    }

    fn parse_tenc(&mut self, tenc: &Mp4Atom) {
        let data = &tenc.data;
        if data.len() < 8 {
            return;
        }
        let version = data[0];
        let mut settings = TrackSettings {
            // tenc version 0 has no pattern: full-sample encryption.
            crypt_byte_block: 0,
            skip_byte_block: 0,
            constant_iv: None,
            iv_size: 8,
        };

        if version > 0 && data.len() >= 6 {
            let pattern_byte = data[5];
            settings.crypt_byte_block = (pattern_byte >> 4) & 0x0F;
            settings.skip_byte_block = pattern_byte & 0x0F;
            self.crypt_byte_block = settings.crypt_byte_block;
            self.skip_byte_block = settings.skip_byte_block;
        }

        // Extract KID (16 bytes at offset 8)
        if data.len() >= 24 {
            let kid = data[8..24].to_vec();
            if self.current_track_id > 0 {
                self.extracted_kids
                    .insert(self.current_track_id, kid.clone());
            }
        }

        // IV size at offset 7
        if data.len() > 7 {
            let iv_size = data[7] as usize;
            if iv_size == 0 || iv_size == 8 || iv_size == 16 {
                settings.iv_size = if iv_size > 0 { iv_size } else { 16 };
                self.default_iv_size = settings.iv_size;

                if iv_size == 0 && data.len() > 24 {
                    let civ_size_offset = 24;
                    let civ_size = data[civ_size_offset] as usize;
                    if civ_size > 0 && data.len() >= civ_size_offset + 1 + civ_size {
                        let civ =
                            data[civ_size_offset + 1..civ_size_offset + 1 + civ_size].to_vec();
                        settings.constant_iv = Some(civ.clone());
                        self.constant_iv = Some(civ);
                    }
                }
            }
        }

        if self.current_track_id > 0 {
            self.track_encryption_settings
                .insert(self.current_track_id, settings);
        }
    }

    // -----------------------------------------------------------------------
    // moof processing
    // -----------------------------------------------------------------------

    fn moof_encryption_overhead(moof: &Mp4Atom) -> usize {
        let children = Mp4Parser::children_of(&moof.data);
        Self::traf_encryption_overhead(&children)
    }

    fn traf_encryption_overhead(children: &[Mp4Atom]) -> usize {
        let mut total = 0usize;
        for child in children {
            if child.atom_type == *b"traf" {
                let traf_children = Mp4Parser::children_of(&child.data);
                let overhead: usize = traf_children
                    .iter()
                    .filter(|a| matches!(&a.atom_type, b"senc" | b"saiz" | b"saio"))
                    .map(|a| a.data.len().saturating_add(8))
                    .fold(0usize, |acc, n| acc.saturating_add(n));
                total = total.saturating_add(overhead);
            }
        }
        total
    }

    fn process_moof(&mut self, moof: &Mp4Atom) -> Mp4Atom {
        let children = Mp4Parser::children_of(&moof.data);
        self.track_infos.clear();
        self.current_sample_info.clear();

        // First pass: calculate total encryption overhead
        self.total_encryption_overhead = Self::traf_encryption_overhead(&children);

        // Second pass: process atoms
        let mut new_data = Vec::new();
        for child in &children {
            if child.atom_type == *b"traf" {
                new_data.extend_from_slice(&self.process_traf(child).pack());
            } else {
                new_data.extend_from_slice(&child.pack());
            }
        }
        if self.track_infos.len() == 1 {
            if let Some(track) = self.track_infos.first_mut() {
                self.current_sample_info = std::mem::take(&mut track.sample_info);
            }
        }
        Mp4Atom::new(*b"moof", new_data)
    }

    fn process_traf(&mut self, traf: &Mp4Atom) -> Mp4Atom {
        let children = Mp4Parser::children_of(&traf.data);
        let mut has_tfhd = false;
        let mut tfhd_track_id: u32 = 0;
        let mut explicit_default_size: Option<u32> = None;

        for child in &children {
            if child.atom_type == *b"tfhd" {
                has_tfhd = true;
                let (track_id, default_size) = self.parse_tfhd(child);
                tfhd_track_id = track_id;
                explicit_default_size = default_size;
                break;
            }
        }
        if !has_tfhd {
            tfhd_track_id = self.current_track_id;
        }
        let track_default_sample_size = explicit_default_size
            .or_else(|| self.trex_default_sample_size.get(&tfhd_track_id).copied())
            .unwrap_or(0);
        self.default_sample_size = track_default_sample_size;

        let mut new_data = Vec::new();
        let mut runs: Vec<TrunRun> = Vec::new();
        let mut sample_info: Vec<SampleInfo> = Vec::new();
        let mut senc_seen = false;
        let mut total_sample_count: u32 = 0;

        for child in &children {
            match &child.atom_type {
                b"tfhd" => {
                    new_data.extend_from_slice(&child.pack());
                }
                b"trun" => {
                    let run = self.parse_trun(child);
                    total_sample_count = total_sample_count.saturating_add(run.sample_count);
                    let modified = self.modify_trun(child);
                    new_data.extend_from_slice(&modified.pack());
                    runs.push(run);
                }
                b"senc" => {
                    let trun_bound = if total_sample_count > 0 {
                        total_sample_count
                    } else {
                        u32::MAX
                    };
                    let (iv_size, constant_iv) = if let Some(settings) =
                        self.track_encryption_settings.get(&tfhd_track_id)
                    {
                        (settings.iv_size, settings.constant_iv.clone())
                    } else {
                        (self.default_iv_size, self.constant_iv.clone())
                    };
                    sample_info =
                        self.parse_senc_with(child, trun_bound, iv_size, constant_iv.as_deref());
                    senc_seen = true;
                }
                b"saiz" | b"saio" => { /* stripped */ }
                _ => new_data.extend_from_slice(&child.pack()),
            }
        }

        let has_track_settings = self.track_encryption_settings.contains_key(&tfhd_track_id);
        let track_is_encrypted = tfhd_track_id == 0
            || has_track_settings
            || self.extracted_kids.contains_key(&tfhd_track_id)
            || senc_seen;
        let track_key = if track_is_encrypted {
            self.get_key_for_track(tfhd_track_id).cloned()
        } else {
            None
        };
        let (crypt, skip, civ) =
            if let Some(settings) = self.track_encryption_settings.get(&tfhd_track_id) {
                (
                    settings.crypt_byte_block,
                    settings.skip_byte_block,
                    settings.constant_iv.clone(),
                )
            } else if track_is_encrypted {
                (
                    self.crypt_byte_block,
                    self.skip_byte_block,
                    self.constant_iv.clone(),
                )
            } else {
                (0, 0, None)
            };

        // cbcs with a constant IV and no senc is legal when there are no
        // sub-samples: synthesize one sample entry per trun sample.
        if !senc_seen && track_is_encrypted && civ.is_some() && total_sample_count > 0 {
            sample_info = self.synthesize_constant_iv_samples(total_sample_count);
        }

        let first_offset = runs.iter().find_map(|r| r.data_offset).unwrap_or(0);
        let first_sizes = runs
            .first()
            .map(|r| r.sample_sizes.clone())
            .unwrap_or_default();

        self.track_infos.push(TrackInfo {
            data_offset: first_offset,
            sample_sizes: first_sizes,
            runs,
            sample_info,
            key: track_key,
            default_sample_size: track_default_sample_size,
            crypt_byte_block: crypt,
            skip_byte_block: skip,
            constant_iv: civ,
        });

        // Some CMAF audio files omit tfhd and rely on trex defaults.
        // ffmpeg's mp4 parser requires tfhd to identify the track, so synthesize
        // a minimal one when none was present in the original traf.
        if !has_tfhd && tfhd_track_id > 0 {
            let mut tfhd_data = vec![0u8; 8]; // version=0, flags=0, track_id
            tfhd_data[4..8].copy_from_slice(&tfhd_track_id.to_be_bytes());
            let tfhd_atom = Mp4Atom::new(*b"tfhd", tfhd_data);
            let mut with_tfhd = tfhd_atom.pack();
            with_tfhd.extend_from_slice(&new_data);
            new_data = with_tfhd;
        }

        Mp4Atom::new(*b"traf", new_data)
    }

    fn synthesize_constant_iv_samples(&mut self, count: u32) -> Vec<SampleInfo> {
        let limit = count.min(MAX_SENC_SAMPLES).min(self.senc_sample_budget) as usize;
        if count as usize > limit && !self.senc_budget_warned {
            warn!(
                "CENC constant-IV sample budget ({}) exhausted; ignoring remaining samples",
                MAX_SENC_SAMPLES
            );
            self.senc_budget_warned = true;
        }
        self.senc_sample_budget = self.senc_sample_budget.saturating_sub(limit as u32);
        let mut samples = Vec::with_capacity(limit);
        for _ in 0..limit {
            samples.push(SampleInfo {
                is_encrypted: true,
                iv: Vec::new(),
                sub_samples: Vec::new(),
            });
        }
        samples
    }

    fn parse_tfhd(&mut self, tfhd: &Mp4Atom) -> (u32, Option<u32>) {
        let data = &tfhd.data;
        if data.len() < 8 {
            return (0, None);
        }
        let flags = (u32::from_be_bytes(data[0..4].try_into().unwrap_or([0; 4]))) & 0xFFFFFF;
        let track_id = u32::from_be_bytes(data[4..8].try_into().unwrap_or([0; 4]));
        let mut offset = 8; // skip version_flags(4) + track_id(4)

        if flags & 0x000001 != 0 {
            offset += 8;
        } // base-data-offset
        if flags & 0x000002 != 0 {
            offset += 4;
        } // sample-description-index
        if flags & 0x000008 != 0 {
            offset += 4;
        } // default-sample-duration
        let mut default_size = None;
        if flags & 0x000010 != 0 && offset + 4 <= data.len() {
            let size = u32::from_be_bytes(data[offset..offset + 4].try_into().unwrap_or([0; 4]));
            default_size = Some(size);
            self.default_sample_size = size;
        }
        (track_id, default_size)
    }

    fn parse_senc(&mut self, senc: &Mp4Atom, sample_count: u32) -> Vec<SampleInfo> {
        let iv_size = self.default_iv_size;
        let constant_iv = self.constant_iv.clone();
        self.parse_senc_with(senc, sample_count, iv_size, constant_iv.as_deref())
    }

    fn parse_senc_with(
        &mut self,
        senc: &Mp4Atom,
        sample_count: u32,
        iv_size: usize,
        constant_iv: Option<&[u8]>,
    ) -> Vec<SampleInfo> {
        let data = &senc.data;
        if data.len() < 8 {
            return Vec::new();
        }
        let version_flags = u32::from_be_bytes(data[0..4].try_into().unwrap_or([0; 4]));
        let flags = version_flags & 0xFFFFFF;
        let mut pos = 4;

        // sample count from senc itself
        if data.len() < pos + 4 {
            return Vec::new();
        }
        let sc = u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap_or([0; 4]));
        pos += 4;

        let use_constant_iv = self.encryption_scheme == EncScheme::Cbcs && constant_iv.is_some();
        let has_sub_samples = flags & 0x000002 != 0;
        let max_samples = if use_constant_iv {
            sc.min(sample_count)
        } else {
            sc
        };

        let mut samples = Vec::new();
        'outer: for _ in 0..max_samples {
            let iv = if use_constant_iv {
                // Samples with no per-sample IV and no sub-sample data consume
                // nothing from the box; bound them with a per-decrypt-call budget.
                if !has_sub_samples {
                    if self.senc_sample_budget == 0 {
                        if !self.senc_budget_warned {
                            warn!(
                                "CENC senc constant-IV sample budget ({}) exhausted; ignoring remaining samples",
                                MAX_SENC_SAMPLES
                            );
                            self.senc_budget_warned = true;
                        }
                        break;
                    }
                    self.senc_sample_budget -= 1;
                }
                // Empty IV means "use the track/constant IV".
                Vec::new()
            } else {
                if data.len() - pos < iv_size {
                    break;
                }
                let iv_bytes = data[pos..pos + iv_size].to_vec();
                pos += iv_size;
                iv_bytes
            };

            let mut sub_samples = Vec::new();
            if has_sub_samples {
                if data.len() - pos < 2 {
                    break;
                }
                let ss_count = u16::from_be_bytes(data[pos..pos + 2].try_into().unwrap_or([0; 2]));
                pos += 2;
                for _ in 0..ss_count {
                    if data.len() - pos < 6 {
                        break 'outer;
                    }
                    let clear = u16::from_be_bytes(data[pos..pos + 2].try_into().unwrap_or([0; 2]));
                    let enc =
                        u32::from_be_bytes(data[pos + 2..pos + 6].try_into().unwrap_or([0; 4]));
                    sub_samples.push((clear, enc));
                    pos += 6;
                }
            }

            samples.push(SampleInfo {
                is_encrypted: true,
                iv,
                sub_samples,
            });
        }
        samples
    }

    fn parse_trun(&mut self, trun: &Mp4Atom) -> TrunRun {
        let data = &trun.data;
        if data.len() < 8 {
            return TrunRun {
                data_offset: None,
                sample_count: 0,
                sample_sizes: Vec::new(),
            };
        }
        let flags = (u32::from_be_bytes(data[0..4].try_into().unwrap_or([0; 4]))) & 0xFFFFFF;
        let sample_count = u32::from_be_bytes(data[4..8].try_into().unwrap_or([0; 4]));
        let mut parse_offset = 8usize;

        let mut data_offset = None;
        if flags & 0x000001 != 0 {
            if parse_offset + 4 <= data.len() {
                data_offset = Some(i32::from_be_bytes(
                    data[parse_offset..parse_offset + 4]
                        .try_into()
                        .unwrap_or([0; 4]),
                ));
            }
            parse_offset += 4;
        }
        if flags & 0x000004 != 0 {
            parse_offset += 4; // first-sample-flags
        }

        if flags & 0x000200 == 0 {
            // No per-sample size field: the consumer falls back to the
            // default sample size for every sample.
            return TrunRun {
                data_offset,
                sample_count,
                sample_sizes: Vec::new(),
            };
        }
        let mut record_size = 4usize; // sample-size
        if flags & 0x000100 != 0 {
            record_size += 4; // sample-duration
        }
        if flags & 0x000400 != 0 {
            record_size += 4; // sample-flags
        }
        if flags & 0x000800 != 0 {
            record_size += 4; // composition-time-offset
        }
        let max_by_data = data
            .len()
            .saturating_sub(parse_offset)
            .checked_div(record_size)
            .unwrap_or(0);
        let loop_count = (sample_count as usize).min(max_by_data);
        let mut sample_sizes = Vec::with_capacity(loop_count);
        for _ in 0..loop_count {
            if parse_offset.saturating_add(record_size) > data.len() {
                break;
            }
            if flags & 0x000100 != 0 {
                parse_offset += 4;
            } // sample-duration
            let size = u32::from_be_bytes(
                data[parse_offset..parse_offset + 4]
                    .try_into()
                    .unwrap_or([0; 4]),
            );
            parse_offset += 4;
            sample_sizes.push(size);
            if flags & 0x000400 != 0 {
                parse_offset += 4;
            } // sample-flags
            if flags & 0x000800 != 0 {
                parse_offset += 4;
            } // composition-time-offset
        }

        TrunRun {
            data_offset,
            sample_count,
            sample_sizes,
        }
    }

    fn process_trun(&mut self, trun: &Mp4Atom) -> (u32, i32) {
        let run = self.parse_trun(trun);
        self.trun_sample_sizes.clear();
        self.trun_sample_sizes.extend_from_slice(&run.sample_sizes);
        (run.sample_count, run.data_offset.unwrap_or(0))
    }

    fn modify_trun(&self, trun: &Mp4Atom) -> Mp4Atom {
        let mut data = trun.data.clone();
        if data.len() < 12 {
            return trun.clone();
        }
        let flags = (u32::from_be_bytes(data[0..4].try_into().unwrap_or([0; 4]))) & 0xFFFFFF;
        if flags & 0x000001 != 0 {
            let current = i32::from_be_bytes(data[8..12].try_into().unwrap_or([0; 4]));
            let overhead = self.total_encryption_overhead.min(i32::MAX as usize) as i32;
            let new_offset = current.saturating_sub(overhead);
            data[8..12].copy_from_slice(&new_offset.to_be_bytes());
        }
        Mp4Atom::new(*b"trun", data)
    }

    fn process_sidx(&self, sidx: &Mp4Atom) -> Mp4Atom {
        let mut data = sidx.data.clone();
        if data.len() < 24 {
            return Mp4Atom::new(*b"sidx", data);
        }
        let version = data[0];
        let (count_offset, refs_offset) = if version == 0 {
            (22usize, 24usize)
        } else {
            (30usize, 32usize)
        };
        if data.len() < count_offset + 2 {
            return Mp4Atom::new(*b"sidx", data);
        }
        let reference_count =
            u16::from_be_bytes([data[count_offset], data[count_offset + 1]]) as usize;
        if reference_count == 0 {
            return Mp4Atom::new(*b"sidx", data);
        }
        let reference_count = reference_count.min(data.len().saturating_sub(refs_offset) / 12);
        let mut overhead_for_ref = vec![0u64; reference_count];
        if !self.sidx_moof_overheads.is_empty() {
            if self.sidx_moof_overheads.len() == reference_count {
                for (slot, overhead) in overhead_for_ref
                    .iter_mut()
                    .zip(self.sidx_moof_overheads.iter())
                {
                    *slot = *overhead as u64;
                }
            } else {
                let total: u64 = self
                    .sidx_moof_overheads
                    .iter()
                    .fold(0u64, |acc, &v| acc.saturating_add(v as u64));
                if let Some(first) = overhead_for_ref.first_mut() {
                    *first = total;
                }
            }
        } else if self.total_encryption_overhead > 0 {
            if let Some(first) = overhead_for_ref.first_mut() {
                *first = self.total_encryption_overhead as u64;
            }
        }

        for (i, overhead) in overhead_for_ref.iter().enumerate() {
            let entry_offset = match refs_offset.checked_add(i.saturating_mul(12)) {
                Some(v) => v,
                None => break,
            };
            if entry_offset
                .checked_add(12)
                .map(|end| end > data.len())
                .unwrap_or(true)
            {
                break;
            }
            let current = u32::from_be_bytes(
                data[entry_offset..entry_offset + 4]
                    .try_into()
                    .unwrap_or([0; 4]),
            );
            let ref_type = current >> 31;
            let referenced_size = (current & 0x7FFF_FFFF) as u64;
            let new_size = referenced_size.saturating_sub(*overhead).min(0x7FFF_FFFF) as u32;
            let new_val = (ref_type << 31) | new_size;
            data[entry_offset..entry_offset + 4].copy_from_slice(&new_val.to_be_bytes());
        }
        Mp4Atom::new(*b"sidx", data)
    }

    // -----------------------------------------------------------------------
    // mdat decryption
    // -----------------------------------------------------------------------

    fn decrypt_mdat(&mut self, mdat: &Mp4Atom) -> Mp4Atom {
        // Real media has at least one mdat byte per sample, so refill the
        // constant-IV sample budget after each mdat. Empty mdats do not refill.
        let refill = u32::try_from(mdat.data.len()).unwrap_or(u32::MAX);
        self.senc_sample_budget = self
            .senc_sample_budget
            .saturating_add(refill)
            .min(MAX_SENC_SAMPLES);
        if self.senc_sample_budget > 0 {
            self.senc_budget_warned = false;
        }

        if !self.track_infos.is_empty() {
            return self.decrypt_mdat_multi_track(mdat);
        }

        // Single-track fallback
        let current_key = match self.get_current_key() {
            Some(k) => k,
            None => return mdat.clone(),
        };
        if self.current_sample_info.is_empty() {
            return mdat.clone();
        }

        let mdat_data = &mdat.data;
        let sample_info = &self.current_sample_info;
        let sample_sizes = &self.trun_sample_sizes;
        let default_size = self.default_sample_size;
        let scheme = self.encryption_scheme;
        let crypt = self.crypt_byte_block;
        let skip = self.skip_byte_block;
        let civ = self.constant_iv.as_deref();

        let mut decrypted = Vec::new();
        let mut pos = 0usize;

        for (i, info) in sample_info.iter().enumerate() {
            if pos >= mdat_data.len() {
                break;
            }
            let mut size = if i < sample_sizes.len() {
                sample_sizes[i] as usize
            } else {
                0
            };
            if size == 0 {
                size = if default_size > 0 {
                    default_size as usize
                } else {
                    mdat_data.len() - pos
                };
            }
            let sample_len = size.min(mdat_data.len() - pos);
            let sample = &mdat_data[pos..pos + sample_len];
            let dec = decrypt_sample(sample, info, current_key, scheme, crypt, skip, civ);
            decrypted.extend_from_slice(&dec);
            pos = pos.saturating_add(size);
        }

        Mp4Atom::new(*b"mdat", decrypted)
    }

    fn decrypt_mdat_multi_track(&mut self, mdat: &Mp4Atom) -> Mp4Atom {
        if self.track_infos.is_empty() {
            return mdat.clone();
        }
        let mdat_data = &mdat.data;
        let mut decrypted = mdat_data.to_vec();

        // Sort tracks by data_offset without cloning them.
        let mut order: Vec<usize> = (0..self.track_infos.len()).collect();
        order.sort_by_key(|&i| self.track_infos[i].data_offset);

        // The lowest offset of any run of any track is the start of the mdat.
        let first_data_offset = self
            .track_infos
            .iter()
            .flat_map(|t| t.runs.iter().filter_map(|r| r.data_offset))
            .min()
            .unwrap_or(self.track_infos[order[0]].data_offset);
        let scheme = self.encryption_scheme;
        // Runs may name the same bytes again and again; real ones never do.
        let mut work_left = mdat_data.len().saturating_mul(MAX_DECRYPT_PASSES);

        for &track_idx in &order {
            let track = &self.track_infos[track_idx];
            let Some(ref key) = track.key else { continue };
            let sample_info = if !track.sample_info.is_empty() {
                &track.sample_info
            } else if self.track_infos.len() == 1 && !self.current_sample_info.is_empty() {
                &self.current_sample_info
            } else {
                continue;
            };

            let base_pos = (track.data_offset as i64 - first_data_offset as i64).max(0) as usize;
            let mut info_idx = 0usize;

            if !track.runs.is_empty() {
                let mut current_pos = base_pos;
                for run in &track.runs {
                    let mut pos = match run.data_offset {
                        Some(off) => (off as i64 - first_data_offset as i64).max(0) as usize,
                        None => current_pos,
                    };
                    let size_count = if run.sample_sizes.is_empty() {
                        run.sample_count as usize
                    } else {
                        run.sample_sizes.len()
                    };
                    for i in 0..size_count {
                        if info_idx >= sample_info.len() {
                            break;
                        }
                        let mut size = run.sample_sizes.get(i).copied().unwrap_or(0) as usize;
                        if size == 0 {
                            size = track.default_sample_size as usize;
                        }
                        if size == 0 || size > mdat_data.len().saturating_sub(pos) {
                            break;
                        }
                        let Some(left) = work_left.checked_sub(size) else {
                            self.overlapping_runs = true;
                            return mdat.clone();
                        };
                        work_left = left;
                        let sample = &mdat_data[pos..pos + size];
                        let dec = decrypt_sample(
                            sample,
                            &sample_info[info_idx],
                            key,
                            scheme,
                            track.crypt_byte_block,
                            track.skip_byte_block,
                            track.constant_iv.as_deref(),
                        );
                        let copy_len = dec.len().min(size);
                        decrypted[pos..pos + copy_len].copy_from_slice(&dec[..copy_len]);
                        pos = pos.saturating_add(size);
                        info_idx += 1;
                    }
                    current_pos = pos;
                }
            } else {
                let mut pos = base_pos;
                for (i, info) in sample_info.iter().enumerate() {
                    let mut size = if i < track.sample_sizes.len() {
                        track.sample_sizes[i] as usize
                    } else {
                        0
                    };
                    if size == 0 {
                        size = track.default_sample_size as usize;
                    }
                    if size == 0 || size > mdat_data.len().saturating_sub(pos) {
                        break;
                    }
                    let Some(left) = work_left.checked_sub(size) else {
                        self.overlapping_runs = true;
                        return mdat.clone();
                    };
                    work_left = left;
                    let sample = &mdat_data[pos..pos + size];
                    let dec = decrypt_sample(
                        sample,
                        info,
                        key,
                        scheme,
                        track.crypt_byte_block,
                        track.skip_byte_block,
                        track.constant_iv.as_deref(),
                    );
                    let copy_len = dec.len().min(size);
                    decrypted[pos..pos + copy_len].copy_from_slice(&dec[..copy_len]);
                    pos = pos.saturating_add(size);
                }
            }
        }

        Mp4Atom::new(*b"mdat", decrypted)
    }

    // -----------------------------------------------------------------------
    // Streaming helpers (public)
    // -----------------------------------------------------------------------

    /// Prime the decrypter from an init segment (moov box) without emitting bytes.
    /// Call this once before streaming moof/mdat pairs through `process_moof_atom`
    /// and `decrypt_mdat_atom`.
    pub fn init_from_segment(&mut self, init_bytes: &[u8]) {
        self.senc_sample_budget = MAX_SENC_SAMPLES;
        self.senc_budget_warned = false;
        let mut parser = Mp4Parser::new(init_bytes.to_vec());
        for atom in parser.list_atoms() {
            if atom.atom_type == *b"moov" {
                self.process_moov(&atom); // side-effects only; return value discarded
            }
        }
    }

    /// Process a moof atom: strip senc/saiz/saio, populate per-sample info for
    /// the next `decrypt_mdat_atom` call.  Returns the cleaned moof atom.
    pub fn process_moof_atom(&mut self, atom: &Mp4Atom) -> Mp4Atom {
        self.process_moof(atom)
    }

    /// Decrypt a mdat atom using per-sample info gathered from the last
    /// `process_moof_atom` call.
    pub fn decrypt_mdat_atom(&mut self, atom: &Mp4Atom) -> Mp4Atom {
        self.decrypt_mdat(atom)
    }

    /// Adjust byte offsets in a sidx atom.
    pub fn process_sidx_atom(&self, atom: &Mp4Atom) -> Mp4Atom {
        self.process_sidx(atom)
    }

    // -----------------------------------------------------------------------
    // Key lookup
    // -----------------------------------------------------------------------

    fn get_key_for_track(&self, track_id: u32) -> Option<&Vec<u8>> {
        if let Some(kid) = self.extracted_kids.get(&track_id) {
            let all_zero = kid.iter().all(|&b| b == 0) && kid.len() == 16;
            if !all_zero {
                // Direct lookup: tenc KID matches a provided key_id byte-for-byte
                if let Some(k) = self.key_map.get(kid.as_slice()) {
                    return Some(k);
                }

                // PlayReady GUID fallback: some content packagers store the KID in
                // the tenc box using little-endian byte order for the first three UUID
                // components (PlayReady GUID format), while the MPD advertises
                // @cenc:default_KID in standard big-endian UUID order.
                //
                // UUID:    AABBCCDD-EEFF-GGHH-II...
                // LE GUID: DDCCBBAA-FFEE-HHGG-II...
                if kid.len() == 16 {
                    let mut swapped = kid.clone();
                    swapped[0..4].reverse(); // bytes 0-3
                    swapped[4..6].reverse(); // bytes 4-5
                    swapped[6..8].reverse(); // bytes 6-7
                                             // bytes 8-15 unchanged
                    if let Some(k) = self.key_map.get(swapped.as_slice()) {
                        return Some(k);
                    }
                }
            }
        }
        // Fallback: single key
        if self.key_map.len() == 1 {
            return self.key_map.values().next();
        }
        None
    }

    fn get_current_key(&self) -> Option<&Vec<u8>> {
        if self.key_map.len() == 1 {
            return self.key_map.values().next();
        }
        None
    }
}

// ---------------------------------------------------------------------------
// Sample decryption (free functions)
// ---------------------------------------------------------------------------

fn decrypt_sample(
    sample: &[u8],
    info: &SampleInfo,
    key: &[u8],
    scheme: EncScheme,
    crypt_byte_block: u8,
    skip_byte_block: u8,
    constant_iv: Option<&[u8]>,
) -> Vec<u8> {
    if !info.is_encrypted {
        return sample.to_vec();
    }
    match scheme {
        EncScheme::Cbcs => decrypt_sample_cbcs(
            sample,
            info,
            key,
            crypt_byte_block,
            skip_byte_block,
            constant_iv,
        ),
        EncScheme::Cbc1 => decrypt_sample_cbc1(sample, info, key),
        EncScheme::Cens => {
            decrypt_sample_cens(sample, info, key, crypt_byte_block, skip_byte_block)
        }
        EncScheme::Cenc => decrypt_sample_cenc(sample, info, key),
    }
}

/// AES-CTR (cenc / cens). One continuous keystream runs across subsamples so
/// partial blocks do not reset the counter.
fn decrypt_sample_cenc(sample: &[u8], info: &SampleInfo, key: &[u8]) -> Vec<u8> {
    let mut iv = [0u8; 16];
    let copy_len = info.iv.len().min(16);
    iv[..copy_len].copy_from_slice(&info.iv[..copy_len]);

    if info.sub_samples.is_empty() {
        return aes_ctr_decrypt(key, &iv, sample);
    }

    let mut result = sample.to_vec();
    let mut encrypted = Vec::new();
    let mut spans: Vec<(usize, usize, usize)> = Vec::new();
    let mut pos = 0usize;

    for &(clear, enc) in &info.sub_samples {
        pos = pos.saturating_add(clear as usize).min(sample.len());
        let enc_len = (enc as usize).min(sample.len().saturating_sub(pos));
        if enc_len > 0 {
            let start = encrypted.len();
            encrypted.extend_from_slice(&sample[pos..pos + enc_len]);
            spans.push((pos, start, enc_len));
            pos += enc_len;
        }
    }
    if pos < sample.len() {
        let enc_len = sample.len() - pos;
        let start = encrypted.len();
        encrypted.extend_from_slice(&sample[pos..]);
        spans.push((pos, start, enc_len));
    }

    if !encrypted.is_empty() {
        let decrypted = aes_ctr_decrypt(key, &iv, &encrypted);
        for (sample_pos, start, len) in spans {
            result[sample_pos..sample_pos + len].copy_from_slice(&decrypted[start..start + len]);
        }
    }
    result
}

/// AES-CTR with pattern encryption (cens): crypt N blocks, skip M blocks.
fn decrypt_sample_cens(
    sample: &[u8],
    info: &SampleInfo,
    key: &[u8],
    crypt_byte_block: u8,
    skip_byte_block: u8,
) -> Vec<u8> {
    if crypt_byte_block == 0 && skip_byte_block == 0 {
        return decrypt_sample_cenc(sample, info, key);
    }
    if crypt_byte_block == 0 {
        return sample.to_vec();
    }
    let mut iv = [0u8; 16];
    let copy_len = info.iv.len().min(16);
    iv[..copy_len].copy_from_slice(&info.iv[..copy_len]);

    let crypt_bytes = crypt_byte_block as usize * 16;
    let skip_bytes = skip_byte_block as usize * 16;
    let mut regions: Vec<(usize, usize)> = Vec::new();

    if info.sub_samples.is_empty() {
        collect_cens_regions(0, sample.len(), crypt_bytes, skip_bytes, &mut regions);
    } else {
        let mut pos = 0usize;
        for &(clear, enc) in &info.sub_samples {
            pos = pos.saturating_add(clear as usize).min(sample.len());
            let enc_len = (enc as usize).min(sample.len().saturating_sub(pos));
            collect_cens_regions(pos, enc_len, crypt_bytes, skip_bytes, &mut regions);
            pos += enc_len;
        }
        if pos < sample.len() {
            collect_cens_regions(
                pos,
                sample.len() - pos,
                crypt_bytes,
                skip_bytes,
                &mut regions,
            );
        }
    }
    if regions.is_empty() {
        return sample.to_vec();
    }

    let mut result = sample.to_vec();
    let mut encrypted = Vec::new();
    let mut spans: Vec<(usize, usize, usize)> = Vec::new();
    for (pos, len) in regions {
        let end = pos.saturating_add(len).min(sample.len());
        if end <= pos {
            continue;
        }
        let start = encrypted.len();
        let actual_len = end - pos;
        encrypted.extend_from_slice(&sample[pos..end]);
        spans.push((pos, start, actual_len));
    }
    let decrypted = aes_ctr_decrypt(key, &iv, &encrypted);
    for (sample_pos, start, len) in spans {
        result[sample_pos..sample_pos + len].copy_from_slice(&decrypted[start..start + len]);
    }
    result
}

fn collect_cens_regions(
    base: usize,
    len: usize,
    crypt_bytes: usize,
    skip_bytes: usize,
    out: &mut Vec<(usize, usize)>,
) {
    if crypt_bytes == 0 || len == 0 {
        return;
    }
    let end = base.saturating_add(len);
    let mut pos = base;
    while pos < end {
        let remaining = end - pos;
        let crypt_len = if remaining >= crypt_bytes {
            crypt_bytes
        } else {
            (remaining / 16) * 16
        };
        if crypt_len > 0 {
            out.push((pos, crypt_len));
        }
        if remaining <= crypt_bytes {
            break;
        }
        let after_crypt = pos.saturating_add(crypt_bytes);
        let skip_take = skip_bytes.min(end.saturating_sub(after_crypt));
        let next = after_crypt.saturating_add(skip_take);
        if next <= pos {
            break;
        }
        pos = next;
    }
}

fn aes_ctr_decrypt(key: &[u8], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    aes_ctr_decrypt_with_offset(key, iv, data, 0)
}

fn aes_ctr_decrypt_with_offset(
    key: &[u8],
    iv: &[u8; 16],
    data: &[u8],
    block_offset: u128,
) -> Vec<u8> {
    use aes::cipher::{KeyIvInit, StreamCipher};

    // Adjust IV by adding block_offset to the counter portion (last 8 bytes in big-endian)
    let mut iv_with_offset = *iv;
    if block_offset > 0 {
        let counter = u64::from_be_bytes(iv_with_offset[8..].try_into().unwrap_or([0; 8]));
        let new_counter = counter.wrapping_add(block_offset as u64);
        iv_with_offset[8..].copy_from_slice(&new_counter.to_be_bytes());
    }

    let mut buf = data.to_vec();
    match key.len() {
        16 => {
            type Aes128Ctr = ctr::Ctr128BE<aes::Aes128>;
            if let Ok(mut cipher) = Aes128Ctr::new_from_slices(key, &iv_with_offset) {
                cipher.apply_keystream(&mut buf);
            }
        }
        32 => {
            type Aes256Ctr = ctr::Ctr128BE<aes::Aes256>;
            if let Ok(mut cipher) = Aes256Ctr::new_from_slices(key, &iv_with_offset) {
                cipher.apply_keystream(&mut buf);
            }
        }
        _ => {
            warn!("Unsupported AES key length: {}", key.len());
        }
    }
    buf
}

/// AES-CBC (cbc1): per-sample, full blocks; CBC chaining continues across
/// subsamples (the last ciphertext block is the next IV).
fn decrypt_sample_cbc1(sample: &[u8], info: &SampleInfo, key: &[u8]) -> Vec<u8> {
    let mut iv = [0u8; 16];
    let copy_len = info.iv.len().min(16);
    iv[..copy_len].copy_from_slice(&info.iv[..copy_len]);

    if info.sub_samples.is_empty() {
        return aes_cbc_decrypt_full_blocks(key, &iv, sample);
    }

    let mut result = Vec::with_capacity(sample.len());
    let mut pos = 0usize;
    let mut current_iv = iv;

    for &(clear, enc) in &info.sub_samples {
        let clear = clear as usize;
        let end = pos.saturating_add(clear).min(sample.len());
        result.extend_from_slice(&sample[pos..end]);
        pos = pos.saturating_add(clear).min(sample.len());

        let enc_end = pos.saturating_add(enc as usize).min(sample.len());
        let enc_data = &sample[pos..enc_end];
        if enc_data.len() >= 16 {
            let (dec, next_iv) = aes_cbc_decrypt_chained(key, &current_iv, enc_data);
            result.extend_from_slice(&dec);
            current_iv = next_iv;
        } else {
            result.extend_from_slice(enc_data);
        }
        pos = enc_end;
    }
    if pos < sample.len() {
        result.extend_from_slice(&sample[pos..]);
    }
    result
}

fn aes_cbc_decrypt_chained(key: &[u8], iv: &[u8; 16], data: &[u8]) -> (Vec<u8>, [u8; 16]) {
    let complete = (data.len() / 16) * 16;
    if complete == 0 {
        return (data.to_vec(), *iv);
    }
    let mut next_iv = [0u8; 16];
    next_iv.copy_from_slice(&data[complete - 16..complete]);
    let mut out = aes_cbc_decrypt_full_blocks(key, iv, &data[..complete]);
    out.extend_from_slice(&data[complete..]);
    (out, next_iv)
}

/// AES-CBC with pattern encryption (cbcs).
fn decrypt_sample_cbcs(
    sample: &[u8],
    info: &SampleInfo,
    key: &[u8],
    crypt_byte_block: u8,
    skip_byte_block: u8,
    constant_iv: Option<&[u8]>,
) -> Vec<u8> {
    let mut iv = [0u8; 16];
    if let Some(civ) = constant_iv {
        let copy_len = civ.len().min(16);
        iv[..copy_len].copy_from_slice(&civ[..copy_len]);
    } else {
        let copy_len = info.iv.len().min(16);
        iv[..copy_len].copy_from_slice(&info.iv[..copy_len]);
    }

    if info.sub_samples.is_empty() {
        return decrypt_cbcs_pattern(sample, key, &iv, crypt_byte_block, skip_byte_block);
    }

    let mut result = Vec::with_capacity(sample.len());
    let mut pos = 0usize;

    for &(clear, enc) in &info.sub_samples {
        let clear = clear as usize;
        let end = pos.saturating_add(clear).min(sample.len());
        result.extend_from_slice(&sample[pos..end]);
        pos = pos.saturating_add(clear).min(sample.len());

        let enc = enc as usize;
        let enc_end = pos.saturating_add(enc).min(sample.len());
        let enc_data = &sample[pos..enc_end];
        result.extend_from_slice(&decrypt_cbcs_pattern(
            enc_data,
            key,
            &iv,
            crypt_byte_block,
            skip_byte_block,
        ));
        pos = pos.saturating_add(enc).min(sample.len());
    }
    if pos < sample.len() {
        result.extend_from_slice(&sample[pos..]);
    }
    result
}

/// CBCS pattern decryption: crypt N blocks, skip M blocks, repeat.
/// The 0:0 pattern means whole-block full-sample encryption.
fn decrypt_cbcs_pattern(
    data: &[u8],
    key: &[u8],
    iv: &[u8; 16],
    crypt_blocks: u8,
    skip_blocks: u8,
) -> Vec<u8> {
    if data.is_empty() {
        return data.to_vec();
    }
    if crypt_blocks == 0 {
        if skip_blocks == 0 {
            return aes_cbc_decrypt_full_blocks(key, iv, data);
        }
        return data.to_vec();
    }

    let block_size = 16usize;
    let crypt_bytes = crypt_blocks as usize * block_size;
    let skip_bytes = skip_blocks as usize * block_size;

    // If skip=0, full block encryption
    if skip_bytes == 0 {
        return aes_cbc_decrypt_full_blocks(key, iv, data);
    }

    // Collect all encrypted blocks in order, tracking their positions
    let mut encrypted_blocks = Vec::new();
    let mut block_positions: Vec<(usize, usize)> = Vec::new(); // (orig_offset, length)
    let mut pos = 0usize;

    while pos < data.len() {
        // Encrypted portion
        let remaining = data.len() - pos;
        if remaining >= crypt_bytes {
            encrypted_blocks.extend_from_slice(&data[pos..pos + crypt_bytes]);
            block_positions.push((pos, crypt_bytes));
            pos += crypt_bytes;
        } else {
            let complete = (remaining / block_size) * block_size;
            if complete > 0 {
                encrypted_blocks.extend_from_slice(&data[pos..pos + complete]);
                block_positions.push((pos, complete));
            }
            break;
        }

        // Skip portion
        if data.len() - pos >= skip_bytes {
            pos += skip_bytes;
        } else {
            break;
        }
    }

    if encrypted_blocks.is_empty() {
        return data.to_vec();
    }

    // Decrypt all encrypted blocks as a continuous CBC stream
    let decrypted_blocks = aes_cbc_decrypt_full_blocks(key, iv, &encrypted_blocks);

    // Reconstruct output
    let mut result = data.to_vec();
    let mut dec_pos = 0usize;
    for (orig_pos, length) in &block_positions {
        result[*orig_pos..*orig_pos + length]
            .copy_from_slice(&decrypted_blocks[dec_pos..dec_pos + length]);
        dec_pos += length;
    }
    result
}

/// Decrypt complete 16-byte blocks with AES-CBC (leave trailing partial block unchanged).
fn aes_cbc_decrypt_full_blocks(key: &[u8], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    use aes::cipher::{block_padding::NoPadding, BlockDecryptMut, KeyIvInit};

    let complete = (data.len() / 16) * 16;
    if complete == 0 {
        return data.to_vec();
    }

    let mut result = data.to_vec();
    match key.len() {
        16 => {
            type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;
            if let Ok(cipher) = Aes128CbcDec::new_from_slices(key, iv) {
                if let Ok(out) = cipher.decrypt_padded_mut::<NoPadding>(&mut result[..complete]) {
                    let _ = out;
                }
            }
        }
        32 => {
            type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;
            if let Ok(cipher) = Aes256CbcDec::new_from_slices(key, iv) {
                if let Ok(out) = cipher.decrypt_padded_mut::<NoPadding>(&mut result[..complete]) {
                    let _ = out;
                }
            }
        }
        _ => {
            warn!("Unsupported AES key length: {}", key.len());
        }
    }
    result
}

// ---------------------------------------------------------------------------
// Streaming CENC decryption
// ---------------------------------------------------------------------------

/// Stream-decrypt a CENC-protected SegmentBase media file.
///
/// `init_bytes`     – The init segment (moov box, bytes 0..init_range_end).
/// `segment_stream` – Streaming bytes from the CDN (bytes init_range_end+1 to end).
/// `key_id` / `key` – Possibly comma-separated hex strings for multi-key DRM.
///
/// Returns a `Stream` that yields decrypted fMP4 chunks as each moof+mdat pair
/// is processed — the client (mpv/ffmpeg) can start decoding before the full
/// file is downloaded.
pub fn decrypt_segment_streaming<S>(
    init_bytes: bytes::Bytes,
    segment_stream: S,
    key_id: String,
    key: String,
    // When true (no separate EXT-X-MAP), emit the processed moov/ftyp as the
    // first chunk so the player receives a self-contained fMP4 stream.
    include_init: bool,
) -> impl futures::Stream<Item = Result<bytes::Bytes, crate::error::AppError>>
where
    S: futures::Stream<Item = Result<bytes::Bytes, crate::error::AppError>>,
{
    use crate::error::AppError;
    use futures::StreamExt;

    let key_map = crate::drm::clearkey::build_key_map_from_hex(&key_id, &key);

    async_stream::stream! {
        if key_map.is_empty() {
            yield Err(AppError::Drm("No valid key/key_id pairs provided for streaming".to_string()));
            return;
        }

        let mut decrypter = Mp4Decrypter::new(key_map);

        if include_init {
            // process_init_only both primes the decrypter state AND strips the
            // encryption boxes from moov.  Emit the cleaned init bytes first so
            // the player has context before any moof/mdat arrives.
            let cleaned_init = decrypter.process_init_only(&init_bytes);
            yield Ok(bytes::Bytes::from(cleaned_init));
        } else {
            // Init sent separately (EXT-X-MAP) — only prime the decrypter state.
            decrypter.init_from_segment(&init_bytes);
        }

        // Rolling byte buffer for partial box data.
        let mut buf: Vec<u8> = Vec::new();

        // Current box we are accumulating.
        let mut cur_type: Option<[u8; 4]> = None;
        let mut cur_body: Vec<u8> = Vec::new();
        let mut cur_body_remaining: usize = 0;

        let mut stream = std::pin::pin!(segment_stream);

        'outer: loop {
            // ----------------------------------------------------------------
            // Process as many complete boxes as possible from `buf`.
            // ----------------------------------------------------------------
            loop {
                if cur_type.is_none() {
                    // Need at least 8 bytes to read the standard box header.
                    if buf.len() < 8 {
                        break;
                    }
                    let size_u32 = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
                    let btype: [u8; 4] = [buf[4], buf[5], buf[6], buf[7]];

                    let (header_len, body_len) = if size_u32 == 1 {
                        // 64-bit extended size in the next 8 bytes.
                        if buf.len() < 16 {
                            break; // wait for more data
                        }
                        let ext = u64::from_be_bytes(
                            buf[8..16].try_into().unwrap_or([0; 8]),
                        ) as usize;
                        (16usize, ext.saturating_sub(16))
                    } else if size_u32 == 0 {
                        // Box extends to the end of the stream.
                        // Pass through the header and let the rest fall
                        // through unchanged at the end of the outer loop.
                        let hdr = buf[..8].to_vec();
                        buf.drain(..8);
                        yield Ok(bytes::Bytes::from(hdr));
                        // Drain any already-buffered bytes.
                        if !buf.is_empty() {
                            yield Ok(bytes::Bytes::from(std::mem::take(&mut buf)));
                        }
                        // Forward the rest of the stream unmodified.
                        while let Some(chunk) = stream.next().await {
                            match chunk {
                                Ok(c) => yield Ok(c),
                                Err(e) => { yield Err(e); return; }
                            }
                        }
                        return;
                    } else {
                        (8usize, (size_u32 as usize).saturating_sub(8))
                    };

                    buf.drain(..header_len);
                    cur_type = Some(btype);
                    cur_body_remaining = body_len;
                    cur_body.clear();
                }

                // Accumulate body bytes from the buffer.
                let take = buf.len().min(cur_body_remaining);
                if take > 0 {
                    cur_body.extend_from_slice(&buf[..take]);
                    buf.drain(..take);
                    cur_body_remaining -= take;
                }

                if cur_body_remaining > 0 {
                    break; // need more incoming data
                }

                // ----------------------------------------------------------------
                // Box is complete.  Process it.
                // ----------------------------------------------------------------
                let btype = cur_type.take().unwrap();
                let atom = Mp4Atom::new(btype, std::mem::take(&mut cur_body));

                // Drop sidx: its byte-offset references point to the original
                // encrypted stream and become incorrect after senc/saiz/saio
                // stripping. Omitting it lets the demuxer fall back to scanning
                // moof boxes sequentially, which is always correct.
                if &btype == b"sidx" {
                    continue;
                }

                let output = match &btype {
                    b"moof" => decrypter.process_moof_atom(&atom),
                    b"mdat" => decrypter.decrypt_mdat_atom(&atom),
                    _ => atom, // styp, free, etc. — pass through unchanged
                };
                if decrypter.overlapping_runs {
                    yield Err(AppError::Drm(OVERLAPPING_RUNS.to_string()));
                    return;
                }

                yield Ok(bytes::Bytes::from(output.pack()));
            }

            // ----------------------------------------------------------------
            // Read the next chunk from the upstream CDN.
            // ----------------------------------------------------------------
            match stream.next().await {
                Some(Ok(chunk)) => buf.extend_from_slice(&chunk),
                Some(Err(e)) => {
                    yield Err(e);
                    return;
                }
                None => {
                    // Stream finished.  If a box was still partially buffered,
                    // log a warning (the content is probably corrupt/truncated).
                    if cur_type.is_some() || cur_body_remaining > 0 {
                        tracing::warn!(
                            "CENC stream ended with partial box: {} bytes buffered, {} body remaining",
                            buf.len(), cur_body_remaining,
                        );
                    }
                    break 'outer;
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Public entry points (mirrors Python module-level functions)
// ---------------------------------------------------------------------------

/// Decrypt a CENC-protected segment.
///
/// `key_id` and `key` may be comma-separated hex strings for multi-key DRM.
pub fn decrypt_segment(
    init_segment: &[u8],
    segment_content: &[u8],
    key_id: &str,
    key: &str,
    include_init: bool,
) -> Result<Vec<u8>, String> {
    let key_map = crate::drm::clearkey::build_key_map_from_hex(key_id, key);
    if key_map.is_empty() {
        return Err("No valid key/key_id pairs provided".to_string());
    }
    let mut decrypter = Mp4Decrypter::new(key_map);
    let mut combined = Vec::with_capacity(init_segment.len() + segment_content.len());
    combined.extend_from_slice(init_segment);
    combined.extend_from_slice(segment_content);
    let out = decrypter.decrypt_segment(&combined, include_init);
    if decrypter.overlapping_runs {
        return Err(OVERLAPPING_RUNS.to_string());
    }
    Ok(out)
}

/// Strip encryption boxes from an init segment (for EXT-X-MAP use).
pub fn process_drm_init_segment(
    init_segment: &[u8],
    key_id: &str,
    key: &str,
) -> Result<Vec<u8>, String> {
    let key_map = crate::drm::clearkey::build_key_map_from_hex(key_id, key);
    if key_map.is_empty() {
        return Err("No valid key/key_id pairs provided".to_string());
    }
    let mut decrypter = Mp4Decrypter::new(key_map);
    Ok(decrypter.process_init_only(init_segment))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_info(iv: Vec<u8>, sub_samples: Vec<(u16, u32)>) -> SampleInfo {
        SampleInfo {
            is_encrypted: true,
            iv,
            sub_samples,
        }
    }

    fn atom(atom_type: &[u8; 4], data: Vec<u8>) -> Vec<u8> {
        Mp4Atom::new(*atom_type, data).pack()
    }

    #[test]
    fn test_modify_trun_extreme_data_offset_no_panic() {
        let mut decrypter = Mp4Decrypter::new(HashMap::new());
        decrypter.total_encryption_overhead = 1;
        let mut data = vec![0u8; 12];
        data[3] = 1; // data-offset-present flag
        data[8..12].copy_from_slice(&i32::MIN.to_be_bytes());
        let out = decrypter.modify_trun(&Mp4Atom::new(*b"trun", data));
        assert_eq!(out.data.len(), 12);
    }

    #[test]
    fn test_decrypt_mdat_multi_track_offset_span_no_panic() {
        let mut decrypter = Mp4Decrypter::new(HashMap::new());
        let track = |data_offset: i32| TrackInfo {
            data_offset,
            sample_sizes: Vec::new(),
            runs: Vec::new(),
            sample_info: vec![sample_info(vec![0u8; 8], Vec::new())],
            key: Some(vec![0u8; 16]),
            default_sample_size: 0,
            crypt_byte_block: 1,
            skip_byte_block: 9,
            constant_iv: None,
        };
        decrypter.track_infos = vec![track(i32::MAX), track(i32::MIN)];
        let mdat = Mp4Atom::new(*b"mdat", vec![0u8; 16]);
        let out = decrypter.decrypt_mdat_multi_track(&mdat);
        assert_eq!(out.data.len(), 16);
    }

    #[test]
    fn test_process_trak_empty_tkhd_keeps_track_id() {
        let mut decrypter = Mp4Decrypter::new(HashMap::new());
        decrypter.current_track_id = 7;
        let tkhd = Mp4Atom::new(*b"tkhd", Vec::new());
        let trak = Mp4Atom::new(*b"trak", tkhd.pack());
        let out = decrypter.process_trak(&trak);
        assert_eq!(decrypter.current_track_id, 7);
        assert_eq!(out.data, trak.data);
    }

    #[test]
    fn test_decrypt_sample_oversize_subsamples_no_panic() {
        let key = [0x11u8; 16];
        let sample: Vec<u8> = (0..32).map(|i| (i * 7 + 3) as u8).collect();
        let scenarios = [
            vec![(10u16, 100u32)],
            vec![(100, 10)],
            vec![(u16::MAX, u32::MAX)],
            vec![(4, 16), (u16::MAX, u32::MAX)],
        ];
        for subsamples in scenarios {
            let info = sample_info(vec![0u8; 16], subsamples.clone());
            let out = decrypt_sample_cenc(&sample, &info, &key);
            assert_eq!(out.len(), sample.len());
            let out = decrypt_sample_cbc1(&sample, &info, &key);
            assert_eq!(out.len(), sample.len());
            let out = decrypt_sample_cbcs(&sample, &info, &key, 1, 1, None);
            assert_eq!(out.len(), sample.len());
        }
    }

    #[test]
    fn test_decrypt_sample_valid_subsamples_unchanged() {
        let key = [0x11u8; 16];
        let iv = [0x22u8; 16];
        let sample: Vec<u8> = (0..48).map(|i| (i * 5 + 1) as u8).collect();

        // CENC: 4 clear, 16 encrypted, 8 clear, 8 encrypted, 12 remaining.
        let cenc_info = sample_info(iv.to_vec(), vec![(4, 16), (8, 8)]);
        let cenc_out = decrypt_sample_cenc(&sample, &cenc_info, &key);
        assert_eq!(cenc_out.len(), sample.len());
        assert_eq!(&cenc_out[0..4], &sample[0..4]);
        assert_eq!(
            &cenc_out[4..20],
            aes_ctr_decrypt_with_offset(&key, &iv, &sample[4..20], 0).as_slice()
        );
        assert_eq!(&cenc_out[20..28], &sample[20..28]);
        let mut encrypted_concat = Vec::new();
        encrypted_concat.extend_from_slice(&sample[4..20]);
        encrypted_concat.extend_from_slice(&sample[28..36]);
        encrypted_concat.extend_from_slice(&sample[36..48]);
        let decrypted_concat = aes_ctr_decrypt(&key, &iv, &encrypted_concat);
        assert_eq!(&cenc_out[28..36], &decrypted_concat[16..24]);
        assert_eq!(&cenc_out[36..48], &decrypted_concat[24..36]);

        // CBC1: 4 clear, 16 encrypted, 28 remaining copied verbatim.
        let cbc1_info = sample_info(iv.to_vec(), vec![(4, 16)]);
        let cbc1_out = decrypt_sample_cbc1(&sample, &cbc1_info, &key);
        assert_eq!(cbc1_out.len(), sample.len());
        assert_eq!(&cbc1_out[0..4], &sample[0..4]);
        assert_eq!(
            &cbc1_out[4..20],
            aes_cbc_decrypt_full_blocks(&key, &iv, &sample[4..20]).as_slice()
        );
        assert_eq!(&cbc1_out[20..48], &sample[20..48]);

        // CBCS: 4 clear, 20 pattern-encrypted, 24 remaining copied verbatim.
        let cbcs_info = sample_info(iv.to_vec(), vec![(4, 20)]);
        let cbcs_out = decrypt_sample_cbcs(&sample, &cbcs_info, &key, 1, 1, None);
        assert_eq!(cbcs_out.len(), sample.len());
        assert_eq!(&cbcs_out[0..4], &sample[0..4]);
        assert_eq!(
            &cbcs_out[4..24],
            decrypt_cbcs_pattern(&sample[4..24], &key, &iv, 1, 1).as_slice()
        );
        assert_eq!(&cbcs_out[24..48], &sample[24..48]);
    }

    #[test]
    fn test_process_trun_huge_sample_count() {
        let mut decrypter = Mp4Decrypter::new(HashMap::new());

        // No per-sample size field: must not push anything for 0xFFFFFFFF samples.
        let mut data = Vec::new();
        data.extend_from_slice(&0u32.to_be_bytes());
        data.extend_from_slice(&u32::MAX.to_be_bytes());
        let (count, offset) = decrypter.process_trun(&Mp4Atom::new(*b"trun", data));
        assert_eq!(count, u32::MAX);
        assert_eq!(offset, 0);
        assert!(decrypter.trun_sample_sizes.is_empty());

        // Size field present but only two entries of sample data.
        let mut data = Vec::new();
        data.extend_from_slice(&0x000200u32.to_be_bytes());
        data.extend_from_slice(&u32::MAX.to_be_bytes());
        data.extend_from_slice(&11u32.to_be_bytes());
        data.extend_from_slice(&22u32.to_be_bytes());
        let (count, offset) = decrypter.process_trun(&Mp4Atom::new(*b"trun", data));
        assert_eq!(count, u32::MAX);
        assert_eq!(offset, 0);
        assert_eq!(decrypter.trun_sample_sizes, vec![11, 22]);
    }

    #[test]
    fn test_parse_senc_constant_iv_huge_count_is_capped() {
        let mut decrypter = Mp4Decrypter::new(HashMap::new());
        decrypter.encryption_scheme = EncScheme::Cbcs;
        decrypter.constant_iv = Some(vec![1, 2, 3, 4, 5, 6, 7, 8]);

        let mut data = Vec::new();
        data.extend_from_slice(&0u32.to_be_bytes());
        data.extend_from_slice(&u32::MAX.to_be_bytes());
        let samples = decrypter.parse_senc(&Mp4Atom::new(*b"senc", data), u32::MAX);
        assert_eq!(samples.len() as u32, MAX_SENC_SAMPLES);

        // Subsample flag set with no subsample data: stop immediately.
        let mut data = Vec::new();
        data.extend_from_slice(&0x000002u32.to_be_bytes());
        data.extend_from_slice(&u32::MAX.to_be_bytes());
        let samples = decrypter.parse_senc(&Mp4Atom::new(*b"senc", data), u32::MAX);
        assert!(samples.is_empty());
    }

    fn build_init_and_segment() -> (String, String, Vec<u8>, Vec<u8>) {
        let kid = [0x11u8; 16];
        let mut tkhd_data = vec![0u8; 16];
        tkhd_data[12..16].copy_from_slice(&1u32.to_be_bytes());

        let mut tenc_data = vec![0u8; 24];
        tenc_data[7] = 8;
        tenc_data[8..24].copy_from_slice(&kid);
        let tenc = atom(b"tenc", tenc_data);
        let schi = atom(b"schi", tenc);
        let mut schm_data = vec![0u8; 4];
        schm_data.extend_from_slice(b"cenc");
        let schm = atom(b"schm", schm_data);
        let frma = atom(b"frma", b"mp4a".to_vec());
        let mut sinf_data = frma;
        sinf_data.extend_from_slice(&schm);
        sinf_data.extend_from_slice(&schi);
        let sinf = atom(b"sinf", sinf_data);

        let mut entry_data = vec![0u8; 28];
        entry_data.extend_from_slice(&sinf);
        let entry = atom(b"enca", entry_data);

        let mut stsd_data = vec![0u8; 8];
        stsd_data[4..8].copy_from_slice(&1u32.to_be_bytes());
        stsd_data.extend_from_slice(&entry);
        let stsd = atom(b"stsd", stsd_data);
        let stbl = atom(b"stbl", stsd);
        let minf = atom(b"minf", stbl);
        let mdia = atom(b"mdia", minf);

        let mut trak_data = atom(b"tkhd", tkhd_data);
        trak_data.extend_from_slice(&mdia);
        let trak = atom(b"trak", trak_data);
        let moov = atom(b"moov", trak);
        let ftyp = atom(b"ftyp", b"isom\0\0\0\0isom".to_vec());
        let mut init = ftyp;
        init.extend_from_slice(&moov);

        let mut tfhd_data = vec![0u8; 8];
        tfhd_data[4..8].copy_from_slice(&1u32.to_be_bytes());
        let tfhd = atom(b"tfhd", tfhd_data);
        let trun_data = vec![
            0x00, 0x00, 0x02, 0x01, // flags: data-offset + sample-size
            0x00, 0x00, 0x00, 0x01, // sample_count
            0x00, 0x00, 0x00, 0x00, // data_offset
            0x00, 0x00, 0x00, 0x20, // sample_size = 32
        ];
        let trun = atom(b"trun", trun_data);
        let mut senc_data = Vec::new();
        senc_data.extend_from_slice(&0u32.to_be_bytes());
        senc_data.extend_from_slice(&1u32.to_be_bytes());
        senc_data.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let senc = atom(b"senc", senc_data);
        let mut traf_data = tfhd;
        traf_data.extend_from_slice(&trun);
        traf_data.extend_from_slice(&senc);
        let traf = atom(b"traf", traf_data);
        let moof = atom(b"moof", traf);

        let mut sidx_data = vec![0u8; 44];
        sidx_data[32..36].copy_from_slice(&100u32.to_be_bytes());
        let sidx = atom(b"sidx", sidx_data);

        let mdat_data: Vec<u8> = (0..32).map(|i| (i * 3) as u8).collect();
        let mdat = atom(b"mdat", mdat_data);

        let mut segment = sidx;
        segment.extend_from_slice(&moof);
        segment.extend_from_slice(&mdat);

        ("11".repeat(16), "22".repeat(16), init, segment)
    }

    #[test]
    fn test_decrypt_segment_truncation_and_mutation_sweep() {
        let (key_id, key, init, segment) = build_init_and_segment();
        assert!(
            decrypt_segment(&init, &segment, &key_id, &key, true).is_ok(),
            "valid hand-built segment must decrypt"
        );

        let mut combined = init.clone();
        combined.extend_from_slice(&segment);

        for len in 0..=combined.len() {
            let (init_part, segment_part) = if len <= init.len() {
                (&combined[..len], &combined[0..0])
            } else {
                (&combined[..init.len()], &combined[init.len()..len])
            };
            let _ = decrypt_segment(init_part, segment_part, &key_id, &key, true);
        }

        for i in 0..combined.len() {
            for value in [0x00u8, 0xFFu8] {
                let mut mutated = combined.clone();
                mutated[i] = value;
                let (init_part, segment_part) = mutated.split_at(init.len());
                let _ = decrypt_segment(init_part, segment_part, &key_id, &key, true);
            }
        }
    }

    fn build_test_trak(
        track_id: u32,
        scheme: &[u8; 4],
        iv_size: u8,
        pattern: Option<(u8, u8)>,
        constant_iv: Option<&[u8]>,
    ) -> Vec<u8> {
        let kid = [0x11u8; 16];
        let mut tkhd_data = vec![0u8; 16];
        tkhd_data[12..16].copy_from_slice(&track_id.to_be_bytes());

        let mut tenc_data = vec![0u8; 24];
        if let Some((crypt, skip)) = pattern {
            tenc_data[0] = 1;
            tenc_data[5] = (crypt << 4) | skip;
        }
        tenc_data[7] = iv_size;
        tenc_data[8..24].copy_from_slice(&kid);
        if let Some(civ) = constant_iv {
            tenc_data.push(civ.len() as u8);
            tenc_data.extend_from_slice(civ);
        }
        let tenc = atom(b"tenc", tenc_data);
        let schi = atom(b"schi", tenc);
        let mut schm_data = vec![0u8; 4];
        schm_data.extend_from_slice(scheme);
        let schm = atom(b"schm", schm_data);
        let frma = atom(b"frma", b"mp4a".to_vec());
        let mut sinf_data = frma;
        sinf_data.extend_from_slice(&schm);
        sinf_data.extend_from_slice(&schi);
        let sinf = atom(b"sinf", sinf_data);

        let mut entry_data = vec![0u8; 28];
        entry_data.extend_from_slice(&sinf);
        let entry = atom(b"enca", entry_data);
        let mut stsd_data = vec![0u8; 8];
        stsd_data[4..8].copy_from_slice(&1u32.to_be_bytes());
        stsd_data.extend_from_slice(&entry);
        let stsd = atom(b"stsd", stsd_data);
        let stbl = atom(b"stbl", stsd);
        let minf = atom(b"minf", stbl);
        let mdia = atom(b"mdia", minf);
        let mut trak_data = atom(b"tkhd", tkhd_data);
        trak_data.extend_from_slice(&mdia);
        atom(b"trak", trak_data)
    }

    fn build_test_init(
        scheme: &[u8; 4],
        iv_size: u8,
        pattern: Option<(u8, u8)>,
        constant_iv: Option<&[u8]>,
    ) -> Vec<u8> {
        let trak = build_test_trak(1, scheme, iv_size, pattern, constant_iv);
        let moov = atom(b"moov", trak);
        let mut init = atom(b"ftyp", b"isom\0\0\0\0isom".to_vec());
        init.extend_from_slice(&moov);
        init
    }

    /// Track id, scheme, per-sample IV size, crypt/skip pattern, constant IV.
    type TestTrack<'a> = (u32, &'a [u8; 4], u8, Option<(u8, u8)>, Option<&'a [u8]>);

    fn build_test_init_two_tracks(track1: TestTrack<'_>, track2: TestTrack<'_>) -> Vec<u8> {
        let mut moov_data = build_test_trak(track1.0, track1.1, track1.2, track1.3, track1.4);
        moov_data.extend_from_slice(&build_test_trak(
            track2.0, track2.1, track2.2, track2.3, track2.4,
        ));
        let moov = atom(b"moov", moov_data);
        let mut init = atom(b"ftyp", b"isom\0\0\0\0isom".to_vec());
        init.extend_from_slice(&moov);
        init
    }

    fn build_sized_traf(
        track_id: u32,
        data_offset: i32,
        sample_sizes: &[u32],
        senc_data: Vec<u8>,
    ) -> Vec<u8> {
        let mut tfhd_data = vec![0u8; 8];
        tfhd_data[4..8].copy_from_slice(&track_id.to_be_bytes());
        let mut trun_data = Vec::new();
        trun_data.extend_from_slice(&0x000201u32.to_be_bytes());
        trun_data.extend_from_slice(&(sample_sizes.len() as u32).to_be_bytes());
        trun_data.extend_from_slice(&data_offset.to_be_bytes());
        for size in sample_sizes {
            trun_data.extend_from_slice(&size.to_be_bytes());
        }
        let mut traf_data = atom(b"tfhd", tfhd_data);
        traf_data.extend_from_slice(&atom(b"trun", trun_data));
        traf_data.extend_from_slice(&atom(b"senc", senc_data));
        atom(b"traf", traf_data)
    }

    fn build_iv_senc(ivs: &[[u8; 8]]) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&0u32.to_be_bytes());
        data.extend_from_slice(&(ivs.len() as u32).to_be_bytes());
        for iv in ivs {
            data.extend_from_slice(iv);
        }
        data
    }

    fn build_iv16_senc(ivs: &[[u8; 16]]) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&0u32.to_be_bytes());
        data.extend_from_slice(&(ivs.len() as u32).to_be_bytes());
        for iv in ivs {
            data.extend_from_slice(iv);
        }
        data
    }

    fn build_constant_iv_senc(count: u32) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&0u32.to_be_bytes());
        data.extend_from_slice(&count.to_be_bytes());
        data
    }

    fn encrypt_ctr_sample(key: &[u8], iv: &[u8; 8], data: &[u8]) -> Vec<u8> {
        use aes::cipher::{KeyIvInit, StreamCipher};
        type Aes128Ctr = ctr::Ctr128BE<aes::Aes128>;
        let mut full_iv = [0u8; 16];
        full_iv[..8].copy_from_slice(iv);
        let mut buf = data.to_vec();
        let mut cipher = Aes128Ctr::new_from_slices(key, &full_iv).expect("valid key/iv");
        cipher.apply_keystream(&mut buf);
        buf
    }

    fn encrypt_cbc_full_blocks(key: &[u8], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
        use aes::cipher::{block_padding::NoPadding, BlockEncryptMut, KeyIvInit};
        let complete = (data.len() / 16) * 16;
        let mut result = data.to_vec();
        if complete == 0 {
            return result;
        }
        type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
        let cipher = Aes128CbcEnc::new_from_slices(key, iv).expect("valid key/iv");
        cipher
            .encrypt_padded_mut::<NoPadding>(&mut result[..complete], complete)
            .expect("full block encrypt");
        result
    }

    fn encrypt_cbcs_pattern(
        plain: &[u8],
        key: &[u8],
        iv: &[u8; 16],
        crypt_blocks: u8,
        skip_blocks: u8,
    ) -> Vec<u8> {
        if plain.is_empty() {
            return plain.to_vec();
        }
        if crypt_blocks == 0 && skip_blocks == 0 {
            return encrypt_cbc_full_blocks(key, iv, plain);
        }
        if crypt_blocks == 0 {
            return plain.to_vec();
        }
        let block_size = 16usize;
        let crypt_bytes = crypt_blocks as usize * block_size;
        let skip_bytes = skip_blocks as usize * block_size;
        if skip_bytes == 0 {
            return encrypt_cbc_full_blocks(key, iv, plain);
        }

        let mut encrypted_plain = Vec::new();
        let mut block_positions: Vec<(usize, usize)> = Vec::new();
        let mut pos = 0usize;
        while pos < plain.len() {
            let remaining = plain.len() - pos;
            if remaining >= crypt_bytes {
                encrypted_plain.extend_from_slice(&plain[pos..pos + crypt_bytes]);
                block_positions.push((pos, crypt_bytes));
                pos += crypt_bytes;
            } else {
                let complete = (remaining / block_size) * block_size;
                if complete > 0 {
                    encrypted_plain.extend_from_slice(&plain[pos..pos + complete]);
                    block_positions.push((pos, complete));
                }
                break;
            }
            if plain.len() - pos >= skip_bytes {
                pos += skip_bytes;
            } else {
                break;
            }
        }
        if encrypted_plain.is_empty() {
            return plain.to_vec();
        }

        let encrypted = encrypt_cbc_full_blocks(key, iv, &encrypted_plain);
        let mut result = plain.to_vec();
        let mut enc_pos = 0usize;
        for (orig_pos, length) in block_positions {
            result[orig_pos..orig_pos + length]
                .copy_from_slice(&encrypted[enc_pos..enc_pos + length]);
            enc_pos += length;
        }
        result
    }

    fn output_mdats(out: &[u8]) -> Vec<Vec<u8>> {
        let mut parser = Mp4Parser::new(out.to_vec());
        parser
            .list_atoms()
            .into_iter()
            .filter(|a| a.atom_type == *b"mdat")
            .map(|a| a.data)
            .collect()
    }

    #[test]
    fn test_parse_senc_constant_iv_budget_shared_across_moof_trafs() {
        let mut decrypter = Mp4Decrypter::new(HashMap::new());
        decrypter.encryption_scheme = EncScheme::Cbcs;
        decrypter.constant_iv = Some(vec![0u8; 8]);

        let mut moof_data = Vec::new();
        for _ in 0..200 {
            let mut tfhd_data = vec![0u8; 8];
            tfhd_data[4..8].copy_from_slice(&1u32.to_be_bytes());
            let mut trun_data = Vec::new();
            trun_data.extend_from_slice(&0u32.to_be_bytes());
            trun_data.extend_from_slice(&u32::MAX.to_be_bytes());
            let mut traf_data = atom(b"tfhd", tfhd_data);
            traf_data.extend_from_slice(&atom(b"trun", trun_data));
            traf_data.extend_from_slice(&atom(b"senc", build_constant_iv_senc(u32::MAX)));
            moof_data.extend_from_slice(&atom(b"traf", traf_data));
        }
        let moof = Mp4Atom::new(*b"moof", moof_data);
        let _ = decrypter.process_moof(&moof);

        let stored: usize = decrypter
            .track_infos
            .iter()
            .map(|t| t.sample_info.len())
            .sum();
        assert_eq!(decrypter.track_infos.len(), 200);
        assert_eq!(stored, MAX_SENC_SAMPLES as usize);
    }

    #[test]
    fn test_parse_senc_constant_iv_bounded_by_trun_sample_count() {
        let mut decrypter = Mp4Decrypter::new(HashMap::new());
        decrypter.encryption_scheme = EncScheme::Cbcs;
        decrypter.constant_iv = Some(vec![0u8; 8]);

        let mut tfhd_data = vec![0u8; 8];
        tfhd_data[4..8].copy_from_slice(&1u32.to_be_bytes());
        let mut trun_data = Vec::new();
        trun_data.extend_from_slice(&0u32.to_be_bytes());
        trun_data.extend_from_slice(&5u32.to_be_bytes());
        let mut traf_data = atom(b"tfhd", tfhd_data);
        traf_data.extend_from_slice(&atom(b"trun", trun_data));
        traf_data.extend_from_slice(&atom(b"senc", build_constant_iv_senc(u32::MAX)));
        let moof = Mp4Atom::new(*b"moof", atom(b"traf", traf_data));
        let _ = decrypter.process_moof(&moof);

        let stored: usize = decrypter
            .track_infos
            .iter()
            .map(|t| t.sample_info.len())
            .sum::<usize>()
            + decrypter.current_sample_info.len();
        assert_eq!(stored, 5);
        assert_eq!(decrypter.current_sample_info.len(), 5);
    }

    #[test]
    fn test_decrypt_segment_over_100k_per_sample_ivs() {
        let init = build_test_init(b"cenc", 8, None, None);
        let key_id = "11".repeat(16);
        let key_hex = "22".repeat(16);
        let key = [0x22u8; 16];
        let sample_count = 100_001usize;
        let sample_size = 16usize;
        let variants: Vec<([u8; 8], Vec<u8>, Vec<u8>)> = (0..256u64)
            .map(|v| {
                let iv = (v + 1).to_be_bytes();
                let sample: Vec<u8> = (0..sample_size)
                    .map(|k| (((v as usize * sample_size + k) * 7 + 3) & 0xFF) as u8)
                    .collect();
                let encrypted = encrypt_ctr_sample(&key, &iv, &sample);
                (iv, sample, encrypted)
            })
            .collect();
        let mut plain = Vec::with_capacity(sample_count * sample_size);
        let mut ciphertext = Vec::with_capacity(sample_count * sample_size);
        let mut senc_data = Vec::new();
        senc_data.extend_from_slice(&0u32.to_be_bytes());
        senc_data.extend_from_slice(&(sample_count as u32).to_be_bytes());
        for i in 0..sample_count {
            let (iv, sample, encrypted) = &variants[i % variants.len()];
            senc_data.extend_from_slice(iv);
            plain.extend_from_slice(sample);
            ciphertext.extend_from_slice(encrypted);
        }

        let sample_sizes = vec![sample_size as u32; sample_count];
        let traf = build_sized_traf(1, 0, &sample_sizes, senc_data);
        let mut segment = atom(b"moof", traf);
        segment.extend_from_slice(&atom(b"mdat", ciphertext));

        let out = decrypt_segment(&init, &segment, &key_id, &key_hex, false)
            .expect("segment must decrypt");
        let mdats = output_mdats(&out);
        assert_eq!(mdats.len(), 1);
        assert_eq!(mdats[0], plain);
    }

    #[test]
    fn test_decrypt_segment_multi_traf_cenc_matches_plaintext() {
        let init = build_test_init(b"cenc", 8, None, None);
        let key_id = "11".repeat(16);
        let key_hex = "22".repeat(16);
        let key = [0x22u8; 16];

        let plain1: Vec<u8> = (0..48).map(|i| (i * 3 + 1) as u8).collect();
        let plain2: Vec<u8> = (0..32).map(|i| (i * 5 + 7) as u8).collect();
        let ivs1 = [[1u8, 2, 3, 4, 5, 6, 7, 8], [9, 10, 11, 12, 13, 14, 15, 16]];
        let iv2 = [17u8, 18, 19, 20, 21, 22, 23, 24];

        let mut ciphertext = Vec::new();
        ciphertext.extend_from_slice(&encrypt_ctr_sample(&key, &ivs1[0], &plain1[0..20]));
        ciphertext.extend_from_slice(&encrypt_ctr_sample(&key, &ivs1[1], &plain1[20..48]));
        ciphertext.extend_from_slice(&encrypt_ctr_sample(&key, &iv2, &plain2));

        let traf1 = build_sized_traf(1, 0, &[20, 28], build_iv_senc(&ivs1));
        let traf2 = build_sized_traf(1, 48, &[32], build_iv_senc(&[iv2]));
        let mut moof_data = traf1;
        moof_data.extend_from_slice(&traf2);
        let mut segment = atom(b"moof", moof_data);
        segment.extend_from_slice(&atom(b"mdat", ciphertext));

        let out = decrypt_segment(&init, &segment, &key_id, &key_hex, false)
            .expect("segment must decrypt");
        let mdats = output_mdats(&out);
        let mut expected = plain1;
        expected.extend_from_slice(&plain2);
        assert_eq!(mdats, vec![expected]);
    }

    #[test]
    fn test_decrypt_segment_multi_moof_cenc_matches_plaintext() {
        let init = build_test_init(b"cenc", 8, None, None);
        let key_id = "11".repeat(16);
        let key_hex = "22".repeat(16);
        let key = [0x22u8; 16];

        let plain_a: Vec<u8> = (0..32).map(|i| (i * 9 + 2) as u8).collect();
        let plain_b: Vec<u8> = (0..48).map(|i| (i * 11 + 5) as u8).collect();
        let iv_a = [31u8, 32, 33, 34, 35, 36, 37, 38];
        let iv_b = [41u8, 42, 43, 44, 45, 46, 47, 48];

        let traf_a = build_sized_traf(1, 0, &[32], build_iv_senc(&[iv_a]));
        let mut segment = atom(b"moof", traf_a);
        segment.extend_from_slice(&atom(b"mdat", encrypt_ctr_sample(&key, &iv_a, &plain_a)));

        let traf_b = build_sized_traf(1, 0, &[48], build_iv_senc(&[iv_b]));
        segment.extend_from_slice(&atom(b"moof", traf_b));
        segment.extend_from_slice(&atom(b"mdat", encrypt_ctr_sample(&key, &iv_b, &plain_b)));

        let out = decrypt_segment(&init, &segment, &key_id, &key_hex, false)
            .expect("segment must decrypt");
        let mdats = output_mdats(&out);
        assert_eq!(mdats, vec![plain_a, plain_b]);
    }

    #[test]
    fn test_decrypt_segment_multi_moof_cbcs_matches_plaintext() {
        let civ = [0x40u8, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47];
        let init = build_test_init(b"cbcs", 0, Some((1, 1)), Some(&civ));
        let key_id = "11".repeat(16);
        let key_hex = "22".repeat(16);
        let key = [0x22u8; 16];
        let mut iv = [0u8; 16];
        iv[..civ.len()].copy_from_slice(&civ);

        let plain_a: Vec<u8> = (0..32).map(|i| (i * 13 + 4) as u8).collect();
        let plain_b: Vec<u8> = (0..48).map(|i| (i * 17 + 6) as u8).collect();
        let plain_c: Vec<u8> = (0..32).map(|i| (i * 19 + 8) as u8).collect();
        let plain_d: Vec<u8> = (0..16).map(|i| (i * 23 + 10) as u8).collect();
        let enc = |p: &[u8]| encrypt_cbcs_pattern(p, &key, &iv, 1, 1);

        let mut mdat1 = enc(&plain_a);
        mdat1.extend_from_slice(&enc(&plain_b));
        let traf1 = build_sized_traf(1, 0, &[32], build_constant_iv_senc(1));
        let traf2 = build_sized_traf(1, 32, &[48], build_constant_iv_senc(1));
        let mut moof1_data = traf1;
        moof1_data.extend_from_slice(&traf2);
        let mut segment = atom(b"moof", moof1_data);
        segment.extend_from_slice(&atom(b"mdat", mdat1));

        let mut mdat2 = enc(&plain_c);
        mdat2.extend_from_slice(&enc(&plain_d));
        let traf3 = build_sized_traf(1, 0, &[32, 16], build_constant_iv_senc(2));
        segment.extend_from_slice(&atom(b"moof", traf3));
        segment.extend_from_slice(&atom(b"mdat", mdat2));

        let out = decrypt_segment(&init, &segment, &key_id, &key_hex, false)
            .expect("segment must decrypt");
        let mdats = output_mdats(&out);
        let mut expected1 = plain_a;
        expected1.extend_from_slice(&plain_b);
        let mut expected2 = plain_c;
        expected2.extend_from_slice(&plain_d);
        assert_eq!(mdats, vec![expected1, expected2]);
    }

    #[test]
    fn test_streaming_constant_iv_cbcs_refills_budget_past_250k_samples() {
        let civ = [0x40u8, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47];
        // Pattern 0 keeps this 250k-sample refill test focused on budget and
        // sample bookkeeping; crypto coverage lives in the other CBCS tests.
        let init = build_test_init(b"cbcs", 0, Some((0, 0)), Some(&civ));
        let key = [0x22u8; 16];
        let mut key_map = HashMap::new();
        key_map.insert([0x11u8; 16].to_vec(), key.to_vec());
        let mut decrypter = Mp4Decrypter::new(key_map);
        decrypter.init_from_segment(&init);
        let mut iv = [0u8; 16];
        iv[..civ.len()].copy_from_slice(&civ);

        let total_samples = 250_001usize;
        let samples_per_moof = 1000usize;
        let sample_size = 16usize;
        let variants: Vec<(Vec<u8>, Vec<u8>)> = (0..256usize)
            .map(|v| {
                let plain: Vec<u8> = (0..sample_size)
                    .map(|k| ((v * 13 + k * 7 + 3) & 0xFF) as u8)
                    .collect();
                let encrypted = encrypt_cbcs_pattern(&plain, &key, &iv, 0, 0);
                (plain, encrypted)
            })
            .collect();
        let mut done = 0usize;
        while done < total_samples {
            let count = (total_samples - done).min(samples_per_moof);
            let mut plain_chunk = Vec::with_capacity(count * sample_size);
            let mut ciphertext = Vec::with_capacity(count * sample_size);
            for j in 0..count {
                let (plain, encrypted) = &variants[(done + j) % variants.len()];
                plain_chunk.extend_from_slice(plain);
                ciphertext.extend_from_slice(encrypted);
            }

            let sizes = vec![sample_size as u32; count];
            let traf = build_sized_traf(1, 0, &sizes, build_constant_iv_senc(count as u32));
            let moof = Mp4Atom::new(*b"moof", traf);
            let _ = decrypter.process_moof_atom(&moof);
            let out = decrypter.decrypt_mdat_atom(&Mp4Atom::new(*b"mdat", ciphertext));
            assert_eq!(out.data, plain_chunk);
            done += count;
        }
        assert_eq!(done, total_samples);
    }

    #[test]
    fn test_streaming_constant_iv_empty_mdats_stay_bounded() {
        let civ = [0u8; 8];
        let init = build_test_init(b"cbcs", 0, Some((1, 1)), Some(&civ));
        let mut key_map = HashMap::new();
        key_map.insert([0x11u8; 16].to_vec(), [0x22u8; 16].to_vec());
        let mut decrypter = Mp4Decrypter::new(key_map);
        decrypter.init_from_segment(&init);

        let mut tfhd_data = vec![0u8; 8];
        tfhd_data[4..8].copy_from_slice(&1u32.to_be_bytes());
        let mut trun_data = Vec::new();
        trun_data.extend_from_slice(&0u32.to_be_bytes());
        trun_data.extend_from_slice(&u32::MAX.to_be_bytes());
        let mut traf_data = atom(b"tfhd", tfhd_data);
        traf_data.extend_from_slice(&atom(b"trun", trun_data));
        traf_data.extend_from_slice(&atom(b"senc", build_constant_iv_senc(u32::MAX)));
        let traf = atom(b"traf", traf_data);

        let mut total_stored = 0usize;
        for _ in 0..5_000 {
            let moof = Mp4Atom::new(*b"moof", traf.clone());
            let _ = decrypter.process_moof_atom(&moof);
            let out = decrypter.decrypt_mdat_atom(&Mp4Atom::new(*b"mdat", Vec::new()));
            assert!(out.data.is_empty());
            total_stored += decrypter
                .track_infos
                .iter()
                .map(|t| t.sample_info.len())
                .sum::<usize>()
                + decrypter.current_sample_info.len();
        }
        assert_eq!(total_stored, MAX_SENC_SAMPLES as usize);
    }

    #[test]
    fn test_decrypt_segment_two_track_cbcs_uses_per_track_senc_settings() {
        let civ = [0x50u8, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57];
        let init = build_test_init_two_tracks(
            (1, b"cbcs", 0, Some((1, 1)), Some(&civ)),
            (2, b"cbcs", 16, Some((1, 1)), None),
        );
        let key_id = "11".repeat(16);
        let key_hex = "22".repeat(16);
        let key = [0x22u8; 16];
        let mut const_iv = [0u8; 16];
        const_iv[..civ.len()].copy_from_slice(&civ);
        let iv_a = [0x61u8; 16];
        let iv_b = [0x71u8; 16];

        let plain1: Vec<u8> = (0..32).map(|i| (i * 5 + 1) as u8).collect();
        let plain2a: Vec<u8> = (0..16).map(|i| (i * 7 + 2) as u8).collect();
        let plain2b: Vec<u8> = (0..16).map(|i| (i * 11 + 4) as u8).collect();

        let mut mdat_data = encrypt_cbcs_pattern(&plain1, &key, &const_iv, 1, 1);
        mdat_data.extend_from_slice(&encrypt_cbcs_pattern(&plain2a, &key, &iv_a, 1, 1));
        mdat_data.extend_from_slice(&encrypt_cbcs_pattern(&plain2b, &key, &iv_b, 1, 1));

        let traf1 = build_sized_traf(1, 0, &[32], build_constant_iv_senc(1));
        let traf2 = build_sized_traf(2, 32, &[16, 16], build_iv16_senc(&[iv_a, iv_b]));
        let mut moof_data = traf1;
        moof_data.extend_from_slice(&traf2);
        let mut segment = atom(b"moof", moof_data);
        segment.extend_from_slice(&atom(b"mdat", mdat_data));

        let out = decrypt_segment(&init, &segment, &key_id, &key_hex, false)
            .expect("segment must decrypt");
        let mdats = output_mdats(&out);
        let mut expected = plain1;
        expected.extend_from_slice(&plain2a);
        expected.extend_from_slice(&plain2b);
        assert_eq!(mdats, vec![expected]);
    }

    // -- C8: fixtures are encrypted here with the aes crates --------------------

    fn plaintext(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 + 7) as u8).collect()
    }

    fn build_trun(data_offset: i32, count: u32, sizes: Option<&[u32]>) -> Vec<u8> {
        let flags: u32 = if sizes.is_some() { 0x201 } else { 0x001 };
        let mut data = flags.to_be_bytes().to_vec();
        data.extend_from_slice(&count.to_be_bytes());
        data.extend_from_slice(&data_offset.to_be_bytes());
        for size in sizes.unwrap_or_default() {
            data.extend_from_slice(&size.to_be_bytes());
        }
        atom(b"trun", data)
    }

    fn build_traf(truns: &[Vec<u8>], senc: Option<Vec<u8>>) -> Vec<u8> {
        let mut tfhd = vec![0u8; 8];
        tfhd[4..8].copy_from_slice(&1u32.to_be_bytes());
        let mut data = atom(b"tfhd", tfhd);
        for trun in truns {
            data.extend_from_slice(trun);
        }
        if let Some(senc) = senc {
            data.extend_from_slice(&atom(b"senc", senc));
        }
        atom(b"traf", data)
    }

    fn build_subsample_senc(iv: &[u8], sub_samples: &[(u16, u32)]) -> Vec<u8> {
        let mut data = 2u32.to_be_bytes().to_vec();
        data.extend_from_slice(&1u32.to_be_bytes());
        data.extend_from_slice(iv);
        data.extend_from_slice(&(sub_samples.len() as u16).to_be_bytes());
        for (clear, enc) in sub_samples {
            data.extend_from_slice(&clear.to_be_bytes());
            data.extend_from_slice(&enc.to_be_bytes());
        }
        data
    }

    fn decrypt_one(init: &[u8], traf: Vec<u8>, ciphertext: Vec<u8>) -> Vec<u8> {
        let mut segment = atom(b"moof", traf);
        segment.extend_from_slice(&atom(b"mdat", ciphertext));
        let out = decrypt_segment(init, &segment, &"11".repeat(16), &"22".repeat(16), false)
            .expect("segment must decrypt");
        output_mdats(&out).concat()
    }

    #[test]
    fn test_runs_pointing_at_the_same_bytes_are_refused() {
        let init = build_test_init(b"cenc", 8, None, None);
        let (kid, key) = ("11".repeat(16), "22".repeat(16));
        // Every run claims the same bytes: 64 times the work of the mdat.
        let runs = vec![build_trun(0, 1, Some(&[4096])); 64];
        let traf = build_traf(&runs, Some(build_iv_senc(&[[1u8; 8]; 64])));
        let mut segment = atom(b"moof", traf);
        segment.extend_from_slice(&atom(b"mdat", vec![0u8; 4096]));
        assert!(decrypt_segment(&init, &segment, &kid, &key, false).is_err());

        let chunks = futures::stream::iter([Ok(bytes::Bytes::from(segment))]);
        let out = decrypt_segment_streaming(init.into(), chunks, kid, key, false);
        let items: Vec<_> = futures::executor::block_on(futures::StreamExt::collect(out));
        assert!(items.last().is_some_and(Result::is_err));
    }

    const KEY: [u8; 16] = [0x22; 16];

    /// The byte ranges of `sample` that `sub_samples` protect.
    fn protected(sub_samples: &[(u16, u32)]) -> Vec<std::ops::Range<usize>> {
        let mut pos = 0;
        sub_samples
            .iter()
            .map(|&(clear, enc)| {
                let start = pos + clear as usize;
                pos = start + enc as usize;
                start..pos
            })
            .collect()
    }

    /// Encrypt `ranges` of `plain` as one continuous stream.
    fn encrypt_ranges(
        plain: &[u8],
        ranges: &[std::ops::Range<usize>],
        encrypt: impl Fn(&[u8]) -> Vec<u8>,
    ) -> Vec<u8> {
        let joined: Vec<u8> = ranges
            .iter()
            .flat_map(|r| plain[r.clone()].to_vec())
            .collect();
        let encrypted = encrypt(&joined);
        let mut out = plain.to_vec();
        let mut used = 0;
        for r in ranges {
            out[r.clone()].copy_from_slice(&encrypted[used..used + r.len()]);
            used += r.len();
        }
        out
    }

    #[test]
    fn c8_several_truns_in_one_traf() {
        let init = build_test_init(b"cenc", 8, None, None);
        let plain = plaintext(48);
        let ivs = [[1u8; 8], [2u8; 8]];
        let mut ciphertext = encrypt_ctr_sample(&KEY, &ivs[0], &plain[..16]);
        ciphertext.extend(encrypt_ctr_sample(&KEY, &ivs[1], &plain[16..]));
        let truns = [
            build_trun(100, 1, Some(&[16])),
            build_trun(116, 1, Some(&[32])),
        ];
        let traf = build_traf(&truns, Some(build_iv_senc(&ivs)));
        assert_eq!(decrypt_one(&init, traf, ciphertext), plain);
    }

    #[test]
    fn c8_cbcs_zero_pattern_tenc_v0_and_missing_senc() {
        let civ = [0x40u8; 16];
        let plain = plaintext(40);
        let ciphertext = encrypt_cbc_full_blocks(&KEY, &civ, &plain);
        let trun = [build_trun(0, 1, Some(&[40]))];
        // (tenc pattern, None meaning a version 0 box; senc present)
        for (pattern, senc) in [(Some((0, 0)), true), (Some((0, 0)), false), (None, true)] {
            let init = build_test_init(b"cbcs", 0, pattern, Some(&civ));
            let traf = build_traf(&trun, senc.then(|| build_constant_iv_senc(1)));
            assert_eq!(
                decrypt_one(&init, traf, ciphertext.clone()),
                plain,
                "pattern {pattern:?}, senc {senc}"
            );
        }
    }

    #[test]
    fn c8_cens_applies_the_pattern_with_one_counter() {
        let init = build_test_init(b"cens", 8, Some((1, 1)), None);
        let plain = plaintext(5 + 64 + 3 + 32);
        let iv = [3u8; 8];
        let subs = [(5u16, 64u32), (3, 32)];
        // Crypt one block, skip one, restarting in each sub-sample.
        let ranges = [5..21, 37..53, 72..88];
        let ciphertext = encrypt_ranges(&plain, &ranges, |d| encrypt_ctr_sample(&KEY, &iv, d));
        let traf = build_traf(
            &[build_trun(0, 1, Some(&[plain.len() as u32]))],
            Some(build_subsample_senc(&iv, &subs)),
        );
        assert_eq!(decrypt_one(&init, traf, ciphertext), plain);
    }

    #[test]
    fn c8_cbc1_chains_and_cenc_keystream_continues_across_subsamples() {
        let iv8 = [4u8; 8];
        let iv16 = [5u8; 16];

        let subs = [(3u16, 16u32), (5, 32)];
        let plain = plaintext(56);
        let ciphertext = encrypt_ranges(&plain, &protected(&subs), |d| {
            encrypt_cbc_full_blocks(&KEY, &iv16, d)
        });
        let trun = [build_trun(0, 1, Some(&[56]))];
        let traf = build_traf(&trun, Some(build_subsample_senc(&iv16, &subs)));
        let init = build_test_init(b"cbc1", 16, None, None);
        assert_eq!(decrypt_one(&init, traf, ciphertext), plain, "cbc1");

        let subs = [(2u16, 10u32), (3, 23)];
        let plain = plaintext(38);
        let ciphertext = encrypt_ranges(&plain, &protected(&subs), |d| {
            encrypt_ctr_sample(&KEY, &iv8, d)
        });
        let trun = [build_trun(0, 1, Some(&[38]))];
        let traf = build_traf(&trun, Some(build_subsample_senc(&iv8, &subs)));
        let init = build_test_init(b"cenc", 8, None, None);
        assert_eq!(decrypt_one(&init, traf, ciphertext), plain, "cenc");
    }

    #[test]
    fn c8_default_sample_size_comes_from_trex() {
        let mut trex = vec![0u8; 24];
        trex[4..8].copy_from_slice(&1u32.to_be_bytes());
        trex[16..20].copy_from_slice(&16u32.to_be_bytes());
        let mut moov = build_test_trak(1, b"cenc", 8, None, None);
        moov.extend(atom(b"mvex", atom(b"trex", trex)));
        let init = atom(b"moov", moov);

        let plain = plaintext(48);
        let ivs = [[1u8; 8], [2u8; 8], [3u8; 8]];
        let ciphertext: Vec<u8> = ivs
            .iter()
            .zip(plain.chunks(16))
            .flat_map(|(iv, sample)| encrypt_ctr_sample(&KEY, iv, sample))
            .collect();
        let traf = build_traf(&[build_trun(0, 3, None)], Some(build_iv_senc(&ivs)));
        assert_eq!(decrypt_one(&init, traf, ciphertext), plain);
    }

    #[test]
    fn c8_sidx_sizes_follow_the_stripped_boxes_in_both_versions() {
        let init = build_test_init(b"cenc", 8, None, None);
        let iv = [1u8; 8];
        let traf = build_traf(&[build_trun(0, 1, Some(&[16]))], Some(build_iv_senc(&[iv])));
        let mut fragment = atom(b"moof", traf);
        fragment.extend(atom(b"mdat", encrypt_ctr_sample(&KEY, &iv, &plaintext(16))));

        for version in [0u8, 1] {
            // version/flags, id, timescale, time, offset, reserved
            let mut sidx = vec![0u8; if version == 0 { 22 } else { 30 }];
            sidx[0] = version;
            sidx.extend_from_slice(&1u16.to_be_bytes()); // reference_count
            sidx.extend_from_slice(&(fragment.len() as u32).to_be_bytes());
            sidx.extend_from_slice(&1000u32.to_be_bytes()); // duration
            sidx.extend_from_slice(&0x9000_0000u32.to_be_bytes()); // SAP
            let mut segment = atom(b"sidx", sidx);
            segment.extend_from_slice(&fragment);

            let out = decrypt_segment(&init, &segment, &"11".repeat(16), &"22".repeat(16), false)
                .unwrap();
            let atoms = Mp4Parser::new(out.clone()).list_atoms();
            let data = &atoms[0].data;
            let entry = &data[data.len() - 12..];
            let size = u32::from_be_bytes(entry[..4].try_into().unwrap()) as usize;
            assert_eq!(size, out.len() - atoms[0].pack().len(), "version {version}");
            assert_eq!(&entry[8..], &0x9000_0000u32.to_be_bytes(), "SAP untouched");
        }
    }

    #[test]
    fn c8_clear_tracks_stay_byte_identical() {
        // A clear E-AC-3 track next to an encrypted one.
        let mut tkhd = vec![0u8; 16];
        tkhd[12..16].copy_from_slice(&2u32.to_be_bytes());
        let mut entry = vec![0u8; 28];
        entry.extend(atom(b"dec3", vec![1, 2, 3, 4, 5]));
        let mut stsd = vec![0u8; 8];
        stsd[4..8].copy_from_slice(&1u32.to_be_bytes());
        stsd.extend(atom(b"ec-3", entry));
        let stbl = atom(b"stbl", atom(b"stsd", stsd));
        let mut trak = atom(b"tkhd", tkhd);
        trak.extend(atom(b"mdia", atom(b"minf", stbl)));
        let clear_trak = atom(b"trak", trak);

        let mut moov = build_test_trak(1, b"cenc", 8, None, None);
        moov.extend_from_slice(&clear_trak);
        let init = atom(b"moov", moov);
        let out = process_drm_init_segment(&init, &"11".repeat(16), &"22".repeat(16)).unwrap();
        assert!(out.windows(clear_trak.len()).any(|w| w == clear_trak));

        let iv = [1u8; 8];
        let clear = plaintext(16);
        let mut mdat = encrypt_ctr_sample(&KEY, &iv, &plaintext(16));
        mdat.extend_from_slice(&clear);
        let mut moof = build_traf(&[build_trun(0, 1, Some(&[16]))], Some(build_iv_senc(&[iv])));
        let mut tfhd = vec![0u8; 8];
        tfhd[4..8].copy_from_slice(&2u32.to_be_bytes());
        let mut traf = atom(b"tfhd", tfhd);
        traf.extend(build_trun(16, 1, Some(&[16])));
        moof.extend(atom(b"traf", traf));
        let mut segment = atom(b"moof", moof);
        segment.extend(atom(b"mdat", mdat));
        let out =
            decrypt_segment(&init, &segment, &"11".repeat(16), &"22".repeat(16), false).unwrap();
        assert_eq!(output_mdats(&out).concat(), [plaintext(16), clear].concat());
    }
}
