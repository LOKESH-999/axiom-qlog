use crate::non_page_queue::flags::HeapHeaderFlags;

/// Size of a single metadata page (bytes).
/// Two pages are used in round-robin for crash-safe updates.
const HEAP_META_DATA_PAGE_SIZE: usize = 2048;

/// Total metadata region size.
const HEAP_META_DATA_SIZE: usize = HEAP_META_DATA_PAGE_SIZE * 2;

/// Length of the BLAKE3 hash stored in the header.
const HASH_LENGTH: usize = 32;

/// Maximum queue name length.
const NAME_LEN: usize = 26;

/// Size of the start and end magic markers.
const MAGIC_SIZE: usize = 16;

/// Magic placed at the beginning of each metadata page.
/// Used only for corruption detection and file identification.
const START_MAGIC: [u8; MAGIC_SIZE] = *b"AURTHOR::LOKESH[";

/// Magic placed at the end of each metadata page.
/// Used only for corruption detection.
const END_MAGIC: [u8; MAGIC_SIZE] = *b"AXIOM::WAL-QUEUE";

/// Initial write pointer at genesis.
/// Points to the first byte after the metadata region.
const GENISIS_WRITE_LINE_POINTER: u64 = HEAP_META_DATA_SIZE as u64;

/// Initial read pointer at genesis.
const GENISIS_READ_LINE_POINTER: u64 = HEAP_META_DATA_SIZE as u64;

/// Initial timestamp value.
const GENISIS_TIMESTAMP: u64 = 0;

/// Maximum allowed page index.
const MAX_PAGE_IDX: u8 = 1;

/// Initial file size for the queue.
const GENISIS_FILESIZE: u64 = 50 * 1024 * 1024;

/// Default placeholder queue name.
const GENISIS_NAME: [u8; NAME_LEN as usize] =
    *b"NOT-ASIGNED-NAME-FOR-HEAP.";

const GENISIS_NAME_LEN: u8 = 16;
const GENISIS_VERISION: u32 = 0;
const GENISIS_PAGE_IDX: u8 = 0;
const GENISIS_NEXT_SEQ_ID: u64 = 1;

/// Raw metadata page type.
pub(crate) type Page = [u8; HEAP_META_DATA_PAGE_SIZE];

/// Persistent metadata header stored inside a metadata page.
///
/// The queue uses **two metadata pages** and updates them
/// in round-robin order for crash safety.
///
/// ## Page layout
///
/// ```text
/// [ start_magic (16 bytes) ]
/// [ hash slot (32 bytes) ]
/// [ header fields... ]
/// [ zero padding ]
/// [ end_magic (16 bytes) ]
/// ```
///
/// ## Hash coverage
///
/// The hash covers only the logical header fields:
///
/// ```text
/// [ name ... end_fmagic_offset ]
/// ```
///
/// It explicitly excludes:
///
/// - start_magic
/// - hash slot
/// - end_magic
///
/// ## Recovery rule
///
/// On startup:
///
/// 1. Read both metadata pages.
/// 2. Validate:
///    - start_magic
///    - end_magic
///    - hash
/// 3. Discard invalid pages.
/// 4. Among valid pages:
///    - choose the one with highest `next_seq_id`.
///
/// This guarantees deterministic crash recovery.
pub struct HeapHeadder {
    /// BLAKE3 hash of header fields.
    pub(crate) hash: [u8; HASH_LENGTH],

    /// Fixed-size queue name buffer.
    pub(crate) name: [u8; NAME_LEN],

    /// Actual name length.
    pub(crate) name_len: u8,

    /// Metadata page index (0 or 1).
    pub(crate) page_idx: u8,

    /// Header format version.
    pub(crate) version: u32,

    /// Next sequence ID to assign.
    pub(crate) next_seq_id: u64,

    /// Write pointer into payload region.
    pub(crate) qwrite_line_pointer: u64,

    /// Read pointer into payload region.
    pub(crate) qread_line_pointer: u64,

    /// Last write timestamp.
    pub(crate) last_write_updated_timestamp: u64,

    /// Last read timestamp.
    pub(crate) last_read_updated_timestamp: u64,

    /// Total file size boundary.
    pub(crate) file_size: u64,
}


impl Default for HeapHeadder {
    fn default() -> Self {
        Self {
            hash: [0u8; HASH_LENGTH],
            name: GENISIS_NAME,
            name_len: GENISIS_NAME_LEN,
            page_idx: GENISIS_PAGE_IDX,
            version: GENISIS_VERISION,
            next_seq_id: GENISIS_NEXT_SEQ_ID,
            qwrite_line_pointer: GENISIS_WRITE_LINE_POINTER,
            qread_line_pointer: GENISIS_READ_LINE_POINTER,
            last_write_updated_timestamp: GENISIS_TIMESTAMP,
            last_read_updated_timestamp: GENISIS_TIMESTAMP,
            file_size: GENISIS_FILESIZE,
        }
    }
}


/// Errors that may occur while reading or writing
/// a metadata header page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeapHeaderError {
    /// Start magic does not match expected value.
    InvalidStartMagic,

    /// End magic does not match expected value.
    InvalidEndMagic,

    /// Header hash does not match computed hash.
    HashMismatch,

    /// Name length exceeds maximum allowed size.
    InvalidNameLength,

    /// Page index is not 0 or 1.
    InvalidPageIndex,

    /// Header version is unsupported.
    UnsupportedVersion,

    /// Header fields exceed metadata page layout.
    LayoutOverflow,

    /// Both metadata pages are invalid during recovery.
    NoValidHeader,

    /// I/O failure while reading or writing metadata.
    IoError,

    /// A field exceeded page layout boundaries.
    FieldLayoutOverflow {
        field: &'static str,
    },
}



impl HeapHeadder {
    pub(crate) fn page_constructor(&self) -> Page {
        assert!(self.name_len as usize <= NAME_LEN);

        let mut page = [0u8; HEAP_META_DATA_PAGE_SIZE];
        let mut offset = 0;

        // 1) start_magic
        page[offset..offset + MAGIC_SIZE]
            .copy_from_slice(&START_MAGIC);
        offset += MAGIC_SIZE;

        // 2) reserve hash slot
        let hash_offset = offset;
        offset += HASH_LENGTH;

        // 3) write header fields starting from name

        // name
        page[offset..offset + NAME_LEN]
            .copy_from_slice(&self.name);
        offset += NAME_LEN;

        // name_len
        page[offset] = self.name_len;
        offset += 1;

        // page_idx
        page[offset] = self.page_idx;
        offset += 1;

        // version
        page[offset..offset + 4]
            .copy_from_slice(&self.version.to_le_bytes());
        offset += 4;

        // next_seq_id
        page[offset..offset + 8]
            .copy_from_slice(&self.next_seq_id.to_le_bytes());
        offset += 8;

        // write pointer
        page[offset..offset + 8]
            .copy_from_slice(&self.qwrite_line_pointer.to_le_bytes());
        offset += 8;

        // read pointer
        page[offset..offset + 8]
            .copy_from_slice(&self.qread_line_pointer.to_le_bytes());
        offset += 8;

        // last write timestamp
        page[offset..offset + 8]
            .copy_from_slice(&self.last_write_updated_timestamp.to_le_bytes());
        offset += 8;

        // last read timestamp
        page[offset..offset + 8]
            .copy_from_slice(&self.last_read_updated_timestamp.to_le_bytes());
        offset += 8;

        // file size
        page[offset..offset + 8]
            .copy_from_slice(&self.file_size.to_le_bytes());
        offset += 8;

        // 4) write end_magic at end of page
        let end_magic_offset = HEAP_META_DATA_PAGE_SIZE - MAGIC_SIZE;
        assert!(offset <= end_magic_offset);
        page[end_magic_offset..end_magic_offset + MAGIC_SIZE]
            .copy_from_slice(&END_MAGIC);

        // 5) compute hash over:
        //    [name ... end_magic]
        let hash_start = MAGIC_SIZE + HASH_LENGTH;
        let hash_end = HEAP_META_DATA_PAGE_SIZE - MAGIC_SIZE;

        let hash = blake3::hash(&page[hash_start..hash_end]);

        // 6) write hash into hash slot
        page[hash_offset..hash_offset + HASH_LENGTH]
            .copy_from_slice(hash.as_bytes());

        page
    }

    /// Strict header decode.
    ///
    /// Performs full validation with no tolerated errors.
    /// Equivalent to calling:
    ///
    /// `from_page_with_flags(page, HeapHeaderFlags::NONE)`
    ///
    /// Any structural, magic, version, or layout issue will
    /// result in an error.
    pub(crate) fn from_page(page: &Page) -> Result<Self, HeapHeaderError> {
        Self::from_page_with_flags(page, HeapHeaderFlags::NONE)
    }

    /// Reads a single `u8` from the page at the current offset with bounds checking.
    #[inline(always)]
    fn read_u8(
        page: &Page,
        offset: &mut usize,
        field: &'static str,
    ) -> Result<u8, HeapHeaderError> {
        if *offset + 1 > HEAP_META_DATA_PAGE_SIZE {
            return Err(HeapHeaderError::FieldLayoutOverflow { field });
        }
        let val = page[*offset];
        *offset += 1;
        Ok(val)
    }

    /// Reads a little-endian `u32` from the page at the current offset with layout validation.
    #[inline(always)]
    fn read_u32(
        page: &Page,
        offset: &mut usize,
        field: &'static str,
    ) -> Result<u32, HeapHeaderError> {
        if *offset + 4 > HEAP_META_DATA_PAGE_SIZE {
            return Err(HeapHeaderError::FieldLayoutOverflow { field });
        }
        let val = u32::from_le_bytes(
            page[*offset..*offset + 4]
                .try_into()
                .unwrap()
        );
        *offset += 4;
        Ok(val)
    }

    /// Reads a little-endian `u64` from the page at the current offset with layout validation.
    #[inline(always)]
    fn read_u64(
        page: &Page,
        offset: &mut usize,
        field: &'static str,
    ) -> Result<u64, HeapHeaderError> {
        if *offset + 8 > HEAP_META_DATA_PAGE_SIZE {
            return Err(HeapHeaderError::FieldLayoutOverflow { field });
        }
        let val = u64::from_le_bytes(
            page[*offset..*offset + 8]
                .try_into()
                .unwrap()
        );
        *offset += 8;
        Ok(val)
    }

}


impl HeapHeadder {
    /// Attempts to reconstruct a `HeapHeadder` from a raw metadata page.
    ///
    /// This function performs a **layout-aware, hash-verified decode**
    /// of a single metadata page into a structured header.
    ///
    /// The decoding process is deterministic and follows the exact
    /// on-disk page layout used by the queue.
    ///
    /// ----------------------------------------------------------------
    /// Decode stages
    /// ----------------------------------------------------------------
    ///
    /// The function executes the following ordered steps:
    ///
    /// 1. **Start magic validation**
    ///    - Confirms page identity and basic structural integrity.
    ///
    /// 2. **Hash extraction**
    ///    - Reads the stored BLAKE3 hash from the hash slot.
    ///
    /// 3. **End magic validation**
    ///    - Confirms page tail integrity.
    ///
    /// 4. **Hash verification (fatal stage)**
    ///    - Recomputes the hash over the logical header region:
    ///
    ///      ```text
    ///      [ name ... end_magic_offset ]
    ///      ```
    ///
    ///    - Compares it against the stored hash.
    ///
    /// 5. **Field decoding**
    ///    - Sequentially reads all logical header fields using
    ///      layout-checked readers.
    ///
    /// 6. **Layout validation**
    ///    - Ensures the decoded header does not overlap with
    ///      the end magic region.
    ///
    /// ----------------------------------------------------------------
    /// Untoleratable errors
    /// ----------------------------------------------------------------
    ///
    /// The following error is **always fatal**, regardless of flags:
    ///
    /// - `HashMismatch`
    ///
    /// A hash mismatch indicates corruption within the logical
    /// header fields and the page must be discarded.
    ///
    /// ----------------------------------------------------------------
    /// Flag-controlled validations
    /// ----------------------------------------------------------------
    ///
    /// Certain structural checks may be selectively ignored
    /// using `HeapHeaderFlags`.
    ///
    /// This is primarily intended for **crash recovery**, where
    /// partially written pages may still contain usable state.
    ///
    /// | Condition | Flag |
    /// |-----------|------|
    /// | Invalid start magic | `ALLOW_INVALID_START_MAGIC` |
    /// | Invalid end magic | `ALLOW_INVALID_END_MAGIC` |
    /// | Invalid name length | `ALLOW_INVALID_NAME_LEN` |
    /// | Invalid page index | `ALLOW_INVALID_PAGE_IDX` |
    /// | Unsupported version | `ALLOW_UNSUPPORTED_VERSION` |
    /// | Layout overflow | `ALLOW_LAYOUT_OVERFLOW` |
    ///
    /// If a corresponding flag is not set, the function
    /// returns the associated error.
    ///
    /// ----------------------------------------------------------------
    /// Layout safety guarantees
    /// ----------------------------------------------------------------
    ///
    /// All numeric fields are read using bounded helpers:
    ///
    /// - `read_u8`
    /// - `read_u32`
    /// - `read_u64`
    ///
    /// These helpers ensure:
    ///
    /// - No out-of-bounds reads
    /// - No panics from slice conversions
    /// - Precise error reporting via `FieldLayoutOverflow`
    ///
    /// This makes the decoder safe against:
    ///
    /// - Torn writes
    /// - Partial page updates
    /// - Random disk corruption
    ///
    /// ----------------------------------------------------------------
    /// Recovery usage
    /// ----------------------------------------------------------------
    ///
    /// Typical crash-recovery sequence:
    ///
    /// 1. Read both metadata pages.
    /// 2. Call this function on each page using tolerant flags.
    /// 3. Discard pages returning fatal errors.
    /// 4. Among valid pages, select the one with the
    ///    highest `next_seq_id`.
    ///
    /// This guarantees deterministic and monotonic recovery.
    ///
    /// ----------------------------------------------------------------
    /// Parameters
    /// ----------------------------------------------------------------
    ///
    /// - `page`: raw metadata page.
    /// - `flags`: validation flags controlling tolerated errors.
    ///
    /// ----------------------------------------------------------------
    /// Returns
    /// ----------------------------------------------------------------
    ///
    /// - `Ok(HeapHeadder)` if the page is considered usable.
    /// - `Err(HeapHeaderError)` if an untoleratable error occurs.    
    pub(crate) fn from_page_with_flags(
        page: &Page,
        flags: HeapHeaderFlags,
    ) -> Result<Self, HeapHeaderError> {
        let mut offset = 0;

        // 1) verify start_magic
        if page[offset..offset + MAGIC_SIZE] != START_MAGIC {
            if !flags.contains(HeapHeaderFlags::ALLOW_INVALID_START_MAGIC) {
                return Err(HeapHeaderError::InvalidStartMagic);
            }
        }
        offset += MAGIC_SIZE;

        // 2) read stored hash
        let mut stored_hash = [0u8; HASH_LENGTH];
        stored_hash.copy_from_slice(
            &page[offset..offset + HASH_LENGTH]
        );
        offset += HASH_LENGTH;

        // 3) verify end_magic
        let end_magic_offset = HEAP_META_DATA_PAGE_SIZE - MAGIC_SIZE;
        if page[end_magic_offset..end_magic_offset + MAGIC_SIZE] != END_MAGIC {
            if !flags.contains(HeapHeaderFlags::ALLOW_INVALID_END_MAGIC) {
                return Err(HeapHeaderError::InvalidEndMagic);
            }
        }

        // 4) verify hash (untoleratable)
        let hash_start = MAGIC_SIZE + HASH_LENGTH;
        let hash_end = HEAP_META_DATA_PAGE_SIZE - MAGIC_SIZE;

        let computed_hash = blake3::hash(&page[hash_start..hash_end]);

        if stored_hash != *computed_hash.as_bytes() {
            return Err(HeapHeaderError::HashMismatch);
        }

        // 5) read header fields

        // name
        let mut name = [0u8; NAME_LEN];
        name.copy_from_slice(
            &page[offset..offset + NAME_LEN]
        );
        offset += NAME_LEN;

        // name_len
        let name_len = Self::read_u8(page, &mut offset, "name_len")?;
        if name_len as usize > NAME_LEN {
            if !flags.contains(HeapHeaderFlags::ALLOW_INVALID_NAME_LEN) {
                return Err(HeapHeaderError::InvalidNameLength);
            }
        }

        // page_idx
        let page_idx = Self::read_u8(page, &mut offset, "page_idx")?;
        if page_idx > MAX_PAGE_IDX {
            if !flags.contains(HeapHeaderFlags::ALLOW_INVALID_PAGE_IDX) {
                return Err(HeapHeaderError::InvalidPageIndex);
            }
        }

        // version
        let version = Self::read_u32(page, &mut offset, "version")?;
        if version != GENISIS_VERISION {
            if !flags.contains(HeapHeaderFlags::ALLOW_UNSUPPORTED_VERSION) {
                return Err(HeapHeaderError::UnsupportedVersion);
            }
        }

        // next_seq_id
        let next_seq_id = Self::read_u64(page, &mut offset, "next_seq_id")?;

        // write pointer
        let qwrite_line_pointer =
            Self::read_u64(page, &mut offset, "qwrite_line_pointer")?;

        // read pointer
        let qread_line_pointer =
            Self::read_u64(page, &mut offset, "qread_line_pointer")?;

        // last write timestamp
        let last_write_updated_timestamp =
            Self::read_u64(page, &mut offset, "last_write_updated_timestamp")?;

        // last read timestamp
        let last_read_updated_timestamp =
            Self::read_u64(page, &mut offset, "last_read_updated_timestamp")?;

        // file size
        let file_size = Self::read_u64(page, &mut offset, "file_size")?;

        // layout safety (flag-controlled)
        if offset > end_magic_offset {
            if !flags.contains(HeapHeaderFlags::ALLOW_LAYOUT_OVERFLOW) {
                return Err(HeapHeaderError::LayoutOverflow);
            }
        }

        Ok(Self {
            hash: stored_hash,
            name,
            name_len,
            page_idx,
            version,
            next_seq_id,
            qwrite_line_pointer,
            qread_line_pointer,
            last_write_updated_timestamp,
            last_read_updated_timestamp,
            file_size,
        })
    }

}
