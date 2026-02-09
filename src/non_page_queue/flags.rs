/// Verification flags for header parsing.
///
/// These allow selective ignoring of soft validation errors.
/// Layout and hash errors are always fatal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeapHeaderFlags(pub u32);

impl HeapHeaderFlags {
    pub const NONE: Self = Self(0);

    pub const ALLOW_INVALID_START_MAGIC: Self = Self(1 << 0);
    pub const ALLOW_INVALID_END_MAGIC: Self = Self(1 << 1);
    pub const ALLOW_INVALID_NAME_LEN: Self = Self(1 << 2);
    pub const ALLOW_INVALID_PAGE_IDX: Self = Self(1 << 3);
    pub const ALLOW_UNSUPPORTED_VERSION: Self = Self(1 << 4);
    pub const ALLOW_LAYOUT_OVERFLOW: Self = Self(1 << 5);

    /// Returns true if the given flag is set.
    #[inline(always)]
    pub fn contains(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    /// Returns a new flag set with `other` added.
    #[inline(always)]
    pub fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns a new flag set with `other` removed.
    #[inline(always)]
    pub fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// Mutably add a flag.
    #[inline(always)]
    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    /// Mutably remove a flag.
    #[inline(always)]
    pub fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }

    /// Toggle a flag.
    #[inline(always)]
    pub fn toggle(&mut self, other: Self) {
        self.0 ^= other.0;
    }

    /// Clears all flags.
    #[inline(always)]
    pub fn clear(&mut self) {
        self.0 = 0;
    }
}
