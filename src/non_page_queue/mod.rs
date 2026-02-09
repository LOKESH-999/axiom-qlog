use crc32c::crc32c_append;
pub(crate) mod heap;
pub mod flags;

const CRC32_SEED:u32 = 0xFFFFFFFF;

pub enum DecodeErrors {
    CrcMismatch,
    Truncated,
}

pub struct Record<'a> {
    pub id: u64,
    pub payload: &'a [u8],
}

impl<'a> Record<'a> {
    pub fn encode(&self) -> Box<[u8]> {
        let len = self.payload.len() as u32;

        // CRC over payload only
        let crc = crc32c_append(CRC32_SEED, self.payload);

        let mut buf = Vec::with_capacity(16 + self.payload.len());

        // CRC
        buf.extend_from_slice(&crc.to_le_bytes());

        // ID
        buf.extend_from_slice(&self.id.to_le_bytes());

        // LEN
        buf.extend_from_slice(&len.to_le_bytes());

        // PAYLOAD
        buf.extend_from_slice(self.payload);

        buf.into_boxed_slice()
    }
}
