// std/arch.ph: Portable chip-instruction wrappers for Phase.
// One plain name everywhere, same answer on every chip, fast hardware instruction
// where the compiler emits one and pure safe Phase otherwise.
//
// Instruction map (ARM64):
//   crc32 / crc32_update         -> hw_crc32_u8        (crc32b)
//   crc32_step_u8/u32/u64        -> hw_crc32_u8/u32/64 (crc32b/crc32w/crc32x)
//   crc32c / crc32c_update       -> hw_crc32c_u8       (crc32cb)
//   crc32c_step_u8/u32/u64       -> hw_crc32c_u8/32/64 (crc32cb/crc32cw/crc32cx)
//   mul_wide                     -> umulh_u64 + mul    (umulh, mul)
//   count_ones / count_ones_u32  -> popcnt_u64/u32     (cnt + addv)
//   leading_zeros / _u32         -> clz_u64/u32        (clz)
//   trailing_zeros               -> ctz_u64            (rbit + clz)
//   reverse_bits / _u32          -> rbit_u64/u32       (rbit)
//   bswap_u32 / bswap_u64        -> bswap_u32/u64      (rev)
//   sha256_block                 -> hw_sha256_compress (sha256h/h2/su0/su1)
//   sha256_block_at              -> hw_sha256_compress_at (sha256h/h2/su0/su1)
//   clmul / clmul_wide           -> hw_pmull64         (pmull)
//   aes_round                    -> hw_aes_enc_round   (aese, aesmc)
//   aes_dec_round                -> hw_aes_dec_round   (aesd, aesimc)

// ---- CRC-32 (IEEE 802.3, polynomial 0xedb88320 reflected) ----
// Standard check value: crc32("123456789") == 0xcbf43926
pub fn crc32_update(init: u32, data: &[u8]) -> u32 {
  let mut c: u32 = init ^ 0xffffffffu32
  for i in 0usize..data.len {
    c = hw_crc32_u8(c, data[i])
  }
  c ^ 0xffffffffu32
}

pub fn crc32(data: &[u8]) -> u32 {
  crc32_update(0u32, data)
}

pub fn crc32_step_u8(state: u32, byte: u8) -> u32 {
  hw_crc32_u8(state, byte)
}

pub fn crc32_step_u32(state: u32, word: u32) -> u32 {
  hw_crc32_u32(state, word)
}

pub fn crc32_step_u64(state: u32, word: u64) -> u32 {
  hw_crc32_u64(state, word)
}

// ---- CRC-32C (Castagnoli, polynomial 0x82f63b78 reflected) ----
// Standard check value: crc32c("123456789") == 0xe3069283
pub fn crc32c_update(init: u32, data: &[u8]) -> u32 {
  let mut c: u32 = init ^ 0xffffffffu32
  for i in 0usize..data.len {
    c = hw_crc32c_u8(c, data[i])
  }
  c ^ 0xffffffffu32
}

pub fn crc32c(data: &[u8]) -> u32 {
  crc32c_update(0u32, data)
}

pub fn crc32c_step_u8(state: u32, byte: u8) -> u32 {
  hw_crc32c_u8(state, byte)
}

pub fn crc32c_step_u32(state: u32, word: u32) -> u32 {
  hw_crc32c_u32(state, word)
}

pub fn crc32c_step_u64(state: u32, word: u64) -> u32 {
  hw_crc32c_u64(state, word)
}

// ---- Carry-less multiplication in GF(2) (ARM64 +aes pmull, portable fallback) ----
pub fn clmul(a: u64, b: u64) -> u64 {
  let mut dst: [u64; 2] = [0u64, 0u64]
  hw_pmull64(&mut dst, a, b)
  dst[0]
}

pub fn clmul_wide(a: u64, b: u64) -> (u64, u64) {
  let mut dst: [u64; 2] = [0u64, 0u64]
  hw_pmull64(&mut dst, a, b)
  (dst[1], dst[0])
}

// ---- Full 64x64 -> 128-bit unsigned multiply returning (high, low) ----
pub fn mul_wide(a: u64, b: u64) -> (u64, u64) {
  (umulh_u64(a, b), wrapping_mul(a, b))
}

// ---- Bit manipulation ----
pub fn count_ones(x: u64) -> u64 {
  popcnt_u64(x)
}

pub fn count_ones_u32(x: u32) -> u32 {
  popcnt_u32(x)
}

pub fn leading_zeros(x: u64) -> u64 {
  clz_u64(x)
}

pub fn leading_zeros_u32(x: u32) -> u32 {
  clz_u32(x)
}

pub fn trailing_zeros(x: u64) -> u64 {
  ctz_u64(x)
}

pub fn reverse_bits(x: u64) -> u64 {
  rbit_u64(x)
}

pub fn reverse_bits_u32(x: u32) -> u32 {
  rbit_u32(x)
}

pub fn bswap_u32_val(x: u32) -> u32 {
  bswap_u32(x)
}

pub fn bswap_u64_val(x: u64) -> u64 {
  bswap_u64(x)
}

// ---- SHA-256 single 64-byte compression block ----
pub fn sha256_block(state: &mut [u32], block: &[u8]) -> () {
  hw_sha256_compress(state, block)
}

pub fn sha256_block_at(state: &mut [u32], data: &[u8], off: usize) -> () {
  hw_sha256_compress_at(state, data, off)
}

// ---- AES single encryption / decryption round (FIPS 197; ARM64 +aes, portable fallback) ----
// Performs one standard AES encryption round: SubBytes -> ShiftRows -> MixColumns -> AddRoundKey
pub fn aes_round(state: &mut [u8], round_key: &[u8]) -> () {
  hw_aes_enc_round(state, round_key)
}

// Performs one standard AES equivalent inverse cipher round: InvSubBytes -> InvShiftRows -> InvMixColumns -> AddRoundKey
pub fn aes_dec_round(state: &mut [u8], inv_round_key: &[u8]) -> () {
  hw_aes_dec_round(state, inv_round_key)
}
