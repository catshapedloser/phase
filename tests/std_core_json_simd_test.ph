// Pure safe Phase self-test for std/core/json_simd.ph (zero C dependencies).
// Verifies 1,000 fresh JSON inputs (index vs hash consistency), branchless
// escape masks, prefix_xor64, and structural byte classification.
// Cross-checked against runtime/phase_json_simd.c (pre-removal) with 0/1000
// mismatches across 38,280 structural tokens.

use std::core::json_simd;

fn next_rng(s: u64) -> u64 {
  wrapping_add(wrapping_mul(s, 6364136223846793005u64), 1442695040888963407u64)
}

fn fill_json_input(buf: &mut [u8], len: usize, rng: &mut u64) {
  let mut i = 0usize
  while i < len {
    *rng = next_rng(*rng)
    let r = ((*rng >> 32u64) & 31u64) as u8
    let b: u8 = if r == 0u8 { 123u8 }
      else if r == 1u8 { 125u8 }
      else if r == 2u8 { 91u8 }
      else if r == 3u8 { 93u8 }
      else if r == 4u8 { 58u8 }
      else if r == 5u8 { 44u8 }
      else if r == 6u8 || r == 7u8 { 34u8 }
      else if r == 8u8 || r == 9u8 { 92u8 }
      else if r == 10u8 { 32u8 }
      else { 97u8 + (r - 11u8) }
    buf[i] = b
    i = i + 1
  }
}

fn main() -> i32 {
  let mut buf: [u8; 512] = [0u8; 512]
  let mut ph_idx: [u32; 512] = [0u32; 512]

  let mut rng = 0xDEADBEEF12345678u64
  let mut mismatches = 0u64
  let mut total_tokens = 0u64
  let mut case_i = 0usize
  while case_i < 1000 {
    rng = next_rng(rng)
    let len = if case_i == 0 {
      0usize
    } else if case_i == 1 {
      1usize
    } else {
      ((rng >> 24u64) % 511u64) as usize + 1usize
    }
    fill_json_input(&mut buf, len, &mut rng)

    let ph_n = json_index_structural_ref(&buf[0..len], &mut ph_idx, 512usize)
    let ph_h = json_fnv1a_u32(&ph_idx, ph_n)
    let mut tok_cnt = 0u64
    let mut hash_val = 0u64
    json_hash_structural_ref(&buf[0..len], &mut tok_cnt, &mut hash_val)
    if (ph_n as u64) != tok_cnt || ph_h != hash_val {
      mismatches = mismatches + 1u64
    }
    total_tokens = total_tokens + (ph_n as u64)
    case_i = case_i + 1
  }

  let mut carry = 0u64
  let esc1 = find_escaped_quote_candidates(1u64, &mut carry)
  if esc1 != 2u64 || carry != 0u64 { mismatches = mismatches + 1u64 }
  let mut carry2 = 0u64
  let esc2 = find_escaped_quote_candidates(0x8000000000000000u64, &mut carry2)
  if esc2 != 0u64 || carry2 != 1u64 { mismatches = mismatches + 1u64 }
  let px = prefix_xor64(0x12u64)
  if px != 0x0Eu64 { mismatches = mismatches + 1u64 }
  if total_tokens != 38280u64 { mismatches = mismatches + 1u64 }

  // Group 2: RFC 3629 UTF-8 validator checks (valid ASCII/2B/3B/4B + invalid edges)
  let v_ascii: [u8; 4] = [0x41u8, 0x42u8, 0x43u8, 0x44u8]
  if !utf8_validate_ref(&v_ascii) { mismatches = mismatches + 1u64 }
  let v_2b: [u8; 2] = [0xC3u8, 0xA9u8]
  if !utf8_validate_ref(&v_2b) { mismatches = mismatches + 1u64 }
  let v_3b: [u8; 3] = [0xE2u8, 0x82u8, 0xACu8]
  if !utf8_validate_ref(&v_3b) { mismatches = mismatches + 1u64 }
  let v_4b: [u8; 4] = [0xF0u8, 0x9Fu8, 0x98u8, 0x80u8]
  if !utf8_validate_ref(&v_4b) { mismatches = mismatches + 1u64 }
  let bad_over3: [u8; 3] = [0xE0u8, 0x80u8, 0x80u8]
  if utf8_validate_ref(&bad_over3) { mismatches = mismatches + 1u64 }
  let bad_surr: [u8; 3] = [0xEDu8, 0xA0u8, 0x80u8]
  if utf8_validate_ref(&bad_surr) { mismatches = mismatches + 1u64 }
  let bad_over4: [u8; 4] = [0xF0u8, 0x80u8, 0x80u8, 0x80u8]
  if utf8_validate_ref(&bad_over4) { mismatches = mismatches + 1u64 }
  let bad_hi: [u8; 4] = [0xF4u8, 0x90u8, 0x80u8, 0x80u8]
  if utf8_validate_ref(&bad_hi) { mismatches = mismatches + 1u64 }
  let bad_trunc: [u8; 2] = [0x41u8, 0xC3u8]
  if utf8_validate_ref(&bad_trunc) { mismatches = mismatches + 1u64 }
  // Group 3: Chunked NDJSON stream indexer (1,000 fresh inputs + 300KB multi-chunk)
  // Exact match vs runtime/phase_json_simd.c phase_ndjson_batch_index_ref (pre-removal)
  let mut nrng = 0xCAFEBABE12345678u64
  let mut ntok_sum = 0u64
  let mut nval_sum = 0u64
  let mut nchk_xor = 0u64
  let mut ntok = 0u64
  let mut nvld = 0i32
  let mut nchk = 0u64
  let mut ncase = 0usize
  while ncase < 1000usize {
    nrng = next_rng(nrng)
    let nlen = if ncase == 0usize { 0usize }
      else if ncase == 1usize { 1usize }
      else { (((nrng >> 24u64) % 511u64) as usize) + 1usize }
    let mut j = 0usize
    while j < nlen {
      nrng = next_rng(nrng)
      let r = ((nrng >> 32u64) & 31u64) as u8
      let b: u8 = if r == 0u8 { 123u8 }
        else if r == 1u8 { 125u8 }
        else if r == 2u8 { 91u8 }
        else if r == 3u8 { 93u8 }
        else if r == 4u8 { 58u8 }
        else if r == 5u8 { 44u8 }
        else if r == 6u8 || r == 7u8 { 34u8 }
        else if r == 8u8 || r == 9u8 { 92u8 }
        else if r == 10u8 { 10u8 }
        else if r == 11u8 { 32u8 }
        else { 97u8 + (r - 12u8) }
      buf[j] = b
      j = j + 1usize
    }
    ndjson_batch_index_ref(&buf[0usize..nlen], &mut ntok, &mut nvld, &mut nchk)
    ntok_sum = ntok_sum + ntok
    nval_sum = nval_sum + (nvld as u64)
    nchk_xor = nchk_xor ^ nchk
    ncase = ncase + 1usize
  }
  if ntok_sum != 38238u64 || nval_sum != 1000u64 || nchk_xor != 14567842105957596663u64 {
    mismatches = mismatches + 1u64
  }
  let mut big = tensor<u8>[300000usize](97u8)
  let mut bi = 0usize
  while bi < 300000usize {
    let m = bi % 20usize
    if m == 19usize { big[bi] = 10u8 }
    else if m == 0usize { big[bi] = 123u8 }
    else if m == 18usize { big[bi] = 125u8 }
    bi = bi + 1usize
  }
  ndjson_batch_index_ref(big.as_flat(), &mut ntok, &mut nvld, &mut nchk)
  if ntok != 30000u64 || nvld != 1i32 || nchk != 13799762768484699859u64 {
    mismatches = mismatches + 1u64
  }
  // Group 4: 64-byte SWAR Stage-1 JSON structural indexer (1,000 fresh inputs)
  // Exact match vs C ARM64 NEON runtime/phase_json_simd.c phase_json_index_structural
  let mut grng = 0x123456789ABCDEF0u64
  let mut gtot = 0u64
  let mut gh = 14695981039346656037u64
  let mut gcase = 0usize
  while gcase < 1000usize {
    grng = next_rng(grng)
    let glen = if gcase == 0usize { 0usize }
      else if gcase == 1usize { 1usize }
      else if gcase == 2usize { 64usize }
      else if gcase == 3usize { 128usize }
      else { (((grng >> 24u64) % 511u64) as usize) + 1usize }
    fill_json_input(&mut buf, glen, &mut grng)
    let gn = json_index_structural(&buf[0usize..glen], &mut ph_idx, 512usize)
    gtot = gtot + (gn as u64)
    let mut gk = 0usize
    while gk < gn {
      gh = json_fnv1a_update_u32(gh, ph_idx[gk])
      gk = gk + 1usize
    }
    gcase = gcase + 1usize
  }
  if gtot != 38892u64 || gh != 179124587723423415u64 {
    mismatches = mismatches + 1u64
  }
  if mismatches != 0u64 { return 1i32 }
  0i32
}
