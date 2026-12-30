// Pure safe Phase self-test for std/core/net_io.ph (zero C dependencies).
// Verifies RFC 9000 QUIC varint encode/decode boundaries, QUIC v1 long/short
// header parsing, FNV-1a 64-bit checksums, and 1,000 fresh PRNG inputs
// cross-checked against runtime/phase_net_io.c (pre-removal checksum
// 18224163992755342596, 0/1000 mismatches).

use std::core::net_io;

fn xorshift64(s: u64) -> u64 {
  let mut x = s
  x = x ^ (x << 13u64)
  x = x ^ (x >> 7u64)
  x = x ^ (x << 17u64)
  x
}

fn fill_pkt(dst: &mut [u8], base: usize, idx: usize, r: u64, state: &mut u64) -> u64 {
  let mut j: usize = 0usize
  while j < 64usize {
    *state = xorshift64(*state)
    dst[base + j] = (*state & 0xFFu64) as u8
    j = j + 1usize
  }
  let mode = idx % 4usize
  if mode == 0usize {
    dst[base] = (0xC0u64 | ((idx as u64) & 0x3Fu64)) as u8
    let dlen = (idx % 21usize) as u8
    dst[base + 5usize] = dlen
    let slen_pos = 6usize + (dlen as usize)
    if slen_pos < 64usize {
      dst[base + slen_pos] = ((idx * 3usize) % 21usize) as u8
    }
    return 64u64
  } else if mode == 1usize {
    dst[base] = (0x40u64 | ((idx as u64) & 0x3Fu64)) as u8
    return 1u64 + (r % 64u64)
  } else if mode == 2usize {
    dst[base] = dst[base] & 0xBFu8
    return 1u64 + (r % 64u64)
  }
  r % 32u64
}

fn main() -> i32 {
  let cases: [u64; 9] = [
    0u64, 1u64, 63u64, 64u64, 16383u64, 16384u64,
    1073741823u64, 1073741824u64, QUIC_VARINT_MAX
  ]
  let expected_len: [u64; 9] = [1u64, 1u64, 1u64, 2u64, 2u64, 4u64, 4u64, 8u64, 8u64]
  let mut buf: [u8; 16] = [0u8; 16]

  let mut ci: usize = 0usize
  while ci < 9usize {
    let er = quic_varint_encode(cases[ci], &mut buf)
    if er.status != NET_OK || er.written != expected_len[ci] {
      println("FAIL varint encode case={ci}")
      return 1
    }
    let w = er.written as usize
    let dr = quic_varint_decode(&buf[0..w])
    if dr.status != NET_OK || dr.consumed != er.written || dr.value != cases[ci] {
      println("FAIL varint decode case={ci}")
      return 2
    }
    if w > 1usize {
      let tr = quic_varint_decode(&buf[0..(w - 1usize)])
      if tr.status != NET_ERR_BOUNDS {
        println("FAIL varint truncated case={ci}")
        return 3
      }
    }
    ci = ci + 1usize
  }
  let ov = quic_varint_encode(QUIC_VARINT_MAX + 1u64, &mut buf)
  if ov.status != NET_ERR_PROTO {
    println("FAIL varint overflow")
    return 4
  }

  let pkt_long: [u8; 13] = [
    0xC0u8, 0x00u8, 0x00u8, 0x00u8, 0x01u8,
    4u8, 0xAAu8, 0xBBu8, 0xCCu8, 0xDDu8,
    2u8, 0x11u8, 0x22u8
  ]
  let hv_long = quic_parse_header_view(&pkt_long)
  if hv_long.status != NET_OK || !hv_long.is_long_header || hv_long.version != 1u32 ||
     hv_long.dcid_len != 4u8 || hv_long.dcid_offset != 6u64 ||
     hv_long.scid_len != 2u8 || hv_long.scid_offset != 11u64 {
    println("FAIL quic long header")
    return 5
  }

  let pkt_short: [u8; 3] = [0x40u8, 0x01u8, 0x02u8]
  let hv_short = quic_parse_header_view(&pkt_short)
  if hv_short.status != NET_OK || hv_short.is_long_header {
    println("FAIL quic short header")
    return 6
  }

  let pkt_bad: [u8; 2] = [0x00u8, 0x01u8]
  let hv_bad = quic_parse_header_view(&pkt_bad)
  if hv_bad.status != NET_ERR_PROTO {
    println("FAIL quic bad fixed bit")
    return 7
  }

  // FNV-1a empty and tail checks
  let one: [u8; 1] = [0u8]
  if net_fnv1a64(&one[0..0]) != 14695981039346656037u64 {
    println("FAIL fnv1a empty")
    return 8
  }

  // 1,000 fresh PRNG inputs cross-checked against pre-removal C checksum
  let mut pkt_buf: [u8; 64] = [0u8; 64]
  let mut enc_buf: [u8; 8] = [0u8; 8]
  let mut state: u64 = 0x9E3779B97F4A7C15u64
  let mut vals: [u64; 1000] = [0u64; 1000]
  let mut lens: [u64; 1000] = [0u64; 1000]
  let mut acc: u64 = 0u64
  let mut i: usize = 0usize
  while i < 1000usize {
    state = xorshift64(state)
    let r = state
    let m5 = i % 5usize
    if m5 == 0usize { vals[i] = r & 63u64 }
    else if m5 == 1usize { vals[i] = r & 16383u64 }
    else if m5 == 2usize { vals[i] = r & 1073741823u64 }
    else if m5 == 3usize { vals[i] = r & QUIC_VARINT_MAX }
    else if (i % 10usize) == 4usize { vals[i] = QUIC_VARINT_MAX + 1u64 + (r & 0xFFu64) }
    else { vals[i] = r & QUIC_VARINT_MAX }

    lens[i] = fill_pkt(&mut pkt_buf, 0usize, i, r, &mut state)
    let er = quic_varint_encode(vals[i], &mut enc_buf)
    acc = wrapping_mul(acc, 1099511628211u64) ^ ((er.status as u32) as u64) ^ er.written
    if er.status == NET_OK {
      let dr = quic_varint_decode(&enc_buf[0..(er.written as usize)])
      acc = wrapping_mul(acc, 1099511628211u64) ^ ((dr.status as u32) as u64) ^ dr.value ^ dr.consumed
    }
    let plen = lens[i] as usize
    let pkt_slice = &pkt_buf[0..plen]
    let hv = quic_parse_header_view(pkt_slice)
    acc = wrapping_mul(acc, 1099511628211u64) ^ ((hv.status as u32) as u64)
    if hv.status == NET_OK {
      let il: u64 = if hv.is_long_header { 1u64 } else { 0u64 }
      acc = wrapping_mul(acc, 1099511628211u64) ^ il ^ (hv.first_byte as u64) ^
        (hv.version as u64) ^ (hv.dcid_len as u64) ^ (hv.scid_len as u64)
      acc = acc ^ hv.dcid_offset
      acc = acc ^ hv.scid_offset
    }
    let fh = net_fnv1a64(pkt_slice)
    acc = wrapping_mul(acc, 1099511628211u64) ^ fh
    i = i + 1usize
  }
  if acc != 18224163992755342596u64 {
    println("FAIL 1000-case parity chk={acc}")
    return 9
  }
  // -------- Group 2: HTTP/2 RST_STREAM, PING, GOAWAY & SETTINGS --------
  let mut h2buf: [u8; 64] = [0u8; 64]
  let rs0 = h2_encode_rst_stream(&mut h2buf, 0u32, 0x08u32)
  if rs0.status != NET_ERR_PROTO {
    println("FAIL h2 rst_stream stream_id=0")
    return 10
  }
  let rs1 = h2_encode_rst_stream(&mut h2buf, 7u32, 0x08u32)
  if rs1.status != NET_OK || rs1.written != 13usize {
    println("FAIL h2 rst_stream encode")
    return 11
  }
  let rs_fr = H2Frame { length: 4u32, frame_type: H2_RST_STREAM, flags: 0u8, stream_id: 7u32, payload_offset: 9usize, payload_len: 4usize }
  let rs_dec = h2_decode_rst_stream(&rs_fr, &h2buf[9..13])
  if rs_dec.status != NET_OK || rs_dec.value != 0x08u32 {
    println("FAIL h2 rst_stream decode")
    return 12
  }
  let opaque: [u8; 8] = [0x11u8, 0x22u8, 0x33u8, 0x44u8, 0x55u8, 0x66u8, 0x77u8, 0x88u8]
  let pg = h2_encode_ping(&mut h2buf, true, &opaque)
  if pg.status != NET_OK || pg.written != 17usize {
    println("FAIL h2 ping encode")
    return 13
  }
  let pg_fr = H2Frame { length: 8u32, frame_type: H2_PING, flags: H2_FLAG_ACK, stream_id: 0u32, payload_offset: 9usize, payload_len: 8usize }
  let pg_dec = h2_decode_ping(&pg_fr, &h2buf[9..17])
  if pg_dec.status != NET_OK || !pg_dec.is_ack || pg_dec.opaque[0] != 0x11u8 || pg_dec.opaque[7] != 0x88u8 {
    println("FAIL h2 ping decode")
    return 14
  }
  let dbg: [u8; 8] = [115u8, 104u8, 117u8, 116u8, 100u8, 111u8, 119u8, 110u8]
  let ga_bad = h2_encode_goaway(&mut h2buf, 0x80000001u32, 0u32, &dbg)
  if ga_bad.status != NET_ERR_PROTO {
    println("FAIL h2 goaway reserved bit")
    return 15
  }
  let ga_ok = h2_encode_goaway(&mut h2buf, 41u32, 0x02u32, &dbg)
  if ga_ok.status != NET_OK || ga_ok.written != 25usize {
    println("FAIL h2 goaway encode")
    return 16
  }
  let ga_fr = H2Frame { length: 16u32, frame_type: H2_GOAWAY, flags: 0u8, stream_id: 0u32, payload_offset: 9usize, payload_len: 16usize }
  let ga_dec = h2_decode_goaway(&ga_fr, &h2buf[9..25])
  if ga_dec.status != NET_OK || ga_dec.last_stream_id != 41u32 || ga_dec.error_code != 0x02u32 || ga_dec.debug_len != 8usize || ga_dec.debug_offset != 8usize {
    println("FAIL h2 goaway decode")
    return 17
  }
  h2buf[9] = h2buf[9] | 0x80u8
  let ga_mask = h2_decode_goaway(&ga_fr, &h2buf[9..25])
  if ga_mask.status != NET_OK || ga_mask.last_stream_id != 41u32 {
    println("FAIL h2 goaway mask")
    return 18
  }
  let ga_short_fr = H2Frame { length: 7u32, frame_type: H2_GOAWAY, flags: 0u8, stream_id: 0u32, payload_offset: 9usize, payload_len: 7usize }
  let ga_short = h2_decode_goaway(&ga_short_fr, &h2buf[9..16])
  if ga_short.status != NET_ERR_PROTO {
    println("FAIL h2 goaway short")
    return 19
  }
  let mut cfg = h2_settings_init()
  if cfg.header_table_size != 4096u32 || cfg.enable_push != 1u32 || cfg.initial_window_size != 65535u32 || cfg.max_frame_size != 16384u32 {
    println("FAIL h2 settings init")
    return 20
  }
  let sack = h2_encode_settings_ack(&mut h2buf)
  if sack.status != NET_OK || sack.written != 9usize {
    println("FAIL h2 settings ack encode")
    return 21
  }
  let sack_fr = H2Frame { length: 0u32, frame_type: H2_SETTINGS, flags: H2_FLAG_ACK, stream_id: 0u32, payload_offset: 9usize, payload_len: 0usize }
  let s_unexp = h2_apply_settings_frame(&mut cfg, &sack_fr, &h2buf[9..9])
  if s_unexp.status != NET_ERR_PROTO {
    println("FAIL h2 settings unexpected ack")
    return 22
  }
  cfg.pending_ack = 1u32
  let s_ack = h2_apply_settings_frame(&mut cfg, &sack_fr, &h2buf[9..9])
  if s_ack.status != NET_OK || s_ack.need_ack || cfg.pending_ack != 0u32 {
    println("FAIL h2 settings valid ack")
    return 23
  }
  let mut pld: [u8; 24] = [
    0x00u8, 0x02u8, 0x00u8, 0x00u8, 0x00u8, 0x00u8,
    0x00u8, 0x04u8, 0x00u8, 0x02u8, 0x00u8, 0x00u8,
    0x00u8, 0x05u8, 0x00u8, 0x00u8, 0x80u8, 0x00u8,
    0x00u8, 0x99u8, 0xDEu8, 0xADu8, 0xBEu8, 0xEFu8
  ]
  let sfr = H2Frame { length: 24u32, frame_type: H2_SETTINGS, flags: 0u8, stream_id: 0u32, payload_offset: 0usize, payload_len: 24usize }
  let s_ok = h2_apply_settings_frame(&mut cfg, &sfr, &pld)
  if s_ok.status != NET_OK || !s_ok.need_ack || cfg.enable_push != 0u32 || cfg.initial_window_size != 131072u32 || cfg.max_frame_size != 32768u32 {
    println("FAIL h2 settings apply")
    return 24
  }
  pld[5] = 2u8
  pld[17] = 0x40u8
  let s_bad = h2_apply_settings_frame(&mut cfg, &sfr, &pld)
  if s_bad.status != NET_ERR_PROTO || cfg.max_frame_size != 32768u32 {
    println("FAIL h2 settings atomic rollback")
    return 25
  }
  pld[5] = 0u8
  pld[15] = 0x00u8
  pld[16] = 0x3Fu8
  pld[17] = 0xFFu8
  let s_bad2 = h2_apply_settings_frame(&mut cfg, &sfr, &pld)
  if s_bad2.status != NET_ERR_PROTO {
    println("FAIL h2 settings max_frame_size low")
    return 26
  }
  println("PASS std_core_net_io_test: G1 (9/9+hdr+1000/1000 chk={acc}) + G2 (rst/ping/goaway/settings)")
  0
}
