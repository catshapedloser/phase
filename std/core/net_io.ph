// std/core/net_io.ph: Pure safe Phase replacement for runtime/phase_net_io.c
// Group 1: RFC 9000 Section 16 QUIC variable-length integer codec, zero-copy
// QUIC packet header classifier, and FNV-1a 64-bit checksum.
//
// Zero unsafe blocks. Zero C stdlib calls.
// Built on RFC 9000 Section 16 framing rules.

pub const NET_OK: i32 = 0;
pub const NET_ERR_ARGS: i32 = -1;
pub const NET_ERR_NOMEM: i32 = -2;
pub const NET_ERR_BOUNDS: i32 = -3;
pub const NET_ERR_PROTO: i32 = -4;
pub const NET_ERR_WOULDBLOCK: i32 = -5;
pub const NET_ERR_BACKPRESSURE: i32 = -6;
pub const NET_ERR_SYS: i32 = -7;
pub const NET_ERR_CLOSED: i32 = -8;
pub const NET_ERR_STATE: i32 = -9;

pub const QUIC_VARINT_MAX: u64 = 4611686018427387903u64;
const NET_FNV1A_OFFSET: u64 = 14695981039346656037u64;
const NET_FNV1A_PRIME: u64 = 1099511628211u64;

pub struct QuicVarintEncodeResult {
  pub status: i32,
  pub written: u64,
}

pub struct QuicVarintDecodeResult {
  pub status: i32,
  pub value: u64,
  pub consumed: u64,
}

pub struct QuicHeaderView {
  pub status: i32,
  pub is_long_header: bool,
  pub first_byte: u8,
  pub version: u32,
  pub dcid_offset: u64,
  pub dcid_len: u8,
  pub scid_offset: u64,
  pub scid_len: u8,
}

pub fn quic_varint_encode(value: u64, out: &mut [u8]) -> QuicVarintEncodeResult {
  if value > QUIC_VARINT_MAX {
    return QuicVarintEncodeResult { status: NET_ERR_PROTO, written: 0u64 }
  }
  let cap = out.len()
  if value <= 63u64 {
    if cap < 1usize {
      return QuicVarintEncodeResult { status: NET_ERR_BOUNDS, written: 0u64 }
    }
    out[0] = value as u8
    return QuicVarintEncodeResult { status: NET_OK, written: 1u64 }
  }
  if value <= 16383u64 {
    if cap < 2usize {
      return QuicVarintEncodeResult { status: NET_ERR_BOUNDS, written: 0u64 }
    }
    out[0] = (0x40u64 | ((value >> 8u64) & 0x3Fu64)) as u8
    out[1] = (value & 0xFFu64) as u8
    return QuicVarintEncodeResult { status: NET_OK, written: 2u64 }
  }
  if value <= 1073741823u64 {
    if cap < 4usize {
      return QuicVarintEncodeResult { status: NET_ERR_BOUNDS, written: 0u64 }
    }
    out[0] = (0x80u64 | ((value >> 24u64) & 0x3Fu64)) as u8
    out[1] = ((value >> 16u64) & 0xFFu64) as u8
    out[2] = ((value >> 8u64) & 0xFFu64) as u8
    out[3] = (value & 0xFFu64) as u8
    return QuicVarintEncodeResult { status: NET_OK, written: 4u64 }
  }
  if cap < 8usize {
    return QuicVarintEncodeResult { status: NET_ERR_BOUNDS, written: 0u64 }
  }
  out[0] = (0xC0u64 | ((value >> 56u64) & 0x3Fu64)) as u8
  out[1] = ((value >> 48u64) & 0xFFu64) as u8
  out[2] = ((value >> 40u64) & 0xFFu64) as u8
  out[3] = ((value >> 32u64) & 0xFFu64) as u8
  out[4] = ((value >> 24u64) & 0xFFu64) as u8
  out[5] = ((value >> 16u64) & 0xFFu64) as u8
  out[6] = ((value >> 8u64) & 0xFFu64) as u8
  out[7] = (value & 0xFFu64) as u8
  QuicVarintEncodeResult { status: NET_OK, written: 8u64 }
}

pub fn quic_varint_decode(input: &[u8]) -> QuicVarintDecodeResult {
  let n = input.len()
  if n < 1usize {
    return QuicVarintDecodeResult { status: NET_ERR_BOUNDS, value: 0u64, consumed: 0u64 }
  }
  let b0 = input[0] as u64
  let prefix = b0 >> 6u64
  if prefix == 0u64 {
    return QuicVarintDecodeResult { status: NET_OK, value: b0, consumed: 1u64 }
  }
  if prefix == 1u64 {
    if n < 2usize {
      return QuicVarintDecodeResult { status: NET_ERR_BOUNDS, value: 0u64, consumed: 0u64 }
    }
    let v = ((b0 & 0x3Fu64) << 8u64) | (input[1] as u64)
    return QuicVarintDecodeResult { status: NET_OK, value: v, consumed: 2u64 }
  }
  if prefix == 2u64 {
    if n < 4usize {
      return QuicVarintDecodeResult { status: NET_ERR_BOUNDS, value: 0u64, consumed: 0u64 }
    }
    let v = ((b0 & 0x3Fu64) << 24u64) |
      ((input[1] as u64) << 16u64) |
      ((input[2] as u64) << 8u64) |
      (input[3] as u64)
    return QuicVarintDecodeResult { status: NET_OK, value: v, consumed: 4u64 }
  }
  if n < 8usize {
    return QuicVarintDecodeResult { status: NET_ERR_BOUNDS, value: 0u64, consumed: 0u64 }
  }
  let v = ((b0 & 0x3Fu64) << 56u64) |
    ((input[1] as u64) << 48u64) |
    ((input[2] as u64) << 40u64) |
    ((input[3] as u64) << 32u64) |
    ((input[4] as u64) << 24u64) |
    ((input[5] as u64) << 16u64) |
    ((input[6] as u64) << 8u64) |
    (input[7] as u64)
  QuicVarintDecodeResult { status: NET_OK, value: v, consumed: 8u64 }
}

pub fn quic_parse_header_view(pkt: &[u8]) -> QuicHeaderView {
  let n = pkt.len()
  if n < 1usize {
    return QuicHeaderView {
      status: NET_ERR_BOUNDS,
      is_long_header: false,
      first_byte: 0u8,
      version: 0u32,
      dcid_offset: 0u64,
      dcid_len: 0u8,
      scid_offset: 0u64,
      scid_len: 0u8,
    }
  }
  let fb = pkt[0]
  if (fb & 0x40u8) == 0u8 {
    return QuicHeaderView {
      status: NET_ERR_PROTO,
      is_long_header: false,
      first_byte: fb,
      version: 0u32,
      dcid_offset: 0u64,
      dcid_len: 0u8,
      scid_offset: 0u64,
      scid_len: 0u8,
    }
  }
  if (fb & 0x80u8) == 0u8 {
    return QuicHeaderView {
      status: NET_OK,
      is_long_header: false,
      first_byte: fb,
      version: 0u32,
      dcid_offset: 0u64,
      dcid_len: 0u8,
      scid_offset: 0u64,
      scid_len: 0u8,
    }
  }
  if n < 7usize {
    return QuicHeaderView {
      status: NET_ERR_BOUNDS,
      is_long_header: false,
      first_byte: fb,
      version: 0u32,
      dcid_offset: 0u64,
      dcid_len: 0u8,
      scid_offset: 0u64,
      scid_len: 0u8,
    }
  }
  let ver = ((pkt[1] as u32) << 24u32) | ((pkt[2] as u32) << 16u32) |
            ((pkt[3] as u32) << 8u32) | (pkt[4] as u32)
  let dlen = pkt[5]
  let dlen_sz = dlen as usize
  if dlen_sz > 20usize {
    return QuicHeaderView {
      status: NET_ERR_PROTO,
      is_long_header: false,
      first_byte: fb,
      version: 0u32,
      dcid_offset: 0u64,
      dcid_len: 0u8,
      scid_offset: 0u64,
      scid_len: 0u8,
    }
  }
  if 7usize + dlen_sz > n {
    return QuicHeaderView {
      status: NET_ERR_BOUNDS,
      is_long_header: false,
      first_byte: fb,
      version: 0u32,
      dcid_offset: 0u64,
      dcid_len: 0u8,
      scid_offset: 0u64,
      scid_len: 0u8,
    }
  }
  let slen = pkt[6usize + dlen_sz]
  let slen_sz = slen as usize
  if slen_sz > 20usize {
    return QuicHeaderView {
      status: NET_ERR_PROTO,
      is_long_header: false,
      first_byte: fb,
      version: 0u32,
      dcid_offset: 0u64,
      dcid_len: 0u8,
      scid_offset: 0u64,
      scid_len: 0u8,
    }
  }
  if 7usize + dlen_sz + slen_sz > n {
    return QuicHeaderView {
      status: NET_ERR_BOUNDS,
      is_long_header: false,
      first_byte: fb,
      version: 0u32,
      dcid_offset: 0u64,
      dcid_len: 0u8,
      scid_offset: 0u64,
      scid_len: 0u8,
    }
  }
  let doff = if dlen_sz > 0usize { 6u64 } else { 0u64 }
  let soff = if slen_sz > 0usize { (7usize + dlen_sz) as u64 } else { 0u64 }
  QuicHeaderView {
    status: NET_OK,
    is_long_header: true,
    first_byte: fb,
    version: ver,
    dcid_offset: doff,
    dcid_len: dlen,
    scid_offset: soff,
    scid_len: slen,
  }
}

pub fn net_fnv1a64(data: &[u8]) -> u64 {
  let mut h = NET_FNV1A_OFFSET
  let n = data.len()
  let mut i = 0usize
  while i + 4usize <= n {
    h = wrapping_mul(h ^ (data[i] as u64), NET_FNV1A_PRIME)
    h = wrapping_mul(h ^ (data[i + 1usize] as u64), NET_FNV1A_PRIME)
    h = wrapping_mul(h ^ (data[i + 2usize] as u64), NET_FNV1A_PRIME)
    h = wrapping_mul(h ^ (data[i + 3usize] as u64), NET_FNV1A_PRIME)
    i = i + 4usize
  }
  while i < n {
    h = wrapping_mul(h ^ (data[i] as u64), NET_FNV1A_PRIME)
    i = i + 1usize
  }
  h
}

// -------- Group 2: RFC 9113 HTTP/2 RST_STREAM, PING, GOAWAY & SETTINGS --------

pub const H2_HEADER_LEN: usize = 9usize;
pub const H2_DEFAULT_MAX_FRAME_SIZE: u32 = 16384u32;
pub const H2_HARD_MAX_FRAME_SIZE: u32 = 16777215u32;
pub const H2_STREAM_ID_MASK: u32 = 0x7FFFFFFFu32;

pub const H2_DATA: u8 = 0x0u8;
pub const H2_HEADERS: u8 = 0x1u8;
pub const H2_PRIORITY: u8 = 0x2u8;
pub const H2_RST_STREAM: u8 = 0x3u8;
pub const H2_SETTINGS: u8 = 0x4u8;
pub const H2_PUSH_PROMISE: u8 = 0x5u8;
pub const H2_PING: u8 = 0x6u8;
pub const H2_GOAWAY: u8 = 0x7u8;
pub const H2_WINDOW_UPDATE: u8 = 0x8u8;
pub const H2_CONTINUATION: u8 = 0x9u8;

pub const H2_FLAG_END_STREAM: u8 = 0x01u8;
pub const H2_FLAG_ACK: u8 = 0x01u8;
pub const H2_FLAG_END_HEADERS: u8 = 0x04u8;

pub struct H2Frame {
  pub length: u32,
  pub frame_type: u8,
  pub flags: u8,
  pub stream_id: u32,
  pub payload_offset: usize,
  pub payload_len: usize,
}

pub struct H2EncodeResult {
  pub status: i32,
  pub written: usize,
}

pub struct H2U32Result {
  pub status: i32,
  pub value: u32,
}

pub struct H2PingDecodeResult {
  pub status: i32,
  pub is_ack: bool,
  pub opaque: [u8; 8],
}

pub struct H2GoawayDecodeResult {
  pub status: i32,
  pub last_stream_id: u32,
  pub error_code: u32,
  pub debug_offset: usize,
  pub debug_len: usize,
}

pub struct H2Settings {
  pub header_table_size: u32,
  pub enable_push: u32,
  pub max_concurrent_streams: u32,
  pub initial_window_size: u32,
  pub max_frame_size: u32,
  pub max_header_list_size: u32,
  pub pending_ack: u32,
}

pub struct H2SettingsApplyResult {
  pub status: i32,
  pub need_ack: bool,
}

pub fn h2_encode_frame(
  out: &mut [u8],
  frame_type: u8,
  flags: u8,
  stream_id: u32,
  payload: &[u8],
  max_frame_size_in: u32
) -> H2EncodeResult {
  let max_fs = if max_frame_size_in == 0u32 {
    H2_DEFAULT_MAX_FRAME_SIZE
  } else if max_frame_size_in > H2_HARD_MAX_FRAME_SIZE {
    H2_HARD_MAX_FRAME_SIZE
  } else {
    max_frame_size_in
  }
  let plen = payload.len() as u32
  if frame_type > H2_CONTINUATION || plen > max_fs || stream_id > H2_STREAM_ID_MASK {
    return H2EncodeResult { status: NET_ERR_PROTO, written: 0usize }
  }
  if (frame_type == H2_SETTINGS || frame_type == H2_PING || frame_type == H2_GOAWAY) && stream_id != 0u32 {
    return H2EncodeResult { status: NET_ERR_PROTO, written: 0usize }
  }
  if (frame_type == H2_DATA || frame_type == H2_HEADERS || frame_type == H2_RST_STREAM ||
      frame_type == H2_CONTINUATION || frame_type == H2_PRIORITY) && stream_id == 0u32 {
    return H2EncodeResult { status: NET_ERR_PROTO, written: 0usize }
  }
  if frame_type == H2_PING && plen != 8u32 {
    return H2EncodeResult { status: NET_ERR_PROTO, written: 0usize }
  }
  if frame_type == H2_WINDOW_UPDATE && plen != 4u32 {
    return H2EncodeResult { status: NET_ERR_PROTO, written: 0usize }
  }
  if frame_type == H2_RST_STREAM && plen != 4u32 {
    return H2EncodeResult { status: NET_ERR_PROTO, written: 0usize }
  }
  let total = H2_HEADER_LEN + payload.len()
  if total > out.len() {
    return H2EncodeResult { status: NET_ERR_BOUNDS, written: 0usize }
  }
  out[0] = ((plen >> 16u32) & 0xFFu32) as u8
  out[1] = ((plen >> 8u32) & 0xFFu32) as u8
  out[2] = (plen & 0xFFu32) as u8
  out[3] = frame_type
  out[4] = flags
  out[5] = ((stream_id >> 24u32) & 0x7Fu32) as u8
  out[6] = ((stream_id >> 16u32) & 0xFFu32) as u8
  out[7] = ((stream_id >> 8u32) & 0xFFu32) as u8
  out[8] = (stream_id & 0xFFu32) as u8
  let mut i = 0usize
  let pn = payload.len()
  while i < pn {
    out[H2_HEADER_LEN + i] = payload[i]
    i = i + 1usize
  }
  H2EncodeResult { status: NET_OK, written: total }
}

pub fn h2_encode_rst_stream(out: &mut [u8], stream_id: u32, error_code: u32) -> H2EncodeResult {
  if stream_id == 0u32 || stream_id > H2_STREAM_ID_MASK {
    return H2EncodeResult { status: NET_ERR_PROTO, written: 0usize }
  }
  let payload: [u8; 4] = [
    ((error_code >> 24u32) & 0xFFu32) as u8,
    ((error_code >> 16u32) & 0xFFu32) as u8,
    ((error_code >> 8u32) & 0xFFu32) as u8,
    (error_code & 0xFFu32) as u8
  ]
  h2_encode_frame(out, H2_RST_STREAM, 0u8, stream_id, &payload, H2_DEFAULT_MAX_FRAME_SIZE)
}

pub fn h2_decode_rst_stream(frame: &H2Frame, payload: &[u8]) -> H2U32Result {
  if frame.frame_type != H2_RST_STREAM || frame.length != 4u32 ||
     frame.stream_id == 0u32 || payload.len() < 4usize {
    return H2U32Result { status: NET_ERR_PROTO, value: 0u32 }
  }
  let ec = ((payload[0] as u32) << 24u32) |
           ((payload[1] as u32) << 16u32) |
           ((payload[2] as u32) << 8u32) |
           (payload[3] as u32)
  H2U32Result { status: NET_OK, value: ec }
}

pub fn h2_encode_ping(out: &mut [u8], is_ack: bool, opaque: &[u8]) -> H2EncodeResult {
  if opaque.len() < 8usize {
    return H2EncodeResult { status: NET_ERR_ARGS, written: 0usize }
  }
  let flags = if is_ack { H2_FLAG_ACK } else { 0u8 }
  h2_encode_frame(out, H2_PING, flags, 0u32, &opaque[0..8], H2_DEFAULT_MAX_FRAME_SIZE)
}

pub fn h2_decode_ping(frame: &H2Frame, payload: &[u8]) -> H2PingDecodeResult {
  let mut op: [u8; 8] = [0u8; 8]
  if frame.frame_type != H2_PING || frame.length != 8u32 ||
     frame.stream_id != 0u32 || payload.len() < 8usize {
    return H2PingDecodeResult { status: NET_ERR_PROTO, is_ack: false, opaque: op }
  }
  op[0] = payload[0]
  op[1] = payload[1]
  op[2] = payload[2]
  op[3] = payload[3]
  op[4] = payload[4]
  op[5] = payload[5]
  op[6] = payload[6]
  op[7] = payload[7]
  H2PingDecodeResult { status: NET_OK, is_ack: (frame.flags & H2_FLAG_ACK) != 0u8, opaque: op }
}

pub fn h2_encode_goaway(
  out: &mut [u8],
  last_stream_id: u32,
  error_code: u32,
  debug_data: &[u8]
) -> H2EncodeResult {
  if last_stream_id > H2_STREAM_ID_MASK {
    return H2EncodeResult { status: NET_ERR_PROTO, written: 0usize }
  }
  let dlen = debug_data.len()
  if dlen > (H2_DEFAULT_MAX_FRAME_SIZE as usize) - 8usize {
    return H2EncodeResult { status: NET_ERR_PROTO, written: 0usize }
  }
  let plen = (8usize + dlen) as u32
  let total = 9usize + (plen as usize)
  if out.len() < total {
    return H2EncodeResult { status: NET_ERR_NOMEM, written: 0usize }
  }
  out[0] = ((plen >> 16u32) & 0xFFu32) as u8
  out[1] = ((plen >> 8u32) & 0xFFu32) as u8
  out[2] = (plen & 0xFFu32) as u8
  out[3] = H2_GOAWAY
  out[4] = 0u8
  out[5] = 0u8
  out[6] = 0u8
  out[7] = 0u8
  out[8] = 0u8
  let lsid = last_stream_id & H2_STREAM_ID_MASK
  out[9] = ((lsid >> 24u32) & 0xFFu32) as u8
  out[10] = ((lsid >> 16u32) & 0xFFu32) as u8
  out[11] = ((lsid >> 8u32) & 0xFFu32) as u8
  out[12] = (lsid & 0xFFu32) as u8
  out[13] = ((error_code >> 24u32) & 0xFFu32) as u8
  out[14] = ((error_code >> 16u32) & 0xFFu32) as u8
  out[15] = ((error_code >> 8u32) & 0xFFu32) as u8
  out[16] = (error_code & 0xFFu32) as u8
  let mut i = 0usize
  while i < dlen {
    out[17usize + i] = debug_data[i]
    i = i + 1usize
  }
  H2EncodeResult { status: NET_OK, written: total }
}

pub fn h2_decode_goaway(frame: &H2Frame, payload: &[u8]) -> H2GoawayDecodeResult {
  if frame.frame_type != H2_GOAWAY || frame.stream_id != 0u32 ||
     frame.length < 8u32 || payload.len() < (frame.length as usize) {
    return H2GoawayDecodeResult {
      status: NET_ERR_PROTO,
      last_stream_id: 0u32,
      error_code: 0u32,
      debug_offset: 0usize,
      debug_len: 0usize,
    }
  }
  let lsid = (((payload[0] & 0x7Fu8) as u32) << 24u32) |
             ((payload[1] as u32) << 16u32) |
             ((payload[2] as u32) << 8u32) |
             (payload[3] as u32)
  let ec = ((payload[4] as u32) << 24u32) |
           ((payload[5] as u32) << 16u32) |
           ((payload[6] as u32) << 8u32) |
           (payload[7] as u32)
  let dlen = (frame.length as usize) - 8usize
  let doff = if dlen > 0usize { 8usize } else { 0usize }
  H2GoawayDecodeResult {
    status: NET_OK,
    last_stream_id: lsid,
    error_code: ec,
    debug_offset: doff,
    debug_len: dlen,
  }
}

pub fn h2_settings_init() -> H2Settings {
  H2Settings {
    header_table_size: 4096u32,
    enable_push: 1u32,
    max_concurrent_streams: 0xFFFFFFFFu32,
    initial_window_size: 65535u32,
    max_frame_size: H2_DEFAULT_MAX_FRAME_SIZE,
    max_header_list_size: 0xFFFFFFFFu32,
    pending_ack: 0u32,
  }
}

pub fn h2_encode_settings_ack(out: &mut [u8]) -> H2EncodeResult {
  if out.len() < 9usize {
    return H2EncodeResult { status: NET_ERR_NOMEM, written: 0usize }
  }
  out[0] = 0u8
  out[1] = 0u8
  out[2] = 0u8
  out[3] = H2_SETTINGS
  out[4] = H2_FLAG_ACK
  out[5] = 0u8
  out[6] = 0u8
  out[7] = 0u8
  out[8] = 0u8
  H2EncodeResult { status: NET_OK, written: 9usize }
}

pub fn h2_apply_settings_frame(
  s: &mut H2Settings,
  frame: &H2Frame,
  payload: &[u8]
) -> H2SettingsApplyResult {
  if frame.frame_type != H2_SETTINGS || frame.stream_id != 0u32 {
    return H2SettingsApplyResult { status: NET_ERR_PROTO, need_ack: false }
  }
  if (frame.flags & H2_FLAG_ACK) != 0u8 {
    if frame.length != 0u32 || s.pending_ack == 0u32 {
      return H2SettingsApplyResult { status: NET_ERR_PROTO, need_ack: false }
    }
    s.pending_ack = s.pending_ack - 1u32
    return H2SettingsApplyResult { status: NET_OK, need_ack: false }
  }
  if (frame.length % 6u32) != 0u32 {
    return H2SettingsApplyResult { status: NET_ERR_PROTO, need_ack: false }
  }
  let flen = frame.length as usize
  if flen > 0usize && payload.len() < flen {
    return H2SettingsApplyResult { status: NET_ERR_PROTO, need_ack: false }
  }
  let mut hts = s.header_table_size
  let mut ep = s.enable_push
  let mut mcs = s.max_concurrent_streams
  let mut iws = s.initial_window_size
  let mut mfs = s.max_frame_size
  let mut mhls = s.max_header_list_size
  let mut off = 0usize
  while off < flen {
    let id = ((payload[off] as u32) << 8u32) | (payload[off + 1usize] as u32)
    let val = ((payload[off + 2usize] as u32) << 24u32) |
              ((payload[off + 3usize] as u32) << 16u32) |
              ((payload[off + 4usize] as u32) << 8u32) |
              (payload[off + 5usize] as u32)
    if id == 0x01u32 {
      hts = val
    } else if id == 0x02u32 {
      if val > 1u32 {
        return H2SettingsApplyResult { status: NET_ERR_PROTO, need_ack: false }
      }
      ep = val
    } else if id == 0x03u32 {
      mcs = val
    } else if id == 0x04u32 {
      if val > 0x7FFFFFFFu32 {
        return H2SettingsApplyResult { status: NET_ERR_PROTO, need_ack: false }
      }
      iws = val
    } else if id == 0x05u32 {
      if val < 16384u32 || val > 16777215u32 {
        return H2SettingsApplyResult { status: NET_ERR_PROTO, need_ack: false }
      }
      mfs = val
    } else if id == 0x06u32 {
      mhls = val
    }
    off = off + 6usize
  }
  s.header_table_size = hts
  s.enable_push = ep
  s.max_concurrent_streams = mcs
  s.initial_window_size = iws
  s.max_frame_size = mfs
  s.max_header_list_size = mhls
  H2SettingsApplyResult { status: NET_OK, need_ack: true }
}
