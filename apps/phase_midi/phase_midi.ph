// phase_midi.ph - Pure-Phase Zero-Unsafe Standard MIDI File (SMF Type 0/1)
// Parser, Deterministic 64-Voice Polyphonic 48 kHz FM/Subtractive Audio
// Synthesizer -> 16-bit Stereo PCM WAV Writer, and 1600x900 Phase Quantum
// Piano-Roll & 256-Bin FFT Harmonic Spectrogram PNG Renderer.
//
// Zero external audio/image libraries. Zero unsafe. Pure ASCII source.
//
// Still leans on:
//   - phasec compiler + clang native ARM64 linker + minimal phase_rt runtime
//   - macOS libSystem POSIX syscalls (open, creat, lseek, read, write, close, getenv, strlen)

use std::env::env_is_nonempty
use std::fs::{open_ro, fstat_fields, read_fd_range, close_fd}

// Constants & fail-closed capacities
const MAX_FILE_BYTES: usize = 33554432usize      // 32 MiB MIDI cap
const MAX_TRACKS: usize = 64usize
const MAX_EVENTS: usize = 65536usize
const MAX_NOTES: usize = 16384usize
const MAX_TEMPOS: usize = 1024usize
const MAX_VOICES: usize = 64usize
const MAX_CHANNELS: usize = 16usize
const SAMPLE_RATE: u32 = 48000u32
const SAMPLE_RATE_F: f64 = 48000.0
const TWO_PI: f64 = 6.28318530717958647692
const PI: f64 = 3.14159265358979323846
const CTRL_BLOCK: usize = 32usize
const MAX_RENDER_SAMPLES: usize = 14400000usize  // 5 min @ 48 kHz

// Error codes (negative -> fail-closed rc=3 on stderr, stdout=0 B)
const MIDI_OK: i32 = 0i32
const ERR_TRUNC: i32 = -1i32
const ERR_BAD_MAGIC: i32 = -2i32
const ERR_BAD_HDR_LEN: i32 = -3i32
const ERR_BAD_FORMAT: i32 = -4i32
const ERR_BAD_TRACK_CNT: i32 = -5i32
const ERR_ZERO_PPQ: i32 = -6i32
const ERR_UNSUPPORTED_SMPTE: i32 = -7i32
const ERR_BAD_TRK_MAGIC: i32 = -8i32
const ERR_VLQ_OVERFLOW: i32 = -9i32
const ERR_BAD_RUNNING_STATUS: i32 = -10i32
const ERR_BAD_DATA_BYTE: i32 = -11i32
const ERR_BAD_META: i32 = -12i32
const ERR_MISSING_EOT: i32 = -13i32
const ERR_CAP_EXCEEDED: i32 = -14i32
const ERR_BAD_STATUS: i32 = -15i32

// Event kinds (packed into u8 ev_kind[])
const EV_NOTE_OFF: u8 = 1u8
const EV_NOTE_ON: u8 = 2u8
const EV_POLY_AT: u8 = 3u8
const EV_CC: u8 = 4u8
const EV_PROG: u8 = 5u8
const EV_CHAN_AT: u8 = 6u8
const EV_PITCH_BEND: u8 = 7u8
const EV_TEMPO: u8 = 8u8
const EV_TIME_SIG: u8 = 9u8
const EV_KEY_SIG: u8 = 10u8
const EV_TRACK_NAME: u8 = 11u8
const EV_EOT: u8 = 12u8
const EV_SYSEX: u8 = 13u8

// Voice envelope stages
const STAGE_OFF: u8 = 0u8
const STAGE_ATTACK: u8 = 1u8
const STAGE_DECAY: u8 = 2u8
const STAGE_SUSTAIN: u8 = 3u8
const STAGE_RELEASE: u8 = 4u8
const STAGE_STEAL_FADE: u8 = 5u8

// ============================================================================
// 1. Low-Level I/O, ANSI/NO_COLOR, Endian, Hash & Math Helpers
// ============================================================================

fn err_name(code: i32) -> str {
  if code == MIDI_OK { return "ok" }
  if code == ERR_TRUNC { return "truncated MIDI stream" }
  if code == ERR_BAD_MAGIC { return "invalid MThd magic" }
  if code == ERR_BAD_HDR_LEN { return "invalid MThd header length (expected 6)" }
  if code == ERR_BAD_FORMAT { return "unsupported SMF format (expected 0 or 1)" }
  if code == ERR_BAD_TRACK_CNT { return "invalid SMF track count" }
  if code == ERR_ZERO_PPQ { return "invalid zero PPQ division" }
  if code == ERR_UNSUPPORTED_SMPTE { return "unsupported SMPTE timecode division" }
  if code == ERR_BAD_TRK_MAGIC { return "invalid MTrk chunk magic" }
  if code == ERR_VLQ_OVERFLOW { return "VLQ delta-time overflow (>4 bytes)" }
  if code == ERR_BAD_RUNNING_STATUS { return "corrupt running status without prior channel status" }
  if code == ERR_BAD_DATA_BYTE { return "invalid MIDI data byte (>= 0x80)" }
  if code == ERR_BAD_META { return "corrupt meta event payload or length" }
  if code == ERR_MISSING_EOT { return "missing 0x2F End of Track meta event" }
  if code == ERR_CAP_EXCEEDED { return "event or track capacity exceeded" }
  if code == ERR_BAD_STATUS { return "unsupported or invalid MIDI status byte" }
  "unknown MIDI error"
}

fn abs_f64(x: f64) -> f64 {
  if x < 0.0 { 0.0 - x } else { x }
}

fn clamp_f64(x: f64, lo: f64, hi: f64) -> f64 {
  if x < lo { lo } else if x > hi { hi } else { x }
}

fn soft_clip(x: f64) -> f64 {
  // Exact symmetric tanh(x) via exp(-2|x|), zero NaN/Inf/wrap
  if !(x == x) { return 0.0 }
  let ax: f64 = if x < 0.0 { 0.0 - x } else { x }
  if ax > 18.0 {
    return if x < 0.0 { -1.0 } else { 1.0 }
  }
  let e: f64 = exp(0.0 - 2.0 * ax)
  let t: f64 = (1.0 - e) / (1.0 + e)
  if x < 0.0 { 0.0 - t } else { t }
}

fn fnv1a_u64(h: u64, v: u64) -> u64 {
  let mut r: u64 = h
  let mut x: u64 = v
  for _i in 0usize..8usize {
    r = wrapping_mul(r ^ (x & 255u64), 1099511628211u64)
    x = x >> 8u64
  }
  r
}

fn fnv1a_bytes(buf: &[u8], start: usize, len: usize) -> u64 {
  let mut h: u64 = 14695981039346656037u64
  for i in 0usize..len {
    h = wrapping_mul(h ^ (buf[start + i] as u64), 1099511628211u64)
  }
  h
}

fn write_u64_dec(buf: &mut [u8], off: usize, val: u64) -> usize {
  if val == 0u64 {
    if off < buf.len() { buf[off] = 48u8 }
    return 1usize
  }
  let mut tmp: u64 = val
  let mut n: usize = 0usize
  while tmp > 0u64 {
    n = n + 1usize
    tmp = tmp / 10u64
  }
  let mut v: u64 = val
  let mut i: usize = n
  while i > 0usize {
    i = i - 1usize
    let d: u8 = (48u64 + (v % 10u64)) as u8
    if off + i < buf.len() { buf[off + i] = d }
    v = v / 10u64
  }
  n
}

fn stdout_str(s: str) -> () {
  let n: usize = s.len()
  if n == 0usize { return }
  region r {
    let mut b = alloc<u8>(n) in r
    for i in 0usize..n { b[i] = str_byte(s, i) }
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stderr_str(s: str) -> () {
  let n: usize = s.len()
  if n == 0usize { return }
  region r {
    let mut b = alloc<u8>(n) in r
    for i in 0usize..n { b[i] = str_byte(s, i) }
    let _w: i64 = write_stderr_bytes(&b[0usize..n])
    stderr_flush()
  }
}

fn stdout_esc(color: bool, seq: str) -> () {
  if !color { return }
  let n: usize = seq.len()
  region r {
    let mut b = alloc<u8>(n + 1usize) in r
    b[0usize] = 27u8
    for i in 0usize..n { b[i + 1usize] = str_byte(seq, i) }
    let _w: i64 = write_stdout_bytes(&b[0usize..(n + 1usize)])
  }
}

fn stdout_u64(val: u64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    let n: usize = write_u64_dec(b, 0usize, val)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_i64(val: i64) -> () {
  if val < 0i64 {
    stdout_str("-")
    stdout_u64((0i64 - val) as u64)
  } else {
    stdout_u64(val as u64)
  }
}

fn stdout_fixed2(hundredths: u64) -> () {
  stdout_u64(hundredths / 100u64)
  let frac: u64 = hundredths % 100u64
  region r {
    let mut b = alloc<u8>(3usize) in r
    b[0usize] = 46u8
    b[1usize] = (48u64 + (frac / 10u64)) as u8
    b[2usize] = (48u64 + (frac % 10u64)) as u8
    let _w: i64 = write_stdout_bytes(&b[0usize..3usize])
  }
}

fn stdout_hex_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(16usize) in r
    for i in 0usize..16usize {
      let sh: u64 = ((15usize - i) * 4usize) as u64
      let nib: u32 = ((v >> sh) & 15u64) as u32
      b[i] = if nib < 10u32 { (48u32 + nib) as u8 } else { (87u32 + nib) as u8 }
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..16usize])
  }
}

fn has_no_color_env() -> bool {
  env_is_nonempty("NO_COLOR")
}

fn path_cstr_len(path_z: &[u8]) -> usize {
  let mut plen: usize = 0usize
  let lim: usize = path_z.len()
  while plen < lim && path_z[plen] != 0u8 { plen = plen + 1usize }
  plen
}

fn get_file_size(path_z: &[u8]) -> i64 {
  let plen: usize = path_cstr_len(path_z)
  if plen == 0usize || plen >= 4096usize { return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let mut st_f: [u64; 8] = [0u64; 8]
  if fstat_fields(fd, &mut st_f) != 0i32 || (st_f[1usize] & 61440u64) == 16384u64 {
    let _c: i32 = close_fd(fd)
    return -1i64
  }
  let _c: i32 = close_fd(fd)
  st_f[4usize] as i64
}

fn read_file_exact(path_z: &[u8], out: &mut [u8], need: usize) -> i64 {
  let plen: usize = path_cstr_len(path_z)
  if plen == 0usize || plen >= 4096usize || need > out.len() { return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let mut got: usize = 0usize
  while got < need {
    let n: i64 = read_fd_range(fd, &mut out[got..need], need - got)
    if n <= 0i64 { break }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  if got != need { return -2i64 }
  got as i64
}

fn write_file_all(path_z: &[u8], data: &[u8], len: usize) -> i64 {
  let plen: usize = path_cstr_len(path_z)
  if plen == 0usize || plen >= 4096usize || len > data.len() { return -1i64 }
  let w: i64 = write_bytes(bytes_to_str(path_z, plen), &data[0usize..len])
  if w < 0i64 { return -1i64 }
  if w != (len as i64) { return -2i64 }
  w
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(lit, i) { return false }
  }
  true
}

fn parse_u64_ascii(buf: &[u8], off: usize, len: usize) -> i64 {
  if len == 0usize || off + len > buf.len() { return -1i64 }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    let d: u64 = (c - 48u8) as u64
    if v > 1844674407370955161u64 { return -1i64 }
    v = v * 10u64 + d
  }
  v as i64
}

fn rd_u16_be(b: &[u8], off: usize) -> u16 {
  ((b[off] as u16) << 8u16) | (b[off + 1usize] as u16)
}

fn rd_u32_be(b: &[u8], off: usize) -> u32 {
  ((b[off] as u32) << 24u32) | ((b[off + 1usize] as u32) << 16u32) | ((b[off + 2usize] as u32) << 8u32) | (b[off + 3usize] as u32)
}

fn wr_u16_be(b: &mut [u8], off: usize, v: u16) -> () {
  b[off] = ((v >> 8u16) & 255u16) as u8
  b[off + 1usize] = (v & 255u16) as u8
}

fn wr_u24_be(b: &mut [u8], off: usize, v: u32) -> () {
  b[off] = ((v >> 16u32) & 255u32) as u8
  b[off + 1usize] = ((v >> 8u32) & 255u32) as u8
  b[off + 2usize] = (v & 255u32) as u8
}

fn wr_u32_be(b: &mut [u8], off: usize, v: u32) -> () {
  b[off] = ((v >> 24u32) & 255u32) as u8
  b[off + 1usize] = ((v >> 16u32) & 255u32) as u8
  b[off + 2usize] = ((v >> 8u32) & 255u32) as u8
  b[off + 3usize] = (v & 255u32) as u8
}

fn wr_u16_le(b: &mut [u8], off: usize, v: u16) -> () {
  b[off] = (v & 255u16) as u8
  b[off + 1usize] = ((v >> 8u16) & 255u16) as u8
}

fn wr_u32_le(b: &mut [u8], off: usize, v: u32) -> () {
  b[off] = (v & 255u32) as u8
  b[off + 1usize] = ((v >> 8u32) & 255u32) as u8
  b[off + 2usize] = ((v >> 16u32) & 255u32) as u8
  b[off + 3usize] = ((v >> 24u32) & 255u32) as u8
}

// ============================================================================
// 2. Standard MIDI File (SMF Type 0/1) VLQ, Parser & Writer
// ============================================================================

// Read canonical 1..4 byte VLQ at data[pos..end].
// Writes decoded value to out_val[0] and new pos to out_pos[0].
fn read_vlq(data: &[u8], pos: usize, end: usize, out_val: &mut [u32], out_pos: &mut [usize]) -> i32 {
  let mut v: u32 = 0u32
  let mut p: usize = pos
  for i in 0usize..4usize {
    if p >= end { return ERR_TRUNC }
    let b: u8 = data[p]
    p = p + 1usize
    v = (v << 7u32) | ((b & 127u8) as u32)
    if (b & 128u8) == 0u8 {
      out_val[0] = v
      out_pos[0] = p
      return MIDI_OK
    }
    if i == 3usize {
      return ERR_VLQ_OVERFLOW
    }
  }
  ERR_VLQ_OVERFLOW
}

// Write canonical 1..4 byte VLQ (0..0x0FFFFFFF). Returns bytes written, or -1 on overflow.
fn write_vlq(out: &mut [u8], pos: usize, val: u32) -> i32 {
  if val > 268435455u32 { return -1i32 }
  let mut tmp0: u8 = (val & 127u32) as u8
  let mut tmp1: u8 = 0u8
  let mut tmp2: u8 = 0u8
  let mut tmp3: u8 = 0u8
  let mut n: usize = 1usize
  let mut v: u32 = val >> 7u32
  if v > 0u32 { tmp1 = ((v & 127u32) as u8) | 128u8; n = 2usize; v = v >> 7u32 }
  if v > 0u32 { tmp2 = ((v & 127u32) as u8) | 128u8; n = 3usize; v = v >> 7u32 }
  if v > 0u32 { tmp3 = ((v & 127u32) as u8) | 128u8; n = 4usize }
  if pos + n > out.len() { return -1i32 }
  if n == 4usize {
    out[pos] = tmp3; out[pos + 1usize] = tmp2; out[pos + 2usize] = tmp1; out[pos + 3usize] = tmp0
  } else if n == 3usize {
    out[pos] = tmp2; out[pos + 1usize] = tmp1; out[pos + 2usize] = tmp0
  } else if n == 2usize {
    out[pos] = tmp1; out[pos + 1usize] = tmp0
  } else {
    out[pos] = tmp0
  }
  n as i32
}

// Parse SMF Type 0 / Type 1 byte stream into flat SoA event arrays.
// hdr_out[0]=format, [1]=ntrks, [2]=ppq, [3]=n_events, [4]=max_tick, [5]=n_tempos, [6]=n_notes_on, [7]=event_digest
fn parse_smf(
  data: &[u8],
  len: usize,
  ev_tick: &mut [u64],
  ev_track: &mut [u16],
  ev_seq: &mut [u32],
  ev_kind: &mut [u8],
  ev_ch: &mut [u8],
  ev_d1: &mut [u32],
  ev_d2: &mut [u32],
  hdr_out: &mut [u64]
) -> i32 {
  if len < 14usize { return ERR_TRUNC }
  // Check "MThd"
  if data[0usize] != 77u8 || data[1usize] != 84u8 || data[2usize] != 104u8 || data[3usize] != 100u8 {
    return ERR_BAD_MAGIC
  }
  let hdr_len: u32 = rd_u32_be(data, 4usize)
  if hdr_len != 6u32 { return ERR_BAD_HDR_LEN }
  let fmt: u16 = rd_u16_be(data, 8usize)
  let ntrks: u16 = rd_u16_be(data, 10usize)
  let div: u16 = rd_u16_be(data, 12usize)
  if fmt > 1u16 { return ERR_BAD_FORMAT }
  if ntrks == 0u16 || (ntrks as usize) > MAX_TRACKS { return ERR_BAD_TRACK_CNT }
  if fmt == 0u16 && ntrks != 1u16 { return ERR_BAD_TRACK_CNT }
  if (div & 32768u16) != 0u16 { return ERR_UNSUPPORTED_SMPTE }
  if div == 0u16 { return ERR_ZERO_PPQ }

  let mut pos: usize = 14usize
  let mut ev_cnt: usize = 0usize
  let mut max_tick: u64 = 0u64
  let mut n_tempos: u64 = 0u64
  let mut n_notes_on: u64 = 0u64

  region vr {
    let mut vlq_val = alloc<u32>(1usize) in vr
    let mut vlq_pos = alloc<usize>(1usize) in vr

    for trk in 0usize..(ntrks as usize) {
      if pos + 8usize > len { return ERR_TRUNC }
      // Check "MTrk"
      if data[pos] != 77u8 || data[pos + 1usize] != 84u8 || data[pos + 2usize] != 114u8 || data[pos + 3usize] != 107u8 {
        return ERR_BAD_TRK_MAGIC
      }
      let trk_len: usize = rd_u32_be(data, pos + 4usize) as usize
      pos = pos + 8usize
      if pos + trk_len > len { return ERR_TRUNC }
      let trk_end: usize = pos + trk_len
      let mut p: usize = pos
      let mut abs_tick: u64 = 0u64
      let mut running: u8 = 0u8
      let mut saw_eot: bool = false

      while p < trk_end {
        let rc_dt: i32 = read_vlq(data, p, trk_end, vlq_val, vlq_pos)
        if rc_dt != MIDI_OK { return rc_dt }
        abs_tick = abs_tick + (vlq_val[0] as u64)
        p = vlq_pos[0]
        if p >= trk_end { return ERR_TRUNC }

        let mut status: u8 = data[p]
        if (status & 128u8) != 0u8 {
          p = p + 1usize
          if status >= 128u8 && status <= 239u8 {
            running = status
          } else {
            // Meta or SysEx clears running status per SMF 1.0
            running = 0u8
          }
        } else {
          if running == 0u8 { return ERR_BAD_RUNNING_STATUS }
          status = running
        }

        if status == 255u8 {
          // Meta Event: 0xFF <type> <vlq len> <data>
          if p >= trk_end { return ERR_TRUNC }
          let mtype: u8 = data[p]
          p = p + 1usize
          let rc_ml: i32 = read_vlq(data, p, trk_end, vlq_val, vlq_pos)
          if rc_ml != MIDI_OK { return rc_ml }
          let mlen: usize = vlq_val[0] as usize
          p = vlq_pos[0]
          if p + mlen > trk_end { return ERR_TRUNC }

          if mtype == 47u8 {
            // End of Track (0x2F)
            if mlen != 0usize { return ERR_BAD_META }
            if ev_cnt >= MAX_EVENTS { return ERR_CAP_EXCEEDED }
            ev_tick[ev_cnt] = abs_tick
            ev_track[ev_cnt] = trk as u16
            ev_seq[ev_cnt] = ev_cnt as u32
            ev_kind[ev_cnt] = EV_EOT
            ev_ch[ev_cnt] = 0u8
            ev_d1[ev_cnt] = 0u32
            ev_d2[ev_cnt] = 0u32
            ev_cnt = ev_cnt + 1usize
            saw_eot = true
            if abs_tick > max_tick { max_tick = abs_tick }
            p = p + mlen
            break
          } else if mtype == 81u8 {
            // Set Tempo (0x51)
            if mlen != 3usize { return ERR_BAD_META }
            let uspq: u32 = ((data[p] as u32) << 16u32) | ((data[p + 1usize] as u32) << 8u32) | (data[p + 2usize] as u32)
            if uspq == 0u32 { return ERR_BAD_META }
            if ev_cnt >= MAX_EVENTS { return ERR_CAP_EXCEEDED }
            ev_tick[ev_cnt] = abs_tick
            ev_track[ev_cnt] = trk as u16
            ev_seq[ev_cnt] = ev_cnt as u32
            ev_kind[ev_cnt] = EV_TEMPO
            ev_ch[ev_cnt] = 0u8
            ev_d1[ev_cnt] = uspq
            ev_d2[ev_cnt] = 0u32
            ev_cnt = ev_cnt + 1usize
            n_tempos = n_tempos + 1u64
          } else if mtype == 88u8 {
            // Time Signature (0x58)
            if mlen != 4usize { return ERR_BAD_META }
            if ev_cnt >= MAX_EVENTS { return ERR_CAP_EXCEEDED }
            ev_tick[ev_cnt] = abs_tick
            ev_track[ev_cnt] = trk as u16
            ev_seq[ev_cnt] = ev_cnt as u32
            ev_kind[ev_cnt] = EV_TIME_SIG
            ev_ch[ev_cnt] = 0u8
            ev_d1[ev_cnt] = ((data[p] as u32) << 8u32) | (data[p + 1usize] as u32)
            ev_d2[ev_cnt] = ((data[p + 2usize] as u32) << 8u32) | (data[p + 3usize] as u32)
            ev_cnt = ev_cnt + 1usize
          } else if mtype == 89u8 {
            // Key Signature (0x59)
            if mlen != 2usize { return ERR_BAD_META }
            if ev_cnt >= MAX_EVENTS { return ERR_CAP_EXCEEDED }
            ev_tick[ev_cnt] = abs_tick
            ev_track[ev_cnt] = trk as u16
            ev_seq[ev_cnt] = ev_cnt as u32
            ev_kind[ev_cnt] = EV_KEY_SIG
            ev_ch[ev_cnt] = 0u8
            ev_d1[ev_cnt] = data[p] as u32
            ev_d2[ev_cnt] = data[p + 1usize] as u32
            ev_cnt = ev_cnt + 1usize
          } else if mtype == 3u8 {
            // Track Name (0x03)
            if ev_cnt >= MAX_EVENTS { return ERR_CAP_EXCEEDED }
            let nh: u64 = fnv1a_bytes(data, p, mlen)
            ev_tick[ev_cnt] = abs_tick
            ev_track[ev_cnt] = trk as u16
            ev_seq[ev_cnt] = ev_cnt as u32
            ev_kind[ev_cnt] = EV_TRACK_NAME
            ev_ch[ev_cnt] = 0u8
            ev_d1[ev_cnt] = mlen as u32
            ev_d2[ev_cnt] = (nh & 4294967295u64) as u32
            ev_cnt = ev_cnt + 1usize
          }
          p = p + mlen
        } else if status == 240u8 || status == 247u8 {
          // SysEx (0xF0 / 0xF7)
          let rc_sl: i32 = read_vlq(data, p, trk_end, vlq_val, vlq_pos)
          if rc_sl != MIDI_OK { return rc_sl }
          let slen: usize = vlq_val[0] as usize
          p = vlq_pos[0]
          if p + slen > trk_end { return ERR_TRUNC }
          if ev_cnt >= MAX_EVENTS { return ERR_CAP_EXCEEDED }
          ev_tick[ev_cnt] = abs_tick
          ev_track[ev_cnt] = trk as u16
          ev_seq[ev_cnt] = ev_cnt as u32
          ev_kind[ev_cnt] = EV_SYSEX
          ev_ch[ev_cnt] = status
          ev_d1[ev_cnt] = slen as u32
          ev_d2[ev_cnt] = (fnv1a_bytes(data, p, slen) & 4294967295u64) as u32
          ev_cnt = ev_cnt + 1usize
          p = p + slen
        } else if status >= 128u8 && status <= 239u8 {
          let hi: u8 = status & 240u8
          let ch: u8 = status & 15u8
          if hi == 192u8 || hi == 208u8 {
            // 1 data byte: Program Change (0xC0) or Channel Pressure (0xD0)
            if p >= trk_end { return ERR_TRUNC }
            let d1: u8 = data[p]
            if (d1 & 128u8) != 0u8 { return ERR_BAD_DATA_BYTE }
            p = p + 1usize
            if ev_cnt >= MAX_EVENTS { return ERR_CAP_EXCEEDED }
            ev_tick[ev_cnt] = abs_tick
            ev_track[ev_cnt] = trk as u16
            ev_seq[ev_cnt] = ev_cnt as u32
            ev_kind[ev_cnt] = if hi == 192u8 { EV_PROG } else { EV_CHAN_AT }
            ev_ch[ev_cnt] = ch
            ev_d1[ev_cnt] = d1 as u32
            ev_d2[ev_cnt] = 0u32
            ev_cnt = ev_cnt + 1usize
          } else {
            // 2 data bytes: 0x80, 0x90, 0xA0, 0xB0, 0xE0
            if p + 2usize > trk_end { return ERR_TRUNC }
            let d1: u8 = data[p]
            let d2: u8 = data[p + 1usize]
            if (d1 & 128u8) != 0u8 || (d2 & 128u8) != 0u8 { return ERR_BAD_DATA_BYTE }
            p = p + 2usize
            if ev_cnt >= MAX_EVENTS { return ERR_CAP_EXCEEDED }
            ev_tick[ev_cnt] = abs_tick
            ev_track[ev_cnt] = trk as u16
            ev_seq[ev_cnt] = ev_cnt as u32
            ev_ch[ev_cnt] = ch
            if hi == 128u8 {
              ev_kind[ev_cnt] = EV_NOTE_OFF
              ev_d1[ev_cnt] = d1 as u32
              ev_d2[ev_cnt] = d2 as u32
            } else if hi == 144u8 {
              // Note On with vel == 0 is Note Off!
              if d2 == 0u8 {
                ev_kind[ev_cnt] = EV_NOTE_OFF
              } else {
                ev_kind[ev_cnt] = EV_NOTE_ON
                n_notes_on = n_notes_on + 1u64
              }
              ev_d1[ev_cnt] = d1 as u32
              ev_d2[ev_cnt] = d2 as u32
            } else if hi == 160u8 {
              ev_kind[ev_cnt] = EV_POLY_AT
              ev_d1[ev_cnt] = d1 as u32
              ev_d2[ev_cnt] = d2 as u32
            } else if hi == 176u8 {
              ev_kind[ev_cnt] = EV_CC
              ev_d1[ev_cnt] = d1 as u32
              ev_d2[ev_cnt] = d2 as u32
            } else {
              // 0xE0 Pitch Bend (14-bit: lsb | (msb << 7))
              ev_kind[ev_cnt] = EV_PITCH_BEND
              ev_d1[ev_cnt] = (d1 as u32) | ((d2 as u32) << 7u32)
              ev_d2[ev_cnt] = 0u32
            }
            ev_cnt = ev_cnt + 1usize
          }
        } else {
          return ERR_BAD_STATUS
        }

        if abs_tick > max_tick { max_tick = abs_tick }
      }

      if !saw_eot { return ERR_MISSING_EOT }
      pos = trk_end
    }
  }

  // Deterministic sort of merged events by (ev_tick, ev_track, ev_seq)
  // Using bottom-up merge sort on index array so Phase == C++20 == Python
  if ev_cnt > 1usize {
    region sr {
      let mut idx = alloc<usize>(ev_cnt) in sr
      let mut tmp = alloc<usize>(ev_cnt) in sr
      for i in 0usize..ev_cnt { idx[i] = i }
      let mut width: usize = 1usize
      while width < ev_cnt {
        let mut left: usize = 0usize
        while left < ev_cnt {
          let mut mid: usize = left + width
          if mid > ev_cnt { mid = ev_cnt }
          let mut right: usize = left + width * 2usize
          if right > ev_cnt { right = ev_cnt }
          let mut i: usize = left
          let mut j: usize = mid
          let mut k: usize = left
          while i < mid && j < right {
            let a: usize = idx[i]
            let b: usize = idx[j]
            let take_a: bool = if ev_tick[a] != ev_tick[b] {
              ev_tick[a] < ev_tick[b]
            } else if ev_track[a] != ev_track[b] {
              ev_track[a] < ev_track[b]
            } else {
              ev_seq[a] < ev_seq[b]
            }
            if take_a { tmp[k] = a; i = i + 1usize } else { tmp[k] = b; j = j + 1usize }
            k = k + 1usize
          }
          while i < mid { tmp[k] = idx[i]; i = i + 1usize; k = k + 1usize }
          while j < right { tmp[k] = idx[j]; j = j + 1usize; k = k + 1usize }
          for m in left..right { idx[m] = tmp[m] }
          left = left + width * 2usize
        }
        width = width * 2usize
      }

      let mut s_tick = alloc<u64>(ev_cnt) in sr
      let mut s_trk = alloc<u16>(ev_cnt) in sr
      let mut s_seq = alloc<u32>(ev_cnt) in sr
      let mut s_kind = alloc<u8>(ev_cnt) in sr
      let mut s_ch = alloc<u8>(ev_cnt) in sr
      let mut s_d1 = alloc<u32>(ev_cnt) in sr
      let mut s_d2 = alloc<u32>(ev_cnt) in sr
      for i in 0usize..ev_cnt {
        let a: usize = idx[i]
        s_tick[i] = ev_tick[a]
        s_trk[i] = ev_track[a]
        s_seq[i] = ev_seq[a]
        s_kind[i] = ev_kind[a]
        s_ch[i] = ev_ch[a]
        s_d1[i] = ev_d1[a]
        s_d2[i] = ev_d2[a]
      }
      for i in 0usize..ev_cnt {
        ev_tick[i] = s_tick[i]
        ev_track[i] = s_trk[i]
        ev_seq[i] = s_seq[i]
        ev_kind[i] = s_kind[i]
        ev_ch[i] = s_ch[i]
        ev_d1[i] = s_d1[i]
        ev_d2[i] = s_d2[i]
      }
    }
  }

  // Deterministic event stream digest
  let mut dig: u64 = 14695981039346656037u64
  dig = fnv1a_u64(dig, fmt as u64)
  dig = fnv1a_u64(dig, ntrks as u64)
  dig = fnv1a_u64(dig, div as u64)
  dig = fnv1a_u64(dig, ev_cnt as u64)
  for i in 0usize..ev_cnt {
    dig = fnv1a_u64(dig, ev_tick[i])
    let packed: u64 = ((ev_track[i] as u64) << 48u64) | ((ev_kind[i] as u64) << 40u64) | ((ev_ch[i] as u64) << 32u64) | (ev_d1[i] as u64)
    dig = fnv1a_u64(dig, packed)
    dig = fnv1a_u64(dig, ev_d2[i] as u64)
  }

  hdr_out[0] = fmt as u64
  hdr_out[1] = ntrks as u64
  hdr_out[2] = div as u64
  hdr_out[3] = ev_cnt as u64
  hdr_out[4] = max_tick
  hdr_out[5] = n_tempos
  hdr_out[6] = n_notes_on
  hdr_out[7] = dig
  MIDI_OK
}

// Compute exact sample index for every sorted event using the SMF tempo map.
// Default tempo = 500,000 us/quarter note (120 BPM).
// Returns total song duration in samples (up to max_tick).
fn compute_event_samples(
  ev_tick: &[u64],
  ev_kind: &[u8],
  ev_d1: &[u32],
  ev_cnt: usize,
  ppq: u64,
  ev_sample: &mut [u64]
) -> u64 {
  let mut cur_tick: u64 = 0u64
  let mut cur_sec: f64 = 0.0
  let mut cur_uspq: f64 = 500000.0
  let ppq_f: f64 = ppq as f64

  for i in 0usize..ev_cnt {
    let tk: u64 = ev_tick[i]
    if tk > cur_tick {
      let dt: f64 = (tk - cur_tick) as f64
      cur_sec = cur_sec + (dt * cur_uspq) / (ppq_f * 1000000.0)
      cur_tick = tk
    }
    let sidx: u64 = floor(cur_sec * SAMPLE_RATE_F + 0.5) as u64
    ev_sample[i] = sidx
    if ev_kind[i] == EV_TEMPO && ev_d1[i] > 0u32 {
      cur_uspq = ev_d1[i] as f64
    }
  }
  floor(cur_sec * SAMPLE_RATE_F + 0.5) as u64
}

// ============================================================================
// 3. Built-in Original Multi-Track "Phase Quantum" Composition (SMF Type 1)
// ============================================================================

fn trk_push_byte(buf: &mut [u8], pos: &mut [usize], b: u8) -> () {
  let p: usize = pos[0]
  if p < buf.len() { buf[p] = b }
  pos[0] = p + 1usize
}

fn trk_push_vlq(buf: &mut [u8], pos: &mut [usize], v: u32) -> () {
  let n: i32 = write_vlq(buf, pos[0], v)
  if n > 0i32 { pos[0] = pos[0] + (n as usize) }
}

fn trk_push_str(buf: &mut [u8], pos: &mut [usize], s: str) -> () {
  let n: usize = s.len()
  for i in 0usize..n { trk_push_byte(buf, pos, str_byte(s, i)) }
}

fn trk_push_meta_name(buf: &mut [u8], pos: &mut [usize], name: str) -> () {
  trk_push_vlq(buf, pos, 0u32)
  trk_push_byte(buf, pos, 255u8)
  trk_push_byte(buf, pos, 3u8)
  trk_push_vlq(buf, pos, name.len() as u32)
  trk_push_str(buf, pos, name)
}

fn trk_push_tempo(buf: &mut [u8], pos: &mut [usize], dt: u32, uspq: u32) -> () {
  trk_push_vlq(buf, pos, dt)
  trk_push_byte(buf, pos, 255u8)
  trk_push_byte(buf, pos, 81u8)
  trk_push_byte(buf, pos, 3u8)
  trk_push_byte(buf, pos, ((uspq >> 16u32) & 255u32) as u8)
  trk_push_byte(buf, pos, ((uspq >> 8u32) & 255u32) as u8)
  trk_push_byte(buf, pos, (uspq & 255u32) as u8)
}

fn trk_push_timesig(buf: &mut [u8], pos: &mut [usize], dt: u32, nn: u8, dd: u8) -> () {
  trk_push_vlq(buf, pos, dt)
  trk_push_byte(buf, pos, 255u8)
  trk_push_byte(buf, pos, 88u8)
  trk_push_byte(buf, pos, 4u8)
  trk_push_byte(buf, pos, nn)
  trk_push_byte(buf, pos, dd)
  trk_push_byte(buf, pos, 24u8)
  trk_push_byte(buf, pos, 8u8)
}

fn trk_push_keysig(buf: &mut [u8], pos: &mut [usize], dt: u32, sf: u8, mi: u8) -> () {
  trk_push_vlq(buf, pos, dt)
  trk_push_byte(buf, pos, 255u8)
  trk_push_byte(buf, pos, 89u8)
  trk_push_byte(buf, pos, 2u8)
  trk_push_byte(buf, pos, sf)
  trk_push_byte(buf, pos, mi)
}

fn trk_push_eot(buf: &mut [u8], pos: &mut [usize], dt: u32) -> () {
  trk_push_vlq(buf, pos, dt)
  trk_push_byte(buf, pos, 255u8)
  trk_push_byte(buf, pos, 47u8)
  trk_push_byte(buf, pos, 0u8)
}

fn trk_push_prog(buf: &mut [u8], pos: &mut [usize], dt: u32, ch: u8, prog: u8) -> () {
  trk_push_vlq(buf, pos, dt)
  trk_push_byte(buf, pos, 192u8 | (ch & 15u8))
  trk_push_byte(buf, pos, prog & 127u8)
}

fn trk_push_cc(buf: &mut [u8], pos: &mut [usize], dt: u32, ch: u8, cc: u8, val: u8) -> () {
  trk_push_vlq(buf, pos, dt)
  trk_push_byte(buf, pos, 176u8 | (ch & 15u8))
  trk_push_byte(buf, pos, cc & 127u8)
  trk_push_byte(buf, pos, val & 127u8)
}

fn trk_push_bend(buf: &mut [u8], pos: &mut [usize], dt: u32, ch: u8, val14: u32) -> () {
  trk_push_vlq(buf, pos, dt)
  trk_push_byte(buf, pos, 224u8 | (ch & 15u8))
  trk_push_byte(buf, pos, (val14 & 127u32) as u8)
  trk_push_byte(buf, pos, ((val14 >> 7u32) & 127u32) as u8)
}

fn trk_push_note_on(buf: &mut [u8], pos: &mut [usize], dt: u32, ch: u8, note: u8, vel: u8) -> () {
  trk_push_vlq(buf, pos, dt)
  trk_push_byte(buf, pos, 144u8 | (ch & 15u8))
  trk_push_byte(buf, pos, note & 127u8)
  trk_push_byte(buf, pos, vel & 127u8)
}

fn trk_push_note_off(buf: &mut [u8], pos: &mut [usize], dt: u32, ch: u8, note: u8, vel: u8) -> () {
  trk_push_vlq(buf, pos, dt)
  trk_push_byte(buf, pos, 128u8 | (ch & 15u8))
  trk_push_byte(buf, pos, note & 127u8)
  trk_push_byte(buf, pos, vel & 127u8)
}

fn begin_mtrk(out: &mut [u8], pos: &mut [usize]) -> usize {
  let start: usize = pos[0]
  trk_push_byte(out, pos, 77u8)  // M
  trk_push_byte(out, pos, 84u8)  // T
  trk_push_byte(out, pos, 114u8) // r
  trk_push_byte(out, pos, 107u8) // k
  trk_push_byte(out, pos, 0u8)
  trk_push_byte(out, pos, 0u8)
  trk_push_byte(out, pos, 0u8)
  trk_push_byte(out, pos, 0u8)
  start
}

fn end_mtrk(out: &mut [u8], pos: &mut [usize], start: usize) -> () {
  let payload_len: u32 = (pos[0] - (start + 8usize)) as u32
  wr_u32_be(out, start + 4usize, payload_len)
}

// Original deterministic 4-track "Phase Quantum" SMF Type 1 composition.
// n_bars: 2..8 bars (default 4 bars for showcase, 2 bars for fast 60-song bench).
// seed: subtle transposition/variation seed (0 = canonical D minor9 showcase).
fn build_quantum_demo_smf(out: &mut [u8], n_bars: usize, seed: u32) -> i64 {
  if out.len() < 16384usize { return -1i64 }
  let bars: usize = if n_bars < 1usize { 1usize } else if n_bars > 8usize { 8usize } else { n_bars }
  let transpose: i32 = ((seed % 7u32) as i32) - (if seed == 0u32 { 0i32 } else { 3i32 })
  let tempo_base: u32 = 500000u32 - (seed % 5u32) * 10000u32 // 120..130 BPM

  // Original harmonic progression: Dm9 -> Bbmaj7 -> Fmaj9 -> Cadd9 (repeating)
  // Chord tones stored per bar (4 bars cycle)
  region cr {
    let mut pos = alloc<usize>(1usize) in cr
    pos[0] = 0usize

    // MThd: format=1, ntrks=4, ppq=480
    trk_push_byte(out, pos, 77u8); trk_push_byte(out, pos, 84u8)
    trk_push_byte(out, pos, 104u8); trk_push_byte(out, pos, 100u8)
    wr_u32_be(out, pos[0], 6u32); pos[0] = pos[0] + 4usize
    wr_u16_be(out, pos[0], 1u16); pos[0] = pos[0] + 2usize
    wr_u16_be(out, pos[0], 4u16); pos[0] = pos[0] + 2usize
    wr_u16_be(out, pos[0], 480u16); pos[0] = pos[0] + 2usize

    // Chord table: 4 bars x 4 notes
    let mut chords = alloc<i32>(16usize) in cr
    // Bar 0: Dm9 (D4=62, F4=65, A4=69, E5=76)
    chords[0] = 62i32; chords[1] = 65i32; chords[2] = 69i32; chords[3] = 76i32
    // Bar 1: Bbmaj7 (Bb3=58, D4=62, F4=65, A4=69)
    chords[4] = 58i32; chords[5] = 62i32; chords[6] = 65i32; chords[7] = 69i32
    // Bar 2: Fmaj9 (F3=53, C4=60, E4=64, G4=67)
    chords[8] = 53i32; chords[9] = 60i32; chords[10] = 64i32; chords[11] = 67i32
    // Bar 3: Cadd9 (C4=60, G4=67, D5=74, E5=76)
    chords[12] = 60i32; chords[13] = 67i32; chords[14] = 74i32; chords[15] = 76i32

    let mut roots = alloc<i32>(4usize) in cr
    roots[0] = 38i32 // D2
    roots[1] = 34i32 // Bb1
    roots[2] = 41i32 // F2
    roots[3] = 36i32 // C2

    // ---- Track 0 (Ch 0, Prog 0): Crystalline FM Arpeggio + Meta Tempo/Sig ----
    let t0: usize = begin_mtrk(out, pos)
    trk_push_meta_name(out, pos, "Quantum FM Arp")
    trk_push_tempo(out, pos, 0u32, tempo_base)
    trk_push_timesig(out, pos, 0u32, 4u8, 2u8)
    trk_push_keysig(out, pos, 0u32, 255u8, 1u8) // D minor (-1 flat, minor)
    trk_push_prog(out, pos, 0u32, 0u8, 0u8)
    trk_push_cc(out, pos, 0u32, 0u8, 7u8, 108u8)   // Volume
    trk_push_cc(out, pos, 0u32, 0u8, 10u8, 44u8)   // Pan slightly left
    trk_push_cc(out, pos, 0u32, 0u8, 11u8, 122u8)  // Expression
    // 16th-note crystalline arpeggio (120 ticks per 16th)
    for b in 0usize..bars {
      let cb: usize = (b & 3usize) * 4usize
      // Subtle expressive tempo lift at bar 2
      if b == 2usize {
        trk_push_tempo(out, pos, 0u32, tempo_base - 15000u32)
      }
      for step in 0usize..16usize {
        let pat: usize = (step + (b * 3usize)) & 3usize
        let oct_up: i32 = if (step & 4usize) != 0usize { 12i32 } else { 0i32 }
        let note: u8 = (chords[cb + pat] + oct_up + transpose) as u8
        let vel: u8 = (86usize + ((step * 11usize + b * 7usize) % 34usize)) as u8
        trk_push_note_on(out, pos, 0u32, 0u8, note, vel)
        // Use vel=0 Note On for half the notes to exercise canonical SMF running/vel0
        if (step & 1usize) == 0usize {
          trk_push_note_on(out, pos, 105u32, 0u8, note, 0u8)
        } else {
          trk_push_note_off(out, pos, 105u32, 0u8, note, 64u8)
        }
        // Rest 15 ticks to next 16th (via next note_on dt, or CC)
        if step < 15usize || b + 1usize < bars {
          // Pan gentle stereo motion every 4 steps
          if (step & 3usize) == 3usize {
            let pan: u8 = if ((step >> 2usize) & 1usize) == 0usize { 40u8 } else { 88u8 }
            trk_push_cc(out, pos, 15u32, 0u8, 10u8, pan)
          } else {
            trk_push_cc(out, pos, 15u32, 0u8, 11u8, (114usize + (step & 7usize)) as u8)
          }
        }
      }
    }
    trk_push_eot(out, pos, 15u32)
    end_mtrk(out, pos, t0)

    // ---- Track 1 (Ch 1, Prog 1): Warm Pad Chords with Sustain Pedal ----
    let t1: usize = begin_mtrk(out, pos)
    trk_push_meta_name(out, pos, "Quantum Warm Pad")
    trk_push_prog(out, pos, 0u32, 1u8, 1u8)
    trk_push_cc(out, pos, 0u32, 1u8, 7u8, 92u8)
    trk_push_cc(out, pos, 0u32, 1u8, 10u8, 74u8)
    trk_push_cc(out, pos, 0u32, 1u8, 11u8, 118u8)
    for b in 0usize..bars {
      let cb: usize = (b & 3usize) * 4usize
      trk_push_cc(out, pos, 0u32, 1u8, 64u8, 127u8) // Sustain pedal down
      for k in 0usize..4usize {
        let note: u8 = (chords[cb + k] - 12i32 + transpose) as u8
        let vel: u8 = (74usize + k * 5usize) as u8
        trk_push_note_on(out, pos, 0u32, 1u8, note, vel)
      }
      // Hold for 3.5 beats (1680 ticks), release notes while sustain holds, then lift pedal
      for k in 0usize..4usize {
        let note: u8 = (chords[cb + k] - 12i32 + transpose) as u8
        let dt: u32 = if k == 0usize { 1440u32 } else { 0u32 }
        trk_push_note_off(out, pos, dt, 1u8, note, 40u8)
      }
      trk_push_cc(out, pos, 420u32, 1u8, 64u8, 0u8) // Lift sustain pedal
      trk_push_cc(out, pos, 60u32, 1u8, 11u8, 118u8)
    }
    trk_push_eot(out, pos, 0u32)
    end_mtrk(out, pos, t1)

    // ---- Track 2 (Ch 2, Prog 2): Sub Bass with Pitch Bend Slides ----
    let t2: usize = begin_mtrk(out, pos)
    trk_push_meta_name(out, pos, "Quantum Sub Bass")
    trk_push_prog(out, pos, 0u32, 2u8, 2u8)
    trk_push_cc(out, pos, 0u32, 2u8, 7u8, 112u8)
    trk_push_cc(out, pos, 0u32, 2u8, 10u8, 64u8) // Center
    trk_push_cc(out, pos, 0u32, 2u8, 11u8, 127u8)
    for b in 0usize..bars {
      let rnote: u8 = (roots[b & 3usize] + transpose) as u8
      let fifth: u8 = (roots[b & 3usize] + 7i32 + transpose) as u8
      let oct: u8 = (roots[b & 3usize] + 12i32 + transpose) as u8
      // Beat 1-2: deep root
      trk_push_bend(out, pos, 0u32, 2u8, 8192u32)
      trk_push_note_on(out, pos, 0u32, 2u8, rnote, 114u8)
      trk_push_note_off(out, pos, 900u32, 2u8, rnote, 64u8)
      // Beat 3: octave pulse
      trk_push_note_on(out, pos, 60u32, 2u8, oct, 96u8)
      trk_push_note_off(out, pos, 420u32, 2u8, oct, 64u8)
      // Beat 4: fifth with subtle pitch-bend slide up
      trk_push_note_on(out, pos, 60u32, 2u8, fifth, 104u8)
      trk_push_bend(out, pos, 240u32, 2u8, 10240u32)
      trk_push_note_off(out, pos, 180u32, 2u8, fifth, 64u8)
      trk_push_bend(out, pos, 60u32, 2u8, 8192u32)
    }
    trk_push_eot(out, pos, 0u32)
    end_mtrk(out, pos, t2)

    // ---- Track 3 (Ch 3, Prog 3): Sparkle FM Bells ----
    let t3: usize = begin_mtrk(out, pos)
    trk_push_meta_name(out, pos, "Quantum Sparkle Bells")
    trk_push_prog(out, pos, 0u32, 3u8, 3u8)
    trk_push_cc(out, pos, 0u32, 3u8, 7u8, 96u8)
    trk_push_cc(out, pos, 0u32, 3u8, 10u8, 96u8) // Pan right
    trk_push_cc(out, pos, 0u32, 3u8, 11u8, 120u8)
    for b in 0usize..bars {
      let cb: usize = (b & 3usize) * 4usize
      let b1: u8 = (chords[cb + 3usize] + 12i32 + transpose) as u8
      let b2: u8 = (chords[cb + 2usize] + 12i32 + transpose) as u8
      let b3: u8 = (chords[cb + 1usize] + 24i32 + transpose) as u8
      trk_push_cc(out, pos, 240u32, 3u8, 10u8, if (b & 1usize) == 0usize { 98u8 } else { 32u8 })
      trk_push_note_on(out, pos, 0u32, 3u8, b1, 92u8)
      trk_push_note_off(out, pos, 480u32, 3u8, b1, 40u8)
      trk_push_note_on(out, pos, 240u32, 3u8, b2, 84u8)
      trk_push_note_off(out, pos, 360u32, 3u8, b2, 40u8)
      trk_push_note_on(out, pos, 120u32, 3u8, b3, 88u8)
      trk_push_note_off(out, pos, 480u32, 3u8, b3, 40u8)
    }
    trk_push_eot(out, pos, 0u32)
    end_mtrk(out, pos, t3)

    pos[0] as i64
  }
}

// ============================================================================
// 4. Deterministic 64-Voice Polyphonic 48 kHz FM/Subtractive Synthesizer
// ============================================================================

fn midi_note_freq(note: u32, bend14: u32) -> f64 {
  // +/- 2 semitones pitch bend around center 8192
  let semi_bend: f64 = (((bend14 as f64) - 8192.0) / 8192.0) * 2.0
  let semi: f64 = ((note as f64) - 69.0) + semi_bend
  440.0 * pow(2.0, semi / 12.0)
}

// Compute biquad low-pass filter coefficients (DF2T) into coeff[0..5]: b0,b1,b2,a1,a2
fn calc_lpf_biquad(cutoff_hz: f64, q_val: f64, coeff: &mut [f64], off: usize) -> () {
  let fc: f64 = clamp_f64(cutoff_hz, 80.0, 18000.0)
  let q: f64 = clamp_f64(q_val, 0.5, 6.0)
  let w0: f64 = TWO_PI * fc / SAMPLE_RATE_F
  let cw: f64 = cos(w0)
  let sw: f64 = sin(w0)
  let alpha: f64 = sw / (2.0 * q)
  let a0: f64 = 1.0 + alpha
  let inv_a0: f64 = 1.0 / a0
  let b1: f64 = (1.0 - cw) * inv_a0
  let b0: f64 = b1 * 0.5
  coeff[off] = b0
  coeff[off + 1usize] = b1
  coeff[off + 2usize] = b0
  coeff[off + 3usize] = (0.0 - 2.0 * cw) * inv_a0
  coeff[off + 4usize] = (1.0 - alpha) * inv_a0
}

// Synthesize parsed SMF event stream into interleaved stereo 16-bit PCM out_pcm[0..total_samples*2].
// stats_out[0]=total_samples, [1]=peak_abs_i16, [2]=rms_x10000, [3]=peak_voices, [4]=steals, [5]=wav_digest
fn synth_render_pcm(
  ev_tick: &[u64],
  ev_kind: &[u8],
  ev_ch: &[u8],
  ev_d1: &[u32],
  ev_d2: &[u32],
  ev_cnt: usize,
  ppq: u64,
  tail_samples: usize,
  out_pcm: &mut [i16],
  stats_out: &mut [u64]
) -> i32 {
  region sr {
    let mut ev_sample = alloc<u64>(if ev_cnt > 0usize { ev_cnt } else { 1usize }) in sr
    let song_samples_u64: u64 = compute_event_samples(ev_tick, ev_kind, ev_d1, ev_cnt, ppq, ev_sample)
    let mut total_samples: usize = (song_samples_u64 as usize) + tail_samples
    if total_samples == 0usize { total_samples = 4800usize }
    if total_samples > MAX_RENDER_SAMPLES { return ERR_CAP_EXCEEDED }
    if out_pcm.len() < total_samples * 2usize { return ERR_CAP_EXCEEDED }

    // Precompute base note frequencies (0..127)
    let mut note_freq_tbl = alloc<f64>(128usize) in sr
    for n in 0usize..128usize {
      note_freq_tbl[n] = 440.0 * pow(2.0, ((n as f64) - 69.0) / 12.0)
    }

    // Channel state (16 MIDI channels)
    let mut ch_prog = alloc<u8>(MAX_CHANNELS) in sr
    let mut ch_vol = alloc<f64>(MAX_CHANNELS) in sr
    let mut ch_expr = alloc<f64>(MAX_CHANNELS) in sr
    let mut ch_gain = alloc<f64>(MAX_CHANNELS) in sr
    let mut ch_pan_l = alloc<f64>(MAX_CHANNELS) in sr
    let mut ch_pan_r = alloc<f64>(MAX_CHANNELS) in sr
    let mut ch_sustain = alloc<u8>(MAX_CHANNELS) in sr
    let mut ch_bend = alloc<u32>(MAX_CHANNELS) in sr
    let mut ch_bend_mult = alloc<f64>(MAX_CHANNELS) in sr
    let half_pi: f64 = PI * 0.5
    let init_pan_lr: f64 = cos(0.5 * half_pi)
    for c in 0usize..MAX_CHANNELS {
      ch_prog[c] = (c & 3usize) as u8
      ch_vol[c] = 100.0 / 127.0
      ch_expr[c] = 1.0
      ch_gain[c] = (100.0 / 127.0) * 0.24
      ch_pan_l[c] = init_pan_lr
      ch_pan_r[c] = init_pan_lr
      ch_sustain[c] = 0u8
      ch_bend[c] = 8192u32
      ch_bend_mult[c] = 1.0
    }

    // 64-voice SoA state
    let mut v_stage = alloc<u8>(MAX_VOICES) in sr
    let mut v_ch = alloc<u8>(MAX_VOICES) in sr
    let mut v_note = alloc<u8>(MAX_VOICES) in sr
    let mut v_prog = alloc<u8>(MAX_VOICES) in sr
    let mut v_sustained = alloc<u8>(MAX_VOICES) in sr
    let mut v_age = alloc<u64>(MAX_VOICES) in sr
    let mut v_vel = alloc<f64>(MAX_VOICES) in sr
    let mut v_phase1 = alloc<f64>(MAX_VOICES) in sr
    let mut v_phase2 = alloc<f64>(MAX_VOICES) in sr
    let mut v_env = alloc<f64>(MAX_VOICES) in sr
    let mut v_mod_env = alloc<f64>(MAX_VOICES) in sr
    let mut v_atk_step = alloc<f64>(MAX_VOICES) in sr
    let mut v_dec_mult = alloc<f64>(MAX_VOICES) in sr
    let mut v_sus_lvl = alloc<f64>(MAX_VOICES) in sr
    let mut v_rel_mult = alloc<f64>(MAX_VOICES) in sr
    let mut v_z1 = alloc<f64>(MAX_VOICES) in sr
    let mut v_z2 = alloc<f64>(MAX_VOICES) in sr
    let mut v_bq = alloc<f64>(MAX_VOICES * 5usize) in sr
    let mut v_inc = alloc<f64>(MAX_VOICES) in sr
    let mut v_gl = alloc<f64>(MAX_VOICES) in sr
    let mut v_gr = alloc<f64>(MAX_VOICES) in sr
    let mut v_bq_dirty = alloc<u8>(MAX_VOICES) in sr
    let mut active_list = alloc<usize>(MAX_VOICES) in sr
    let mut dry_l_buf = alloc<f64>(CTRL_BLOCK) in sr
    let mut dry_r_buf = alloc<f64>(CTRL_BLOCK) in sr
    let mut env_buf = alloc<f64>(CTRL_BLOCK) in sr
    for v in 0usize..MAX_VOICES {
      v_stage[v] = STAGE_OFF
      v_ch[v] = 0u8; v_note[v] = 0u8; v_prog[v] = 0u8; v_sustained[v] = 0u8
      v_age[v] = 0u64; v_vel[v] = 0.0
      v_phase1[v] = 0.0; v_phase2[v] = 0.0
      v_env[v] = 0.0; v_mod_env[v] = 0.0
      v_atk_step[v] = 0.01; v_dec_mult[v] = 0.999; v_sus_lvl[v] = 0.5; v_rel_mult[v] = 0.999
      v_z1[v] = 0.0; v_z2[v] = 0.0
      v_inc[v] = 0.0; v_gl[v] = 0.0; v_gr[v] = 0.0
      v_bq_dirty[v] = 1u8
      active_list[v] = 0usize
      v_bq[v * 5usize] = 1.0; v_bq[v * 5usize + 1usize] = 0.0; v_bq[v * 5usize + 2usize] = 0.0
      v_bq[v * 5usize + 3usize] = 0.0; v_bq[v * 5usize + 4usize] = 0.0
    }

    // Schroeder stereo reverb: 4 comb filters per channel + 2 all-pass per channel
    let c0_len: usize = 1559usize
    let c1_len: usize = 1619usize
    let c2_len: usize = 1499usize
    let c3_len: usize = 1429usize
    let c0r_len: usize = 1583usize
    let c1r_len: usize = 1637usize
    let c2r_len: usize = 1523usize
    let c3r_len: usize = 1451usize
    let ap0_len: usize = 227usize
    let ap1_len: usize = 557usize

    let mut cb0l = alloc<f64>(c0_len) in sr
    let mut cb1l = alloc<f64>(c1_len) in sr
    let mut cb2l = alloc<f64>(c2_len) in sr
    let mut cb3l = alloc<f64>(c3_len) in sr
    let mut cb0r = alloc<f64>(c0r_len) in sr
    let mut cb1r = alloc<f64>(c1r_len) in sr
    let mut cb2r = alloc<f64>(c2r_len) in sr
    let mut cb3r = alloc<f64>(c3r_len) in sr
    let mut ap0l = alloc<f64>(ap0_len) in sr
    let mut ap1l = alloc<f64>(ap1_len) in sr
    let mut ap0r = alloc<f64>(ap0_len) in sr
    let mut ap1r = alloc<f64>(ap1_len) in sr
    for i in 0usize..c0_len { cb0l[i] = 0.0 }
    for i in 0usize..c1_len { cb1l[i] = 0.0 }
    for i in 0usize..c2_len { cb2l[i] = 0.0 }
    for i in 0usize..c3_len { cb3l[i] = 0.0 }
    for i in 0usize..c0r_len { cb0r[i] = 0.0 }
    for i in 0usize..c1r_len { cb1r[i] = 0.0 }
    for i in 0usize..c2r_len { cb2r[i] = 0.0 }
    for i in 0usize..c3r_len { cb3r[i] = 0.0 }
    for i in 0usize..ap0_len { ap0l[i] = 0.0; ap0r[i] = 0.0 }
    for i in 0usize..ap1_len { ap1l[i] = 0.0; ap1r[i] = 0.0 }

    let mut i_c0l: usize = 0usize; let mut i_c1l: usize = 0usize
    let mut i_c2l: usize = 0usize; let mut i_c3l: usize = 0usize
    let mut i_c0r: usize = 0usize; let mut i_c1r: usize = 0usize
    let mut i_c2r: usize = 0usize; let mut i_c3r: usize = 0usize
    let mut i_ap0: usize = 0usize; let mut i_ap1: usize = 0usize

    let mut ev_idx: usize = 0usize
    let mut age_counter: u64 = 1u64
    let mut peak_voices: u64 = 0u64
    let mut steal_count: u64 = 0u64
    let mut peak_abs: u64 = 0u64
    let mut sum_sq: f64 = 0.0
    let mut wav_dig: u64 = 14695981039346656037u64

    // Process audio in control-rate blocks of CTRL_BLOCK (32) samples
    let mut blk_start: usize = 0usize
    while blk_start < total_samples {
      let mut blk_end: usize = blk_start + CTRL_BLOCK
      if blk_end > total_samples { blk_end = total_samples }
      let blk_len: usize = blk_end - blk_start

      // Dispatch all MIDI events scheduled up to blk_start
      while ev_idx < ev_cnt && (ev_sample[ev_idx] as usize) <= blk_start {
        let kind: u8 = ev_kind[ev_idx]
        let ch: usize = (ev_ch[ev_idx] as usize) & 15usize
        let d1: u32 = ev_d1[ev_idx]
        let d2: u32 = ev_d2[ev_idx]

        if kind == EV_PROG {
          ch_prog[ch] = (d1 & 127u32) as u8
        } else if kind == EV_CC {
          if d1 == 7u32 {
            ch_vol[ch] = (d2 as f64) / 127.0
            ch_gain[ch] = ch_vol[ch] * ch_expr[ch] * 0.24
          } else if d1 == 10u32 {
            let pval: f64 = ((d2 as f64) / 127.0) * half_pi
            ch_pan_l[ch] = cos(pval)
            ch_pan_r[ch] = sin(pval)
          } else if d1 == 11u32 {
            ch_expr[ch] = (d2 as f64) / 127.0
            ch_gain[ch] = ch_vol[ch] * ch_expr[ch] * 0.24
          } else if d1 == 64u32 {
            let down: u8 = if d2 >= 64u32 { 1u8 } else { 0u8 }
            let was_down: u8 = ch_sustain[ch]
            ch_sustain[ch] = down
            if was_down == 1u8 && down == 0u8 {
              // Release all sustained voices on this channel
              for v in 0usize..MAX_VOICES {
                if v_stage[v] != STAGE_OFF && (v_ch[v] as usize) == ch && v_sustained[v] == 1u8 {
                  v_sustained[v] = 0u8
                  v_stage[v] = STAGE_RELEASE
                }
              }
            }
          } else if d1 == 123u32 {
            // All Notes Off on channel
            for v in 0usize..MAX_VOICES {
              if v_stage[v] != STAGE_OFF && (v_ch[v] as usize) == ch {
                v_sustained[v] = 0u8
                v_stage[v] = STAGE_RELEASE
              }
            }
          }
        } else if kind == EV_PITCH_BEND {
          ch_bend[ch] = d1
          let semi: f64 = (((d1 as f64) - 8192.0) / 8192.0) * 2.0
          ch_bend_mult[ch] = pow(2.0, semi / 12.0)
        } else if kind == EV_NOTE_OFF {
          let note_u8: u8 = (d1 & 127u32) as u8
          for v in 0usize..MAX_VOICES {
            if v_stage[v] != STAGE_OFF && v_stage[v] != STAGE_RELEASE && v_stage[v] != STAGE_STEAL_FADE {
              if (v_ch[v] as usize) == ch && v_note[v] == note_u8 {
                if ch_sustain[ch] == 1u8 {
                  v_sustained[v] = 1u8
                } else {
                  v_stage[v] = STAGE_RELEASE
                }
              }
            }
          }
        } else if kind == EV_NOTE_ON {
          let note_u8: u8 = (d1 & 127u32) as u8
          let vel_f: f64 = (d2 as f64) / 127.0
          // Find free slot, or steal quietest releasing / oldest voice
          let mut slot: usize = MAX_VOICES
          for v in 0usize..MAX_VOICES {
            if v_stage[v] == STAGE_OFF { slot = v; break }
          }
          let mut stolen: bool = false
          if slot == MAX_VOICES {
            stolen = true
            steal_count = steal_count + 1u64
            let mut best_v: usize = 0usize
            let mut best_score: f64 = 1000000000.0
            for v in 0usize..MAX_VOICES {
              let rel_bonus: f64 = if v_stage[v] == STAGE_RELEASE || v_stage[v] == STAGE_STEAL_FADE { 0.0 } else { 100.0 }
              let sc: f64 = rel_bonus + v_env[v] * 10.0 + ((v_age[v] as f64) * 0.000001)
              if sc < best_score { best_score = sc; best_v = v }
            }
            slot = best_v
          }

          let prog: u8 = ch_prog[ch] & 3u8
          v_stage[slot] = STAGE_ATTACK
          v_ch[slot] = ch as u8
          v_note[slot] = note_u8
          v_prog[slot] = prog
          v_sustained[slot] = 0u8
          v_age[slot] = age_counter
          age_counter = age_counter + 1u64
          v_vel[slot] = vel_f
          // Smooth zero-click start: if stolen, start env near 0 with gentle ramp
          if !stolen {
            v_phase1[slot] = 0.0
            v_phase2[slot] = 0.0
            v_z1[slot] = 0.0
            v_z2[slot] = 0.0
          }
          v_env[slot] = 0.0
          v_mod_env[slot] = 1.0
          v_bq_dirty[slot] = 1u8

          // Per-instrument ADSR tuning (at 48 kHz)
          if prog == 0u8 {
            // Crystalline FM Arp: crisp attack, fast sparkle decay
            v_atk_step[slot] = 1.0 / (0.006 * SAMPLE_RATE_F)
            v_dec_mult[slot] = exp(0.0 - 1.0 / (0.18 * SAMPLE_RATE_F))
            v_sus_lvl[slot] = 0.28
            v_rel_mult[slot] = exp(0.0 - 1.0 / (0.14 * SAMPLE_RATE_F))
          } else if prog == 1u8 {
            // Warm Pad: lush slow attack, high sustain, long release
            v_atk_step[slot] = 1.0 / (0.14 * SAMPLE_RATE_F)
            v_dec_mult[slot] = exp(0.0 - 1.0 / (0.45 * SAMPLE_RATE_F))
            v_sus_lvl[slot] = 0.72
            v_rel_mult[slot] = exp(0.0 - 1.0 / (0.35 * SAMPLE_RATE_F))
          } else if prog == 2u8 {
            // Sub Bass: punchy attack, solid sustain, clean release
            v_atk_step[slot] = 1.0 / (0.008 * SAMPLE_RATE_F)
            v_dec_mult[slot] = exp(0.0 - 1.0 / (0.16 * SAMPLE_RATE_F))
            v_sus_lvl[slot] = 0.68
            v_rel_mult[slot] = exp(0.0 - 1.0 / (0.09 * SAMPLE_RATE_F))
          } else {
            // Sparkle FM Bells: instant chime attack, long shimmering decay
            v_atk_step[slot] = 1.0 / (0.004 * SAMPLE_RATE_F)
            v_dec_mult[slot] = exp(0.0 - 1.0 / (0.55 * SAMPLE_RATE_F))
            v_sus_lvl[slot] = 0.12
            v_rel_mult[slot] = exp(0.0 - 1.0 / (0.42 * SAMPLE_RATE_F))
          }
        }
        ev_idx = ev_idx + 1usize
      }

      // Pack active voices & update biquad filter, freq inc, and stereo gains at control rate (1500 Hz)
      let mut active_cnt: usize = 0usize
      for v in 0usize..MAX_VOICES {
        if v_stage[v] != STAGE_OFF {
          active_list[active_cnt] = v
          active_cnt = active_cnt + 1usize
          let p: u8 = v_prog[v]
          let vel: f64 = v_vel[v]
          let env: f64 = v_env[v]
          let ch: usize = (v_ch[v] as usize) & 15usize
          v_inc[v] = (note_freq_tbl[(v_note[v] as usize) & 127usize] * ch_bend_mult[ch]) / SAMPLE_RATE_F
          let gbase: f64 = vel * ch_gain[ch]
          v_gl[v] = gbase * ch_pan_l[ch]
          v_gr[v] = gbase * ch_pan_r[ch]
          let st_blk: u8 = v_stage[v]
          if v_bq_dirty[v] != 0u8 || st_blk != STAGE_SUSTAIN {
            let mut fc: f64 = 2400.0
            let mut qv: f64 = 0.9
            if p == 0u8 {
              fc = 1400.0 + 4800.0 * env * vel
              qv = 1.25
            } else if p == 1u8 {
              fc = 650.0 + 2200.0 * env * (0.4 + 0.6 * vel)
              qv = 1.1
            } else if p == 2u8 {
              fc = 260.0 + 820.0 * env * vel
              qv = 1.4
            } else {
              fc = 2600.0 + 6200.0 * env * vel
              qv = 0.85
            }
            calc_lpf_biquad(fc, qv, v_bq, v * 5usize)
            v_bq_dirty[v] = if st_blk == STAGE_SUSTAIN { 0u8 } else { 1u8 }
          }
        }
      }
      if (active_cnt as u64) > peak_voices { peak_voices = active_cnt as u64 }

      // Clear block dry mix buffers
      for s in 0usize..blk_len {
        dry_l_buf[s] = 0.0
        dry_r_buf[s] = 0.0
      }

      // Render active voices outer, sample block inner (hoisted scalar locals, 0-LSB exact order)
      for ai in 0usize..active_cnt {
        let v: usize = active_list[ai]
        let mut st: u8 = v_stage[v]
        if st == STAGE_OFF { continue }

        let mut env: f64 = v_env[v]
        let mut run_len: usize = blk_len
        if st == STAGE_SUSTAIN {
          for s in 0usize..blk_len {
            env_buf[s] = env
          }
        } else {
          let atk_step: f64 = v_atk_step[v]
          let dec_mult: f64 = v_dec_mult[v]
          let sus_lvl: f64 = v_sus_lvl[v]
          let rel_mult: f64 = v_rel_mult[v]
          for s in 0usize..blk_len {
            if st == STAGE_ATTACK {
              env = env + atk_step
              if env >= 1.0 {
                env = 1.0
                st = STAGE_DECAY
              }
            } else if st == STAGE_DECAY {
              env = sus_lvl + (env - sus_lvl) * dec_mult
              if abs_f64(env - sus_lvl) < 0.0005 {
                env = sus_lvl
                st = STAGE_SUSTAIN
              }
            } else if st == STAGE_RELEASE || st == STAGE_STEAL_FADE {
              env = env * rel_mult
              if env < 0.0002 {
                env = 0.0
                st = STAGE_OFF
                run_len = s
                break
              }
            }
            env_buf[s] = env
          }
        }
        v_stage[v] = st
        v_env[v] = env
        if run_len == 0usize { continue }

        let mut menv: f64 = v_mod_env[v]
        let inc: f64 = v_inc[v]
        let mut ph1: f64 = v_phase1[v]
        let mut ph2: f64 = v_phase2[v]
        let vel: f64 = v_vel[v]
        let prog: u8 = v_prog[v]
        let boff: usize = v * 5usize
        let b0: f64 = v_bq[boff]
        let b1: f64 = v_bq[boff + 1usize]
        let b2: f64 = v_bq[boff + 2usize]
        let a1: f64 = v_bq[boff + 3usize]
        let a2: f64 = v_bq[boff + 4usize]
        let mut z1: f64 = v_z1[v]
        let mut z2: f64 = v_z2[v]
        let gl: f64 = v_gl[v]
        let gr: f64 = v_gr[v]

        if prog == 0u8 {
          let inc2: f64 = inc * 2.0
          for s in 0usize..run_len {
            let es: f64 = env_buf[s]
            menv = menv * 0.99992
            ph1 = ph1 + inc
            if ph1 >= 1.0 { ph1 = ph1 - floor(ph1) }
            ph2 = ph2 + inc2
            if ph2 >= 1.0 { ph2 = ph2 - floor(ph2) }
            let mod_sig: f64 = sin(TWO_PI * ph2) * (1.8 * menv * vel)
            let fm: f64 = sin(TWO_PI * ph1 + mod_sig)
            let tri: f64 = 4.0 * abs_f64(ph1 - 0.5) - 1.0
            let osc: f64 = 0.78 * fm + 0.22 * tri
            let y: f64 = b0 * osc + z1
            z1 = b1 * osc - a1 * y + z2
            z2 = b2 * osc - a2 * y
            let sig: f64 = y * es
            dry_l_buf[s] = dry_l_buf[s] + sig * gl
            dry_r_buf[s] = dry_r_buf[s] + sig * gr
          }
        } else if prog == 1u8 {
          let inc2: f64 = inc * 1.0038
          for s in 0usize..run_len {
            let es: f64 = env_buf[s]
            menv = menv * 0.99992
            ph1 = ph1 + inc
            if ph1 >= 1.0 { ph1 = ph1 - floor(ph1) }
            ph2 = ph2 + inc2
            if ph2 >= 1.0 { ph2 = ph2 - floor(ph2) }
            let saw1: f64 = 2.0 * ph1 - 1.0
            let saw2: f64 = 2.0 * ph2 - 1.0
            let tri: f64 = 4.0 * abs_f64(ph1 - 0.5) - 1.0
            let osc: f64 = 0.36 * saw1 + 0.36 * saw2 + 0.28 * tri
            let y: f64 = b0 * osc + z1
            z1 = b1 * osc - a1 * y + z2
            z2 = b2 * osc - a2 * y
            let sig: f64 = y * es
            dry_l_buf[s] = dry_l_buf[s] + sig * gl
            dry_r_buf[s] = dry_r_buf[s] + sig * gr
          }
        } else if prog == 2u8 {
          for s in 0usize..run_len {
            let es: f64 = env_buf[s]
            menv = menv * 0.99992
            ph1 = ph1 + inc
            if ph1 >= 1.0 { ph1 = ph1 - floor(ph1) }
            ph2 = ph2 + inc
            if ph2 >= 1.0 { ph2 = ph2 - floor(ph2) }
            let fm: f64 = sin(TWO_PI * ph1 + 0.45 * menv * sin(TWO_PI * ph2))
            let tri: f64 = 4.0 * abs_f64(ph1 - 0.5) - 1.0
            let osc: f64 = 0.72 * fm + 0.28 * tri
            let y: f64 = b0 * osc + z1
            z1 = b1 * osc - a1 * y + z2
            z2 = b2 * osc - a2 * y
            let sig: f64 = y * es
            dry_l_buf[s] = dry_l_buf[s] + sig * gl
            dry_r_buf[s] = dry_r_buf[s] + sig * gr
          }
        } else {
          let inc2: f64 = inc * 3.5
          for s in 0usize..run_len {
            let es: f64 = env_buf[s]
            menv = menv * 0.99992
            ph1 = ph1 + inc
            if ph1 >= 1.0 { ph1 = ph1 - floor(ph1) }
            ph2 = ph2 + inc2
            if ph2 >= 1.0 { ph2 = ph2 - floor(ph2) }
            let w1: f64 = TWO_PI * ph1
            let fm: f64 = sin(w1 + (2.4 * menv * vel) * sin(TWO_PI * ph2))
            let pure: f64 = sin(w1)
            let osc: f64 = 0.65 * fm + 0.35 * pure
            let y: f64 = b0 * osc + z1
            z1 = b1 * osc - a1 * y + z2
            z2 = b2 * osc - a2 * y
            let sig: f64 = y * es
            dry_l_buf[s] = dry_l_buf[s] + sig * gl
            dry_r_buf[s] = dry_r_buf[s] + sig * gr
          }
        }

        v_mod_env[v] = menv
        v_phase1[v] = ph1
        v_phase2[v] = ph2
        v_z1[v] = z1
        v_z2[v] = z2
      }

      // Render Schroeder stereo reverb & output CTRL_BLOCK stereo samples
      for s in 0usize..blk_len {
        let dry_l: f64 = dry_l_buf[s]
        let dry_r: f64 = dry_r_buf[s]

        // Schroeder stereo reverb (4 parallel combs + 2 series all-pass per channel)
        let fb: f64 = 0.74
        let cl0: f64 = cb0l[i_c0l]; cb0l[i_c0l] = dry_l + cl0 * fb
        let cl1: f64 = cb1l[i_c1l]; cb1l[i_c1l] = dry_l + cl1 * (fb - 0.02)
        let cl2: f64 = cb2l[i_c2l]; cb2l[i_c2l] = dry_l + cl2 * (fb - 0.04)
        let cl3: f64 = cb3l[i_c3l]; cb3l[i_c3l] = dry_l + cl3 * (fb - 0.06)
        let cr0: f64 = cb0r[i_c0r]; cb0r[i_c0r] = dry_r + cr0 * fb
        let cr1: f64 = cb1r[i_c1r]; cb1r[i_c1r] = dry_r + cr1 * (fb - 0.02)
        let cr2: f64 = cb2r[i_c2r]; cb2r[i_c2r] = dry_r + cr2 * (fb - 0.04)
        let cr3: f64 = cb3r[i_c3r]; cb3r[i_c3r] = dry_r + cr3 * (fb - 0.06)

        i_c0l = i_c0l + 1usize; if i_c0l >= c0_len { i_c0l = 0usize }
        i_c1l = i_c1l + 1usize; if i_c1l >= c1_len { i_c1l = 0usize }
        i_c2l = i_c2l + 1usize; if i_c2l >= c2_len { i_c2l = 0usize }
        i_c3l = i_c3l + 1usize; if i_c3l >= c3_len { i_c3l = 0usize }
        i_c0r = i_c0r + 1usize; if i_c0r >= c0r_len { i_c0r = 0usize }
        i_c1r = i_c1r + 1usize; if i_c1r >= c1r_len { i_c1r = 0usize }
        i_c2r = i_c2r + 1usize; if i_c2r >= c2r_len { i_c2r = 0usize }
        i_c3r = i_c3r + 1usize; if i_c3r >= c3r_len { i_c3r = 0usize }

        let mut wl: f64 = (cl0 + cl1 + cl2 + cl3) * 0.25
        let mut wr: f64 = (cr0 + cr1 + cr2 + cr3) * 0.25

        // All-pass stage 0
        let a0l_d: f64 = ap0l[i_ap0]
        let a0l_o: f64 = (0.0 - 0.5) * wl + a0l_d
        ap0l[i_ap0] = wl + 0.5 * a0l_d
        wl = a0l_o
        let a0r_d: f64 = ap0r[i_ap0]
        let a0r_o: f64 = (0.0 - 0.5) * wr + a0r_d
        ap0r[i_ap0] = wr + 0.5 * a0r_d
        wr = a0r_o
        i_ap0 = i_ap0 + 1usize; if i_ap0 >= ap0_len { i_ap0 = 0usize }

        // All-pass stage 1
        let a1l_d: f64 = ap1l[i_ap1]
        let a1l_o: f64 = (0.0 - 0.5) * wl + a1l_d
        ap1l[i_ap1] = wl + 0.5 * a1l_d
        wl = a1l_o
        let a1r_d: f64 = ap1r[i_ap1]
        let a1r_o: f64 = (0.0 - 0.5) * wr + a1r_d
        ap1r[i_ap1] = wr + 0.5 * a1r_d
        wr = a1r_o
        i_ap1 = i_ap1 + 1usize; if i_ap1 >= ap1_len { i_ap1 = 0usize }

        // Wet/dry mix + soft-clip limiter -> int16 PCM (zero NaN/Inf/wrap)
        let out_l: f64 = soft_clip((dry_l + 0.22 * wl) * 1.15)
        let out_r: f64 = soft_clip((dry_r + 0.22 * wr) * 1.15)

        let il_f: f64 = clamp_f64(out_l * 32767.0, -32767.0, 32767.0)
        let ir_f: f64 = clamp_f64(out_r * 32767.0, -32767.0, 32767.0)
        let il: i32 = if il_f >= 0.0 { floor(il_f + 0.5) as i32 } else { (0.0 - floor(0.0 - il_f + 0.5)) as i32 }
        let ir: i32 = if ir_f >= 0.0 { floor(ir_f + 0.5) as i32 } else { (0.0 - floor(0.0 - ir_f + 0.5)) as i32 }

        let idx2: usize = (blk_start + s) * 2usize
        out_pcm[idx2] = il as i16
        out_pcm[idx2 + 1usize] = ir as i16

        let al: u64 = (if il < 0i32 { 0i32 - il } else { il }) as u64
        let ar: u64 = (if ir < 0i32 { 0i32 - ir } else { ir }) as u64
        if al > peak_abs { peak_abs = al }
        if ar > peak_abs { peak_abs = ar }
        let fl: f64 = (il as f64) / 32768.0
        let fr: f64 = (ir as f64) / 32768.0
        sum_sq = sum_sq + fl * fl + fr * fr

        let ul: u64 = (il as u16) as u64
        let ur: u64 = (ir as u16) as u64
        wav_dig = wrapping_mul(wav_dig ^ (ul & 255u64), 1099511628211u64)
        wav_dig = wrapping_mul(wav_dig ^ ((ul >> 8u64) & 255u64), 1099511628211u64)
        wav_dig = wrapping_mul(wav_dig ^ (ur & 255u64), 1099511628211u64)
        wav_dig = wrapping_mul(wav_dig ^ ((ur >> 8u64) & 255u64), 1099511628211u64)
      }

      blk_start = blk_end
    }

    let rms: f64 = sqrt(sum_sq / ((total_samples * 2usize) as f64))
    let rms_x10000: u64 = floor(rms * 10000.0 + 0.5) as u64

    stats_out[0] = total_samples as u64
    stats_out[1] = peak_abs
    stats_out[2] = rms_x10000
    stats_out[3] = peak_voices
    stats_out[4] = steal_count
    stats_out[5] = wav_dig
    MIDI_OK
  }
}

// Write real 48 kHz stereo 16-bit PCM RIFF/WAVE file bytes into out_wav.
fn write_wav_stereo16(pcm: &[i16], n_samples: usize, out_wav: &mut [u8]) -> i64 {
  let data_bytes: usize = n_samples * 4usize
  let total_bytes: usize = 44usize + data_bytes
  if out_wav.len() < total_bytes { return -1i64 }

  // "RIFF"
  out_wav[0usize] = 82u8; out_wav[1usize] = 73u8; out_wav[2usize] = 70u8; out_wav[3usize] = 70u8
  wr_u32_le(out_wav, 4usize, (36usize + data_bytes) as u32)
  // "WAVE"
  out_wav[8usize] = 87u8; out_wav[9usize] = 65u8; out_wav[10usize] = 86u8; out_wav[11usize] = 69u8
  // "fmt "
  out_wav[12usize] = 102u8; out_wav[13usize] = 109u8; out_wav[14usize] = 116u8; out_wav[15usize] = 32u8
  wr_u32_le(out_wav, 16usize, 16u32)                 // fmt chunk size
  wr_u16_le(out_wav, 20usize, 1u16)                  // PCM
  wr_u16_le(out_wav, 22usize, 2u16)                  // stereo
  wr_u32_le(out_wav, 24usize, SAMPLE_RATE)           // 48000 Hz
  wr_u32_le(out_wav, 28usize, SAMPLE_RATE * 4u32)    // byte rate
  wr_u16_le(out_wav, 32usize, 4u16)                  // block align
  wr_u16_le(out_wav, 34usize, 16u16)                 // bits per sample
  // "data"
  out_wav[36usize] = 100u8; out_wav[37usize] = 97u8; out_wav[38usize] = 116u8; out_wav[39usize] = 97u8
  wr_u32_le(out_wav, 40usize, data_bytes as u32)

  for i in 0usize..n_samples {
    let l: u16 = pcm[i * 2usize] as u16
    let r: u16 = pcm[i * 2usize + 1usize] as u16
    let off: usize = 44usize + i * 4usize
    out_wav[off] = (l & 255u16) as u8
    out_wav[off + 1usize] = ((l >> 8u16) & 255u16) as u8
    out_wav[off + 2usize] = (r & 255u16) as u8
    out_wav[off + 3usize] = ((r >> 8u16) & 255u16) as u8
  }
  total_bytes as i64
}

// ============================================================================
// 5. Parallel Multi-Song Batch Benchmark (1c vs 15c `#tile(15, 15) par for`)
// ============================================================================

const BENCH_MID_SLOT: usize = 8192usize

#tile(64)
fn bench_songs_parallel(
  n_songs: usize,
  n_bars: usize,
  tail_samples: usize,
  mid_all: &[u8],
  mid_lens: &[usize],
  out_samples: &mut [u64],
  out_peak: &mut [u64],
  out_rms: &mut [u64],
  out_dig: &mut [u64]
) -> () {
  par for i in 0usize..n_songs {
    let moff: usize = i * BENCH_MID_SLOT
    let mlen: usize = mid_lens[i]
    region jr {
      let mut s_val: u64 = 0u64
      let mut p_val: u64 = 0u64
      let mut r_val: u64 = 0u64
      let mut d_val: u64 = 0u64
      if mlen > 0usize {
        let mut ev_tick = alloc<u64>(2048usize) in jr
        let mut ev_track = alloc<u16>(2048usize) in jr
        let mut ev_seq = alloc<u32>(2048usize) in jr
        let mut ev_kind = alloc<u8>(2048usize) in jr
        let mut ev_ch = alloc<u8>(2048usize) in jr
        let mut ev_d1 = alloc<u32>(2048usize) in jr
        let mut ev_d2 = alloc<u32>(2048usize) in jr
        let mut hdr = alloc<u64>(8usize) in jr
        let prc: i32 = parse_smf(
          &mid_all[moff..(moff + mlen)], mlen,
          ev_tick, ev_track, ev_seq, ev_kind, ev_ch, ev_d1, ev_d2, hdr
        )
        if prc == MIDI_OK {
          let max_s: usize = n_bars * 120000usize + tail_samples + 48000usize
          let mut pcm = alloc<i16>(max_s * 2usize) in jr
          let mut st = alloc<u64>(6usize) in jr
          let src: i32 = synth_render_pcm(
            ev_tick, ev_kind, ev_ch, ev_d1, ev_d2, hdr[3] as usize, hdr[2], tail_samples, pcm, st
          )
          if src == MIDI_OK {
            s_val = st[0]
            p_val = st[1]
            r_val = st[2]
            d_val = st[5]
          }
        }
      }
      out_samples[i] = s_val
      out_peak[i] = p_val
      out_rms[i] = r_val
      out_dig[i] = d_val
    }
  }
}

fn bench_songs_serial(
  n_songs: usize,
  n_bars: usize,
  tail_samples: usize,
  mid_all: &[u8],
  mid_lens: &[usize],
  out_samples: &mut [u64],
  out_peak: &mut [u64],
  out_rms: &mut [u64],
  out_dig: &mut [u64]
) -> () {
  for i in 0usize..n_songs {
    let moff: usize = i * BENCH_MID_SLOT
    let mlen: usize = mid_lens[i]
    region jr {
      let mut s_val: u64 = 0u64
      let mut p_val: u64 = 0u64
      let mut r_val: u64 = 0u64
      let mut d_val: u64 = 0u64
      if mlen > 0usize {
        let mut ev_tick = alloc<u64>(2048usize) in jr
        let mut ev_track = alloc<u16>(2048usize) in jr
        let mut ev_seq = alloc<u32>(2048usize) in jr
        let mut ev_kind = alloc<u8>(2048usize) in jr
        let mut ev_ch = alloc<u8>(2048usize) in jr
        let mut ev_d1 = alloc<u32>(2048usize) in jr
        let mut ev_d2 = alloc<u32>(2048usize) in jr
        let mut hdr = alloc<u64>(8usize) in jr
        let prc: i32 = parse_smf(
          &mid_all[moff..(moff + mlen)], mlen,
          ev_tick, ev_track, ev_seq, ev_kind, ev_ch, ev_d1, ev_d2, hdr
        )
        if prc == MIDI_OK {
          let max_s: usize = n_bars * 120000usize + tail_samples + 48000usize
          let mut pcm = alloc<i16>(max_s * 2usize) in jr
          let mut st = alloc<u64>(6usize) in jr
          let src: i32 = synth_render_pcm(
            ev_tick, ev_kind, ev_ch, ev_d1, ev_d2, hdr[3] as usize, hdr[2], tail_samples, pcm, st
          )
          if src == MIDI_OK {
            s_val = st[0]
            p_val = st[1]
            r_val = st[2]
            d_val = st[5]
          }
        }
      }
      out_samples[i] = s_val
      out_peak[i] = p_val
      out_rms[i] = r_val
      out_dig[i] = d_val
    }
  }
}

fn run_bench(n_songs: usize, n_bars: usize, jobs: usize, color: bool) -> i32 {
  let tail_samples: usize = 12000usize
  region br {
    let mut mid_all = alloc<u8>(n_songs * BENCH_MID_SLOT) in br
    let mut mid_lens = alloc<usize>(n_songs) in br
    let mut tmp_mid = alloc<u8>(32768usize) in br
    for i in 0usize..n_songs {
      let ml: i64 = build_quantum_demo_smf(tmp_mid, n_bars, i as u32)
      let mlen: usize = if ml > 0i64 && (ml as usize) <= BENCH_MID_SLOT { ml as usize } else { 0usize }
      mid_lens[i] = mlen
      let moff: usize = i * BENCH_MID_SLOT
      for k in 0usize..mlen { mid_all[moff + k] = tmp_mid[k] }
    }

    let mut out_samples = alloc<u64>(n_songs) in br
    let mut out_peak = alloc<u64>(n_songs) in br
    let mut out_rms = alloc<u64>(n_songs) in br
    let mut out_dig = alloc<u64>(n_songs) in br
    let t0: u64 = now_ns()
    if jobs <= 1usize {
      bench_songs_serial(n_songs, n_bars, tail_samples, mid_all, mid_lens, out_samples, out_peak, out_rms, out_dig)
    } else {
      bench_songs_parallel(n_songs, n_bars, tail_samples, mid_all, mid_lens, out_samples, out_peak, out_rms, out_dig)
    }
    let t1: u64 = now_ns()

    let mut total_samples: u64 = 0u64
    let mut max_peak: u64 = 0u64
    let mut rms_sum: u64 = 0u64
    let mut comb_dig: u64 = 14695981039346656037u64
    for i in 0usize..n_songs {
      total_samples = total_samples + out_samples[i]
      if out_peak[i] > max_peak { max_peak = out_peak[i] }
      rms_sum = rms_sum + out_rms[i]
      comb_dig = fnv1a_u64(comb_dig, out_dig[i])
    }
    let mean_rms: u64 = if n_songs > 0usize { rms_sum / (n_songs as u64) } else { 0u64 }
    let ms_h: u64 = ((t1 - t0) + 5000u64) / 10000u64

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("PHASE_MIDI BENCH"); stdout_esc(color, "[0m")
    stdout_str(" songs="); stdout_u64(n_songs as u64)
    stdout_str(" bars="); stdout_u64(n_bars as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" stereo_samples="); stdout_u64(total_samples)
    stdout_str(" ms="); stdout_fixed2(ms_h)
    stdout_str(" peak="); stdout_u64(max_peak)
    stdout_str(" rms_x10000="); stdout_u64(mean_rms)
    stdout_str(" digest="); stdout_hex_u64(comb_dig)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 6. Real 512-Point Radix-2 FFT (256 Harmonic Bins) & 1600x900 Quantum PNG
// ============================================================================

fn fft512_inplace(re: &mut [f64], im: &mut [f64]) -> () {
  let n: usize = 512usize
  // Bit-reversal permutation
  let mut j: usize = 0usize
  for i in 1usize..n {
    let mut bit: usize = n >> 1usize
    while (j & bit) != 0usize {
      j = j ^ bit
      bit = bit >> 1usize
    }
    j = j ^ bit
    if i < j {
      let tr: f64 = re[i]; re[i] = re[j]; re[j] = tr
      let ti: f64 = im[i]; im[i] = im[j]; im[j] = ti
    }
  }
  let mut len: usize = 2usize
  while len <= n {
    let half: usize = len >> 1usize
    let ang: f64 = (0.0 - TWO_PI) / (len as f64)
    let wlen_r: f64 = cos(ang)
    let wlen_i: f64 = sin(ang)
    let mut i: usize = 0usize
    while i < n {
      let mut wr: f64 = 1.0
      let mut wi: f64 = 0.0
      for k in 0usize..half {
        let u_r: f64 = re[i + k]
        let u_i: f64 = im[i + k]
        let v_r: f64 = re[i + k + half] * wr - im[i + k + half] * wi
        let v_i: f64 = re[i + k + half] * wi + im[i + k + half] * wr
        re[i + k] = u_r + v_r
        im[i + k] = u_i + v_i
        re[i + k + half] = u_r - v_r
        im[i + k + half] = u_i - v_i
        let nwr: f64 = wr * wlen_r - wi * wlen_i
        wi = wr * wlen_i + wi * wlen_r
        wr = nwr
      }
      i = i + len
    }
    len = len << 1usize
  }
}

fn png_crc32_init(tbl: &mut [u32]) -> () {
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _j in 0usize..8usize {
      if (c & 1u32) != 0u32 { c = (c >> 1u32) ^ 3988292384u32 } else { c = c >> 1u32 }
    }
    tbl[i] = c
  }
}

fn png_crc32_range(tbl: &[u32], buf: &[u8], start: usize, end: usize) -> u32 {
  let mut c: u32 = 4294967295u32
  for i in start..end {
    let idx: usize = ((c ^ (buf[i] as u32)) & 255u32) as usize
    c = (c >> 8u32) ^ tbl[idx]
  }
  c ^ 4294967295u32
}

fn png_adler32(buf: &[u8], len: usize) -> u32 {
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  let mut i: usize = 0usize
  while i < len {
    let mut end: usize = i + 5552usize
    if end > len { end = len }
    for j in i..end {
      s1 = s1 + (buf[j] as u32)
      s2 = s2 + s1
    }
    s1 = s1 % 65521u32
    s2 = s2 % 65521u32
    i = end
  }
  (s2 << 16u32) | s1
}

fn pbw_flush(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32]) -> () {
  let mut p: usize = pos[0]
  let mut a: u64 = acc[0]
  let mut nb: u32 = nbits[0]
  while nb >= 8u32 {
    if p < out.len() { out[p] = (a & 255u64) as u8 }
    p = p + 1usize
    a = a >> 8u32
    nb = nb - 8u32
  }
  pos[0] = p; acc[0] = a; nbits[0] = nb
}

fn pbw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, bits: u32) -> () {
  acc[0] = acc[0] | ((val as u64) << nbits[0])
  nbits[0] = nbits[0] + bits
  if nbits[0] >= 32u32 { pbw_flush(out, pos, acc, nbits) }
}

fn rev_bits_u32(code: u32, bits: u32) -> u32 {
  let mut r: u32 = 0u32
  let mut c: u32 = code
  for _i in 0u32..bits {
    r = (r << 1u32) | (c & 1u32)
    c = c >> 1u32
  }
  r
}

fn pbw_put_huff(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], code: u32, bits: u32) -> () {
  pbw_put_lsb(out, pos, acc, nbits, rev_bits_u32(code, bits), bits)
}

fn deflate_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], sym: u32) -> () {
  if sym <= 143u32 { pbw_put_huff(out, pos, acc, nbits, 48u32 + sym, 8u32) }
  else if sym <= 255u32 { pbw_put_huff(out, pos, acc, nbits, 400u32 + (sym - 144u32), 9u32) }
  else if sym <= 279u32 { pbw_put_huff(out, pos, acc, nbits, sym - 256u32, 7u32) }
  else { pbw_put_huff(out, pos, acc, nbits, 192u32 + (sym - 280u32), 8u32) }
}

fn deflate_dist(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], dist: usize) -> () {
  let d: usize = dist - 1usize
  let mut code: u32 = 0u32
  let mut extra: u32 = 0u32
  let mut ebits: u32 = 0u32
  if d < 4usize { code = d as u32 }
  else if d < 8usize { code = (4usize + ((d - 4usize) >> 1usize)) as u32; extra = ((d - 4usize) & 1usize) as u32; ebits = 1u32 }
  else if d < 16usize { code = (6usize + ((d - 8usize) >> 2usize)) as u32; extra = ((d - 8usize) & 3usize) as u32; ebits = 2u32 }
  else if d < 32usize { code = (8usize + ((d - 16usize) >> 3usize)) as u32; extra = ((d - 16usize) & 7usize) as u32; ebits = 3u32 }
  else if d < 64usize { code = (10usize + ((d - 32usize) >> 4usize)) as u32; extra = ((d - 32usize) & 15usize) as u32; ebits = 4u32 }
  else if d < 128usize { code = (12usize + ((d - 64usize) >> 5usize)) as u32; extra = ((d - 64usize) & 31usize) as u32; ebits = 5u32 }
  else if d < 256usize { code = (14usize + ((d - 128usize) >> 6usize)) as u32; extra = ((d - 128usize) & 63usize) as u32; ebits = 6u32 }
  else if d < 512usize { code = (16usize + ((d - 256usize) >> 7usize)) as u32; extra = ((d - 256usize) & 127usize) as u32; ebits = 7u32 }
  else if d < 1024usize { code = (18usize + ((d - 512usize) >> 8usize)) as u32; extra = ((d - 512usize) & 255usize) as u32; ebits = 8u32 }
  else if d < 2048usize { code = (20usize + ((d - 1024usize) >> 9usize)) as u32; extra = ((d - 1024usize) & 511usize) as u32; ebits = 9u32 }
  else if d < 4096usize { code = (22usize + ((d - 2048usize) >> 10usize)) as u32; extra = ((d - 2048usize) & 1023usize) as u32; ebits = 10u32 }
  else if d < 8192usize { code = (24usize + ((d - 4096usize) >> 11usize)) as u32; extra = ((d - 4096usize) & 2047usize) as u32; ebits = 11u32 }
  else if d < 16384usize { code = (26usize + ((d - 8192usize) >> 12usize)) as u32; extra = ((d - 8192usize) & 4095usize) as u32; ebits = 12u32 }
  else { code = (28usize + ((d - 16384usize) >> 13usize)) as u32; extra = ((d - 16384usize) & 8191usize) as u32; ebits = 13u32 }
  pbw_put_huff(out, pos, acc, nbits, code, 5u32)
  if ebits > 0u32 { pbw_put_lsb(out, pos, acc, nbits, extra, ebits) }
}

fn deflate_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> () {
  let mut sym: u32 = 257u32
  let mut extra: u32 = 0u32
  let mut ebits: u32 = 0u32
  if mlen <= 10usize { sym = (257usize + (mlen - 3usize)) as u32 }
  else if mlen <= 18usize { let d: usize = mlen - 11usize; sym = (265usize + (d >> 1usize)) as u32; extra = (d & 1usize) as u32; ebits = 1u32 }
  else if mlen <= 34usize { let d: usize = mlen - 19usize; sym = (269usize + (d >> 2usize)) as u32; extra = (d & 3usize) as u32; ebits = 2u32 }
  else if mlen <= 66usize { let d: usize = mlen - 35usize; sym = (273usize + (d >> 3usize)) as u32; extra = (d & 7usize) as u32; ebits = 3u32 }
  else if mlen <= 130usize { let d: usize = mlen - 67usize; sym = (277usize + (d >> 4usize)) as u32; extra = (d & 15usize) as u32; ebits = 4u32 }
  else if mlen <= 257usize { let d: usize = mlen - 131usize; sym = (281usize + (d >> 5usize)) as u32; extra = (d & 31usize) as u32; ebits = 5u32 }
  else { sym = 285u32 }
  deflate_lit(out, pos, acc, nbits, sym)
  if ebits > 0u32 { pbw_put_lsb(out, pos, acc, nbits, extra, ebits) }
  deflate_dist(out, pos, acc, nbits, dist)
}

fn png_lz_hash3(b0: u8, b1: u8, b2: u8) -> usize {
  let h: u32 = ((b0 as u32) * 131u32) ^ ((b1 as u32) * 31u32) ^ (b2 as u32)
  (((wrapping_mul(h, 2654435761u32)) >> 17u32) & 32767u32) as usize
}

fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, out: &mut [u8]) -> i64 {
  let row_bytes: usize = w * 4usize
  let row_raw: usize = 1usize + row_bytes
  let raw_len: usize = row_raw * h
  if w * h * 4usize > rgba.len() || out.len() < raw_len + 65536usize { return -1i64 }

  region cr {
    let mut crc_tbl = alloc<u32>(256usize) in cr
    png_crc32_init(crc_tbl)
    let mut fbuf = alloc<u8>(raw_len) in cr
    for y in 0usize..h {
      let src_row: usize = y * row_bytes
      let dst_row: usize = y * row_raw
      fbuf[dst_row] = 1u8 // Sub filter
      for bx in 0usize..row_bytes {
        let cur: i32 = rgba[src_row + bx] as i32
        let lf: i32 = if bx >= 4usize { rgba[src_row + bx - 4usize] as i32 } else { 0i32 }
        fbuf[dst_row + 1usize + bx] = ((cur - lf) & 255i32) as u8
      }
    }
    let adler: u32 = png_adler32(fbuf, raw_len)

    out[0]=137u8; out[1]=80u8; out[2]=78u8; out[3]=71u8
    out[4]=13u8; out[5]=10u8; out[6]=26u8; out[7]=10u8
    let mut p: usize = 8usize

    // IHDR
    wr_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_start: usize = p
    out[p]=73u8; out[p+1usize]=72u8; out[p+2usize]=68u8; out[p+3usize]=82u8; p = p + 4usize
    wr_u32_be(out, p, w as u32); p = p + 4usize
    wr_u32_be(out, p, h as u32); p = p + 4usize
    out[p]=8u8; out[p+1usize]=6u8; out[p+2usize]=0u8; out[p+3usize]=0u8; out[p+4usize]=0u8; p = p + 5usize
    let ihdr_crc: u32 = png_crc32_range(crc_tbl, out, ihdr_start, p)
    wr_u32_be(out, p, ihdr_crc); p = p + 4usize

    // IDAT
    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_start: usize = p
    out[p]=73u8; out[p+1usize]=68u8; out[p+2usize]=65u8; out[p+3usize]=84u8; p = p + 4usize
    let zlib_start: usize = p
    out[p]=120u8; out[p+1usize]=1u8; p = p + 2usize

    let mut pos = alloc<usize>(1usize) in cr
    let mut acc = alloc<u64>(1usize) in cr
    let mut nbits = alloc<u32>(1usize) in cr
    let mut head = alloc<i32>(32768usize) in cr
    let mut prev = alloc<i32>(32768usize) in cr
    for hi in 0usize..32768usize { head[hi] = -1i32; prev[hi] = -1i32 }
    pos[0] = p; acc[0] = 0u64; nbits[0] = 0u32

    pbw_put_lsb(out, pos, acc, nbits, 3u32, 3u32)

    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      let mut max_m: usize = raw_len - i
      if max_m > 258usize { max_m = 258usize }
      if max_m >= 3usize {
        let hv: usize = png_lz_hash3(fbuf[i], fbuf[i + 1usize], fbuf[i + 2usize])
        let mut cand: i32 = head[hv]
        prev[i & 32767usize] = cand
        head[hv] = i as i32
        if i >= 1usize {
          let mut m1: usize = 0usize
          while m1 < max_m && fbuf[i + m1] == fbuf[i + m1 - 1usize] { m1 = m1 + 1usize }
          if m1 >= 3usize { best_len = m1; best_dist = 1usize }
        }
        if i >= 4usize && best_len < 258usize {
          let mut m4: usize = 0usize
          while m4 < max_m && fbuf[i + m4] == fbuf[i + m4 - 4usize] { m4 = m4 + 1usize }
          if m4 > best_len && m4 >= 3usize { best_len = m4; best_dist = 4usize }
        }
        let mut probes: usize = 0usize
        while cand >= 0i32 && probes < 8usize && best_len < 128usize {
          let cpos: usize = cand as usize
          let dist: usize = i - cpos
          if dist == 0usize || dist > 32768usize { break }
          if fbuf[cpos] == fbuf[i] && fbuf[cpos + 1usize] == fbuf[i + 1usize] && fbuf[cpos + 2usize] == fbuf[i + 2usize] {
            let mut ml: usize = 3usize
            while ml < max_m && fbuf[cpos + ml] == fbuf[i + ml] { ml = ml + 1usize }
            if ml > best_len { best_len = ml; best_dist = dist }
          }
          cand = prev[cpos & 32767usize]
          probes = probes + 1usize
        }
      }
      if best_len >= 3usize {
        deflate_match(out, pos, acc, nbits, best_len, best_dist)
        let mut skip_end: usize = i + best_len
        if best_len > 12usize { skip_end = i + 12usize }
        let mut k: usize = i + 1usize
        while k < skip_end && k + 2usize < raw_len {
          let kh: usize = png_lz_hash3(fbuf[k], fbuf[k + 1usize], fbuf[k + 2usize])
          prev[k & 32767usize] = head[kh]
          head[kh] = k as i32
          k = k + 1usize
        }
        i = i + best_len
      } else {
        deflate_lit(out, pos, acc, nbits, fbuf[i] as u32)
        i = i + 1usize
      }
    }
    deflate_lit(out, pos, acc, nbits, 256u32)
    pbw_flush(out, pos, acc, nbits)
    if nbits[0] > 0u32 {
      if pos[0] < out.len() { out[pos[0]] = (acc[0] & 255u64) as u8 }
      pos[0] = pos[0] + 1usize
    }
    p = pos[0]
    wr_u32_be(out, p, adler); p = p + 4usize
    wr_u32_be(out, idat_len_pos, (p - zlib_start) as u32)
    let idat_crc: u32 = png_crc32_range(crc_tbl, out, idat_crc_start, p)
    wr_u32_be(out, p, idat_crc); p = p + 4usize

    // IEND
    wr_u32_be(out, p, 0u32); p = p + 4usize
    let iend_start: usize = p
    out[p]=73u8; out[p+1usize]=69u8; out[p+2usize]=78u8; out[p+3usize]=68u8; p = p + 4usize
    let iend_crc: u32 = png_crc32_range(crc_tbl, out, iend_start, p)
    wr_u32_be(out, p, iend_crc); p = p + 4usize
    p as i64
  }
}

fn put_px(img: &mut [u8], w: usize, h: usize, x: i64, y: i64, r: u8, g: u8, b: u8) -> () {
  if x < 0i64 || y < 0i64 || (x as usize) >= w || (y as usize) >= h { return }
  let off: usize = ((y as usize) * w + (x as usize)) * 4usize
  img[off] = r; img[off + 1usize] = g; img[off + 2usize] = b; img[off + 3usize] = 255u8
}

fn blend_px(img: &mut [u8], w: usize, h: usize, x: i64, y: i64, r: u8, g: u8, b: u8, alpha: u32) -> () {
  if x < 0i64 || y < 0i64 || (x as usize) >= w || (y as usize) >= h { return }
  let off: usize = ((y as usize) * w + (x as usize)) * 4usize
  let inv: u32 = 255u32 - alpha
  img[off] = (((img[off] as u32) * inv + (r as u32) * alpha) / 255u32) as u8
  img[off + 1usize] = (((img[off + 1usize] as u32) * inv + (g as u32) * alpha) / 255u32) as u8
  img[off + 2usize] = (((img[off + 2usize] as u32) * inv + (b as u32) * alpha) / 255u32) as u8
  img[off + 3usize] = 255u8
}

fn fill_rect(img: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, rw: i64, rh: i64, r: u8, g: u8, b: u8) -> () {
  for dy in 0i64..rh {
    for dx in 0i64..rw {
      put_px(img, w, h, x0 + dx, y0 + dy, r, g, b)
    }
  }
}

fn fill_rect_alpha(img: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, rw: i64, rh: i64, r: u8, g: u8, b: u8, a: u32) -> () {
  for dy in 0i64..rh {
    for dx in 0i64..rw {
      blend_px(img, w, h, x0 + dx, y0 + dy, r, g, b, a)
    }
  }
}

fn draw_rect_border(img: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, rw: i64, rh: i64, r: u8, g: u8, b: u8) -> () {
  for dx in 0i64..rw {
    put_px(img, w, h, x0 + dx, y0, r, g, b)
    put_px(img, w, h, x0 + dx, y0 + rh - 1i64, r, g, b)
  }
  for dy in 0i64..rh {
    put_px(img, w, h, x0, y0 + dy, r, g, b)
    put_px(img, w, h, x0 + rw - 1i64, y0 + dy, r, g, b)
  }
}

// 5x7 crisp bitmap font (35 bits packed in u64, row-major MSB=top-left)
fn glyph5x7(ch: u8) -> u64 {
  let c: u8 = if ch >= 97u8 && ch <= 122u8 { ch - 32u8 } else { ch }
  if c == 65u8 { return 15621670449u64 } // A
  if c == 66u8 { return 32801506878u64 } // B
  if c == 67u8 { return 15620129326u64 } // C
  if c == 68u8 { return 32801080894u64 } // D
  if c == 69u8 { return 33840644639u64 } // E
  if c == 70u8 { return 33840644624u64 } // F
  if c == 71u8 { return 15620359726u64 } // G
  if c == 72u8 { return 18842895921u64 } // H
  if c == 73u8 { return 15170932878u64 } // I
  if c == 74u8 { return 7585466956u64 } // J
  if c == 75u8 { return 18879369809u64 } // K
  if c == 76u8 { return 17734058527u64 } // L
  if c == 77u8 { return 19182306865u64 } // M
  if c == 78u8 { return 19115132465u64 } // N
  if c == 79u8 { return 15621211694u64 } // O
  if c == 80u8 { return 32801505808u64 } // P
  if c == 81u8 { return 15621215821u64 } // Q
  if c == 82u8 { return 32801509969u64 } // R
  if c == 83u8 { return 16660235326u64 } // S
  if c == 84u8 { return 33424543876u64 } // T
  if c == 85u8 { return 18842437166u64 } // U
  if c == 86u8 { return 18842436932u64 } // V
  if c == 87u8 { return 18842572657u64 } // W
  if c == 88u8 { return 18834663985u64 } // X
  if c == 89u8 { return 18834657412u64 } // Y
  if c == 90u8 { return 33321787935u64 } // Z
  if c == 48u8 { return 15623448110u64 } // 0
  if c == 49u8 { return 4701950094u64 } // 1
  if c == 50u8 { return 15604064799u64 } // 2
  if c == 51u8 { return 32247317566u64 } // 3
  if c == 52u8 { return 2359917634u64 } // 4
  if c == 53u8 { return 33854359086u64 } // 5
  if c == 54u8 { return 15587034670u64 } // 6
  if c == 55u8 { return 33321787656u64 } // 7
  if c == 56u8 { return 15621113390u64 } // 8
  if c == 57u8 { return 15621129262u64 } // 9
  if c == 45u8 { return 1015808u64 } // -
  if c == 46u8 { return 396u64 } // .
  if c == 44u8 { return 4232u64 } // ,
  if c == 58u8 { return 138416256u64 } // :
  if c == 47u8 { return 1143087376u64 } // /
  if c == 37u8 { return 27718197619u64 } // %
  if c == 95u8 { return 31u64 } // _
  if c == 40u8 { return 2290360450u64 } // (
  if c == 41u8 { return 8726317192u64 } // )
  if c == 43u8 { return 139432064u64 } // +
  if c == 124u8 { return 4433514628u64 } // |
  if c == 61u8 { return 32537600u64 } // =
  if c == 38u8 { return 13510137421u64 } // &
  0u64
}

fn draw_char(img: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, ch: u8, scale: i64, r: u8, g: u8, b: u8) -> () {
  let bits: u64 = glyph5x7(ch)
  if bits == 0u64 { return }
  for row in 0i64..7i64 {
    for col in 0i64..5i64 {
      let bit_idx: u64 = (34i64 - (row * 5i64 + col)) as u64
      if ((bits >> bit_idx) & 1u64) != 0u64 {
        fill_rect(img, w, h, x0 + col * scale, y0 + row * scale, scale, scale, r, g, b)
      }
    }
  }
}

fn draw_text(img: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, s: str, scale: i64, r: u8, g: u8, b: u8) -> () {
  let n: usize = s.len()
  for i in 0usize..n {
    draw_char(img, w, h, x0 + (i as i64) * 6i64 * scale, y0, str_byte(s, i), scale, r, g, b)
  }
}

fn draw_u64_text(img: &mut [u8], w: usize, h: usize, x0: i64, y0: i64, val: u64, scale: i64, r: u8, g: u8, b: u8) -> i64 {
  region tr {
    let mut buf = alloc<u8>(24usize) in tr
    let n: usize = write_u64_dec(buf, 0usize, val)
    for i in 0usize..n {
      draw_char(img, w, h, x0 + (i as i64) * 6i64 * scale, y0, buf[i], scale, r, g, b)
    }
    x0 + (n as i64) * 6i64 * scale
  }
}

// Phase Quantum spectrogram colormap (t in [0.0, 1.0]):
// #070913 -> #131c45 -> #2563eb -> #7c3aed -> #a855f7 -> #38bdf8 -> #22d3ee -> #e0f9ff
fn quantum_color_r(t: f64) -> u8 {
  let x: f64 = clamp_f64(t, 0.0, 1.0)
  if x < 0.20 { (7.0 + (19.0 - 7.0) * (x / 0.20)) as u8 }
  else if x < 0.42 { (19.0 + (37.0 - 19.0) * ((x - 0.20) / 0.22)) as u8 }
  else if x < 0.62 { (37.0 + (124.0 - 37.0) * ((x - 0.42) / 0.20)) as u8 }
  else if x < 0.78 { (124.0 + (168.0 - 124.0) * ((x - 0.62) / 0.16)) as u8 }
  else if x < 0.92 { (168.0 + (56.0 - 168.0) * ((x - 0.78) / 0.14)) as u8 }
  else { (56.0 + (224.0 - 56.0) * ((x - 0.92) / 0.08)) as u8 }
}

fn quantum_color_g(t: f64) -> u8 {
  let x: f64 = clamp_f64(t, 0.0, 1.0)
  if x < 0.20 { (9.0 + (28.0 - 9.0) * (x / 0.20)) as u8 }
  else if x < 0.42 { (28.0 + (99.0 - 28.0) * ((x - 0.20) / 0.22)) as u8 }
  else if x < 0.62 { (99.0 + (58.0 - 99.0) * ((x - 0.42) / 0.20)) as u8 }
  else if x < 0.78 { (58.0 + (85.0 - 58.0) * ((x - 0.62) / 0.16)) as u8 }
  else if x < 0.92 { (85.0 + (211.0 - 85.0) * ((x - 0.78) / 0.14)) as u8 }
  else { (211.0 + (250.0 - 211.0) * ((x - 0.92) / 0.08)) as u8 }
}

fn quantum_color_b(t: f64) -> u8 {
  let x: f64 = clamp_f64(t, 0.0, 1.0)
  if x < 0.20 { (19.0 + (69.0 - 19.0) * (x / 0.20)) as u8 }
  else if x < 0.42 { (69.0 + (235.0 - 69.0) * ((x - 0.20) / 0.22)) as u8 }
  else if x < 0.62 { (235.0 + (237.0 - 235.0) * ((x - 0.42) / 0.20)) as u8 }
  else if x < 0.78 { (237.0 + (247.0 - 237.0) * ((x - 0.62) / 0.16)) as u8 }
  else if x < 0.92 { (247.0 + (238.0 - 247.0) * ((x - 0.78) / 0.14)) as u8 }
  else { (238.0 + (255.0 - 238.0) * ((x - 0.92) / 0.08)) as u8 }
}

fn render_quantum_png(path_z: &[u8], color: bool) -> i32 {
  let w: usize = 1600usize
  let h: usize = 900usize

  region pr {
    // 1. Build 4-bar Phase Quantum SMF Type 1 & parse it
    let mut mid_buf = alloc<u8>(32768usize) in pr
    let mlen: i64 = build_quantum_demo_smf(mid_buf, 4usize, 0u32)
    if mlen <= 0i64 { stderr_str("phase_midi render-png: demo build failed\n"); return 1i32 }

    let mut ev_tick = alloc<u64>(4096usize) in pr
    let mut ev_track = alloc<u16>(4096usize) in pr
    let mut ev_seq = alloc<u32>(4096usize) in pr
    let mut ev_kind = alloc<u8>(4096usize) in pr
    let mut ev_ch = alloc<u8>(4096usize) in pr
    let mut ev_d1 = alloc<u32>(4096usize) in pr
    let mut ev_d2 = alloc<u32>(4096usize) in pr
    let mut hdr = alloc<u64>(8usize) in pr
    let prc: i32 = parse_smf(mid_buf, mlen as usize, ev_tick, ev_track, ev_seq, ev_kind, ev_ch, ev_d1, ev_d2, hdr)
    if prc != MIDI_OK { stderr_str("phase_midi render-png: demo parse failed\n"); return 3i32 }

    let ev_cnt: usize = hdr[3] as usize
    let ppq: u64 = hdr[2]
    let mut ev_sample = alloc<u64>(ev_cnt) in pr
    let song_s: u64 = compute_event_samples(ev_tick, ev_kind, ev_d1, ev_cnt, ppq, ev_sample)

    // 2. Synthesize 48 kHz stereo 16-bit PCM WAV
    let tail_s: usize = 36000usize
    let tot_cap: usize = (song_s as usize) + tail_s + 4096usize
    let mut pcm = alloc<i16>(tot_cap * 2usize) in pr
    let mut st = alloc<u64>(6usize) in pr
    let src: i32 = synth_render_pcm(ev_tick, ev_kind, ev_ch, ev_d1, ev_d2, ev_cnt, ppq, tail_s, pcm, st)
    if src != MIDI_OK { stderr_str("phase_midi render-png: synth failed\n"); return 3i32 }
    let total_samples: usize = st[0] as usize

    // 3. Extract note spans for Piano Roll
    let mut n_start = alloc<u64>(2048usize) in pr
    let mut n_end = alloc<u64>(2048usize) in pr
    let mut n_pitch = alloc<u8>(2048usize) in pr
    let mut n_trk = alloc<u8>(2048usize) in pr
    let mut n_vel = alloc<u8>(2048usize) in pr
    let mut n_cnt: usize = 0usize

    // Active note map: [ch * 128 + pitch] -> note index + 1 (0 = inactive)
    let mut active_idx = alloc<usize>(MAX_CHANNELS * 128usize) in pr
    for k in 0usize..(MAX_CHANNELS * 128usize) { active_idx[k] = 0usize }

    for i in 0usize..ev_cnt {
      let kind: u8 = ev_kind[i]
      let ch: usize = (ev_ch[i] as usize) & 15usize
      let pitch: usize = (ev_d1[i] as usize) & 127usize
      let key: usize = ch * 128usize + pitch
      if kind == EV_NOTE_ON && n_cnt < 2048usize {
        if active_idx[key] > 0usize {
          n_end[active_idx[key] - 1usize] = ev_sample[i]
        }
        n_start[n_cnt] = ev_sample[i]
        n_end[n_cnt] = ev_sample[i] + 4800u64
        n_pitch[n_cnt] = pitch as u8
        n_trk[n_cnt] = (ev_track[i] as u8) & 3u8
        n_vel[n_cnt] = (ev_d2[i] as u8) & 127u8
        active_idx[key] = n_cnt + 1usize
        n_cnt = n_cnt + 1usize
      } else if kind == EV_NOTE_OFF {
        if active_idx[key] > 0usize {
          n_end[active_idx[key] - 1usize] = ev_sample[i]
          active_idx[key] = 0usize
        }
      }
    }

    // 4. Allocate 1600x900 RGBA canvas (#070913 deep quantum background)
    let mut img = alloc<u8>(w * h * 4usize) in pr
    fill_rect(img, w, h, 0i64, 0i64, w as i64, h as i64, 7u8, 9u8, 19u8)

    // Subtle top accent gradient line
    fill_rect(img, w, h, 0i64, 0i64, w as i64, 3i64, 34u8, 211u8, 238u8)

    // Header bar (y = 14..70)
    draw_text(img, w, h, 28i64, 18i64, "PHASE_MIDI // QUANTUM 64-VOICE SYNTHESIZER", 3i64, 226u8, 244u8, 255u8)
    draw_text(img, w, h, 28i64, 48i64, "SMF TYPE 1 | 48 KHZ STEREO 16-BIT WAV | 2-OP FM + SUBTRACTIVE + SCHROEDER REVERB", 2i64, 56u8, 189u8, 248u8)

    // Right-aligned telemetry cards in header (zero overlap)
    fill_rect(img, w, h, 1140i64, 14i64, 140i64, 52i64, 13u8, 20u8, 42u8)
    draw_rect_border(img, w, h, 1140i64, 14i64, 140i64, 52i64, 37u8, 99u8, 235u8)
    draw_text(img, w, h, 1152i64, 22i64, "NOTES", 1i64, 148u8, 163u8, 184u8)
    let _u1: i64 = draw_u64_text(img, w, h, 1152i64, 38i64, n_cnt as u64, 2i64, 34u8, 211u8, 238u8)

    fill_rect(img, w, h, 1292i64, 14i64, 140i64, 52i64, 13u8, 20u8, 42u8)
    draw_rect_border(img, w, h, 1292i64, 14i64, 140i64, 52i64, 124u8, 58u8, 237u8)
    draw_text(img, w, h, 1304i64, 22i64, "PEAK VOICES", 1i64, 148u8, 163u8, 184u8)
    let _u2: i64 = draw_u64_text(img, w, h, 1304i64, 38i64, st[3], 2i64, 168u8, 85u8, 247u8)

    fill_rect(img, w, h, 1444i64, 14i64, 128i64, 52i64, 13u8, 20u8, 42u8)
    draw_rect_border(img, w, h, 1444i64, 14i64, 128i64, 52i64, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 1456i64, 22i64, "PEAK PCM", 1i64, 148u8, 163u8, 184u8)
    let _u3: i64 = draw_u64_text(img, w, h, 1456i64, 38i64, st[1], 2i64, 56u8, 189u8, 248u8)

    // ---- TOP PANEL: Multi-Track Glowing Piano Roll (y = 82..466) ----
    let pr_x0: i64 = 84i64
    let pr_y0: i64 = 114i64
    let pr_w: i64 = 1488i64
    let pr_h: i64 = 342i64

    fill_rect(img, w, h, 24i64, 82i64, 1552i64, 384i64, 11u8, 16u8, 34u8)
    draw_rect_border(img, w, h, 24i64, 82i64, 1552i64, 384i64, 30u8, 58u8, 110u8)
    draw_text(img, w, h, 36i64, 91i64, "PIANO ROLL // 4-TRACK POLYPHONIC MIDI SEQUENCE", 2i64, 226u8, 238u8, 255u8)

    // Track legend in top-right of piano roll header (y = 91, zero overlap)
    fill_rect(img, w, h, 830i64, 93i64, 14i64, 10i64, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 850i64, 94i64, "T0 FM ARP", 1i64, 200u8, 236u8, 255u8)
    fill_rect(img, w, h, 960i64, 93i64, 14i64, 10i64, 56u8, 189u8, 248u8)
    draw_text(img, w, h, 980i64, 94i64, "T1 WARM PAD", 1i64, 200u8, 236u8, 255u8)
    fill_rect(img, w, h, 1106i64, 93i64, 14i64, 10i64, 124u8, 58u8, 237u8)
    draw_text(img, w, h, 1126i64, 94i64, "T2 SUB BASS", 1i64, 210u8, 195u8, 255u8)
    fill_rect(img, w, h, 1252i64, 93i64, 14i64, 10i64, 168u8, 85u8, 247u8)
    draw_text(img, w, h, 1272i64, 94i64, "T3 SPARKLE BELLS", 1i64, 232u8, 205u8, 255u8)

    // Piano roll plot interior
    fill_rect(img, w, h, pr_x0, pr_y0, pr_w, pr_h, 8u8, 12u8, 26u8)
    draw_rect_border(img, w, h, pr_x0, pr_y0, pr_w, pr_h, 26u8, 46u8, 88u8)

    // Pitch range: MIDI 32 (G#1) to MIDI 96 (C7) -> 64 semitones
    let min_pitch: i64 = 32i64
    let max_pitch: i64 = 96i64
    let pitch_span: i64 = max_pitch - min_pitch

    // Horizontal octave grid + left piano keys
    for p in min_pitch..max_pitch {
      let py: i64 = pr_y0 + pr_h - 1i64 - ((p - min_pitch) * pr_h) / pitch_span
      let semi: i64 = p % 12i64
      let is_black: bool = (semi == 1i64 || semi == 3i64 || semi == 6i64 || semi == 8i64 || semi == 10i64)
      if is_black {
        fill_rect(img, w, h, 56i64, py - 4i64, 24i64, 5i64, 18u8, 26u8, 52u8)
      } else {
        fill_rect(img, w, h, 56i64, py - 4i64, 24i64, 5i64, 48u8, 72u8, 120u8)
      }
      if semi == 0i64 {
        // Octave C line
        for gx in pr_x0..(pr_x0 + pr_w) { put_px(img, w, h, gx, py, 24u8, 42u8, 82u8) }
        if p == 36i64 { draw_text(img, w, h, 30i64, py - 3i64, "C2", 1i64, 120u8, 160u8, 220u8) }
        else if p == 48i64 { draw_text(img, w, h, 30i64, py - 3i64, "C3", 1i64, 120u8, 160u8, 220u8) }
        else if p == 60i64 { draw_text(img, w, h, 30i64, py - 3i64, "C4", 1i64, 56u8, 189u8, 248u8) }
        else if p == 72i64 { draw_text(img, w, h, 30i64, py - 3i64, "C5", 1i64, 120u8, 160u8, 220u8) }
        else if p == 84i64 { draw_text(img, w, h, 30i64, py - 3i64, "C6", 1i64, 120u8, 160u8, 220u8) }
      }
    }

    // Vertical bar/beat grid lines
    for b in 0i64..17i64 {
      let gx: i64 = pr_x0 + (b * pr_w) / 16i64
      let is_bar: bool = (b % 4i64) == 0i64
      for gy in pr_y0..(pr_y0 + pr_h) {
        if is_bar { put_px(img, w, h, gx, gy, 32u8, 56u8, 108u8) }
        else if (gy & 3i64) == 0i64 { put_px(img, w, h, gx, gy, 18u8, 30u8, 60u8) }
      }
    }

    // Draw glowing piano-roll notes colored by track + velocity brightness
    let tot_s_f: f64 = total_samples as f64
    for i in 0usize..n_cnt {
      let pitch: i64 = n_pitch[i] as i64
      if pitch < min_pitch || pitch >= max_pitch { continue }
      let nx0: i64 = pr_x0 + floor(((n_start[i] as f64) / tot_s_f) * (pr_w as f64)) as i64
      let mut nx1: i64 = pr_x0 + floor(((n_end[i] as f64) / tot_s_f) * (pr_w as f64)) as i64
      if nx1 < nx0 + 6i64 { nx1 = nx0 + 6i64 }
      if nx1 > pr_x0 + pr_w - 2i64 { nx1 = pr_x0 + pr_w - 2i64 }
      let nw: i64 = nx1 - nx0
      let ny: i64 = pr_y0 + pr_h - 6i64 - ((pitch - min_pitch) * pr_h) / pitch_span
      let nh: i64 = 7i64
      let trk: u8 = n_trk[i]
      let vel_b: f64 = 0.65 + 0.35 * ((n_vel[i] as f64) / 127.0)

      let mut cr: u8 = 34u8; let mut cg: u8 = 211u8; let mut cb: u8 = 238u8
      if trk == 1u8 { cr = 56u8; cg = 189u8; cb = 248u8 }
      else if trk == 2u8 { cr = 124u8; cg = 58u8; cb = 237u8 }
      else if trk == 3u8 { cr = 168u8; cg = 85u8; cb = 247u8 }

      // Outer quantum bloom
      fill_rect_alpha(img, w, h, nx0 - 2i64, ny - 2i64, nw + 4i64, nh + 4i64, cr, cg, cb, 72u32)
      // Solid note body
      let br: u8 = clamp_f64((cr as f64) * vel_b, 0.0, 255.0) as u8
      let bg: u8 = clamp_f64((cg as f64) * vel_b, 0.0, 255.0) as u8
      let bb: u8 = clamp_f64((cb as f64) * vel_b, 0.0, 255.0) as u8
      fill_rect(img, w, h, nx0, ny, nw, nh, br, bg, bb)
      // Crisp bright top highlight edge
      fill_rect_alpha(img, w, h, nx0 + 1i64, ny, nw - 2i64, 2i64, 235u8, 250u8, 255u8, 160u32)
    }

    // ---- BOTTOM PANEL: 256-Bin FFT Harmonic Spectrogram (y = 482..860) ----
    let sp_x0: i64 = 84i64
    let sp_y0: i64 = 514i64
    let sp_w: i64 = 1430i64
    let sp_h: i64 = 316i64

    fill_rect(img, w, h, 24i64, 482i64, 1552i64, 378i64, 11u8, 16u8, 34u8)
    draw_rect_border(img, w, h, 24i64, 482i64, 1552i64, 378i64, 30u8, 58u8, 110u8)
    draw_text(img, w, h, 36i64, 491i64, "HARMONIC SPECTROGRAM // 256-BIN RADIX-2 FFT OF RENDERED 48 KHZ STEREO WAV", 2i64, 226u8, 238u8, 255u8)

    fill_rect(img, w, h, sp_x0, sp_y0, sp_w, sp_h, 7u8, 9u8, 19u8)
    draw_rect_border(img, w, h, sp_x0, sp_y0, sp_w, sp_h, 26u8, 46u8, 88u8)

    // Precompute 512-point Hann window
    let mut hann = alloc<f64>(512usize) in pr
    for k in 0usize..512usize {
      hann[k] = 0.5 * (1.0 - cos((TWO_PI * (k as f64)) / 511.0))
    }
    let mut fft_re = alloc<f64>(512usize) in pr
    let mut fft_im = alloc<f64>(512usize) in pr
    let mut bins_db = alloc<f64>(256usize) in pr

    // Compute spectrogram across 357 time columns (4px wide each -> 1428px)
    let n_cols: usize = 357usize
    let col_w: i64 = 4i64
    for c in 0usize..n_cols {
      let center: usize = (c * (total_samples - 512usize)) / (n_cols - 1usize)
      for k in 0usize..512usize {
        let sidx: usize = (center + k) * 2usize
        let mono: f64 = (((pcm[sidx] as f64) + (pcm[sidx + 1usize] as f64)) * 0.5) / 32768.0
        fft_re[k] = mono * hann[k]
        fft_im[k] = 0.0
      }
      fft512_inplace(fft_re, fft_im)

      for b in 0usize..256usize {
        let mag: f64 = sqrt(fft_re[b] * fft_re[b] + fft_im[b] * fft_im[b]) / 128.0
        let db: f64 = if mag > 0.00001 { 20.0 * log(mag) / log(10.0) } else { -100.0 }
        bins_db[b] = clamp_f64((db + 68.0) / 62.0, 0.0, 1.0)
      }

      // Map vertical pixel rows to musical log-frequency range (93.75 Hz .. 12000 Hz, bins 1..128)
      let cx0: i64 = sp_x0 + 1i64 + (c as i64) * col_w
      for py in 0i64..sp_h {
        let frac: f64 = 1.0 - ((py as f64) / ((sp_h - 1i64) as f64)) // 0=bottom (low freq), 1=top (high freq)
        let bin_f: f64 = 1.0 * pow(128.0, frac)
        let b0: usize = clamp_f64(floor(bin_f), 1.0, 254.0) as usize
        let f_lerp: f64 = bin_f - (b0 as f64)
        let val: f64 = bins_db[b0] * (1.0 - f_lerp) + bins_db[b0 + 1usize] * f_lerp
        let r: u8 = quantum_color_r(val)
        let g: u8 = quantum_color_g(val)
        let b: u8 = quantum_color_b(val)
        for dx in 0i64..col_w {
          put_px(img, w, h, cx0 + dx, sp_y0 + py, r, g, b)
        }
      }
    }

    // Frequency axis labels on left of spectrogram (log-matched to 93.75..12000 Hz)
    draw_text(img, w, h, 30i64, sp_y0 + 6i64, "12KHZ", 1i64, 148u8, 163u8, 184u8)
    draw_text(img, w, h, 36i64, sp_y0 + 72i64, "4KHZ", 1i64, 148u8, 163u8, 184u8)
    draw_text(img, w, h, 36i64, sp_y0 + 148i64, "1KHZ", 1i64, 56u8, 189u8, 248u8)
    draw_text(img, w, h, 30i64, sp_y0 + 224i64, "300HZ", 1i64, 148u8, 163u8, 184u8)
    draw_text(img, w, h, 30i64, sp_y0 + 300i64, "100HZ", 1i64, 148u8, 163u8, 184u8)

    // Time axis labels along bottom of spectrogram
    draw_text(img, w, h, sp_x0, sp_y0 + sp_h + 10i64, "0.0S", 1i64, 148u8, 163u8, 184u8)
    draw_text(img, w, h, sp_x0 + sp_w / 4i64 - 12i64, sp_y0 + sp_h + 10i64, "BAR 2", 1i64, 148u8, 163u8, 184u8)
    draw_text(img, w, h, sp_x0 + sp_w / 2i64 - 12i64, sp_y0 + sp_h + 10i64, "BAR 3", 1i64, 148u8, 163u8, 184u8)
    draw_text(img, w, h, sp_x0 + (sp_w * 3i64) / 4i64 - 12i64, sp_y0 + sp_h + 10i64, "BAR 4", 1i64, 148u8, 163u8, 184u8)
    draw_text(img, w, h, sp_x0 + sp_w - 40i64, sp_y0 + sp_h + 10i64, "TAIL", 1i64, 148u8, 163u8, 184u8)

    // Right-side dB colorbar legend (x = 1528..1548, zero overlap)
    for py in 0i64..sp_h {
      let t: f64 = 1.0 - ((py as f64) / ((sp_h - 1i64) as f64))
      let r: u8 = quantum_color_r(t)
      let g: u8 = quantum_color_g(t)
      let b: u8 = quantum_color_b(t)
      fill_rect(img, w, h, 1526i64, sp_y0 + py, 16i64, 1i64, r, g, b)
    }
    draw_rect_border(img, w, h, 1526i64, sp_y0, 16i64, sp_h, 48u8, 82u8, 140u8)
    draw_text(img, w, h, 1546i64, sp_y0 + 2i64, "0DB", 1i64, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 1546i64, sp_y0 + sp_h / 2i64 - 4i64, "-36", 1i64, 168u8, 85u8, 247u8)
    draw_text(img, w, h, 1546i64, sp_y0 + sp_h - 10i64, "-68", 1i64, 100u8, 130u8, 180u8)

    // Footer bar (y = 870..892)
    draw_text(img, w, h, 28i64, 874i64, "PURE-PHASE ZERO-UNSAFE | SMF TYPE 0/1 | 64-VOICE POLYPHONIC FM+SUBTRACTIVE SYNTH | IEEE CRC-32 DEFLATE PNG", 1i64, 100u8, 136u8, 190u8)

    // 5. Encode PNG and write to disk
    let mut png_out = alloc<u8>(w * h * 4usize + 131072usize) in pr
    let plen: i64 = encode_png_rgba8(img, w, h, png_out)
    if plen < 0i64 { stderr_str("phase_midi render-png: PNG encode failed\n"); return 1i32 }
    if write_file_all(path_z, png_out, plen as usize) < 0i64 {
      stderr_str("phase_midi render-png: cannot write PNG file\n"); return 1i32
    }

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("PHASE_MIDI PNG"); stdout_esc(color, "[0m")
    stdout_str(" size=1600x900 png_bytes="); stdout_u64(plen as u64)
    stdout_str(" notes="); stdout_u64(n_cnt as u64)
    stdout_str(" stereo_samples="); stdout_u64(total_samples as u64)
    stdout_str(" wav_digest="); stdout_hex_u64(st[5])
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 7. Built-in 22-Case Selftest Suite
// ============================================================================

fn run_selftest(color: bool) -> i32 {
  let mut passed: u64 = 0u64
  let mut failed: u64 = 0u64

  region tr {
    let mut ev_tick = alloc<u64>(4096usize) in tr
    let mut ev_track = alloc<u16>(4096usize) in tr
    let mut ev_seq = alloc<u32>(4096usize) in tr
    let mut ev_kind = alloc<u8>(4096usize) in tr
    let mut ev_ch = alloc<u8>(4096usize) in tr
    let mut ev_d1 = alloc<u32>(4096usize) in tr
    let mut ev_d2 = alloc<u32>(4096usize) in tr
    let mut hdr = alloc<u64>(8usize) in tr

    // Test 1: VLQ roundtrip across 1..4 byte boundaries
    let mut vlq_ok: bool = true
    let mut vbuf = alloc<u8>(8usize) in tr
    let mut vval = alloc<u32>(1usize) in tr
    let mut vpos = alloc<usize>(1usize) in tr
    let mut vcases = alloc<u32>(7usize) in tr
    vcases[0] = 0u32; vcases[1] = 127u32; vcases[2] = 128u32; vcases[3] = 16383u32
    vcases[4] = 16384u32; vcases[5] = 2097151u32; vcases[6] = 268435455u32
    for i in 0usize..7usize {
      let wn: i32 = write_vlq(vbuf, 0usize, vcases[i])
      if wn <= 0i32 || wn > 4i32 { vlq_ok = false }
      let rc: i32 = read_vlq(vbuf, 0usize, wn as usize, vval, vpos)
      if rc != MIDI_OK || vval[0] != vcases[i] || vpos[0] != (wn as usize) { vlq_ok = false }
    }
    if write_vlq(vbuf, 0usize, 268435456u32) != -1i32 { vlq_ok = false }
    if vlq_ok { passed = passed + 1u64 } else { failed = failed + 1u64 }

    // Test 2: VLQ overflow reject (5 bytes with MSB set)
    vbuf[0] = 129u8; vbuf[1] = 128u8; vbuf[2] = 128u8; vbuf[3] = 128u8; vbuf[4] = 0u8
    if read_vlq(vbuf, 0usize, 5usize, vval, vpos) == ERR_VLQ_OVERFLOW { passed = passed + 1u64 } else { failed = failed + 1u64 }

    // Test 3: VLQ truncated reject
    vbuf[0] = 129u8
    if read_vlq(vbuf, 0usize, 1usize, vval, vpos) == ERR_TRUNC { passed = passed + 1u64 } else { failed = failed + 1u64 }

    // Test 4: SMF Type 0 parse + running status + vel=0 Note Off
    let mut smf0 = alloc<u8>(256usize) in tr
    let mut p0 = alloc<usize>(1usize) in tr
    p0[0] = 0usize
    trk_push_byte(smf0, p0, 77u8); trk_push_byte(smf0, p0, 84u8); trk_push_byte(smf0, p0, 104u8); trk_push_byte(smf0, p0, 100u8)
    wr_u32_be(smf0, p0[0], 6u32); p0[0] = p0[0] + 4usize
    wr_u16_be(smf0, p0[0], 0u16); p0[0] = p0[0] + 2usize // format 0
    wr_u16_be(smf0, p0[0], 1u16); p0[0] = p0[0] + 2usize // 1 track
    wr_u16_be(smf0, p0[0], 480u16); p0[0] = p0[0] + 2usize // 480 PPQ
    let s0_t: usize = begin_mtrk(smf0, p0)
    // Note On C4 vel=100, then running status E4 vel=90, then running status C4 vel=0 (Note Off)
    trk_push_vlq(smf0, p0, 0u32); trk_push_byte(smf0, p0, 144u8); trk_push_byte(smf0, p0, 60u8); trk_push_byte(smf0, p0, 100u8)
    trk_push_vlq(smf0, p0, 120u32); trk_push_byte(smf0, p0, 64u8); trk_push_byte(smf0, p0, 90u8) // running status!
    trk_push_vlq(smf0, p0, 240u32); trk_push_byte(smf0, p0, 60u8); trk_push_byte(smf0, p0, 0u8) // running status + vel=0!
    trk_push_vlq(smf0, p0, 120u32); trk_push_byte(smf0, p0, 64u8); trk_push_byte(smf0, p0, 0u8)
    trk_push_eot(smf0, p0, 0u32)
    end_mtrk(smf0, p0, s0_t)
    let rc4: i32 = parse_smf(smf0, p0[0], ev_tick, ev_track, ev_seq, ev_kind, ev_ch, ev_d1, ev_d2, hdr)
    if rc4 == MIDI_OK && hdr[0] == 0u64 && hdr[1] == 1u64 && hdr[3] == 5u64 && hdr[6] == 2u64 { passed = passed + 1u64 } else { failed = failed + 1u64 }

    // Test 5: Running status verified (event 1 is NOTE_ON pitch 64 vel 90)
    if rc4 == MIDI_OK && ev_kind[1] == EV_NOTE_ON && ev_d1[1] == 64u32 && ev_d2[1] == 90u32 { passed = passed + 1u64 } else { failed = failed + 1u64 }

    // Test 6: vel=0 Note On verified as EV_NOTE_OFF (event 2 & 3)
    if rc4 == MIDI_OK && ev_kind[2] == EV_NOTE_OFF && ev_d1[2] == 60u32 && ev_kind[3] == EV_NOTE_OFF { passed = passed + 1u64 } else { failed = failed + 1u64 }

    // Test 7: Built-in 4-track Phase Quantum SMF Type 1 parse & render
    let mut demo = alloc<u8>(32768usize) in tr
    let dlen: i64 = build_quantum_demo_smf(demo, 2usize, 0u32)
    let rc7: i32 = parse_smf(demo, dlen as usize, ev_tick, ev_track, ev_seq, ev_kind, ev_ch, ev_d1, ev_d2, hdr)
    if dlen > 200i64 && rc7 == MIDI_OK && hdr[0] == 1u64 && hdr[1] == 4u64 && hdr[6] > 40u64 { passed = passed + 1u64 } else { failed = failed + 1u64 }

    // Test 8: Tempo map multi-change exact duration
    // Beat 0..1 @ 120 BPM (0.5s) + Beat 1..2 @ 60 BPM (1.0s) + Beat 2..3 @ 240 BPM (0.25s) = 1.75s = 84000 samples!
    p0[0] = 0usize
    trk_push_byte(smf0, p0, 77u8); trk_push_byte(smf0, p0, 84u8); trk_push_byte(smf0, p0, 104u8); trk_push_byte(smf0, p0, 100u8)
    wr_u32_be(smf0, p0[0], 6u32); p0[0] = p0[0] + 4usize
    wr_u16_be(smf0, p0[0], 0u16); p0[0] = p0[0] + 2usize
    wr_u16_be(smf0, p0[0], 1u16); p0[0] = p0[0] + 2usize
    wr_u16_be(smf0, p0[0], 480u16); p0[0] = p0[0] + 2usize
    let t8: usize = begin_mtrk(smf0, p0)
    trk_push_tempo(smf0, p0, 0u32, 500000u32)     // 120 BPM
    trk_push_tempo(smf0, p0, 480u32, 1000000u32)  // 60 BPM
    trk_push_tempo(smf0, p0, 480u32, 250000u32)   // 240 BPM
    trk_push_eot(smf0, p0, 480u32)
    end_mtrk(smf0, p0, t8)
    let rc8: i32 = parse_smf(smf0, p0[0], ev_tick, ev_track, ev_seq, ev_kind, ev_ch, ev_d1, ev_d2, hdr)
    let mut ev_s = alloc<u64>(64usize) in tr
    let dur8: u64 = compute_event_samples(ev_tick, ev_kind, ev_d1, hdr[3] as usize, hdr[2], ev_s)
    if rc8 == MIDI_OK && dur8 == 84000u64 { passed = passed + 1u64 } else { failed = failed + 1u64 }

    // Test 9: Sustain pedal CC64 hold & release
    p0[0] = 0usize
    trk_push_byte(smf0, p0, 77u8); trk_push_byte(smf0, p0, 84u8); trk_push_byte(smf0, p0, 104u8); trk_push_byte(smf0, p0, 100u8)
    wr_u32_be(smf0, p0[0], 6u32); p0[0] = p0[0] + 4usize
    wr_u16_be(smf0, p0[0], 0u16); p0[0] = p0[0] + 2usize
    wr_u16_be(smf0, p0[0], 1u16); p0[0] = p0[0] + 2usize
    wr_u16_be(smf0, p0[0], 480u16); p0[0] = p0[0] + 2usize
    let t9: usize = begin_mtrk(smf0, p0)
    trk_push_prog(smf0, p0, 0u32, 0u8, 1u8) // Warm pad (high sustain)
    trk_push_cc(smf0, p0, 0u32, 0u8, 64u8, 127u8) // Sustain down
    trk_push_note_on(smf0, p0, 0u32, 0u8, 60u8, 110u8)
    trk_push_note_off(smf0, p0, 120u32, 0u8, 60u8, 0u8) // Note Off at 0.125s while pedal held
    trk_push_cc(smf0, p0, 840u32, 0u8, 64u8, 0u8) // Pedal up at 1.0s
    trk_push_eot(smf0, p0, 0u32)
    end_mtrk(smf0, p0, t9)
    let rc9: i32 = parse_smf(smf0, p0[0], ev_tick, ev_track, ev_seq, ev_kind, ev_ch, ev_d1, ev_d2, hdr)
    let mut pcm_s = alloc<i16>(96000usize * 2usize) in tr
    let mut st9 = alloc<u64>(6usize) in tr
    let sr9: i32 = synth_render_pcm(ev_tick, ev_kind, ev_ch, ev_d1, ev_d2, hdr[3] as usize, hdr[2], 12000usize, pcm_s, st9)
    // Check energy around 0.7s (sample 33600) is still significant because CC64 held it
    let mut e_mid: u64 = 0u64
    for k in 32000usize..35000usize {
      let a: i32 = pcm_s[k * 2usize] as i32
      e_mid = e_mid + ((if a < 0i32 { 0i32 - a } else { a }) as u64)
    }
    if rc9 == MIDI_OK && sr9 == MIDI_OK && e_mid > 500000u64 { passed = passed + 1u64 } else { failed = failed + 1u64 }

    // Test 10: CC123 All Notes Off silences held note
    p0[0] = 0usize
    trk_push_byte(smf0, p0, 77u8); trk_push_byte(smf0, p0, 84u8); trk_push_byte(smf0, p0, 104u8); trk_push_byte(smf0, p0, 100u8)
    wr_u32_be(smf0, p0[0], 6u32); p0[0] = p0[0] + 4usize
    wr_u16_be(smf0, p0[0], 0u16); p0[0] = p0[0] + 2usize
    wr_u16_be(smf0, p0[0], 1u16); p0[0] = p0[0] + 2usize
    wr_u16_be(smf0, p0[0], 480u16); p0[0] = p0[0] + 2usize
    let t10: usize = begin_mtrk(smf0, p0)
    trk_push_prog(smf0, p0, 0u32, 0u8, 2u8) // Fast release bass
    trk_push_note_on(smf0, p0, 0u32, 0u8, 48u8, 110u8)
    trk_push_cc(smf0, p0, 120u32, 0u8, 123u8, 0u8) // All notes off at 0.125s
    trk_push_eot(smf0, p0, 840u32) // 1.0s total
    end_mtrk(smf0, p0, t10)
    let rc10: i32 = parse_smf(smf0, p0[0], ev_tick, ev_track, ev_seq, ev_kind, ev_ch, ev_d1, ev_d2, hdr)
    let sr10: i32 = synth_render_pcm(ev_tick, ev_kind, ev_ch, ev_d1, ev_d2, hdr[3] as usize, hdr[2], 4000usize, pcm_s, st9)
    let mut e_late: u64 = 0u64
    for k in 44000usize..47000usize {
      let a: i32 = pcm_s[k * 2usize] as i32
      e_late = e_late + ((if a < 0i32 { 0i32 - a } else { a }) as u64)
    }
    if rc10 == MIDI_OK && sr10 == MIDI_OK && e_late < 50000u64 { passed = passed + 1u64 } else { failed = failed + 1u64 }

    // Test 11: Pitch bend 14-bit shifts pitch (differs from center bend)
    let f_c: f64 = midi_note_freq(69u32, 8192u32)
    let f_u: f64 = midi_note_freq(69u32, 16383u32)
    if abs_f64(f_c - 440.0) < 0.001 && f_u > 493.0 && f_u < 495.0 { passed = passed + 1u64 } else { failed = failed + 1u64 }

    // Test 12: Stereo Pan CC10 (pan=0 -> L >> R)
    p0[0] = 0usize
    trk_push_byte(smf0, p0, 77u8); trk_push_byte(smf0, p0, 84u8); trk_push_byte(smf0, p0, 104u8); trk_push_byte(smf0, p0, 100u8)
    wr_u32_be(smf0, p0[0], 6u32); p0[0] = p0[0] + 4usize
    wr_u16_be(smf0, p0[0], 0u16); p0[0] = p0[0] + 2usize
    wr_u16_be(smf0, p0[0], 1u16); p0[0] = p0[0] + 2usize
    wr_u16_be(smf0, p0[0], 480u16); p0[0] = p0[0] + 2usize
    let t12: usize = begin_mtrk(smf0, p0)
    trk_push_cc(smf0, p0, 0u32, 0u8, 10u8, 0u8) // Hard left
    trk_push_note_on(smf0, p0, 0u32, 0u8, 60u8, 110u8)
    trk_push_note_off(smf0, p0, 240u32, 0u8, 60u8, 0u8)
    trk_push_eot(smf0, p0, 0u32)
    end_mtrk(smf0, p0, t12)
    let rc12: i32 = parse_smf(smf0, p0[0], ev_tick, ev_track, ev_seq, ev_kind, ev_ch, ev_d1, ev_d2, hdr)
    let sr12: i32 = synth_render_pcm(ev_tick, ev_kind, ev_ch, ev_d1, ev_d2, hdr[3] as usize, hdr[2], 2400usize, pcm_s, st9)
    let mut sum_l: u64 = 0u64; let mut sum_r: u64 = 0u64
    for k in 0usize..12000usize {
      let al: i32 = pcm_s[k * 2usize] as i32
      let ar: i32 = pcm_s[k * 2usize + 1usize] as i32
      sum_l = sum_l + ((if al < 0i32 { 0i32 - al } else { al }) as u64)
      sum_r = sum_r + ((if ar < 0i32 { 0i32 - ar } else { ar }) as u64)
    }
    if rc12 == MIDI_OK && sr12 == MIDI_OK && sum_l > sum_r * 10u64 && sum_l > 100000u64 { passed = passed + 1u64 } else { failed = failed + 1u64 }

    // Test 13 & 14: 64-voice polyphony + voice stealing (72 simultaneous max-vel notes) + zero NaN/clip wrap
    let mut smf_poly = alloc<u8>(2048usize) in tr
    p0[0] = 0usize
    trk_push_byte(smf_poly, p0, 77u8); trk_push_byte(smf_poly, p0, 84u8); trk_push_byte(smf_poly, p0, 104u8); trk_push_byte(smf_poly, p0, 100u8)
    wr_u32_be(smf_poly, p0[0], 6u32); p0[0] = p0[0] + 4usize
    wr_u16_be(smf_poly, p0[0], 0u16); p0[0] = p0[0] + 2usize
    wr_u16_be(smf_poly, p0[0], 1u16); p0[0] = p0[0] + 2usize
    wr_u16_be(smf_poly, p0[0], 480u16); p0[0] = p0[0] + 2usize
    let t13: usize = begin_mtrk(smf_poly, p0)
    for k in 0usize..72usize {
      let note: u8 = (30usize + (k % 60usize)) as u8
      trk_push_note_on(smf_poly, p0, 2u32, (k & 3usize) as u8, note, 127u8)
    }
    trk_push_eot(smf_poly, p0, 240u32)
    end_mtrk(smf_poly, p0, t13)
    let rc13: i32 = parse_smf(smf_poly, p0[0], ev_tick, ev_track, ev_seq, ev_kind, ev_ch, ev_d1, ev_d2, hdr)
    let sr13: i32 = synth_render_pcm(ev_tick, ev_kind, ev_ch, ev_d1, ev_d2, hdr[3] as usize, hdr[2], 2400usize, pcm_s, st9)
    // Test 13: peak_voices == 64 and steals == 8
    if rc13 == MIDI_OK && sr13 == MIDI_OK && st9[3] == 64u64 && st9[4] == 8u64 { passed = passed + 1u64 } else { failed = failed + 1u64 }
    // Test 14: soft-clip limiter keeps peak <= 32767 and > 10000 (no NaN/wrap)
    if st9[1] <= 32767u64 && st9[1] > 10000u64 { passed = passed + 1u64 } else { failed = failed + 1u64 }

    // Test 15: Meta events (0x51, 0x58, 0x59, 0x03, 0x2F) + SysEx framing (0xF0, 0xF7)
    p0[0] = 0usize
    trk_push_byte(smf0, p0, 77u8); trk_push_byte(smf0, p0, 84u8); trk_push_byte(smf0, p0, 104u8); trk_push_byte(smf0, p0, 100u8)
    wr_u32_be(smf0, p0[0], 6u32); p0[0] = p0[0] + 4usize
    wr_u16_be(smf0, p0[0], 0u16); p0[0] = p0[0] + 2usize
    wr_u16_be(smf0, p0[0], 1u16); p0[0] = p0[0] + 2usize
    wr_u16_be(smf0, p0[0], 480u16); p0[0] = p0[0] + 2usize
    let t15: usize = begin_mtrk(smf0, p0)
    trk_push_meta_name(smf0, p0, "SysExTrack")
    trk_push_tempo(smf0, p0, 0u32, 500000u32)
    trk_push_timesig(smf0, p0, 0u32, 3u8, 2u8)
    trk_push_keysig(smf0, p0, 0u32, 2u8, 0u8)
    // SysEx 0xF0 len=4 payload
    trk_push_vlq(smf0, p0, 0u32); trk_push_byte(smf0, p0, 240u8); trk_push_vlq(smf0, p0, 4u32)
    trk_push_byte(smf0, p0, 126u8); trk_push_byte(smf0, p0, 127u8); trk_push_byte(smf0, p0, 9u8); trk_push_byte(smf0, p0, 247u8)
    trk_push_eot(smf0, p0, 0u32)
    end_mtrk(smf0, p0, t15)
    let rc15: i32 = parse_smf(smf0, p0[0], ev_tick, ev_track, ev_seq, ev_kind, ev_ch, ev_d1, ev_d2, hdr)
    if rc15 == MIDI_OK && hdr[3] == 6u64 && ev_kind[4] == EV_SYSEX { passed = passed + 1u64 } else { failed = failed + 1u64 }

    // Test 16: Fail-closed bad MThd magic
    let mut bad = alloc<u8>(64usize) in tr
    for i in 0usize..32usize { bad[i] = smf0[i] }
    bad[0] = 88u8
    if parse_smf(bad, 32usize, ev_tick, ev_track, ev_seq, ev_kind, ev_ch, ev_d1, ev_d2, hdr) == ERR_BAD_MAGIC { passed = passed + 1u64 } else { failed = failed + 1u64 }

    // Test 17: Fail-closed bad MThd header length (!= 6)
    for i in 0usize..32usize { bad[i] = smf0[i] }
    bad[7] = 8u8
    if parse_smf(bad, 32usize, ev_tick, ev_track, ev_seq, ev_kind, ev_ch, ev_d1, ev_d2, hdr) == ERR_BAD_HDR_LEN { passed = passed + 1u64 } else { failed = failed + 1u64 }

    // Test 18: Fail-closed zero PPQ & SMPTE division
    for i in 0usize..32usize { bad[i] = smf0[i] }
    bad[12] = 0u8; bad[13] = 0u8
    let r_z: i32 = parse_smf(bad, 32usize, ev_tick, ev_track, ev_seq, ev_kind, ev_ch, ev_d1, ev_d2, hdr)
    bad[12] = 228u8; bad[13] = 40u8 // SMPTE (-28, 40)
    let r_s: i32 = parse_smf(bad, 32usize, ev_tick, ev_track, ev_seq, ev_kind, ev_ch, ev_d1, ev_d2, hdr)
    if r_z == ERR_ZERO_PPQ && r_s == ERR_UNSUPPORTED_SMPTE { passed = passed + 1u64 } else { failed = failed + 1u64 }

    // Test 19: Fail-closed truncated MTrk chunk
    if parse_smf(smf0, p0[0] - 4usize, ev_tick, ev_track, ev_seq, ev_kind, ev_ch, ev_d1, ev_d2, hdr) == ERR_TRUNC { passed = passed + 1u64 } else { failed = failed + 1u64 }

    // Test 20: Fail-closed missing 0x2F End of Track
    p0[0] = 0usize
    trk_push_byte(bad, p0, 77u8); trk_push_byte(bad, p0, 84u8); trk_push_byte(bad, p0, 104u8); trk_push_byte(bad, p0, 100u8)
    wr_u32_be(bad, p0[0], 6u32); p0[0] = p0[0] + 4usize
    wr_u16_be(bad, p0[0], 0u16); p0[0] = p0[0] + 2usize
    wr_u16_be(bad, p0[0], 1u16); p0[0] = p0[0] + 2usize
    wr_u16_be(bad, p0[0], 480u16); p0[0] = p0[0] + 2usize
    let t20: usize = begin_mtrk(bad, p0)
    trk_push_note_on(bad, p0, 0u32, 0u8, 60u8, 100u8)
    end_mtrk(bad, p0, t20)
    if parse_smf(bad, p0[0], ev_tick, ev_track, ev_seq, ev_kind, ev_ch, ev_d1, ev_d2, hdr) == ERR_MISSING_EOT { passed = passed + 1u64 } else { failed = failed + 1u64 }

    // Test 21: Fail-closed corrupt running status (data byte before any status)
    p0[0] = 0usize
    trk_push_byte(bad, p0, 77u8); trk_push_byte(bad, p0, 84u8); trk_push_byte(bad, p0, 104u8); trk_push_byte(bad, p0, 100u8)
    wr_u32_be(bad, p0[0], 6u32); p0[0] = p0[0] + 4usize
    wr_u16_be(bad, p0[0], 0u16); p0[0] = p0[0] + 2usize
    wr_u16_be(bad, p0[0], 1u16); p0[0] = p0[0] + 2usize
    wr_u16_be(bad, p0[0], 480u16); p0[0] = p0[0] + 2usize
    let t21: usize = begin_mtrk(bad, p0)
    trk_push_vlq(bad, p0, 0u32); trk_push_byte(bad, p0, 60u8); trk_push_byte(bad, p0, 100u8) // no status!
    trk_push_eot(bad, p0, 0u32)
    end_mtrk(bad, p0, t21)
    if parse_smf(bad, p0[0], ev_tick, ev_track, ev_seq, ev_kind, ev_ch, ev_d1, ev_d2, hdr) == ERR_BAD_RUNNING_STATUS { passed = passed + 1u64 } else { failed = failed + 1u64 }

    // Test 22: 1c vs 15c bit-exact parallel batch parity (4 songs)
    let mut tmid = alloc<u8>(4usize * BENCH_MID_SLOT) in tr
    let mut tlens = alloc<usize>(4usize) in tr
    let mut tmp22 = alloc<u8>(32768usize) in tr
    for i in 0usize..4usize {
      let ml: i64 = build_quantum_demo_smf(tmp22, 1usize, i as u32)
      let mlen: usize = if ml > 0i64 && (ml as usize) <= BENCH_MID_SLOT { ml as usize } else { 0usize }
      tlens[i] = mlen
      for k in 0usize..mlen { tmid[i * BENCH_MID_SLOT + k] = tmp22[k] }
    }
    let mut s1 = alloc<u64>(4usize) in tr
    let mut p1 = alloc<u64>(4usize) in tr
    let mut rm1 = alloc<u64>(4usize) in tr
    let mut d1 = alloc<u64>(4usize) in tr
    let mut s15 = alloc<u64>(4usize) in tr
    let mut p15 = alloc<u64>(4usize) in tr
    let mut rm15 = alloc<u64>(4usize) in tr
    let mut d15 = alloc<u64>(4usize) in tr
    bench_songs_serial(4usize, 1usize, 4000usize, tmid, tlens, s1, p1, rm1, d1)
    bench_songs_parallel(4usize, 1usize, 4000usize, tmid, tlens, s15, p15, rm15, d15)
    let mut par_ok: bool = true
    for i in 0usize..4usize {
      if s1[i] != s15[i] || p1[i] != p15[i] || rm1[i] != rm15[i] || d1[i] != d15[i] { par_ok = false }
    }
    if par_ok && s1[0] > 0u64 { passed = passed + 1u64 } else { failed = failed + 1u64 }
  }

  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
  stdout_str("PHASE_MIDI SELFTEST"); stdout_esc(color, "[0m")
  stdout_str(" passed="); stdout_u64(passed)
  stdout_str(" failed="); stdout_u64(failed)
  stdout_str(" total="); stdout_u64(passed + failed)
  stdout_str("\n")
  if failed > 0u64 { 1i32 } else { 0i32 }
}

// ============================================================================
// 8. CLI Entry Point
// ============================================================================

fn print_usage_err(msg: str) -> i32 {
  stderr_str("phase_midi usage error: ")
  stderr_str(msg)
  stderr_str("\nUsage: phase_midi <selftest|demo|inspect|render|render-png|bench> [args] [--no-color] [--jobs N] [--songs N] [--bars N]\n")
  2i32
}

fn main() -> i32 {
  let argc: usize = cli_arg_count() as usize
  let mut color: bool = !has_no_color_env()

  if argc < 2usize {
    return print_usage_err("missing command")
  }

  region mr {
    let mut abuf = alloc<u8>(512usize) in mr
    let mut in_path = alloc<u8>(512usize) in mr
    let mut out_path = alloc<u8>(512usize) in mr
    let mut in_len: usize = 0usize
    let mut out_len: usize = 0usize

    let mut is_selftest: bool = false
    let mut is_demo: bool = false
    let mut is_inspect: bool = false
    let mut is_render: bool = false
    let mut is_png: bool = false
    let mut is_bench: bool = false

    let mut jobs: usize = 1usize
    let mut n_songs: usize = 64usize
    let mut n_bars: usize = 2usize

    let cmd_len: usize = cli_arg_bytes(1usize, abuf) as usize
    let mut ai: usize = 2usize
    if arg_eq(abuf, cmd_len, "selftest") { is_selftest = true }
    else if arg_eq(abuf, cmd_len, "demo") { is_demo = true; n_bars = 4usize }
    else if arg_eq(abuf, cmd_len, "inspect") { is_inspect = true }
    else if arg_eq(abuf, cmd_len, "render") { is_render = true }
    else if arg_eq(abuf, cmd_len, "render-png") { is_png = true }
    else if arg_eq(abuf, cmd_len, "--render-png") {
      is_png = true
      if argc < 3usize { return print_usage_err("--render-png requires <out.png>") }
      out_len = cli_arg_bytes(2usize, out_path) as usize
      if out_len == 0usize || out_len >= 511usize { return print_usage_err("invalid PNG path") }
      out_path[out_len] = 0u8
      ai = 3usize
    } else if arg_eq(abuf, cmd_len, "bench") { is_bench = true }
    else { return print_usage_err("unknown command") }

    while ai < argc {
      let alen: usize = cli_arg_bytes(ai, abuf) as usize
      if arg_eq(abuf, alen, "--no-color") {
        color = false
        ai = ai + 1usize
      } else if arg_eq(abuf, alen, "--jobs") {
        if ai + 1usize >= argc { return print_usage_err("--jobs requires a value") }
        let vlen: usize = cli_arg_bytes(ai + 1usize, abuf) as usize
        let v: i64 = parse_u64_ascii(abuf, 0usize, vlen)
        if v < 1i64 || v > 64i64 { return print_usage_err("--jobs must be in 1..64") }
        jobs = v as usize
        ai = ai + 2usize
      } else if arg_eq(abuf, alen, "--songs") {
        if ai + 1usize >= argc { return print_usage_err("--songs requires a value") }
        let vlen: usize = cli_arg_bytes(ai + 1usize, abuf) as usize
        let v: i64 = parse_u64_ascii(abuf, 0usize, vlen)
        if v < 1i64 || v > 512i64 { return print_usage_err("--songs must be in 1..512") }
        n_songs = v as usize
        ai = ai + 2usize
      } else if arg_eq(abuf, alen, "--bars") {
        if ai + 1usize >= argc { return print_usage_err("--bars requires a value") }
        let vlen: usize = cli_arg_bytes(ai + 1usize, abuf) as usize
        let v: i64 = parse_u64_ascii(abuf, 0usize, vlen)
        if v < 1i64 || v > 8i64 { return print_usage_err("--bars must be in 1..8") }
        n_bars = v as usize
        ai = ai + 2usize
      } else if alen > 0usize && abuf[0usize] == 45u8 {
        return print_usage_err("unknown flag")
      } else {
        if is_png {
          if out_len != 0usize { return print_usage_err("unexpected extra positional argument") }
          out_len = cli_arg_bytes(ai, out_path) as usize
          if out_len == 0usize || out_len >= 511usize { return print_usage_err("invalid output path") }
          out_path[out_len] = 0u8
        } else if in_len == 0usize {
          in_len = cli_arg_bytes(ai, in_path) as usize
          if in_len == 0usize || in_len >= 511usize { return print_usage_err("invalid path") }
          in_path[in_len] = 0u8
        } else if out_len == 0usize && (is_demo || is_render) {
          out_len = cli_arg_bytes(ai, out_path) as usize
          if out_len == 0usize || out_len >= 511usize { return print_usage_err("invalid output path") }
          out_path[out_len] = 0u8
        } else {
          return print_usage_err("unexpected extra positional argument")
        }
        ai = ai + 1usize
      }
    }

    if is_selftest { return run_selftest(color) }
    if is_bench { return run_bench(n_songs, n_bars, jobs, color) }
    if is_png {
      if out_len == 0usize { return print_usage_err("render-png requires <out.png>") }
      return render_quantum_png(out_path, color)
    }

    if is_demo {
      if in_len == 0usize { return print_usage_err("demo requires <out.mid> [out.wav]") }
      region dr {
        let mut mid = alloc<u8>(32768usize) in dr
        let mlen: i64 = build_quantum_demo_smf(mid, n_bars, 0u32)
        if mlen <= 0i64 || write_file_all(in_path, mid, mlen as usize) < 0i64 {
          stderr_str("phase_midi demo: failed writing .mid file\n"); return 1i32
        }
        let mdig: u64 = fnv1a_bytes(mid, 0usize, mlen as usize)
        let mut wav_bytes: u64 = 0u64
        let mut wav_dig: u64 = 0u64
        let mut peak_v: u64 = 0u64
        let mut rms_v: u64 = 0u64
        if out_len > 0usize {
          let mut ev_tick = alloc<u64>(4096usize) in dr
          let mut ev_track = alloc<u16>(4096usize) in dr
          let mut ev_seq = alloc<u32>(4096usize) in dr
          let mut ev_kind = alloc<u8>(4096usize) in dr
          let mut ev_ch = alloc<u8>(4096usize) in dr
          let mut ev_d1 = alloc<u32>(4096usize) in dr
          let mut ev_d2 = alloc<u32>(4096usize) in dr
          let mut hdr = alloc<u64>(8usize) in dr
          let prc: i32 = parse_smf(mid, mlen as usize, ev_tick, ev_track, ev_seq, ev_kind, ev_ch, ev_d1, ev_d2, hdr)
          if prc != MIDI_OK { stderr_str("phase_midi demo: parse error\n"); return 3i32 }
          let cap_s: usize = n_bars * 120000usize + 48000usize
          let mut pcm = alloc<i16>(cap_s * 2usize) in dr
          let mut st = alloc<u64>(6usize) in dr
          let src: i32 = synth_render_pcm(ev_tick, ev_kind, ev_ch, ev_d1, ev_d2, hdr[3] as usize, hdr[2], 36000usize, pcm, st)
          if src != MIDI_OK { stderr_str("phase_midi demo: synth error\n"); return 3i32 }
          let tot_s: usize = st[0] as usize
          let mut wbuf = alloc<u8>(44usize + tot_s * 4usize) in dr
          let wlen: i64 = write_wav_stereo16(pcm, tot_s, wbuf)
          if wlen < 0i64 || write_file_all(out_path, wbuf, wlen as usize) < 0i64 {
            stderr_str("phase_midi demo: failed writing .wav file\n"); return 1i32
          }
          wav_bytes = wlen as u64
          wav_dig = st[5]
          peak_v = st[1]
          rms_v = st[2]
        }
        stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
        stdout_str("PHASE_MIDI DEMO"); stdout_esc(color, "[0m")
        stdout_str(" bars="); stdout_u64(n_bars as u64)
        stdout_str(" mid_bytes="); stdout_u64(mlen as u64)
        stdout_str(" mid_digest="); stdout_hex_u64(mdig)
        if out_len > 0usize {
          stdout_str(" wav_bytes="); stdout_u64(wav_bytes)
          stdout_str(" peak="); stdout_u64(peak_v)
          stdout_str(" rms_x10000="); stdout_u64(rms_v)
          stdout_str(" wav_digest="); stdout_hex_u64(wav_dig)
        }
        stdout_str("\n")
      }
      return 0i32
    }

    if is_inspect || is_render {
      if in_len == 0usize { return print_usage_err("missing input .mid file") }
      if is_render && out_len == 0usize { return print_usage_err("render requires <in.mid> <out.wav>") }
      let fsz: i64 = get_file_size(in_path)
      if fsz < 0i64 { stderr_str("phase_midi: cannot open input MIDI\n"); return 1i32 }
      let flen: usize = fsz as usize
      if flen > MAX_FILE_BYTES { stderr_str("phase_midi: input exceeds 32 MiB cap\n"); return 1i32 }
      region ir {
        let mut fbuf = alloc<u8>(if flen > 0usize { flen } else { 1usize }) in ir
        if flen > 0usize && read_file_exact(in_path, fbuf, flen) < 0i64 {
          stderr_str("phase_midi: failed reading input MIDI\n"); return 1i32
        }
        let mut ev_tick = alloc<u64>(MAX_EVENTS) in ir
        let mut ev_track = alloc<u16>(MAX_EVENTS) in ir
        let mut ev_seq = alloc<u32>(MAX_EVENTS) in ir
        let mut ev_kind = alloc<u8>(MAX_EVENTS) in ir
        let mut ev_ch = alloc<u8>(MAX_EVENTS) in ir
        let mut ev_d1 = alloc<u32>(MAX_EVENTS) in ir
        let mut ev_d2 = alloc<u32>(MAX_EVENTS) in ir
        let mut hdr = alloc<u64>(8usize) in ir
        let prc: i32 = parse_smf(fbuf, flen, ev_tick, ev_track, ev_seq, ev_kind, ev_ch, ev_d1, ev_d2, hdr)
        if prc != MIDI_OK {
          stderr_str("phase_midi: "); stderr_str(err_name(prc)); stderr_str("\n"); return 3i32
        }
        let ev_cnt: usize = hdr[3] as usize
        let mut ev_s = alloc<u64>(if ev_cnt > 0usize { ev_cnt } else { 1usize }) in ir
        let dur_s: u64 = compute_event_samples(ev_tick, ev_kind, ev_d1, ev_cnt, hdr[2], ev_s)

        if is_inspect {
          stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
          stdout_str("PHASE_MIDI INSPECT"); stdout_esc(color, "[0m")
          stdout_str(" format="); stdout_u64(hdr[0])
          stdout_str(" tracks="); stdout_u64(hdr[1])
          stdout_str(" ppq="); stdout_u64(hdr[2])
          stdout_str(" events="); stdout_u64(hdr[3])
          stdout_str(" notes_on="); stdout_u64(hdr[6])
          stdout_str(" tempos="); stdout_u64(hdr[5])
          stdout_str(" max_tick="); stdout_u64(hdr[4])
          stdout_str(" dur_samples="); stdout_u64(dur_s)
          stdout_str(" event_digest="); stdout_hex_u64(hdr[7])
          stdout_str("\n")
          return 0i32
        }

        // Render to 48 kHz stereo 16-bit WAV
        let tail_s: usize = 36000usize
        let tot_s: usize = (dur_s as usize) + tail_s
        if tot_s > MAX_RENDER_SAMPLES {
          stderr_str("phase_midi render: duration exceeds 5 minute cap\n"); return 3i32
        }
        let mut pcm = alloc<i16>((if tot_s > 0usize { tot_s } else { 4800usize }) * 2usize) in ir
        let mut st = alloc<u64>(6usize) in ir
        let t0: u64 = now_ns()
        let src: i32 = synth_render_pcm(ev_tick, ev_kind, ev_ch, ev_d1, ev_d2, ev_cnt, hdr[2], tail_s, pcm, st)
        let t1: u64 = now_ns()
        if src != MIDI_OK {
          stderr_str("phase_midi render: "); stderr_str(err_name(src)); stderr_str("\n"); return 3i32
        }
        let out_s: usize = st[0] as usize
        let mut wbuf = alloc<u8>(44usize + out_s * 4usize) in ir
        let wlen: i64 = write_wav_stereo16(pcm, out_s, wbuf)
        if wlen < 0i64 || write_file_all(out_path, wbuf, wlen as usize) < 0i64 {
          stderr_str("phase_midi render: cannot write output WAV\n"); return 1i32
        }
        stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
        stdout_str("PHASE_MIDI RENDER"); stdout_esc(color, "[0m")
        stdout_str(" stereo_samples="); stdout_u64(out_s as u64)
        stdout_str(" wav_bytes="); stdout_u64(wlen as u64)
        stdout_str(" peak="); stdout_u64(st[1])
        stdout_str(" rms_x10000="); stdout_u64(st[2])
        stdout_str(" peak_voices="); stdout_u64(st[3])
        stdout_str(" steals="); stdout_u64(st[4])
        stdout_str(" ms="); stdout_fixed2(((t1 - t0) + 5000u64) / 10000u64)
        stdout_str(" wav_digest="); stdout_hex_u64(st[5])
        stdout_str("\n")
        return 0i32
      }
    }

    0i32
  }
}
