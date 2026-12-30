fn safe_file_size_bytes(path: str) -> i64 {
  let h: i64 = mmap_open(path)
  if h < 0i64 { return -1i64 }
  let sz: i64 = mmap_size(h)
  let _c: i64 = mmap_close(h)
  return sz
}

// phase_diff: Pure-Phase Myers O((N+M)D) Line Diff, 3-Way Merger,
// Phase Quantum Side-by-Side ANSI Renderer, and Pure-Phase Visual PNG Renderer.
//
// Zero external dependencies. Zero unsafe. Zero extern "C". Pure ASCII source.
//
// Features:
//   - Real Myers O((N+M)D) linear-space divide-and-conquer line diff (Myers 1986 Sec 4b)
//     with O(N+M) common prefix/suffix trim, FNV-1a open-addressing line interning,
//     and exact non-overlapping line pre-compaction (100% optimal LCS / SES).
//   - Standard unified diff output (-u, -U <context>), patch-compatible including
//     "\ No newline at end of file" handling.
//   - Classic 3-way line merger (--merge <base> <ours> <theirs> [-o <out>]) with
//     identical-edit false-conflict elimination and standard <<<<<<< / ======= / >>>>>>> markers.
//   - Phase Quantum 24-bit TrueColor side-by-side ANSI terminal renderer (--side-by-side / -y)
//     with intraline change highlights, --width <N>, and --no-color (zero ESC bytes).
//   - Pure-Phase side-by-side visual diff PNG renderer (--png <out.png> <old> <new>) with
//     built-in 95-glyph full-ASCII 5x7 bitmap font, obsidian/royal-blue/violet/cyan/amber
//     Phase Quantum design, intraline diff boxes, and pure-Phase DEFLATE/PNG encoder.

// ============================================================================
// 1. Output Buffering, Formatting & File I/O Helpers (Zero extern "C")
// ============================================================================

// pos holds the number of buffered bytes and a sticky output error.
// A partial patch must never be reported as a successful comparison.
fn out_write(pos: &mut [usize], bytes: &[u8])
  requires pos.len() >= 2usize
{
  if pos[1usize] != 0usize { return }
  if write_stdout_bytes(bytes) != bytes.len() as i64 {
    pos[1usize] = 2usize
    stderr_str("phase_diff: could not write all output\n")
  }
}

fn out_flush(buf: &mut [u8], pos: &mut [usize])
  requires pos.len() >= 2usize
{
  let n: usize = pos[0usize]
  if n > 0usize {
    out_write(pos, &buf[0usize..n])
    pos[0usize] = 0usize
  }
}

fn out_byte(buf: &mut [u8], pos: &mut [usize], b: u8)
  requires pos.len() >= 2usize
{
  let p: usize = pos[0usize]
  if p >= buf.len() {
    out_flush(buf, pos)
  }
  let p2: usize = pos[0usize]
  if p2 < buf.len() {
    buf[p2] = b
    pos[0usize] = p2 + 1usize
  }
}

fn out_str(buf: &mut [u8], pos: &mut [usize], s: str)
  requires pos.len() >= 2usize
{
  let n: usize = s.len()
  for i in 0usize..n {
    out_byte(buf, pos, str_byte(s, i))
  }
}

fn out_slice(buf: &mut [u8], pos: &mut [usize], src: &[u8], off: usize, len: usize)
  requires pos.len() >= 2usize
{
  if len == 0usize { return }
  let cap: usize = buf.len()
  if len >= cap {
    out_flush(buf, pos)
    out_write(pos, &src[off..(off + len)])
    return
  }
  if pos[0usize] + len > cap {
    out_flush(buf, pos)
  }
  let p: usize = pos[0usize]
  if p + len <= cap && off + len <= src.len() {
    let mut i: usize = 0usize
    while i + 4usize <= len {
      store_le32(buf, p + i, load_le32(src, off + i))
      i = i + 4usize
    }
    while i < len {
      buf[p + i] = src[off + i]
      i = i + 1usize
    }
  }
  pos[0usize] = p + len
}

fn out_u64(buf: &mut [u8], pos: &mut [usize], val: u64)
  requires pos.len() >= 2usize
{
  if val == 0u64 {
    out_byte(buf, pos, 48u8)
    return
  }
  region r {
    let mut digs = alloc<u8>(24usize) in r
    let mut n: usize = 0usize
    let mut v: u64 = val
    while v > 0u64 {
      digs[n] = (48u64 + (v % 10u64)) as u8
      v = v / 10u64
      n = n + 1usize
    }
    let mut i: usize = n
    while i > 0usize {
      i = i - 1usize
      out_byte(buf, pos, digs[i])
    }
  }
}

fn out_u64_pad(buf: &mut [u8], pos: &mut [usize], val: u64, width: usize)
  requires pos.len() >= 2usize
{
  region r {
    let mut digs = alloc<u8>(24usize) in r
    let mut n: usize = 0usize
    let mut v: u64 = val
    if v == 0u64 {
      digs[0usize] = 48u8
      n = 1usize
    } else {
      while v > 0u64 {
        digs[n] = (48u64 + (v % 10u64)) as u8
        v = v / 10u64
        n = n + 1usize
      }
    }
    let mut pad: usize = if width > n { width - n } else { 0usize }
    while pad > 0usize {
      out_byte(buf, pos, 32u8)
      pad = pad - 1usize
    }
    let mut i: usize = n
    while i > 0usize {
      i = i - 1usize
      out_byte(buf, pos, digs[i])
    }
  }
}

fn out_utf8_3(buf: &mut [u8], pos: &mut [usize], b0: u8, b1: u8, b2: u8)
  requires pos.len() >= 2usize
{
  out_byte(buf, pos, b0)
  out_byte(buf, pos, b1)
  out_byte(buf, pos, b2)
}

fn out_ansi_fg(buf: &mut [u8], pos: &mut [usize], r: u64, g: u64, b: u64)
  requires pos.len() >= 2usize
{
  out_byte(buf, pos, 27u8)
  out_str(buf, pos, "[38;2;")
  out_u64(buf, pos, r)
  out_byte(buf, pos, 59u8)
  out_u64(buf, pos, g)
  out_byte(buf, pos, 59u8)
  out_u64(buf, pos, b)
  out_byte(buf, pos, 109u8)
}

fn out_ansi_bg(buf: &mut [u8], pos: &mut [usize], r: u64, g: u64, b: u64)
  requires pos.len() >= 2usize
{
  out_byte(buf, pos, 27u8)
  out_str(buf, pos, "[48;2;")
  out_u64(buf, pos, r)
  out_byte(buf, pos, 59u8)
  out_u64(buf, pos, g)
  out_byte(buf, pos, 59u8)
  out_u64(buf, pos, b)
  out_byte(buf, pos, 109u8)
}

fn out_ansi_bold(buf: &mut [u8], pos: &mut [usize])
  requires pos.len() >= 2usize
{
  out_byte(buf, pos, 27u8)
  out_str(buf, pos, "[1m")
}

fn out_ansi_reset(buf: &mut [u8], pos: &mut [usize])
  requires pos.len() >= 2usize
{
  out_byte(buf, pos, 27u8)
  out_str(buf, pos, "[0m")
}

fn stderr_str(s: str) {
  region r {
    let n: usize = s.len()
    let cap: usize = if n == 0usize { 1usize } else { n }
    let mut b = alloc<u8>(cap) in r
    for i in 0usize..n { b[i] = str_byte(s, i) }
    if n > 0usize {
      let _w: i64 = write_stderr_bytes(&b[0usize..n])
    }
  }
}

fn arg_eq(buf: &[u8], len: usize, s: str) -> bool {
  if len != s.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(s, i) { return false }
  }
  true
}

// All line numbers fit in two 32-bit file offsets. Reject overflow
// before multiplying so a large -U cannot wrap the hunk boundaries.
fn parse_count(buf: &[u8], len: usize, limit: usize) -> i64 {
  if len == 0usize { return -1i64 }
  let mut acc: usize = 0usize
  for i in 0usize..len {
    let b: u8 = buf[i]
    if b < 48u8 || b > 57u8 { return -1i64 }
    acc = acc * 10usize + ((b - 48u8) as usize)
    if acc > limit { return -1i64 }
  }
  acc as i64
}

fn patch_label(path: &[u8], len: usize) -> i32 {
  let mut space = 0i32
  for i in 0usize..len {
    if path[i] < 32u8 || path[i] == 127u8 { return -1i32 }
    if path[i] == 32u8 { space = 1i32 }
  }
  space
}

fn find_basename_start(path: &[u8], len: usize) -> usize {
  let mut start: usize = 0usize
  for i in 0usize..len {
    if path[i] == 47u8 {
      start = i + 1usize
    }
  }
  if start >= len { return 0usize }
  start
}

// ============================================================================
// 2. Fast Line Indexing & Raw-Span Comparison (Preserving Final-Newline Exactness)
// ============================================================================

// SWAR 4-byte-at-a-time newline counter using load_le32 + popcnt32.
fn count_file_lines(buf: &[u8], len: usize) -> usize
  requires len <= buf.len()
{
  if len == 0usize { return 0usize }
  let mut n: usize = 0usize
  let mut i: usize = 0usize
  while i + 4usize <= len {
    let w: u32 = load_le32(buf, i)
    let x: u32 = w ^ 168430090u32 // 0x0a0a0a0a
    let m: u32 = wrapping_sub(x, 16843009u32) & (x ^ 4294967295u32) & 2155905152u32
    if m != 0u32 {
      n = n + (popcnt32(m) as usize)
    }
    i = i + 4usize
  }
  while i < len {
    if buf[i] == 10u8 {
      n = n + 1usize
    }
    i = i + 1usize
  }
  if buf[len - 1usize] != 10u8 {
    n = n + 1usize
  }
  n
}

// Records line start offsets offs[0..n] with sentinel offs[n] = len.
// Length of line i is simply offs[i + 1] - offs[i] (saves 50% index memory & stores).
// Returns 0 if len > 0 and offs ran out of space (caller falls back to exact count).
fn index_file_lines(buf: &[u8], len: usize, offs: &mut [u32]) -> usize
  requires len <= buf.len()
  requires offs.len() >= 1usize
{
  if len == 0usize {
    offs[0usize] = 0u32
    return 0usize
  }
  offs[0usize] = 0u32
  let mut idx: usize = 1usize
  let mut i: usize = 0usize
  let max_off: usize = offs.len() - 1usize
  while i + 4usize <= len {
    let w: u32 = load_le32(buf, i)
    let x: u32 = w ^ 168430090u32 // 0x0a0a0a0a
    let mut m: u32 = wrapping_sub(x, 16843009u32) & (x ^ 4294967295u32) & 2155905152u32
    if m != 0u32 {
      while m != 0u32 {
        let bpos: usize = (ctz32(m) >> 3u32) as usize
        let nl_end: usize = i + bpos + 1usize
        if nl_end < len {
          if idx >= max_off { return 0usize }
          offs[idx] = nl_end as u32
          idx = idx + 1usize
        }
        m = m & wrapping_sub(m, 1u32)
      }
    }
    i = i + 4usize
  }
  while i < len {
    if buf[i] == 10u8 {
      let nl_end: usize = i + 1usize
      if nl_end < len {
        if idx >= max_off { return 0usize }
        offs[idx] = nl_end as u32
        idx = idx + 1usize
      }
    }
    i = i + 1usize
  }
  offs[idx] = len as u32
  idx
}

#inline
fn raw_line_has_nl(buf: &[u8], off: usize, rlen: usize) -> bool {
  rlen > 0usize && buf[off + rlen - 1usize] == 10u8
}

#inline
fn raw_line_text_len(buf: &[u8], off: usize, rlen: usize) -> usize {
  if rlen > 0usize && buf[off + rlen - 1usize] == 10u8 {
    return rlen - 1usize
  }
  rlen
}

#inline
fn raw_line_disp_len(buf: &[u8], off: usize, rlen: usize) -> usize {
  let mut l: usize = raw_line_text_len(buf, off, rlen)
  if l > 0usize && buf[off + l - 1usize] == 13u8 {
    l = l - 1usize
  }
  l
}

#inline
fn slice_bytes_eq(a: &[u8], a_off: usize, b: &[u8], b_off: usize, len: usize) -> bool {
  let mut i: usize = 0usize
  while i + 4usize <= len {
    if load_le32(a, a_off + i) != load_le32(b, b_off + i) {
      return false
    }
    i = i + 4usize
  }
  while i < len {
    if a[a_off + i] != b[b_off + i] {
      return false
    }
    i = i + 1usize
  }
  true
}

#inline
fn hash_line_fnv1a(buf: &[u8], off: usize, len: usize) -> u64 {
  let mut h: u64 = 14695981039346656037u64 ^ (len as u64)
  let mut i: usize = 0usize
  while i + 8usize <= len {
    let w0: u64 = load_le32(buf, off + i) as u64
    let w1: u64 = load_le32(buf, off + i + 4usize) as u64
    h = wrapping_mul(h ^ (w0 | (w1 << 32u64)), 11400714819323198485u64)
    i = i + 8usize
  }
  if i + 4usize <= len {
    let w: u64 = load_le32(buf, off + i) as u64
    h = wrapping_mul(h ^ w, 11400714819323198485u64)
    i = i + 4usize
  }
  while i < len {
    h = wrapping_mul(h ^ (buf[off + i] as u64), 1099511628211u64)
    i = i + 1usize
  }
  h ^ (h >> 33u64)
}

fn next_pow2(v_in: usize) -> usize {
  let mut p: usize = 64usize
  while p < v_in {
    p = p << 1usize
  }
  p
}

// ============================================================================
// 2b. Zero-Copy mmap Streaming Indexer, Hasher & Exactness Verifier (-u path)
// ============================================================================

fn mmap_count_lines(h: i64, fsz: usize, chunk: &mut [u8]) -> usize
  requires chunk.len() >= 1usize
{
  if fsz == 0usize { return 0usize }
  let ccap: usize = chunk.len()
  let mut off: usize = 0usize
  let mut n: usize = 0usize
  let mut last_b: u8 = 0u8
  while off < fsz {
    let rem: usize = fsz - off
    let want: usize = if rem < ccap { rem } else { ccap }
    let got_i: i64 = mmap_read_slice(h, off as i64, &mut chunk[0usize..want])
    if got_i != want as i64 { return 0usize }
    let mut i: usize = 0usize
    while i + 4usize <= want {
      let w: u32 = load_le32(chunk, i)
      let x: u32 = w ^ 168430090u32
      let m: u32 = wrapping_sub(x, 16843009u32) & (x ^ 4294967295u32) & 2155905152u32
      if m != 0u32 {
        n = n + (popcnt32(m) as usize)
      }
      i = i + 4usize
    }
    while i < want {
      if chunk[i] == 10u8 { n = n + 1usize }
      i = i + 1usize
    }
    last_b = chunk[want - 1usize]
    off = off + want
  }
  if last_b != 10u8 { n = n + 1usize }
  n
}

// Single-pass streaming line index + 64-bit FxHash per line over a read-only mmap.
// Uses only the caller's small chunk buffer (zero full-file dirty RAM copy).
// Complete in-chunk lines use 8-byte unrolled hash_line_fnv1a; chunk-straddlers use
// the exact same byte-sequence via a small stack fallback so hashes are boundary-invariant.
fn mmap_hash_straddler(h: i64, start: usize, llen: usize, tmp: &mut [u8]) -> u64 {
  if llen <= tmp.len() {
    if mmap_read_slice(h, start as i64, &mut tmp[0usize..llen]) == llen as i64 {
      return hash_line_fnv1a(tmp, 0usize, llen)
    }
  }
  // Fallback for rare lines longer than tmp.len(): match hash_line_fnv1a byte-for-byte
  let mut hv: u64 = 14695981039346656037u64 ^ (llen as u64)
  let mut pos: usize = 0usize
  let cap: usize = tmp.len()
  while pos < llen {
    let rem: usize = llen - pos
    let want: usize = if rem < cap { rem } else { cap }
    let got_i: i64 = mmap_read_slice(h, (start + pos) as i64, &mut tmp[0usize..want])
    if got_i <= 0i64 { break }
    let got: usize = got_i as usize
    let mut k: usize = 0usize
    while k + 8usize <= got && (pos + k + 8usize) <= llen {
      let w0: u64 = load_le32(tmp, k) as u64
      let w1: u64 = load_le32(tmp, k + 4usize) as u64
      hv = wrapping_mul(hv ^ (w0 | (w1 << 32u64)), 11400714819323198485u64)
      k = k + 8usize
    }
    if k + 4usize <= got && (pos + k + 4usize) <= llen {
      let w: u64 = load_le32(tmp, k) as u64
      hv = wrapping_mul(hv ^ w, 11400714819323198485u64)
      k = k + 4usize
    }
    while k < got {
      hv = wrapping_mul(hv ^ (tmp[k] as u64), 1099511628211u64)
      k = k + 1usize
    }
    pos = pos + got
  }
  hv ^ (hv >> 33u64)
}

fn mmap_index_and_hash(
  h: i64, fsz: usize,
  offs: &mut [u32], hashes: &mut [u64],
  chunk: &mut [u8], straddle: &mut [u8]
) -> usize
  requires offs.len() >= 1usize
  requires chunk.len() >= 1usize
  requires straddle.len() >= 1usize
{
  if fsz == 0usize {
    offs[0usize] = 0u32
    return 0usize
  }
  offs[0usize] = 0u32
  let max_off: usize = offs.len() - 1usize
  let max_h: usize = hashes.len()
  let ccap: usize = chunk.len()
  let mut off: usize = 0usize
  let mut idx: usize = 0usize
  let mut line_start: usize = 0usize
  let mut last_b: u8 = 0u8
  while off < fsz {
    let rem: usize = fsz - off
    let want: usize = if rem < ccap { rem } else { ccap }
    let got_i: i64 = mmap_read_slice(h, off as i64, &mut chunk[0usize..want])
    if got_i != want as i64 { return 0usize }
    let mut i: usize = 0usize
    while i + 4usize <= want {
      let w: u32 = load_le32(chunk, i)
      let x: u32 = w ^ 168430090u32
      let mut m: u32 = wrapping_sub(x, 16843009u32) & (x ^ 4294967295u32) & 2155905152u32
      if m != 0u32 {
        while m != 0u32 {
          if idx >= max_h || idx >= max_off { return 0usize }
          let bpos: usize = (ctz32(m) >> 3u32) as usize
          let nl_end: usize = off + i + bpos + 1usize
          let llen: usize = nl_end - line_start
          if line_start >= off {
            let rel: usize = line_start - off
            hashes[idx] = hash_line_fnv1a(chunk, rel, llen)
          } else {
            hashes[idx] = mmap_hash_straddler(h, line_start, llen, straddle)
          }
          idx = idx + 1usize
          if nl_end < fsz {
            if idx >= max_off { return 0usize }
            offs[idx] = nl_end as u32
          }
          line_start = nl_end
          m = m & wrapping_sub(m, 1u32)
        }
      }
      i = i + 4usize
    }
    while i < want {
      if chunk[i] == 10u8 {
        if idx >= max_h || idx >= max_off { return 0usize }
        let nl_end: usize = off + i + 1usize
        let llen: usize = nl_end - line_start
        if line_start >= off {
          let rel: usize = line_start - off
          hashes[idx] = hash_line_fnv1a(chunk, rel, llen)
        } else {
          hashes[idx] = mmap_hash_straddler(h, line_start, llen, straddle)
        }
        idx = idx + 1usize
        if nl_end < fsz {
          if idx >= max_off { return 0usize }
          offs[idx] = nl_end as u32
        }
        line_start = nl_end
      }
      i = i + 1usize
    }
    last_b = chunk[want - 1usize]
    off = off + want
  }
  if last_b != 10u8 {
    if idx >= max_h || idx >= max_off { return 0usize }
    let llen: usize = fsz - line_start
    hashes[idx] = mmap_hash_straddler(h, line_start, llen, straddle)
    idx = idx + 1usize
  }
  offs[idx] = fsz as u32
  idx
}

// Verify every matched (a_keep[i]==1, b_keep[j]==1) pair byte-for-byte via sequential mmap chunks.
// Guarantees zero hash-collision false matches even on adversarial inputs.
fn mmap_verify_keep_exact(
  ha: i64, a_off: &[u32], na: usize, a_keep: &[u8],
  hb: i64, b_off: &[u32], nb: usize, b_keep: &[u8],
  ca: &mut [u8], cb: &mut [u8]
) -> bool
  requires na <= a_keep.len()
  requires nb <= b_keep.len()
  requires na < a_off.len()
  requires nb < b_off.len()
  requires ca.len() >= 1usize
  requires cb.len() >= 1usize
{
  let cap_a: usize = ca.len()
  let cap_b: usize = cb.len()
  let mut sa_base: usize = 0usize
  let mut sa_len: usize = 0usize
  let mut sb_base: usize = 0usize
  let mut sb_len: usize = 0usize
  let fsz_a: usize = a_off[na] as usize
  let fsz_b: usize = b_off[nb] as usize

  let mut i: usize = 0usize
  let mut j: usize = 0usize
  while i < na && j < nb {
    while i < na && a_keep[i] == 0u8 { i = i + 1usize }
    while j < nb && b_keep[j] == 0u8 { j = j + 1usize }
    if i >= na || j >= nb { break }
    let ao: usize = a_off[i] as usize
    let la: usize = (a_off[i + 1usize] as usize) - ao
    let bo: usize = b_off[j] as usize
    let lb: usize = (b_off[j + 1usize] as usize) - bo
    if la != lb { return false }
    let mut k: usize = 0usize
    while k < la {
      let pa: usize = ao + k
      let pb: usize = bo + k
      if pa < sa_base || pa >= sa_base + sa_len {
        let rem_a: usize = fsz_a - pa
        let wa: usize = if rem_a < cap_a { rem_a } else { cap_a }
        if mmap_read_slice(ha, pa as i64, &mut ca[0usize..wa]) != wa as i64 { return false }
        sa_base = pa
        sa_len = wa
      }
      if pb < sb_base || pb >= sb_base + sb_len {
        let rem_b: usize = fsz_b - pb
        let wb: usize = if rem_b < cap_b { rem_b } else { cap_b }
        if mmap_read_slice(hb, pb as i64, &mut cb[0usize..wb]) != wb as i64 { return false }
        sb_base = pb
        sb_len = wb
      }
      let oa: usize = pa - sa_base
      let ob: usize = pb - sb_base
      let ra: usize = sa_len - oa
      let rb: usize = sb_len - ob
      let r_min: usize = if ra < rb { ra } else { rb }
      let step: usize = if la - k < r_min { la - k } else { r_min }
      if step == 0usize { return false }
      if !slice_bytes_eq(ca, oa, cb, ob, step) { return false }
      k = k + step
    }
    i = i + 1usize
    j = j + 1usize
  }
  true
}

copy struct MidSnake {
  x1: usize,
  y1: usize,
  x2: usize,
  y2: usize,
  depth: i32, // edits each side searched, or -1 when vf/vb are too small
  cut: bool,  // true when the search gave up at its limit (x1==x2, y1==y2)
}

fn push_task(
  st_a0: &mut [usize], st_na: &mut [usize], st_b0: &mut [usize], st_nb: &mut [usize],
  sp: usize, a0: usize, na: usize, b0: usize, nb: usize
) -> usize {
  if sp < st_a0.len() && sp < st_na.len() && sp < st_b0.len() && sp < st_nb.len() {
    st_a0[sp] = a0
    st_na[sp] = na
    st_b0[sp] = b0
    st_nb[sp] = nb
    return sp + 1usize
  }
  sp
}

fn mark_pair_match(
  a_keep: &mut [u8], b_keep: &mut [u8],
  ca_orig: &[u32], cb_orig: &[u32],
  ax: usize, by: usize
) -> usize {
  if ax < ca_orig.len() && by < cb_orig.len() {
    let ai_o: usize = ca_orig[ax] as usize
    let bi_o: usize = cb_orig[by] as usize
    if ai_o < a_keep.len() && bi_o < b_keep.len() {
      a_keep[ai_o] = 1u8
      b_keep[bi_o] = 1u8
      return 1usize
    }
  }
  0usize
}

fn line_len_at(offs: &[u32], idx: usize) -> usize {
  if idx + 1usize < offs.len() {
    return (offs[idx + 1usize] as usize) - (offs[idx] as usize)
  }
  0usize
}

fn shift_keep_up(keep: &mut [u8], offs: &[u32], hashes: &[u64], pref: usize, w: usize) {
  let mut si: usize = 0usize
  while si < w {
    let pi: usize = pref + si
    if pi < keep.len() && keep[pi] == 0u8 {
      let mut s: usize = si
      let mut e: usize = si
      while e < w && (pref + e) < keep.len() && keep[pref + e] == 0u8 {
        e = e + 1usize
      }
      let e_next: usize = e
      while s > 0usize && (pref + s - 1usize) < keep.len() && keep[pref + s - 1usize] == 1u8 {
        let i1: usize = pref + s - 1usize
        let i2: usize = pref + e - 1usize
        if i1 >= hashes.len() || i2 >= hashes.len() { break }
        if line_len_at(offs, i1) != line_len_at(offs, i2) || hashes[i1] != hashes[i2] { break }
        s = s - 1usize
        e = e - 1usize
        keep[pref + s] = 0u8
        if (pref + e) < keep.len() { keep[pref + e] = 1u8 }
      }
      si = e_next
    } else {
      si = si + 1usize
    }
  }
}

fn hash_len_eq(offs: &[u32], hashes: &[u64], idx: usize, h: u64, ll: usize) -> bool {
  idx < hashes.len() && idx + 1usize < offs.len() && hashes[idx] == h && ((offs[idx + 1usize] as usize) - (offs[idx] as usize)) == ll
}

fn u32_get(arr: &[u32], idx: usize) -> u32 {
  if idx < arr.len() { arr[idx] } else { 0u32 }
}

// Hash-based Myers O((N+M)D) over precomputed (u64 hash, u32 len) tables.
// Releases ht_ent + u_apos in an inner region before Myers, and starts vf/vb small
// (growing on demand) for minimal peak dirty memory.
fn compute_diff_keep_hashed(
  a_off: &[u32], a_hash: &[u64], na: usize,
  b_off: &[u32], b_hash: &[u64], nb: usize,
  a_keep: &mut [u8], b_keep: &mut [u8],
  work_budget: i64
) -> usize
  requires na <= a_keep.len()
  requires nb <= b_keep.len()
  requires na < a_off.len()
  requires nb < b_off.len()
  requires na <= a_hash.len()
  requires nb <= b_hash.len()
{
  for i in 0usize..na { a_keep[i] = 0u8 }
  for j in 0usize..nb { b_keep[j] = 0u8 }

  let min_n: usize = if na < nb { na } else { nb }
  let mut pref: usize = 0usize
  while pref < min_n {
    if line_len_at(a_off, pref) != line_len_at(b_off, pref) || a_hash[pref] != b_hash[pref] { break }
    a_keep[pref] = 1u8
    b_keep[pref] = 1u8
    pref = pref + 1usize
  }
  let rem_a0: usize = na - pref
  let rem_b0: usize = nb - pref
  let min_rem: usize = if rem_a0 < rem_b0 { rem_a0 } else { rem_b0 }
  let mut suff: usize = 0usize
  while suff < min_rem {
    let ia: usize = na - 1usize - suff
    let ib: usize = nb - 1usize - suff
    if line_len_at(a_off, ia) != line_len_at(b_off, ib) || a_hash[ia] != b_hash[ib] { break }
    a_keep[ia] = 1u8
    b_keep[ib] = 1u8
    suff = suff + 1usize
  }

  let wa: usize = na - pref - suff
  let wb: usize = nb - pref - suff
  if wa == 0usize || wb == 0usize {
    return pref + suff
  }

  region mr {
    let mut aid = alloc<u32>(wa) in mr
    let mut cb = alloc<u32>(wb) in mr
    let mut cb_orig = alloc<u32>(wb) in mr
    let mut ca_orig = alloc<u32>(wa) in mr
    let mut cna: usize = 0usize
    let mut cnb: usize = 0usize
    let mut n_ids: usize = 0usize // ids run from 1 to n_ids

    // Inner region frees ht_ent + u_apos BEFORE Myers vectors are allocated!
    region ir {
      let max_u: usize = wa + 2usize
      let ht_cap: usize = next_pow2(wa * 2usize + 16usize)
      let ht_mask: usize = ht_cap - 1usize

      let mut ht_ent = alloc<u32>(ht_cap) in ir
      for i in 0usize..ht_cap { ht_ent[i] = 0u32 }
      let mut u_apos = alloc<u32>(max_u) in ir
      let mut num_u: usize = 0usize

      for i in 0usize..wa {
        let li: usize = pref + i
        let h: u64 = a_hash[li]
        let ll: usize = line_len_at(a_off, li)
        let mut slot: usize = (h as usize) & ht_mask
        let mut found_id: u32 = 0u32
        while true {
          let cu_u32: u32 = ht_ent[slot & ht_mask]
          if cu_u32 == 0u32 {
            num_u = num_u + 1usize
            let uid: u32 = num_u as u32
            ht_ent[slot & ht_mask] = uid
            if num_u < max_u { u_apos[num_u] = i as u32 }
            found_id = uid
            break
          }
          let ali: usize = pref + (u32_get(u_apos, cu_u32 as usize) as usize)
          if hash_len_eq(a_off, a_hash, ali, h, ll) {
            found_id = cu_u32
            break
          }
          slot = (slot + 1usize) & ht_mask
        }
        aid[i] = found_id
      }

      n_ids = num_u
      let mut a_cur: usize = 0usize
      for j in 0usize..wb {
        let lj: usize = pref + j
        let h: u64 = b_hash[lj]
        let ll: usize = line_len_at(b_off, lj)
        let mut found_id: u32 = 0u32
        if a_cur < wa && hash_len_eq(a_off, a_hash, pref + a_cur, h, ll) {
          found_id = aid[a_cur]
          let fid: usize = found_id as usize
          if fid < max_u { u_apos[fid] = u_apos[fid] | 2147483648u32 }
          a_cur = a_cur + 1usize
        }
        if found_id == 0u32 {
          let mut slot: usize = (h as usize) & ht_mask
          while true {
            let cu_u32: u32 = ht_ent[slot & ht_mask]
            if cu_u32 == 0u32 { break }
            let cu: usize = cu_u32 as usize
            let ap_raw: u32 = u32_get(u_apos, cu)
            let ap: usize = (ap_raw & 2147483647u32) as usize
            if hash_len_eq(a_off, a_hash, pref + ap, h, ll) {
              if cu < max_u { u_apos[cu] = ap_raw | 2147483648u32 }
              found_id = cu_u32
              a_cur = ap + 1usize
              break
            }
            slot = (slot + 1usize) & ht_mask
          }
        }
        if found_id != 0u32 {
          cb[cnb] = found_id
          cb_orig[cnb] = lj as u32
          cnb = cnb + 1usize
        }
      }

      for i in 0usize..wa {
        let uid: u32 = aid[i]
        let uix: usize = uid as usize
        if uix < max_u && (u_apos[uix] & 2147483648u32) != 0u32 {
          aid[cna] = uid
          ca_orig[cna] = (pref + i) as u32
          cna = cna + 1usize
        }
      }
    }

    if cna == 0usize || cnb == 0usize {
      return pref + suff
    }

    let max_v_size: usize = cna + cnb + 16usize
    let mut v_cap: usize = if max_v_size < 2048usize { max_v_size } else { 2048usize }
    let mut vf = alloc<i32>(v_cap) in mr
    let mut vb = alloc<i32>(v_cap) in mr

    let stack_cap: usize = 1024usize
    let mut st_a0 = alloc<usize>(stack_cap) in mr
    let mut st_na = alloc<usize>(stack_cap) in mr
    let mut st_b0 = alloc<usize>(stack_cap) in mr
    let mut st_nb = alloc<usize>(stack_cap) in mr
    let mut sp: usize = push_task(st_a0, st_na, st_b0, st_nb, 0usize, 0usize, cna, 0usize, cnb)

    let mut matched: usize = pref + suff
    let mut budget: i64 = work_budget
    // For lcs_sparse: per line id, the first position in the B range and how many.
    let mut id_head = alloc<u32>(n_ids + 1usize) in mr
    let mut id_count = alloc<u32>(n_ids + 1usize) in mr
    while sp > 0usize {
      sp = sp - 1usize
      let mut a0: usize = if sp < stack_cap { st_a0[sp] } else { 0usize }
      let mut sna: usize = if sp < stack_cap { st_na[sp] } else { 0usize }
      let mut b0: usize = if sp < stack_cap { st_b0[sp] } else { 0usize }
      let mut snb: usize = if sp < stack_cap { st_nb[sp] } else { 0usize }

      while sna > 0usize && snb > 0usize && a0 < cna && b0 < cnb && aid[a0] == cb[b0] {
        matched = matched + mark_pair_match(a_keep, b_keep, ca_orig, cb_orig, a0, b0)
        a0 = a0 + 1usize
        b0 = b0 + 1usize
        sna = sna - 1usize
        snb = snb - 1usize
      }

      while sna > 0usize && snb > 0usize && (a0 + sna - 1usize) < cna && (b0 + snb - 1usize) < cnb &&
            aid[a0 + sna - 1usize] == cb[b0 + snb - 1usize] {
        matched = matched + mark_pair_match(a_keep, b_keep, ca_orig, cb_orig, a0 + sna - 1usize, b0 + snb - 1usize)
        sna = sna - 1usize
        snb = snb - 1usize
      }

      if sna == 0usize || snb == 0usize { continue }

      if sna == 1usize {
        let target: u32 = if a0 < cna { aid[a0] } else { 0u32 }
        for j in 0usize..snb {
          if (b0 + j) < cnb && cb[b0 + j] == target {
            matched = matched + mark_pair_match(a_keep, b_keep, ca_orig, cb_orig, a0, b0 + j)
            break
          }
        }
        continue
      }
      if snb == 1usize {
        let target: u32 = if b0 < cnb { cb[b0] } else { 0u32 }
        for i in 0usize..sna {
          if (a0 + i) < cna && aid[a0 + i] == target {
            matched = matched + mark_pair_match(a_keep, b_keep, ca_orig, cb_orig, a0 + i, b0)
            break
          }
        }
        continue
      }

      // A search that goes d edits deep from both ends costs about d*d steps.
      // It may go as deep as the work still left in the budget pays for, and
      // never less than SEARCH_MIN_DEPTH, so files that differ by up to twice
      // that many lines always get the shortest diff.
      let mut limit: i32 = SEARCH_MIN_DEPTH
      while limit < SEARCH_MAX_DEPTH && (limit as i64) * (limit as i64) * 4i64 <= budget {
        limit = limit * 2i32
      }
      // A large range searches less deep: if the search gives up there and lines
      // rarely repeat in the range, lcs_sparse finds a shortest diff directly.
      let big: bool = work_budget == DIFF_WORK_BUDGET && sna + snb > (SPARSE_PROBE_DEPTH as usize) * 2usize
      if big && limit > SPARSE_PROBE_DEPTH { limit = SPARSE_PROBE_DEPTH }
      let mut ms: MidSnake = find_middle_snake_cap(aid, a0, sna, cb, b0, snb, vf, vb, v_cap, limit)
      while ms.depth < 0i32 && v_cap < max_v_size {
        let ncap: usize = v_cap * 2usize
        v_cap = if ncap > max_v_size { max_v_size } else { ncap }
        vf = alloc<i32>(v_cap) in mr
        vb = alloc<i32>(v_cap) in mr
        ms = find_middle_snake_cap(aid, a0, sna, cb, b0, snb, vf, vb, v_cap, limit)
      }
      if ms.depth > 0i32 {
        budget = budget - (ms.depth as i64) * (ms.depth as i64)
        if budget < 0i64 { budget = 0i64 }
      }
      if ms.cut && big {
        let pairs: usize = count_pairs(aid, a0, sna, cb, b0, snb, id_count)
        if pairs > 0usize && (pairs <= SPARSE_PAIRS_ALWAYS || pairs <= (sna + snb) * SPARSE_PAIRS_PER_LINE) {
          matched = matched + lcs_sparse(aid, a0, sna, cb, b0, snb, pairs, id_head, a_keep, b_keep, ca_orig, cb_orig)
          continue
        }
      }

      let snake_len: usize = ms.x2 - ms.x1
      for s in 0usize..snake_len {
        matched = matched + mark_pair_match(a_keep, b_keep, ca_orig, cb_orig, a0 + ms.x1 + s, b0 + ms.y1 + s)
      }

      let l_na: usize = ms.x1
      let l_nb: usize = ms.y1
      let r_a0: usize = a0 + ms.x2
      let r_na: usize = sna - ms.x2
      let r_b0: usize = b0 + ms.y2
      let r_nb: usize = snb - ms.y2
      let l_has: bool = l_na > 0usize && l_nb > 0usize
      let r_has: bool = r_na > 0usize && r_nb > 0usize

      if l_has && r_has {
        if (l_na + l_nb) >= (r_na + r_nb) {
          sp = push_task(st_a0, st_na, st_b0, st_nb, sp, a0, l_na, b0, l_nb)
          sp = push_task(st_a0, st_na, st_b0, st_nb, sp, r_a0, r_na, r_b0, r_nb)
        } else {
          sp = push_task(st_a0, st_na, st_b0, st_nb, sp, r_a0, r_na, r_b0, r_nb)
          sp = push_task(st_a0, st_na, st_b0, st_nb, sp, a0, l_na, b0, l_nb)
        }
      } else if l_has {
        sp = push_task(st_a0, st_na, st_b0, st_nb, sp, a0, l_na, b0, l_nb)
      } else if r_has {
        sp = push_task(st_a0, st_na, st_b0, st_nb, sp, r_a0, r_na, r_b0, r_nb)
      }
    }

    // Shift contiguous delete/insert runs upward across identical hashes (matches Apple diff -u).
    shift_keep_up(a_keep, a_off, a_hash, pref, wa)
    shift_keep_up(b_keep, b_off, b_hash, pref, wb)

    matched
  }
}

// Number of equal (A line, B line) pairs in two ranges of line ids.
fn count_pairs(
  ca: &[u32], a0: usize, na: usize,
  cb: &[u32], b0: usize, nb: usize,
  id_count: &mut [u32]
) -> usize {
  for i in a0..a0 + na {
    if i < ca.len() && (ca[i] as usize) < id_count.len() { id_count[ca[i] as usize] = 0u32 }
  }
  for j in b0..b0 + nb {
    if j < cb.len() && (cb[j] as usize) < id_count.len() { id_count[cb[j] as usize] = 0u32 }
  }
  for j in b0..b0 + nb {
    if j < cb.len() && (cb[j] as usize) < id_count.len() {
      id_count[cb[j] as usize] = id_count[cb[j] as usize] + 1u32
    }
  }
  let mut pairs: usize = 0usize
  for i in a0..a0 + na {
    if i < ca.len() && (ca[i] as usize) < id_count.len() {
      pairs = pairs + (id_count[ca[i] as usize] as usize)
    }
  }
  pairs
}

// Longest common subsequence by Hunt and Szymanski, O((n + pairs) log n).
// Marks the matched lines and returns how many there are. `pairs` must be the
// count_pairs result for the same ranges.
fn lcs_sparse(
  ca: &[u32], a0: usize, na: usize,
  cb: &[u32], b0: usize, nb: usize,
  pairs: usize, id_head: &mut [u32],
  a_keep: &mut [u8], b_keep: &mut [u8],
  ca_orig: &[u32], cb_orig: &[u32]
) -> usize {
  let mut found: usize = 0usize
  region hs {
    let none: u32 = 4294967295u32
    // id_head[id] and next[j] list the B positions of a line, last one first.
    let mut next = alloc<u32>(nb) in hs
    for i in a0..a0 + na {
      if i < ca.len() && (ca[i] as usize) < id_head.len() { id_head[ca[i] as usize] = none }
    }
    for j in b0..b0 + nb {
      if j < cb.len() && (cb[j] as usize) < id_head.len() { id_head[cb[j] as usize] = none }
    }
    for j in 0usize..nb {
      if b0 + j < cb.len() && (cb[b0 + j] as usize) < id_head.len() && j < next.len() {
        let id: usize = cb[b0 + j] as usize
        next[j] = id_head[id]
        id_head[id] = j as u32
      }
    }
    // tail_b[k]: the lowest B position that ends a common run of length k + 1.
    let cap: usize = if na < nb { na + 1usize } else { nb + 1usize }
    let mut tail_b = alloc<u32>(cap) in hs
    let mut tail_node = alloc<u32>(cap) in hs
    let mut node_a = alloc<u32>(pairs) in hs
    let mut node_b = alloc<u32>(pairs) in hs
    let mut node_prev = alloc<u32>(pairs) in hs
    let mut len: usize = 0usize
    let mut nodes: usize = 0usize
    for i in 0usize..na {
      if a0 + i >= ca.len() || (ca[a0 + i] as usize) >= id_head.len() { continue }
      let mut j: u32 = id_head[ca[a0 + i] as usize]
      // B positions come in falling order, so one A line is never used twice.
      while j != none {
        let mut lo: usize = 0usize
        let mut hi: usize = len
        while lo < hi {
          let mid: usize = (lo + hi) / 2usize
          if mid < tail_b.len() && tail_b[mid] < j { lo = mid + 1usize } else { hi = mid }
        }
        if lo < tail_b.len() && lo < tail_node.len() && (lo == len || tail_b[lo] != j) &&
           nodes < node_a.len() && nodes < node_b.len() && nodes < node_prev.len() {
          node_a[nodes] = i as u32
          node_b[nodes] = j
          node_prev[nodes] = if lo > 0usize { tail_node[lo - 1usize] } else { none }
          tail_b[lo] = j
          tail_node[lo] = nodes as u32
          nodes = nodes + 1usize
          if lo == len { len = len + 1usize }
        }
        j = if (j as usize) < next.len() { next[j as usize] } else { none }
      }
    }
    let mut n: u32 = none
    if len > 0usize && (len - 1usize) < tail_node.len() { n = tail_node[len - 1usize] }
    while n != none {
      let k: usize = n as usize
      if k >= node_a.len() || k >= node_b.len() || k >= node_prev.len() { break }
      found = found + mark_pair_match(a_keep, b_keep, ca_orig, cb_orig, a0 + (node_a[k] as usize), b0 + (node_b[k] as usize))
      n = node_prev[k]
    }
  }
  found
}

// Search effort limits (see the comments in compute_diff_keep_hashed).
// Files that differ by at most 2 * SPARSE_PROBE_DEPTH added and removed lines
// always get the same diff as an unlimited search. Past that, a range whose
// lines rarely repeat still gets a shortest diff (lcs_sparse). Other ranges
// may get a longer one.
const SEARCH_MIN_DEPTH: i32 = 1024i32
const SEARCH_MAX_DEPTH: i32 = 1073741824i32
const DIFF_WORK_BUDGET: i64 = 67108864i64
const SPARSE_PROBE_DEPTH: i32 = 4096i32
const SPARSE_PAIRS_PER_LINE: usize = 4usize
// lcs_sparse keeps 12 bytes per pair, so this many cost 24 MB at most.
const SPARSE_PAIRS_ALWAYS: usize = 2000000usize
// The three way merge always uses shortest diffs.
const MERGE_WORK_BUDGET: i64 = 4611686018427387904i64

fn find_middle_snake_cap(
  ca: &[u32], a0: usize, na: usize,
  cb: &[u32], b0: usize, nb: usize,
  vf: &mut [i32], vb: &mut [i32], v_cap: usize, limit: i32
) -> MidSnake {
  let max_d_need: usize = (na + nb + 1usize) / 2usize
  if max_d_need * 2usize + 6usize > v_cap {
    return MidSnake(0usize, 0usize, 0usize, 0usize, -1i32, false)
  }
  find_middle_snake(ca, a0, na, cb, b0, nb, vf, vb, limit)
}

// ============================================================================
// 3. Real Myers O((N+M)D) Linear-Space Divide-and-Conquer + Exact Pre-Compaction
// ============================================================================

// Myers 1986 Section 4b bidirectional middle-snake search in strictly O(N+M) space.
// Precondition: na > 0, nb > 0, ca[a0] != cb[b0], ca[a0+na-1] != cb[b0+nb-1].
// Guarantees all evaluated points stay strictly inside [0..na] x [0..nb].
// After `limit` edits from each end with no meeting point, it gives up on the
// shortest path and splits at the point that got furthest (as GNU diff and git
// do). The diff is still correct, it can only be longer.
fn find_middle_snake(
  ca: &[u32], a0: usize, na: usize,
  cb: &[u32], b0: usize, nb: usize,
  vf: &mut [i32], vb: &mut [i32], limit: i32
) -> MidSnake {
  let na_i: i32 = na as i32
  let nb_i: i32 = nb as i32
  let delta: i32 = na_i - nb_i
  let odd: bool = (delta & 1i32) != 0i32
  let max_d: i32 = ((na + nb + 1usize) / 2usize) as i32
  let v_off: i32 = max_d + 2i32

  vf[v_off as usize] = 0i32
  vb[v_off as usize] = 0i32

  let mut d: i32 = 1i32
  while d <= max_d {
    // --- Forward step d ---
    let mut k: i32 = 0i32 - d
    while k <= d {
      let ki: usize = (k + v_off) as usize
      let mut best_x: i32 = -1i32
      if k != d {
        let px: i32 = vf[ki + 1usize]
        if px >= 0i32 {
          let py: i32 = px - k
          if py >= 0i32 && py <= nb_i {
            best_x = px
          }
        }
      }
      if k != (0i32 - d) {
        let px_prev: i32 = vf[ki - 1usize]
        if px_prev >= 0i32 {
          let rx: i32 = px_prev + 1i32
          let ry: i32 = rx - k
          if rx <= na_i && ry >= 0i32 && ry <= nb_i {
            if rx > best_x {
              best_x = rx
            }
          }
        }
      }

      if best_x < 0i32 {
        vf[ki] = -1i32
        k = k + 2i32
        continue
      }

      let mut x: i32 = best_x
      let mut y: i32 = x - k
      let sx: i32 = x
      let sy: i32 = y
      while x < na_i && y < nb_i && ca[a0 + (x as usize)] == cb[b0 + (y as usize)] {
        x = x + 1i32
        y = y + 1i32
      }
      vf[ki] = x

      if odd {
        let c: i32 = delta - k
        let dm1: i32 = d - 1i32
        if c >= (0i32 - dm1) && c <= dm1 {
          let u_back: i32 = vb[(c + v_off) as usize]
          if u_back >= 0i32 && x + u_back >= na_i {
            return MidSnake(sx as usize, sy as usize, x as usize, y as usize, d, false)
          }
        }
      }
      k = k + 2i32
    }

    // --- Backward step d (symmetric in reverse coordinates u = na - x, v = nb - y) ---
    let mut c: i32 = 0i32 - d
    while c <= d {
      let ci: usize = (c + v_off) as usize
      let mut best_u: i32 = -1i32
      if c != d {
        let pu: i32 = vb[ci + 1usize]
        if pu >= 0i32 {
          let pv: i32 = pu - c
          if pv >= 0i32 && pv <= nb_i {
            best_u = pu
          }
        }
      }
      if c != (0i32 - d) {
        let pu_prev: i32 = vb[ci - 1usize]
        if pu_prev >= 0i32 {
          let ru: i32 = pu_prev + 1i32
          let rv: i32 = ru - c
          if ru <= na_i && rv >= 0i32 && rv <= nb_i {
            if ru > best_u {
              best_u = ru
            }
          }
        }
      }

      if best_u < 0i32 {
        vb[ci] = -1i32
        c = c + 2i32
        continue
      }

      let mut u: i32 = best_u
      let mut v: i32 = u - c
      let su: i32 = u
      let sv: i32 = v
      while u < na_i && v < nb_i && ca[a0 + ((na_i - 1i32 - u) as usize)] == cb[b0 + ((nb_i - 1i32 - v) as usize)] {
        u = u + 1i32
        v = v + 1i32
      }
      vb[ci] = u

      if !odd {
        let kf: i32 = delta - c
        if kf >= (0i32 - d) && kf <= d {
          let x_fwd: i32 = vf[(kf + v_off) as usize]
          if x_fwd >= 0i32 && x_fwd + u >= na_i {
            let fx1: usize = (na_i - u) as usize
            let fy1: usize = (nb_i - v) as usize
            let fx2: usize = (na_i - su) as usize
            let fy2: usize = (nb_i - sv) as usize
            return MidSnake(fx1, fy1, fx2, fy2, d, false)
          }
        }
      }
      c = c + 2i32
    }

    if d >= limit {
      // Furthest point from the start, then from the end. Both have d edits.
      let mut best: i32 = 0i32
      let mut bx: i32 = 0i32
      let mut by: i32 = 0i32
      let mut e: i32 = 0i32 - d
      while e <= d {
        let x: i32 = vf[(e + v_off) as usize]
        if x >= 0i32 {
          let y: i32 = x - e
          if x + y > best && x + y < na_i + nb_i {
            best = x + y
            bx = x
            by = y
          }
        }
        let u: i32 = vb[(e + v_off) as usize]
        if u >= 0i32 {
          let v: i32 = u - e
          if u + v > best && u + v < na_i + nb_i {
            best = u + v
            bx = na_i - u
            by = nb_i - v
          }
        }
        e = e + 2i32
      }
      if best > 0i32 {
        return MidSnake(bx as usize, by as usize, bx as usize, by as usize, d, true)
      }
    }
    d = d + 1i32
  }

  // Fallback split (unreachable for valid inputs since max_d covers whole edit graph)
  MidSnake(na / 2usize, nb / 2usize, na / 2usize, nb / 2usize, max_d, false)
}

// Compute exact LCS keep-masks (a_keep[i]=1 iff line i in A matched, b_keep[j]=1 iff line j in B matched).
// Delegates to compute_diff_keep_hashed to share the single linear-space Myers engine.
fn compute_diff_keep(
  a_buf: &[u8], a_off: &[u32], na: usize,
  b_buf: &[u8], b_off: &[u32], nb: usize,
  a_keep: &mut [u8], b_keep: &mut [u8],
  work_budget: i64
) -> usize
  requires na <= a_keep.len()
  requires nb <= b_keep.len()
  requires na < a_off.len()
  requires nb < b_off.len()
{
  region hr {
    let mut a_hash = alloc<u64>(if na == 0usize { 1usize } else { na }) in hr
    let mut b_hash = alloc<u64>(if nb == 0usize { 1usize } else { nb }) in hr
    for i in 0usize..na {
      let ao: usize = a_off[i] as usize
      let al: usize = (a_off[i + 1usize] as usize) - ao
      if ao + al <= a_buf.len() {
        a_hash[i] = hash_line_fnv1a(a_buf, ao, al)
      }
    }
    for j in 0usize..nb {
      let bo: usize = b_off[j] as usize
      let bl: usize = (b_off[j + 1usize] as usize) - bo
      if bo + bl <= b_buf.len() {
        b_hash[j] = hash_line_fnv1a(b_buf, bo, bl)
      }
    }
    if na <= a_hash.len() && nb <= b_hash.len() {
      compute_diff_keep_hashed(a_off, a_hash, na, b_off, b_hash, nb, a_keep, b_keep, work_budget)
    } else {
      0usize
    }
  }
}

// Reconstruct linear edit script from (a_keep, b_keep).
// op: 0 = EQUAL, 1 = DELETE (from A), 2 = INSERT (from B).
fn build_edit_script(
  a_keep: &[u8], na: usize,
  b_keep: &[u8], nb: usize,
  op: &mut [u8], op_a: &mut [u32], op_b: &mut [u32]
) -> usize
  requires na <= a_keep.len()
  requires nb <= b_keep.len()
  requires na + nb <= op.len()
  requires na + nb <= op_a.len()
  requires na + nb <= op_b.len()
{
  let mut i: usize = 0usize
  let mut j: usize = 0usize
  let mut k: usize = 0usize
  while i < na || j < nb {
    while i < na && a_keep[i] == 0u8 {
      op[k] = 1u8
      op_a[k] = i as u32
      op_b[k] = j as u32
      k = k + 1usize
      i = i + 1usize
    }
    while j < nb && b_keep[j] == 0u8 {
      op[k] = 2u8
      op_a[k] = i as u32
      op_b[k] = j as u32
      k = k + 1usize
      j = j + 1usize
    }
    if i < na && j < nb {
      op[k] = 0u8
      op_a[k] = i as u32
      op_b[k] = j as u32
      k = k + 1usize
      i = i + 1usize
      j = j + 1usize
    }
  }
  k
}

// ============================================================================
// 4. Unified Diff Emitter (-u, -U <context>, patch-compatible)
// ============================================================================

fn emit_unified_range(buf: &mut [u8], pos: &mut [usize], start0: usize, count: usize)
  requires pos.len() >= 2usize
{
  if count == 0usize {
    out_u64(buf, pos, start0 as u64)
    out_str(buf, pos, ",0")
  } else if count == 1usize {
    out_u64(buf, pos, (start0 + 1usize) as u64)
  } else {
    out_u64(buf, pos, (start0 + 1usize) as u64)
    out_byte(buf, pos, 44u8)
    out_u64(buf, pos, count as u64)
  }
}

fn emit_line_keep(
  out: &mut [u8], pos: &mut [usize],
  buf: &[u8], off_arr: &[u32], idx: usize, prefix: u8
)
  requires pos.len() >= 2usize
{
  if idx + 1usize >= off_arr.len() { return }
  let o: usize = off_arr[idx] as usize
  let o_next: usize = off_arr[idx + 1usize] as usize
  if o_next < o || o_next > buf.len() { return }
  let rl: usize = o_next - o
  let tl: usize = raw_line_text_len(buf, o, rl)
  out_byte(out, pos, prefix)
  out_slice(out, pos, buf, o, tl)
  out_byte(out, pos, 10u8)
  if !raw_line_has_nl(buf, o, rl) {
    out_str(out, pos, "\\ No newline at end of file\n")
  }
}

fn emit_line_mmap(
  out: &mut [u8], pos: &mut [usize],
  h: i64, off_arr: &[u32], idx: usize, prefix: u8,
  line_buf: &mut [u8]
)
  requires pos.len() >= 2usize
  requires line_buf.len() >= 1usize
{
  if idx + 1usize >= off_arr.len() { return }
  let o: usize = off_arr[idx] as usize
  let o_next: usize = off_arr[idx + 1usize] as usize
  if o_next < o { return }
  let rl: usize = o_next - o
  let mut has_nl: bool = false
  if rl > 0usize {
    let last_b: i64 = mmap_read_u8(h, (o + rl - 1usize) as i64)
    if last_b == 10i64 { has_nl = true }
  }
  let tl: usize = if has_nl { rl - 1usize } else { rl }
  out_byte(out, pos, prefix)
  let cap: usize = line_buf.len()
  let mut k: usize = 0usize
  while k < tl {
    let rem: usize = tl - k
    let want: usize = if rem < cap { rem } else { cap }
    let got: i64 = mmap_read_slice(h, (o + k) as i64, &mut line_buf[0usize..want])
    if got <= 0i64 {
      pos[1usize] = 2usize
      return
    }
    out_slice(out, pos, line_buf, 0usize, got as usize)
    k = k + (got as usize)
  }
  out_byte(out, pos, 10u8)
  if !has_nl {
    out_str(out, pos, "\\ No newline at end of file\n")
  }
}

fn emit_unified_headers(
  out: &mut [u8], pos: &mut [usize],
  path_a: &[u8], path_a_len: usize,
  path_b: &[u8], path_b_len: usize,
  lbl_a: &[u8], lbl_a_len: usize, has_lbl_a: bool,
  lbl_b: &[u8], lbl_b_len: usize, has_lbl_b: bool
) -> i32
  requires pos.len() >= 2usize
{
  let a_label = if has_lbl_a { patch_label(lbl_a, lbl_a_len) } else { patch_label(path_a, path_a_len) }
  let b_label = if has_lbl_b { patch_label(lbl_b, lbl_b_len) } else { patch_label(path_b, path_b_len) }
  if a_label < 0i32 || b_label < 0i32 {
    stderr_str("phase_diff: control characters cannot appear in patch labels\n")
    return 2i32
  }
  let pa0: u8 = if path_a_len > 0usize && path_a_len <= path_a.len() { path_a[0usize] } else { 0u8 }
  let pb0: u8 = if path_b_len > 0usize && path_b_len <= path_b.len() { path_b[0usize] } else { 0u8 }
  let dot = (!has_lbl_a && pa0 == 32u8) || (!has_lbl_b && pb0 == 32u8)
  out_str(out, pos, "--- ")
  if has_lbl_a {
    out_slice(out, pos, lbl_a, 0usize, lbl_a_len)
  } else {
    if dot && path_a_len > 0usize && pa0 != 47u8 { out_str(out, pos, "./") }
    out_slice(out, pos, path_a, 0usize, path_a_len)
    if a_label > 0i32 { out_byte(out, pos, 9u8) }
  }
  out_byte(out, pos, 10u8)
  out_str(out, pos, "+++ ")
  if has_lbl_b {
    out_slice(out, pos, lbl_b, 0usize, lbl_b_len)
  } else {
    if dot && path_b_len > 0usize && pb0 != 47u8 { out_str(out, pos, "./") }
    out_slice(out, pos, path_b, 0usize, path_b_len)
    if b_label > 0i32 { out_byte(out, pos, 9u8) }
  }
  out_byte(out, pos, 10u8)
  0i32
}

fn emit_unified_diff_keep(
  path_a: &[u8], path_a_len: usize,
  a_buf: &[u8], a_off: &[u32], na: usize, a_keep: &[u8],
  path_b: &[u8], path_b_len: usize,
  b_buf: &[u8], b_off: &[u32], nb: usize, b_keep: &[u8],
  lbl_a: &[u8], lbl_a_len: usize, has_lbl_a: bool,
  lbl_b: &[u8], lbl_b_len: usize, has_lbl_b: bool,
  ctx: usize
) -> i32
  requires na <= a_keep.len()
  requires nb <= b_keep.len()
  requires na < a_off.len()
  requires nb < b_off.len()
{
  region r {
    let mut out = alloc<u8>(8192usize) in r
    let mut pos = alloc<usize>(2usize) in r
    pos[1usize] = 0usize
    pos[0usize] = 0usize

    let mut ai0: usize = 0usize
    let mut bi0: usize = 0usize
    while ai0 < na && bi0 < nb && a_keep[ai0] != 0u8 && b_keep[bi0] != 0u8 {
      ai0 = ai0 + 1usize
      bi0 = bi0 + 1usize
    }
    if ai0 == na && bi0 == nb {
      return 0i32
    }

    if emit_unified_headers(out, pos, path_a, path_a_len, path_b, path_b_len,
                            lbl_a, lbl_a_len, has_lbl_a, lbl_b, lbl_b_len, has_lbl_b) != 0i32 {
      return 2i32
    }

    let max_gap: usize = ctx * 2usize
    let mut ai: usize = ai0
    let mut bi: usize = bi0

    while ai < na || bi < nb {
      while ai < na && bi < nb && a_keep[ai] != 0u8 && b_keep[bi] != 0u8 {
        ai = ai + 1usize
        bi = bi + 1usize
      }
      if ai == na && bi == nb { break }

      let lead: usize = if ai < bi { if ai > ctx { ctx } else { ai } } else { if bi > ctx { ctx } else { bi } }
      let a_start0: usize = ai - lead
      let b_start0: usize = bi - lead

      let mut sa: usize = ai
      let mut sb: usize = bi
      let mut last_a: usize = ai
      let mut last_b: usize = bi
      while sa < na || sb < nb {
        let mut chg: bool = false
        while sa < na && a_keep[sa] == 0u8 { sa = sa + 1usize; chg = true }
        while sb < nb && b_keep[sb] == 0u8 { sb = sb + 1usize; chg = true }
        if chg {
          last_a = sa
          last_b = sb
        }
        let mut eq: usize = 0usize
        while sa < na && sb < nb && a_keep[sa] != 0u8 && b_keep[sb] != 0u8 {
          sa = sa + 1usize
          sb = sb + 1usize
          eq = eq + 1usize
        }
        if (sa == na && sb == nb) || eq > max_gap {
          let trail: usize = if eq < ctx { eq } else { ctx }
          let a_end: usize = last_a + trail
          let b_end: usize = last_b + trail
          let a_cnt: usize = a_end - a_start0
          let b_cnt: usize = b_end - b_start0

          out_str(out, pos, "@@ -")
          emit_unified_range(out, pos, a_start0, a_cnt)
          out_str(out, pos, " +")
          emit_unified_range(out, pos, b_start0, b_cnt)
          out_str(out, pos, " @@\n")

          let mut pa: usize = a_start0
          let mut pb: usize = b_start0
          while pa < ai {
            emit_line_keep(out, pos, a_buf, a_off, pa, 32u8)
            pa = pa + 1usize
            pb = pb + 1usize
          }
          while pa < a_end || pb < b_end {
            while pa < a_end && pa < na && a_keep[pa] == 0u8 {
              emit_line_keep(out, pos, a_buf, a_off, pa, 45u8)
              pa = pa + 1usize
            }
            while pb < b_end && pb < nb && b_keep[pb] == 0u8 {
              emit_line_keep(out, pos, b_buf, b_off, pb, 43u8)
              pb = pb + 1usize
            }
            if pa < a_end && pb < b_end {
              emit_line_keep(out, pos, a_buf, a_off, pa, 32u8)
              pa = pa + 1usize
              pb = pb + 1usize
            }
          }
          ai = a_end
          bi = b_end
          break
        }
      }
    }

    out_flush(out, pos)
    if pos[1usize] != 0usize { pos[1usize] as i32 } else { 1i32 }
  }
}


fn mmap_is_binary(h: i64, fsz: usize, chunk: &mut [u8]) -> bool
  requires chunk.len() >= 1usize
{
  let lim: usize = if fsz < 8000usize { fsz } else { 8000usize }
  let mut off: usize = 0usize
  while off < lim {
    let rem: usize = lim - off
    let want: usize = if rem < chunk.len() { rem } else { chunk.len() }
    let got_i: i64 = mmap_read_slice(h, off as i64, chunk)
    if got_i <= 0i64 { return false }
    let got: usize = got_i as usize
    let mut k: usize = 0usize
    let lim_k: usize = if got < want { got } else { want }
    while k < lim_k && k < chunk.len() {
      if chunk[k] == 0u8 { return true }
      k = k + 1usize
    }
    off = off + got
  }
  false
}

fn mmap_files_equal(ha: i64, a_sz: usize, hb: i64, b_sz: usize, ca: &mut [u8], cb: &mut [u8]) -> bool
  requires ca.len() >= 1usize
  requires cb.len() >= 1usize
{
  if a_sz != b_sz { return false }
  let maxc: usize = if ca.len() < cb.len() { ca.len() } else { cb.len() }
  let mut off: usize = 0usize
  while off < a_sz {
    let rem: usize = a_sz - off
    let want: usize = if rem < maxc { rem } else { maxc }
    let ga: i64 = mmap_read_slice(ha, off as i64, ca)
    let gb: i64 = mmap_read_slice(hb, off as i64, cb)
    if ga != gb || ga <= 0i64 { return false }
    let n_raw: usize = ga as usize
    let n: usize = if n_raw < want { n_raw } else { want }
    let mut k: usize = 0usize
    while k < n && k < ca.len() && k < cb.len() {
      if ca[k] != cb[k] { return false }
      k = k + 1usize
    }
    off = off + n
  }
  true
}

fn is_git_func_start_byte(b: u8) -> bool {
  (b >= 65u8 && b <= 90u8) || (b >= 97u8 && b <= 122u8) || b == 95u8 || b == 36u8
}

fn emit_git_hunk_func_ctx_mmap(
  out: &mut [u8], pos: &mut [usize],
  ha: i64, a_off: &[u32], a_start0: usize,
  line_buf: &mut [u8]
)
  requires line_buf.len() >= 1usize
  requires pos.len() >= 2usize
{
  if a_start0 == 0usize { return }
  let mut li: usize = a_start0
  while li > 0usize {
    li = li - 1usize
    if li + 1usize >= a_off.len() { continue }
    let loff: usize = a_off[li] as usize
    let lnext: usize = a_off[li + 1usize] as usize
    if lnext <= loff { continue }
    let rlen: usize = lnext - loff
    let want: usize = if rlen < 80usize { rlen } else { 80usize }
    let want2: usize = if want < line_buf.len() { want } else { line_buf.len() }
    let got_i: i64 = mmap_read_slice(ha, loff as i64, line_buf)
    if got_i <= 0i64 { continue }
    let got_raw: usize = got_i as usize
    let got: usize = if got_raw < want2 { got_raw } else { want2 }
    if got == 0usize || got > line_buf.len() { continue }
    let b0: u8 = line_buf[0usize]
    if is_git_func_start_byte(b0) {
      let mut end: usize = 0usize
      while end < got && end < line_buf.len() {
        let ch: u8 = line_buf[end]
        if ch == 10u8 || ch == 13u8 { break }
        end = end + 1usize
      }
      while end > 0usize && end <= line_buf.len() {
        let ch: u8 = line_buf[end - 1usize]
        if ch == 32u8 || ch == 9u8 {
          end = end - 1usize
        } else {
          break
        }
      }
      if end > 0usize {
        out_byte(out, pos, 32u8)
        out_slice(out, pos, line_buf, 0usize, end)
      }
      return
    }
  }
}


fn mmap_line_indent_and_blank(h: i64, offs: &[u32], idx: usize, buf: &mut [u8]) -> i64
  requires buf.len() >= 1usize
{
  // Returns -1 if line is blank (empty or only space/tab/\r/\n), else leading indent count (space=1, tab aligned to 8).
  let mut result: i64 = -1i64
  if idx + 1usize < offs.len() {
    let loff: usize = offs[idx] as usize
    let lnext: usize = offs[idx + 1usize] as usize
    let mut pos: usize = loff
    let mut ind: i64 = 0i64
    let mut done: bool = lnext <= loff
    while !done && pos < lnext {
      let rem: usize = lnext - pos
      let cap: usize = if rem < buf.len() { rem } else { buf.len() }
      let got_i: i64 = mmap_read_slice(h, pos as i64, buf)
      if got_i <= 0i64 {
        done = true
      } else {
        let got_raw: usize = got_i as usize
        let got: usize = if got_raw < cap { got_raw } else { cap }
        let mut i: usize = 0usize
        while !done && i < got && i < buf.len() {
          let ch: u8 = buf[i]
          if ch == 32u8 {
            ind = ind + 1i64
          } else if ch == 9u8 {
            ind = (ind + 8i64) & -8i64
          } else if ch == 10u8 || ch == 13u8 {
            result = -1i64
            done = true
          } else {
            result = ind
            done = true
          }
          i = i + 1usize
        }
        pos = pos + got
      }
    }
  }
  result
}

fn git_indent_score(h: i64, offs: &[u32], n_lines: usize, split: usize, buf: &mut [u8]) -> i64
  requires buf.len() >= 1usize
{
  // Our own score for where to split a hunk. Lower is better.
  let prev_ind: i64 = if split > 0usize { mmap_line_indent_and_blank(h, offs, split - 1usize, buf) } else { -1i64 }
  let cur_ind: i64 = if split < n_lines { mmap_line_indent_and_blank(h, offs, split, buf) } else { -1i64 }
  let mut blank_above: i64 = 0i64
  if split > 0usize && prev_ind < 0i64 {
    let mut k: usize = split - 1usize
    blank_above = 1i64
    while k > 0usize {
      k = k - 1usize
      if mmap_line_indent_and_blank(h, offs, k, buf) < 0i64 {
        blank_above = blank_above + 1i64
      } else {
        break
      }
    }
  }
  let mut score: i64 = 0i64
  // Strong preference for splitting right after a blank line when the next line is non-blank.
  if blank_above > 0i64 && cur_ind >= 0i64 {
    score = score - 50i64 - (if blank_above > 10i64 { 10i64 } else { blank_above }) * 4i64
  } else if cur_ind < 0i64 {
    // Prefer splitting at start of blank line over middle of non-blank block.
    score = score - 10i64
  }
  // Prefer smaller indentation at the split line (clamped at 200;
  // for blank split lines, look ahead to the next non-blank line's indent).
  let mut eff_ind: i64 = cur_ind
  if eff_ind < 0i64 && split < n_lines {
    let mut fk: usize = split + 1usize
    while fk < n_lines && eff_ind < 0i64 {
      eff_ind = mmap_line_indent_and_blank(h, offs, fk, buf)
      fk = fk + 1usize
    }
  }
  if eff_ind > 200i64 { eff_ind = 200i64 }
  if eff_ind >= 0i64 {
    score = score + eff_ind
  }
  // Start-of-file bonus.
  if split == 0usize {
    score = score - 30i64
  }
  // End-of-file penalty (slightly prefer keeping trailing blank lines out of start).
  if split == n_lines {
    score = score - 20i64
  }
  score
}

fn shift_keep_git_compact(
  keep: &mut [u8], offs: &[u32], hashes: &[u64], n_lines: usize,
  h: i64, buf: &mut [u8]
)
  requires buf.len() >= 1usize
{
  let mut si: usize = 0usize
  while si < n_lines {
    if si < keep.len() && keep[si] == 0u8 {
      let mut s: usize = si
      let mut e: usize = si
      while e < n_lines && e < keep.len() && keep[e] == 0u8 {
        e = e + 1usize
      }
      // 1. Slide up as far as possible.
      while s > 0usize && (s - 1usize) < keep.len() && keep[s - 1usize] == 1u8 {
        let i1: usize = s - 1usize
        let i2: usize = e - 1usize
        if i1 >= hashes.len() || i2 >= hashes.len() { break }
        if line_len_at(offs, i1) != line_len_at(offs, i2) || hashes[i1] != hashes[i2] { break }
        s = s - 1usize
        e = e - 1usize
        keep[s] = 0u8
        if e < keep.len() { keep[e] = 1u8 }
      }
      let s_earliest: usize = s
      let span: usize = e - s
      // 2. Slide down as far as possible.
      let mut s_max: usize = s
      let mut e_max: usize = e
      while e_max < n_lines && e_max < keep.len() && keep[e_max] == 1u8 {
        if s_max >= hashes.len() || e_max >= hashes.len() { break }
        if line_len_at(offs, s_max) != line_len_at(offs, e_max) || hashes[s_max] != hashes[e_max] { break }
        keep[s_max] = 1u8
        keep[e_max] = 0u8
        s_max = s_max + 1usize
        e_max = e_max + 1usize
      }
      // 3. Pick best split in [s_earliest, s_max], breaking ties toward BOTTOM (Git default).
      if s_max > s_earliest {
        let mut best_s: usize = s_max
        let mut best_score: i64 = git_indent_score(h, offs, n_lines, s_max, buf) + git_indent_score(h, offs, n_lines, s_max + span, buf)
        let mut cand: usize = s_max
        while cand > s_earliest {
          cand = cand - 1usize
          let sc: i64 = git_indent_score(h, offs, n_lines, cand, buf) + git_indent_score(h, offs, n_lines, cand + span, buf)
          if sc < best_score {
            best_score = sc
            best_s = cand
          }
        }
        // Shift from current s_max back to best_s.
        let mut cur_s: usize = s_max
        let mut cur_e: usize = s_max + span
        while cur_s > best_s {
          cur_s = cur_s - 1usize
          cur_e = cur_e - 1usize
          if cur_s < keep.len() { keep[cur_s] = 0u8 }
          if cur_e < keep.len() { keep[cur_e] = 1u8 }
        }
        si = best_s + span
      } else {
        si = e_max
      }
    } else {
      si = si + 1usize
    }
  }
}

fn emit_unified_diff_mmap(
  path_a: &[u8], path_a_len: usize,
  ha: i64, a_off: &[u32], na: usize, a_keep: &[u8],
  path_b: &[u8], path_b_len: usize,
  hb: i64, b_off: &[u32], nb: usize, b_keep: &[u8],
  lbl_a: &[u8], lbl_a_len: usize, has_lbl_a: bool,
  lbl_b: &[u8], lbl_b_len: usize, has_lbl_b: bool,
  ctx: usize, line_buf: &mut [u8], git_mode: bool
) -> i32
  requires na <= a_keep.len()
  requires nb <= b_keep.len()
  requires na < a_off.len()
  requires nb < b_off.len()
  requires line_buf.len() >= 1usize
{
  region r {
    let mut out = alloc<u8>(8192usize) in r
    let mut pos = alloc<usize>(2usize) in r
    pos[1usize] = 0usize
    pos[0usize] = 0usize

    let mut ai0: usize = 0usize
    let mut bi0: usize = 0usize
    while ai0 < na && bi0 < nb && a_keep[ai0] != 0u8 && b_keep[bi0] != 0u8 {
      ai0 = ai0 + 1usize
      bi0 = bi0 + 1usize
    }
    if ai0 == na && bi0 == nb {
      return 0i32
    }

    if emit_unified_headers(out, pos, path_a, path_a_len, path_b, path_b_len,
                            lbl_a, lbl_a_len, has_lbl_a, lbl_b, lbl_b_len, has_lbl_b) != 0i32 {
      return 2i32
    }

    let max_gap: usize = ctx * 2usize
    let mut ai: usize = ai0
    let mut bi: usize = bi0

    while ai < na || bi < nb {
      while ai < na && bi < nb && a_keep[ai] != 0u8 && b_keep[bi] != 0u8 {
        ai = ai + 1usize
        bi = bi + 1usize
      }
      if ai == na && bi == nb { break }

      let lead: usize = if ai < bi { if ai > ctx { ctx } else { ai } } else { if bi > ctx { ctx } else { bi } }
      let a_start0: usize = ai - lead
      let b_start0: usize = bi - lead

      let mut sa: usize = ai
      let mut sb: usize = bi
      let mut last_a: usize = ai
      let mut last_b: usize = bi
      while sa < na || sb < nb {
        let mut chg: bool = false
        while sa < na && a_keep[sa] == 0u8 { sa = sa + 1usize; chg = true }
        while sb < nb && b_keep[sb] == 0u8 { sb = sb + 1usize; chg = true }
        if chg {
          last_a = sa
          last_b = sb
        }
        let mut eq: usize = 0usize
        while sa < na && sb < nb && a_keep[sa] != 0u8 && b_keep[sb] != 0u8 {
          sa = sa + 1usize
          sb = sb + 1usize
          eq = eq + 1usize
        }
        if (sa == na && sb == nb) || eq > max_gap {
          let trail: usize = if eq < ctx { eq } else { ctx }
          let a_end: usize = last_a + trail
          let b_end: usize = last_b + trail
          let a_cnt: usize = a_end - a_start0
          let b_cnt: usize = b_end - b_start0

          out_str(out, pos, "@@ -")
          emit_unified_range(out, pos, a_start0, a_cnt)
          out_str(out, pos, " +")
          emit_unified_range(out, pos, b_start0, b_cnt)
          out_str(out, pos, " @@")
          if git_mode {
            emit_git_hunk_func_ctx_mmap(out, pos, ha, a_off, a_start0, line_buf)
          }
          out_byte(out, pos, 10u8)

          let mut pa: usize = a_start0
          let mut pb: usize = b_start0
          while pa < ai {
            emit_line_mmap(out, pos, ha, a_off, pa, 32u8, line_buf)
            pa = pa + 1usize
            pb = pb + 1usize
          }
          while pa < a_end || pb < b_end {
            while pa < a_end && pa < na && a_keep[pa] == 0u8 {
              emit_line_mmap(out, pos, ha, a_off, pa, 45u8, line_buf)
              pa = pa + 1usize
            }
            while pb < b_end && pb < nb && b_keep[pb] == 0u8 {
              emit_line_mmap(out, pos, hb, b_off, pb, 43u8, line_buf)
              pb = pb + 1usize
            }
            if pa < a_end && pb < b_end {
              emit_line_mmap(out, pos, ha, a_off, pa, 32u8, line_buf)
              pa = pa + 1usize
              pb = pb + 1usize
            }
          }
          ai = a_end
          bi = b_end
          break
        }
      }
    }

    out_flush(out, pos)
    if pos[1usize] != 0usize { pos[1usize] as i32 } else { 1i32 }
  }
}

// ============================================================================
// 5. Real 3-Way Merge Engine (diff3 Hunk Merger + Conflict Markers)
// ============================================================================

// Extracts change hunks relative to base coordinates [bs..be) -> [ss..se).
fn extract_base_hunks(
  base_keep: &[u8], nb: usize,
  side_keep: &[u8], ns: usize,
  hb_s: &mut [usize], hb_e: &mut [usize],
  hs_s: &mut [usize], hs_e: &mut [usize]
) -> usize
  requires nb <= base_keep.len()
  requires ns <= side_keep.len()
{
  let mut i: usize = 0usize
  let mut j: usize = 0usize
  let mut nh: usize = 0usize
  while i < nb || j < ns {
    let i0: usize = i
    let j0: usize = j
    while i < nb && base_keep[i] == 0u8 { i = i + 1usize }
    while j < ns && side_keep[j] == 0u8 { j = j + 1usize }
    if i > i0 || j > j0 {
      hb_s[nh] = i0
      hb_e[nh] = i
      hs_s[nh] = j0
      hs_e[nh] = j
      nh = nh + 1usize
    }
    if i < nb && j < ns {
      i = i + 1usize
      j = j + 1usize
    }
  }
  nh
}

fn hunks_overlap(a_s: usize, a_e: usize, b_s: usize, b_e: usize) -> bool {
  if a_s == a_e && b_s == b_e {
    return a_s == b_s
  }
  if a_s == a_e {
    return a_s >= b_s && a_s <= b_e
  }
  if b_s == b_e {
    return b_s >= a_s && b_s <= a_e
  }
  a_s < b_e && b_s < a_e
}

fn mbuf_push_byte(dst: &mut [u8], pos: &mut [usize], b: u8)
  requires pos.len() >= 2usize
{
  let p: usize = pos[0usize]
  if p < dst.len() {
    dst[p] = b
    pos[0usize] = p + 1usize
  } else { pos[1usize] = 1usize }
}

fn mbuf_push_slice(dst: &mut [u8], pos: &mut [usize], src: &[u8], off: usize, len: usize)
  requires pos.len() >= 2usize
{
  let p: usize = pos[0usize]
  if len <= dst.len() - p {
    for i in 0usize..len {
      dst[p + i] = src[off + i]
    }
    pos[0usize] = p + len
  } else { pos[1usize] = 1usize }
}

fn mbuf_push_str(dst: &mut [u8], pos: &mut [usize], s: str)
  requires pos.len() >= 2usize
{
  let n: usize = s.len()
  for i in 0usize..n {
    mbuf_push_byte(dst, pos, str_byte(s, i))
  }
}

// Offsets index raw lines. The extra boundary represents the empty
// interval at EOF, including insertions into an empty file.
fn line_boundary(off: &[u32], count: usize, size: usize, line: usize) -> usize {
  if line == count { size } else { off[line] as usize }
}

fn emit_base_lines(
  merged: &mut [u8], mpos: &mut [usize],
  b_buf: &[u8], b_off: &[u32], cur_b: usize, stop_b: usize
) -> usize
  requires mpos.len() >= 2usize
{
  let mut c: usize = cur_b
  while c < stop_b && c + 1usize < b_off.len() {
    let bo: usize = b_off[c] as usize
    mbuf_push_slice(merged, mpos, b_buf, bo, (b_off[c + 1usize] as usize) - bo)
    c = c + 1usize
  }
  c
}

fn push_range_lines(
  merged: &mut [u8], mpos: &mut [usize],
  buf: &[u8], off: &[u32], s: usize, e: usize
)
  requires mpos.len() >= 2usize
{
  for k in s..e {
    if k + 1usize < off.len() {
      let o: usize = off[k] as usize
      mbuf_push_slice(merged, mpos, buf, o, (off[k + 1usize] as usize) - o)
    }
  }
}

fn run_three_way_merge(
  base_path: &[u8], base_plen: usize,
  ours_path: &[u8], ours_plen: usize,
  theirs_path: &[u8], theirs_plen: usize,
  out_path: &[u8], out_plen: usize,
  show_stats: bool
) -> i32 {
  let b_str: str = bytes_to_str(base_path, base_plen)
  let o_str: str = bytes_to_str(ours_path, ours_plen)
  let t_str: str = bytes_to_str(theirs_path, theirs_plen)

  let b_sz_i: i64 = safe_file_size_bytes(b_str)
  let o_sz_i: i64 = safe_file_size_bytes(o_str)
  let t_sz_i: i64 = safe_file_size_bytes(t_str)
  if b_sz_i < 0i64 || o_sz_i < 0i64 || t_sz_i < 0i64 {
    stderr_str("phase_diff: failed to open one or more merge input files\n")
    return 2i32
  }
  if b_sz_i > 4294967295i64 || o_sz_i > 4294967295i64 || t_sz_i > 4294967295i64 {
    stderr_str("phase_diff: merge input exceeds the 32-bit line index\n")
    return 2i32
  }
  let b_sz: usize = b_sz_i as usize
  let o_sz: usize = o_sz_i as usize
  let t_sz: usize = t_sz_i as usize

  region r {
    let mut b_buf = alloc<u8>(b_sz + 1usize) in r
    let mut o_buf = alloc<u8>(o_sz + 1usize) in r
    let mut t_buf = alloc<u8>(t_sz + 1usize) in r
    // One extra byte catches a growing file. A short read or a read
    // error must stop the merge before any destination is opened.
    if read_bytes(b_str, b_buf) != b_sz_i || read_bytes(o_str, o_buf) != o_sz_i ||
       read_bytes(t_str, t_buf) != t_sz_i {
      stderr_str("phase_diff: could not read all three files at their original sizes\n")
      return 2i32
    }

    if b_sz > b_buf.len() { return 2i32 }
    if o_sz > o_buf.len() { return 2i32 }
    if t_sz > t_buf.len() { return 2i32 }

    let nb: usize = count_file_lines(b_buf, b_sz)
    let no: usize = count_file_lines(o_buf, o_sz)
    let nt: usize = count_file_lines(t_buf, t_sz)

    let mut b_off = alloc<u32>(nb + 1usize) in r
    let mut o_off = alloc<u32>(no + 1usize) in r
    let mut t_off = alloc<u32>(nt + 1usize) in r
    if b_off.len() < 1usize { return 2i32 }
    if o_off.len() < 1usize { return 2i32 }
    if t_off.len() < 1usize { return 2i32 }

    let _ib = index_file_lines(b_buf, b_sz, b_off)
    let _io = index_file_lines(o_buf, o_sz, o_off)
    let _it = index_file_lines(t_buf, t_sz, t_off)

    // Diff 1: base -> ours
    let mut bk_o = alloc<u8>(if nb == 0usize { 1usize } else { nb }) in r
    let mut ok = alloc<u8>(if no == 0usize { 1usize } else { no }) in r
    if nb > bk_o.len() { return 2i32 }
    if no > ok.len() { return 2i32 }
    if nb >= b_off.len() { return 2i32 }
    if no >= o_off.len() { return 2i32 }
    let _m1 = compute_diff_keep(b_buf, b_off, nb, o_buf, o_off, no, bk_o, ok, MERGE_WORK_BUDGET)

    // Diff 2: base -> theirs
    let mut bk_t = alloc<u8>(if nb == 0usize { 1usize } else { nb }) in r
    let mut tk = alloc<u8>(if nt == 0usize { 1usize } else { nt }) in r
    if nb > bk_t.len() { return 2i32 }
    if nt > tk.len() { return 2i32 }
    if nt >= t_off.len() { return 2i32 }
    let _m2 = compute_diff_keep(b_buf, b_off, nb, t_buf, t_off, nt, bk_t, tk, MERGE_WORK_BUDGET)

    // Any two hunks have at least one kept base line between them.
    let max_h: usize = nb + 1usize
    let mut oh_bs = alloc<usize>(max_h) in r
    let mut oh_be = alloc<usize>(max_h) in r
    let mut oh_ss = alloc<usize>(max_h) in r
    let mut oh_se = alloc<usize>(max_h) in r
    let n_oh: usize = extract_base_hunks(bk_o, nb, ok, no, oh_bs, oh_be, oh_ss, oh_se)

    let mut th_bs = alloc<usize>(max_h) in r
    let mut th_be = alloc<usize>(max_h) in r
    let mut th_ss = alloc<usize>(max_h) in r
    let mut th_se = alloc<usize>(max_h) in r
    let n_th: usize = extract_base_hunks(bk_t, nb, tk, nt, th_bs, th_be, th_ss, th_se)

    let mut oi: usize = 0usize
    let mut ti: usize = 0usize
    let mut cur_b: usize = 0usize
    let mut clean_merges: usize = 0usize
    let mut conflicts: usize = 0usize

    let o_base: usize = find_basename_start(ours_path, ours_plen)
    let t_base: usize = find_basename_start(theirs_path, theirs_plen)

    // Every conflict consumes at least one hunk from each side.
    // Its three labels add 26 bytes plus the two basenames and at
    // most two missing final newlines. The three u32-sized inputs
    // and CLI path limits keep this bound within a 64-bit usize.
    let limit = if n_oh < n_th { n_oh } else { n_th }
    let labels = 28usize + (ours_plen - o_base) + (theirs_plen - t_base)
    let out_cap = b_sz + o_sz + t_sz + limit * labels
    let mut merged = alloc<u8>(out_cap + 1usize) in r
    let mut mpos = alloc<usize>(2usize) in r
    mpos[0usize] = 0usize
    mpos[1usize] = 0usize

    while oi < n_oh || ti < n_th {
      let has_o: bool = oi < n_oh
      let has_t: bool = ti < n_th
      let o_bs: usize = if has_o && oi < max_h { oh_bs[oi] } else { 0usize }
      let o_be: usize = if has_o && oi < max_h { oh_be[oi] } else { 0usize }
      let t_bs: usize = if has_t && ti < max_h { th_bs[ti] } else { 0usize }
      let t_be: usize = if has_t && ti < max_h { th_be[ti] } else { 0usize }
      let ov: bool = has_o && has_t && hunks_overlap(o_bs, o_be, t_bs, t_be)

      if has_o && (!has_t || (o_be < t_bs) || (o_be == t_bs && !ov && o_bs < t_bs)) {
        cur_b = emit_base_lines(merged, mpos, b_buf, b_off, cur_b, o_bs)
        if oi < max_h { push_range_lines(merged, mpos, o_buf, o_off, oh_ss[oi], oh_se[oi]) }
        cur_b = o_be
        oi = oi + 1usize
        clean_merges = clean_merges + 1usize
        continue
      }

      if has_t && (!has_o || (t_be < o_bs) || (t_be == o_bs && !ov && t_bs < o_bs)) {
        cur_b = emit_base_lines(merged, mpos, b_buf, b_off, cur_b, t_bs)
        if ti < max_h { push_range_lines(merged, mpos, t_buf, t_off, th_ss[ti], th_se[ti]) }
        cur_b = t_be
        ti = ti + 1usize
        clean_merges = clean_merges + 1usize
        continue
      }

      // Overlapping cluster of ours + theirs hunks
      let o_lo: usize = oi
      let t_lo: usize = ti
      let mut span_s: usize = if o_bs < t_bs { o_bs } else { t_bs }
      let mut span_e: usize = if o_be > t_be { o_be } else { t_be }
      oi = oi + 1usize
      ti = ti + 1usize

      let mut grew: bool = true
      while grew {
        grew = false
        while oi < n_oh && oi < max_h && hunks_overlap(oh_bs[oi], oh_be[oi], span_s, span_e) {
          let e_i: usize = oh_be[oi]
          if e_i > span_e { span_e = e_i }
          oi = oi + 1usize
          grew = true
        }
        while ti < n_th && ti < max_h && hunks_overlap(th_bs[ti], th_be[ti], span_s, span_e) {
          let e_i: usize = th_be[ti]
          if e_i > span_e { span_e = e_i }
          ti = ti + 1usize
          grew = true
        }
      }

      // Emit untouched base lines before cluster
      cur_b = emit_base_lines(merged, mpos, b_buf, b_off, cur_b, span_s)

      // Matching margins are unchanged on both sides. Project them
      // onto the first and last edit to get a contiguous byte range
      // in each original file, with no copies or temporary buffers.
      let o_first = oh_ss[o_lo] - (oh_bs[o_lo] - span_s)
      let t_first = th_ss[t_lo] - (th_bs[t_lo] - span_s)
      let o_end = oh_se[oi - 1usize] + (span_e - oh_be[oi - 1usize])
      let t_end = th_se[ti - 1usize] + (span_e - th_be[ti - 1usize])
      if o_first > o_end || t_first > t_end || o_end > no || t_end > nt {
        stderr_str("phase_diff: inconsistent merge range\n")
        return 2i32
      }
      let os = line_boundary(o_off, no, o_sz, o_first)
      let ts = line_boundary(t_off, nt, t_sz, t_first)
      let ol = line_boundary(o_off, no, o_sz, o_end) - os
      let tl = line_boundary(t_off, nt, t_sz, t_end) - ts
      if ol == tl && slice_bytes_eq(o_buf, os, t_buf, ts, ol) {
        mbuf_push_slice(merged, mpos, o_buf, os, ol)
        clean_merges = clean_merges + 1usize
      } else {
        conflicts = conflicts + 1usize
        mbuf_push_str(merged, mpos, "<<<<<<< ")
        mbuf_push_slice(merged, mpos, ours_path, o_base, ours_plen - o_base)
        mbuf_push_byte(merged, mpos, 10u8)
        mbuf_push_slice(merged, mpos, o_buf, os, ol)
        if ol > 0usize && o_buf[os + ol - 1usize] != 10u8 {
          mbuf_push_byte(merged, mpos, 10u8)
        }
        mbuf_push_str(merged, mpos, "=======\n")
        mbuf_push_slice(merged, mpos, t_buf, ts, tl)
        if tl > 0usize && t_buf[ts + tl - 1usize] != 10u8 {
          mbuf_push_byte(merged, mpos, 10u8)
        }
        mbuf_push_str(merged, mpos, ">>>>>>> ")
        mbuf_push_slice(merged, mpos, theirs_path, t_base, theirs_plen - t_base)
        mbuf_push_byte(merged, mpos, 10u8)
      }
      cur_b = span_e
    }

    // Remaining untouched base lines
    cur_b = emit_base_lines(merged, mpos, b_buf, b_off, cur_b, nb)

    if mpos[1usize] != 0usize {
      stderr_str("phase_diff: merged output did not fit, destination unchanged\n")
      return 2i32
    }
    let final_len: usize = mpos[0usize]
    if out_plen > 0usize {
      let op_str: str = bytes_to_str(out_path, out_plen)
      let wr: i64 = write_bytes(op_str, &merged[0usize..final_len])
      if wr != final_len as i64 {
        stderr_str("phase_diff: failed to write merged output file\n")
        return 2i32
      }
    } else {
      if final_len > 0usize {
        if write_stdout_bytes(&merged[0usize..final_len]) != final_len as i64 { return 2i32 }
      }
    }

    if out_plen > 0usize || show_stats {
      let mut tmp_o_out = alloc<u8>(256usize) in r
      let mut tmp_p = alloc<usize>(2usize) in r
      tmp_p[0usize] = 0usize
      tmp_p[1usize] = 0usize
      if conflicts == 0usize {
        out_str(tmp_o_out, tmp_p, "MERGE CLEAN clean_hunks=")
      } else {
        out_str(tmp_o_out, tmp_p, "MERGE CONFLICT clean_hunks=")
      }
      out_u64(tmp_o_out, tmp_p, clean_merges as u64)
      out_str(tmp_o_out, tmp_p, " conflicts=")
      out_u64(tmp_o_out, tmp_p, conflicts as u64)
      out_str(tmp_o_out, tmp_p, " bytes=")
      out_u64(tmp_o_out, tmp_p, final_len as u64)
      out_byte(tmp_o_out, tmp_p, 10u8)
      let _ws: i64 = write_stderr_bytes(&tmp_o_out[0usize..tmp_p[0usize]])
    }

    if conflicts > 0usize { 1i32 } else { 0i32 }
  }
}

// ============================================================================
// 6. Side-by-Side Row Pairing & Intraline Diff Span Computation
// ============================================================================

// Computes common prefix and common suffix lengths between two display lines
// so both ANSI and PNG renderers highlight the exact changed substring!
copy struct IntraSpan {
  pref: usize,
  a_end: usize,
  b_end: usize,
}

fn compute_intraline(a: &[u8], a_off: usize, a_len: usize, b: &[u8], b_off: usize, b_len: usize) -> IntraSpan {
  let min_l: usize = if a_len < b_len { a_len } else { b_len }
  let mut p: usize = 0usize
  while p < min_l && a[a_off + p] == b[b_off + p] {
    p = p + 1usize
  }
  let mut s: usize = 0usize
  let rem: usize = min_l - p
  while s < rem && a[a_off + a_len - 1usize - s] == b[b_off + b_len - 1usize - s] {
    s = s + 1usize
  }
  IntraSpan(p, a_len - s, b_len - s)
}

fn is_blank_line(buf: &[u8], off: usize, rlen: usize) -> bool {
  let dl: usize = raw_line_disp_len(buf, off, rlen)
  for i in 0usize..dl {
    let ch: u8 = buf[off + i]
    if ch != 32u8 && ch != 9u8 { return false }
  }
  true
}

// Side-by-side display row kinds:
//   0 = context / equal (left = a_idx, right = b_idx)
//   1 = deleted only   (left = a_idx, right = NONE)
//   2 = added only     (left = NONE,  right = b_idx)
//   3 = modified pair  (left = a_idx, right = b_idx)
//   4 = hunk separator (left = a_start1, right = b_start1)
fn is_blank_op_line(buf: &[u8], off: &[u32], op_arr: &[u32], idx: usize) -> bool {
  if idx >= op_arr.len() { return false }
  let li: usize = op_arr[idx] as usize
  if li + 1usize >= off.len() { return false }
  let o: usize = off[li] as usize
  is_blank_line(buf, o, (off[li + 1usize] as usize) - o)
}

fn push_sbs_row(
  r_kind: &mut [u8], r_a: &mut [usize], r_b: &mut [usize],
  r_cnt_a: &mut [usize], r_cnt_b: &mut [usize],
  nr: usize, max_rows: usize,
  kind: u8, a: usize, b: usize, ca: usize, cb: usize
) -> usize
  requires max_rows <= r_kind.len()
  requires max_rows <= r_a.len()
  requires max_rows <= r_b.len()
  requires max_rows <= r_cnt_a.len()
  requires max_rows <= r_cnt_b.len()
{
  if nr < max_rows {
    r_kind[nr] = kind
    r_a[nr] = a
    r_b[nr] = b
    r_cnt_a[nr] = ca
    r_cnt_b[nr] = cb
    return nr + 1usize
  }
  nr
}

fn build_sbs_rows(
  a_buf: &[u8], a_off: &[u32],
  b_buf: &[u8], b_off: &[u32],
  op: &[u8], op_a: &[u32], op_b: &[u32], n_ops: usize,
  ctx: usize,
  r_kind: &mut [u8], r_a: &mut [usize], r_b: &mut [usize],
  r_cnt_a: &mut [usize], r_cnt_b: &mut [usize],
  max_rows: usize
) -> usize
  requires n_ops <= op.len()
  requires n_ops <= op_a.len()
  requires n_ops <= op_b.len()
  requires max_rows <= r_kind.len()
  requires max_rows <= r_a.len()
  requires max_rows <= r_b.len()
  requires max_rows <= r_cnt_a.len()
  requires max_rows <= r_cnt_b.len()
{
  let mut nr: usize = 0usize
  let mut idx: usize = 0usize
  while idx < n_ops && op[idx] == 0u8 { idx = idx + 1usize }
  if idx == n_ops {
    // Identical files: emit first few context lines so viewer sees file is identical
    let lim: usize = if n_ops < 16usize { n_ops } else { 16usize }
    for k in 0usize..lim {
      nr = push_sbs_row(r_kind, r_a, r_b, r_cnt_a, r_cnt_b, nr, max_rows, 0u8, op_a[k] as usize, op_b[k] as usize, 0usize, 0usize)
    }
    return nr
  }

  while idx < n_ops {
    let h_start: usize = if idx > ctx { idx - ctx } else { 0usize }
    let mut h_end: usize = idx + 1usize
    let mut last_chg: usize = idx
    let mut scan: usize = idx + 1usize
    while scan < n_ops {
      if op[scan] != 0u8 {
        last_chg = scan
        h_end = scan + 1usize
        scan = scan + 1usize
      } else {
        let eq_s: usize = scan
        while scan < n_ops && op[scan] == 0u8 { scan = scan + 1usize }
        let eq_l: usize = scan - eq_s
        if scan < n_ops && eq_l <= ctx * 2usize {
          continue
        } else {
          let tr: usize = if eq_l < ctx { eq_l } else { ctx }
          h_end = last_chg + 1usize + tr
          break
        }
      }
    }
    if h_end > n_ops { h_end = n_ops }

    // Count lines for hunk banner
    let mut ac: usize = 0usize
    let mut bc: usize = 0usize
    for k in h_start..h_end {
      if op[k] == 0u8 { ac = ac + 1usize; bc = bc + 1usize }
      else if op[k] == 1u8 { ac = ac + 1usize }
      else { bc = bc + 1usize }
    }
    nr = push_sbs_row(r_kind, r_a, r_b, r_cnt_a, r_cnt_b, nr, max_rows, 4u8, (op_a[h_start] as usize) + 1usize, (op_b[h_start] as usize) + 1usize, ac, bc)

    let mut k: usize = h_start
    while k < h_end {
      let cur_op: u8 = if k < n_ops { op[k] } else { 0u8 }
      if cur_op == 0u8 {
        if k < n_ops {
          nr = push_sbs_row(r_kind, r_a, r_b, r_cnt_a, r_cnt_b, nr, max_rows, 0u8, op_a[k] as usize, op_b[k] as usize, 0usize, 0usize)
        }
        k = k + 1usize
      } else {
        let mut d_lo: usize = k
        while k < h_end && k < n_ops && op[k] == 1u8 { k = k + 1usize }
        let d_hi: usize = k
        let mut i_lo: usize = k
        while k < h_end && k < n_ops && op[k] == 2u8 { k = k + 1usize }
        let i_hi: usize = k

        while d_lo < d_hi && i_lo < i_hi && (d_hi - d_lo) > (i_hi - i_lo) {
          if is_blank_op_line(a_buf, a_off, op_a, d_lo) && !is_blank_op_line(b_buf, b_off, op_b, i_lo) {
            nr = push_sbs_row(r_kind, r_a, r_b, r_cnt_a, r_cnt_b, nr, max_rows, 1u8, op_a[d_lo] as usize, 0usize, 0usize, 0usize)
            d_lo = d_lo + 1usize
          } else {
            break
          }
        }
        while d_lo < d_hi && i_lo < i_hi && (i_hi - i_lo) > (d_hi - d_lo) {
          if is_blank_op_line(b_buf, b_off, op_b, i_lo) && !is_blank_op_line(a_buf, a_off, op_a, d_lo) {
            nr = push_sbs_row(r_kind, r_a, r_b, r_cnt_a, r_cnt_b, nr, max_rows, 2u8, 0usize, op_b[i_lo] as usize, 0usize, 0usize)
            i_lo = i_lo + 1usize
          } else {
            break
          }
        }

        let nd: usize = d_hi - d_lo
        let ni: usize = i_hi - i_lo
        let pairs: usize = if nd > ni { nd } else { ni }
        for p in 0usize..pairs {
          if nr >= max_rows { break }
          if p < nd && p < ni {
            nr = push_sbs_row(r_kind, r_a, r_b, r_cnt_a, r_cnt_b, nr, max_rows, 3u8, op_a[d_lo + p] as usize, op_b[i_lo + p] as usize, 0usize, 0usize)
          } else if p < nd {
            nr = push_sbs_row(r_kind, r_a, r_b, r_cnt_a, r_cnt_b, nr, max_rows, 1u8, op_a[d_lo + p] as usize, 0usize, 0usize, 0usize)
          } else {
            nr = push_sbs_row(r_kind, r_a, r_b, r_cnt_a, r_cnt_b, nr, max_rows, 2u8, 0usize, op_b[i_lo + p] as usize, 0usize, 0usize)
          }
        }
      }
    }

    idx = h_end
    while idx < n_ops && op[idx] == 0u8 { idx = idx + 1usize }
  }
  nr
}

// ============================================================================
// 7. Phase Quantum Side-by-Side ANSI Terminal Renderer (--side-by-side)
// ============================================================================

fn out_repeat_byte(out: &mut [u8], pos: &mut [usize], b: u8, n: usize)
  requires pos.len() >= 2usize
{
  for _i in 0usize..n { out_byte(out, pos, b) }
}

fn out_repeat_horiz(out: &mut [u8], pos: &mut [usize], n: usize, color: bool)
  requires pos.len() >= 2usize
{
  for _i in 0usize..n {
    if color {
      out_utf8_3(out, pos, 226u8, 148u8, 128u8) // U+2500
    } else {
      out_byte(out, pos, 45u8)
    }
  }
}

fn out_code_cell(
  out: &mut [u8], pos: &mut [usize],
  src: &[u8], off: usize, len: usize,
  cell_w: usize,
  hl_start: usize, hl_end: usize,
  color: bool,
  fg_r: u64, fg_g: u64, fg_b: u64,
  bg_r: u64, bg_g: u64, bg_b: u64,
  hi_bg_r: u64, hi_bg_g: u64, hi_bg_b: u64
)
  requires pos.len() >= 2usize
{
  let mut col: usize = 0usize
  let mut in_hi: bool = false
  if color {
    out_ansi_bg(out, pos, bg_r, bg_g, bg_b)
    out_ansi_fg(out, pos, fg_r, fg_g, fg_b)
  }
  for i in 0usize..len {
    if col >= cell_w { break }
    let want_hi: bool = color && (i >= hl_start && i < hl_end)
    if want_hi != in_hi {
      if want_hi {
        out_ansi_bg(out, pos, hi_bg_r, hi_bg_g, hi_bg_b)
        out_ansi_fg(out, pos, 248u64, 250u64, 252u64)
      } else {
        out_ansi_bg(out, pos, bg_r, bg_g, bg_b)
        out_ansi_fg(out, pos, fg_r, fg_g, fg_b)
      }
      in_hi = want_hi
    }
    let ch: u8 = src[off + i]
    if ch == 9u8 {
      // Expand tab to 2 spaces cleanly
      let sp: usize = if col + 2usize <= cell_w { 2usize } else { cell_w - col }
      out_repeat_byte(out, pos, 32u8, sp)
      col = col + sp
    } else if ch >= 32u8 && ch <= 126u8 {
      out_byte(out, pos, ch)
      col = col + 1usize
    } else {
      out_byte(out, pos, 46u8)
      col = col + 1usize
    }
  }
  if in_hi && color {
    out_ansi_bg(out, pos, bg_r, bg_g, bg_b)
  }
  if col < cell_w {
    out_repeat_byte(out, pos, 32u8, cell_w - col)
  }
  if color {
    out_ansi_reset(out, pos)
  }
}

fn emit_side_by_side_ansi(
  path_a: &[u8], path_a_len: usize,
  a_buf: &[u8], a_off: &[u32],
  path_b: &[u8], path_b_len: usize,
  b_buf: &[u8], b_off: &[u32],
  op: &[u8], op_a: &[u32], op_b: &[u32], n_ops: usize,
  ctx: usize, width_in: usize, color: bool,
  added: usize, deleted: usize, changed: usize, hunks: usize
) -> i32
  requires n_ops <= op.len()
  requires n_ops <= op_a.len()
  requires n_ops <= op_b.len()
{
  let total_w: usize = if width_in < 76usize { 76usize } else { width_in }
  // Layout: [left border 1][lno 4][sp 1][mark 1][sp 1][code cell_w][div 3][lno 4][sp 1][mark 1][sp 1][code cell_w][right border 1]
  // Overhead = 1 + 8 + 3 + 8 + 1 = 21
  let cell_w: usize = (total_w - 21usize) / 2usize
  let inner_w: usize = 8usize + cell_w + 3usize + 8usize + cell_w

  region r {
    let max_rows: usize = n_ops + 64usize
    let mut rk = alloc<u8>(max_rows) in r
    let mut ra = alloc<usize>(max_rows) in r
    let mut rb = alloc<usize>(max_rows) in r
    let mut rca = alloc<usize>(max_rows) in r
    let mut rcb = alloc<usize>(max_rows) in r
    let nr: usize = build_sbs_rows(a_buf, a_off, b_buf, b_off, op, op_a, op_b, n_ops, ctx, rk, ra, rb, rca, rcb, max_rows)

    let mut out = alloc<u8>(65536usize) in r
    let mut pos = alloc<usize>(2usize) in r
    pos[1usize] = 0usize
    pos[0usize] = 0usize

    // Top border
    if color { out_ansi_bg(out, pos, 7u64, 9u64, 19u64); out_ansi_fg(out, pos, 37u64, 99u64, 235u64) }
    if color { out_utf8_3(out, pos, 226u8, 149u8, 173u8) } else { out_byte(out, pos, 43u8) } // U+256D
    out_repeat_horiz(out, pos, inner_w, color)
    if color { out_utf8_3(out, pos, 226u8, 149u8, 174u8); out_ansi_reset(out, pos) } else { out_byte(out, pos, 43u8) } // U+256E
    out_byte(out, pos, 10u8)

    // Title banner (2-3 plain everyday ideas)
    if color { out_ansi_bg(out, pos, 14u64, 20u64, 42u64); out_ansi_fg(out, pos, 37u64, 99u64, 235u64); out_utf8_3(out, pos, 226u8, 148u8, 130u8) } else { out_byte(out, pos, 124u8) }
    if color { out_ansi_bold(out, pos); out_ansi_fg(out, pos, 34u64, 211u64, 238u64) }
    out_str(out, pos, " PHASE DIFF ")
    if color { out_ansi_reset(out, pos); out_ansi_bg(out, pos, 14u64, 20u64, 42u64); out_ansi_fg(out, pos, 168u64, 85u64, 247u64) }
    out_str(out, pos, "| Myers O(ND) Side-by-Side  ")
    if color { out_ansi_fg(out, pos, 34u64, 211u64, 238u64) }
    out_str(out, pos, "+")
    out_u64(out, pos, added as u64)
    if color { out_ansi_fg(out, pos, 168u64, 85u64, 247u64) }
    out_str(out, pos, " -")
    out_u64(out, pos, deleted as u64)
    if color { out_ansi_fg(out, pos, 245u64, 158u64, 11u64) }
    out_str(out, pos, " ~")
    out_u64(out, pos, changed as u64)
    if color { out_ansi_fg(out, pos, 148u64, 163u64, 184u64) }
    out_str(out, pos, "  hunks=")
    out_u64(out, pos, hunks as u64)
    out_str(out, pos, " ")
    if color { out_ansi_reset(out, pos) }
    out_byte(out, pos, 10u8)

    // Column header: OLD vs NEW basenames
    let ba: usize = find_basename_start(path_a, path_a_len)
    let bb: usize = find_basename_start(path_b, path_b_len)
    let na_name: usize = path_a_len - ba
    let nb_name: usize = path_b_len - bb
    let pane_w: usize = 8usize + cell_w

    if color { out_ansi_bg(out, pos, 11u64, 16u64, 34u64); out_ansi_fg(out, pos, 37u64, 99u64, 235u64); out_utf8_3(out, pos, 226u8, 148u8, 130u8); out_ansi_fg(out, pos, 192u64, 132u64, 252u64) } else { out_byte(out, pos, 124u8) }
    out_str(out, pos, " OLD: ")
    let show_a: usize = if na_name + 6usize > pane_w { pane_w - 6usize } else { na_name }
    out_slice(out, pos, path_a, ba, show_a)
    if pane_w > 6usize + show_a { out_repeat_byte(out, pos, 32u8, pane_w - 6usize - show_a) }
    if color { out_ansi_fg(out, pos, 37u64, 99u64, 235u64); out_str(out, pos, " "); out_utf8_3(out, pos, 226u8, 148u8, 130u8); out_str(out, pos, " "); out_ansi_fg(out, pos, 34u64, 211u64, 238u64) } else { out_str(out, pos, " | ") }
    out_str(out, pos, " NEW: ")
    let show_b: usize = if nb_name + 6usize > pane_w { pane_w - 6usize } else { nb_name }
    out_slice(out, pos, path_b, bb, show_b)
    if pane_w > 6usize + show_b { out_repeat_byte(out, pos, 32u8, pane_w - 6usize - show_b) }
    if color { out_ansi_fg(out, pos, 37u64, 99u64, 235u64); out_utf8_3(out, pos, 226u8, 148u8, 130u8); out_ansi_reset(out, pos) } else { out_byte(out, pos, 124u8) }
    out_byte(out, pos, 10u8)

    // Divider
    if color { out_ansi_bg(out, pos, 7u64, 9u64, 19u64); out_ansi_fg(out, pos, 37u64, 99u64, 235u64); out_utf8_3(out, pos, 226u8, 148u8, 156u8) } else { out_byte(out, pos, 43u8) }
    out_repeat_horiz(out, pos, pane_w, color)
    if color { out_repeat_horiz(out, pos, 1usize, true); out_utf8_3(out, pos, 226u8, 148u8, 172u8); out_repeat_horiz(out, pos, 1usize, true) } else { out_str(out, pos, "-+-") }
    out_repeat_horiz(out, pos, pane_w, color)
    if color { out_utf8_3(out, pos, 226u8, 148u8, 164u8); out_ansi_reset(out, pos) } else { out_byte(out, pos, 43u8) }
    out_byte(out, pos, 10u8)

    // Rows
    for ri in 0usize..nr {
      let kind: u8 = rk[ri]
      let ia: usize = ra[ri]
      let ib: usize = rb[ri]
      if kind == 4u8 {
        if color { out_ansi_bg(out, pos, 19u64, 34u64, 74u64); out_ansi_fg(out, pos, 37u64, 99u64, 235u64); out_utf8_3(out, pos, 226u8, 148u8, 130u8); out_ansi_fg(out, pos, 245u64, 158u64, 11u64) } else { out_byte(out, pos, 124u8) }
        out_str(out, pos, " @@ -")
        out_u64(out, pos, ia as u64)
        out_byte(out, pos, 44u8)
        out_u64(out, pos, rca[ri] as u64)
        out_str(out, pos, " +")
        out_u64(out, pos, ib as u64)
        out_byte(out, pos, 44u8)
        out_u64(out, pos, rcb[ri] as u64)
        out_str(out, pos, " @@")
        if color { out_ansi_reset(out, pos) }
        out_byte(out, pos, 10u8)
        continue
      }

      let ao: usize = if ia < a_off.len() { a_off[ia] as usize } else { 0usize }
      let a_dl: usize = if ia + 1usize < a_off.len() { raw_line_disp_len(a_buf, ao, (a_off[ia + 1usize] as usize) - ao) } else { 0usize }
      let bo: usize = if ib < b_off.len() { b_off[ib] as usize } else { 0usize }
      let b_dl: usize = if ib + 1usize < b_off.len() { raw_line_disp_len(b_buf, bo, (b_off[ib + 1usize] as usize) - bo) } else { 0usize }

      // Compute intraline span for modified pairs
      let mut a_hl_s: usize = 0usize
      let mut a_hl_e: usize = 0usize
      let mut b_hl_s: usize = 0usize
      let mut b_hl_e: usize = 0usize
      if kind == 3u8 {
        let sp: IntraSpan = compute_intraline(a_buf, ao, a_dl, b_buf, bo, b_dl)
        a_hl_s = sp.pref; a_hl_e = sp.a_end
        b_hl_s = sp.pref; b_hl_e = sp.b_end
      }

      // Left border
      if color { out_ansi_bg(out, pos, 7u64, 9u64, 19u64); out_ansi_fg(out, pos, 37u64, 99u64, 235u64); out_utf8_3(out, pos, 226u8, 148u8, 130u8) } else { out_byte(out, pos, 124u8) }

      // Left pane
      if kind == 0u8 {
        if color { out_ansi_bg(out, pos, 7u64, 9u64, 19u64); out_ansi_fg(out, pos, 100u64, 116u64, 139u64) }
        out_u64_pad(out, pos, (ia + 1usize) as u64, 4usize)
        out_str(out, pos, "    ")
        out_code_cell(out, pos, a_buf, ao, a_dl, cell_w, 0usize, 0usize, color, 148u64, 163u64, 184u64, 7u64, 9u64, 19u64, 7u64, 9u64, 19u64)
      } else if kind == 1u8 || kind == 3u8 {
        if color { out_ansi_bg(out, pos, 33u64, 16u64, 56u64); out_ansi_fg(out, pos, 168u64, 85u64, 247u64) }
        out_u64_pad(out, pos, (ia + 1usize) as u64, 4usize)
        if kind == 3u8 {
          if color { out_ansi_fg(out, pos, 245u64, 158u64, 11u64) }
          out_str(out, pos, " ~  ")
        } else {
          out_str(out, pos, " -  ")
        }
        out_code_cell(out, pos, a_buf, ao, a_dl, cell_w, a_hl_s, a_hl_e, color, 233u64, 213u64, 255u64, 33u64, 16u64, 56u64, 109u64, 40u64, 217u64)
      } else {
        if color { out_ansi_bg(out, pos, 10u64, 13u64, 24u64) }
        out_repeat_byte(out, pos, 32u8, pane_w)
        if color { out_ansi_reset(out, pos) }
      }

      // Center divider
      if color { out_ansi_bg(out, pos, 7u64, 9u64, 19u64); out_ansi_fg(out, pos, 37u64, 99u64, 235u64); out_str(out, pos, " "); out_utf8_3(out, pos, 226u8, 148u8, 130u8); out_str(out, pos, " ") } else { out_str(out, pos, " | ") }

      // Right pane
      if kind == 0u8 {
        if color { out_ansi_bg(out, pos, 7u64, 9u64, 19u64); out_ansi_fg(out, pos, 100u64, 116u64, 139u64) }
        out_u64_pad(out, pos, (ib + 1usize) as u64, 4usize)
        out_str(out, pos, "    ")
        out_code_cell(out, pos, b_buf, bo, b_dl, cell_w, 0usize, 0usize, color, 148u64, 163u64, 184u64, 7u64, 9u64, 19u64, 7u64, 9u64, 19u64)
      } else if kind == 2u8 || kind == 3u8 {
        if color { out_ansi_bg(out, pos, 9u64, 36u64, 52u64); out_ansi_fg(out, pos, 34u64, 211u64, 238u64) }
        out_u64_pad(out, pos, (ib + 1usize) as u64, 4usize)
        if kind == 3u8 {
          if color { out_ansi_fg(out, pos, 245u64, 158u64, 11u64) }
          out_str(out, pos, " ~  ")
        } else {
          out_str(out, pos, " +  ")
        }
        out_code_cell(out, pos, b_buf, bo, b_dl, cell_w, b_hl_s, b_hl_e, color, 207u64, 250u64, 254u64, 9u64, 36u64, 52u64, 8u64, 145u64, 178u64)
      } else {
        if color { out_ansi_bg(out, pos, 10u64, 13u64, 24u64) }
        out_repeat_byte(out, pos, 32u8, pane_w)
        if color { out_ansi_reset(out, pos) }
      }

      // Right border
      if color { out_ansi_bg(out, pos, 7u64, 9u64, 19u64); out_ansi_fg(out, pos, 37u64, 99u64, 235u64); out_utf8_3(out, pos, 226u8, 148u8, 130u8); out_ansi_reset(out, pos) } else { out_byte(out, pos, 124u8) }
      out_byte(out, pos, 10u8)
    }

    // Bottom border
    if color { out_ansi_bg(out, pos, 7u64, 9u64, 19u64); out_ansi_fg(out, pos, 37u64, 99u64, 235u64); out_utf8_3(out, pos, 226u8, 149u8, 176u8) } else { out_byte(out, pos, 43u8) }
    out_repeat_horiz(out, pos, inner_w, color)
    if color { out_utf8_3(out, pos, 226u8, 149u8, 175u8); out_ansi_reset(out, pos) } else { out_byte(out, pos, 43u8) }
    out_byte(out, pos, 10u8)

    out_flush(out, pos)
    pos[1usize] as i32
  }
}

// ============================================================================
// 8. Pure-Phase Graphics Primitives, Full-ASCII 5x7 Font & DEFLATE PNG Encoder
// ============================================================================

#inline
fn pack_rgba(r: u32, g: u32, b: u32, a: u32) -> u32 {
  (r & 255u32) | ((g & 255u32) << 8u32) | ((b & 255u32) << 16u32) | ((a & 255u32) << 24u32)
}

#inline
fn clamp_f64(v: f64, lo: f64, hi: f64) -> f64 {
  if v < lo { lo } else if v > hi { hi } else { v }
}

#inline
fn clamp_i32(v: i32, lo: i32, hi: i32) -> i32 {
  if v < lo { lo } else if v > hi { hi } else { v }
}

#inline
fn blend_px(fb: &mut [u32], w: usize, h: usize, x: i32, y: i32, r: u32, g: u32, b: u32, a: u32) {
  if x < 0i32 || y < 0i32 || (x as usize) >= w || (y as usize) >= h || a == 0u32 { return }
  let idx: usize = (y as usize) * w + (x as usize)
  if a >= 255u32 {
    fb[idx] = pack_rgba(r, g, b, 255u32)
    return
  }
  let dst: u32 = fb[idx]
  let dr: u32 = dst & 255u32
  let dg: u32 = (dst >> 8u32) & 255u32
  let db: u32 = (dst >> 16u32) & 255u32
  let inv: u32 = 255u32 - a
  let nr: u32 = (r * a + dr * inv + 127u32) / 255u32
  let ng: u32 = (g * a + dg * inv + 127u32) / 255u32
  let nb: u32 = (b * a + db * inv + 127u32) / 255u32
  fb[idx] = pack_rgba(nr, ng, nb, 255u32)
}

fn draw_rect(fb: &mut [u32], w: usize, h: usize, x0: i32, y0: i32, rw: i32, rh: i32, r: u32, g: u32, b: u32, a: u32) {
  let xs: i32 = clamp_i32(x0, 0i32, w as i32)
  let xe: i32 = clamp_i32(x0 + rw, 0i32, w as i32)
  let ys: i32 = clamp_i32(y0, 0i32, h as i32)
  let ye: i32 = clamp_i32(y0 + rh, 0i32, h as i32)
  let mut y: i32 = ys
  while y < ye {
    let mut x: i32 = xs
    while x < xe {
      blend_px(fb, w, h, x, y, r, g, b, a)
      x = x + 1i32
    }
    y = y + 1i32
  }
}

fn sd_round_rect(px: f64, py: f64, cx: f64, cy: f64, hw: f64, hh: f64, rad: f64) -> f64 {
  let qx: f64 = fabs(px - cx) - (hw - rad)
  let qy: f64 = fabs(py - cy) - (hh - rad)
  let mx: f64 = if qx > 0.0 { qx } else { 0.0 }
  let my: f64 = if qy > 0.0 { qy } else { 0.0 }
  let out_d: f64 = sqrt(mx * mx + my * my)
  let in_m: f64 = if qx > qy { qx } else { qy }
  let in_d: f64 = if in_m < 0.0 { in_m } else { 0.0 }
  out_d + in_d - rad
}

fn draw_round_rect(fb: &mut [u32], w: usize, h: usize, x0: f64, y0: f64, rw: f64, rh: f64, rad: f64, r: u32, g: u32, b: u32, a: u32) {
  let cx: f64 = x0 + rw * 0.5
  let cy: f64 = y0 + rh * 0.5
  let hw: f64 = rw * 0.5
  let hh: f64 = rh * 0.5
  let xs: i32 = clamp_i32(floor(x0 - 1.0) as i32, 0i32, w as i32)
  let xe: i32 = clamp_i32(ceil(x0 + rw + 1.0) as i32, 0i32, w as i32)
  let ys: i32 = clamp_i32(floor(y0 - 1.0) as i32, 0i32, h as i32)
  let ye: i32 = clamp_i32(ceil(y0 + rh + 1.0) as i32, 0i32, h as i32)
  let mut py: i32 = ys
  while py < ye {
    let fy: f64 = (py as f64) + 0.5
    let mut px: i32 = xs
    while px < xe {
      let fx: f64 = (px as f64) + 0.5
      let d: f64 = sd_round_rect(fx, fy, cx, cy, hw, hh, rad)
      if d < 0.5 {
        let cov: f64 = clamp_f64(0.5 - d, 0.0, 1.0)
        let eff_a: u32 = ((a as f64) * cov + 0.5) as u32
        blend_px(fb, w, h, px, py, r, g, b, eff_a)
      }
      px = px + 1i32
    }
    py = py + 1i32
  }
}

fn draw_round_border(fb: &mut [u32], w: usize, h: usize, x0: f64, y0: f64, rw: f64, rh: f64, rad: f64, thick: f64, r: u32, g: u32, b: u32, a: u32) {
  let cx: f64 = x0 + rw * 0.5
  let cy: f64 = y0 + rh * 0.5
  let hw: f64 = rw * 0.5
  let hh: f64 = rh * 0.5
  let xs: i32 = clamp_i32(floor(x0 - thick - 1.0) as i32, 0i32, w as i32)
  let xe: i32 = clamp_i32(ceil(x0 + rw + thick + 1.0) as i32, 0i32, w as i32)
  let ys: i32 = clamp_i32(floor(y0 - thick - 1.0) as i32, 0i32, h as i32)
  let ye: i32 = clamp_i32(ceil(y0 + rh + thick + 1.0) as i32, 0i32, h as i32)
  let half_t: f64 = thick * 0.5
  let mut py: i32 = ys
  while py < ye {
    let fy: f64 = (py as f64) + 0.5
    let mut px: i32 = xs
    while px < xe {
      let fx: f64 = (px as f64) + 0.5
      let d: f64 = fabs(sd_round_rect(fx, fy, cx, cy, hw, hh, rad)) - half_t
      if d < 0.5 {
        let cov: f64 = clamp_f64(0.5 - d, 0.0, 1.0)
        let eff_a: u32 = ((a as f64) * cov + 0.5) as u32
        blend_px(fb, w, h, px, py, r, g, b, eff_a)
      }
      px = px + 1i32
    }
    py = py + 1i32
  }
}

fn draw_radial_glow(fb: &mut [u32], w: usize, h: usize, cx: f64, cy: f64, rad: f64, r: u32, g: u32, b: u32, max_a: u32) {
  let xs: i32 = clamp_i32(floor(cx - rad) as i32, 0i32, w as i32)
  let xe: i32 = clamp_i32(ceil(cx + rad) as i32, 0i32, w as i32)
  let ys: i32 = clamp_i32(floor(cy - rad) as i32, 0i32, h as i32)
  let ye: i32 = clamp_i32(ceil(cy + rad) as i32, 0i32, h as i32)
  let inv_r: f64 = 1.0 / rad
  let mut py: i32 = ys
  while py < ye {
    let dy: f64 = ((py as f64) + 0.5) - cy
    let mut px: i32 = xs
    while px < xe {
      let dx: f64 = ((px as f64) + 0.5) - cx
      let t: f64 = sqrt(dx * dx + dy * dy) * inv_r
      if t < 1.0 {
        let fall: f64 = (1.0 - t) * (1.0 - t)
        let eff_a: u32 = ((max_a as f64) * fall) as u32
        blend_px(fb, w, h, px, py, r, g, b, eff_a)
      }
      px = px + 1i32
    }
    py = py + 1i32
  }
}

// 95-glyph full printable ASCII (32..126) 5x7 crisp bitmap font
fn init_font_5x7(t: &mut [u64])
  requires t.len() >= 95usize
{
  t[0usize] = 0u64; t[1usize] = 4299296900u64; t[2usize] = 330u64
  t[3usize] = 368389098u64; t[4usize] = 5307322852u64; t[5usize] = 224662361u64
  t[6usize] = 15655580236u64; t[7usize] = 132u64; t[8usize] = 2290360450u64
  t[9usize] = 8726317192u64; t[10usize] = 340758848u64; t[11usize] = 139432064u64
  t[12usize] = 8728346624u64; t[13usize] = 1015808u64; t[14usize] = 4429185024u64
  t[15usize] = 17456826433u64; t[16usize] = 15629733422u64; t[17usize] = 15170933124u64
  t[18usize] = 33831454254u64; t[19usize] = 15604057646u64; t[20usize] = 2247698626u64
  t[21usize] = 15603923487u64; t[22usize] = 15621224974u64; t[23usize] = 8866891839u64
  t[24usize] = 15621113390u64; t[25usize] = 15101052462u64; t[26usize] = 138416256u64
  t[27usize] = 8728350848u64; t[28usize] = 2290622594u64; t[29usize] = 32537600u64
  t[30usize] = 8726284424u64; t[31usize] = 4299359790u64; t[32usize] = 15594085934u64
  t[33usize] = 18842895918u64; t[34usize] = 32801506878u64; t[35usize] = 15620129326u64
  t[36usize] = 32801080894u64; t[37usize] = 33840644639u64; t[38usize] = 17734517279u64
  t[39usize] = 15621407278u64; t[40usize] = 18842895921u64; t[41usize] = 15170932878u64
  t[42usize] = 13507823687u64; t[43usize] = 18879369809u64; t[44usize] = 33840185872u64
  t[45usize] = 18842572657u64; t[46usize] = 18842507057u64; t[47usize] = 15621211694u64
  t[48usize] = 17734518334u64; t[49usize] = 14585218606u64; t[50usize] = 18879563326u64
  t[51usize] = 32247333391u64; t[52usize] = 4433514655u64; t[53usize] = 15621211697u64
  t[54usize] = 4648912433u64; t[55usize] = 19182306865u64; t[56usize] = 18834663985u64
  t[57usize] = 4433521201u64; t[58usize] = 33831389247u64; t[59usize] = 15309480206u64
  t[60usize] = 1143087376u64; t[61usize] = 15101659214u64; t[62usize] = 17732u64
  t[63usize] = 33285996544u64; t[64usize] = 136u64; t[65usize] = 16692328448u64
  t[66usize] = 32801094160u64; t[67usize] = 15586572288u64; t[68usize] = 16694950945u64
  t[69usize] = 15602333696u64; t[70usize] = 8867051782u64; t[71usize] = 15082241024u64
  t[72usize] = 18842450448u64; t[73usize] = 15170942980u64; t[74usize] = 13491050498u64
  t[75usize] = 20024281616u64; t[76usize] = 15170932876u64; t[77usize] = 18980988928u64
  t[78usize] = 18842449920u64; t[79usize] = 15621208064u64; t[80usize] = 17748785152u64
  t[81usize] = 1123597312u64; t[82usize] = 17734359040u64; t[83usize] = 32261028864u64
  t[84usize] = 3359783044u64; t[85usize] = 16694952960u64; t[86usize] = 4648911872u64
  t[87usize] = 11464786944u64; t[88usize] = 18593694720u64; t[89usize] = 15082243072u64
  t[90usize] = 33558723584u64; t[91usize] = 2286162050u64; t[92usize] = 4433514628u64
  t[93usize] = 8728416392u64; t[94usize] = 612640u64
}

fn draw_char(fb: &mut [u32], w: usize, h: usize, font: &[u64], x0: i32, y0: i32, ch: u8, scale: i32, r: u32, g: u32, b: u32, a: u32) {
  if ch < 32u8 || ch > 126u8 { return }
  let bits: u64 = font[(ch - 32u8) as usize]
  if bits == 0u64 { return }
  for row in 0usize..7usize {
    let rbits: u64 = (bits >> ((row * 5usize) as u64)) & 31u64
    if rbits == 0u64 { continue }
    for col in 0usize..5usize {
      let mask: u64 = 1u64 << ((4usize - col) as u64)
      if (rbits & mask) != 0u64 {
        draw_rect(fb, w, h, x0 + (col as i32) * scale, y0 + (row as i32) * scale, scale, scale, r, g, b, a)
      }
    }
  }
}

fn draw_str(fb: &mut [u32], w: usize, h: usize, font: &[u64], x0: i32, y0: i32, s: str, scale: i32, r: u32, g: u32, b: u32, a: u32) {
  let n: usize = s.len()
  let step: i32 = 6i32 * scale
  for i in 0usize..n {
    draw_char(fb, w, h, font, x0 + (i as i32) * step, y0, str_byte(s, i), scale, r, g, b, a)
  }
}

fn draw_str_centered(fb: &mut [u32], w: usize, h: usize, font: &[u64], cx: i32, y0: i32, s: str, scale: i32, r: u32, g: u32, b: u32, a: u32) {
  let n: i32 = s.len() as i32
  let tw: i32 = if n > 0i32 { n * 6i32 * scale - scale } else { 0i32 }
  draw_str(fb, w, h, font, cx - tw / 2i32, y0, s, scale, r, g, b, a)
}

fn draw_slice_text(fb: &mut [u32], w: usize, h: usize, font: &[u64], x0: i32, y0: i32, src: &[u8], off: usize, len: usize, max_ch: usize, scale: i32, r: u32, g: u32, b: u32, a: u32) {
  let step: i32 = 6i32 * scale
  let mut col: usize = 0usize
  let lim: usize = if len > max_ch && max_ch > 2usize { max_ch - 2usize } else { max_ch }
  let mut truncated: bool = false
  for i in 0usize..len {
    if col >= lim {
      if i < len && len > max_ch { truncated = true }
      break
    }
    let ch: u8 = src[off + i]
    if ch == 9u8 {
      col = col + 2usize
    } else if ch >= 32u8 && ch <= 126u8 {
      draw_char(fb, w, h, font, x0 + (col as i32) * step, y0, ch, scale, r, g, b, a)
      col = col + 1usize
    } else {
      col = col + 1usize
    }
  }
  if truncated {
    draw_char(fb, w, h, font, x0 + (col as i32) * step, y0, 46u8, scale, 120u32, 138u32, 175u32, a)
    draw_char(fb, w, h, font, x0 + ((col + 1usize) as i32) * step, y0, 46u8, scale, 120u32, 138u32, 175u32, a)
  }
}

fn draw_u64_right(fb: &mut [u32], w: usize, h: usize, font: &[u64], x_right: i32, y0: i32, val: u64, scale: i32, r: u32, g: u32, b: u32, a: u32) {
  region tr {
    let mut digs = alloc<u8>(20usize) in tr
    let mut n: usize = 0usize
    let mut v: u64 = val
    if v == 0u64 {
      digs[0usize] = 48u8
      n = 1usize
    } else {
      while v > 0u64 {
        digs[n] = (48u64 + (v % 10u64)) as u8
        v = v / 10u64
        n = n + 1usize
      }
    }
    let step: i32 = 6i32 * scale
    let x_start: i32 = x_right - (n as i32) * step
    for i in 0usize..n {
      draw_char(fb, w, h, font, x_start + (i as i32) * step, y0, digs[n - 1usize - i], scale, r, g, b, a)
    }
  }
}

fn draw_u64_left(fb: &mut [u32], w: usize, h: usize, font: &[u64], x0: i32, y0: i32, val: u64, scale: i32, r: u32, g: u32, b: u32, a: u32) -> i32 {
  region tr {
    let mut digs = alloc<u8>(20usize) in tr
    let mut n: usize = 0usize
    let mut v: u64 = val
    if v == 0u64 {
      digs[0usize] = 48u8
      n = 1usize
    } else {
      while v > 0u64 {
        digs[n] = (48u64 + (v % 10u64)) as u8
        v = v / 10u64
        n = n + 1usize
      }
    }
    let step: i32 = 6i32 * scale
    for i in 0usize..n {
      draw_char(fb, w, h, font, x0 + (i as i32) * step, y0, digs[n - 1usize - i], scale, r, g, b, a)
    }
    x0 + (n as i32) * step
  }
}

// --- Pure-Phase PNG Encoder (IEEE CRC-32 + Adler-32 + Sub Filter + Fixed-Huffman DEFLATE) ---

fn crc32_init(tbl: &mut [u32]) {
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _j in 0usize..8usize {
      if (c & 1u32) != 0u32 {
        c = (c >> 1u32) ^ 3988292384u32
      } else {
        c = (c >> 1u32)
      }
    }
    tbl[i] = c
  }
}

fn crc32_range(tbl: &[u32], buf: &[u8], start: usize, end: usize) -> u32
  requires tbl.len() >= 256usize
  requires end <= buf.len()
{
  let mut c: u32 = 4294967295u32
  for i in start..end {
    let idx: usize = ((c ^ (buf[i] as u32)) & 255u32) as usize
    c = (c >> 8u32) ^ tbl[idx]
  }
  c ^ 4294967295u32
}

fn adler32_bytes(buf: &[u8], len: usize) -> u32
  requires len <= buf.len()
{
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

fn write_be_u32(buf: &mut [u8], off: usize, v: u32)
  requires off + 4usize <= buf.len()
{
  buf[off] = ((v >> 24u32) & 255u32) as u8
  buf[off + 1usize] = ((v >> 16u32) & 255u32) as u8
  buf[off + 2usize] = ((v >> 8u32) & 255u32) as u8
  buf[off + 3usize] = (v & 255u32) as u8
}

fn write_tag4(buf: &mut [u8], off: usize, b0: u8, b1: u8, b2: u8, b3: u8) {
  if off + 4usize <= buf.len() {
    buf[off] = b0
    buf[off + 1usize] = b1
    buf[off + 2usize] = b2
    buf[off + 3usize] = b3
  }
}

fn rev_bits_u32(v: u32, n: u32) -> u32 {
  let mut x: u32 = v
  let mut r: u32 = 0u32
  for _i in 0u32..n {
    r = (r << 1u32) | (x & 1u32)
    x = (x >> 1u32)
  }
  r
}

fn bw_flush(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32])
  requires pos.len() >= 1usize
  requires acc.len() >= 1usize
  requires nbits.len() >= 1usize
{
  while nbits[0usize] >= 8u32 {
    if pos[0usize] < out.len() {
      out[pos[0usize]] = (acc[0usize] & 255u64) as u8
    }
    pos[0usize] = pos[0usize] + 1usize
    acc[0usize] = (acc[0usize] >> 8u64)
    nbits[0usize] = nbits[0usize] - 8u32
  }
}

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], bits: u32, count: u32)
  requires pos.len() >= 1usize
  requires acc.len() >= 1usize
  requires nbits.len() >= 1usize
{
  acc[0usize] = acc[0usize] | ((bits as u64) << (nbits[0usize] as u64))
  nbits[0usize] = nbits[0usize] + count
  if nbits[0usize] >= 32u32 {
    bw_flush(out, pos, acc, nbits)
  }
}

fn bw_put_huff(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], code: u32, bits: u32)
  requires pos.len() >= 1usize
  requires acc.len() >= 1usize
  requires nbits.len() >= 1usize
{
  bw_put_lsb(out, pos, acc, nbits, rev_bits_u32(code, bits), bits)
}

fn deflate_emit_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], sym: u32)
  requires pos.len() >= 1usize
  requires acc.len() >= 1usize
  requires nbits.len() >= 1usize
{
  if sym <= 143u32 {
    bw_put_huff(out, pos, acc, nbits, 48u32 + sym, 8u32)
  } else if sym <= 255u32 {
    bw_put_huff(out, pos, acc, nbits, 400u32 + (sym - 144u32), 9u32)
  } else if sym <= 279u32 {
    bw_put_huff(out, pos, acc, nbits, sym - 256u32, 7u32)
  } else {
    bw_put_huff(out, pos, acc, nbits, 192u32 + (sym - 280u32), 8u32)
  }
}

fn deflate_emit_dist(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], dist: usize)
  requires pos.len() >= 1usize
  requires acc.len() >= 1usize
  requires nbits.len() >= 1usize
{
  let d: usize = dist - 1usize
  let mut code: u32 = 0u32
  let mut extra: u32 = 0u32
  let mut ebits: u32 = 0u32
  if d < 4usize {
    code = d as u32
  } else if d < 8usize {
    code = (4usize + ((d - 4usize) >> 1usize)) as u32; extra = ((d - 4usize) & 1usize) as u32; ebits = 1u32
  } else if d < 16usize {
    code = (6usize + ((d - 8usize) >> 2usize)) as u32; extra = ((d - 8usize) & 3usize) as u32; ebits = 2u32
  } else if d < 32usize {
    code = (8usize + ((d - 16usize) >> 3usize)) as u32; extra = ((d - 16usize) & 7usize) as u32; ebits = 3u32
  } else if d < 64usize {
    code = (10usize + ((d - 32usize) >> 4usize)) as u32; extra = ((d - 32usize) & 15usize) as u32; ebits = 4u32
  } else if d < 128usize {
    code = (12usize + ((d - 64usize) >> 5usize)) as u32; extra = ((d - 64usize) & 31usize) as u32; ebits = 5u32
  } else if d < 256usize {
    code = (14usize + ((d - 128usize) >> 6usize)) as u32; extra = ((d - 128usize) & 63usize) as u32; ebits = 6u32
  } else if d < 512usize {
    code = (16usize + ((d - 256usize) >> 7usize)) as u32; extra = ((d - 256usize) & 127usize) as u32; ebits = 7u32
  } else if d < 1024usize {
    code = (18usize + ((d - 512usize) >> 8usize)) as u32; extra = ((d - 512usize) & 255usize) as u32; ebits = 8u32
  } else if d < 2048usize {
    code = (20usize + ((d - 1024usize) >> 9usize)) as u32; extra = ((d - 1024usize) & 511usize) as u32; ebits = 9u32
  } else if d < 4096usize {
    code = (22usize + ((d - 2048usize) >> 10usize)) as u32; extra = ((d - 2048usize) & 1023usize) as u32; ebits = 10u32
  } else if d < 8192usize {
    code = (24usize + ((d - 4096usize) >> 11usize)) as u32; extra = ((d - 4096usize) & 2047usize) as u32; ebits = 11u32
  } else if d < 16384usize {
    code = (26usize + ((d - 8192usize) >> 12usize)) as u32; extra = ((d - 8192usize) & 4095usize) as u32; ebits = 12u32
  } else {
    code = (28usize + ((d - 16384usize) >> 13usize)) as u32; extra = ((d - 16384usize) & 8191usize) as u32; ebits = 13u32
  }
  bw_put_huff(out, pos, acc, nbits, code, 5u32)
  if ebits > 0u32 {
    bw_put_lsb(out, pos, acc, nbits, extra, ebits)
  }
}

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize)
  requires pos.len() >= 1usize
  requires acc.len() >= 1usize
  requires nbits.len() >= 1usize
{
  let mut sym: u32 = 257u32
  let mut extra: u32 = 0u32
  let mut ebits: u32 = 0u32
  if mlen <= 10usize {
    sym = (257usize + (mlen - 3usize)) as u32
  } else if mlen <= 18usize {
    let d: usize = mlen - 11usize; sym = (265usize + (d >> 1usize)) as u32; extra = (d & 1usize) as u32; ebits = 1u32
  } else if mlen <= 34usize {
    let d: usize = mlen - 19usize; sym = (269usize + (d >> 2usize)) as u32; extra = (d & 3usize) as u32; ebits = 2u32
  } else if mlen <= 66usize {
    let d: usize = mlen - 35usize; sym = (273usize + (d >> 3usize)) as u32; extra = (d & 7usize) as u32; ebits = 3u32
  } else if mlen <= 130usize {
    let d: usize = mlen - 67usize; sym = (277usize + (d >> 4usize)) as u32; extra = (d & 15usize) as u32; ebits = 4u32
  } else if mlen <= 257usize {
    let d: usize = mlen - 131usize; sym = (281usize + (d >> 5usize)) as u32; extra = (d & 31usize) as u32; ebits = 5u32
  } else {
    sym = 285u32
  }
  deflate_emit_lit(out, pos, acc, nbits, sym)
  if ebits > 0u32 {
    bw_put_lsb(out, pos, acc, nbits, extra, ebits)
  }
  deflate_emit_dist(out, pos, acc, nbits, dist)
}

fn lz_hash3(b0: u8, b1: u8, b2: u8) -> usize {
  let h: u32 = ((b0 as u32) * 131u32) ^ ((b1 as u32) * 31u32) ^ (b2 as u32)
  ((wrapping_mul(h, 2654435761u32) >> 17u32) & 32767u32) as usize
}

fn lz_push_hash(fbuf: &[u8], i: usize, head: &mut [i32], prev: &mut [i32]) -> i32 {
  if i + 2usize >= fbuf.len() { return -1i32 }
  let hv: usize = lz_hash3(fbuf[i], fbuf[i + 1usize], fbuf[i + 2usize]) & 32767usize
  if hv >= head.len() { return -1i32 }
  let cand: i32 = head[hv]
  prev[i & 32767usize] = cand
  head[hv] = i as i32
  cand
}

fn encode_png_rgb(src: &[u32], w: usize, h: usize, out: &mut [u8]) -> i64 {
  let row_raw: usize = 1usize + w * 3usize
  let raw_len: usize = row_raw * h
  if out.len() < 128usize + raw_len { return -1i64 }

  region cr {
    let mut crc_tbl = alloc<u32>(256usize) in cr
    crc32_init(crc_tbl)
    let mut fbuf = alloc<u8>(raw_len) in cr
    let mut fpos: usize = 0usize

    for y in 0usize..h {
      let rbase: usize = y * w
      fbuf[fpos] = 1u8 // Sub scanline filter
      fpos = fpos + 1usize
      let mut pr: i32 = 0i32
      let mut pg: i32 = 0i32
      let mut pb: i32 = 0i32
      for x in 0usize..w {
        let px: u32 = src[rbase + x]
        let r: i32 = (px & 255u32) as i32
        let g: i32 = ((px >> 8u32) & 255u32) as i32
        let b: i32 = ((px >> 16u32) & 255u32) as i32
        fbuf[fpos] = ((r - pr) & 255i32) as u8
        fbuf[fpos + 1usize] = ((g - pg) & 255i32) as u8
        fbuf[fpos + 2usize] = ((b - pb) & 255i32) as u8
        pr = r; pg = g; pb = b
        fpos = fpos + 3usize
      }
    }

    let adler: u32 = adler32_bytes(fbuf, raw_len)

    // PNG signature
    write_tag4(out, 0usize, 137u8, 80u8, 78u8, 71u8)
    write_tag4(out, 4usize, 13u8, 10u8, 26u8, 10u8)
    let mut p: usize = 8usize

    // IHDR
    if p + 4usize > out.len() { return -1i64 }
    write_be_u32(out, p, 13u32); p = p + 4usize
    let ihdr_s: usize = p
    write_tag4(out, p, 73u8, 72u8, 68u8, 82u8); p = p + 4usize
    if p + 4usize > out.len() { return -1i64 }
    write_be_u32(out, p, w as u32); p = p + 4usize
    if p + 4usize > out.len() { return -1i64 }
    write_be_u32(out, p, h as u32); p = p + 4usize
    write_tag4(out, p, 8u8, 2u8, 0u8, 0u8); p = p + 4usize
    if p < out.len() { out[p] = 0u8 }; p = p + 1usize
    if p > out.len() { return -1i64 }
    let ihdr_crc: u32 = crc32_range(crc_tbl, out, ihdr_s, p)
    if p + 4usize > out.len() { return -1i64 }
    write_be_u32(out, p, ihdr_crc); p = p + 4usize

    // IDAT
    let idat_len_p: usize = p
    p = p + 4usize
    let idat_crc_s: usize = p
    write_tag4(out, p, 73u8, 68u8, 65u8, 84u8); p = p + 4usize
    let zlib_s: usize = p
    if p + 1usize < out.len() { out[p] = 120u8; out[p + 1usize] = 1u8 }; p = p + 2usize

    let mut pos = alloc<usize>(1usize) in cr
    let mut acc = alloc<u64>(1usize) in cr
    let mut nbits = alloc<u32>(1usize) in cr
    let mut head = alloc<i32>(32768usize) in cr
    let mut prev = alloc<i32>(32768usize) in cr
    for hi in 0usize..32768usize { head[hi] = -1i32; prev[hi] = -1i32 }
    pos[0usize] = p; acc[0usize] = 0u64; nbits[0usize] = 0u32

    bw_put_lsb(out, pos, acc, nbits, 3u32, 3u32)

    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      let mut max_m: usize = raw_len - i
      if max_m > 258usize { max_m = 258usize }
      if max_m >= 3usize {
        let mut cand: i32 = lz_push_hash(fbuf, i, head, prev)
        if i >= 1usize {
          let mut m1: usize = 0usize
          while m1 < max_m && fbuf[i + m1] == fbuf[i + m1 - 1usize] { m1 = m1 + 1usize }
          if m1 >= 3usize { best_len = m1; best_dist = 1usize }
        }
        if i >= 3usize && best_len < 258usize {
          let mut m3: usize = 0usize
          while m3 < max_m && fbuf[i + m3] == fbuf[i + m3 - 3usize] { m3 = m3 + 1usize }
          if m3 > best_len && m3 >= 3usize { best_len = m3; best_dist = 3usize }
        }
        let mut probes: usize = 0usize
        while cand >= 0i32 && probes < 12usize && best_len < 258usize {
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
        deflate_emit_match(out, pos, acc, nbits, best_len, best_dist)
        let mut skip_end: usize = i + best_len
        if best_len > 24usize { skip_end = i + 24usize }
        let mut k: usize = i + 1usize
        while k < skip_end && k + 2usize < raw_len {
          let _prev_c: i32 = lz_push_hash(fbuf, k, head, prev)
          k = k + 1usize
        }
        i = i + best_len
      } else {
        deflate_emit_lit(out, pos, acc, nbits, fbuf[i] as u32)
        i = i + 1usize
      }
    }

    deflate_emit_lit(out, pos, acc, nbits, 256u32)
    bw_flush(out, pos, acc, nbits)
    if nbits[0usize] > 0u32 {
      if pos[0usize] < out.len() { out[pos[0usize]] = (acc[0usize] & 255u64) as u8 }
      pos[0usize] = pos[0usize] + 1usize
    }
    p = pos[0usize]
    if p + 4usize > out.len() { return -1i64 }
    write_be_u32(out, p, adler); p = p + 4usize
    if idat_len_p + 4usize > out.len() { return -1i64 }
    write_be_u32(out, idat_len_p, (p - zlib_s) as u32)
    if p > out.len() { return -1i64 }
    let idat_crc: u32 = crc32_range(crc_tbl, out, idat_crc_s, p)
    if p + 4usize > out.len() { return -1i64 }
    write_be_u32(out, p, idat_crc); p = p + 4usize

    // IEND
    if p + 4usize > out.len() { return -1i64 }
    write_be_u32(out, p, 0u32); p = p + 4usize
    let iend_s: usize = p
    write_tag4(out, p, 73u8, 69u8, 78u8, 68u8); p = p + 4usize
    if p > out.len() { return -1i64 }
    let iend_crc: u32 = crc32_range(crc_tbl, out, iend_s, p)
    if p + 4usize > out.len() { return -1i64 }
    write_be_u32(out, p, iend_crc); p = p + 4usize
    p as i64
  }
}

// ============================================================================
// 9. Phase Quantum Visual Side-by-Side Diff Card PNG Renderer (--png <out.png>)
// ============================================================================

fn render_quantum_diff_backdrop(fb: &mut [u32], w: usize, h: usize) {
  let wf: f64 = w as f64
  let hf: f64 = h as f64
  for y in 0usize..h {
    let ny: f64 = (y as f64) / hf
    let rbase: usize = y * w
    for x in 0usize..w {
      let nx: f64 = (x as f64) / wf
      let w1: f64 = sin(nx * 6.2831853 * 1.2 + ny * 3.1)
      let w2: f64 = cos(nx * 6.2831853 * 1.9 - ny * 4.2 + 0.5)
      let band: f64 = exp(-fabs(ny - 0.12 - 0.08 * w1) * 8.0)
      let caustic: f64 = clamp_f64(0.5 + 0.5 * (w1 * w2), 0.0, 1.0)
      let c2: f64 = caustic * caustic * caustic
      let vig: f64 = 1.0 - 0.30 * ((nx - 0.5) * (nx - 0.5) + (ny - 0.5) * (ny - 0.5))
      let rf: f64 = clamp_f64((7.0 + 18.0 * band + 22.0 * c2 * (0.4 + 0.6 * nx)) * vig, 0.0, 255.0)
      let gf: f64 = clamp_f64((9.0 + 20.0 * band + 14.0 * c2 * (1.0 - 0.3 * nx)) * vig, 0.0, 255.0)
      let bf: f64 = clamp_f64((19.0 + 54.0 * band + 52.0 * c2) * vig, 0.0, 255.0)
      fb[rbase + x] = pack_rgba(rf as u32, gf as u32, bf as u32, 255u32)
    }
  }
  draw_radial_glow(fb, w, h, 260.0, 90.0, 420.0, 37u32, 99u32, 235u32, 46u32)
  draw_radial_glow(fb, w, h, 1340.0, 110.0, 400.0, 124u32, 58u32, 237u32, 44u32)
  draw_radial_glow(fb, w, h, 800.0, 900.0, 480.0, 34u32, 211u32, 238u32, 28u32)
}

fn render_diff_png(
  png_path: &[u8], png_plen: usize,
  path_a: &[u8], path_a_len: usize,
  a_buf: &[u8], a_off: &[u32],
  path_b: &[u8], path_b_len: usize,
  b_buf: &[u8], b_off: &[u32],
  op: &[u8], op_a: &[u32], op_b: &[u32], n_ops: usize,
  ctx: usize, added: usize, deleted: usize, changed: usize, hunks: usize
) -> i32
  requires n_ops <= op.len()
  requires n_ops <= op_a.len()
  requires n_ops <= op_b.len()
{
  let w: usize = 1600usize
  let h: usize = 960usize
  let n_px: usize = w * h

  region r {
    let t0: u64 = now_ns()
    let mut font = alloc<u64>(96usize) in r
    init_font_5x7(font)

    let mut fb = alloc<u32>(n_px) in r
    render_quantum_diff_backdrop(fb, w, h)

    // --- Hero Header ---
    draw_str(fb, w, h, font, 44i32, 24i32, "PHASE DIFF", 3i32, 241u32, 245u32, 249u32, 255u32)
    draw_str(fb, w, h, font, 44i32, 56i32, "See every code change side by side. Pure Phase, zero dependencies, native speed.", 2i32, 165u32, 180u32, 212u32, 255u32)

    // Top-right 3 glowing stat pills
    // Pill 1: +added (Quantum Cyan)
    draw_round_rect(fb, w, h, 1080.0, 22.0, 152.0, 38.0, 11.0, 8u32, 36u32, 52u32, 255u32)
    draw_round_border(fb, w, h, 1080.0, 22.0, 152.0, 38.0, 11.0, 1.4, 34u32, 211u32, 238u32, 235u32)
    draw_str(fb, w, h, font, 1106i32, 34i32, "+", 2i32, 34u32, 211u32, 238u32, 255u32)
    let x_a1: i32 = draw_u64_left(fb, w, h, font, 1120i32, 34i32, added as u64, 2i32, 34u32, 211u32, 238u32, 255u32)
    draw_str(fb, w, h, font, x_a1 + 8i32, 38i32, "ADDED", 1i32, 165u32, 243u32, 252u32, 255u32)

    // Pill 2: -deleted (Luminous Violet)
    draw_round_rect(fb, w, h, 1244.0, 22.0, 152.0, 38.0, 11.0, 33u32, 16u32, 56u32, 255u32)
    draw_round_border(fb, w, h, 1244.0, 22.0, 152.0, 38.0, 11.0, 1.4, 168u32, 85u32, 247u32, 235u32)
    draw_str(fb, w, h, font, 1272i32, 34i32, "-", 2i32, 192u32, 132u32, 252u32, 255u32)
    let x_d1: i32 = draw_u64_left(fb, w, h, font, 1286i32, 34i32, deleted as u64, 2i32, 192u32, 132u32, 252u32, 255u32)
    draw_str(fb, w, h, font, x_d1 + 8i32, 38i32, "DEL", 1i32, 233u32, 213u32, 255u32, 255u32)

    // Pill 3: hunks (Royal Blue + Amber accent)
    draw_round_rect(fb, w, h, 1408.0, 22.0, 150.0, 38.0, 11.0, 19u32, 32u32, 72u32, 255u32)
    draw_round_border(fb, w, h, 1408.0, 22.0, 150.0, 38.0, 11.0, 1.4, 245u32, 158u32, 11u32, 225u32)
    let x_h1: i32 = draw_u64_left(fb, w, h, font, 1450i32, 34i32, hunks as u64, 2i32, 245u32, 158u32, 11u32, 255u32)
    draw_str(fb, w, h, font, x_h1 + 8i32, 38i32, "HUNKS", 1i32, 253u32, 230u32, 138u32, 255u32)

    // --- Main Side-by-Side Obsidian Glass Card ---
    let card_x: f64 = 36.0
    let card_y: f64 = 96.0
    let card_w: f64 = 1528.0
    let card_h: f64 = 786.0
    draw_round_rect(fb, w, h, card_x - 4.0, card_y + 8.0, card_w + 8.0, card_h + 8.0, 18.0, 2u32, 4u32, 10u32, 200u32)
    draw_round_rect(fb, w, h, card_x, card_y, card_w, card_h, 16.0, 10u32, 14u32, 29u32, 255u32)
    draw_round_border(fb, w, h, card_x, card_y, card_w, card_h, 16.0, 1.6, 37u32, 99u32, 235u32, 215u32)
    // Specular cyan top rim line
    draw_round_rect(fb, w, h, card_x + 48.0, card_y + 1.0, card_w - 96.0, 2.0, 1.0, 34u32, 211u32, 238u32, 155u32)

    // Card header bar (OLD vs NEW filenames)
    draw_round_rect(fb, w, h, card_x + 2.0, card_y + 2.0, card_w - 4.0, 46.0, 14.0, 15u32, 22u32, 46u32, 255u32)
    draw_rect(fb, w, h, 38i32, 142i32, 1524i32, 2i32, 37u32, 99u32, 235u32, 185u32)

    let mid_x: i32 = 800i32
    draw_rect(fb, w, h, mid_x - 1i32, 98i32, 2i32, 782i32, 37u32, 99u32, 235u32, 180u32)

    let ba: usize = find_basename_start(path_a, path_a_len)
    let bb: usize = find_basename_start(path_b, path_b_len)
    // Left file badge
    draw_round_rect(fb, w, h, 52.0, 108.0, 58.0, 24.0, 6.0, 56u32, 26u32, 96u32, 255u32)
    draw_round_border(fb, w, h, 52.0, 108.0, 58.0, 24.0, 6.0, 1.0, 168u32, 85u32, 247u32, 220u32)
    draw_str_centered(fb, w, h, font, 81i32, 117i32, "OLD", 1i32, 216u32, 180u32, 254u32, 255u32)
    draw_slice_text(fb, w, h, font, 122i32, 113i32, path_a, ba, path_a_len - ba, 52usize, 2i32, 226u32, 232u32, 240u32, 255u32)

    // Right file badge
    draw_round_rect(fb, w, h, 816.0, 108.0, 58.0, 24.0, 6.0, 10u32, 54u32, 74u32, 255u32)
    draw_round_border(fb, w, h, 816.0, 108.0, 58.0, 24.0, 6.0, 1.0, 34u32, 211u32, 238u32, 220u32)
    draw_str_centered(fb, w, h, font, 845i32, 117i32, "NEW", 1i32, 165u32, 243u32, 252u32, 255u32)
    draw_slice_text(fb, w, h, font, 886i32, 113i32, path_b, bb, path_b_len - bb, 52usize, 2i32, 226u32, 232u32, 240u32, 255u32)

    // Build side-by-side rows (max 29 visible rows inside 732 px viewport, 24 px each + breathing room)
    let max_vis: usize = 29usize
    let mut rk = alloc<u8>(max_vis) in r
    let mut ra = alloc<usize>(max_vis) in r
    let mut rb = alloc<usize>(max_vis) in r
    let mut rca = alloc<usize>(max_vis) in r
    let mut rcb = alloc<usize>(max_vis) in r
    let nr: usize = build_sbs_rows(a_buf, a_off, b_buf, b_off, op, op_a, op_b, n_ops, ctx, rk, ra, rb, rca, rcb, max_vis)

    let row_h: i32 = 24i32
    let start_y: i32 = 152i32
    let code_max_ch: usize = 55usize // 55 * 12 = 660 px inside 760 px pane
    let step_x: i32 = 12i32 // 6 * scale(2)

    for ri in 0usize..nr {
      let ry: i32 = start_y + (ri as i32) * row_h
      let kind: u8 = rk[ri]
      let ia: usize = ra[ri]
      let ib: usize = rb[ri]

      if kind == 4u8 {
        draw_rect(fb, w, h, 38i32, ry, 1524i32, row_h - 1i32, 19u32, 34u32, 74u32, 235u32)
        draw_rect(fb, w, h, 38i32, ry, 5i32, row_h - 1i32, 245u32, 158u32, 11u32, 255u32)
        draw_str(fb, w, h, font, 54i32, ry + 5i32, "@@ -", 2i32, 245u32, 158u32, 11u32, 255u32)
        let mut cx: i32 = draw_u64_left(fb, w, h, font, 102i32, ry + 5i32, ia as u64, 2i32, 245u32, 158u32, 11u32, 255u32)
        draw_str(fb, w, h, font, cx, ry + 5i32, ",", 2i32, 245u32, 158u32, 11u32, 255u32)
        cx = draw_u64_left(fb, w, h, font, cx + 12i32, ry + 5i32, rca[ri] as u64, 2i32, 245u32, 158u32, 11u32, 255u32)
        draw_str(fb, w, h, font, cx, ry + 5i32, " +", 2i32, 34u32, 211u32, 238u32, 255u32)
        cx = draw_u64_left(fb, w, h, font, cx + 24i32, ry + 5i32, ib as u64, 2i32, 34u32, 211u32, 238u32, 255u32)
        draw_str(fb, w, h, font, cx, ry + 5i32, ",", 2i32, 34u32, 211u32, 238u32, 255u32)
        cx = draw_u64_left(fb, w, h, font, cx + 12i32, ry + 5i32, rcb[ri] as u64, 2i32, 34u32, 211u32, 238u32, 255u32)
        draw_str(fb, w, h, font, cx, ry + 5i32, " @@", 2i32, 245u32, 158u32, 11u32, 255u32)
        continue
      }

      let ao: usize = if ia < a_off.len() { a_off[ia] as usize } else { 0usize }
      let a_dl: usize = if ia + 1usize < a_off.len() { raw_line_disp_len(a_buf, ao, (a_off[ia + 1usize] as usize) - ao) } else { 0usize }
      let bo: usize = if ib < b_off.len() { b_off[ib] as usize } else { 0usize }
      let b_dl: usize = if ib + 1usize < b_off.len() { raw_line_disp_len(b_buf, bo, (b_off[ib + 1usize] as usize) - bo) } else { 0usize }

      // Compute intraline span for modified lines
      let mut a_hs: usize = 0usize
      let mut a_he: usize = 0usize
      let mut b_hs: usize = 0usize
      let mut b_he: usize = 0usize
      if kind == 3u8 {
        let sp: IntraSpan = compute_intraline(a_buf, ao, a_dl, b_buf, bo, b_dl)
        a_hs = sp.pref; a_he = sp.a_end
        b_hs = sp.pref; b_he = sp.b_end
      }

      // Left pane (x = 38 .. 798)
      if kind == 0u8 {
        draw_u64_right(fb, w, h, font, 102i32, ry + 5i32, (ia + 1usize) as u64, 2i32, 82u32, 98u32, 130u32, 255u32)
        draw_slice_text(fb, w, h, font, 130i32, ry + 5i32, a_buf, ao, a_dl, code_max_ch, 2i32, 152u32, 168u32, 196u32, 255u32)
      } else if kind == 1u8 || kind == 3u8 {
        draw_rect(fb, w, h, 38i32, ry, 761i32, row_h - 1i32, 36u32, 16u32, 62u32, 240u32)
        draw_rect(fb, w, h, 38i32, ry, 5i32, row_h - 1i32, 168u32, 85u32, 247u32, 255u32)
        if kind == 3u8 && a_he > a_hs && a_hs < code_max_ch {
          let ce: usize = if a_he > code_max_ch { code_max_ch } else { a_he }
          let hx: i32 = 130i32 + (a_hs as i32) * step_x - 2i32
          let hw: i32 = ((ce - a_hs) as i32) * step_x + 4i32
          draw_round_rect(fb, w, h, hx as f64, (ry + 2i32) as f64, hw as f64, (row_h - 5i32) as f64, 4.0, 124u32, 58u32, 237u32, 195u32)
        }
        draw_u64_right(fb, w, h, font, 102i32, ry + 5i32, (ia + 1usize) as u64, 2i32, 192u32, 132u32, 252u32, 255u32)
        if kind == 3u8 {
          draw_char(fb, w, h, font, 110i32, ry + 5i32, 126u8, 2i32, 245u32, 158u32, 11u32, 255u32)
        } else {
          draw_char(fb, w, h, font, 110i32, ry + 5i32, 45u8, 2i32, 192u32, 132u32, 252u32, 255u32)
        }
        draw_slice_text(fb, w, h, font, 130i32, ry + 5i32, a_buf, ao, a_dl, code_max_ch, 2i32, 243u32, 232u32, 255u32, 255u32)
      } else {
        draw_rect(fb, w, h, 38i32, ry, 761i32, row_h - 1i32, 14u32, 17u32, 32u32, 200u32)
      }

      // Right pane (x = 801 .. 1562)
      if kind == 0u8 {
        draw_u64_right(fb, w, h, font, 866i32, ry + 5i32, (ib + 1usize) as u64, 2i32, 82u32, 98u32, 130u32, 255u32)
        draw_slice_text(fb, w, h, font, 894i32, ry + 5i32, b_buf, bo, b_dl, code_max_ch, 2i32, 152u32, 168u32, 196u32, 255u32)
      } else if kind == 2u8 || kind == 3u8 {
        draw_rect(fb, w, h, 801i32, ry, 761i32, row_h - 1i32, 8u32, 40u32, 58u32, 240u32)
        draw_rect(fb, w, h, 801i32, ry, 5i32, row_h - 1i32, 34u32, 211u32, 238u32, 255u32)
        if kind == 3u8 && b_he > b_hs && b_hs < code_max_ch {
          let ce: usize = if b_he > code_max_ch { code_max_ch } else { b_he }
          let hx: i32 = 894i32 + (b_hs as i32) * step_x - 2i32
          let hw: i32 = ((ce - b_hs) as i32) * step_x + 4i32
          draw_round_rect(fb, w, h, hx as f64, (ry + 2i32) as f64, hw as f64, (row_h - 5i32) as f64, 4.0, 14u32, 116u32, 144u32, 215u32)
        }
        draw_u64_right(fb, w, h, font, 866i32, ry + 5i32, (ib + 1usize) as u64, 2i32, 34u32, 211u32, 238u32, 255u32)
        if kind == 3u8 {
          draw_char(fb, w, h, font, 874i32, ry + 5i32, 126u8, 2i32, 245u32, 158u32, 11u32, 255u32)
        } else {
          draw_char(fb, w, h, font, 874i32, ry + 5i32, 43u8, 2i32, 34u32, 211u32, 238u32, 255u32)
        }
        draw_slice_text(fb, w, h, font, 894i32, ry + 5i32, b_buf, bo, b_dl, code_max_ch, 2i32, 224u32, 247u32, 254u32, 255u32)
      } else {
        draw_rect(fb, w, h, 801i32, ry, 761i32, row_h - 1i32, 14u32, 17u32, 32u32, 200u32)
      }
    }

    // Center divider repaint crisp over rows
    draw_rect(fb, w, h, mid_x - 1i32, 144i32, 2i32, 736i32, 37u32, 99u32, 235u32, 190u32)

    // --- Bottom Footer Strip (3 Plain Everyday Ideas) ---
    draw_round_rect(fb, w, h, 36.0, 900.0, 492.0, 40.0, 11.0, 12u32, 28u32, 48u32, 255u32)
    draw_round_border(fb, w, h, 36.0, 900.0, 492.0, 40.0, 11.0, 1.2, 34u32, 211u32, 238u32, 185u32)
    draw_str_centered(fb, w, h, font, 282i32, 913i32, "1. MYERS O(ND) LINE DIFF", 2i32, 34u32, 211u32, 238u32, 255u32)

    draw_round_rect(fb, w, h, 554.0, 900.0, 492.0, 40.0, 11.0, 26u32, 16u32, 52u32, 255u32)
    draw_round_border(fb, w, h, 554.0, 900.0, 492.0, 40.0, 11.0, 1.2, 168u32, 85u32, 247u32, 185u32)
    draw_str_centered(fb, w, h, font, 800i32, 913i32, "2. 3-WAY CONFLICT MERGE", 2i32, 216u32, 180u32, 254u32, 255u32)

    draw_round_rect(fb, w, h, 1072.0, 900.0, 492.0, 40.0, 11.0, 28u32, 22u32, 38u32, 255u32)
    draw_round_border(fb, w, h, 1072.0, 900.0, 492.0, 40.0, 11.0, 1.2, 245u32, 158u32, 11u32, 185u32)
    draw_str_centered(fb, w, h, font, 1318i32, 913i32, "3. ZERO DEPS | ZERO UNSAFE", 2i32, 253u32, 230u32, 138u32, 255u32)

    let out_cap: usize = 256usize + (1usize + w * 3usize) * h
    let mut png = alloc<u8>(out_cap) in r
    let plen_i: i64 = encode_png_rgb(fb, w, h, png)
    let t1: u64 = now_ns()
    if plen_i <= 0i64 {
      stderr_str("phase_diff: PNG encoding failed\n")
      return 2i32
    }
    let plen: usize = plen_i as usize
    let p_str: str = bytes_to_str(png_path, png_plen)
    let wr: i64 = write_bytes(p_str, &png[0usize..plen])
    if wr != plen as i64 {
      stderr_str("phase_diff: failed to write PNG file\n")
      return 2i32
    }

    let mut lb = alloc<u8>(256usize) in r
    let mut lp = alloc<usize>(2usize) in r
    lp[1usize] = 0usize
    lp[0usize] = 0usize
    out_str(lb, lp, "PNG_OK path=")
    out_slice(lb, lp, png_path, 0usize, png_plen)
    out_str(lb, lp, " w=1600 h=960 bytes=")
    out_u64(lb, lp, plen as u64)
    out_str(lb, lp, " rows=")
    out_u64(lb, lp, nr as u64)
    out_str(lb, lp, " render_ms=")
    out_u64(lb, lp, (t1 - t0) / 1000000u64)
    out_byte(lb, lp, 10u8)
    out_flush(lb, lp)
    lp[1usize] as i32
  }
}

// ============================================================================
// 10. Diff Driver & CLI Entrypoint
// ============================================================================

fn print_usage() -> i32 {
  region r {
    let mut out = alloc<u8>(4096usize) in r
    let mut pos = alloc<usize>(2usize) in r
    pos[1usize] = 0usize
    pos[0usize] = 0usize
    out_str(out, pos, "phase_diff - Pure-Phase Myers O(ND) diff, 3-way merger, and visual renderer\n\n")
    out_str(out, pos, "Usage (use -- before names beginning with a dash):\n")
    out_str(out, pos, "  phase_diff [-u] [-U N] [--label L] [--label L] <old> <new>\n")
    out_str(out, pos, "                                                    Unified diff (patch-compatible)\n")
    out_str(out, pos, "  phase_diff --side-by-side [--no-color] [--width N] <old> <new>\n")
    out_str(out, pos, "                                                    Phase Quantum ANSI side-by-side\n")
    out_str(out, pos, "  phase_diff --png <out.png> <old> <new>            Pure-Phase visual diff PNG card\n")
    out_str(out, pos, "  phase_diff --merge <base> <ours> <theirs> [-o out]\n")
    out_str(out, pos, "                                                    3-way merge with conflict markers\n")
    out_str(out, pos, "  phase_diff --stats <old> <new>                    Plain summary of changes\n")
    out_flush(out, pos)
    pos[1usize] as i32
  }
}

fn count_diff_stats(op: &[u8], n_ops: usize, ctx: usize, out_stats: &mut [usize])
  requires n_ops <= op.len()
  requires out_stats.len() >= 4usize
{
  let mut added: usize = 0usize
  let mut deleted: usize = 0usize
  let mut changed: usize = 0usize
  let mut hunks: usize = 0usize

  let mut k: usize = 0usize
  while k < n_ops {
    if op[k] == 0u8 {
      k = k + 1usize
    } else {
      let d0: usize = k
      while k < n_ops && op[k] == 1u8 { k = k + 1usize }
      let nd: usize = k - d0
      let i0: usize = k
      while k < n_ops && op[k] == 2u8 { k = k + 1usize }
      let ni: usize = k - i0
      let paired: usize = if nd < ni { nd } else { ni }
      changed = changed + paired
      deleted = deleted + nd
      added = added + ni
    }
  }

  // Count unified hunks
  let mut idx: usize = 0usize
  while idx < n_ops && op[idx] == 0u8 { idx = idx + 1usize }
  while idx < n_ops {
    hunks = hunks + 1usize
    let mut scan: usize = idx + 1usize
    let mut h_end: usize = scan
    while scan < n_ops {
      if op[scan] != 0u8 {
        h_end = scan + 1usize
        scan = scan + 1usize
      } else {
        let eq_s: usize = scan
        while scan < n_ops && op[scan] == 0u8 { scan = scan + 1usize }
        if scan < n_ops && (scan - eq_s) <= ctx * 2usize {
          continue
        } else {
          h_end = scan
          break
        }
      }
    }
    idx = h_end
    while idx < n_ops && op[idx] == 0u8 { idx = idx + 1usize }
  }

  out_stats[0usize] = added
  out_stats[1usize] = deleted
  out_stats[2usize] = changed
  out_stats[3usize] = hunks
}

fn run_two_way_diff_mmap(
  path_a: &[u8], path_a_len: usize,
  path_b: &[u8], path_b_len: usize,
  lbl_a: &[u8], lbl_a_len: usize, has_lbl_a: bool,
  lbl_b: &[u8], lbl_b_len: usize, has_lbl_b: bool,
  ctx: usize, git_mode: bool
) -> i32 {
  let a_str: str = bytes_to_str(path_a, path_a_len)
  let b_str: str = bytes_to_str(path_b, path_b_len)
  let ha: i64 = mmap_open(a_str)
  if ha < 0i64 {
    stderr_str("phase_diff: failed to open input file\n")
    return 2i32
  }
  let hb: i64 = mmap_open(b_str)
  if hb < 0i64 {
    let _ca = mmap_close(ha)
    stderr_str("phase_diff: failed to open input file\n")
    return 2i32
  }
  let a_sz_i: i64 = mmap_size(ha)
  let b_sz_i: i64 = mmap_size(hb)
  if a_sz_i < 0i64 || b_sz_i < 0i64 || a_sz_i > 4294967295i64 || b_sz_i > 4294967295i64 {
    let _ca = mmap_close(ha)
    let _cb = mmap_close(hb)
    stderr_str("phase_diff: input exceeds the 32-bit line index\n")
    return 2i32
  }
  let a_sz: usize = a_sz_i as usize
  let b_sz: usize = b_sz_i as usize

  let mut exact_ok: bool = false
  let mut rc: i32 = 0i32
  region r {
    let mut chunk_a = alloc<u8>(16384usize) in r
    let mut chunk_b = alloc<u8>(16384usize) in r
    if git_mode {
      if mmap_is_binary(ha, a_sz, chunk_a) || mmap_is_binary(hb, b_sz, chunk_b) {
        if mmap_files_equal(ha, a_sz, hb, b_sz, chunk_a, chunk_b) {
          let _ca = mmap_close(ha)
          let _cb = mmap_close(hb)
          return 0i32
        }
        let mut out_b = alloc<u8>(8192usize) in r
        let mut pos_b = alloc<usize>(2usize) in r
        pos_b[0usize] = 0usize
        pos_b[1usize] = 0usize
        out_str(out_b, pos_b, "Binary files ")
        if has_lbl_a { out_slice(out_b, pos_b, lbl_a, 0usize, lbl_a_len) }
        else { out_slice(out_b, pos_b, path_a, 0usize, path_a_len) }
        out_str(out_b, pos_b, " and ")
        if has_lbl_b { out_slice(out_b, pos_b, lbl_b, 0usize, lbl_b_len) }
        else { out_slice(out_b, pos_b, path_b, 0usize, path_b_len) }
        out_str(out_b, pos_b, " differ\n")
        out_flush(out_b, pos_b)
        let _ca = mmap_close(ha)
        let _cb = mmap_close(hb)
        return 1i32
      }
    }
    let est_a: usize = a_sz / 46usize + 64usize
    let est_b: usize = b_sz / 46usize + 64usize
    let mut a_off = alloc<u32>(est_a + 1usize) in r
    let mut a_hash = alloc<u64>(est_a) in r
    let mut b_off = alloc<u32>(est_b + 1usize) in r
    let mut b_hash = alloc<u64>(est_b) in r
    let mut na: usize = mmap_index_and_hash(ha, a_sz, a_off, a_hash, chunk_a, chunk_b)
    if na == 0usize && a_sz > 0usize {
      na = mmap_count_lines(ha, a_sz, chunk_a)
      a_off = alloc<u32>(na + 1usize) in r
      a_hash = alloc<u64>(if na == 0usize { 1usize } else { na }) in r
      if a_off.len() >= 1usize {
        let _ia = mmap_index_and_hash(ha, a_sz, a_off, a_hash, chunk_a, chunk_b)
      }
    }
    let mut nb: usize = mmap_index_and_hash(hb, b_sz, b_off, b_hash, chunk_a, chunk_b)
    if nb == 0usize && b_sz > 0usize {
      nb = mmap_count_lines(hb, b_sz, chunk_a)
      b_off = alloc<u32>(nb + 1usize) in r
      b_hash = alloc<u64>(if nb == 0usize { 1usize } else { nb }) in r
      if b_off.len() >= 1usize {
        let _ib = mmap_index_and_hash(hb, b_sz, b_off, b_hash, chunk_a, chunk_b)
      }
    }

    let mut a_keep = alloc<u8>(if na == 0usize { 1usize } else { na }) in r
    let mut b_keep = alloc<u8>(if nb == 0usize { 1usize } else { nb }) in r
    if na <= a_keep.len() && nb <= b_keep.len() && na < a_off.len() && nb < b_off.len() && na <= a_hash.len() && nb <= b_hash.len() {
      let _m: usize = compute_diff_keep_hashed(a_off, a_hash, na, b_off, b_hash, nb, a_keep, b_keep, DIFF_WORK_BUDGET)
      if git_mode && chunk_a.len() >= 1usize && chunk_b.len() >= 1usize {
        shift_keep_git_compact(a_keep, a_off, a_hash, na, ha, chunk_a)
        shift_keep_git_compact(b_keep, b_off, b_hash, nb, hb, chunk_b)
      }

      exact_ok = mmap_verify_keep_exact(ha, a_off, na, a_keep, hb, b_off, nb, b_keep, chunk_a, chunk_b)
      if exact_ok {
        rc = emit_unified_diff_mmap(
          path_a, path_a_len, ha, a_off, na, a_keep,
          path_b, path_b_len, hb, b_off, nb, b_keep,
          lbl_a, lbl_a_len, has_lbl_a,
          lbl_b, lbl_b_len, has_lbl_b,
          ctx, chunk_a, git_mode
        )
      }
    }
  }
  let _ca = mmap_close(ha)
  let _cb = mmap_close(hb)
  if !exact_ok {
    return run_two_way_diff(0i32, path_a, path_a_len, path_b, path_b_len, lbl_a, lbl_a_len, has_lbl_a, lbl_b, lbl_b_len, has_lbl_b, path_a, 0usize, ctx, 120usize, false)
  }
  rc
}

fn run_two_way_diff(
  mode: i32, // 0 = unified, 1 = side-by-side, 2 = png, 3 = stats
  path_a: &[u8], path_a_len: usize,
  path_b: &[u8], path_b_len: usize,
  lbl_a: &[u8], lbl_a_len: usize, has_lbl_a: bool,
  lbl_b: &[u8], lbl_b_len: usize, has_lbl_b: bool,
  png_path: &[u8], png_plen: usize,
  ctx: usize, width: usize, color: bool
) -> i32 {
  let a_str: str = bytes_to_str(path_a, path_a_len)
  let b_str: str = bytes_to_str(path_b, path_b_len)
  let a_sz_i: i64 = safe_file_size_bytes(a_str)
  let b_sz_i: i64 = safe_file_size_bytes(b_str)
  if a_sz_i < 0i64 || b_sz_i < 0i64 {
    stderr_str("phase_diff: failed to open input file\n")
    return 2i32
  }
  if a_sz_i > 4294967295i64 || b_sz_i > 4294967295i64 {
    stderr_str("phase_diff: input exceeds the 32-bit line index\n")
    return 2i32
  }
  let a_sz: usize = a_sz_i as usize
  let b_sz: usize = b_sz_i as usize

  region r {
    let t0: u64 = now_ns()
    let mut a_buf = alloc<u8>(a_sz + 1usize) in r
    let mut b_buf = alloc<u8>(b_sz + 1usize) in r
    if read_bytes(a_str, a_buf) != a_sz_i || read_bytes(b_str, b_buf) != b_sz_i {
      stderr_str("phase_diff: could not read both files at their original sizes\n")
      return 2i32
    }

    if a_sz > a_buf.len() { return 2i32 }
    if b_sz > b_buf.len() { return 2i32 }
    let est_a: usize = a_sz / 24usize + 64usize
    let est_b: usize = b_sz / 24usize + 64usize
    let mut a_off = alloc<u32>(est_a + 1usize) in r
    let mut b_off = alloc<u32>(est_b + 1usize) in r
    let mut na: usize = index_file_lines(a_buf, a_sz, a_off)
    if na == 0usize && a_sz > 0usize {
      na = count_file_lines(a_buf, a_sz)
      a_off = alloc<u32>(na + 1usize) in r
      if a_off.len() < 1usize { return 2i32 }
      let _ia = index_file_lines(a_buf, a_sz, a_off)
    }
    let mut nb: usize = index_file_lines(b_buf, b_sz, b_off)
    if nb == 0usize && b_sz > 0usize {
      nb = count_file_lines(b_buf, b_sz)
      b_off = alloc<u32>(nb + 1usize) in r
      if b_off.len() < 1usize { return 2i32 }
      let _ib = index_file_lines(b_buf, b_sz, b_off)
    }

    let mut a_keep = alloc<u8>(if na == 0usize { 1usize } else { na }) in r
    let mut b_keep = alloc<u8>(if nb == 0usize { 1usize } else { nb }) in r
    if na > a_keep.len() { return 2i32 }
    if nb > b_keep.len() { return 2i32 }
    if na >= a_off.len() { return 2i32 }
    if nb >= b_off.len() { return 2i32 }
    let matched: usize = compute_diff_keep(a_buf, a_off, na, b_buf, b_off, nb, a_keep, b_keep, DIFF_WORK_BUDGET)

    if mode == 0i32 {
      return emit_unified_diff_keep(
        path_a, path_a_len, a_buf, a_off, na, a_keep,
        path_b, path_b_len, b_buf, b_off, nb, b_keep,
        lbl_a, lbl_a_len, has_lbl_a,
        lbl_b, lbl_b_len, has_lbl_b,
        ctx
      )
    }

    let max_ops: usize = na + nb + 2usize
    let mut op = alloc<u8>(max_ops) in r
    let mut op_a = alloc<u32>(max_ops) in r
    let mut op_b = alloc<u32>(max_ops) in r
    if na + nb > op.len() { return 2i32 }
    if na + nb > op_a.len() { return 2i32 }
    if na + nb > op_b.len() { return 2i32 }
    let n_ops: usize = build_edit_script(a_keep, na, b_keep, nb, op, op_a, op_b)
    if n_ops > op.len() { return 2i32 }
    if n_ops > op_a.len() { return 2i32 }
    if n_ops > op_b.len() { return 2i32 }
    let t1: u64 = now_ns()

    let mut st = alloc<usize>(4usize) in r
    count_diff_stats(op, n_ops, ctx, st)
    let added: usize = st[0usize]
    let deleted: usize = st[1usize]
    let changed: usize = st[2usize]
    let hunks: usize = st[3usize]

    if mode == 1i32 {
      return emit_side_by_side_ansi(path_a, path_a_len, a_buf, a_off, path_b, path_b_len, b_buf, b_off, op, op_a, op_b, n_ops, ctx, width, color, added, deleted, changed, hunks)
    }

    if mode == 2i32 {
      return render_diff_png(png_path, png_plen, path_a, path_a_len, a_buf, a_off, path_b, path_b_len, b_buf, b_off, op, op_a, op_b, n_ops, ctx, added, deleted, changed, hunks)
    }

    // Mode 3: --stats (concise summary)
    let mut out = alloc<u8>(1024usize) in r
    let mut pos = alloc<usize>(2usize) in r
    pos[1usize] = 0usize
    pos[0usize] = 0usize
    out_str(out, pos, "PHASE_DIFF_STATS old_lines=")
    out_u64(out, pos, na as u64)
    out_str(out, pos, " new_lines=")
    out_u64(out, pos, nb as u64)
    out_str(out, pos, " matched=")
    out_u64(out, pos, matched as u64)
    out_str(out, pos, " added=")
    out_u64(out, pos, added as u64)
    out_str(out, pos, " deleted=")
    out_u64(out, pos, deleted as u64)
    out_str(out, pos, " changed=")
    out_u64(out, pos, changed as u64)
    out_str(out, pos, " hunks=")
    out_u64(out, pos, hunks as u64)
    out_str(out, pos, " edit_dist=")
    out_u64(out, pos, (added + deleted) as u64)
    out_str(out, pos, " diff_us=")
    out_u64(out, pos, (t1 - t0) / 1000u64)
    out_byte(out, pos, 10u8)
    out_flush(out, pos)
    pos[1usize] as i32
  }
}

fn main() -> i32 {
  let argc_i: i64 = cli_arg_count()
  if argc_i <= 1i64 {
    return print_usage()
  }
  let argc: usize = argc_i as usize

  region ar {
    let mut tmp = alloc<u8>(4097usize) in ar
    let mut p0 = alloc<u8>(4097usize) in ar
    let mut p1 = alloc<u8>(4097usize) in ar
    let mut p2 = alloc<u8>(4097usize) in ar
    let mut png_p = alloc<u8>(4097usize) in ar
    let mut out_p = alloc<u8>(4097usize) in ar
    let mut lbl_a = alloc<u8>(4097usize) in ar
    let mut lbl_b = alloc<u8>(4097usize) in ar

    let mut p0_len: usize = 0usize
    let mut p1_len: usize = 0usize
    let mut p2_len: usize = 0usize
    let mut png_len: usize = 0usize
    let mut out_len: usize = 0usize
    let mut lbl_a_len: usize = 0usize
    let mut lbl_b_len: usize = 0usize
    let mut has_lbl_a: bool = false
    let mut has_lbl_b: bool = false
    let mut n_pos: usize = 0usize

    let mut mode: i32 = 0i32 // 0=unified, 1=sbs, 2=png, 3=stats, 4=merge
    let mut ctx: usize = 3usize
    let mut width: usize = 120usize
    let mut color: bool = true
    let mut show_stats: bool = false
    let mut paths_only = false
    let mut git_mode = false

    let mut i: usize = 1usize
    while i < argc {
      let n_i: i64 = cli_arg_bytes(i, tmp)
      if n_i <= 0i64 || n_i >= tmp.len() as i64 {
        stderr_str("phase_diff: empty or too long argument\n")
        return 2i32
      }
      let n: usize = n_i as usize
      if patch_label(tmp, n) < 0i32 {
        stderr_str("phase_diff: a file label cannot contain control characters\n")
        return 2i32
      }

      if !paths_only && arg_eq(tmp, n, "--") {
        paths_only = true
      } else if !paths_only && (arg_eq(tmp, n, "-h") || arg_eq(tmp, n, "--help")) {
        return print_usage()
      } else if !paths_only && (arg_eq(tmp, n, "-u") || arg_eq(tmp, n, "--unified")) {
        mode = 0i32
      } else if !paths_only && (arg_eq(tmp, n, "-U") || arg_eq(tmp, n, "--width")) {
        let context = arg_eq(tmp, n, "-U")
        let limit = if context { 8589934590usize } else { 65535usize }
        i = i + 1usize
        let vn = if i < argc { cli_arg_bytes(i, tmp) } else { 0i64 }
        let v = if vn > 0i64 && vn < tmp.len() as i64 { parse_count(tmp, vn as usize, limit) } else { -1i64 }
        if v < 0i64 {
          stderr_str("phase_diff: expected a valid line count or terminal width\n")
          return 2i32
        }
        if context { ctx = v as usize } else { width = v as usize }
      } else if !paths_only && (arg_eq(tmp, n, "--side-by-side") || arg_eq(tmp, n, "-y")) {
        mode = 1i32
      } else if !paths_only && arg_eq(tmp, n, "--git") {
        git_mode = true
      } else if !paths_only && arg_eq(tmp, n, "--no-color") {
        color = false
      } else if !paths_only && arg_eq(tmp, n, "--label") {
        if has_lbl_b {
          stderr_str("phase_diff: at most two --label flags are supported\n")
          return 2i32
        }
        i = i + 1usize
        if i >= argc {
          stderr_str("phase_diff: --label requires a non-empty value\n")
          return 2i32
        }
        if !has_lbl_a {
          let vn = cli_arg_bytes(i, lbl_a)
          if vn <= 0i64 || vn >= lbl_a.len() as i64 || patch_label(lbl_a, vn as usize) < 0i32 {
            stderr_str("phase_diff: --label requires a valid non-empty value\n")
            return 2i32
          }
          lbl_a_len = vn as usize
          has_lbl_a = true
        } else {
          let vn = cli_arg_bytes(i, lbl_b)
          if vn <= 0i64 || vn >= lbl_b.len() as i64 || patch_label(lbl_b, vn as usize) < 0i32 {
            stderr_str("phase_diff: --label requires a valid non-empty value\n")
            return 2i32
          }
          lbl_b_len = vn as usize
          has_lbl_b = true
        }
      } else if !paths_only && arg_eq(tmp, n, "--png") {
        mode = 2i32
        i = i + 1usize
        let vn = if i < argc { cli_arg_bytes(i, png_p) } else { 0i64 }
        if vn <= 0i64 || vn >= png_p.len() as i64 || png_len > 0usize || patch_label(png_p, vn as usize) < 0i32 {
          stderr_str("phase_diff: --png requires one output path\n")
          return 2i32
        }
        png_len = vn as usize
      } else if !paths_only && arg_eq(tmp, n, "--stats") {
        show_stats = true
      } else if !paths_only && (arg_eq(tmp, n, "--merge") || arg_eq(tmp, n, "merge")) {
        mode = 4i32
      } else if !paths_only && arg_eq(tmp, n, "-o") {
        i = i + 1usize
        let vn = if i < argc { cli_arg_bytes(i, out_p) } else { 0i64 }
        if vn <= 0i64 || vn >= out_p.len() as i64 || out_len > 0usize {
          stderr_str("phase_diff: -o requires one output path\n")
          return 2i32
        }
        out_len = vn as usize
      } else {
        if !paths_only && tmp[0usize] == 45u8 {
          stderr_str("phase_diff: unknown option, use -- before file paths\n")
          return 2i32
        }
        if n_pos == 0usize {
          for k in 0usize..n { p0[k] = tmp[k] }
          p0_len = n
        } else if n_pos == 1usize {
          for k in 0usize..n { p1[k] = tmp[k] }
          p1_len = n
        } else if n_pos == 2usize {
          for k in 0usize..n { p2[k] = tmp[k] }
          p2_len = n
        }
        n_pos = n_pos + 1usize
      }
      i = i + 1usize
    }

    if (png_len > 0usize && mode != 2i32) || (out_len > 0usize && mode != 4i32) {
      stderr_str("phase_diff: destination does not match the output mode\n")
      return 2i32
    }
    if (has_lbl_a || has_lbl_b) && (mode != 0i32 || show_stats) {
      stderr_str("phase_diff: --label is only supported in unified diff mode\n")
      return 2i32
    }
    if mode == 4i32 {
      if n_pos != 3usize {
        stderr_str("phase_diff: --merge requires <base> <ours> <theirs>\n")
        return 2i32
      }
      return run_three_way_merge(p0, p0_len, p1, p1_len, p2, p2_len, out_p, out_len, show_stats)
    }

    if n_pos != 2usize {
      stderr_str("phase_diff: expected <old> <new> file paths\n")
      return 2i32
    }
    if show_stats && mode != 2i32 { mode = 3i32 }

    if mode == 0i32 {
      return run_two_way_diff_mmap(p0, p0_len, p1, p1_len, lbl_a, lbl_a_len, has_lbl_a, lbl_b, lbl_b_len, has_lbl_b, ctx, git_mode)
    }
    run_two_way_diff(mode, p0, p0_len, p1, p1_len, lbl_a, lbl_a_len, has_lbl_a, lbl_b, lbl_b_len, has_lbl_b, png_p, png_len, ctx, width, color)
  }
}
