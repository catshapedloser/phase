// phase_http_router: Pure safe Phase radix/trie HTTP router & HTTP/1.1 request parser.
// Fixes overlapping param routes side-by-side (e.g. /{year}/{month} alongside /{threadId})
// with strict per-request isolation, static > param > wildcard precedence, per-method dispatch
// (GET/POST/PUT/DELETE/PATCH), 404 vs 405 Method Not Allowed with Allow header,
// percent-decoding, and strict path traversal / HTTP smuggling rejection.
//
// Zero unsafe. Zero extern "C". Pure ASCII source. LF line endings.
//
// CLI modes:
//   --selftest [--json]          Run deterministic router + HTTP/1.1 parser test suite
//   --match <METHOD> <PATH> [--json]  Match a request against the built-in route table
//   --no-color                   Accepted (output is always plain ASCII)
//   --help, -h                   Print usage and exit 0
//
// Unknown flags, missing args, or extra args fail closed (rc=2, stdout=0 B, stderr reason).

// ---------- Method bitmasks ----------
// 1=GET, 2=POST, 4=PUT, 8=DELETE, 16=PATCH

fn method_from_bytes(buf: &[u8], off: usize, len: usize) -> i64 {
  if off + len > buf.len() {
    return 0
  }
  if len == 3usize {
    if buf[off] == 71u8 && buf[off + 1usize] == 69u8 && buf[off + 2usize] == 84u8 {
      return 1
    }
    if buf[off] == 80u8 && buf[off + 1usize] == 85u8 && buf[off + 2usize] == 84u8 {
      return 4
    }
    return 0
  }
  if len == 4usize {
    if buf[off] == 80u8 && buf[off + 1usize] == 79u8 && buf[off + 2usize] == 83u8 && buf[off + 3usize] == 84u8 {
      return 2
    }
    return 0
  }
  if len == 5usize {
    if buf[off] == 80u8 && buf[off + 1usize] == 65u8 && buf[off + 2usize] == 84u8 && buf[off + 3usize] == 67u8 && buf[off + 4usize] == 72u8 {
      return 16
    }
    return 0
  }
  if len == 6usize {
    if buf[off] == 68u8 && buf[off + 1usize] == 69u8 && buf[off + 2usize] == 76u8 && buf[off + 3usize] == 69u8 && buf[off + 4usize] == 84u8 && buf[off + 5usize] == 69u8 {
      return 8
    }
    return 0
  }
  return 0
}

fn method_index(mask: i64) -> usize {
  if mask == 1 { return 0usize }
  if mask == 2 { return 1usize }
  if mask == 4 { return 2usize }
  if mask == 8 { return 3usize }
  if mask == 16 { return 4usize }
  return 5usize
}

// ---------- Byte buffer helpers ----------

fn b_push(out: &mut [u8], pos: usize, ch: u8) -> usize {
  if pos < out.len() {
    out[pos] = ch
    return pos + 1usize
  }
  return pos
}

fn b_push_str(out: &mut [u8], pos: usize, s: str) -> usize {
  let mut p: usize = pos
  let n: usize = s.len()
  let olen: usize = out.len()
  let mut i: usize = 0usize
  while i < n && p < olen {
    out[p] = str_byte(s, i)
    p = p + 1usize
    i = i + 1usize
  }
  return p
}

fn b_push_slice(out: &mut [u8], pos: usize, src: &[u8], off: usize, len: usize) -> usize {
  let mut p: usize = pos
  let olen: usize = out.len()
  let slen: usize = src.len()
  let mut i: usize = 0usize
  while i < len && p < olen && off + i < slen {
    out[p] = src[off + i]
    p = p + 1usize
    i = i + 1usize
  }
  return p
}

fn b_push_json_escaped(out: &mut [u8], pos: usize, src: &[u8], off: usize, len: usize) -> usize {
  let mut p: usize = pos
  let olen: usize = out.len()
  let slen: usize = src.len()
  let mut i: usize = 0usize
  while i < len && off + i < slen && p < olen {
    let ch: u8 = src[off + i]
    if ch == 34u8 || ch == 92u8 {
      p = b_push(out, p, 92u8)
      p = b_push(out, p, ch)
    } else if ch == 10u8 {
      p = b_push(out, p, 92u8)
      p = b_push(out, p, 110u8)
    } else if ch == 13u8 {
      p = b_push(out, p, 92u8)
      p = b_push(out, p, 114u8)
    } else if ch == 9u8 {
      p = b_push(out, p, 92u8)
      p = b_push(out, p, 116u8)
    } else if ch >= 32u8 && ch <= 126u8 {
      p = b_push(out, p, ch)
    } else {
      p = b_push(out, p, 63u8)
    }
    i = i + 1usize
  }
  return p
}

fn b_push_u64(out: &mut [u8], pos: usize, v_in: u64) -> usize {
  let mut p: usize = pos
  if v_in == 0u64 {
    return b_push(out, p, 48u8)
  }
  let mut v: u64 = v_in
  let start: usize = p
  let olen: usize = out.len()
  while v > 0u64 && p < olen {
    let d: u8 = (48u64 + (v % 10u64)) as u8
    out[p] = d
    p = p + 1usize
    v = v / 10u64
  }
  // reverse digits in place
  let mut lo: usize = start
  let mut hi: usize = p
  while lo + 1usize < hi {
    hi = hi - 1usize
    if lo < olen && hi < olen {
      let tmp: u8 = out[lo]
      out[lo] = out[hi]
      out[hi] = tmp
    }
    lo = lo + 1usize
  }
  return p
}

fn b_push_allow(out: &mut [u8], pos: usize, mask: i64) -> usize {
  let mut p: usize = pos
  let mut first: i64 = 1
  if (mask & 1) != 0 {
    p = b_push_str(out, p, "GET")
    first = 0
  }
  if (mask & 2) != 0 {
    if first == 0 { p = b_push_str(out, p, ", ") }
    p = b_push_str(out, p, "POST")
    first = 0
  }
  if (mask & 4) != 0 {
    if first == 0 { p = b_push_str(out, p, ", ") }
    p = b_push_str(out, p, "PUT")
    first = 0
  }
  if (mask & 8) != 0 {
    if first == 0 { p = b_push_str(out, p, ", ") }
    p = b_push_str(out, p, "DELETE")
    first = 0
  }
  if (mask & 16) != 0 {
    if first == 0 { p = b_push_str(out, p, ", ") }
    p = b_push_str(out, p, "PATCH")
  }
  return p
}

fn write_err_str(s: str) -> () {
  let mut ebuf: [u8; 160] = [0u8; 160]
  let n: usize = b_push_str(&mut ebuf, 0usize, s)
  let n2: usize = b_push(&mut ebuf, n, 10u8)
  if n2 <= ebuf.len() {
    let _w: i64 = write_stderr_bytes(&ebuf[0usize..n2])
    stderr_flush()
  }
}

fn write_out_slice(buf: &[u8], len: usize) -> () {
  let n: usize = if len <= buf.len() { len } else { buf.len() }
  if n > 0usize {
    let _w: i64 = write_stdout_bytes(&buf[0usize..n])
  }
}

fn bytes_eq_str(buf: &[u8], len: usize, s: str) -> bool {
  if len != s.len() || len > buf.len() {
    return false
  }
  let mut i: usize = 0usize
  while i < len {
    if buf[i] != str_byte(s, i) {
      return false
    }
    i = i + 1usize
  }
  return true
}

fn bytes_eq_range(a: &[u8], a_off: usize, a_len: usize, b: &[u8], b_off: usize, b_len: usize) -> bool {
  if a_len != b_len {
    return false
  }
  if a_off + a_len > a.len() || b_off + b_len > b.len() {
    return false
  }
  let mut i: usize = 0usize
  while i < a_len {
    if a[a_off + i] != b[b_off + i] {
      return false
    }
    i = i + 1usize
  }
  return true
}

fn bytes_eq_range_str(a: &[u8], a_off: usize, a_len: usize, s: str) -> bool {
  if a_len != s.len() || a_off + a_len > a.len() {
    return false
  }
  let mut i: usize = 0usize
  while i < a_len {
    if a[a_off + i] != str_byte(s, i) {
      return false
    }
    i = i + 1usize
  }
  return true
}

// ---------- Hex & percent decoding + traversal checks ----------

fn hex_val(ch: u8) -> i64 {
  if ch >= 48u8 && ch <= 57u8 { return (ch - 48u8) as i64 }
  if ch >= 65u8 && ch <= 70u8 { return (ch - 55u8) as i64 }
  if ch >= 97u8 && ch <= 102u8 { return (ch - 87u8) as i64 }
  return -1
}

fn is_token_char(ch: u8) -> bool {
  if ch >= 65u8 && ch <= 90u8 { return true }
  if ch >= 97u8 && ch <= 122u8 { return true }
  if ch >= 48u8 && ch <= 57u8 { return true }
  if ch == 45u8 || ch == 95u8 || ch == 46u8 || ch == 33u8 || ch == 126u8 { return true }
  return false
}

// Decodes one URL path segment into `out[out_pos..]`.
// Returns:
//   >= 0 : decoded byte length written
//   -1   : malformed percent escape
//   -2   : forbidden control byte / NUL / backslash
//   -3   : encoded slash (%2F/%2f) smuggling
//   -4   : buffer overflow
fn decode_segment(src: &[u8], off: usize, len: usize, out: &mut [u8], out_pos: usize) -> i64 {
  if off + len > src.len() {
    return -1
  }
  let mut i: usize = 0usize
  let mut p: usize = out_pos
  let olen: usize = out.len()
  while i < len {
    let ch: u8 = src[off + i]
    let mut b: u8 = ch
    if ch == 37u8 {
      if i + 2usize >= len {
        return -1
      }
      let hi: i64 = hex_val(src[off + i + 1usize])
      let lo: i64 = hex_val(src[off + i + 2usize])
      if hi < 0 || lo < 0 {
        return -1
      }
      b = ((hi * 16) + lo) as u8
      if b == 47u8 {
        return -3
      }
      i = i + 3usize
    } else {
      i = i + 1usize
    }
    if b == 0u8 || b == 92u8 || b < 32u8 || b == 127u8 {
      return -2
    }
    if p >= olen {
      return -4
    }
    out[p] = b
    p = p + 1usize
  }
  return (p - out_pos) as i64
}

// Splits and percent-decodes a request path (stripping ?query and #fragment).
// Writes decoded segments into `seg_buf`, offsets into `seg_off`, lengths into `seg_len`.
// Returns segment count (>= 0), or negative error code:
//   -10 : path does not start with '/' or empty
//   -11 : malformed percent escape
//   -12 : forbidden byte (NUL, backslash, control)
//   -13 : encoded slash (%2F) smuggling
//   -14 : path traversal segment ('.' or '..')
//   -15 : too many segments or buffer overflow
fn parse_and_validate_path(
  raw: &[u8],
  raw_len: usize,
  seg_buf: &mut [u8],
  seg_off: &mut [usize],
  seg_len: &mut [usize],
  query_out: &mut [usize]
) -> i64 {
  // query_out[0] = query_off, query_out[1] = query_len
  query_out[0usize] = 0usize
  query_out[1usize] = 0usize
  if raw_len == 0usize || raw_len > raw.len() {
    return -10
  }
  if raw[0usize] != 47u8 {
    return -10
  }
  // Find path end at '?' or '#' and reject control/NUL/backslash in raw target
  let mut path_end: usize = raw_len
  let mut q_start: usize = 0usize
  let mut q_end: usize = 0usize
  let mut i: usize = 0usize
  while i < raw_len {
    let ch: u8 = raw[i]
    if ch == 0u8 || ch < 32u8 || ch == 127u8 || ch == 92u8 {
      return -12
    }
    if ch == 63u8 && path_end == raw_len {
      path_end = i
      q_start = i + 1usize
    } else if ch == 35u8 {
      if path_end == raw_len {
        path_end = i
      } else if q_end == 0usize && q_start > 0usize {
        q_end = i
      }
      break
    }
    i = i + 1usize
  }
  if q_start > 0usize {
    if q_end == 0usize {
      q_end = raw_len
    }
    if q_end >= q_start {
      query_out[0usize] = q_start
      query_out[1usize] = q_end - q_start
    }
  }

  let mut count: usize = 0usize
  let mut out_pos: usize = 0usize
  let mut pos: usize = 1usize
  while pos < path_end {
    // Skip consecutive slashes
    while pos < path_end && raw[pos] == 47u8 {
      pos = pos + 1usize
    }
    if pos >= path_end {
      break
    }
    let start: usize = pos
    while pos < path_end && raw[pos] != 47u8 {
      pos = pos + 1usize
    }
    let raw_seg_len: usize = pos - start
    if count >= seg_off.len() || count >= seg_len.len() {
      return -15
    }
    let dec_n: i64 = decode_segment(raw, start, raw_seg_len, seg_buf, out_pos)
    if dec_n == -1 { return -11 }
    if dec_n == -2 { return -12 }
    if dec_n == -3 { return -13 }
    if dec_n < 0 { return -15 }
    let dlen: usize = dec_n as usize
    // Reject "." and ".." after percent-decoding
    if dlen == 1usize && out_pos < seg_buf.len() && seg_buf[out_pos] == 46u8 {
      return -14
    }
    if dlen == 2usize && out_pos + 1usize < seg_buf.len() && seg_buf[out_pos] == 46u8 && seg_buf[out_pos + 1usize] == 46u8 {
      return -14
    }
    seg_off[count] = out_pos
    seg_len[count] = dlen
    out_pos = out_pos + dlen
    count = count + 1usize
  }
  return count as i64
}

fn path_err_str(code: i64) -> str {
  if code == -10 { return "path must start with '/'" }
  if code == -11 { return "malformed percent-encoding" }
  if code == -12 { return "forbidden byte in path" }
  if code == -13 { return "encoded slash rejected" }
  if code == -14 { return "path traversal rejected" }
  if code == -15 { return "path exceeds router limits" }
  return "invalid path"
}

// ---------- Radix / Trie HTTP Router ----------
//
// Node arrays (flat SoA inside region):
//   node_static_head[n]: index into edge table (next sibling link), -1 if none
//   node_param_child[n]: node id for single shared param child ({*}), -1 if none
//   node_wild_child[n]:  node id for wildcard child (*rest), -1 if none
//   node_route_id[n*5 + m]: route id (>= 0) for method index m (0..4), -1 if none
//   node_allow_mask[n]: bitmask of methods registered directly on node n
//
// Overlapping param routes side-by-side (e.g. /{year}/{month} alongside /{threadId}):
//   Both share node_param_child[root] = P.
//   Node P holds GET -> route_id("thread_show") with param_names = ["threadId"],
//   AND node P also has node_param_child[P] = Q holding GET -> route_id("archive_month")
//   with param_names = ["year", "month"].
//   Because param names are stored PER ROUTE (not on the shared trie node!),
//   each route extracts its own exact parameter names with zero collision.

fn router_init(
  node_static_head: &mut [i64],
  node_param_child: &mut [i64],
  node_wild_child: &mut [i64],
  node_allow_mask: &mut [i64],
  node_route_id: &mut [i64],
  meta: &mut [usize]
) -> ()
  requires meta.len() >= 5usize
{
  // meta[0]=n_nodes, meta[1]=n_edges, meta[2]=n_routes, meta[3]=arena_pos, meta[4]=param_arena_entries
  let mut i: usize = 0usize
  while i < node_static_head.len() {
    node_static_head[i] = -1
    node_param_child[i] = -1
    node_wild_child[i] = -1
    node_allow_mask[i] = 0
    i = i + 1usize
  }
  let mut j: usize = 0usize
  while j < node_route_id.len() {
    node_route_id[j] = -1
    j = j + 1usize
  }
  meta[0usize] = 1usize
  meta[1usize] = 0usize
  meta[2usize] = 0usize
  meta[3usize] = 0usize
  meta[4usize] = 0usize
}

fn find_static_edge(
  node_id: usize,
  seg_buf: &[u8],
  s_off: usize,
  s_len: usize,
  node_static_head: &[i64],
  edge_seg_off: &[usize],
  edge_seg_len: &[usize],
  edge_child: &[i64],
  edge_next: &[i64],
  arena: &[u8]
) -> i64 {
  if node_id >= node_static_head.len() {
    return -1
  }
  let mut e: i64 = node_static_head[node_id]
  while e >= 0 {
    let ei: usize = e as usize
    if ei >= edge_seg_off.len() || ei >= edge_seg_len.len() || ei >= edge_child.len() || ei >= edge_next.len() {
      break
    }
    if bytes_eq_range(arena, edge_seg_off[ei], edge_seg_len[ei], seg_buf, s_off, s_len) {
      return edge_child[ei]
    }
    e = edge_next[ei]
  }
  return -1
}

// Adds a route pattern (e.g. "/{year}/{month}") for `method_mask` with `handler_name`.
// Returns route id (>= 0), or negative on error.
fn router_add_route(
  method_mask: i64,
  pattern: str,
  handler_name: str,
  node_static_head: &mut [i64],
  node_param_child: &mut [i64],
  node_wild_child: &mut [i64],
  node_allow_mask: &mut [i64],
  node_route_id: &mut [i64],
  edge_seg_off: &mut [usize],
  edge_seg_len: &mut [usize],
  edge_child: &mut [i64],
  edge_next: &mut [i64],
  route_handler_off: &mut [usize],
  route_handler_len: &mut [usize],
  route_param_start: &mut [usize],
  route_param_count: &mut [usize],
  pname_off: &mut [usize],
  pname_len: &mut [usize],
  arena: &mut [u8],
  meta: &mut [usize]
) -> i64 {
  let midx: usize = method_index(method_mask)
  if midx >= 5usize {
    return -1
  }
  let plen: usize = pattern.len()
  if plen == 0usize || str_byte(pattern, 0usize) != 47u8 {
    return -2
  }
  let rid: usize = meta[2usize]
  if rid >= route_handler_off.len() || rid >= route_handler_len.len() || rid >= route_param_start.len() || rid >= route_param_count.len() {
    return -3
  }
  let p_start: usize = meta[4usize]
  let mut p_cnt: usize = 0usize
  let mut cur: usize = 0usize
  let mut pos: usize = 1usize
  while pos < plen {
    while pos < plen && str_byte(pattern, pos) == 47u8 {
      pos = pos + 1usize
    }
    if pos >= plen {
      break
    }
    let seg_start: usize = pos
    while pos < plen && str_byte(pattern, pos) != 47u8 {
      pos = pos + 1usize
    }
    let seg_len: usize = pos - seg_start
    let first: u8 = str_byte(pattern, seg_start)
    let last: u8 = str_byte(pattern, seg_start + seg_len - 1usize)
    if first == 42u8 {
      // Wildcard segment: *name (must be last segment)
      if seg_len < 2usize {
        return -4
      }
      if pos < plen {
        return -5
      }
      let p_idx: usize = p_start + p_cnt
      if p_idx >= pname_off.len() || p_idx >= pname_len.len() {
        return -6
      }
      let noff: usize = meta[3usize]
      let mut npos: usize = noff
      let mut k: usize = 1usize
      while k < seg_len {
        npos = b_push(arena, npos, str_byte(pattern, seg_start + k))
        k = k + 1usize
      }
      meta[3usize] = npos
      pname_off[p_idx] = noff
      pname_len[p_idx] = npos - noff
      p_cnt = p_cnt + 1usize
      if cur >= node_wild_child.len() {
        return -7
      }
      if node_wild_child[cur] < 0 {
        let nid: usize = meta[0usize]
        if nid >= node_static_head.len() {
          return -7
        }
        node_wild_child[cur] = nid as i64
        meta[0usize] = nid + 1usize
      }
      cur = node_wild_child[cur] as usize
    } else if first == 123u8 && last == 125u8 {
      // Param segment: {name}
      if seg_len < 3usize {
        return -4
      }
      let p_idx: usize = p_start + p_cnt
      if p_idx >= pname_off.len() || p_idx >= pname_len.len() {
        return -6
      }
      let noff: usize = meta[3usize]
      let mut npos: usize = noff
      let mut k: usize = 1usize
      while k + 1usize < seg_len {
        npos = b_push(arena, npos, str_byte(pattern, seg_start + k))
        k = k + 1usize
      }
      meta[3usize] = npos
      pname_off[p_idx] = noff
      pname_len[p_idx] = npos - noff
      p_cnt = p_cnt + 1usize
      if cur >= node_param_child.len() {
        return -7
      }
      if node_param_child[cur] < 0 {
        let nid: usize = meta[0usize]
        if nid >= node_static_head.len() {
          return -7
        }
        node_param_child[cur] = nid as i64
        meta[0usize] = nid + 1usize
      }
      cur = node_param_child[cur] as usize
    } else {
      // Static segment: check if edge already exists
      if cur >= node_static_head.len() {
        return -7
      }
      let mut found: i64 = -1
      let mut e: i64 = node_static_head[cur]
      while e >= 0 {
        let ei: usize = e as usize
        if ei >= edge_seg_off.len() || ei >= edge_seg_len.len() || ei >= edge_child.len() || ei >= edge_next.len() {
          break
        }
        let mut match_ok: bool = edge_seg_len[ei] == seg_len && edge_seg_off[ei] + seg_len <= arena.len()
        if match_ok {
          let mut k: usize = 0usize
          while k < seg_len {
            if arena[edge_seg_off[ei] + k] != str_byte(pattern, seg_start + k) {
              match_ok = false
              break
            }
            k = k + 1usize
          }
        }
        if match_ok {
          found = edge_child[ei]
          break
        }
        e = edge_next[ei]
      }
      if found >= 0 {
        cur = found as usize
      } else {
        let nid: usize = meta[0usize]
        let eid: usize = meta[1usize]
        if nid >= node_static_head.len() || eid >= edge_seg_off.len() || eid >= edge_seg_len.len() || eid >= edge_child.len() || eid >= edge_next.len() {
          return -7
        }
        let soff: usize = meta[3usize]
        let mut spos: usize = soff
        let mut k: usize = 0usize
        while k < seg_len {
          spos = b_push(arena, spos, str_byte(pattern, seg_start + k))
          k = k + 1usize
        }
        meta[3usize] = spos
        edge_seg_off[eid] = soff
        edge_seg_len[eid] = spos - soff
        edge_child[eid] = nid as i64
        edge_next[eid] = node_static_head[cur]
        node_static_head[cur] = eid as i64
        meta[0usize] = nid + 1usize
        meta[1usize] = eid + 1usize
        cur = nid
      }
    }
  }
  let slot: usize = cur * 5usize + midx
  if cur >= node_allow_mask.len() || slot >= node_route_id.len() {
    return -7
  }
  // Reject duplicate exact method+pattern registration
  if node_route_id[slot] >= 0 {
    return -8
  }
  let hoff: usize = meta[3usize]
  let hend: usize = b_push_str(arena, hoff, handler_name)
  meta[3usize] = hend
  route_handler_off[rid] = hoff
  route_handler_len[rid] = hend - hoff
  route_param_start[rid] = p_start
  route_param_count[rid] = p_cnt
  node_route_id[slot] = rid as i64
  node_allow_mask[cur] = node_allow_mask[cur] | method_mask
  meta[2usize] = rid + 1usize
  meta[4usize] = p_start + p_cnt
  return rid as i64
}

// Explicit iterative backtracking match with static > param > wildcard precedence.
// Tracks union of allowed methods across all path-matching nodes for accurate 405 responses.
// Isolated per call: all capture outputs go strictly into caller-owned buffers.
//
// Returns HTTP status: 200 (matched), 405 (method not allowed), 404 (not found).
// On 200: res[0]=route_id, res[1]=param_count, res[2]=allow_mask (node's methods).
// On 405: res[0]=-1, res[1]=0, res[2]=allow_mask (union of methods for matching path).
// On 404: res[0]=-1, res[1]=0, res[2]=0.
fn router_match_segments(
  method_mask: i64,
  seg_buf: &[u8],
  seg_off: &[usize],
  seg_len: &[usize],
  seg_count: usize,
  node_static_head: &[i64],
  node_param_child: &[i64],
  node_wild_child: &[i64],
  node_allow_mask: &[i64],
  node_route_id: &[i64],
  arena: &[u8],
  edge_seg_off: &[usize],
  edge_seg_len: &[usize],
  edge_child: &[i64],
  edge_next: &[i64],
  cap_off: &mut [usize],
  cap_len: &mut [usize],
  cap_is_wild: &mut [usize],
  res: &mut [i64]
) -> i64 {
  let midx: usize = method_index(method_mask)
  if midx >= 5usize {
    res[0usize] = -1
    res[1usize] = 0
    res[2usize] = 0
    return 400
  }
  // Explicit stack for DFS backtracking (order pushed: wild, param, static -> static popped first)
  let mut st_node: [usize; 64] = [0usize; 64]
  let mut st_seg: [usize; 64] = [0usize; 64]
  let mut st_cap: [usize; 64] = [0usize; 64]
  let mut st_kind: [usize; 64] = [0usize; 64] // 0=root, 1=static, 2=param, 3=wild
  let mut st_wstart: [usize; 64] = [0usize; 64]
  let mut sp: usize = 0usize

  // Best-so-far param trace saved per depth (simple fixed scratch for backtracking)
  let mut tmp_off: [usize; 8] = [0usize; 8]
  let mut tmp_len: [usize; 8] = [0usize; 8]
  let mut tmp_wild: [usize; 8] = [0usize; 8]

  st_node[0usize] = 0usize
  st_seg[0usize] = 0usize
  st_cap[0usize] = 0usize
  st_kind[0usize] = 0usize
  st_wstart[0usize] = 0usize
  sp = 1usize

  let mut allow_union: i64 = 0
  let mut matched_rid: i64 = -1
  let mut matched_caps: usize = 0usize
  let mut matched_allow: i64 = 0

  while sp > 0usize {
    sp = sp - 1usize
    let node: usize = st_node[sp]
    let si: usize = st_seg[sp]
    let ci: usize = st_cap[sp]
    let kind: usize = st_kind[sp]
    let wstart: usize = st_wstart[sp]

    // Record capture for param or wild transitions
    let mut next_ci: usize = ci
    if kind == 2usize && ci < tmp_off.len() && wstart < seg_off.len() && wstart < seg_len.len() {
      tmp_off[ci] = seg_off[wstart]
      tmp_len[ci] = seg_len[wstart]
      tmp_wild[ci] = 0usize
      next_ci = ci + 1usize
    } else if kind == 3usize && ci < tmp_off.len() {
      tmp_off[ci] = wstart
      tmp_len[ci] = seg_count - wstart
      tmp_wild[ci] = 1usize
      next_ci = ci + 1usize
    }

    if si == seg_count || kind == 3usize {
      if node < node_allow_mask.len() {
        let nm: i64 = node_allow_mask[node]
        if nm != 0 {
          allow_union = allow_union | nm
          let slot: usize = node * 5usize + midx
          if slot < node_route_id.len() && node_route_id[slot] >= 0 {
            matched_rid = node_route_id[slot]
            matched_caps = next_ci
            matched_allow = nm
            // First match in static > param > wild order wins immediately
            break
          }
        }
      }
      if kind == 3usize {
        continue
      }
    }

    if si < seg_count && node < node_static_head.len() {
      // Push in REVERSE priority order so LIFO pop visits static -> param -> wild
      let wn: i64 = node_wild_child[node]
      if wn >= 0 && sp < 64usize {
        st_node[sp] = wn as usize
        st_seg[sp] = seg_count
        st_cap[sp] = next_ci
        st_kind[sp] = 3usize
        st_wstart[sp] = si
        sp = sp + 1usize
      }
      let pn: i64 = node_param_child[node]
      if pn >= 0 && sp < 64usize {
        st_node[sp] = pn as usize
        st_seg[sp] = si + 1usize
        st_cap[sp] = next_ci
        st_kind[sp] = 2usize
        st_wstart[sp] = si
        sp = sp + 1usize
      }
      let sn: i64 = find_static_edge(
        node, seg_buf, seg_off[si], seg_len[si],
        node_static_head, edge_seg_off, edge_seg_len, edge_child, edge_next, arena
      )
      if sn >= 0 && sp < 64usize {
        st_node[sp] = sn as usize
        st_seg[sp] = si + 1usize
        st_cap[sp] = next_ci
        st_kind[sp] = 1usize
        st_wstart[sp] = si
        sp = sp + 1usize
      }
    }
  }

  if matched_rid >= 0 {
    let mut k: usize = 0usize
    while k < matched_caps && k < cap_off.len() && k < tmp_off.len() {
      cap_off[k] = tmp_off[k]
      cap_len[k] = tmp_len[k]
      cap_is_wild[k] = tmp_wild[k]
      k = k + 1usize
    }
    res[0usize] = matched_rid
    res[1usize] = matched_caps as i64
    res[2usize] = matched_allow
    return 200
  }
  if allow_union != 0 {
    res[0usize] = -1
    res[1usize] = 0
    res[2usize] = allow_union
    return 405
  }
  res[0usize] = -1
  res[1usize] = 0
  res[2usize] = 0
  return 404
}

// Writes one captured param value (joining segments with '/' for wildcards).
fn push_cap_value(
  out: &mut [u8],
  pos: usize,
  seg_buf: &[u8],
  seg_off: &[usize],
  seg_len: &[usize],
  cap_off_i: usize,
  cap_len_i: usize,
  is_wild: usize,
  json_esc: bool
) -> usize {
  let mut p: usize = pos
  if is_wild == 0usize {
    if json_esc {
      return b_push_json_escaped(out, p, seg_buf, cap_off_i, cap_len_i)
    }
    return b_push_slice(out, p, seg_buf, cap_off_i, cap_len_i)
  }
  let mut s: usize = 0usize
  while s < cap_len_i {
    let idx: usize = cap_off_i + s
    if idx >= seg_off.len() || idx >= seg_len.len() {
      break
    }
    if s > 0usize {
      p = b_push(out, p, 47u8)
    }
    if json_esc {
      p = b_push_json_escaped(out, p, seg_buf, seg_off[idx], seg_len[idx])
    } else {
      p = b_push_slice(out, p, seg_buf, seg_off[idx], seg_len[idx])
    }
    s = s + 1usize
  }
  return p
}

// ---------- Strict HTTP/1.1 Request Parser ----------

fn ascii_lower(ch: u8) -> u8 {
  if ch >= 65u8 && ch <= 90u8 {
    return ch + 32u8
  }
  return ch
}

fn header_name_eq_ci(buf: &[u8], off: usize, len: usize, target: str) -> bool {
  if len != target.len() || off + len > buf.len() {
    return false
  }
  let mut i: usize = 0usize
  while i < len {
    if ascii_lower(buf[off + i]) != ascii_lower(str_byte(target, i)) {
      return false
    }
    i = i + 1usize
  }
  return true
}

fn parse_u64_strict(buf: &[u8], off: usize, len: usize) -> i64 {
  if len == 0usize || off + len > buf.len() {
    return -1
  }
  let mut v: i64 = 0
  let mut i: usize = 0usize
  while i < len {
    let ch: u8 = buf[off + i]
    if ch < 48u8 || ch > 57u8 {
      return -1
    }
    if v > 100000000 {
      return -1
    }
    v = v * 10 + ((ch - 48u8) as i64)
    i = i + 1usize
  }
  return v
}

// Parses a raw HTTP/1.1 request in `req[0..req_len]`.
// Outputs:
//   out_meta[0] = method_mask (1..16)
//   out_meta[1] = target_off
//   out_meta[2] = target_len
//   out_meta[3] = http_minor (0 or 1)
//   out_meta[4] = header_count
//   out_meta[5] = body_off
//   out_meta[6] = body_len
//   out_meta[7] = has_host (0 or 1)
// Returns 0 on success, or negative error code:
//   -1: missing CRLFCRLF header terminator
//   -2: malformed request line
//   -3: unsupported method
//   -4: unsupported HTTP version
//   -5: malformed header line (missing ':' or empty name or ctl char)
//   -6: conflicting Content-Length / Transfer-Encoding smuggling
//   -7: invalid or truncated Content-Length
//   -8: missing Host header for HTTP/1.1
fn parse_http_request(req: &[u8], req_len: usize, out_meta: &mut [i64]) -> i64 {
  let mut i: usize = 0usize
  while i < out_meta.len() {
    out_meta[i] = 0
    i = i + 1usize
  }
  if req_len == 0usize || req_len > req.len() {
    return -2
  }
  // Find end of headers "\r\n\r\n"
  let mut hdr_end: usize = req_len
  let mut found_end: bool = false
  let mut p: usize = 0usize
  while p + 3usize < req_len {
    if req[p] == 13u8 && req[p + 1usize] == 10u8 && req[p + 2usize] == 13u8 && req[p + 3usize] == 10u8 {
      hdr_end = p + 2usize
      found_end = true
      break
    }
    p = p + 1usize
  }
  if !found_end {
    return -1
  }
  let body_off: usize = hdr_end + 2usize

  // Find end of request line "\r\n"
  let mut line_end: usize = 0usize
  while line_end + 1usize < hdr_end {
    if req[line_end] == 13u8 && req[line_end + 1usize] == 10u8 {
      break
    }
    line_end = line_end + 1usize
  }
  if line_end + 1usize >= hdr_end {
    return -2
  }
  // Split request line on exactly 2 single spaces: METHOD SP TARGET SP VERSION
  let mut sp1: usize = line_end
  let mut k: usize = 0usize
  while k < line_end {
    if req[k] == 32u8 {
      sp1 = k
      break
    }
    k = k + 1usize
  }
  if sp1 == 0usize || sp1 >= line_end {
    return -2
  }
  let mmask: i64 = method_from_bytes(req, 0usize, sp1)
  if mmask == 0 {
    return -3
  }
  let t_start: usize = sp1 + 1usize
  if t_start >= line_end || req[t_start] == 32u8 {
    return -2
  }
  let mut sp2: usize = line_end
  k = t_start
  while k < line_end {
    if req[k] == 32u8 {
      sp2 = k
      break
    }
    k = k + 1usize
  }
  if sp2 <= t_start || sp2 >= line_end {
    return -2
  }
  let t_len: usize = sp2 - t_start
  let v_start: usize = sp2 + 1usize
  let v_len: usize = line_end - v_start
  let mut minor: i64 = -1
  if bytes_eq_range_str(req, v_start, v_len, "HTTP/1.1") {
    minor = 1
  } else if bytes_eq_range_str(req, v_start, v_len, "HTTP/1.0") {
    minor = 0
  } else {
    return -4
  }

  // Parse headers strictly
  let mut cur: usize = line_end + 2usize
  let mut h_count: i64 = 0
  let mut has_host: i64 = 0
  let mut has_cl: i64 = 0
  let mut cl_val: i64 = 0
  let mut has_te: i64 = 0
  while cur < hdr_end {
    let mut nl: usize = cur
    while nl + 1usize < hdr_end {
      if req[nl] == 13u8 && req[nl + 1usize] == 10u8 {
        break
      }
      if req[nl] == 10u8 || req[nl] == 0u8 || req[nl] == 13u8 {
        return -5
      }
      nl = nl + 1usize
    }
    if nl == cur {
      break
    }
    // Find colon
    let mut colon: usize = nl
    k = cur
    while k < nl {
      if req[k] == 58u8 {
        colon = k
        break
      }
      k = k + 1usize
    }
    if colon == cur || colon >= nl {
      return -5
    }
    let name_len: usize = colon - cur
    // Validate header name chars (no whitespace/ctl)
    k = 0usize
    while k < name_len {
      let c: u8 = req[cur + k]
      if !is_token_char(c) {
        return -5
      }
      k = k + 1usize
    }
    let mut v_off: usize = colon + 1usize
    while v_off < nl && (req[v_off] == 32u8 || req[v_off] == 9u8) {
      v_off = v_off + 1usize
    }
    let mut v_end: usize = nl
    while v_end > v_off && (req[v_end - 1usize] == 32u8 || req[v_end - 1usize] == 9u8) {
      v_end = v_end - 1usize
    }
    let val_len: usize = v_end - v_off
    if header_name_eq_ci(req, cur, name_len, "Host") {
      if val_len == 0usize {
        return -5
      }
      has_host = 1
    } else if header_name_eq_ci(req, cur, name_len, "Content-Length") {
      let parsed_cl: i64 = parse_u64_strict(req, v_off, val_len)
      if parsed_cl < 0 {
        return -7
      }
      if has_cl == 1 && parsed_cl != cl_val {
        return -6
      }
      has_cl = 1
      cl_val = parsed_cl
    } else if header_name_eq_ci(req, cur, name_len, "Transfer-Encoding") {
      has_te = 1
    }
    h_count = h_count + 1
    if h_count > 64 {
      return -5
    }
    cur = nl + 2usize
  }
  if has_cl == 1 && has_te == 1 {
    return -6
  }
  if minor == 1 && has_host == 0 {
    return -8
  }
  let avail_body: i64 = (req_len - body_off) as i64
  if has_cl == 1 {
    if avail_body < cl_val {
      return -7
    }
  }
  out_meta[0usize] = mmask
  out_meta[1usize] = t_start as i64
  out_meta[2usize] = t_len as i64
  out_meta[3usize] = minor
  out_meta[4usize] = h_count
  out_meta[5usize] = body_off as i64
  out_meta[6usize] = if has_cl == 1 { cl_val } else { avail_body }
  out_meta[7usize] = has_host
  return 0
}

// ---------- Demo route table (demonstrates overlapping params side-by-side) ----------

fn load_demo_routes(
  node_static_head: &mut [i64],
  node_param_child: &mut [i64],
  node_wild_child: &mut [i64],
  node_allow_mask: &mut [i64],
  node_route_id: &mut [i64],
  edge_seg_off: &mut [usize],
  edge_seg_len: &mut [usize],
  edge_child: &mut [i64],
  edge_next: &mut [i64],
  route_handler_off: &mut [usize],
  route_handler_len: &mut [usize],
  route_param_start: &mut [usize],
  route_param_count: &mut [usize],
  pname_off: &mut [usize],
  pname_len: &mut [usize],
  arena: &mut [u8],
  meta: &mut [usize]
) -> bool
requires meta.len() >= 5usize {
  router_init(node_static_head, node_param_child, node_wild_child, node_allow_mask, node_route_id, meta)
  let mut ok: bool = true
  let mut i: usize = 0usize
  while i < 14usize {
    let mut m: i64 = 1
    let mut pat: str = "/"
    let mut hnd: str = "root"
    if i == 1usize { pat = "/health"; hnd = "health" }
    else if i == 2usize { pat = "/{threadId}"; hnd = "thread_show" }
    else if i == 3usize { m = 8; pat = "/{threadId}"; hnd = "thread_delete" }
    else if i == 4usize { pat = "/{year}/{month}"; hnd = "archive_month" }
    else if i == 5usize { pat = "/{year}/{month}/{slug}"; hnd = "archive_post" }
    else if i == 6usize { pat = "/posts/latest"; hnd = "posts_latest" }
    else if i == 7usize { m = 2; pat = "/posts"; hnd = "posts_create" }
    else if i == 8usize { pat = "/posts/{id}"; hnd = "posts_show" }
    else if i == 9usize { m = 4; pat = "/posts/{id}"; hnd = "posts_update" }
    else if i == 10usize { m = 16; pat = "/posts/{id}"; hnd = "posts_patch" }
    else if i == 11usize { m = 8; pat = "/posts/{id}"; hnd = "posts_delete" }
    else if i == 12usize { pat = "/files/*rest"; hnd = "files_serve" }
    else if i == 13usize { pat = "/api/v1/users/{userId}/posts/{postId}"; hnd = "user_post_show" }
    if router_add_route(m, pat, hnd, node_static_head, node_param_child, node_wild_child, node_allow_mask, node_route_id, edge_seg_off, edge_seg_len, edge_child, edge_next, route_handler_off, route_handler_len, route_param_start, route_param_count, pname_off, pname_len, arena, meta) < 0 {
      ok = false
    }
    i = i + 1usize
  }
  return ok
}

// ---------- High-level match + formatter ----------

fn check_route_expect(
  method_s: str,
  path_s: str,
  exp_status: i64,
  exp_handler: str,
  exp_p0_name: str,
  exp_p0_val: str,
  exp_p1_name: str,
  exp_p1_val: str,
  exp_allow: str,
  node_static_head: &[i64],
  node_param_child: &[i64],
  node_wild_child: &[i64],
  node_allow_mask: &[i64],
  node_route_id: &[i64],
  edge_seg_off: &[usize],
  edge_seg_len: &[usize],
  edge_child: &[i64],
  edge_next: &[i64],
  route_handler_off: &[usize],
  route_handler_len: &[usize],
  route_param_start: &[usize],
  route_param_count: &[usize],
  pname_off: &[usize],
  pname_len: &[usize],
  arena: &[u8]
) -> bool {
  let mut mbuf: [u8; 16] = [0u8; 16]
  let mlen: usize = b_push_str(&mut mbuf, 0usize, method_s)
  let mmask: i64 = method_from_bytes(&mbuf, 0usize, mlen)
  if mmask == 0 {
    return false
  }
  let mut pbuf: [u8; 128] = [0u8; 128]
  let plen: usize = b_push_str(&mut pbuf, 0usize, path_s)
  let mut seg_buf: [u8; 128] = [0u8; 128]
  let mut seg_off: [usize; 16] = [0usize; 16]
  let mut seg_len: [usize; 16] = [0usize; 16]
  let mut query_out: [usize; 2] = [0usize; 2]
  let sc: i64 = parse_and_validate_path(&pbuf, plen, &mut seg_buf, &mut seg_off, &mut seg_len, &mut query_out)
  if sc < 0 {
    return exp_status == 400
  }
  let mut cap_off: [usize; 8] = [0usize; 8]
  let mut cap_len: [usize; 8] = [0usize; 8]
  let mut cap_wild: [usize; 8] = [0usize; 8]
  let mut res: [i64; 3] = [0; 3]
  let st: i64 = router_match_segments(
    mmask, &seg_buf, &seg_off, &seg_len, sc as usize,
    node_static_head, node_param_child, node_wild_child, node_allow_mask, node_route_id,
    arena, edge_seg_off, edge_seg_len, edge_child, edge_next,
    &mut cap_off, &mut cap_len, &mut cap_wild, &mut res
  )
  if st != exp_status {
    return false
  }
  if st == 405 && exp_allow.len() > 0usize {
    let mut abuf: [u8; 64] = [0u8; 64]
    let alen: usize = b_push_allow(&mut abuf, 0usize, res[2usize])
    if !bytes_eq_str(&abuf, alen, exp_allow) {
      return false
    }
  }
  if st == 200 {
    let rid: usize = res[0usize] as usize
    if !bytes_eq_range_str(arena, route_handler_off[rid], route_handler_len[rid], exp_handler) {
      return false
    }
    let pstart: usize = route_param_start[rid]
    let pcnt: usize = route_param_count[rid]
    let mut vbuf: [u8; 128] = [0u8; 128]
    if exp_p0_name.len() > 0usize {
      if pcnt < 1usize || !bytes_eq_range_str(arena, pname_off[pstart], pname_len[pstart], exp_p0_name) {
        return false
      }
      let vlen: usize = push_cap_value(&mut vbuf, 0usize, &seg_buf, &seg_off, &seg_len, cap_off[0usize], cap_len[0usize], cap_wild[0usize], false)
      if !bytes_eq_str(&vbuf, vlen, exp_p0_val) {
        return false
      }
    }
    if exp_p1_name.len() > 0usize {
      if pcnt < 2usize || !bytes_eq_range_str(arena, pname_off[pstart + 1usize], pname_len[pstart + 1usize], exp_p1_name) {
        return false
      }
      let vlen: usize = push_cap_value(&mut vbuf, 0usize, &seg_buf, &seg_off, &seg_len, cap_off[1usize], cap_len[1usize], cap_wild[1usize], false)
      if !bytes_eq_str(&vbuf, vlen, exp_p1_val) {
        return false
      }
    }
  }
  return true
}

fn check_http_expect(raw_s: str, exp_rc: i64, exp_method: i64, exp_minor: i64, exp_body_len: i64) -> bool {
  let mut rbuf: [u8; 512] = [0u8; 512]
  let rlen: usize = b_push_str(&mut rbuf, 0usize, raw_s)
  let mut meta: [i64; 8] = [0; 8]
  let rc: i64 = parse_http_request(&rbuf, rlen, &mut meta)
  if rc != exp_rc {
    return false
  }
  if rc == 0 {
    if meta[0usize] != exp_method || meta[3usize] != exp_minor || meta[6usize] != exp_body_len {
      return false
    }
  }
  return true
}

fn run_selftest(
  json_mode: bool,
  node_static_head: &[i64],
  node_param_child: &[i64],
  node_wild_child: &[i64],
  node_allow_mask: &[i64],
  node_route_id: &[i64],
  edge_seg_off: &[usize],
  edge_seg_len: &[usize],
  edge_child: &[i64],
  edge_next: &[i64],
  route_handler_off: &[usize],
  route_handler_len: &[usize],
  route_param_start: &[usize],
  route_param_count: &[usize],
  pname_off: &[usize],
  pname_len: &[usize],
  arena: &[u8]
) -> i32 {
  let mut passed: u64 = 0u64
  let mut failed: u64 = 0u64

  // Route tests (24 cases in a single call site to keep ARM64 binary compact)
  let mut ti: usize = 0usize
  while ti < 24usize {
    let mut ms: str = "GET"
    let mut ps: str = "/"
    let mut st: i64 = 200
    let mut hd: str = ""
    let mut p0n: str = ""
    let mut p0v: str = ""
    let mut p1n: str = ""
    let mut p1v: str = ""
    let mut alw: str = ""
    if ti == 0usize { ps = "/abc-123"; hd = "thread_show"; p0n = "threadId"; p0v = "abc-123" }
    else if ti == 1usize { ps = "/2026/12"; hd = "archive_month"; p0n = "year"; p0v = "2026"; p1n = "month"; p1v = "12" }
    else if ti == 2usize { ps = "/2026/12/hello-phase"; hd = "archive_post"; p0n = "year"; p0v = "2026"; p1n = "month"; p1v = "12" }
    else if ti == 3usize { ps = "/thread-99"; hd = "thread_show"; p0n = "threadId"; p0v = "thread-99" }
    else if ti == 4usize { ps = "/health"; hd = "health" }
    else if ti == 5usize { ps = "/posts/latest"; hd = "posts_latest" }
    else if ti == 6usize { ms = "POST"; ps = "/posts"; hd = "posts_create" }
    else if ti == 7usize { ps = "/posts/42"; hd = "posts_show"; p0n = "id"; p0v = "42" }
    else if ti == 8usize { ms = "PUT"; ps = "/posts/42"; hd = "posts_update"; p0n = "id"; p0v = "42" }
    else if ti == 9usize { ms = "PATCH"; ps = "/posts/42"; hd = "posts_patch"; p0n = "id"; p0v = "42" }
    else if ti == 10usize { ms = "DELETE"; ps = "/posts/42"; hd = "posts_delete"; p0n = "id"; p0v = "42" }
    else if ti == 11usize { ps = "/files/img/2026/logo.png"; hd = "files_serve"; p0n = "rest"; p0v = "img/2026/logo.png" }
    else if ti == 12usize { ps = "/"; hd = "root" }
    else if ti == 13usize { ps = "/api/v1/users/u7/posts/p9?tab=full"; hd = "user_post_show"; p0n = "userId"; p0v = "u7"; p1n = "postId"; p1v = "p9" }
    else if ti == 14usize { ps = "/posts/hello%20world"; hd = "posts_show"; p0n = "id"; p0v = "hello world" }
    else if ti == 15usize { ms = "POST"; ps = "/abc-123"; st = 405; alw = "GET, DELETE" }
    else if ti == 16usize { ms = "DELETE"; ps = "/2026/12"; st = 405; alw = "GET" }
    else if ti == 17usize { ps = "/a/b/c/d/e"; st = 404 }
    else if ti == 18usize { ps = "/../etc/passwd"; st = 400 }
    else if ti == 19usize { ps = "/files/%2e%2e/secret"; st = 400 }
    else if ti == 20usize { ps = "/posts/a%2fb"; st = 400 }
    else if ti == 21usize { ps = "/posts/a%00b"; st = 400 }
    else if ti == 22usize { ps = "/posts/%ZZ"; st = 400 }
    else if ti == 23usize { ps = "no-leading-slash"; st = 400 }
    if check_route_expect(ms, ps, st, hd, p0n, p0v, p1n, p1v, alw, node_static_head, node_param_child, node_wild_child, node_allow_mask, node_route_id, edge_seg_off, edge_seg_len, edge_child, edge_next, route_handler_off, route_handler_len, route_param_start, route_param_count, pname_off, pname_len, arena) {
      passed = passed + 1u64
    } else {
      failed = failed + 1u64
    }
    ti = ti + 1usize
  }
  // HTTP/1.1 parser valid & malformed rejection (10 cases)
  let mut hi: usize = 0usize
  while hi < 10usize {
    let mut raw: str = ""
    let mut rc: i64 = 0
    let mut hm: i64 = 0
    let mut hv: i64 = 0
    let mut bl: i64 = 0
    if hi == 0usize { raw = "GET /2026/12 HTTP/1.1\r\nHost: example.com\r\n\r\n"; hm = 1; hv = 1 }
    else if hi == 1usize { raw = "POST /posts HTTP/1.1\r\nHost: a.b\r\nContent-Length: 5\r\n\r\nhello"; hm = 2; hv = 1; bl = 5 }
    else if hi == 2usize { raw = "GET / HTTP/1.0\r\n\r\n"; hm = 1 }
    else if hi == 3usize { raw = "GET / HTTP/1.1\r\n\r\n"; rc = -8 }
    else if hi == 4usize { raw = "GET / HTTP/2.0\r\nHost: a\r\n\r\n"; rc = -4 }
    else if hi == 5usize { raw = "TRACE / HTTP/1.1\r\nHost: a\r\n\r\n"; rc = -3 }
    else if hi == 6usize { raw = "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\nabcd"; rc = -6 }
    else if hi == 7usize { raw = "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nshort"; rc = -7 }
    else if hi == 8usize { raw = "GET / HTTP/1.1\r\nHost: a\r\nBadHeaderNoColon\r\n\r\n"; rc = -5 }
    else if hi == 9usize { raw = "GET / HTTP/1.1\r\nHost: a\r\n"; rc = -1 }
    if check_http_expect(raw, rc, hm, hv, bl) { passed = passed + 1u64 } else { failed = failed + 1u64 }
    hi = hi + 1usize
  }

  let total: u64 = passed + failed
  let mut out: [u8; 512] = [0u8; 512]
  let mut p: usize = 0usize
  if json_mode {
    p = b_push_str(&mut out, p, "{\"ok\":")
    if failed == 0u64 { p = b_push_str(&mut out, p, "true") } else { p = b_push_str(&mut out, p, "false") }
    p = b_push_str(&mut out, p, ",\"passed\":")
    p = b_push_u64(&mut out, p, passed)
    p = b_push_str(&mut out, p, ",\"failed\":")
    p = b_push_u64(&mut out, p, failed)
    p = b_push_str(&mut out, p, ",\"total\":")
    p = b_push_u64(&mut out, p, total)
    p = b_push_str(&mut out, p, ",\"overlapping_params\":true,\"http11_parser\":true}\n")
  } else {
    p = b_push_str(&mut out, p, "phase_http_router selftest: ")
    p = b_push_u64(&mut out, p, passed)
    p = b_push_str(&mut out, p, "/")
    p = b_push_u64(&mut out, p, total)
    p = b_push_str(&mut out, p, " passed")
    if failed == 0u64 {
      p = b_push_str(&mut out, p, " (OK)\n")
    } else {
      p = b_push_str(&mut out, p, " (FAIL)\n")
    }
  }
  write_out_slice(&out, p)
  if failed == 0u64 { return 0i32 }
  return 1i32
}

fn emit_match(
  json_mode: bool,
  method_buf: &[u8],
  method_len: usize,
  path_buf: &[u8],
  path_len: usize,
  node_static_head: &[i64],
  node_param_child: &[i64],
  node_wild_child: &[i64],
  node_allow_mask: &[i64],
  node_route_id: &[i64],
  edge_seg_off: &[usize],
  edge_seg_len: &[usize],
  edge_child: &[i64],
  edge_next: &[i64],
  route_handler_off: &[usize],
  route_handler_len: &[usize],
  route_param_start: &[usize],
  route_param_count: &[usize],
  pname_off: &[usize],
  pname_len: &[usize],
  arena: &[u8]
) -> i32 {
  let mmask: i64 = method_from_bytes(method_buf, 0usize, method_len)
  if mmask == 0 {
    write_err_str("error: unsupported HTTP method (expected GET, POST, PUT, DELETE, or PATCH)")
    return 2i32
  }
  let mut seg_buf: [u8; 1024] = [0u8; 1024]
  let mut seg_off: [usize; 32] = [0usize; 32]
  let mut seg_len: [usize; 32] = [0usize; 32]
  let mut query_out: [usize; 2] = [0usize; 2]
  let sc: i64 = parse_and_validate_path(path_buf, path_len, &mut seg_buf, &mut seg_off, &mut seg_len, &mut query_out)

  let mut out: [u8; 2048] = [0u8; 2048]
  let mut p: usize = 0usize

  if sc < 0 {
    let err_s: str = path_err_str(sc)
    if json_mode {
      p = b_push_str(&mut out, p, "{\"status\":400,\"method\":\"")
      p = b_push_json_escaped(&mut out, p, method_buf, 0usize, method_len)
      p = b_push_str(&mut out, p, "\",\"path\":\"")
      p = b_push_json_escaped(&mut out, p, path_buf, 0usize, path_len)
      p = b_push_str(&mut out, p, "\",\"error\":\"")
      p = b_push_str(&mut out, p, err_s)
      p = b_push_str(&mut out, p, "\"}\n")
    } else {
      p = b_push_str(&mut out, p, "400 Bad Request: ")
      p = b_push_str(&mut out, p, err_s)
      p = b_push(&mut out, p, 10u8)
    }
    write_out_slice(&out, p)
    return 0i32
  }

  let mut cap_off: [usize; 8] = [0usize; 8]
  let mut cap_len: [usize; 8] = [0usize; 8]
  let mut cap_wild: [usize; 8] = [0usize; 8]
  let mut res: [i64; 3] = [0; 3]
  let st: i64 = router_match_segments(
    mmask, &seg_buf, &seg_off, &seg_len, sc as usize,
    node_static_head, node_param_child, node_wild_child, node_allow_mask, node_route_id,
    arena, edge_seg_off, edge_seg_len, edge_child, edge_next,
    &mut cap_off, &mut cap_len, &mut cap_wild, &mut res
  )

  if json_mode {
    p = b_push_str(&mut out, p, "{\"status\":")
    p = b_push_u64(&mut out, p, st as u64)
    p = b_push_str(&mut out, p, ",\"method\":\"")
    p = b_push_json_escaped(&mut out, p, method_buf, 0usize, method_len)
    p = b_push_str(&mut out, p, "\",\"path\":\"")
    p = b_push_json_escaped(&mut out, p, path_buf, 0usize, path_len)
    p = b_push_str(&mut out, p, "\"")
    if st == 200 {
      let rid: usize = res[0usize] as usize
      let pstart: usize = route_param_start[rid]
      let pcnt: usize = route_param_count[rid]
      p = b_push_str(&mut out, p, ",\"handler\":\"")
      p = b_push_json_escaped(&mut out, p, arena, route_handler_off[rid], route_handler_len[rid])
      p = b_push_str(&mut out, p, "\",\"params\":{")
      let mut k: usize = 0usize
      while k < pcnt && k < cap_off.len() {
        if k > 0usize { p = b_push(&mut out, p, 44u8) }
        p = b_push(&mut out, p, 34u8)
        p = b_push_json_escaped(&mut out, p, arena, pname_off[pstart + k], pname_len[pstart + k])
        p = b_push_str(&mut out, p, "\":\"")
        p = push_cap_value(&mut out, p, &seg_buf, &seg_off, &seg_len, cap_off[k], cap_len[k], cap_wild[k], true)
        p = b_push(&mut out, p, 34u8)
        k = k + 1usize
      }
      p = b_push_str(&mut out, p, "}")
    } else if st == 405 {
      p = b_push_str(&mut out, p, ",\"allow\":\"")
      p = b_push_allow(&mut out, p, res[2usize])
      p = b_push_str(&mut out, p, "\"")
    }
    if query_out[1usize] > 0usize {
      p = b_push_str(&mut out, p, ",\"query\":\"")
      p = b_push_json_escaped(&mut out, p, path_buf, query_out[0usize], query_out[1usize])
      p = b_push_str(&mut out, p, "\"")
    }
    p = b_push_str(&mut out, p, "}\n")
  } else {
    if st == 200 {
      let rid: usize = res[0usize] as usize
      let pstart: usize = route_param_start[rid]
      let pcnt: usize = route_param_count[rid]
      p = b_push_str(&mut out, p, "200 OK handler=")
      p = b_push_slice(&mut out, p, arena, route_handler_off[rid], route_handler_len[rid])
      let mut k: usize = 0usize
      while k < pcnt && k < cap_off.len() {
        p = b_push(&mut out, p, 32u8)
        p = b_push_slice(&mut out, p, arena, pname_off[pstart + k], pname_len[pstart + k])
        p = b_push(&mut out, p, 61u8)
        p = push_cap_value(&mut out, p, &seg_buf, &seg_off, &seg_len, cap_off[k], cap_len[k], cap_wild[k], false)
        k = k + 1usize
      }
      p = b_push(&mut out, p, 10u8)
    } else if st == 405 {
      p = b_push_str(&mut out, p, "405 Method Not Allowed Allow: ")
      p = b_push_allow(&mut out, p, res[2usize])
      p = b_push(&mut out, p, 10u8)
    } else {
      p = b_push_str(&mut out, p, "404 Not Found\n")
    }
  }
  write_out_slice(&out, p)
  return 0i32
}

fn print_usage() -> () {
  let mut out: [u8; 512] = [0u8; 512]
  let mut p: usize = 0usize
  p = b_push_str(&mut out, p, "usage: phase_http_router [--selftest] [--match <METHOD> <PATH>] [--json] [--no-color]\n")
  p = b_push_str(&mut out, p, "  --selftest                 Run deterministic router and HTTP/1.1 parser checks\n")
  p = b_push_str(&mut out, p, "  --match <METHOD> <PATH>    Match a request against the built-in route table\n")
  p = b_push_str(&mut out, p, "  --json                     Emit compact JSON output\n")
  p = b_push_str(&mut out, p, "  --no-color                 Accepted (output is always plain ASCII)\n")
  p = b_push_str(&mut out, p, "  --help, -h                 Show this help and exit 0\n")
  write_out_slice(&out, p)
}

fn main() -> i32 {
  let argc: i64 = cli_arg_count()
  let mut json_mode: bool = false
  let mut selftest_mode: bool = false
  let mut match_mode: bool = false
  let mut method_buf: [u8; 32] = [0u8; 32]
  let mut method_len: usize = 0usize
  let mut path_buf: [u8; 1024] = [0u8; 1024]
  let mut path_len: usize = 0usize
  let mut arg_buf: [u8; 1024] = [0u8; 1024]

  let mut ai: usize = 1usize
  while (ai as i64) < argc {
    let alen_i: i64 = cli_arg_bytes(ai, &mut arg_buf)
    if alen_i < 0 {
      write_err_str("error: argument exceeds buffer limit")
      return 2i32
    }
    let alen: usize = alen_i as usize
    if bytes_eq_str(&arg_buf, alen, "--help") || bytes_eq_str(&arg_buf, alen, "-h") {
      if argc != 2 {
        write_err_str("error: --help does not take extra arguments")
        return 2i32
      }
      print_usage()
      return 0i32
    } else if bytes_eq_str(&arg_buf, alen, "--json") {
      json_mode = true
    } else if bytes_eq_str(&arg_buf, alen, "--no-color") {
      // Output is always plain ASCII
    } else if bytes_eq_str(&arg_buf, alen, "--selftest") {
      selftest_mode = true
    } else if bytes_eq_str(&arg_buf, alen, "--match") {
      if match_mode {
        write_err_str("error: duplicate --match flag")
        return 2i32
      }
      if (ai as i64) + 2 >= argc {
        write_err_str("error: --match requires <METHOD> <PATH>")
        return 2i32
      }
      let m_len_i: i64 = cli_arg_bytes(ai + 1usize, &mut method_buf)
      if m_len_i <= 0 {
        write_err_str("error: invalid method argument")
        return 2i32
      }
      let p_len_i: i64 = cli_arg_bytes(ai + 2usize, &mut path_buf)
      if p_len_i <= 0 {
        write_err_str("error: invalid path argument")
        return 2i32
      }
      method_len = m_len_i as usize
      path_len = p_len_i as usize
      match_mode = true
      ai = ai + 2usize
    } else {
      write_err_str("error: unknown argument (try --help)")
      return 2i32
    }
    ai = ai + 1usize
  }

  if selftest_mode && match_mode {
    write_err_str("error: --selftest and --match are mutually exclusive")
    return 2i32
  }
  if !selftest_mode && !match_mode {
    write_err_str("error: specify --selftest or --match <METHOD> <PATH> (try --help)")
    return 2i32
  }

  region r {
    let node_static_head: &mut [i64] = alloc<i64>(64usize) in r
    let node_param_child: &mut [i64] = alloc<i64>(64usize) in r
    let node_wild_child: &mut [i64] = alloc<i64>(64usize) in r
    let node_allow_mask: &mut [i64] = alloc<i64>(64usize) in r
    let node_route_id: &mut [i64] = alloc<i64>(320usize) in r
    let edge_seg_off: &mut [usize] = alloc<usize>(64usize) in r
    let edge_seg_len: &mut [usize] = alloc<usize>(64usize) in r
    let edge_child: &mut [i64] = alloc<i64>(64usize) in r
    let edge_next: &mut [i64] = alloc<i64>(64usize) in r
    let route_handler_off: &mut [usize] = alloc<usize>(32usize) in r
    let route_handler_len: &mut [usize] = alloc<usize>(32usize) in r
    let route_param_start: &mut [usize] = alloc<usize>(32usize) in r
    let route_param_count: &mut [usize] = alloc<usize>(32usize) in r
    let pname_off: &mut [usize] = alloc<usize>(128usize) in r
    let pname_len: &mut [usize] = alloc<usize>(128usize) in r
    let arena: &mut [u8] = alloc<u8>(2048usize) in r
    let meta: &mut [usize] = alloc<usize>(5usize) in r

    let loaded: bool = load_demo_routes(
      node_static_head, node_param_child, node_wild_child, node_allow_mask, node_route_id,
      edge_seg_off, edge_seg_len, edge_child, edge_next,
      route_handler_off, route_handler_len, route_param_start, route_param_count,
      pname_off, pname_len, arena, meta
    )
    if !loaded {
      write_err_str("error: failed to initialize demo route table")
      return 1i32
    }

    if selftest_mode {
      return run_selftest(
        json_mode,
        node_static_head, node_param_child, node_wild_child, node_allow_mask, node_route_id,
        edge_seg_off, edge_seg_len, edge_child, edge_next,
        route_handler_off, route_handler_len, route_param_start, route_param_count,
        pname_off, pname_len, arena
      )
    }
    return emit_match(
      json_mode,
      &method_buf, method_len, &path_buf, path_len,
      node_static_head, node_param_child, node_wild_child, node_allow_mask, node_route_id,
      edge_seg_off, edge_seg_len, edge_child, edge_next,
      route_handler_off, route_handler_len, route_param_start, route_param_count,
      pname_off, pname_len, arena
    )
  }
}
