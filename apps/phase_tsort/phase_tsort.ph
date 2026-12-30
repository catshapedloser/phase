use std::fs::{open_ro, read_fd_range, close_fd}

// phase_tsort: Pure safe Phase replacement for Apple BSD /usr/bin/tsort.
// Features:
//   - Apple /usr/bin/tsort parity under LC_ALL=C:
//       topological sort of whitespace-separated token pairs (space, tab, LF, VT, FF, CR)
//       from [file], "-" stdin, or implicit stdin;
//       self-loops (a a) register the vertex without reporting a cycle;
//       duplicate edges deduplicated exactly in O(V + E) via generation stamping;
//       deterministic valid topological order (Kahn's algorithm over contiguous CSR);
//       cycles emit plain-ASCII warning on stderr and still output a broken-cycle ordering
//       with rc = 0 (matching Apple /usr/bin/tsort);
//       -q (quiet: suppress cycle warnings on stderr),
//       -l (longest cycle search with bounded backtracking step cap),
//       -d (debug: print broken cycle edge and remaining in-degree on stdout),
//       combined/repeated short flags (-ql, -lq, -dlq, -qq), "--" end-of-options, "--help".
//   - Binary-safe byte-slice tokens (handles embedded NULs without C-string truncation;
//     documented difference from Apple tsort's strcmp).
//   - fail-closed (rc = 1, stdout = 0 B, NO_COLOR=1 clean plain-ASCII stderr) on
//     invalid short/long flags, too many files, odd token count, empty/overlong path,
//     missing/unreadable file, directory argument (EISDIR via read() < 0), and input or
//     node/edge capacity exceeded.
//   - Pure ASCII LF, 0 unsafe, 0 system()/popen(), 1 minimal 4-fn extern "C" POSIX I/O block
//     (open/read/write/close), 0 unproven phasec verify contracts, libSystem.B.dylib only.

// ---------- Low-level buffer, stderr & file helpers ----------

fn is_ws(b: u8) -> bool {
  return b == 32u8 || (b >= 9u8 && b <= 13u8)
}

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
  let mut i: usize = 0usize
  while i < n {
    if p < out.len() {
      out[p] = str_byte(s, i)
      p = p + 1usize
    } else {
      break
    }
    i = i + 1usize
  }
  return p
}

fn b_push_bytes(out: &mut [u8], pos: usize, src: &[u8], off: usize, end: usize) -> usize
  requires off <= src.len()
  requires end <= src.len()
{
  let mut p: usize = pos
  let mut si: usize = off
  if end <= src.len() {
    while si < end {
      if p < out.len() {
        out[p] = src[si]
        p = p + 1usize
      } else {
        break
      }
      si = si + 1usize
    }
  }
  return p
}

fn b_push_u64(out: &mut [u8], pos: usize, val_in: u64) -> usize {
  let mut digits: [u8; 24] = [
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8
  ]
  let mut n: usize = 0usize
  let mut v: u64 = val_in
  if v == 0u64 {
    if 0usize < digits.len() {
      digits[0usize] = 48u8
    }
    n = 1usize
  } else {
    while v > 0u64 {
      if n < digits.len() {
        digits[n] = (48u64 + (v % 10u64)) as u8
        v = v / 10u64
        n = n + 1usize
      } else {
        break
      }
    }
  }
  let mut p: usize = pos
  let mut i: usize = n
  while i > 0usize {
    i = i - 1usize
    if p < out.len() && i < digits.len() {
      out[p] = digits[i]
      p = p + 1usize
    } else {
      break
    }
  }
  return p
}

fn write_all_fd(fd: i32, buf: &[u8], len: usize) -> bool
  requires len <= buf.len()
{
  if len == 0usize { return true }
  let mut done: usize = 0usize
  while done < len {
    let rem: usize = len - done
    let wn: i64 = if fd == 1i32 { write_stdout_bytes(&buf[done..len]) } else { write_stderr_bytes(&buf[done..len]) }
    if wn <= 0i64 { return false }
    let w: usize = wn as usize
    if w > rem { return false }
    done = done + w
  }
  return true
}

fn write_all_fd_off(fd: i32, buf: &[u8], off: usize, end: usize) -> bool
  requires off <= buf.len()
  requires end <= buf.len()
{
  if off >= end { return true }
  let mut pos: usize = off
  while pos < end {
    let rem: usize = end - pos
    let wn: i64 = if fd == 1i32 { write_stdout_bytes(&buf[pos..end]) } else { write_stderr_bytes(&buf[pos..end]) }
    if wn <= 0i64 { return false }
    let w: usize = wn as usize
    if w > rem { return false }
    pos = pos + w
  }
  return true
}

fn out_flush(fd: i32, out: &mut [u8], pos: usize) -> bool {
  if pos == 0usize {
    return true
  }
  if pos <= out.len() {
    return write_all_fd(fd, out, pos)
  }
  return false
}

fn out_emit_tok_nl(out: &mut [u8], pos_in: usize, data: &[u8], off: usize, end: usize) -> i64
  requires off <= data.len()
  requires end <= data.len()
{
  if end < off {
    return -1i64
  }
  let len: usize = end - off
  let olen: usize = out.len()
  let mut pos: usize = pos_in
  if len + 1usize <= olen {
    if pos + len + 1usize > olen {
      if !out_flush(1i32, out, pos) {
        return -1i64
      }
      pos = 0usize
    }
    let mut si: usize = off
    if end <= data.len() {
      while si < end {
        if pos < out.len() {
          out[pos] = data[si]
          pos = pos + 1usize
        }
        si = si + 1usize
      }
    }
    if pos < out.len() {
      out[pos] = 10u8
      pos = pos + 1usize
    }
    return pos as i64
  }
  if !out_flush(1i32, out, pos) {
    return -1i64
  }
  if off <= data.len() {
    if end <= data.len() {
      if !write_all_fd_off(1i32, data, off, end) {
        return -1i64
      }
    } else {
      return -1i64
    }
  } else {
    return -1i64
  }
  if 0usize < out.len() {
    out[0usize] = 10u8
    if !write_all_fd(1i32, out, 1usize) {
      return -1i64
    }
  }
  return 0i64
}

fn str_eq_slice(buf: &[u8], len: usize, s: str) -> bool
  requires len <= buf.len()
{
  if len != s.len() {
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

fn write_errbuf(errbuf: &[u8], p: usize) {
  if p > 0usize && p <= errbuf.len() {
    let _ok: bool = write_all_fd(2i32, errbuf, p)
  }
}

fn emit_err_str(errbuf: &mut [u8], msg: str) {
  let p: usize = b_push_str(errbuf, 0usize, msg)
  write_errbuf(errbuf, p)
}

fn emit_illegal_opt(errbuf: &mut [u8], bad: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_tsort: illegal option -- ")
  p = b_push(errbuf, p, bad)
  p = b_push_str(errbuf, p, "\nusage: phase_tsort [-dlq] [file]\n")
  write_errbuf(errbuf, p)
}

fn emit_unrec_opt(errbuf: &mut [u8], arg: &[u8], len: usize)
  requires len <= arg.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_tsort: unrecognized option '")
  if 0usize <= arg.len() {
    if len <= arg.len() {
      p = b_push_bytes(errbuf, p, arg, 0usize, len)
    }
  }
  p = b_push_str(errbuf, p, "'\nusage: phase_tsort [-dlq] [file]\n")
  write_errbuf(errbuf, p)
}

fn emit_file_err(errbuf: &mut [u8], path: &[u8], path_len: usize, msg: str)
  requires path_len <= path.len()
{
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_tsort: ")
  if 0usize <= path.len() {
    if path_len <= path.len() {
      p = b_push_bytes(errbuf, p, path, 0usize, path_len)
    }
  }
  p = b_push_str(errbuf, p, ": ")
  p = b_push_str(errbuf, p, msg)
  p = b_push(errbuf, p, 10u8)
  write_errbuf(errbuf, p)
}

fn emit_cycle_tok_err(errbuf: &mut [u8], data: &[u8], off: usize, end: usize)
  requires off <= data.len()
  requires end <= data.len()
{
  if end < off {
    return
  }
  let len: usize = end - off
  let prefix: str = "phase_tsort: "
  if prefix.len() + len + 1usize <= errbuf.len() {
    let mut p: usize = b_push_str(errbuf, 0usize, prefix)
    if off <= data.len() {
      if end <= data.len() {
        p = b_push_bytes(errbuf, p, data, off, end)
      }
    }
    p = b_push(errbuf, p, 10u8)
    write_errbuf(errbuf, p)
    return
  }
  emit_err_str(errbuf, prefix)
  if off <= data.len() {
    if end <= data.len() {
      let _ok: bool = write_all_fd_off(2i32, data, off, end)
    }
  }
  emit_err_str(errbuf, "\n")
}

fn emit_debug_edge(
  out: &mut [u8],
  pos_in: usize,
  data: &[u8],
  u_off: usize,
  u_end: usize,
  v_off: usize,
  v_end: usize,
  deg: u32
) -> i64
  requires u_off <= data.len()
  requires u_end <= data.len()
  requires v_off <= data.len()
  requires v_end <= data.len()
{
  if u_end < u_off || v_end < v_off {
    return -1i64
  }
  let u_len: usize = u_end - u_off
  let v_len: usize = v_end - v_off
  let mut pos: usize = pos_in
  let need: usize = u_len + v_len + 32usize
  if need <= out.len() && pos + need > out.len() {
    if !out_flush(1i32, out, pos) {
      return -1i64
    }
    pos = 0usize
  }
  if need <= out.len() {
    pos = b_push(out, pos, 32u8)
    if u_off <= data.len() {
      if u_end <= data.len() {
        pos = b_push_bytes(out, pos, data, u_off, u_end)
      }
    }
    pos = b_push_str(out, pos, "->")
    if v_off <= data.len() {
      if v_end <= data.len() {
        pos = b_push_bytes(out, pos, data, v_off, v_end)
      }
    }
    pos = b_push(out, pos, 32u8)
    pos = b_push_u64(out, pos, deg as u64)
    pos = b_push(out, pos, 10u8)
    return pos as i64
  }
  if !out_flush(1i32, out, pos) {
    return -1i64
  }
  let mut p: usize = b_push(out, 0usize, 32u8)
  if !out_flush(1i32, out, p) {
    return -1i64
  }
  if u_off <= data.len() {
    if u_end <= data.len() {
      if !write_all_fd_off(1i32, data, u_off, u_end) {
        return -1i64
      }
    }
  }
  p = b_push_str(out, 0usize, "->")
  if !out_flush(1i32, out, p) {
    return -1i64
  }
  if v_off <= data.len() {
    if v_end <= data.len() {
      if !write_all_fd_off(1i32, data, v_off, v_end) {
        return -1i64
      }
    }
  }
  p = b_push(out, 0usize, 32u8)
  p = b_push_u64(out, p, deg as u64)
  p = b_push(out, p, 10u8)
  if !out_flush(1i32, out, p) {
    return -1i64
  }
  return 0i64
}

fn emit_help_stdout(buf: &mut [u8]) -> bool {
  let mut p: usize = 0usize
  p = b_push_str(buf, p, "usage: phase_tsort [-dlq] [file]\n")
  p = b_push_str(buf, p, "  -d      print debugging information when breaking cycles\n")
  p = b_push_str(buf, p, "  -l      search for and display the longest cycle (step-capped)\n")
  p = b_push_str(buf, p, "  -q      do not display cycle warnings on stderr\n")
  p = b_push_str(buf, p, "  -       read pairs from standard input\n")
  p = b_push_str(buf, p, "  --      end of options\n")
  p = b_push_str(buf, p, "  --help  show this help and exit\n")
  if p <= buf.len() {
    return write_all_fd(1i32, buf, p)
  }
  return false
}

fn open_readonly(path: &[u8], path_len: usize, _path_z: &mut [u8]) -> i64
  requires path_len <= path.len()
{
  if path_len == 0usize || path_len >= 4096usize { return -1i64 }
  return open_ro(&path[0usize..path_len]) as i64
}

fn read_src(handle: i64, _foff: i64, dst: &mut [u8], dst_off: usize, max_len: usize) -> i64
  requires dst_off <= dst.len()
  requires max_len <= dst.len() - dst_off
{
  if handle == -2i64 { return read_stdin_bytes(&mut dst[dst_off..(dst_off + max_len)]) }
  return read_fd_range(handle as i32, &mut dst[dst_off..(dst_off + max_len)], max_len)
}

// ---------- Byte-slice equality & string interning ----------

fn bytes_eq(data: &[u8], off_a: usize, end_a: usize, off_b: usize, end_b: usize) -> bool
  requires off_a <= data.len()
  requires end_a <= data.len()
  requires off_b <= data.len()
  requires end_b <= data.len()
{
  if end_a < off_a || end_b < off_b {
    return false
  }
  if (end_a - off_a) != (end_b - off_b) {
    return false
  }
  let mut pa: usize = off_a
  let mut pb: usize = off_b
  while pa < end_a {
    if pa < data.len() && pb < data.len() {
      if data[pa] != data[pb] {
        return false
      }
      pa = pa + 1usize
      pb = pb + 1usize
    } else {
      return false
    }
  }
  return true
}

fn next_pow2(x: usize) -> usize {
  let mut p: usize = 64usize
  while p < x {
    if p >= 2147483648usize {
      return p
    }
    p = p * 2usize
  }
  return p
}

fn intern_node(
  data: &[u8],
  off: usize,
  end: usize,
  h: u32,
  ht: &mut [u32],
  ht_mask: usize,
  node_off: &mut [u32],
  node_len: &mut [u32],
  node_hash: &mut [u32],
  n_nodes: usize
) -> i64
  requires off <= data.len()
  requires end <= data.len()
{
  if end < off {
    return -1i64
  }
  let len: usize = end - off
  let ht_len: usize = ht.len()
  if ht_len == 0usize {
    return -1i64
  }
  let mut idx: usize = (h as usize) & ht_mask
  let mut probes: usize = 0usize
  while probes < ht_len {
    let mut ent: u32 = 0u32
    if idx < ht.len() {
      ent = ht[idx]
    } else {
      return -1i64
    }
    if ent == 0u32 {
      if n_nodes < node_off.len() {
        node_off[n_nodes] = off as u32
      } else {
        return -1i64
      }
      if n_nodes < node_len.len() {
        node_len[n_nodes] = len as u32
      } else {
        return -1i64
      }
      if n_nodes < node_hash.len() {
        node_hash[n_nodes] = h
      } else {
        return -1i64
      }
      if idx < ht.len() {
        ht[idx] = (n_nodes as u32) + 1u32
      }
      return n_nodes as i64
    }
    let id: usize = (ent - 1u32) as usize
    if id < node_off.len() && id < node_len.len() && id < node_hash.len() {
      if node_hash[id] == h && (node_len[id] as usize) == len {
        let noff: usize = node_off[id] as usize
        if noff <= data.len() {
          if len <= data.len() - noff {
            let nend: usize = noff + len
            if nend <= data.len() {
              if off <= data.len() {
                if end <= data.len() {
                  if bytes_eq(data, noff, nend, off, end) {
                    return id as i64
                  }
                }
              }
            }
          }
        }
      }
    }
    idx = (idx + 1usize) & ht_mask
    probes = probes + 1usize
  }
  return -1i64
}

fn rehash_into(
  n_nodes: usize,
  node_off: &[u32],
  node_len: &[u32],
  node_hash: &[u32],
  node_outcnt: &[u32],
  n_off: &mut [u32],
  n_len: &mut [u32],
  n_hash: &mut [u32],
  n_oc: &mut [u32],
  nht: &mut [u32],
  nht_mask: usize
) {
  let mut k: usize = 0usize
  let nht_len: usize = nht.len()
  while k < nht_len {
    if k < nht.len() {
      nht[k] = 0u32
    }
    k = k + 1usize
  }
  k = 0usize
  let noc_len: usize = n_oc.len()
  while k < noc_len {
    if k < n_oc.len() {
      n_oc[k] = 0u32
    }
    k = k + 1usize
  }
  k = 0usize
  while k < n_nodes {
    if k < node_off.len() && k < n_off.len() {
      n_off[k] = node_off[k]
    }
    if k < node_len.len() && k < n_len.len() {
      n_len[k] = node_len[k]
    }
    let mut hv: u32 = 0u32
    if k < node_hash.len() && k < n_hash.len() {
      hv = node_hash[k]
      n_hash[k] = hv
    }
    if k < node_outcnt.len() && k < n_oc.len() {
      n_oc[k] = node_outcnt[k]
    }
    let mut slot: usize = (hv as usize) & nht_mask
    while true {
      if slot < nht.len() {
        if nht[slot] == 0u32 {
          nht[slot] = (k as u32) + 1u32
          break
        }
        slot = (slot + 1usize) & nht_mask
      } else {
        break
      }
    }
    k = k + 1usize
  }
}

// ---------- Iterative cycle finders ----------

fn find_cycle_fast(
  n_nodes: usize,
  emitted: &[u8],
  csr_start: &[u32],
  csr_end: &[u32],
  csr_to: &[u32],
  color: &mut [u8],
  stk_node: &mut [u32],
  stk_edge: &mut [u32],
  stk_pos: &mut [u32],
  cyc: &mut [u32],
  start_hint: usize
) -> usize {
  let mut i: usize = 0usize
  while i < n_nodes {
    if i < color.len() {
      color[i] = 0u8
    }
    i = i + 1usize
  }
  let mut tried: usize = 0usize
  let mut s: usize = start_hint
  if s >= n_nodes {
    s = 0usize
  }
  while tried < n_nodes {
    let mut em_s: u8 = 1u8
    if s < emitted.len() {
      em_s = emitted[s]
    }
    let mut co_s: u8 = 2u8
    if s < color.len() {
      co_s = color[s]
    }
    if em_s == 0u8 && co_s == 0u8 {
      if s < csr_start.len() && 0usize < stk_node.len() && 0usize < stk_edge.len() && s < stk_pos.len() && s < color.len() {
        let mut sp: usize = 1usize
        stk_node[0usize] = s as u32
        stk_edge[0usize] = csr_start[s]
        stk_pos[s] = 0u32
        color[s] = 1u8
        while sp > 0usize {
          let top: usize = sp - 1usize
          let mut u: usize = 0usize
          let mut ei: usize = 0usize
          if top < stk_node.len() && top < stk_edge.len() {
            u = stk_node[top] as usize
            ei = stk_edge[top] as usize
          } else {
            break
          }
          let mut eend: usize = 0usize
          if u < csr_end.len() {
            eend = csr_end[u] as usize
          } else {
            break
          }
          if ei >= eend {
            if u < color.len() {
              color[u] = 2u8
            }
            sp = sp - 1usize
            continue
          }
          if top < stk_edge.len() {
            stk_edge[top] = (ei + 1usize) as u32
          }
          let mut v: usize = 0usize
          if ei < csr_to.len() {
            v = csr_to[ei] as usize
          } else {
            continue
          }
          let mut em_v: u8 = 1u8
          if v < emitted.len() {
            em_v = emitted[v]
          }
          if em_v != 0u8 {
            continue
          }
          let mut cv: u8 = 2u8
          if v < color.len() {
            cv = color[v]
          } else {
            continue
          }
          if cv == 1u8 {
            if v < stk_pos.len() {
              let p0: usize = stk_pos[v] as usize
              if p0 < sp {
                let clen: usize = sp - p0
                let mut k: usize = 0usize
                let mut si: usize = p0
                while k < clen {
                  if k < cyc.len() && si < stk_node.len() {
                    cyc[k] = stk_node[si]
                  } else {
                    break
                  }
                  k = k + 1usize
                  si = si + 1usize
                }
                return k
              }
            }
          } else if cv == 0u8 {
            if sp < stk_node.len() && sp < stk_edge.len() && v < csr_start.len() && v < stk_pos.len() && v < color.len() {
              stk_node[sp] = v as u32
              stk_edge[sp] = csr_start[v]
              stk_pos[v] = sp as u32
              color[v] = 1u8
              sp = sp + 1usize
            }
          }
        }
      }
    }
    s = s + 1usize
    if s >= n_nodes {
      s = 0usize
    }
    tried = tried + 1usize
  }
  return 0usize
}

fn find_cycle_longest(
  n_nodes: usize,
  emitted: &[u8],
  csr_start: &[u32],
  csr_end: &[u32],
  csr_to: &[u32],
  color: &mut [u8],
  stk_node: &mut [u32],
  stk_edge: &mut [u32],
  stk_pos: &mut [u32],
  cyc: &mut [u32],
  start_hint: usize
) -> usize {
  let mut best_len: usize = find_cycle_fast(
    n_nodes, emitted, csr_start, csr_end, csr_to,
    color, stk_node, stk_edge, stk_pos, cyc, start_hint
  )
  let mut i: usize = 0usize
  while i < n_nodes {
    if i < color.len() {
      color[i] = 0u8
    }
    i = i + 1usize
  }
  let mut steps: usize = 0usize
  let step_budget: usize = 1000000usize
  let mut root: usize = 0usize
  while root < n_nodes && steps < step_budget {
    let mut em_r: u8 = 1u8
    if root < emitted.len() {
      em_r = emitted[root]
    }
    if em_r == 0u8 && root < csr_start.len() && 0usize < stk_node.len() && 0usize < stk_edge.len() && root < color.len() {
      let mut sp: usize = 1usize
      stk_node[0usize] = root as u32
      stk_edge[0usize] = csr_start[root]
      color[root] = 1u8
      while sp > 0usize && steps < step_budget {
        steps = steps + 1usize
        let top: usize = sp - 1usize
        let mut u: usize = 0usize
        let mut ei: usize = 0usize
        if top < stk_node.len() && top < stk_edge.len() {
          u = stk_node[top] as usize
          ei = stk_edge[top] as usize
        } else {
          break
        }
        let mut eend: usize = 0usize
        if u < csr_end.len() {
          eend = csr_end[u] as usize
        } else {
          break
        }
        if ei >= eend {
          if u < color.len() {
            color[u] = 0u8
          }
          sp = sp - 1usize
          continue
        }
        if top < stk_edge.len() {
          stk_edge[top] = (ei + 1usize) as u32
        }
        let mut v: usize = 0usize
        if ei < csr_to.len() {
          v = csr_to[ei] as usize
        } else {
          continue
        }
        if v < root {
          continue
        }
        let mut em_v: u8 = 1u8
        if v < emitted.len() {
          em_v = emitted[v]
        }
        if em_v != 0u8 {
          continue
        }
        if v == root {
          if sp > best_len && sp <= cyc.len() {
            best_len = sp
            let mut k: usize = 0usize
            while k < sp {
              if k < cyc.len() && k < stk_node.len() {
                cyc[k] = stk_node[k]
              }
              k = k + 1usize
            }
          }
          continue
        }
        let mut cv: u8 = 1u8
        if v < color.len() {
          cv = color[v]
        } else {
          continue
        }
        if cv == 0u8 {
          if sp < stk_node.len() && sp < stk_edge.len() && v < csr_start.len() && v < color.len() {
            stk_node[sp] = v as u32
            stk_edge[sp] = csr_start[v]
            color[v] = 1u8
            sp = sp + 1usize
          }
        }
      }
      while sp > 0usize {
        sp = sp - 1usize
        if sp < stk_node.len() {
          let w: usize = stk_node[sp] as usize
          if w < color.len() {
            color[w] = 0u8
          }
        }
      }
    }
    root = root + 1usize
  }
  return best_len
}

// ---------- Main entry point ----------

fn main() -> i32 {
  region r {
    let mut errbuf = alloc<u8>(8192usize) in r
    let mut argbuf = alloc<u8>(4096usize) in r
    let mut path_z = alloc<u8>(4096usize) in r

    let argc: i64 = cli_arg_count()
    let mut dflag: bool = false
    let mut lflag: bool = false
    let mut qflag: bool = false
    let mut has_file: bool = false
    let mut file_arg_idx: i64 = -1i64
    let mut opts_done: bool = false

    // Pass 1: strict BSD option parsing (fail closed, stdout = 0 B on invalid flags/operands).
    let mut ai: i64 = 1i64
    while ai < argc {
      let an: i64 = cli_arg_bytes(ai as usize, argbuf)
      if an < 0i64 || an >= 4096i64 {
        emit_err_str(errbuf, "phase_tsort: argument too long\n")
        return 1i32
      }
      let alen: usize = an as usize
      if alen >= argbuf.len() {
        emit_err_str(errbuf, "phase_tsort: argument too long\n")
        return 1i32
      }

      if !opts_done && alen >= 2usize && argbuf[0usize] == 45u8 {
        if alen == 2usize && argbuf[1usize] == 45u8 {
          opts_done = true
          ai = ai + 1i64
          continue
        }
        if argbuf[1usize] == 45u8 {
          if alen <= argbuf.len() {
            if str_eq_slice(argbuf, alen, "--help") {
              let mut hbuf = alloc<u8>(1024usize) in r
              if !emit_help_stdout(hbuf) {
                emit_err_str(errbuf, "phase_tsort: write error\n")
                return 1i32
              }
              return 0i32
            }
            emit_unrec_opt(errbuf, argbuf, alen)
          }
          return 1i32
        }
        let mut ci: usize = 1usize
        while ci < alen {
          if ci < argbuf.len() {
            let ch: u8 = argbuf[ci]
            if ch == 100u8 {
              dflag = true
            } else if ch == 108u8 {
              lflag = true
            } else if ch == 113u8 {
              qflag = true
            } else {
              emit_illegal_opt(errbuf, ch)
              return 1i32
            }
          }
          ci = ci + 1usize
        }
        ai = ai + 1i64
        continue
      }

      if has_file {
        emit_err_str(errbuf, "usage: phase_tsort [-dlq] [file]\n")
        return 1i32
      }
      has_file = true
      file_arg_idx = ai
      opts_done = true
      ai = ai + 1i64
    }

    // Open input source (implicit stdin, "-" stdin, or file path).
    let mut in_fd: i64 = -2i64
    let mut in_off: i64 = 0i64
    let mut is_stdin: bool = true
    let mut path_len: usize = 0usize
    if has_file {
      let fn_len: i64 = cli_arg_bytes(file_arg_idx as usize, argbuf)
      if fn_len <= 0i64 || fn_len >= 4096i64 || (fn_len as usize) >= argbuf.len() {
        emit_err_str(errbuf, "phase_tsort: invalid file path\n")
        return 1i32
      }
      path_len = fn_len as usize
      if path_len == 1usize && argbuf[0usize] == 45u8 {
        is_stdin = true
        in_fd = -2i64
      } else {
        is_stdin = false
        if path_len <= argbuf.len() {
          in_fd = open_readonly(argbuf, path_len, path_z)
        } else {
          in_fd = -1i64
        }
        if in_fd == -1i64 {
          if path_len <= argbuf.len() {
            emit_file_err(errbuf, argbuf, path_len, "cannot open for reading")
          } else {
            emit_err_str(errbuf, "phase_tsort: cannot open for reading\n")
          }
          return 1i32
        }
      }
    }

    // Read full input into a single contiguous growable buffer (capped at 128 MiB).
    let max_input: usize = 134217728usize
    let mut cap: usize = 65536usize
    let mut data = alloc<u8>(cap) in r
    let mut data_len: usize = 0usize
    let mut probe = alloc<u8>(1usize) in r
    while true {
      if data_len >= cap {
        if cap >= max_input {
          let pr: i64 = read_src(in_fd, in_off, probe, 0usize, 1usize)
          if !is_stdin {
            let _cc: i32 = close_fd(in_fd as i32)
          }
          if pr < 0i64 {
            if is_stdin {
              emit_err_str(errbuf, "phase_tsort: stdin: read error\n")
            } else {
              if path_len <= argbuf.len() {
                emit_file_err(errbuf, argbuf, path_len, "read error")
              } else {
                emit_err_str(errbuf, "phase_tsort: read error\n")
              }
            }
            return 1i32
          }
          if pr > 0i64 {
            emit_err_str(errbuf, "phase_tsort: input exceeds capacity limit (128 MiB)\n")
            return 1i32
          }
          break
        }
        let mut ncap: usize = cap * 2usize
        if ncap > max_input {
          ncap = max_input
        }
        let mut ndata = alloc<u8>(ncap) in r
        let mut c: usize = 0usize
        while c < data_len {
          if c < data.len() && c < ndata.len() {
            ndata[c] = data[c]
          }
          c = c + 1usize
        }
        data = ndata
        cap = ncap
      }
      let want: usize = cap - data_len
      let chunk: usize = if want > 65536usize { 65536usize } else { want }
      let mut rn: i64 = 0i64
      if data_len < data.len() && chunk <= data.len() - data_len {
        rn = read_src(in_fd, in_off, data, data_len, chunk)
        if rn > 0i64 { in_off = in_off + rn }
      } else {
        break
      }
      if rn < 0i64 {
        if !is_stdin {
          let _cc: i32 = close_fd(in_fd as i32)
        }
        if is_stdin {
          emit_err_str(errbuf, "phase_tsort: stdin: read error\n")
        } else {
          if path_len <= argbuf.len() {
            emit_file_err(errbuf, argbuf, path_len, "read error (directory or unreadable)")
          } else {
            emit_err_str(errbuf, "phase_tsort: read error (directory or unreadable)\n")
          }
        }
        return 1i32
      }
      if rn == 0i64 {
        break
      }
      let rnu: usize = rn as usize
      if rnu > chunk {
        if !is_stdin {
          let _cc: i32 = close_fd(in_fd as i32)
        }
        emit_err_str(errbuf, "phase_tsort: read error\n")
        return 1i32
      }
      data_len = data_len + rnu
    }
    if !is_stdin {
      let _cc: i32 = close_fd(in_fd as i32)
    }

    if data_len == 0usize {
      return 0i32
    }

    // Single-pass tokenize + FNV-1a open-addressing interning + raw edge collection.
    // Fails closed on odd token count before emitting any stdout.
    let eff_len: usize = if data_len <= data.len() { data_len } else { data.len() }
    let max_nodes_cap: usize = 16777216usize
    let max_edges_cap: usize = 33554432usize

    let mut node_cap: usize = 64usize
    let mut ht_cap: usize = next_pow2(node_cap * 2usize)
    let mut ht_mask: usize = ht_cap - 1usize
    let mut ht = alloc<u32>(ht_cap) in r
    let mut node_off = alloc<u32>(node_cap) in r
    let mut node_len = alloc<u32>(node_cap) in r
    let mut node_hash = alloc<u32>(node_cap) in r
    let mut node_outcnt = alloc<u32>(node_cap) in r
    let mut zi: usize = 0usize
    while zi < ht_cap {
      ht[zi] = 0u32
      zi = zi + 1usize
    }
    zi = 0usize
    while zi < node_cap {
      node_outcnt[zi] = 0u32
      zi = zi + 1usize
    }

    let mut edge_cap: usize = 256usize
    let mut edge_u = alloc<u32>(edge_cap) in r
    let mut edge_v = alloc<u32>(edge_cap) in r
    let mut n_nodes: usize = 0usize
    let mut n_raw_edges: usize = 0usize
    let mut n_toks: usize = 0usize
    let mut prev_id: usize = 0usize
    let mut pos: usize = 0usize

    while pos < eff_len {
      // Skip LC_ALL=C whitespace (space, tab, LF, VT, FF, CR).
      while pos < eff_len {
        let mut b: u8 = 0u8
        if pos < data.len() {
          b = data[pos]
        }
        if !is_ws(b) {
          break
        }
        pos = pos + 1usize
      }
      if pos >= eff_len {
        break
      }

      // Scan token + compute FNV-1a 32-bit hash in one pass.
      let t_off: usize = pos
      let mut th: u32 = 2166136261u32
      while pos < eff_len {
        let mut b: u8 = 32u8
        if pos < data.len() {
          b = data[pos]
        }
        if is_ws(b) {
          break
        }
        th = wrapping_mul(th ^ (b as u32), 16777619u32)
        pos = pos + 1usize
      }
      let t_end: usize = pos
      // Grow node tables + hash table when load factor would exceed 0.5.
      if (n_nodes + 1usize) * 2usize > ht_cap || n_nodes >= node_cap {
        if n_nodes >= max_nodes_cap {
          emit_err_str(errbuf, "phase_tsort: node count exceeds capacity limit\n")
          return 1i32
        }
        let mut nnode_cap: usize = node_cap * 2usize
        if nnode_cap > max_nodes_cap {
          nnode_cap = max_nodes_cap
        }
        let nht_cap: usize = next_pow2(nnode_cap * 2usize)
        let nht_mask: usize = nht_cap - 1usize
        let mut nht = alloc<u32>(nht_cap) in r
        let mut n_off = alloc<u32>(nnode_cap) in r
        let mut n_len = alloc<u32>(nnode_cap) in r
        let mut n_hash = alloc<u32>(nnode_cap) in r
        let mut n_oc = alloc<u32>(nnode_cap) in r
        rehash_into(
          n_nodes, node_off, node_len, node_hash, node_outcnt,
          n_off, n_len, n_hash, n_oc, nht, nht_mask
        )
        ht = nht
        ht_cap = nht_cap
        ht_mask = nht_mask
        node_off = n_off
        node_len = n_len
        node_hash = n_hash
        node_outcnt = n_oc
        node_cap = nnode_cap
      }

      let mut tid_i: i64 = -1i64
      if t_off <= data.len() {
        if t_end <= data.len() {
          tid_i = intern_node(data, t_off, t_end, th, ht, ht_mask, node_off, node_len, node_hash, n_nodes)
        } else {
          emit_err_str(errbuf, "phase_tsort: internal bounds error\n")
          return 1i32
        }
      } else {
        emit_err_str(errbuf, "phase_tsort: internal bounds error\n")
        return 1i32
      }
      if tid_i < 0i64 {
        emit_err_str(errbuf, "phase_tsort: node table full\n")
        return 1i32
      }
      let tid: usize = tid_i as usize
      if tid == n_nodes {
        n_nodes = n_nodes + 1usize
      }

      if (n_toks & 1usize) == 0usize {
        prev_id = tid
      } else {
        let uid: usize = prev_id
        let vid: usize = tid
        if uid != vid {
          if n_raw_edges >= edge_cap {
            if n_raw_edges >= max_edges_cap {
              emit_err_str(errbuf, "phase_tsort: edge count exceeds capacity limit\n")
              return 1i32
            }
            let mut nec: usize = edge_cap * 2usize
            if nec > max_edges_cap {
              nec = max_edges_cap
            }
            let mut neu = alloc<u32>(nec) in r
            let mut nev = alloc<u32>(nec) in r
            let mut ec: usize = 0usize
            while ec < n_raw_edges {
              if ec < edge_u.len() && ec < neu.len() {
                neu[ec] = edge_u[ec]
              }
              if ec < edge_v.len() && ec < nev.len() {
                nev[ec] = edge_v[ec]
              }
              ec = ec + 1usize
            }
            edge_u = neu
            edge_v = nev
            edge_cap = nec
          }
          if n_raw_edges < edge_u.len() && n_raw_edges < edge_v.len() && uid < node_outcnt.len() {
            edge_u[n_raw_edges] = uid as u32
            edge_v[n_raw_edges] = vid as u32
            node_outcnt[uid] = node_outcnt[uid] + 1u32
            n_raw_edges = n_raw_edges + 1usize
          }
        }
      }
      n_toks = n_toks + 1usize
    }

    if n_toks == 0usize {
      return 0i32
    }
    if (n_toks & 1usize) != 0usize {
      emit_err_str(errbuf, "phase_tsort: odd data count\n")
      return 1i32
    }
    if n_nodes == 0usize {
      return 0i32
    }

    // Build contiguous CSR adjacency list.
    let mut csr_start = alloc<u32>(n_nodes) in r
    let mut csr_write = alloc<u32>(n_nodes) in r
    let mut csr_end = alloc<u32>(n_nodes) in r
    let mut running: usize = 0usize
    let mut ui: usize = 0usize
    while ui < n_nodes {
      if ui < csr_start.len() && ui < csr_write.len() && ui < node_outcnt.len() {
        csr_start[ui] = running as u32
        csr_write[ui] = running as u32
        running = running + (node_outcnt[ui] as usize)
      }
      ui = ui + 1usize
    }

    let csr_cap: usize = if running > 0usize { running } else { 1usize }
    let mut csr_to = alloc<u32>(csr_cap) in r
    let mut ei: usize = 0usize
    while ei < n_raw_edges {
      if ei < edge_u.len() && ei < edge_v.len() {
        let u: usize = edge_u[ei] as usize
        let v: usize = edge_v[ei] as usize
        if u < csr_write.len() {
          let wp: usize = csr_write[u] as usize
          if wp < csr_to.len() {
            csr_to[wp] = v as u32
            csr_write[u] = (wp + 1usize) as u32
          }
        }
      }
      ei = ei + 1usize
    }

    // Exact in-place per-vertex edge deduplication + indeg computation via O(V + E) generation stamping.
    let mut seen_gen = alloc<u32>(n_nodes) in r
    let mut indeg = alloc<u32>(n_nodes) in r
    ui = 0usize
    while ui < n_nodes {
      if ui < seen_gen.len() && ui < indeg.len() {
        seen_gen[ui] = 0u32
        indeg[ui] = 0u32
      }
      ui = ui + 1usize
    }
    ui = 0usize
    while ui < n_nodes {
      if ui < csr_start.len() && ui < csr_write.len() && ui < csr_end.len() {
        let stamp: u32 = (ui + 1usize) as u32
        let mut wp: usize = csr_start[ui] as usize
        let mut rp: usize = wp
        let rend: usize = csr_write[ui] as usize
        while rp < rend {
          let mut v: usize = 0usize
          if rp < csr_to.len() {
            v = csr_to[rp] as usize
          } else {
            break
          }
          if v < seen_gen.len() {
            if seen_gen[v] != stamp {
              seen_gen[v] = stamp
              if wp < csr_to.len() {
                csr_to[wp] = v as u32
                wp = wp + 1usize
              }
              if v < indeg.len() {
                indeg[v] = indeg[v] + 1u32
              }
            }
          }
          rp = rp + 1usize
        }
        csr_end[ui] = wp as u32
      }
      ui = ui + 1usize
    }

    // Kahn's topological sort with lazy cycle-breaker allocation.
    let mut outbuf = alloc<u8>(65536usize) in r
    let mut outpos: usize = 0usize
    let mut queue = alloc<u32>(n_nodes) in r
    let mut emitted = alloc<u8>(n_nodes) in r
    let mut queued = alloc<u8>(n_nodes) in r
    let mut qhead: usize = 0usize
    let mut qtail: usize = 0usize
    ui = 0usize
    while ui < n_nodes {
      if ui < emitted.len() && ui < queued.len() && ui < indeg.len() {
        emitted[ui] = 0u8
        if indeg[ui] == 0u32 {
          queued[ui] = 1u8
          if qtail < queue.len() {
            queue[qtail] = ui as u32
            qtail = qtail + 1usize
          }
        } else {
          queued[ui] = 0u8
        }
      }
      ui = ui + 1usize
    }

    let mut emitted_count: usize = 0usize
    let mut cyc_inited: bool = false
    let mut scan_hint: usize = 0usize
    let mut color = alloc<u8>(1usize) in r
    let mut stk_node = alloc<u32>(1usize) in r
    let mut stk_edge = alloc<u32>(1usize) in r
    let mut stk_pos = alloc<u32>(1usize) in r
    let mut cyc = alloc<u32>(1usize) in r

    while emitted_count < n_nodes {
      while qhead < qtail {
        let mut u: usize = 0usize
        if qhead < queue.len() {
          u = queue[qhead] as usize
        } else {
          break
        }
        qhead = qhead + 1usize
        let mut already: u8 = 1u8
        if u < emitted.len() {
          already = emitted[u]
        } else {
          continue
        }
        if already != 0u8 {
          continue
        }
        if u < emitted.len() {
          emitted[u] = 1u8
        }
        emitted_count = emitted_count + 1usize

        if u < node_off.len() && u < node_len.len() {
          let noff: usize = node_off[u] as usize
          let nlen: usize = node_len[u] as usize
          if noff <= data.len() {
            if nlen <= data.len() - noff {
              let nend: usize = noff + nlen
              if nend <= data.len() {
                let np: i64 = out_emit_tok_nl(outbuf, outpos, data, noff, nend)
                if np < 0i64 {
                  emit_err_str(errbuf, "phase_tsort: stdout: write error\n")
                  return 1i32
                }
                outpos = np as usize
              }
            }
          }
        }

        if u < csr_start.len() && u < csr_end.len() {
          let mut ep: usize = csr_start[u] as usize
          let eend: usize = csr_end[u] as usize
          while ep < eend {
            let mut v: usize = 0usize
            if ep < csr_to.len() {
              v = csr_to[ep] as usize
            } else {
              break
            }
            if v < emitted.len() && v < indeg.len() && v < queued.len() {
              if emitted[v] == 0u8 && queued[v] == 0u8 {
                if indeg[v] > 0u32 {
                  indeg[v] = indeg[v] - 1u32
                }
                if indeg[v] == 0u32 {
                  queued[v] = 1u8
                  if qtail < queue.len() {
                    queue[qtail] = v as u32
                    qtail = qtail + 1usize
                  }
                }
              }
            }
            ep = ep + 1usize
          }
        }
      }

      if emitted_count >= n_nodes {
        break
      }

      // Cycle detected: lazily allocate DFS scratch arrays once.
      if !cyc_inited {
        color = alloc<u8>(n_nodes) in r
        stk_node = alloc<u32>(n_nodes) in r
        stk_edge = alloc<u32>(n_nodes) in r
        stk_pos = alloc<u32>(n_nodes) in r
        cyc = alloc<u32>(n_nodes) in r
        cyc_inited = true
      }

      let clen: usize = if lflag {
        find_cycle_longest(
          n_nodes, emitted, csr_start, csr_end, csr_to,
          color, stk_node, stk_edge, stk_pos, cyc, scan_hint
        )
      } else {
        find_cycle_fast(
          n_nodes, emitted, csr_start, csr_end, csr_to,
          color, stk_node, stk_edge, stk_pos, cyc, scan_hint
        )
      }

      if clen == 0usize {
        let mut pick: usize = 0usize
        while pick < n_nodes {
          if pick < emitted.len() {
            if emitted[pick] == 0u8 {
              break
            }
          }
          pick = pick + 1usize
        }
        if pick >= n_nodes {
          break
        }
        if pick < indeg.len() {
          indeg[pick] = 0u32
        }
        if pick < queued.len() {
          queued[pick] = 1u8
        }
        if qhead >= queue.len() {
          qhead = 0usize
          qtail = 0usize
        }
        if qtail < queue.len() {
          queue[qtail] = pick as u32
          qtail = qtail + 1usize
        }
        continue
      }

      if !qflag {
        emit_err_str(errbuf, "phase_tsort: cycle in data\n")
        let mut ci: usize = 0usize
        while ci < clen {
          let mut cn: usize = 0usize
          if ci < cyc.len() {
            cn = cyc[ci] as usize
          } else {
            break
          }
          if cn < node_off.len() && cn < node_len.len() {
            let co: usize = node_off[cn] as usize
            let cl: usize = node_len[cn] as usize
            if co <= data.len() {
              if cl <= data.len() - co {
                let cend: usize = co + cl
                if cend <= data.len() {
                  emit_cycle_tok_err(errbuf, data, co, cend)
                }
              }
            }
          }
          ci = ci + 1usize
        }
      }

      // Break cycle at tail node cyc[clen - 1] (matches BSD ordering on simple cycles).
      let brk_idx: usize = clen - 1usize
      let mut brk: usize = 0usize
      if brk_idx < cyc.len() {
        brk = cyc[brk_idx] as usize
      } else {
        break
      }
      let prev_idx: usize = if clen >= 2usize { clen - 2usize } else { 0usize }
      let prev_n: usize = if prev_idx < cyc.len() { cyc[prev_idx] as usize } else { brk }
      let rem_deg: u32 = if brk < indeg.len() { indeg[brk] } else { 0u32 }
      if dflag {
        if prev_n < node_off.len() && prev_n < node_len.len() && brk < node_off.len() && brk < node_len.len() {
          let uo: usize = node_off[prev_n] as usize
          let ul: usize = node_len[prev_n] as usize
          let vo: usize = node_off[brk] as usize
          let vl: usize = node_len[brk] as usize
          if uo <= data.len() {
            if ul <= data.len() - uo {
              let uend: usize = uo + ul
              if uend <= data.len() {
                if vo <= data.len() {
                  if vl <= data.len() - vo {
                    let vend: usize = vo + vl
                    if vend <= data.len() {
                      let np: i64 = emit_debug_edge(outbuf, outpos, data, uo, uend, vo, vend, rem_deg)
                      if np < 0i64 {
                        emit_err_str(errbuf, "phase_tsort: stdout: write error\n")
                        return 1i32
                      }
                      outpos = np as usize
                    }
                  }
                }
              }
            }
          }
        }
      }
      if brk < indeg.len() {
        indeg[brk] = 0u32
      }
      if brk < queued.len() {
        queued[brk] = 1u8
      }
      qhead = 0usize
      qtail = 0usize
      if 0usize < queue.len() {
        queue[0usize] = brk as u32
        qtail = 1usize
      }
      scan_hint = brk + 1usize
      if scan_hint >= n_nodes {
        scan_hint = 0usize
      }
    }

    if !out_flush(1i32, outbuf, outpos) {
      emit_err_str(errbuf, "phase_tsort: stdout: write error\n")
      return 1i32
    }
    return 0i32
  }
}
