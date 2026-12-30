// std/regex.ph: Pure safe Phase Pike-VM linear-time regex engine (ReDoS-proof).
// Based on Thompson (1968) and Russ Cox, "Regular Expression Matching: the
// Virtual Machine Approach" (2009). Supports literals, `.`, `[...]`/`[^...]`,
// ranges `a-z`, `\d`/`\w`/`\s` and their opposites `\D`/`\W`/`\S`, the edges `^`, `$`, `\b`
// and `\B`, the repeats `*`, `+`, `?`, `{n}`, `{n,}` and `{n,m}` (add `?` for as few as
// possible), `|`, `(...)` captures and `(?:...)`. Letters count as ASCII. Anything else, such as
// `\1` or `(?=...)`, is refused: `re_compile` gives `ok` false, and `regex_match` and
// `regex_findall` stop the program and say so.
use std::bytes::{is_digit, is_alnum, is_space, lower_byte};
use std::text::slice_copy;
use std::collections::{VecI64, vi_new, vi_push, vi_pop, vi_set, StrList, sl_new, sl_push};
use std::text_err::{ParseErr, regex_check};

// Instruction opcodes
// 1 = CHAR (arg = byte)
// 2 = ANY (non-newline)
// 3 = CLASS (arg = class index; 32 bytes per class bitset)
// 4 = JMP (arg = target pc)
// 5 = SPLIT (arg = target x, arg2 = target y; x has higher priority)
// 6 = SAVE (arg = capture slot index)
// 7 = MATCH
// 8 = `^`, 9 = `$`, 10 = `\b`, 11 = `\B` (they take no text, they only look at where they are)

pub struct RegexProg {
  pub op: VecI64,
  pub arg1: VecI64,
  pub arg2: VecI64,
  pub classes: tensor<u8>[0],
  pub nclasses: usize,
  pub ngroups: usize,
  pub ok: bool,
}

fn re_emit(p: &mut RegexProg, op: i64, a1: i64, a2: i64) -> usize {
  let idx = p.op.n
  vi_push(&mut p.op, op)
  vi_push(&mut p.arg1, a1)
  vi_push(&mut p.arg2, a2)
  idx
}

fn re_add_class(p: &mut RegexProg, bits: &[u8]) -> i64 {
  let cid = p.nclasses
  let need = (cid + 1) * 32
  let mut nbuf = tensor<u8>[need](0)
  let old = p.classes.as_flat()
  for i in 0..(cid * 32) {
    nbuf[i] = old[i]
  }
  for i in 0..32 {
    nbuf[cid * 32 + i] = bits[i]
  }
  p.classes = nbuf
  p.nclasses = cid + 1
  cid as i64
}

fn re_set_bit(bits: &mut [u8], b: u8) {
  let u = b as usize
  let idx = u / 8
  let mask = (1 << (u % 8)) as u8
  bits[idx] = bits[idx] | mask
}

fn re_has_bit(classes: &[u8], cid: usize, b: u8) -> bool {
  let u = b as usize
  let idx = cid * 32 + u / 8
  let mask = (1 << (u % 8)) as u8
  (classes[idx] & mask) != 0
}

fn re_fill_escape(bits: &mut [u8], esc: u8) {
  if esc == 'd' {
    for b in 0..256 {
      if is_digit(b as u8) { re_set_bit(bits, b as u8) }
    }
  } else if esc == 'w' {
    for b in 0..256 {
      let u = b as u8
      if is_alnum(u) || u == '_' { re_set_bit(bits, u) }
    }
  } else if esc == 's' {
    for b in 0..256 {
      if is_space(b as u8) { re_set_bit(bits, b as u8) }
    }
  } else if esc == 'n' {
    re_set_bit(bits, '\n' as u8)
  } else if esc == 't' {
    re_set_bit(bits, '\t' as u8)
  } else if esc == 'r' {
    re_set_bit(bits, '\r' as u8)
  } else {
    re_set_bit(bits, esc)
  }
}

fn re_parse_class(pat: str, at: &mut usize, p: &mut RegexProg) -> i64 {
  let n = pat.len
  *at += 1
  let mut neg = false
  if *at < n && str_byte(pat, *at) == '^' {
    neg = true
    *at += 1
  }
  let mut bits = tensor<u8>[32](0)
  let mut closed = false
  let mut first = true
  while *at < n {
    let ch = str_byte(pat, *at)
    if ch == ']' && !first {
      *at += 1
      closed = true
      break
    }
    first = false
    let mut lo: u8 = ch
    let mut is_shorthand = false
    if ch == '\\' && *at + 1 < n {
      *at += 1
      let esc = str_byte(pat, *at)
      *at += 1
      if esc == 'd' || esc == 'w' || esc == 's' {
        re_fill_escape(bits.as_flat_mut(), esc)
        is_shorthand = true
      } else if esc == 'D' || esc == 'W' || esc == 'S' {
        let mut other = tensor<u8>[32](0)
        re_fill_escape(other.as_flat_mut(), lower_byte(esc))
        for k in 0..32 { bits[k] = bits[k] | (255 - other[k]) }
        is_shorthand = true
      } else if esc == 'n' {
        lo = '\n' as u8
      } else if esc == 't' {
        lo = '\t' as u8
      } else if esc == 'r' {
        lo = '\r' as u8
      } else {
        lo = esc
      }
    } else {
      *at += 1
    }
    if is_shorthand {
      continue
    }
    if *at + 1 < n && str_byte(pat, *at) == '-' && str_byte(pat, *at + 1) != ']' {
      *at += 1
      let mut hi = str_byte(pat, *at)
      if hi == '\\' && *at + 1 < n {
        *at += 1
        hi = str_byte(pat, *at)
      }
      *at += 1
      let mut c = lo as usize
      let end = hi as usize
      while c <= end && c < 256 {
        re_set_bit(bits.as_flat_mut(), c as u8)
        c += 1
      }
    } else {
      re_set_bit(bits.as_flat_mut(), lo)
    }
  }
  if !closed {
    p.ok = false
    return -1
  }
  if neg {
    for i in 0..32 {
      bits[i] = bits[i] ^ 255
    }
  }
  re_add_class(p, bits.as_flat())
}

// Copies the steps lo..hi to the end, moving their jumps along with them.
fn re_repeat_steps(p: &mut RegexProg, lo: usize, hi: usize) {
  let shift = (p.op.n - lo) as i64
  for i in lo..hi {
    let op = p.op.data[i]
    let a1 = p.arg1.data[i]
    let a2 = p.arg2.data[i]
    let _ = re_emit(p, op, if op == 4 || op == 5 { a1 + shift } else { a1 }, if op == 5 { a2 + shift } else { a2 })
  }
}

// Takes the steps lo..hi out. Every jump past them moves down to match.
fn re_drop_steps(p: &mut RegexProg, lo: usize, hi: usize) {
  let gone = (hi - lo) as i64
  for i in hi..p.op.n {
    let op = p.op.data[i]
    let a1 = p.arg1.data[i]
    let a2 = p.arg2.data[i]
    let to = i - (hi - lo)
    vi_set(&mut p.op, to, op)
    vi_set(&mut p.arg1, to, if op == 4 || op == 5 { a1 - gone } else { a1 })
    vi_set(&mut p.arg2, to, if op == 5 { a2 - gone } else { a2 })
  }
  for _i in lo..hi {
    let _ = vi_pop(&mut p.op)
    let _ = vi_pop(&mut p.arg1)
    let _ = vi_pop(&mut p.arg2)
  }
}

// Makes room for one step at `lo`, so what was there moves up by one, jumps included.
fn re_insert_step(p: &mut RegexProg, lo: usize) {
  let end = re_emit(p, 0, 0, 0)
  let mut k = end
  while k > lo {
    let op = p.op.data[k - 1]
    let mut a1 = p.arg1.data[k - 1]
    let mut a2 = p.arg2.data[k - 1]
    if op == 4 || op == 5 { a1 += 1 }
    if op == 5 { a2 += 1 }
    vi_set(&mut p.op, k, op)
    vi_set(&mut p.arg1, k, a1)
    vi_set(&mut p.arg2, k, a2)
    k -= 1
  }
}

// A fork at `pc`: try `go` first, or `skip` first when as few as possible are wanted.
fn re_set_fork(p: &mut RegexProg, pc: usize, go: usize, skip: usize, few: bool) {
  vi_set(&mut p.op, pc, 5)
  vi_set(&mut p.arg1, pc, (if few { skip } else { go }) as i64)
  vi_set(&mut p.arg2, pc, (if few { go } else { skip }) as i64)
}

// Turns the steps from `lo` on into "again and again, or not at all".
fn re_star(p: &mut RegexProg, lo: usize, few: bool) {
  re_insert_step(p, lo)
  let back = re_emit(p, 4, lo as i64, 0)
  re_set_fork(p, lo, lo + 1, back + 1, few)
}

// Turns the steps from `lo` on into "once or not at all".
fn re_maybe(p: &mut RegexProg, lo: usize, few: bool) {
  re_insert_step(p, lo)
  re_set_fork(p, lo, lo + 1, p.op.n, few)
}

// Reads `{n}`, `{n,}` or `{n,m}` at `at`. Gives the place after it, or 0 when it's plain text.
fn re_read_counts(pat: str, at: usize, least: &mut i64, most: &mut i64) -> usize {
  let mut i = at + 1
  let mut n = 0
  let from = i
  while i < pat.len && is_digit(str_byte(pat, i)) && n <= 1000 {
    n = n * 10 + (str_byte(pat, i) - ('0' as u8)) as i64
    i += 1
  }
  if i == from || i >= pat.len { return 0 }
  *least = n
  *most = n
  if str_byte(pat, i) == ',' {
    i += 1
    *most = -1
    let from2 = i
    let mut m = 0
    while i < pat.len && is_digit(str_byte(pat, i)) && m <= 1000 {
      m = m * 10 + (str_byte(pat, i) - ('0' as u8)) as i64
      i += 1
    }
    if i > from2 { *most = m }
  }
  if i >= pat.len || str_byte(pat, i) != '}' { return 0 }
  i + 1
}

fn re_compile_seq(pat: str, at: &mut usize, p: &mut RegexProg, depth: usize) {
  if depth > 32 {
    p.ok = false
    return
  }
  let n = pat.len
  while *at < n && p.ok {
    let ch = str_byte(pat, *at)
    if ch == ')' || ch == '|' {
      break
    }
    let atom_start = p.op.n
    let mut least = 0
    let mut most = 0
    if ch == '^' || ch == '$' {
      *at += 1
      let _ = re_emit(p, if ch == '^' { 8 } else { 9 }, 0, 0)
    } else if ch == '(' && *at + 1 < n && str_byte(pat, *at + 1) == '?' {
      if *at + 2 >= n || str_byte(pat, *at + 2) != ':' {
        p.ok = false
        return
      }
      *at += 3
      re_compile_alt(pat, at, p, depth + 1)
      if *at >= n || str_byte(pat, *at) != ')' {
        p.ok = false
        return
      }
      *at += 1
    } else if ch == '(' {
      *at += 1
      let gid = p.ngroups + 1
      if gid <= 7 {
        p.ngroups = gid
        let _ = re_emit(p, 6, (gid * 2) as i64, 0)
      }
      re_compile_alt(pat, at, p, depth + 1)
      if *at >= n || str_byte(pat, *at) != ')' {
        p.ok = false
        return
      }
      *at += 1
      if gid <= 7 {
        let _ = re_emit(p, 6, (gid * 2 + 1) as i64, 0)
      }
    } else if ch == '[' {
      let cid = re_parse_class(pat, at, p)
      if !p.ok { return }
      let _ = re_emit(p, 3, cid, 0)
    } else if ch == '.' {
      *at += 1
      let _ = re_emit(p, 2, 0, 0)
    } else if ch == '\\' {
      *at += 1
      if *at >= n {
        p.ok = false
        return
      }
      let esc = str_byte(pat, *at)
      *at += 1
      if esc == 'd' || esc == 'w' || esc == 's' {
        let mut bits = tensor<u8>[32](0)
        re_fill_escape(bits.as_flat_mut(), esc)
        let cid = re_add_class(p, bits.as_flat())
        let _ = re_emit(p, 3, cid, 0)
      } else if esc == 'D' || esc == 'W' || esc == 'S' {
        let mut bits = tensor<u8>[32](0)
        re_fill_escape(bits.as_flat_mut(), lower_byte(esc))
        for k in 0..32 { bits[k] = 255 - bits[k] }
        let cid = re_add_class(p, bits.as_flat())
        let _ = re_emit(p, 3, cid, 0)
      } else if esc == 'b' || esc == 'B' {
        let _ = re_emit(p, if esc == 'b' { 10 } else { 11 }, 0, 0)
      } else if esc == 'n' {
        let _ = re_emit(p, 1, ('\n' as u8) as i64, 0)
      } else if esc == 't' {
        let _ = re_emit(p, 1, ('\t' as u8) as i64, 0)
      } else if esc == 'r' {
        let _ = re_emit(p, 1, ('\r' as u8) as i64, 0)
      } else if is_alnum(esc) {
        p.ok = false
        return
      } else {
        let _ = re_emit(p, 1, esc as i64, 0)
      }
    } else if ch == '*' || ch == '+' || ch == '?' || (ch == '{' && re_read_counts(pat, *at, &mut least, &mut most) > 0) {
      p.ok = false
      return
    } else {
      *at += 1
      let _ = re_emit(p, 1, ch as i64, 0)
    }
    if *at >= n { break }
    let q = str_byte(pat, *at)
    let counted = if q == '{' { re_read_counts(pat, *at, &mut least, &mut most) } else { 0 }
    if q != '?' && q != '*' && q != '+' && counted == 0 { continue }
    *at = if counted > 0 { counted } else { *at + 1 }
    let few = *at < n && str_byte(pat, *at) == '?'
    if few { *at += 1 }
    let atom_end = p.op.n
    if q == '+' {
      let fork = re_emit(p, 5, 0, 0)
      re_set_fork(p, fork, atom_start, fork + 1, few)
    } else if q == '*' {
      re_star(p, atom_start, few)
    } else if q == '?' {
      re_maybe(p, atom_start, few)
    } else {
      // Counted repeats are written out in full, with a cap so a short pattern can't fill memory.
      let copies = max(least, most)
      let size = (atom_end - atom_start) as i64 + 2
      if (most >= 0 && most < least) || copies > 1000 || (copies + 1) * size > 20000 {
        p.ok = false
        return
      }
      let mut lo = atom_start
      for _k in 0..copies + (if most < 0 { 1 } else { 0 }) {
        lo = p.op.n
        re_repeat_steps(p, atom_start, atom_end)
        if _k >= least { if most < 0 { re_star(p, lo, few) } else { re_maybe(p, lo, few) } }
      }
      // The copies start after the first reading of the atom, which has done its job.
      re_drop_steps(p, atom_start, atom_end)
    }
  }
}

fn re_compile_alt(pat: str, at: &mut usize, p: &mut RegexProg, depth: usize) {
  let start = p.op.n
  re_compile_seq(pat, at, p, depth)
  let n = pat.len
  while *at < n && p.ok && str_byte(pat, *at) == '|' {
    *at += 1
    re_insert_step(p, start)
    let jmp_pc = re_emit(p, 4, 0, 0)
    let right_start = p.op.n
    re_compile_seq(pat, at, p, depth)
    let right_end = p.op.n
    vi_set(&mut p.op, start, 5)
    vi_set(&mut p.arg1, start, (start + 1) as i64)
    vi_set(&mut p.arg2, start, right_start as i64)
    vi_set(&mut p.arg1, jmp_pc, right_end as i64)
  }
}

pub fn re_compile(pat: str) -> RegexProg {
  let mut p = RegexProg(vi_new(), vi_new(), vi_new(), tensor<u8>[0](0), 0, 0, true)
  let _ = re_emit(&mut p, 6, 0, 0)
  let mut at: usize = 0
  re_compile_alt(pat, &mut at, &mut p, 0)
  if at != pat.len {
    p.ok = false
  }
  let _ = re_emit(&mut p, 6, 1, 0)
  let _ = re_emit(&mut p, 7, 0, 0)
  p
}

fn re_is_word(b: u8) -> bool {
  is_alnum(b) || b == '_'
}

// Is the place `at` the kind of edge that step `op` asks for?
fn re_edge(text: &[u8], at: usize, op: i64) -> bool {
  let n = text.len
  if op == 8 { return at == 0 }
  if op == 9 { return at == n || (at + 1 == n && text[at] == '\n') }
  let before = at > 0 && at <= n && re_is_word(text[at - 1])
  let after = at < n && re_is_word(text[at])
  (before != after) == (op == 10)
}

fn re_add_thread(
  p: &RegexProg,
  list_pc: &mut [usize],
  list_slots: &mut [i64],
  list_n: &mut usize,
  seen: &mut [i64],
  gen: i64,
  pc0: usize,
  cur_slots: &[i64],
  text: &[u8],
  sp: i64,
  nslots: usize,
) {
  let plen = p.op.n
  if pc0 >= plen {
    return
  }
  let ops = p.op.data.as_flat()
  let a1s = p.arg1.data.as_flat()
  let a2s = p.arg2.data.as_flat()
  // Iterative explicit epsilon stack (LIFO so x is explored before y)
  let cap = plen * 2 + 16
  let mut st_pc = tensor<usize>[cap](0)
  let mut st_slots = tensor<i64>[cap * nslots](-1)
  let mut top: usize = 0
  st_pc[0] = pc0
  for s in 0..nslots {
    st_slots[s] = cur_slots[s]
  }
  top = 1
  while top > 0 {
    top -= 1
    let pc = st_pc[top]
    if pc >= plen || seen[pc] == gen {
      continue
    }
    seen[pc] = gen
    let op = ops[pc]
    let base = top * nslots
    if op == 4 {
      let target = a1s[pc] as usize
      st_pc[top] = target
      top += 1
    } else if op == 5 {
      let x = a1s[pc] as usize
      let y = a2s[pc] as usize
      if top + 2 <= cap {
        let b2 = (top + 1) * nslots
        for s in 0..nslots {
          st_slots[b2 + s] = st_slots[base + s]
        }
        st_pc[top] = y
        st_pc[top + 1] = x
        top += 2
      }
    } else if op == 6 {
      let slot = a1s[pc] as usize
      if slot < nslots {
        st_slots[base + slot] = sp
      }
      st_pc[top] = pc + 1
      top += 1
    } else if op >= 8 {
      if re_edge(text, sp as usize, op) {
        st_pc[top] = pc + 1
        top += 1
      }
    } else {
      let out_idx = *list_n
      if out_idx < plen {
        list_pc[out_idx] = pc
        let ob = out_idx * nslots
        for s in 0..nslots {
          list_slots[ob + s] = st_slots[base + s]
        }
        *list_n = out_idx + 1
      }
    }
  }
}

fn re_run_at(p: &RegexProg, text: &[u8], start: usize, best: &mut [i64]) -> bool {
  let plen = p.op.n
  let nslots = (p.ngroups + 1) * 2
  let mut c_pc = tensor<usize>[plen](0)
  let mut n_pc = tensor<usize>[plen](0)
  let mut c_slots = tensor<i64>[plen * nslots](-1)
  let mut n_slots = tensor<i64>[plen * nslots](-1)
  let mut seen = tensor<i64>[plen](0)
  let mut init_slots = tensor<i64>[nslots](-1)
  let mut cn: usize = 0
  let mut gen: i64 = 1
  re_add_thread(
    p,
    c_pc.as_flat_mut(),
    c_slots.as_flat_mut(),
    &mut cn,
    seen.as_flat_mut(),
    gen,
    0,
    init_slots.as_flat(),
    text,
    start as i64,
    nslots,
  )
  let ops = p.op.data.as_flat()
  let a1s = p.arg1.data.as_flat()
  let classes = p.classes.as_flat()
  let mut matched = false
  let mut sp = start
  while cn > 0 {
    let mut nn: usize = 0
    gen += 1
    for i in 0..cn {
      let pc = c_pc[i]
      let op = ops[pc]
      let sb = i * nslots
      if op == 7 {
        for s in 0..nslots {
          best[s] = c_slots[sb + s]
        }
        matched = true
        break
      }
      if sp >= text.len {
        continue
      }
      let ch = text[sp]
      let ok = if op == 1 {
        ch == (a1s[pc] as u8)
      } else if op == 2 {
        ch != '\n'
      } else if op == 3 {
        re_has_bit(classes, a1s[pc] as usize, ch)
      } else {
        false
      }
      if ok {
        re_add_thread(
          p,
          n_pc.as_flat_mut(),
          n_slots.as_flat_mut(),
          &mut nn,
          seen.as_flat_mut(),
          gen,
          pc + 1,
          &c_slots[sb..(sb + nslots)],
          text,
          (sp + 1) as i64,
          nslots,
        )
      }
    }
    if sp >= text.len {
      break
    }
    sp += 1
    for i in 0..nn {
      c_pc[i] = n_pc[i]
      let b = i * nslots
      for s in 0..nslots {
        c_slots[b + s] = n_slots[b + s]
      }
    }
    cn = nn
  }
  matched
}

// Saying "no match" for a pattern we can't read would be a wrong answer, so stop instead.
fn re_refuse(pat: str) {
  __phase_std_stop("this regex has a mistake or a part Phase doesn't know: {pat}")
}

pub fn regex_match(pat: str, text: &[u8]) -> bool {
  let p = re_compile(pat)
  if !p.ok { re_refuse(pat) }
  let nslots = (p.ngroups + 1) * 2
  let mut best = tensor<i64>[nslots](-1)
  for pos in 0..=text.len {
    if re_run_at(&p, text, pos, best.as_flat_mut()) {
      return true
    }
  }
  false
}

pub fn regex_findall(pat: str, text: &[u8]) -> StrList {
  let mut out = sl_new()
  let p = re_compile(pat)
  if !p.ok { re_refuse(pat) }
  let nslots = (p.ngroups + 1) * 2
  let mut best = tensor<i64>[nslots](-1)
  let mut pos: usize = 0
  while pos <= text.len {
    if re_run_at(&p, text, pos, best.as_flat_mut()) {
      let m_end = if best[1] >= 0 { best[1] as usize } else { pos }
      if p.ngroups > 0 {
        for g in 1..=p.ngroups {
          let lo = best[g * 2]
          let hi = best[g * 2 + 1]
          if lo >= 0 && hi >= lo && (hi as usize) <= text.len {
            let seg = slice_copy(text, lo as usize, hi as usize)
            sl_push(&mut out, seg.as_flat())
          } else {
            let empty = tensor<u8>[0](0)
            sl_push(&mut out, empty.as_flat())
          }
        }
      } else {
        let lo = best[0]
        let hi = best[1]
        if lo >= 0 && hi >= lo && (hi as usize) <= text.len {
          let seg = slice_copy(text, lo as usize, hi as usize)
          sl_push(&mut out, seg.as_flat())
        }
      }
      pos = if m_end > pos { m_end } else { pos + 1 }
    } else {
      pos += 1
    }
  }
  out
}

pub fn re_compile_err(pat: &[u8]) -> ParseErr {
  regex_check(pat)
}
