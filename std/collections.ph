// std/collections.ph: Pure safe Phase dynamic collections backed by owned tensor buffers.
use std::bytes::{eq_lit, is_digit};
use std::text::{slice_copy, parse_hex4, utf8_encode_cp};
use std::text_err::{ParseErr, json_check};

pub struct StrBuf {
  pub data: tensor<u8>[0],
  pub n: usize,
  pub cap: usize,
}

pub fn sb_new() -> StrBuf {
  let cap: usize = 32
  StrBuf(tensor<u8>[cap](0), 0, cap)
}

pub fn sb_reserve(b: &mut StrBuf, need: usize) {
  if need <= b.cap {
    return
  }
  let mut ncap = if b.cap < 32 { 32 } else { b.cap }
  while ncap < need {
    ncap = ncap * 2
  }
  let mut nb = tensor<u8>[ncap](0)
  let cur = b.data.as_flat()
  for i in 0..b.n {
    nb[i] = cur[i]
  }
  b.data = nb
  b.cap = ncap
}

pub fn sb_push(b: &mut StrBuf, ch: u8) {
  sb_reserve(b, b.n + 1)
  let mut dst = b.data.as_flat_mut()
  dst[b.n] = ch
  b.n += 1
}

pub fn sb_push_ch(b: &mut StrBuf, ch: char) {
  sb_push(b, ch as u8)
}

pub fn sb_push_bytes(b: &mut StrBuf, s: &[u8]) {
  sb_reserve(b, b.n + s.len)
  let base = b.n
  let mut dst = b.data.as_flat_mut()
  for i in 0..s.len {
    dst[base + i] = s[i]
  }
  b.n += s.len
}

pub fn sb_push_str(b: &mut StrBuf, s: str) {
  let m = s.len
  sb_reserve(b, b.n + m)
  let base = b.n
  let mut dst = b.data.as_flat_mut()
  for i in 0..m {
    dst[base + i] = str_byte(s, i)
  }
  b.n += m
}

pub fn sb_push_int(b: &mut StrBuf, v_in: i64) {
  let mut v = v_in
  if v == 0 {
    sb_push(b, '0' as u8)
    return
  }
  if v < 0 {
    sb_push(b, '-' as u8)
    v = -v
  }
  let mut tmp = tensor<u8>[24](0)
  let mut k: usize = 0
  while v > 0 && k < 24 {
    tmp[k] = (('0' as u8) as i64 + (v % 10)) as u8
    v = v / 10
    k += 1
  }
  while k > 0 {
    k -= 1
    sb_push(b, tmp[k])
  }
}

pub fn sb_pop(b: &mut StrBuf) -> u8 {
  if b.n == 0 {
    return 0
  }
  b.n -= 1
  let cur = b.data.as_flat()
  cur[b.n]
}

pub fn sb_last(b: &StrBuf) -> u8 {
  if b.n == 0 {
    return 0
  }
  let cur = b.data.as_flat()
  cur[b.n - 1]
}

pub fn sb_at(b: &StrBuf, i: usize) -> u8 {
  let cur = b.data.as_flat()
  cur[i]
}

pub fn sb_clear(b: &mut StrBuf) {
  b.n = 0
}

pub fn sb_bytes(b: &StrBuf) -> tensor<u8>[0] {
  let src = b.data.as_flat()
  let mut out = tensor<u8>[b.n](0)
  for i in 0..b.n {
    out[i] = src[i]
  }
  out
}

pub fn sb_len(b: &StrBuf) -> usize {
  b.n
}

pub fn sb_push_byte(b: &mut StrBuf, ch: u8) {
  sb_push(b, ch)
}

pub fn sb_push_slice(b: &mut StrBuf, s: &[u8]) {
  sb_push_bytes(b, s)
}

pub fn sb_write_stdout(b: &StrBuf) -> i64 {
  let src = b.data.as_flat()
  let n = if b.n <= src.len { b.n } else { src.len }
  write_stdout_bytes(&src[0..n])
}

pub struct VecI64 {
  pub data: tensor<i64>[0],
  pub n: usize,
  pub cap: usize,
}

pub fn VecI64__new() -> VecI64 { vi_new() }
pub fn VecI64__push(self: &mut VecI64, x: i64) { vi_push(self, x) }
pub fn VecI64__pop(self: &mut VecI64) -> i64 { vi_pop(self) }
pub fn VecI64__get(self: &VecI64, i: usize) -> i64 { vi_get(self, i) }
pub fn VecI64__set(self: &mut VecI64, i: usize, x: i64) { vi_set(self, i, x) }
pub fn VecI64__free(self: &mut VecI64) {
  self.data = tensor<i64>[0](0)
  self.n = 0
  self.cap = 0
}
pub fn VecI64__as_slice(self: &VecI64) -> &[i64] {
  let cur = self.data.as_flat()
  &cur[0..self.n]
}

pub fn vi_new() -> VecI64 {
  let cap: usize = 16
  VecI64(tensor<i64>[cap](0), 0, cap)
}

pub fn vi_push(v: &mut VecI64, x: i64) {
  if v.n >= v.cap {
    let ncap = if v.cap < 16 { 16 } else { v.cap * 2 }
    let mut nb = tensor<i64>[ncap](0)
    let cur = v.data.as_flat()
    for i in 0..v.n {
      nb[i] = cur[i]
    }
    v.data = nb
    v.cap = ncap
  }
  let mut dst = v.data.as_flat_mut()
  dst[v.n] = x
  v.n += 1
}

pub fn vi_pop(v: &mut VecI64) -> i64 {
  if v.n == 0 {
    return 0
  }
  v.n -= 1
  let cur = v.data.as_flat()
  cur[v.n]
}

pub fn vi_get(v: &VecI64, i: usize) -> i64 {
  let cur = v.data.as_flat()
  cur[i]
}

pub fn vi_set(v: &mut VecI64, i: usize, x: i64) {
  let mut dst = v.data.as_flat_mut()
  dst[i] = x
}

pub fn vi_sort(v: &mut VecI64) {
  let n = v.n
  let mut values = v.data.as_flat_mut()
  __phase_std_vi_sort(&mut values[0..n])
}

fn __phase_std_vi_sort(d: &mut [i64]) {
  let m = d.len
  if m <= 1 {
    return
  }
  let mut base: usize = 0
  while base < m {
    let rem = m - base
    let end = if rem > 16 { base + 16 } else { m }
    let mut i = base + 1
    while i < end {
      let key = d[i]
      let mut j = i
      while j > base && d[j - 1] > key {
        d[j] = d[j - 1]
        j -= 1
      }
      d[j] = key
      i += 1
    }
    base = end
  }
  if m <= 16 {
    return
  }
  let mut tmp = tensor<i64>[m](0)
  let mut width: usize = 16
  let mut in_tmp = false
  while width < m {
    let mut lo: usize = 0
    while lo < m {
      let rem1 = m - lo
      let mid = if width < rem1 { lo + width } else { m }
      let rem2 = m - mid
      let hi = if width < rem2 { mid + width } else { m }
      let mut i = lo
      let mut j = mid
      let mut k = lo
      if !in_tmp {
        while i < mid && j < hi {
          if d[i] <= d[j] {
            tmp[k] = d[i]
            i += 1
          } else {
            tmp[k] = d[j]
            j += 1
          }
          k += 1
        }
        while i < mid {
          tmp[k] = d[i]
          i += 1
          k += 1
        }
        while j < hi {
          tmp[k] = d[j]
          j += 1
          k += 1
        }
      } else {
        while i < mid && j < hi {
          if tmp[i] <= tmp[j] {
            d[k] = tmp[i]
            i += 1
          } else {
            d[k] = tmp[j]
            j += 1
          }
          k += 1
        }
        while i < mid {
          d[k] = tmp[i]
          i += 1
          k += 1
        }
        while j < hi {
          d[k] = tmp[j]
          j += 1
          k += 1
        }
      }
      lo = hi
    }
    in_tmp = !in_tmp
    width = width * 2
  }
  if in_tmp {
    for i in 0..m {
      d[i] = tmp[i]
    }
  }
}

pub fn vi_sum(v: &VecI64) -> i64 {
  let d = v.data.as_flat()
  let mut acc: i64 = 0
  for i in 0..v.n {
    acc += d[i]
  }
  acc
}

pub fn vi_bsearch(v: &VecI64, q: i64) -> i64 {
  let d = v.data.as_flat()
  let mut lo: usize = 0
  let mut hi: usize = v.n
  while lo < hi {
    let mid = lo + (hi - lo) / 2
    let cur = d[mid]
    if cur == q {
      return mid as i64
    } else if cur < q {
      lo = mid + 1
    } else {
      hi = mid
    }
  }
  -1
}

pub struct VecF64 {
  pub data: tensor<f64>[0],
  pub n: usize,
  pub cap: usize,
}

pub fn vf_new() -> VecF64 {
  let cap: usize = 16
  VecF64(tensor<f64>[cap](0.0), 0, cap)
}

pub fn vf_push(v: &mut VecF64, x: f64) {
  if v.n >= v.cap {
    let ncap = if v.cap < 16 { 16 } else { v.cap * 2 }
    let mut nb = tensor<f64>[ncap](0.0)
    let cur = v.data.as_flat()
    for i in 0..v.n {
      nb[i] = cur[i]
    }
    v.data = nb
    v.cap = ncap
  }
  let mut dst = v.data.as_flat_mut()
  dst[v.n] = x
  v.n += 1
}

pub fn vf_pop(v: &mut VecF64) -> f64 {
  if v.n == 0 {
    return 0.0
  }
  v.n -= 1
  let cur = v.data.as_flat()
  cur[v.n]
}

pub fn vf_get(v: &VecF64, i: usize) -> f64 {
  let cur = v.data.as_flat()
  cur[i]
}

pub struct StrList {
  pub buf: tensor<u8>[0],
  pub blen: usize,
  pub bcap: usize,
  pub off: tensor<usize>[0],
  pub lens: tensor<usize>[0],
  pub n: usize,
  pub cap: usize,
}

pub fn sl_new() -> StrList {
  StrList(
    tensor<u8>[64](0),
    0,
    64,
    tensor<usize>[16](0),
    tensor<usize>[16](0),
    0,
    16,
  )
}

pub fn sl_push(xs: &mut StrList, s: &[u8]) {
  if xs.blen + s.len > xs.bcap {
    let mut ncap = if xs.bcap < 64 { 64 } else { xs.bcap }
    while ncap < xs.blen + s.len {
      ncap = ncap * 2
    }
    let mut nb = tensor<u8>[ncap](0)
    let cur = xs.buf.as_flat()
    for i in 0..xs.blen {
      nb[i] = cur[i]
    }
    xs.buf = nb
    xs.bcap = ncap
  }
  if xs.n >= xs.cap {
    let ncap = if xs.cap < 16 { 16 } else { xs.cap * 2 }
    let mut noff = tensor<usize>[ncap](0)
    let mut nlens = tensor<usize>[ncap](0)
    let co = xs.off.as_flat()
    let cl = xs.lens.as_flat()
    for i in 0..xs.n {
      noff[i] = co[i]
      nlens[i] = cl[i]
    }
    xs.off = noff
    xs.lens = nlens
    xs.cap = ncap
  }
  let base = xs.blen
  let mut dst = xs.buf.as_flat_mut()
  for i in 0..s.len {
    dst[base + i] = s[i]
  }
  let mut doff = xs.off.as_flat_mut()
  let mut dlens = xs.lens.as_flat_mut()
  doff[xs.n] = base
  dlens[xs.n] = s.len
  xs.blen += s.len
  xs.n += 1
}

pub fn sl_drop_last(xs: &mut StrList) {
  if xs.n > 0 {
    xs.n -= 1
    xs.blen = xs.off[xs.n]
  }
}

pub fn sl_push_str(xs: &mut StrList, s: str) {
  let m = s.len
  let mut tmp = tensor<u8>[m](0)
  for i in 0..m {
    tmp[i] = str_byte(s, i)
  }
  sl_push(xs, tmp.as_flat())
}

pub fn sl_get(xs: &StrList, i: usize) -> tensor<u8>[0] {
  let co = xs.off.as_flat()
  let cl = xs.lens.as_flat()
  let o = co[i]
  let l = cl[i]
  let b = xs.buf.as_flat()
  let mut out = tensor<u8>[l](0)
  for k in 0..l {
    out[k] = b[o + k]
  }
  out
}

pub fn sl_index_of(xs: &StrList, needle: &[u8]) -> i64 {
  let co = xs.off.as_flat()
  let cl = xs.lens.as_flat()
  let b = xs.buf.as_flat()
  for i in 0..xs.n {
    let l = cl[i]
    if l != needle.len {
      continue
    }
    let o = co[i]
    let mut same = true
    for k in 0..l {
      if b[o + k] != needle[k] {
        same = false
        break
      }
    }
    if same {
      return i as i64
    }
  }
  -1
}

pub fn sl_contains(xs: &StrList, needle: &[u8]) -> bool {
  sl_index_of(xs, needle) >= 0
}

pub fn sl_join(xs: &StrList, sep: str) -> tensor<u8>[0] {
  let mut b = sb_new()
  let co = xs.off.as_flat()
  let cl = xs.lens.as_flat()
  let buf = xs.buf.as_flat()
  for i in 0..xs.n {
    if i > 0 {
      sb_push_str(&mut b, sep)
    }
    let o = co[i]
    let l = cl[i]
    sb_reserve(&mut b, b.n + l)
    let base = b.n
    let mut dst = b.data.as_flat_mut()
    for k in 0..l {
      dst[base + k] = buf[o + k]
    }
    b.n += l
  }
  sb_bytes(&b)
}

pub fn sl_len(xs: &StrList) -> usize {
  xs.n
}

pub fn sl_push_bytes(xs: &mut StrList, s: &[u8]) {
  sl_push(xs, s)
}

pub fn sl_get_slice(xs: &StrList, i: usize) -> tensor<u8>[0] {
  sl_get(xs, i)
}

pub fn count_up(order: &mut [usize]) {
  for i in 0..order.len {
    order[i] = i
  }
}

pub fn sort_up_f64(order: &mut [usize], vals: &[f64]) {
  let m = order.len
  if m <= 1 {
    return
  }
  let mut base: usize = 0
  while base < m {
    let rem = m - base
    let end = if rem > 16 { base + 16 } else { m }
    let mut i = base + 1
    while i < end {
      let key = order[i]
      let kv = vals[key]
      let mut j = i
      while j > base && vals[order[j - 1]] > kv {
        order[j] = order[j - 1]
        j -= 1
      }
      order[j] = key
      i += 1
    }
    base = end
  }
  if m <= 16 {
    return
  }
  let mut tmp = tensor<usize>[m](0)
  let mut width: usize = 16
  let mut in_tmp = false
  while width < m {
    let mut lo: usize = 0
    while lo < m {
      let rem1 = m - lo
      let mid = if width < rem1 { lo + width } else { m }
      let rem2 = m - mid
      let hi = if width < rem2 { mid + width } else { m }
      let mut i = lo
      let mut j = mid
      let mut k = lo
      if !in_tmp {
        while i < mid && j < hi {
          if vals[order[i]] <= vals[order[j]] {
            tmp[k] = order[i]
            i += 1
          } else {
            tmp[k] = order[j]
            j += 1
          }
          k += 1
        }
        while i < mid {
          tmp[k] = order[i]
          i += 1
          k += 1
        }
        while j < hi {
          tmp[k] = order[j]
          j += 1
          k += 1
        }
      } else {
        while i < mid && j < hi {
          if vals[tmp[i]] <= vals[tmp[j]] {
            order[k] = tmp[i]
            i += 1
          } else {
            order[k] = tmp[j]
            j += 1
          }
          k += 1
        }
        while i < mid {
          order[k] = tmp[i]
          i += 1
          k += 1
        }
        while j < hi {
          order[k] = tmp[j]
          j += 1
          k += 1
        }
      }
      lo = hi
    }
    in_tmp = !in_tmp
    width = width * 2
  }
  if in_tmp {
    for i in 0..m {
      order[i] = tmp[i]
    }
  }
}

pub fn sort_names_list(order: &mut [usize], xs: &StrList) {
  let m = order.len
  if m <= 1 {
    return
  }
  let buf = xs.buf.as_flat()
  let co = xs.off.as_flat()
  let cl = xs.lens.as_flat()
  let mut base: usize = 0
  while base < m {
    let rem = m - base
    let end = if rem > 16 { base + 16 } else { m }
    let mut i = base + 1
    while i < end {
      let key = order[i]
      let ko = co[key]
      let kl = cl[key]
      let mut j = i
      while j > base && cmp_buf_range(buf, co[order[j - 1]], cl[order[j - 1]], ko, kl) > 0 {
        order[j] = order[j - 1]
        j -= 1
      }
      order[j] = key
      i += 1
    }
    base = end
  }
  if m <= 16 {
    return
  }
  let mut tmp = tensor<usize>[m](0)
  let mut width: usize = 16
  let mut in_tmp = false
  while width < m {
    let mut lo: usize = 0
    while lo < m {
      let rem1 = m - lo
      let mid = if width < rem1 { lo + width } else { m }
      let rem2 = m - mid
      let hi = if width < rem2 { mid + width } else { m }
      let mut i = lo
      let mut j = mid
      let mut k = lo
      if !in_tmp {
        while i < mid && j < hi {
          let a = order[i]
          let b = order[j]
          if cmp_buf_range(buf, co[a], cl[a], co[b], cl[b]) <= 0 {
            tmp[k] = a
            i += 1
          } else {
            tmp[k] = b
            j += 1
          }
          k += 1
        }
        while i < mid {
          tmp[k] = order[i]
          i += 1
          k += 1
        }
        while j < hi {
          tmp[k] = order[j]
          j += 1
          k += 1
        }
      } else {
        while i < mid && j < hi {
          let a = tmp[i]
          let b = tmp[j]
          if cmp_buf_range(buf, co[a], cl[a], co[b], cl[b]) <= 0 {
            order[k] = a
            i += 1
          } else {
            order[k] = b
            j += 1
          }
          k += 1
        }
        while i < mid {
          order[k] = tmp[i]
          i += 1
          k += 1
        }
        while j < hi {
          order[k] = tmp[j]
          j += 1
          k += 1
        }
      }
      lo = hi
    }
    in_tmp = !in_tmp
    width = width * 2
  }
  if in_tmp {
    for i in 0..m {
      order[i] = tmp[i]
    }
  }
}

fn fnv1a_bytes(s: &[u8]) -> u64 {
  let mut h: u64 = 14695981039346656037u64
  for i in 0..s.len {
    h = wrapping_mul(h ^ (s[i] as u64), 1099511628211u64)
  }
  h
}

fn fnv1a_range(buf: &[u8], off: usize, len: usize) -> u64 {
  let mut h: u64 = 14695981039346656037u64
  for i in 0..len {
    h = wrapping_mul(h ^ (buf[off + i] as u64), 1099511628211u64)
  }
  h
}

fn sl_eq_at(xs: &StrList, idx: usize, k: &[u8]) -> bool {
  let cl = xs.lens.as_flat()
  let l = cl[idx]
  if l != k.len {
    return false
  }
  let co = xs.off.as_flat()
  let o = co[idx]
  let b = xs.buf.as_flat()
  for i in 0..l {
    if b[o + i] != k[i] {
      return false
    }
  }
  true
}

fn cmp_buf_range(buf: &[u8], oa: usize, la: usize, ob: usize, lb: usize) -> i64 {
  let n = if la < lb { la } else { lb }
  for i in 0..n {
    let a = buf[oa + i]
    let b = buf[ob + i]
    if a < b {
      return -1
    }
    if a > b {
      return 1
    }
  }
  if la < lb {
    return -1
  }
  if la > lb {
    return 1
  }
  0
}

pub struct HashIdx {
  pub slots: tensor<i64>[0],
  pub hashes: tensor<u64>[0],
  pub cap: usize,
}

fn hi_new() -> HashIdx {
  let cap: usize = 32
  HashIdx(tensor<i64>[cap](-1), tensor<u64>[cap](0u64), cap)
}

fn hi_find(idx: &HashIdx, keys: &StrList, k: &[u8], h: u64) -> i64 {
  if idx.cap == 0 {
    return -1
  }
  let slots = idx.slots.as_flat()
  let hashes = idx.hashes.as_flat()
  let mask = idx.cap - 1
  let mut pos = (h as usize) & mask
  let mut steps: usize = 0
  while steps < idx.cap {
    let entry = slots[pos]
    if entry < 0 {
      return -1
    }
    if hashes[pos] == h && sl_eq_at(keys, entry as usize, k) {
      return entry
    }
    pos = (pos + 1) & mask
    steps += 1
  }
  -1
}

fn hi_grow(idx: &mut HashIdx, need_entries: usize) {
  if idx.cap > 0 && need_entries * 10 <= idx.cap * 7 {
    return
  }
  let mut ncap = if idx.cap < 32 { 32 } else { idx.cap * 2 }
  while need_entries * 10 > ncap * 7 {
    ncap = ncap * 2
  }
  let mut nslots = tensor<i64>[ncap](-1)
  let mut nhashes = tensor<u64>[ncap](0u64)
  let nmask = ncap - 1
  let old_slots = idx.slots.as_flat()
  let old_hashes = idx.hashes.as_flat()
  for i in 0..idx.cap {
    let entry = old_slots[i]
    if entry >= 0 {
      let h = old_hashes[i]
      let mut pos = (h as usize) & nmask
      let mut steps: usize = 0
      while steps < ncap && nslots[pos] >= 0 {
        pos = (pos + 1) & nmask
        steps += 1
      }
      nslots[pos] = entry
      nhashes[pos] = h
    }
  }
  idx.slots = nslots
  idx.hashes = nhashes
  idx.cap = ncap
}

fn hi_insert_new(idx: &mut HashIdx, entry: i64, h: u64) {
  hi_grow(idx, (entry as usize) + 1)
  let mask = idx.cap - 1
  let mut slots = idx.slots.as_flat_mut()
  let mut hashes = idx.hashes.as_flat_mut()
  let mut pos = (h as usize) & mask
  let mut steps: usize = 0
  while steps < idx.cap && slots[pos] >= 0 {
    pos = (pos + 1) & mask
    steps += 1
  }
  slots[pos] = entry
  hashes[pos] = h
}

fn hi_rebuild(idx: &mut HashIdx, keys: &StrList) {
  let n = keys.n
  let mut ncap: usize = 32
  while n * 10 > ncap * 7 {
    ncap = ncap * 2
  }
  let mut nslots = tensor<i64>[ncap](-1)
  let mut nhashes = tensor<u64>[ncap](0u64)
  let nmask = ncap - 1
  let co = keys.off.as_flat()
  let cl = keys.lens.as_flat()
  let buf = keys.buf.as_flat()
  for i in 0..n {
    let h = fnv1a_range(buf, co[i], cl[i])
    let mut pos = (h as usize) & nmask
    let mut steps: usize = 0
    while steps < ncap && nslots[pos] >= 0 {
      pos = (pos + 1) & nmask
      steps += 1
    }
    nslots[pos] = i as i64
    nhashes[pos] = h
  }
  idx.slots = nslots
  idx.hashes = nhashes
  idx.cap = ncap
}

// Words to numbers with a point: averages, prices, weights. `map()` turns into this one by itself
// when the program puts such a number in it.
pub struct StrMapF64 {
  pub keys: StrList,
  pub vals: VecF64,
  pub idx: HashIdx,
}

pub fn fm_new() -> StrMapF64 {
  StrMapF64(sl_new(), vf_new(), hi_new())
}

pub fn fm_find(m: &StrMapF64, k: &[u8]) -> i64 {
  hi_find(&m.idx, &m.keys, k, fnv1a_bytes(k))
}

pub fn fm_get(m: &StrMapF64, k: &[u8]) -> f64 {
  let at = fm_find(m, k)
  if at < 0 {
    return 0.0
  }
  vf_get(&m.vals, at as usize)
}

pub fn fm_set(m: &mut StrMapF64, k: &[u8], v: f64) {
  let at = fm_find(m, k)
  if at >= 0 {
    let mut vals = m.vals.data.as_flat_mut()
    vals[at as usize] = v
  } else {
    let entry = m.keys.n as i64
    sl_push(&mut m.keys, k)
    vf_push(&mut m.vals, v)
    hi_insert_new(&mut m.idx, entry, fnv1a_bytes(k))
  }
}

// Words to texts: a phone book, a dictionary. `map()` turns into this one by itself when the program
// puts text in it. A changed text goes at the end and `at` says where, so a change costs the same
// however long the map is. Texts nobody asks for any more are swept out once they are the most.
pub struct StrMapStr {
  pub keys: StrList,
  pub texts: StrList,
  pub at: VecI64,
  pub idx: HashIdx,
}

pub fn tm_new() -> StrMapStr {
  StrMapStr(sl_new(), sl_new(), vi_new(), hi_new())
}

pub fn tm_find(m: &StrMapStr, k: &[u8]) -> i64 {
  hi_find(&m.idx, &m.keys, k, fnv1a_bytes(k))
}

pub fn tm_val(m: &StrMapStr, i: usize) -> tensor<u8>[0] {
  sl_get(&m.texts, vi_get(&m.at, i) as usize)
}

pub fn tm_get(m: &StrMapStr, k: &[u8]) -> tensor<u8>[0] {
  let i = tm_find(m, k)
  if i < 0 {
    return tensor<u8>[0](0)
  }
  tm_val(m, i as usize)
}

pub fn tm_set(m: &mut StrMapStr, k: &[u8], v: &[u8]) {
  let i = tm_find(m, k)
  if i < 0 {
    let entry = m.keys.n as i64
    sl_push(&mut m.keys, k)
    vi_push(&mut m.at, m.texts.n as i64)
    hi_insert_new(&mut m.idx, entry, fnv1a_bytes(k))
  } else {
    vi_set(&mut m.at, i as usize, m.texts.n as i64)
  }
  sl_push(&mut m.texts, v)
  if m.texts.n > 32 + 2 * m.keys.n {
    let mut kept = sl_new()
    for j in 0..m.keys.n {
      let text = tm_val(m, j)
      vi_set(&mut m.at, j, j as i64)
      sl_push(&mut kept, text.as_flat())
    }
    m.texts = kept
  }
}

pub struct StrMapI64 {
  pub keys: StrList,
  pub vals: VecI64,
  pub idx: HashIdx,
}

pub fn sm_new() -> StrMapI64 {
  StrMapI64(sl_new(), vi_new(), hi_new())
}

pub fn sm_find(m: &StrMapI64, k: &[u8]) -> i64 {
  let h = fnv1a_bytes(k)
  hi_find(&m.idx, &m.keys, k, h)
}

pub fn sm_has(m: &StrMapI64, k: &[u8]) -> bool {
  sm_find(m, k) >= 0
}

pub fn sm_get(m: &StrMapI64, k: &[u8]) -> i64 {
  let idx = sm_find(m, k)
  if idx < 0 {
    return 0
  }
  vi_get(&m.vals, idx as usize)
}

pub fn sm_set(m: &mut StrMapI64, k: &[u8], v: i64) {
  let h = fnv1a_bytes(k)
  let idx = hi_find(&m.idx, &m.keys, k, h)
  if idx >= 0 {
    vi_set(&mut m.vals, idx as usize, v)
  } else {
    let entry = m.keys.n as i64
    sl_push(&mut m.keys, k)
    vi_push(&mut m.vals, v)
    hi_insert_new(&mut m.idx, entry, h)
  }
}

pub fn sm_add(m: &mut StrMapI64, k: &[u8], delta: i64) -> i64 {
  let h = fnv1a_bytes(k)
  let idx = hi_find(&m.idx, &m.keys, k, h)
  if idx >= 0 {
    let u = idx as usize
    let nv = vi_get(&m.vals, u) + delta
    vi_set(&mut m.vals, u, nv)
    return nv
  }
  let entry = m.keys.n as i64
  sl_push(&mut m.keys, k)
  vi_push(&mut m.vals, delta)
  hi_insert_new(&mut m.idx, entry, h)
  delta
}

pub fn sm_key(m: &StrMapI64, i: usize) -> tensor<u8>[0] {
  sl_get(&m.keys, i)
}

pub fn sm_val(m: &StrMapI64, i: usize) -> i64 {
  vi_get(&m.vals, i)
}

pub fn sm_len(m: &StrMapI64) -> usize {
  m.keys.n
}

pub fn sm_find_index(m: &StrMapI64, k: &[u8]) -> i64 {
  sm_find(m, k)
}

pub fn sm_set_bytes(m: &mut StrMapI64, k: &[u8], v: i64) {
  sm_set(m, k, v)
}

pub fn sm_key_slice(m: &StrMapI64, i: usize) -> tensor<u8>[0] {
  sm_key(m, i)
}

pub fn sm_place(m: &mut StrMapI64, k: &[u8]) -> usize {
  let h = fnv1a_bytes(k)
  let idx = hi_find(&m.idx, &m.keys, k, h)
  if idx >= 0 {
    return idx as usize
  }
  let entry = m.keys.n
  sl_push(&mut m.keys, k)
  vi_push(&mut m.vals, 0)
  hi_insert_new(&mut m.idx, entry as i64, h)
  entry
}

fn sm_freq_le(buf: &[u8], va: i64, oa: usize, la: usize, vb: i64, ob: usize, lb: usize) -> bool {
  if va > vb {
    return true
  }
  if va < vb {
    return false
  }
  cmp_buf_range(buf, oa, la, ob, lb) <= 0
}

fn sm_sort_freq_slices(
  buf: &[u8],
  doff: &mut [usize],
  dlens: &mut [usize],
  dvals: &mut [i64],
  cnt: usize,
) {
  let mut base: usize = 0
  while base < cnt {
    let rem = cnt - base
    let end = if rem > 16 { base + 16 } else { cnt }
    let mut i = base + 1
    while i < end {
      let kv = dvals[i]
      let ko = doff[i]
      let kl = dlens[i]
      let mut j = i
      while j > base && !sm_freq_le(buf, dvals[j - 1], doff[j - 1], dlens[j - 1], kv, ko, kl) {
        dvals[j] = dvals[j - 1]
        doff[j] = doff[j - 1]
        dlens[j] = dlens[j - 1]
        j -= 1
      }
      dvals[j] = kv
      doff[j] = ko
      dlens[j] = kl
      i += 1
    }
    base = end
  }
  if cnt <= 16 {
    return
  }
  let mut tv = tensor<i64>[cnt](0)
  let mut to = tensor<usize>[cnt](0)
  let mut tl = tensor<usize>[cnt](0)
  let mut width: usize = 16
  let mut in_tmp = false
  while width < cnt {
    let mut lo: usize = 0
    while lo < cnt {
      let rem1 = cnt - lo
      let mid = if width < rem1 { lo + width } else { cnt }
      let rem2 = cnt - mid
      let hi = if width < rem2 { mid + width } else { cnt }
      let mut i = lo
      let mut j = mid
      let mut k = lo
      if !in_tmp {
        while i < mid && j < hi {
          if sm_freq_le(buf, dvals[i], doff[i], dlens[i], dvals[j], doff[j], dlens[j]) {
            tv[k] = dvals[i]
            to[k] = doff[i]
            tl[k] = dlens[i]
            i += 1
          } else {
            tv[k] = dvals[j]
            to[k] = doff[j]
            tl[k] = dlens[j]
            j += 1
          }
          k += 1
        }
        while i < mid {
          tv[k] = dvals[i]
          to[k] = doff[i]
          tl[k] = dlens[i]
          i += 1
          k += 1
        }
        while j < hi {
          tv[k] = dvals[j]
          to[k] = doff[j]
          tl[k] = dlens[j]
          j += 1
          k += 1
        }
      } else {
        while i < mid && j < hi {
          if sm_freq_le(buf, tv[i], to[i], tl[i], tv[j], to[j], tl[j]) {
            dvals[k] = tv[i]
            doff[k] = to[i]
            dlens[k] = tl[i]
            i += 1
          } else {
            dvals[k] = tv[j]
            doff[k] = to[j]
            dlens[k] = tl[j]
            j += 1
          }
          k += 1
        }
        while i < mid {
          dvals[k] = tv[i]
          doff[k] = to[i]
          dlens[k] = tl[i]
          i += 1
          k += 1
        }
        while j < hi {
          dvals[k] = tv[j]
          doff[k] = to[j]
          dlens[k] = tl[j]
          j += 1
          k += 1
        }
      }
      lo = hi
    }
    in_tmp = !in_tmp
    width = width * 2
  }
  if in_tmp {
    for i in 0..cnt {
      dvals[i] = tv[i]
      doff[i] = to[i]
      dlens[i] = tl[i]
    }
  }
}

pub fn sm_sort_freq(m: &mut StrMapI64) {
  let cnt = m.keys.n
  if cnt <= 1 {
    return
  }
  sm_sort_freq_slices(
    m.keys.buf.as_flat(),
    m.keys.off.as_flat_mut(),
    m.keys.lens.as_flat_mut(),
    m.vals.data.as_flat_mut(),
    cnt,
  )
  hi_rebuild(&mut m.idx, &m.keys)
}

pub struct StrSet {
  pub items: StrList,
  pub idx: HashIdx,
}

pub fn ss_new() -> StrSet {
  StrSet(sl_new(), hi_new())
}

pub fn ss_has(s: &StrSet, k: &[u8]) -> bool {
  let h = fnv1a_bytes(k)
  hi_find(&s.idx, &s.items, k, h) >= 0
}

pub fn ss_add(s: &mut StrSet, k: &[u8]) -> bool {
  let h = fnv1a_bytes(k)
  if hi_find(&s.idx, &s.items, k, h) >= 0 {
    return false
  }
  let entry = s.items.n as i64
  sl_push(&mut s.items, k)
  hi_insert_new(&mut s.idx, entry, h)
  true
}

pub struct StrGroups {
  pub keys: StrList,
  pub vals: StrList,
  pub group_of: VecI64,
  pub idx: HashIdx,
  pub head: VecI64,
  pub tail: VecI64,
  pub next: VecI64,
}

pub fn sg_new() -> StrGroups {
  StrGroups(sl_new(), sl_new(), vi_new(), hi_new(), vi_new(), vi_new(), vi_new())
}

pub fn sg_add(g: &mut StrGroups, k: &[u8], v: &[u8]) {
  let h = fnv1a_bytes(k)
  let mut gid = hi_find(&g.idx, &g.keys, k, h)
  if gid < 0 {
    gid = g.keys.n as i64
    sl_push(&mut g.keys, k)
    hi_insert_new(&mut g.idx, gid, h)
    vi_push(&mut g.head, -1)
    vi_push(&mut g.tail, -1)
  }
  let vid = g.vals.n as i64
  sl_push(&mut g.vals, v)
  vi_push(&mut g.group_of, gid)
  vi_push(&mut g.next, -1)
  let gu = gid as usize
  let t = vi_get(&g.tail, gu)
  if t < 0 {
    vi_set(&mut g.head, gu, vid)
  } else {
    vi_set(&mut g.next, t as usize, vid)
  }
  vi_set(&mut g.tail, gu, vid)
}

pub fn sg_key(g: &StrGroups, i: usize) -> tensor<u8>[0] {
  sl_get(&g.keys, i)
}

pub fn sg_joined(g: &StrGroups, gid: usize, sep: str) -> tensor<u8>[0] {
  let mut b = sb_new()
  if gid >= g.head.n {
    return sb_bytes(&b)
  }
  let co = g.vals.off.as_flat()
  let cl = g.vals.lens.as_flat()
  let buf = g.vals.buf.as_flat()
  let mut first = true
  let mut cur = vi_get(&g.head, gid)
  let mut steps: usize = 0
  while cur >= 0 && steps < g.vals.n {
    let u = cur as usize
    if u >= g.vals.n {
      break
    }
    if !first {
      sb_push_str(&mut b, sep)
    }
    let o = co[u]
    let l = cl[u]
    sb_reserve(&mut b, b.n + l)
    let base = b.n
    let mut dst = b.data.as_flat_mut()
    for k in 0..l {
      dst[base + k] = buf[o + k]
    }
    b.n += l
    first = false
    cur = vi_get(&g.next, u)
    steps += 1
  }
  sb_bytes(&b)
}

pub struct Grid {
  pub data: tensor<i64>[0],
  pub rows: usize,
  pub cols: usize,
}

pub fn grid_new(rows: usize, cols: usize) -> Grid {
  Grid(tensor<i64>[rows * cols](0), rows, cols)
}

pub fn grid_get(g: &Grid, r: usize, c: usize) -> i64 {
  let d = g.data.as_flat()
  d[r * g.cols + c]
}

pub fn grid_set(g: &mut Grid, r: usize, c: usize, v: i64) {
  let mut d = g.data.as_flat_mut()
  d[r * g.cols + c] = v
}

pub fn grid_neighbors(g: &Grid, r: usize, c: usize) -> i64 {
  let d = g.data.as_flat()
  let mut cnt: i64 = 0
  let ri = r as i64
  let ci = c as i64
  let rows = g.rows as i64
  let cols = g.cols as i64
  for dr_u in 0..3 {
    let dr = (dr_u as i64) - 1
    for dc_u in 0..3 {
      let dc = (dc_u as i64) - 1
      if dr == 0 && dc == 0 {
        continue
      }
      let nr = ri + dr
      let nc = ci + dc
      if nr >= 0 && nr < rows && nc >= 0 && nc < cols {
        cnt += d[(nr as usize) * g.cols + (nc as usize)]
      }
    }
  }
  cnt
}

pub struct JsonKV {
  pub keys: StrList,
  pub vals: StrList,
  pub ok: bool,
}

fn json_is_ws(b: u8) -> bool {
  b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

fn json_read_str(s: &[u8], at: &mut usize, ok: &mut bool) -> tensor<u8>[0] {
  let mut b = sb_new()
  let m = s.len
  if *at >= m || s[*at] != '"' {
    *ok = false
    return sb_bytes(&b)
  }
  *at += 1
  let mut closed = false
  while *at < m {
    let ch = s[*at]
    *at += 1
    if ch == '"' {
      closed = true
      break
    }
    if ch < 32 {
      *ok = false
      return tensor<u8>[0](0)
    }
    if ch == '\\' {
      if *at >= m {
        *ok = false
        return tensor<u8>[0](0)
      }
      let esc = s[*at]
      *at += 1
      if esc == 'n' {
        sb_push(&mut b, '\n' as u8)
      } else if esc == 'r' {
        sb_push(&mut b, '\r' as u8)
      } else if esc == 't' {
        sb_push(&mut b, '\t' as u8)
      } else if esc == 'b' {
        sb_push(&mut b, 8u8)
      } else if esc == 'f' {
        sb_push(&mut b, 12u8)
      } else if esc == '"' {
        sb_push(&mut b, '"' as u8)
      } else if esc == '\\' {
        sb_push(&mut b, '\\' as u8)
      } else if esc == '/' {
        sb_push(&mut b, '/' as u8)
      } else if esc == 'u' {
        let cp = parse_hex4(s, *at)
        if cp < 0 {
          *ok = false
          return tensor<u8>[0](0)
        }
        *at += 4
        if cp >= 55296 && cp <= 56319 {
          if *at > m || m - *at < 6 || s[*at] != '\\' || s[*at + 1] != 'u' {
            *ok = false
            return tensor<u8>[0](0)
          }
          let lo = parse_hex4(s, *at + 2)
          if lo < 56320 || lo > 57343 {
            *ok = false
            return tensor<u8>[0](0)
          }
          *at += 6
          let full = 65536 + (cp - 55296) * 1024 + (lo - 56320)
          let enc = utf8_encode_cp(full)
          sb_push_bytes(&mut b, enc.as_flat())
        } else if cp >= 56320 && cp <= 57343 {
          *ok = false
          return tensor<u8>[0](0)
        } else {
          let enc = utf8_encode_cp(cp)
          sb_push_bytes(&mut b, enc.as_flat())
        }
      } else {
        *ok = false
        return tensor<u8>[0](0)
      }
    } else {
      sb_push(&mut b, ch)
    }
  }
  if !closed {
    *ok = false
    return tensor<u8>[0](0)
  }
  sb_bytes(&b)
}

fn json_skip_nested(s: &[u8], at: &mut usize, ok: &mut bool) {
  let m = s.len
  let mut stack = sb_new()
  while *at < m {
    let ch = s[*at]
    if ch == '"' {
      let _ = json_read_str(s, at, ok)
      if !*ok {
        return
      }
      continue
    }
    *at += 1
    if ch == '{' {
      if stack.n >= 512 {
        *ok = false
        return
      }
      sb_push(&mut stack, '}' as u8)
    } else if ch == '[' {
      if stack.n >= 512 {
        *ok = false
        return
      }
      sb_push(&mut stack, ']' as u8)
    } else if ch == '}' || ch == ']' {
      if stack.n == 0 || sb_pop(&mut stack) != ch {
        *ok = false
        return
      }
      if stack.n == 0 {
        return
      }
    }
  }
  *ok = false
}

fn json_is_valid_number(s: &[u8]) -> bool {
  let m = s.len
  if m == 0 {
    return false
  }
  let mut i: usize = 0
  if s[i] == '-' {
    i += 1
    if i >= m {
      return false
    }
  }
  if s[i] == '0' {
    i += 1
  } else if s[i] >= '1' && s[i] <= '9' {
    while i < m && is_digit(s[i]) {
      i += 1
    }
  } else {
    return false
  }
  if i < m && s[i] == '.' {
    i += 1
    if i >= m || !is_digit(s[i]) {
      return false
    }
    while i < m && is_digit(s[i]) {
      i += 1
    }
  }
  if i < m && (s[i] == 'e' || s[i] == 'E') {
    i += 1
    if i < m && (s[i] == '+' || s[i] == '-') {
      i += 1
    }
    if i >= m || !is_digit(s[i]) {
      return false
    }
    while i < m && is_digit(s[i]) {
      i += 1
    }
  }
  i == m
}

pub fn json_parse(s: &[u8]) -> JsonKV {
  let mut keys = sl_new()
  let mut vals = sl_new()
  let m = s.len
  let mut p: usize = 0
  while p < m && json_is_ws(s[p]) {
    p += 1
  }
  if p >= m || s[p] != '{' {
    return JsonKV(keys, vals, false)
  }
  p += 1
  while p < m && json_is_ws(s[p]) {
    p += 1
  }
  if p < m && s[p] == '}' {
    p += 1
    while p < m && json_is_ws(s[p]) {
      p += 1
    }
    if p != m {
      return JsonKV(sl_new(), sl_new(), false)
    }
    return JsonKV(keys, vals, true)
  }
  let mut closed = false
  while p < m {
    while p < m && json_is_ws(s[p]) {
      p += 1
    }
    if p >= m || s[p] != '"' {
      return JsonKV(sl_new(), sl_new(), false)
    }
    let mut ok = true
    let k = json_read_str(s, &mut p, &mut ok)
    if !ok {
      return JsonKV(sl_new(), sl_new(), false)
    }
    while p < m && json_is_ws(s[p]) {
      p += 1
    }
    if p >= m || s[p] != ':' {
      return JsonKV(sl_new(), sl_new(), false)
    }
    p += 1
    while p < m && json_is_ws(s[p]) {
      p += 1
    }
    if p >= m {
      return JsonKV(sl_new(), sl_new(), false)
    }
    if s[p] == '"' {
      let v = json_read_str(s, &mut p, &mut ok)
      if !ok {
        return JsonKV(sl_new(), sl_new(), false)
      }
      sl_push(&mut keys, k.as_flat())
      sl_push(&mut vals, v.as_flat())
    } else if s[p] == '{' || s[p] == '[' {
      let start = p
      json_skip_nested(s, &mut p, &mut ok)
      if !ok {
        return JsonKV(sl_new(), sl_new(), false)
      }
      let raw = slice_copy(s, start, p)
      sl_push(&mut keys, k.as_flat())
      sl_push(&mut vals, raw.as_flat())
    } else {
      let start = p
      while p < m && !json_is_ws(s[p]) && s[p] != ',' && s[p] != '}' {
        p += 1
      }
      let raw = slice_copy(s, start, p)
      let rf = raw.as_flat()
      if eq_lit(rf, "null") {
        sl_push(&mut keys, k.as_flat())
        sl_push_str(&mut vals, "None")
      } else if eq_lit(rf, "true") || eq_lit(rf, "false") || json_is_valid_number(rf) {
        sl_push(&mut keys, k.as_flat())
        sl_push(&mut vals, rf)
      } else {
        return JsonKV(sl_new(), sl_new(), false)
      }
    }
    while p < m && json_is_ws(s[p]) {
      p += 1
    }
    if p >= m {
      return JsonKV(sl_new(), sl_new(), false)
    }
    if s[p] == '}' {
      p += 1
      closed = true
      break
    }
    if s[p] == ',' {
      p += 1
      continue
    }
    return JsonKV(sl_new(), sl_new(), false)
  }
  if !closed {
    return JsonKV(sl_new(), sl_new(), false)
  }
  while p < m && json_is_ws(s[p]) {
    p += 1
  }
  if p != m {
    return JsonKV(sl_new(), sl_new(), false)
  }
  JsonKV(keys, vals, true)
}

pub fn json_key(j: &JsonKV, i: usize) -> tensor<u8>[0] {
  sl_get(&j.keys, i)
}

pub fn json_val(j: &JsonKV, i: usize) -> tensor<u8>[0] {
  sl_get(&j.vals, i)
}

pub fn json_get(j: &JsonKV, key: str) -> tensor<u8>[0] {
  let klen = key.len
  let co = j.keys.off.as_flat()
  let cl = j.keys.lens.as_flat()
  let buf = j.keys.buf.as_flat()
  let mut i = j.keys.n
  while i > 0 {
    i -= 1
    if cl[i] == klen {
      let o = co[i]
      let mut same = true
      for k in 0..klen {
        if buf[o + k] != str_byte(key, k) {
          same = false
          break
        }
      }
      if same {
        return sl_get(&j.vals, i)
      }
    }
  }
  tensor<u8>[0](0)
}

pub fn vi_join(v: &VecI64, sep: str) -> tensor<u8>[0] {
  let mut b = sb_new()
  let d = v.data.as_flat()
  for i in 0..v.n {
    if i > 0 {
      sb_push_str(&mut b, sep)
    }
    sb_push_int(&mut b, d[i])
  }
  sb_bytes(&b)
}

fn pair_le(a1: i64, b1: i64, a2: i64, b2: i64) -> bool {
  if a1 < a2 {
    return true
  }
  if a1 > a2 {
    return false
  }
  b1 <= b2
}

fn vi_sort_pairs_slices(da: &mut [i64], db: &mut [i64], m: usize) {
  let mut base: usize = 0
  while base < m {
    let rem = m - base
    let end = if rem > 16 { base + 16 } else { m }
    let mut i = base + 1
    while i < end {
      let ka = da[i]
      let kb = db[i]
      let mut j = i
      while j > base && !pair_le(da[j - 1], db[j - 1], ka, kb) {
        da[j] = da[j - 1]
        db[j] = db[j - 1]
        j -= 1
      }
      da[j] = ka
      db[j] = kb
      i += 1
    }
    base = end
  }
  if m <= 16 {
    return
  }
  let mut ta = tensor<i64>[m](0)
  let mut tb = tensor<i64>[m](0)
  let mut width: usize = 16
  let mut in_tmp = false
  while width < m {
    let mut lo: usize = 0
    while lo < m {
      let rem1 = m - lo
      let mid = if width < rem1 { lo + width } else { m }
      let rem2 = m - mid
      let hi = if width < rem2 { mid + width } else { m }
      let mut i = lo
      let mut j = mid
      let mut k = lo
      if !in_tmp {
        while i < mid && j < hi {
          if pair_le(da[i], db[i], da[j], db[j]) {
            ta[k] = da[i]
            tb[k] = db[i]
            i += 1
          } else {
            ta[k] = da[j]
            tb[k] = db[j]
            j += 1
          }
          k += 1
        }
        while i < mid {
          ta[k] = da[i]
          tb[k] = db[i]
          i += 1
          k += 1
        }
        while j < hi {
          ta[k] = da[j]
          tb[k] = db[j]
          j += 1
          k += 1
        }
      } else {
        while i < mid && j < hi {
          if pair_le(ta[i], tb[i], ta[j], tb[j]) {
            da[k] = ta[i]
            db[k] = tb[i]
            i += 1
          } else {
            da[k] = ta[j]
            db[k] = tb[j]
            j += 1
          }
          k += 1
        }
        while i < mid {
          da[k] = ta[i]
          db[k] = tb[i]
          i += 1
          k += 1
        }
        while j < hi {
          da[k] = ta[j]
          db[k] = tb[j]
          j += 1
          k += 1
        }
      }
      lo = hi
    }
    in_tmp = !in_tmp
    width = width * 2
  }
  if in_tmp {
    for i in 0..m {
      da[i] = ta[i]
      db[i] = tb[i]
    }
  }
}

pub fn vi_sort_pairs(a: &mut VecI64, b: &mut VecI64) {
  let m = if a.n < b.n { a.n } else { b.n }
  if m <= 1 {
    return
  }
  let mut da = a.data.as_flat_mut()
  let mut db = b.data.as_flat_mut()
  vi_sort_pairs_slices(&mut da[0..m], &mut db[0..m], m)
}

fn sm_sort_keys_slices(
  buf: &[u8],
  doff: &mut [usize],
  dlens: &mut [usize],
  dvals: &mut [i64],
  cnt: usize,
) {
  let mut base: usize = 0
  while base < cnt {
    let rem = cnt - base
    let end = if rem > 16 { base + 16 } else { cnt }
    let mut i = base + 1
    while i < end {
      let kv = dvals[i]
      let ko = doff[i]
      let kl = dlens[i]
      let mut j = i
      while j > base && cmp_buf_range(buf, doff[j - 1], dlens[j - 1], ko, kl) > 0 {
        dvals[j] = dvals[j - 1]
        doff[j] = doff[j - 1]
        dlens[j] = dlens[j - 1]
        j -= 1
      }
      dvals[j] = kv
      doff[j] = ko
      dlens[j] = kl
      i += 1
    }
    base = end
  }
  if cnt <= 16 {
    return
  }
  let mut tv = tensor<i64>[cnt](0)
  let mut to = tensor<usize>[cnt](0)
  let mut tl = tensor<usize>[cnt](0)
  let mut width: usize = 16
  let mut in_tmp = false
  while width < cnt {
    let mut lo: usize = 0
    while lo < cnt {
      let rem1 = cnt - lo
      let mid = if width < rem1 { lo + width } else { cnt }
      let rem2 = cnt - mid
      let hi = if width < rem2 { mid + width } else { cnt }
      let mut i = lo
      let mut j = mid
      let mut k = lo
      if !in_tmp {
        while i < mid && j < hi {
          if cmp_buf_range(buf, doff[i], dlens[i], doff[j], dlens[j]) <= 0 {
            tv[k] = dvals[i]
            to[k] = doff[i]
            tl[k] = dlens[i]
            i += 1
          } else {
            tv[k] = dvals[j]
            to[k] = doff[j]
            tl[k] = dlens[j]
            j += 1
          }
          k += 1
        }
        while i < mid {
          tv[k] = dvals[i]
          to[k] = doff[i]
          tl[k] = dlens[i]
          i += 1
          k += 1
        }
        while j < hi {
          tv[k] = dvals[j]
          to[k] = doff[j]
          tl[k] = dlens[j]
          j += 1
          k += 1
        }
      } else {
        while i < mid && j < hi {
          if cmp_buf_range(buf, to[i], tl[i], to[j], tl[j]) <= 0 {
            dvals[k] = tv[i]
            doff[k] = to[i]
            dlens[k] = tl[i]
            i += 1
          } else {
            dvals[k] = tv[j]
            doff[k] = to[j]
            dlens[k] = tl[j]
            j += 1
          }
          k += 1
        }
        while i < mid {
          dvals[k] = tv[i]
          doff[k] = to[i]
          dlens[k] = tl[i]
          i += 1
          k += 1
        }
        while j < hi {
          dvals[k] = tv[j]
          doff[k] = to[j]
          dlens[k] = tl[j]
          j += 1
          k += 1
        }
      }
      lo = hi
    }
    in_tmp = !in_tmp
    width = width * 2
  }
  if in_tmp {
    for i in 0..cnt {
      dvals[i] = tv[i]
      doff[i] = to[i]
      dlens[i] = tl[i]
    }
  }
}

pub fn sm_sort_keys(m: &mut StrMapI64) {
  let cnt = m.keys.n
  if cnt <= 1 {
    return
  }
  sm_sort_keys_slices(
    m.keys.buf.as_flat(),
    m.keys.off.as_flat_mut(),
    m.keys.lens.as_flat_mut(),
    m.vals.data.as_flat_mut(),
    cnt,
  )
  hi_rebuild(&mut m.idx, &m.keys)
}

pub struct MinHeap {
  pub data: VecI64,
}

pub fn heap_new() -> MinHeap {
  MinHeap(vi_new())
}

pub fn heap_len(h: &MinHeap) -> usize {
  h.data.n
}

pub fn heap_push(h: &mut MinHeap, x: i64) {
  vi_push(&mut h.data, x)
  let mut i = h.data.n - 1
  let mut d = h.data.data.as_flat_mut()
  while i > 0 {
    let p = (i - 1) / 2
    if d[p] <= d[i] {
      break
    }
    let tmp = d[p]
    d[p] = d[i]
    d[i] = tmp
    i = p
  }
}

pub fn heap_pop(h: &mut MinHeap) -> i64 {
  if h.data.n == 0 {
    return 0
  }
  let mut d = h.data.data.as_flat_mut()
  let top = d[0]
  h.data.n -= 1
  let n = h.data.n
  if n > 0 {
    d[0] = d[n]
    let mut i: usize = 0
    while true {
      let l = i * 2 + 1
      if l >= n {
        break
      }
      let r = l + 1
      let sm = if r < n && d[r] < d[l] { r } else { l }
      if d[i] <= d[sm] {
        break
      }
      let tmp = d[i]
      d[i] = d[sm]
      d[sm] = tmp
      i = sm
    }
  }
  top
}

pub struct DequeI64 {
  pub data: tensor<i64>[0],
  pub head: usize,
  pub n: usize,
  pub cap: usize,
  pub max_cap: usize,
}

pub fn dq_new(max_cap: usize) -> DequeI64 {
  let cap = if max_cap > 0 { max_cap } else { 16 }
  DequeI64(tensor<i64>[cap](0), 0, 0, cap, max_cap)
}

pub fn dq_len(d: &DequeI64) -> usize {
  d.n
}

pub fn dq_push(d: &mut DequeI64, x: i64) {
  if d.max_cap > 0 {
    let mut dst = d.data.as_flat_mut()
    if d.n == d.cap {
      dst[d.head] = x
      d.head = (d.head + 1) % d.cap
    } else {
      let pos = (d.head + d.n) % d.cap
      dst[pos] = x
      d.n += 1
    }
    return
  }
  if d.n >= d.cap {
    let ncap = if d.cap < 16 { 16 } else { d.cap * 2 }
    let mut nb = tensor<i64>[ncap](0)
    let cur = d.data.as_flat()
    for i in 0..d.n {
      nb[i] = cur[(d.head + i) % d.cap]
    }
    d.data = nb
    d.head = 0
    d.cap = ncap
  }
  let mut dst = d.data.as_flat_mut()
  dst[(d.head + d.n) % d.cap] = x
  d.n += 1
}

pub fn dq_pop(d: &mut DequeI64) -> i64 {
  if d.n == 0 {
    return 0
  }
  let cur = d.data.as_flat()
  let v = cur[d.head]
  d.head = (d.head + 1) % d.cap
  d.n -= 1
  v
}

pub struct OrderedMapI64 {
  pub keys: VecI64,
  pub vals: VecI64,
  pub prev: VecI64,
  pub next: VecI64,
  pub live: VecI64,
  pub head: i64,
  pub tail: i64,
  pub free_head: i64,
  pub n: usize,
  pub slots: tensor<i64>[0],
  pub cap: usize,
  pub used: usize,
}

fn omap_hash(k: i64) -> u64 {
  let x = wrapping_mul((k as u64) ^ 11400714819323198485u64, 14029467366897019727u64)
  x ^ (x >> 31)
}

pub fn omap_new() -> OrderedMapI64 {
  let cap: usize = 32
  OrderedMapI64(
    vi_new(),
    vi_new(),
    vi_new(),
    vi_new(),
    vi_new(),
    -1,
    -1,
    -1,
    0,
    tensor<i64>[cap](-1),
    cap,
    0,
  )
}

pub fn omap_len(m: &OrderedMapI64) -> usize {
  m.n
}

fn omap_find_bucket(m: &OrderedMapI64, k: i64) -> i64 {
  if m.cap == 0 {
    return -1
  }
  let slots = m.slots.as_flat()
  let ks = m.keys.data.as_flat()
  let lv = m.live.data.as_flat()
  let mask = m.cap - 1
  let mut pos = (omap_hash(k) as usize) & mask
  let mut steps: usize = 0
  while steps < m.cap {
    let entry = slots[pos]
    if entry == -1 {
      return -1
    }
    if entry >= 0 {
      let u = entry as usize
      if lv[u] == 1 && ks[u] == k {
        return pos as i64
      }
    }
    pos = (pos + 1) & mask
    steps += 1
  }
  -1
}

fn omap_find_entry(m: &OrderedMapI64, k: i64) -> i64 {
  let b = omap_find_bucket(m, k)
  if b < 0 {
    return -1
  }
  let slots = m.slots.as_flat()
  slots[b as usize]
}

pub fn omap_has(m: &OrderedMapI64, k: i64) -> bool {
  omap_find_entry(m, k) >= 0
}

pub fn omap_get(m: &OrderedMapI64, k: i64) -> i64 {
  let idx = omap_find_entry(m, k)
  if idx < 0 {
    return 0
  }
  vi_get(&m.vals, idx as usize)
}

fn omap_unlink(m: &mut OrderedMapI64, idx: i64) {
  let u = idx as usize
  let p = vi_get(&m.prev, u)
  let nx = vi_get(&m.next, u)
  if p >= 0 {
    vi_set(&mut m.next, p as usize, nx)
  } else {
    m.head = nx
  }
  if nx >= 0 {
    vi_set(&mut m.prev, nx as usize, p)
  } else {
    m.tail = p
  }
  vi_set(&mut m.prev, u, -1)
  vi_set(&mut m.next, u, -1)
}

fn omap_link_tail(m: &mut OrderedMapI64, idx: i64) {
  let u = idx as usize
  vi_set(&mut m.prev, u, m.tail)
  vi_set(&mut m.next, u, -1)
  if m.tail >= 0 {
    vi_set(&mut m.next, m.tail as usize, idx)
  } else {
    m.head = idx
  }
  m.tail = idx
}

fn omap_rehash(m: &mut OrderedMapI64, need_live: usize) {
  // `omap_set` rebuilds at 70% used, and a slot whose key was taken out still counts as used. At
  // most half full after a rebuild leaves room for at least a fifth of the slots before the next.
  // With 70% here a map of an unlucky size, just under that, was rebuilt on every single insert.
  let mut ncap: usize = 32
  while need_live * 2 > ncap {
    ncap = ncap * 2
  }
  let mut nslots = tensor<i64>[ncap](-1)
  let mask = ncap - 1
  let ks = m.keys.data.as_flat()
  let lv = m.live.data.as_flat()
  let mut live_cnt: usize = 0
  for i in 0..m.keys.n {
    if lv[i] == 1 {
      let mut pos = (omap_hash(ks[i]) as usize) & mask
      let mut steps: usize = 0
      while steps < ncap && nslots[pos] >= 0 {
        pos = (pos + 1) & mask
        steps += 1
      }
      nslots[pos] = i as i64
      live_cnt += 1
    }
  }
  m.slots = nslots
  m.cap = ncap
  m.used = live_cnt
}

pub fn omap_set(m: &mut OrderedMapI64, k: i64, v: i64) {
  let idx = omap_find_entry(m, k)
  if idx >= 0 {
    vi_set(&mut m.vals, idx as usize, v)
    return
  }
  let mut entry: i64 = 0
  if m.free_head >= 0 {
    entry = m.free_head
    let u = entry as usize
    m.free_head = vi_get(&m.next, u)
    vi_set(&mut m.keys, u, k)
    vi_set(&mut m.vals, u, v)
    vi_set(&mut m.prev, u, -1)
    vi_set(&mut m.next, u, -1)
    vi_set(&mut m.live, u, 1)
  } else {
    entry = m.keys.n as i64
    vi_push(&mut m.keys, k)
    vi_push(&mut m.vals, v)
    vi_push(&mut m.prev, -1)
    vi_push(&mut m.next, -1)
    vi_push(&mut m.live, 1)
  }
  omap_link_tail(m, entry)
  m.n += 1
  if (m.used + 1) * 10 > m.cap * 7 {
    omap_rehash(m, m.n)
    return
  }
  let mask = m.cap - 1
  let mut slots = m.slots.as_flat_mut()
  let mut pos = (omap_hash(k) as usize) & mask
  let mut steps: usize = 0
  while steps < m.cap && slots[pos] >= 0 {
    pos = (pos + 1) & mask
    steps += 1
  }
  if slots[pos] == -1 {
    m.used += 1
  }
  slots[pos] = entry
}

pub fn omap_move_end(m: &mut OrderedMapI64, k: i64) {
  let idx = omap_find_entry(m, k)
  if idx < 0 || idx == m.tail {
    return
  }
  omap_unlink(m, idx)
  omap_link_tail(m, idx)
}

pub fn omap_pop_first(m: &mut OrderedMapI64) -> i64 {
  if m.head < 0 {
    return 0
  }
  let idx = m.head
  let u = idx as usize
  let k = vi_get(&m.keys, u)
  let v = vi_get(&m.vals, u)
  let b = omap_find_bucket(m, k)
  if b >= 0 {
    let mut slots = m.slots.as_flat_mut()
    slots[b as usize] = -2
  }
  omap_unlink(m, idx)
  vi_set(&mut m.live, u, 0)
  vi_set(&mut m.next, u, m.free_head)
  m.free_head = idx
  m.n -= 1
  v
}

pub fn ss_inter_len(a: &StrSet, b: &StrSet) -> usize {
  let mut cnt: usize = 0
  for i in 0..b.items.n {
    let item = sl_get(&b.items, i)
    if ss_has(a, item.as_flat()) {
      cnt += 1
    }
  }
  cnt
}

pub fn ss_diff_len(a: &StrSet, b: &StrSet) -> usize {
  let inter = ss_inter_len(b, a)
  if a.items.n >= inter { a.items.n - inter } else { 0 }
}

pub fn cmp_ints(a: &[i64], b: &[i64]) -> i64 {
  let n = if a.len < b.len { a.len } else { b.len }
  for i in 0..n {
    if a[i] < b[i] {
      return -1
    }
    if a[i] > b[i] {
      return 1
    }
  }
  if a.len < b.len {
    return -1
  }
  if a.len > b.len {
    return 1
  }
  0
}

pub fn arr_join_ints(d: &[i64], sep: str) -> tensor<u8>[0] {
  let mut b = sb_new()
  for i in 0..d.len {
    if i > 0 {
      sb_push_str(&mut b, sep)
    }
    sb_push_int(&mut b, d[i])
  }
  sb_bytes(&b)
}

pub struct Vec2I64 {
  pub head: tensor<i64>[0],
  pub cnt: tensor<usize>[0],
  pub val: VecI64,
  pub nxt: VecI64,
  pub rows: usize,
}

pub fn v2_new(rows: usize) -> Vec2I64 {
  Vec2I64(tensor<i64>[rows](-1), tensor<usize>[rows](0), vi_new(), vi_new(), rows)
}

pub fn v2_push(g: &mut Vec2I64, row: usize, v: i64) {
  if row >= g.rows {
    return
  }
  let idx = g.val.n as i64
  vi_push(&mut g.val, v)
  let mut hd = g.head.as_flat_mut()
  let mut ct = g.cnt.as_flat_mut()
  vi_push(&mut g.nxt, hd[row])
  hd[row] = idx
  ct[row] += 1
}

pub fn v2_row(g: &Vec2I64, row: usize) -> tensor<i64>[0] {
  if row >= g.rows {
    return tensor<i64>[0](0)
  }
  let hd = g.head.as_flat()
  let ct = g.cnt.as_flat()
  let m = ct[row]
  let mut out = tensor<i64>[m](0)
  let vals = g.val.data.as_flat()
  let nxts = g.nxt.data.as_flat()
  let mut cur = hd[row]
  let mut pos = m
  while cur >= 0 && pos > 0 {
    pos -= 1
    let u = cur as usize
    out[pos] = vals[u]
    cur = nxts[u]
  }
  out
}

pub struct StrPairs {
  pub a: StrList,
  pub b: StrList,
}

pub fn sl_pairs(xs: &StrList) -> StrPairs {
  let mut a = sl_new()
  let mut b = sl_new()
  let mut i: usize = 0
  while i + 1 < xs.n {
    let s0 = sl_get(xs, i)
    let s1 = sl_get(xs, i + 1)
    sl_push(&mut a, s0.as_flat())
    sl_push(&mut b, s1.as_flat())
    i += 2
  }
  StrPairs(a, b)
}

pub struct PairsI64 {
  pub a: VecI64,
  pub b: VecI64,
  pub n: usize,
}

pub fn pi_new() -> PairsI64 {
  PairsI64(vi_new(), vi_new(), 0)
}

pub fn pi_push(p: &mut PairsI64, x: i64, y: i64) {
  vi_push(&mut p.a, x)
  vi_push(&mut p.b, y)
  p.n = p.a.n
}

pub fn pi_sort(p: &mut PairsI64) {
  vi_sort_pairs(&mut p.a, &mut p.b)
}

pub fn pi_get(p: &PairsI64, i: usize) -> (i64, i64) {
  (vi_get(&p.a, i), vi_get(&p.b, i))
}

pub fn pi_slice(p: &PairsI64, lo: usize, hi: usize) -> PairsI64 {
  let end = if hi < p.n { hi } else { p.n }
  let mut out = pi_new()
  let mut i = lo
  while i < end {
    pi_push(&mut out, vi_get(&p.a, i), vi_get(&p.b, i))
    i += 1
  }
  out
}

pub fn pi_from(p: &PairsI64, start: usize) -> PairsI64 {
  pi_slice(p, start, p.n)
}

pub fn sm_slice(m: &StrMapI64, lo: usize, hi: usize) -> StrMapI64 {
  let end = if hi < m.keys.n { hi } else { m.keys.n }
  let mut out = sm_new()
  let mut i = lo
  while i < end {
    let k = sl_get(&m.keys, i)
    sm_set(&mut out, k.as_flat(), vi_get(&m.vals, i))
    i += 1
  }
  out
}

pub fn ss_from_list(xs: &StrList) -> StrSet {
  let mut out = ss_new()
  for i in 0..xs.n {
    let item = sl_get(xs, i)
    if item.len > 0 {
      let _ = ss_add(&mut out, item.as_flat())
    }
  }
  out
}

pub fn json_parse_err(s: &[u8]) -> ParseErr {
  json_check(s)
}

pub struct VecU8 {
  pub data: tensor<u8>[0],
  pub n: usize,
  pub cap: usize,
}

pub fn vu_new() -> VecU8 {
  let cap: usize = 16
  VecU8(tensor<u8>[cap](0u8), 0usize, cap)
}

pub fn vu_push(v: &mut VecU8, x: u8) {
  if v.n >= v.cap {
    let ncap = if v.cap < 16usize { 16usize } else { v.cap * 2usize }
    let mut nb = tensor<u8>[ncap](0u8)
    let cur = v.data.as_flat()
    for i in 0usize..v.n {
      nb[i] = cur[i]
    }
    v.data = nb
    v.cap = ncap
  }
  let mut dst = v.data.as_flat_mut()
  dst[v.n] = x
  v.n += 1usize
}

pub fn vu_pop(v: &mut VecU8) -> u8 {
  if v.n == 0usize {
    return 0u8
  }
  v.n -= 1usize
  let cur = v.data.as_flat()
  cur[v.n]
}

pub fn vu_get(v: &VecU8, i: usize) -> u8 {
  let cur = v.data.as_flat()
  cur[i]
}

pub fn vu_set(v: &mut VecU8, i: usize, x: u8) {
  let mut dst = v.data.as_flat_mut()
  dst[i] = x
}

pub fn vu_len(v: &VecU8) -> usize {
  v.n
}

pub fn vu_clear(v: &mut VecU8) {
  v.n = 0usize
}

pub fn vu_is_empty(v: &VecU8) -> bool {
  v.n == 0usize
}
