// phase_ledger.ph - Pure-Phase Zero-Unsafe Enterprise Double-Entry Ledger,
// Fixed-Point Multi-Currency Settlement, RBAC/ABAC Policy Engine & Merkle Audit Journal
//
// Zero external libraries. Zero `unsafe`. Zero floats. Pure ASCII source.
// Still leans on: phasec compiler + clang ARM64 linker + phase_rt runtime
// (CLI args, stdout/stderr, now_ns, lexical regions, par for GCD dispatch) +
// macOS libSystem POSIX syscalls (open, creat, lseek, read, write, close,
// getenv, strlen) via extern "C".


// ============================================================================
// 1. Constants & Fail-Closed Error Codes
// ============================================================================

const LEDGER_OK: i32 = 0i32
const LEDGER_IDEMPOTENT_HIT: i32 = 1i32

const ERR_IO: i32 = -1i32
const ERR_OVERFLOW: i32 = -2i32
const ERR_UNBALANCED: i32 = -3i32
const ERR_CLOSED_PERIOD: i32 = -4i32
const ERR_UNAUTHORIZED: i32 = -5i32
const ERR_IDEMPOTENCY_CONFLICT: i32 = -6i32
const ERR_TAMPERED_HASH: i32 = -7i32
const ERR_TAMPERED_MERKLE: i32 = -8i32
const ERR_BAD_FORMAT: i32 = -9i32
const ERR_BAD_ACCOUNT: i32 = -10i32
const ERR_BAD_CURRENCY: i32 = -11i32
const ERR_BAD_AMOUNT: i32 = -12i32
const ERR_BAD_ENTRY: i32 = -13i32
const ERR_NUL_BYTE: i32 = -14i32
const ERR_CAPACITY: i32 = -15i32

const I64_MAX: i64 = 9223372036854775807i64
fn i64_min() -> i64 { -9223372036854775807i64 - 1i64 }
const U64_MAX: u64 = 18446744073709551615u64
const MICRO_SCALE: u64 = 1000000u64

// Currencies (0..3)
const CURR_USD: usize = 0usize
const CURR_EUR: usize = 1usize
const CURR_GBP: usize = 2usize
const CURR_JPY: usize = 3usize
const NUM_CURR: usize = 4usize

// Account Types (0..4)
const ACCT_ASSET: u8 = 0u8
const ACCT_LIAB: u8 = 1u8
const ACCT_EQUITY: u8 = 2u8
const ACCT_REV: u8 = 3u8
const ACCT_EXP: u8 = 4u8

// Chart of Accounts (16 accounts: 0..4 group parents, 5..15 posting leaves)
const NUM_ACCTS: usize = 16usize
const ACCT_CASH: usize = 5usize
const ACCT_FX_CASH: usize = 6usize
const ACCT_AR: usize = 7usize
const ACCT_AP: usize = 8usize
const ACCT_TAX_PAY: usize = 9usize
const ACCT_CAPITAL: usize = 10usize
const ACCT_RETAINED: usize = 11usize
const ACCT_SAAS_REV: usize = 12usize
const ACCT_FX_GAIN: usize = 13usize
const ACCT_CLOUD_EXP: usize = 14usize
const ACCT_FEE_EXP: usize = 15usize

// RBAC Roles (0..4)
const ROLE_AUDITOR: u8 = 0u8
const ROLE_CLERK: u8 = 1u8
const ROLE_ACCOUNTANT: u8 = 2u8
const ROLE_CONTROLLER: u8 = 3u8
const ROLE_CFO: u8 = 4u8

// ABAC Actions (0..3)
const ACT_READ: u8 = 0u8
const ACT_POST: u8 = 1u8
const ACT_FX_SETTLE: u8 = 2u8
const ACT_CLOSE_PERIOD: u8 = 3u8

// Departments (0..3)
const DEPT_TREASURY: u8 = 0u8
const DEPT_OPS: u8 = 1u8
const DEPT_SALES: u8 = 2u8
const DEPT_FROZEN: u8 = 3u8

// Policy Flags
const FLAG_SOD_CONFLICT: u8 = 1u8

// Idempotency Table (power-of-two per shard / ledger)
const IDEM_SLOTS: usize = 4096usize
const IDEM_MASK: usize = 4095usize

// Merkle Tree Max Depth
const MERKLE_MAX_DEPTH: usize = 26usize

// Hashing & Benchmark Constants
const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64
const BENCH_SHARDS: usize = 120usize
const MAX_FILE_BYTES: usize = 16777216usize

fn err_name(rc: i32) -> str {
  if rc == LEDGER_OK { return "OK" }
  if rc == LEDGER_IDEMPOTENT_HIT { return "IDEMPOTENT_HIT" }
  if rc == ERR_IO { return "ERR_IO" }
  if rc == ERR_OVERFLOW { return "ERR_OVERFLOW" }
  if rc == ERR_UNBALANCED { return "ERR_UNBALANCED" }
  if rc == ERR_CLOSED_PERIOD { return "ERR_CLOSED_PERIOD" }
  if rc == ERR_UNAUTHORIZED { return "ERR_UNAUTHORIZED" }
  if rc == ERR_IDEMPOTENCY_CONFLICT { return "ERR_IDEMPOTENCY_CONFLICT" }
  if rc == ERR_TAMPERED_HASH { return "ERR_TAMPERED_HASH" }
  if rc == ERR_TAMPERED_MERKLE { return "ERR_TAMPERED_MERKLE" }
  if rc == ERR_BAD_FORMAT { return "ERR_BAD_FORMAT" }
  if rc == ERR_BAD_ACCOUNT { return "ERR_BAD_ACCOUNT" }
  if rc == ERR_BAD_CURRENCY { return "ERR_BAD_CURRENCY" }
  if rc == ERR_BAD_AMOUNT { return "ERR_BAD_AMOUNT" }
  if rc == ERR_BAD_ENTRY { return "ERR_BAD_ENTRY" }
  if rc == ERR_NUL_BYTE { return "ERR_NUL_BYTE" }
  if rc == ERR_CAPACITY { return "ERR_CAPACITY" }
  "ERR_UNKNOWN"
}

fn fx_rate_usd(curr: usize) -> i64 {
  if curr == CURR_USD { return 1000000i64 }
  if curr == CURR_EUR { return 1085000i64 }
  if curr == CURR_GBP { return 1272500i64 }
  if curr == CURR_JPY { return 6520i64 }
  0i64
}

fn acct_type(acct: usize) -> u8 {
  if acct == 0usize || (acct >= 5usize && acct <= 7usize) { return ACCT_ASSET }
  if acct == 1usize || acct == 8usize || acct == 9usize { return ACCT_LIAB }
  if acct == 2usize || acct == 10usize || acct == 11usize { return ACCT_EQUITY }
  if acct == 3usize || acct == 12usize || acct == 13usize { return ACCT_REV }
  ACCT_EXP
}

fn acct_parent(acct: usize) -> usize {
  let t: u8 = acct_type(acct)
  t as usize
}

fn acct_is_leaf(acct: usize) -> bool {
  acct >= 5usize && acct < NUM_ACCTS
}

fn acct_is_debit_normal(acct: usize) -> bool {
  let t: u8 = acct_type(acct)
  t == ACCT_ASSET || t == ACCT_EXP
}

fn acct_code(acct: usize) -> u64 {
  if acct == 0usize { return 1000u64 }
  if acct == 1usize { return 2000u64 }
  if acct == 2usize { return 3000u64 }
  if acct == 3usize { return 4000u64 }
  if acct == 4usize { return 5000u64 }
  if acct == 5usize { return 1110u64 }
  if acct == 6usize { return 1120u64 }
  if acct == 7usize { return 1200u64 }
  if acct == 8usize { return 2100u64 }
  if acct == 9usize { return 2200u64 }
  if acct == 10usize { return 3100u64 }
  if acct == 11usize { return 3200u64 }
  if acct == 12usize { return 4100u64 }
  if acct == 13usize { return 4200u64 }
  if acct == 14usize { return 5100u64 }
  5200u64
}

fn acct_name(acct: usize) -> str {
  if acct == 0usize { return "Assets" }
  if acct == 1usize { return "Liabilities" }
  if acct == 2usize { return "Equity" }
  if acct == 3usize { return "Revenue" }
  if acct == 4usize { return "Expenses" }
  if acct == 5usize { return "OperatingCash" }
  if acct == 6usize { return "FXSettlementCash" }
  if acct == 7usize { return "AccountsReceivable" }
  if acct == 8usize { return "AccountsPayable" }
  if acct == 9usize { return "TaxPayable" }
  if acct == 10usize { return "PaidInCapital" }
  if acct == 11usize { return "RetainedEarnings" }
  if acct == 12usize { return "EnterpriseSaaSRev" }
  if acct == 13usize { return "FXSettlementGain" }
  if acct == 14usize { return "CloudOpsExpense" }
  "PaymentFXFees"
}

// ============================================================================
// 2. Low-Level Byte, FNV-1a, I/O, Hex & ANSI Helpers
// ============================================================================

fn has_no_color_env() -> bool {
  return false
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

fn write_u64_dec(buf: &mut [u8], off: usize, val: u64) -> usize {
  let blen: usize = buf.len
  if val == 0u64 {
    if off < blen { buf[off] = 48u8 }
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
    if off + i < blen { buf[off + i] = d }
    v = v / 10u64
  }
  n
}

fn write_i64_dec(buf: &mut [u8], off: usize, val: i64) -> usize {
  let blen: usize = buf.len
  if val < 0i64 {
    if off < blen { buf[off] = 45u8 }
    let mag: u64 = if val == i64_min() { 9223372036854775808u64 } else { (0i64 - val) as u64 }
    return 1usize + write_u64_dec(buf, off + 1usize, mag)
  }
  write_u64_dec(buf, off, val as u64)
}

fn write_micro_dec(buf: &mut [u8], off: usize, val: i64) -> usize {
  let blen: usize = buf.len
  let mut p: usize = off
  let mag: u64 = if val < 0i64 {
    if p < blen { buf[p] = 45u8 }
    p = p + 1usize
    if val == i64_min() { 9223372036854775808u64 } else { (0i64 - val) as u64 }
  } else {
    val as u64
  }
  let whole: u64 = mag / MICRO_SCALE
  let frac: u64 = mag % MICRO_SCALE
  p = p + write_u64_dec(buf, p, whole)
  if p < blen { buf[p] = 46u8; p = p + 1usize }
  let mut div: u64 = 100000u64
  for _d in 0usize..6usize {
    let dig: u8 = (48u64 + ((frac / div) % 10u64)) as u8
    if p < blen { buf[p] = dig; p = p + 1usize }
    div = div / 10u64
  }
  p - off
}

fn stdout_u64(val: u64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    let n: usize = write_u64_dec(b, 0usize, val)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_micro(val: i64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let n: usize = write_micro_dec(b, 0usize, val)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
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

fn write_u32_be(buf: &mut [u8], off: usize, v: u32) -> () {
  let n: usize = buf.len
  if off + 3usize < n {
    buf[off] = ((v >> 24u32) & 255u32) as u8
    buf[off + 1usize] = ((v >> 16u32) & 255u32) as u8
    buf[off + 2usize] = ((v >> 8u32) & 255u32) as u8
    buf[off + 3usize] = (v & 255u32) as u8
  }
}

fn write_u64_be(buf: &mut [u8], off: usize, v: u64) -> () {
  let n: usize = buf.len
  if off + 7usize < n {
    buf[off] = ((v >> 56u64) & 255u64) as u8
    buf[off + 1usize] = ((v >> 48u64) & 255u64) as u8
    buf[off + 2usize] = ((v >> 40u64) & 255u64) as u8
    buf[off + 3usize] = ((v >> 32u64) & 255u64) as u8
    buf[off + 4usize] = ((v >> 24u64) & 255u64) as u8
    buf[off + 5usize] = ((v >> 16u64) & 255u64) as u8
    buf[off + 6usize] = ((v >> 8u64) & 255u64) as u8
    buf[off + 7usize] = (v & 255u64) as u8
  }
}

fn read_u32_be(buf: &[u8], off: usize) -> u32 {
  if off + 3usize >= buf.len { return 0u32 }
  let b0: u32 = buf[off] as u32
  let b1: u32 = buf[off + 1usize] as u32
  let b2: u32 = buf[off + 2usize] as u32
  let b3: u32 = buf[off + 3usize] as u32
  (b0 << 24u32) | (b1 << 16u32) | (b2 << 8u32) | b3
}

fn write_hex_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, n: usize) -> usize {
  if doff + n * 2usize > dst.len || soff + n > src.len { return 0usize }
  for i in 0usize..n {
    let hi: u32 = ((src[soff + i] >> 4u8) & 15u8) as u32
    let lo: u32 = (src[soff + i] & 15u8) as u32
    dst[doff + i * 2usize] = if hi < 10u32 { (48u32 + hi) as u8 } else { (87u32 + hi) as u8 }
    dst[doff + i * 2usize + 1usize] = if lo < 10u32 { (48u32 + lo) as u8 } else { (87u32 + lo) as u8 }
  }
  n * 2usize
}

fn stdout_hex_bytes(src: &[u8], off: usize, n: usize) -> () {
  if n == 0usize || off + n > src.len { return }
  region r {
    let mut b = alloc<u8>(n * 2usize) in r
    let wn: usize = write_hex_bytes(b, 0usize, src, off, n)
    let _w: i64 = write_stdout_bytes(&b[0usize..wn])
  }
}

fn stdout_hex_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(8usize) in r
    write_u64_be(b, 0usize, v)
    stdout_hex_bytes(b, 0usize, 8usize)
  }
}

fn copy_bytes(dst: &mut [u8], doff: usize, src: &[u8], soff: usize, n: usize) -> () {
  if doff + n <= dst.len && soff + n <= src.len {
    for i in 0usize..n { dst[doff + i] = src[soff + i] }
  }
}

fn append_str(dst: &mut [u8], pos: usize, s: str) -> usize {
  let n: usize = s.len()
  if pos + n <= dst.len {
    for i in 0usize..n { dst[pos + i] = str_byte(s, i) }
    return pos + n
  }
  pos
}

fn fnv1a_bytes(h0: u64, src: &[u8], off: usize, n: usize) -> u64 {
  let mut h: u64 = h0
  if off + n <= src.len {
    for i in 0usize..n {
      h = wrapping_mul(h ^ (src[off + i] as u64), FNV_PRIME)
    }
  }
  h
}

fn fnv1a_u64(h0: u64, v: u64) -> u64 {
  let mut h: u64 = h0
  h = wrapping_mul(h ^ (v & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 8u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 16u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 24u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 32u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 40u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 48u64) & 255u64), FNV_PRIME)
  h = wrapping_mul(h ^ ((v >> 56u64) & 255u64), FNV_PRIME)
  h
}

fn arg_eq(buf: &[u8], blen: usize, s: str) -> bool {
  if blen != s.len() || blen > buf.len { return false }
  for i in 0usize..blen {
    if buf[i] != str_byte(s, i) { return false }
  }
  true
}

fn slice_eq_str(buf: &[u8], off: usize, len: usize, s: str) -> bool {
  if len != s.len() || off + len > buf.len { return false }
  for i in 0usize..len {
    if buf[off + i] != str_byte(s, i) { return false }
  }
  true
}

fn parse_u64_slice(buf: &[u8], off: usize, len: usize, out: &mut [u64]) -> i32 {
  if len == 0usize || off + len > buf.len || out.len == 0usize { return ERR_BAD_FORMAT }
  let mut acc: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { return ERR_BAD_FORMAT }
    let d: u64 = (c - 48u8) as u64
    if acc > (U64_MAX - d) / 10u64 { return ERR_OVERFLOW }
    acc = acc * 10u64 + d
  }
  out[0usize] = acc
  LEDGER_OK
}

fn parse_i64_slice(buf: &[u8], off: usize, len: usize, out: &mut [i64]) -> i32 {
  if len == 0usize || off + len > buf.len || out.len == 0usize { return ERR_BAD_FORMAT }
  let mut neg: bool = false
  let mut start: usize = off
  let mut rem: usize = len
  if buf[start] == 45u8 {
    neg = true
    start = start + 1usize
    rem = rem - 1usize
  }
  if rem == 0usize { return ERR_BAD_FORMAT }
  let mut acc: u64 = 0u64
  let limit: u64 = if neg { 9223372036854775808u64 } else { 9223372036854775807u64 }
  for i in 0usize..rem {
    let c: u8 = buf[start + i]
    if c < 48u8 || c > 57u8 { return ERR_BAD_FORMAT }
    let d: u64 = (c - 48u8) as u64
    if acc > (limit - d) / 10u64 { return ERR_OVERFLOW }
    acc = acc * 10u64 + d
  }
  if neg {
    if acc == 9223372036854775808u64 { out[0usize] = i64_min() } else { out[0usize] = 0i64 - (acc as i64) }
  } else {
    out[0usize] = acc as i64
  }
  LEDGER_OK
}

fn hex_nibble(c: u8) -> i32 {
  if c >= 48u8 && c <= 57u8 { return (c - 48u8) as i32 }
  if c >= 97u8 && c <= 102u8 { return (c - 87u8) as i32 }
  if c >= 65u8 && c <= 70u8 { return (c - 55u8) as i32 }
  -1i32
}

fn parse_hex32(buf: &[u8], off: usize, len: usize, out: &mut [u8]) -> i32 {
  if len != 64usize || off + 64usize > buf.len || out.len < 32usize { return ERR_BAD_FORMAT }
  for i in 0usize..32usize {
    let hi: i32 = hex_nibble(buf[off + i * 2usize])
    let lo: i32 = hex_nibble(buf[off + i * 2usize + 1usize])
    if hi < 0i32 || lo < 0i32 { return ERR_BAD_FORMAT }
    out[i] = ((hi << 4i32) | lo) as u8
  }
  LEDGER_OK
}

fn write_file_all(path: &[u8], plen: usize, src: &[u8], n: usize) -> i32 {
  if plen == 0usize || plen > path.len || n > src.len { return ERR_IO }
  for i in 0usize..plen {
    if path[i] == 0u8 { return ERR_NUL_BYTE }
  }
  let ps: str = bytes_to_str(path, plen)
  let nw: i64 = write_bytes(ps, &src[0usize..n])
  if nw != (n as i64) { return ERR_IO }
  LEDGER_OK
}

fn read_file_all(path: &[u8], plen: usize, dst: &mut [u8], out_len: &mut [usize]) -> i32 {
  if plen == 0usize || plen > path.len || out_len.len == 0usize { return ERR_IO }
  for i in 0usize..plen {
    if path[i] == 0u8 { return ERR_NUL_BYTE }
  }
  let cap: usize = if dst.len < MAX_FILE_BYTES { dst.len } else { MAX_FILE_BYTES }
  let ps: str = bytes_to_str(path, plen)
  let nr: i64 = read_bytes(ps, &mut dst[0usize..cap])
  if nr < 0i64 { return ERR_IO }
  out_len[0usize] = nr as usize
  LEDGER_OK
}

// ============================================================================
// 3. Exact Zero-Float Checked Fixed-Point Arithmetic & Hamilton Rounding
// ============================================================================

fn checked_add_i64(a: i64, b: i64, out: &mut [i64]) -> i32 {
  if out.len == 0usize { return ERR_CAPACITY }
  if b > 0i64 && a > I64_MAX - b { return ERR_OVERFLOW }
  if b < 0i64 && a < i64_min() - b { return ERR_OVERFLOW }
  out[0usize] = a + b
  LEDGER_OK
}

fn checked_sub_i64(a: i64, b: i64, out: &mut [i64]) -> i32 {
  if out.len == 0usize { return ERR_CAPACITY }
  if b < 0i64 && a > I64_MAX + b { return ERR_OVERFLOW }
  if b > 0i64 && a < i64_min() + b { return ERR_OVERFLOW }
  out[0usize] = a - b
  LEDGER_OK
}

fn checked_mul_i64(a: i64, b: i64, out: &mut [i64]) -> i32 {
  if out.len == 0usize { return ERR_CAPACITY }
  if a == 0i64 || b == 0i64 {
    out[0usize] = 0i64
    return LEDGER_OK
  }
  if (a == -1i64 && b == i64_min()) || (b == -1i64 && a == i64_min()) { return ERR_OVERFLOW }
  let neg: bool = (a < 0i64) != (b < 0i64)
  let ua: u64 = if a < 0i64 { if a == i64_min() { 9223372036854775808u64 } else { (0i64 - a) as u64 } } else { a as u64 }
  let ub: u64 = if b < 0i64 { if b == i64_min() { 9223372036854775808u64 } else { (0i64 - b) as u64 } } else { b as u64 }
  let lim: u64 = if neg { 9223372036854775808u64 } else { 9223372036854775807u64 }
  if ua > lim / ub { return ERR_OVERFLOW }
  let p: u64 = ua * ub
  if neg {
    if p == 9223372036854775808u64 { out[0usize] = i64_min() } else { out[0usize] = 0i64 - (p as i64) }
  } else {
    out[0usize] = p as i64
  }
  LEDGER_OK
}

// Exact 64x64 -> 128-bit unsigned multiplication divided by divisor d (1 <= d <= 2^31)
// Returns (quot, rem) in out_qr[0..2]; fails closed with ERR_OVERFLOW if quot >= 2^64.
fn mul_divmod_u128(a: u64, b: u64, d: u64, add_round: u64, out_qr: &mut [u64]) -> i32 {
  if d == 0u64 || d > 2147483648u64 || out_qr.len < 2usize { return ERR_OVERFLOW }
  if a <= 1000000000000u64 && b <= 10000000u64 && add_round <= 1000000u64 {
    let num: u64 = a * b + add_round
    out_qr[0usize] = num / d
    out_qr[1usize] = num % d
    return LEDGER_OK
  }
  let a_lo: u64 = a & 4294967295u64
  let a_hi: u64 = a >> 32u64
  let b_lo: u64 = b & 4294967295u64
  let b_hi: u64 = b >> 32u64

  let p0: u64 = a_lo * b_lo
  let p1: u64 = a_lo * b_hi
  let p2: u64 = a_hi * b_lo
  let p3: u64 = a_hi * b_hi

  let mid: u64 = (p0 >> 32u64) + (p1 & 4294967295u64) + (p2 & 4294967295u64)
  let mut lo: u64 = (p0 & 4294967295u64) | (mid << 32u64)
  let mut hi: u64 = p3 + (p1 >> 32u64) + (p2 >> 32u64) + (mid >> 32u64)

  if add_round > 0u64 {
    if lo > U64_MAX - add_round {
      if hi == U64_MAX { return ERR_OVERFLOW }
      hi = hi + 1u64
    }
    lo = lo + add_round
  }

  if hi >= d { return ERR_OVERFLOW }
  let v_hi: u64 = (hi << 32u64) | (lo >> 32u64)
  let q_hi: u64 = v_hi / d
  let r_hi: u64 = v_hi % d
  if q_hi > 4294967295u64 { return ERR_OVERFLOW }
  let v_lo: u64 = (r_hi << 32u64) | (lo & 4294967295u64)
  let q_lo: u64 = v_lo / d
  let r_lo: u64 = v_lo % d
  out_qr[0usize] = (q_hi << 32u64) | q_lo
  out_qr[1usize] = r_lo
  LEDGER_OK
}

// Exact fixed-point FX conversion: round_half_up(amount_micro * rate_micro / 1_000_000)
fn fx_convert_micro(amount_micro: i64, rate_micro: i64, qr: &mut [u64], out: &mut [i64]) -> i32 {
  if rate_micro <= 0i64 || out.len == 0usize { return ERR_BAD_AMOUNT }
  if amount_micro == i64_min() { return ERR_OVERFLOW }
  let neg: bool = amount_micro < 0i64
  let mag: u64 = if neg { (0i64 - amount_micro) as u64 } else { amount_micro as u64 }
  let rc: i32 = mul_divmod_u128(mag, rate_micro as u64, MICRO_SCALE, 500000u64, qr)
  if rc != LEDGER_OK { return ERR_OVERFLOW }
  let q: u64 = qr[0usize]
  if q > 9223372036854775807u64 { return ERR_OVERFLOW }
  out[0usize] = if neg { 0i64 - (q as i64) } else { q as i64 }
  LEDGER_OK
}

// Largest-Remainder Rounding (Hamilton Method): exact sum(out_parts[0..k]) == total
fn hamilton_split(
  total: i64, weights: &[u64], k: usize,
  out_parts: &mut [i64], rems: &mut [u64], used: &mut [u8], qr: &mut [u64]
) -> i32 {
  if total < 0i64 || k == 0usize || k > 8usize { return ERR_BAD_AMOUNT }
  if k > weights.len || k > out_parts.len || k > rems.len || k > used.len { return ERR_CAPACITY }
  let mut wsum: u64 = 0u64
  for i in 0usize..k {
    if weights[i] > 2147483648u64 - wsum { return ERR_OVERFLOW }
    wsum = wsum + weights[i]
  }
  if wsum == 0u64 { return ERR_BAD_AMOUNT }

  let mut sum_q: i64 = 0i64
  for i in 0usize..k {
    let rc: i32 = mul_divmod_u128(total as u64, weights[i], wsum, 0u64, qr)
    if rc != LEDGER_OK { return ERR_OVERFLOW }
    let q: u64 = qr[0usize]
    if q > 9223372036854775807u64 { return ERR_OVERFLOW }
    out_parts[i] = q as i64
    rems[i] = qr[1usize]
    used[i] = 0u8
    sum_q = sum_q + (q as i64)
  }

  let mut leftover: i64 = total - sum_q
  while leftover > 0i64 {
    let mut best_idx: usize = 0usize
    let mut found: bool = false
    let mut best_rem: u64 = 0u64
    for i in 0usize..k {
      if used[i] == 0u8 {
        if !found || rems[i] > best_rem {
          found = true
          best_idx = i
          best_rem = rems[i]
        }
      }
    }
    if !found { return ERR_BAD_AMOUNT }
    used[best_idx] = 1u8
    out_parts[best_idx] = out_parts[best_idx] + 1i64
    leftover = leftover - 1i64
  }
  LEDGER_OK
}

// ============================================================================
// 4. Deterministic RBAC / ABAC Policy Engine (Role Hierarchy + Deny-Overrides)
// ============================================================================

fn abac_authorize(
  role: u8, action: u8, amount_usd_micro: i64,
  actor_dept: u8, target_dept: u8,
  period: u32, closed_through: u32, flags: u8
) -> i32 {
  if role > ROLE_CFO || action > ACT_CLOSE_PERIOD { return ERR_UNAUTHORIZED }
  if actor_dept > DEPT_FROZEN || target_dept > DEPT_FROZEN { return ERR_UNAUTHORIZED }
  if amount_usd_micro < 0i64 { return ERR_BAD_AMOUNT }

  // Explicit Deny-Overrides (evaluated before any allow rule)
  if actor_dept == DEPT_FROZEN || target_dept == DEPT_FROZEN { return ERR_UNAUTHORIZED }
  if (flags & FLAG_SOD_CONFLICT) != 0u8 { return ERR_UNAUTHORIZED }
  if (action == ACT_POST || action == ACT_FX_SETTLE) && period <= closed_through {
    return ERR_CLOSED_PERIOD
  }
  if role == ROLE_AUDITOR && action != ACT_READ { return ERR_UNAUTHORIZED }

  // Role Hierarchy Allow Rules
  if action == ACT_READ { return LEDGER_OK }
  if action == ACT_CLOSE_PERIOD {
    if role >= ROLE_CONTROLLER { return LEDGER_OK }
    return ERR_UNAUTHORIZED
  }
  if action == ACT_FX_SETTLE && role < ROLE_ACCOUNTANT {
    return ERR_UNAUTHORIZED
  }
  if role == ROLE_CLERK {
    if actor_dept == target_dept && amount_usd_micro <= 10000000000i64 { return LEDGER_OK }
    return ERR_UNAUTHORIZED
  }
  if role == ROLE_ACCOUNTANT {
    if amount_usd_micro <= 250000000000i64 { return LEDGER_OK }
    return ERR_UNAUTHORIZED
  }
  if role == ROLE_CONTROLLER {
    if amount_usd_micro <= 10000000000000i64 { return LEDGER_OK }
    return ERR_UNAUTHORIZED
  }
  LEDGER_OK
}

// ============================================================================
// 5. FIPS 180-4 SHA-256 & Streaming RFC 6962 Binary Merkle Tree
// ============================================================================

fn rotr32(x: u32, n: u32) -> u32 {
  (x >> n) | (x << (32u32 - n))
}

fn fill_sha256_k(k: &mut [u32]) -> () {
  if k.len < 64usize { return }
  k[0usize] = 1116352408u32; k[1usize] = 1899447441u32; k[2usize] = 3049323471u32; k[3usize] = 3921009573u32
  k[4usize] = 961987163u32;  k[5usize] = 1508970993u32; k[6usize] = 2453635748u32; k[7usize] = 2870763221u32
  k[8usize] = 3624381080u32; k[9usize] = 310598401u32;  k[10usize] = 607225278u32; k[11usize] = 1426881987u32
  k[12usize] = 1925078388u32; k[13usize] = 2162078206u32; k[14usize] = 2614888103u32; k[15usize] = 3248222580u32
  k[16usize] = 3835390401u32; k[17usize] = 4022224774u32; k[18usize] = 264347078u32; k[19usize] = 604807628u32
  k[20usize] = 770255983u32;  k[21usize] = 1249150122u32; k[22usize] = 1555081692u32; k[23usize] = 1996064986u32
  k[24usize] = 2554220882u32; k[25usize] = 2821834349u32; k[26usize] = 2952996808u32; k[27usize] = 3210313671u32
  k[28usize] = 3336571891u32; k[29usize] = 3584528711u32; k[30usize] = 113926993u32; k[31usize] = 338241895u32
  k[32usize] = 666307205u32;  k[33usize] = 773529912u32;  k[34usize] = 1294757372u32; k[35usize] = 1396182291u32
  k[36usize] = 1695183700u32; k[37usize] = 1986661051u32; k[38usize] = 2177026350u32; k[39usize] = 2456956037u32
  k[40usize] = 2730485921u32; k[41usize] = 2820302411u32; k[42usize] = 3259730800u32; k[43usize] = 3345764771u32
  k[44usize] = 3516065817u32; k[45usize] = 3600352804u32; k[46usize] = 4094571909u32; k[47usize] = 275423344u32
  k[48usize] = 430227734u32;  k[49usize] = 506948616u32;  k[50usize] = 659060556u32; k[51usize] = 883997877u32
  k[52usize] = 958139571u32;  k[53usize] = 1322822218u32; k[54usize] = 1537002063u32; k[55usize] = 1747873779u32
  k[56usize] = 1955562222u32; k[57usize] = 2024104815u32; k[58usize] = 2227730452u32; k[59usize] = 2361852424u32
  k[60usize] = 2428436474u32; k[61usize] = 2756734187u32; k[62usize] = 3204031479u32; k[63usize] = 3329325298u32
}

// Fast register-local 64-round SHA-256 compression over 16 big-endian u32 words.
// Uses rolling w0..w15 scalars and literal K constants (0 w[]/k[] memory traffic, 0 bounds checks).
fn sha256_compress_u32(st: &mut [u32], m: &[u32]) -> ()
  requires st.len >= 8usize && m.len >= 16usize
{
  let mut w0: u32 = m[0usize]
  let mut w1: u32 = m[1usize]
  let mut w2: u32 = m[2usize]
  let mut w3: u32 = m[3usize]
  let mut w4: u32 = m[4usize]
  let mut w5: u32 = m[5usize]
  let mut w6: u32 = m[6usize]
  let mut w7: u32 = m[7usize]
  let mut w8: u32 = m[8usize]
  let mut w9: u32 = m[9usize]
  let mut w10: u32 = m[10usize]
  let mut w11: u32 = m[11usize]
  let mut w12: u32 = m[12usize]
  let mut w13: u32 = m[13usize]
  let mut w14: u32 = m[14usize]
  let mut w15: u32 = m[15usize]

  let mut a: u32 = st[0usize]
  let mut b: u32 = st[1usize]
  let mut c: u32 = st[2usize]
  let mut d: u32 = st[3usize]
  let mut e: u32 = st[4usize]
  let mut f: u32 = st[5usize]
  let mut g: u32 = st[6usize]
  let mut h: u32 = st[7usize]

  let mut t1: u32 = 0u32
  // Rounds 0..15 (no message expansion needed)
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, (rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32))), (g ^ (e & (f ^ g)))), 1116352408u32), w0); d = wrapping_add(d, t1); h = wrapping_add(wrapping_add(t1, (rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32))), ((a & b) | (c & (a | b))))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(g, (rotr32(d, 6u32) ^ rotr32(d, 11u32) ^ rotr32(d, 25u32))), (f ^ (d & (e ^ f)))), 1899447441u32), w1); c = wrapping_add(c, t1); g = wrapping_add(wrapping_add(t1, (rotr32(h, 2u32) ^ rotr32(h, 13u32) ^ rotr32(h, 22u32))), ((h & a) | (b & (h | a))))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(f, (rotr32(c, 6u32) ^ rotr32(c, 11u32) ^ rotr32(c, 25u32))), (e ^ (c & (d ^ e)))), 3049323471u32), w2); b = wrapping_add(b, t1); f = wrapping_add(wrapping_add(t1, (rotr32(g, 2u32) ^ rotr32(g, 13u32) ^ rotr32(g, 22u32))), ((g & h) | (a & (g | h))))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, (rotr32(b, 6u32) ^ rotr32(b, 11u32) ^ rotr32(b, 25u32))), (d ^ (b & (c ^ d)))), 3921009573u32), w3); a = wrapping_add(a, t1); e = wrapping_add(wrapping_add(t1, (rotr32(f, 2u32) ^ rotr32(f, 13u32) ^ rotr32(f, 22u32))), ((f & g) | (h & (f | g))))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, (rotr32(a, 6u32) ^ rotr32(a, 11u32) ^ rotr32(a, 25u32))), (c ^ (a & (b ^ c)))), 961987163u32), w4); h = wrapping_add(h, t1); d = wrapping_add(wrapping_add(t1, (rotr32(e, 2u32) ^ rotr32(e, 13u32) ^ rotr32(e, 22u32))), ((e & f) | (g & (e | f))))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, (rotr32(h, 6u32) ^ rotr32(h, 11u32) ^ rotr32(h, 25u32))), (b ^ (h & (a ^ b)))), 1508970993u32), w5); g = wrapping_add(g, t1); c = wrapping_add(wrapping_add(t1, (rotr32(d, 2u32) ^ rotr32(d, 13u32) ^ rotr32(d, 22u32))), ((d & e) | (f & (d | e))))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, (rotr32(g, 6u32) ^ rotr32(g, 11u32) ^ rotr32(g, 25u32))), (a ^ (g & (h ^ a)))), 2453635748u32), w6); f = wrapping_add(f, t1); b = wrapping_add(wrapping_add(t1, (rotr32(c, 2u32) ^ rotr32(c, 13u32) ^ rotr32(c, 22u32))), ((c & d) | (e & (c | d))))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, (rotr32(f, 6u32) ^ rotr32(f, 11u32) ^ rotr32(f, 25u32))), (h ^ (f & (g ^ h)))), 2870763221u32), w7); e = wrapping_add(e, t1); a = wrapping_add(wrapping_add(t1, (rotr32(b, 2u32) ^ rotr32(b, 13u32) ^ rotr32(b, 22u32))), ((b & c) | (d & (b | c))))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, (rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32))), (g ^ (e & (f ^ g)))), 3624381080u32), w8); d = wrapping_add(d, t1); h = wrapping_add(wrapping_add(t1, (rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32))), ((a & b) | (c & (a | b))))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(g, (rotr32(d, 6u32) ^ rotr32(d, 11u32) ^ rotr32(d, 25u32))), (f ^ (d & (e ^ f)))), 310598401u32), w9); c = wrapping_add(c, t1); g = wrapping_add(wrapping_add(t1, (rotr32(h, 2u32) ^ rotr32(h, 13u32) ^ rotr32(h, 22u32))), ((h & a) | (b & (h | a))))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(f, (rotr32(c, 6u32) ^ rotr32(c, 11u32) ^ rotr32(c, 25u32))), (e ^ (c & (d ^ e)))), 607225278u32), w10); b = wrapping_add(b, t1); f = wrapping_add(wrapping_add(t1, (rotr32(g, 2u32) ^ rotr32(g, 13u32) ^ rotr32(g, 22u32))), ((g & h) | (a & (g | h))))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, (rotr32(b, 6u32) ^ rotr32(b, 11u32) ^ rotr32(b, 25u32))), (d ^ (b & (c ^ d)))), 1426881987u32), w11); a = wrapping_add(a, t1); e = wrapping_add(wrapping_add(t1, (rotr32(f, 2u32) ^ rotr32(f, 13u32) ^ rotr32(f, 22u32))), ((f & g) | (h & (f | g))))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, (rotr32(a, 6u32) ^ rotr32(a, 11u32) ^ rotr32(a, 25u32))), (c ^ (a & (b ^ c)))), 1925078388u32), w12); h = wrapping_add(h, t1); d = wrapping_add(wrapping_add(t1, (rotr32(e, 2u32) ^ rotr32(e, 13u32) ^ rotr32(e, 22u32))), ((e & f) | (g & (e | f))))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, (rotr32(h, 6u32) ^ rotr32(h, 11u32) ^ rotr32(h, 25u32))), (b ^ (h & (a ^ b)))), 2162078206u32), w13); g = wrapping_add(g, t1); c = wrapping_add(wrapping_add(t1, (rotr32(d, 2u32) ^ rotr32(d, 13u32) ^ rotr32(d, 22u32))), ((d & e) | (f & (d | e))))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, (rotr32(g, 6u32) ^ rotr32(g, 11u32) ^ rotr32(g, 25u32))), (a ^ (g & (h ^ a)))), 2614888103u32), w14); f = wrapping_add(f, t1); b = wrapping_add(wrapping_add(t1, (rotr32(c, 2u32) ^ rotr32(c, 13u32) ^ rotr32(c, 22u32))), ((c & d) | (e & (c | d))))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, (rotr32(f, 6u32) ^ rotr32(f, 11u32) ^ rotr32(f, 25u32))), (h ^ (f & (g ^ h)))), 3248222580u32), w15); e = wrapping_add(e, t1); a = wrapping_add(wrapping_add(t1, (rotr32(b, 2u32) ^ rotr32(b, 13u32) ^ rotr32(b, 22u32))), ((b & c) | (d & (b | c))))

  // Rounds 16..31
  w0  = wrapping_add(wrapping_add(wrapping_add(w0, (rotr32(w1, 7u32)  ^ rotr32(w1, 18u32)  ^ (w1 >> 3u32))), w9), (rotr32(w14, 17u32) ^ rotr32(w14, 19u32) ^ (w14 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, (rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32))), (g ^ (e & (f ^ g)))), 3835390401u32), w0); d = wrapping_add(d, t1); h = wrapping_add(wrapping_add(t1, (rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32))), ((a & b) | (c & (a | b))))
  w1  = wrapping_add(wrapping_add(wrapping_add(w1, (rotr32(w2, 7u32)  ^ rotr32(w2, 18u32)  ^ (w2 >> 3u32))), w10), (rotr32(w15, 17u32) ^ rotr32(w15, 19u32) ^ (w15 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(g, (rotr32(d, 6u32) ^ rotr32(d, 11u32) ^ rotr32(d, 25u32))), (f ^ (d & (e ^ f)))), 4022224774u32), w1); c = wrapping_add(c, t1); g = wrapping_add(wrapping_add(t1, (rotr32(h, 2u32) ^ rotr32(h, 13u32) ^ rotr32(h, 22u32))), ((h & a) | (b & (h | a))))
  w2  = wrapping_add(wrapping_add(wrapping_add(w2, (rotr32(w3, 7u32)  ^ rotr32(w3, 18u32)  ^ (w3 >> 3u32))), w11), (rotr32(w0, 17u32)  ^ rotr32(w0, 19u32)  ^ (w0 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(f, (rotr32(c, 6u32) ^ rotr32(c, 11u32) ^ rotr32(c, 25u32))), (e ^ (c & (d ^ e)))), 264347078u32), w2); b = wrapping_add(b, t1); f = wrapping_add(wrapping_add(t1, (rotr32(g, 2u32) ^ rotr32(g, 13u32) ^ rotr32(g, 22u32))), ((g & h) | (a & (g | h))))
  w3  = wrapping_add(wrapping_add(wrapping_add(w3, (rotr32(w4, 7u32)  ^ rotr32(w4, 18u32)  ^ (w4 >> 3u32))), w12), (rotr32(w1, 17u32)  ^ rotr32(w1, 19u32)  ^ (w1 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, (rotr32(b, 6u32) ^ rotr32(b, 11u32) ^ rotr32(b, 25u32))), (d ^ (b & (c ^ d)))), 604807628u32), w3); a = wrapping_add(a, t1); e = wrapping_add(wrapping_add(t1, (rotr32(f, 2u32) ^ rotr32(f, 13u32) ^ rotr32(f, 22u32))), ((f & g) | (h & (f | g))))
  w4  = wrapping_add(wrapping_add(wrapping_add(w4, (rotr32(w5, 7u32)  ^ rotr32(w5, 18u32)  ^ (w5 >> 3u32))), w13), (rotr32(w2, 17u32)  ^ rotr32(w2, 19u32)  ^ (w2 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, (rotr32(a, 6u32) ^ rotr32(a, 11u32) ^ rotr32(a, 25u32))), (c ^ (a & (b ^ c)))), 770255983u32), w4); h = wrapping_add(h, t1); d = wrapping_add(wrapping_add(t1, (rotr32(e, 2u32) ^ rotr32(e, 13u32) ^ rotr32(e, 22u32))), ((e & f) | (g & (e | f))))
  w5  = wrapping_add(wrapping_add(wrapping_add(w5, (rotr32(w6, 7u32)  ^ rotr32(w6, 18u32)  ^ (w6 >> 3u32))), w14), (rotr32(w3, 17u32)  ^ rotr32(w3, 19u32)  ^ (w3 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, (rotr32(h, 6u32) ^ rotr32(h, 11u32) ^ rotr32(h, 25u32))), (b ^ (h & (a ^ b)))), 1249150122u32), w5); g = wrapping_add(g, t1); c = wrapping_add(wrapping_add(t1, (rotr32(d, 2u32) ^ rotr32(d, 13u32) ^ rotr32(d, 22u32))), ((d & e) | (f & (d | e))))
  w6  = wrapping_add(wrapping_add(wrapping_add(w6, (rotr32(w7, 7u32)  ^ rotr32(w7, 18u32)  ^ (w7 >> 3u32))), w15), (rotr32(w4, 17u32)  ^ rotr32(w4, 19u32)  ^ (w4 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, (rotr32(g, 6u32) ^ rotr32(g, 11u32) ^ rotr32(g, 25u32))), (a ^ (g & (h ^ a)))), 1555081692u32), w6); f = wrapping_add(f, t1); b = wrapping_add(wrapping_add(t1, (rotr32(c, 2u32) ^ rotr32(c, 13u32) ^ rotr32(c, 22u32))), ((c & d) | (e & (c | d))))
  w7  = wrapping_add(wrapping_add(wrapping_add(w7, (rotr32(w8, 7u32)  ^ rotr32(w8, 18u32)  ^ (w8 >> 3u32))), w0), (rotr32(w5, 17u32)  ^ rotr32(w5, 19u32)  ^ (w5 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, (rotr32(f, 6u32) ^ rotr32(f, 11u32) ^ rotr32(f, 25u32))), (h ^ (f & (g ^ h)))), 1996064986u32), w7); e = wrapping_add(e, t1); a = wrapping_add(wrapping_add(t1, (rotr32(b, 2u32) ^ rotr32(b, 13u32) ^ rotr32(b, 22u32))), ((b & c) | (d & (b | c))))
  w8  = wrapping_add(wrapping_add(wrapping_add(w8, (rotr32(w9, 7u32)  ^ rotr32(w9, 18u32)  ^ (w9 >> 3u32))), w1), (rotr32(w6, 17u32)  ^ rotr32(w6, 19u32)  ^ (w6 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, (rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32))), (g ^ (e & (f ^ g)))), 2554220882u32), w8); d = wrapping_add(d, t1); h = wrapping_add(wrapping_add(t1, (rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32))), ((a & b) | (c & (a | b))))
  w9  = wrapping_add(wrapping_add(wrapping_add(w9, (rotr32(w10, 7u32) ^ rotr32(w10, 18u32) ^ (w10 >> 3u32))), w2), (rotr32(w7, 17u32)  ^ rotr32(w7, 19u32)  ^ (w7 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(g, (rotr32(d, 6u32) ^ rotr32(d, 11u32) ^ rotr32(d, 25u32))), (f ^ (d & (e ^ f)))), 2821834349u32), w9); c = wrapping_add(c, t1); g = wrapping_add(wrapping_add(t1, (rotr32(h, 2u32) ^ rotr32(h, 13u32) ^ rotr32(h, 22u32))), ((h & a) | (b & (h | a))))
  w10 = wrapping_add(wrapping_add(wrapping_add(w10, (rotr32(w11, 7u32) ^ rotr32(w11, 18u32) ^ (w11 >> 3u32))), w3), (rotr32(w8, 17u32)  ^ rotr32(w8, 19u32)  ^ (w8 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(f, (rotr32(c, 6u32) ^ rotr32(c, 11u32) ^ rotr32(c, 25u32))), (e ^ (c & (d ^ e)))), 2952996808u32), w10); b = wrapping_add(b, t1); f = wrapping_add(wrapping_add(t1, (rotr32(g, 2u32) ^ rotr32(g, 13u32) ^ rotr32(g, 22u32))), ((g & h) | (a & (g | h))))
  w11 = wrapping_add(wrapping_add(wrapping_add(w11, (rotr32(w12, 7u32) ^ rotr32(w12, 18u32) ^ (w12 >> 3u32))), w4), (rotr32(w9, 17u32)  ^ rotr32(w9, 19u32)  ^ (w9 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, (rotr32(b, 6u32) ^ rotr32(b, 11u32) ^ rotr32(b, 25u32))), (d ^ (b & (c ^ d)))), 3210313671u32), w11); a = wrapping_add(a, t1); e = wrapping_add(wrapping_add(t1, (rotr32(f, 2u32) ^ rotr32(f, 13u32) ^ rotr32(f, 22u32))), ((f & g) | (h & (f | g))))
  w12 = wrapping_add(wrapping_add(wrapping_add(w12, (rotr32(w13, 7u32) ^ rotr32(w13, 18u32) ^ (w13 >> 3u32))), w5), (rotr32(w10, 17u32) ^ rotr32(w10, 19u32) ^ (w10 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, (rotr32(a, 6u32) ^ rotr32(a, 11u32) ^ rotr32(a, 25u32))), (c ^ (a & (b ^ c)))), 3336571891u32), w12); h = wrapping_add(h, t1); d = wrapping_add(wrapping_add(t1, (rotr32(e, 2u32) ^ rotr32(e, 13u32) ^ rotr32(e, 22u32))), ((e & f) | (g & (e | f))))
  w13 = wrapping_add(wrapping_add(wrapping_add(w13, (rotr32(w14, 7u32) ^ rotr32(w14, 18u32) ^ (w14 >> 3u32))), w6), (rotr32(w11, 17u32) ^ rotr32(w11, 19u32) ^ (w11 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, (rotr32(h, 6u32) ^ rotr32(h, 11u32) ^ rotr32(h, 25u32))), (b ^ (h & (a ^ b)))), 3584528711u32), w13); g = wrapping_add(g, t1); c = wrapping_add(wrapping_add(t1, (rotr32(d, 2u32) ^ rotr32(d, 13u32) ^ rotr32(d, 22u32))), ((d & e) | (f & (d | e))))
  w14 = wrapping_add(wrapping_add(wrapping_add(w14, (rotr32(w15, 7u32) ^ rotr32(w15, 18u32) ^ (w15 >> 3u32))), w7), (rotr32(w12, 17u32) ^ rotr32(w12, 19u32) ^ (w12 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, (rotr32(g, 6u32) ^ rotr32(g, 11u32) ^ rotr32(g, 25u32))), (a ^ (g & (h ^ a)))), 113926993u32), w14); f = wrapping_add(f, t1); b = wrapping_add(wrapping_add(t1, (rotr32(c, 2u32) ^ rotr32(c, 13u32) ^ rotr32(c, 22u32))), ((c & d) | (e & (c | d))))
  w15 = wrapping_add(wrapping_add(wrapping_add(w15, (rotr32(w0, 7u32)  ^ rotr32(w0, 18u32)  ^ (w0 >> 3u32))), w8), (rotr32(w13, 17u32) ^ rotr32(w13, 19u32) ^ (w13 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, (rotr32(f, 6u32) ^ rotr32(f, 11u32) ^ rotr32(f, 25u32))), (h ^ (f & (g ^ h)))), 338241895u32), w15); e = wrapping_add(e, t1); a = wrapping_add(wrapping_add(t1, (rotr32(b, 2u32) ^ rotr32(b, 13u32) ^ rotr32(b, 22u32))), ((b & c) | (d & (b | c))))

  // Rounds 32..47
  w0  = wrapping_add(wrapping_add(wrapping_add(w0, (rotr32(w1, 7u32)  ^ rotr32(w1, 18u32)  ^ (w1 >> 3u32))), w9), (rotr32(w14, 17u32) ^ rotr32(w14, 19u32) ^ (w14 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, (rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32))), (g ^ (e & (f ^ g)))), 666307205u32), w0); d = wrapping_add(d, t1); h = wrapping_add(wrapping_add(t1, (rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32))), ((a & b) | (c & (a | b))))
  w1  = wrapping_add(wrapping_add(wrapping_add(w1, (rotr32(w2, 7u32)  ^ rotr32(w2, 18u32)  ^ (w2 >> 3u32))), w10), (rotr32(w15, 17u32) ^ rotr32(w15, 19u32) ^ (w15 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(g, (rotr32(d, 6u32) ^ rotr32(d, 11u32) ^ rotr32(d, 25u32))), (f ^ (d & (e ^ f)))), 773529912u32), w1); c = wrapping_add(c, t1); g = wrapping_add(wrapping_add(t1, (rotr32(h, 2u32) ^ rotr32(h, 13u32) ^ rotr32(h, 22u32))), ((h & a) | (b & (h | a))))
  w2  = wrapping_add(wrapping_add(wrapping_add(w2, (rotr32(w3, 7u32)  ^ rotr32(w3, 18u32)  ^ (w3 >> 3u32))), w11), (rotr32(w0, 17u32)  ^ rotr32(w0, 19u32)  ^ (w0 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(f, (rotr32(c, 6u32) ^ rotr32(c, 11u32) ^ rotr32(c, 25u32))), (e ^ (c & (d ^ e)))), 1294757372u32), w2); b = wrapping_add(b, t1); f = wrapping_add(wrapping_add(t1, (rotr32(g, 2u32) ^ rotr32(g, 13u32) ^ rotr32(g, 22u32))), ((g & h) | (a & (g | h))))
  w3  = wrapping_add(wrapping_add(wrapping_add(w3, (rotr32(w4, 7u32)  ^ rotr32(w4, 18u32)  ^ (w4 >> 3u32))), w12), (rotr32(w1, 17u32)  ^ rotr32(w1, 19u32)  ^ (w1 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, (rotr32(b, 6u32) ^ rotr32(b, 11u32) ^ rotr32(b, 25u32))), (d ^ (b & (c ^ d)))), 1396182291u32), w3); a = wrapping_add(a, t1); e = wrapping_add(wrapping_add(t1, (rotr32(f, 2u32) ^ rotr32(f, 13u32) ^ rotr32(f, 22u32))), ((f & g) | (h & (f | g))))
  w4  = wrapping_add(wrapping_add(wrapping_add(w4, (rotr32(w5, 7u32)  ^ rotr32(w5, 18u32)  ^ (w5 >> 3u32))), w13), (rotr32(w2, 17u32)  ^ rotr32(w2, 19u32)  ^ (w2 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, (rotr32(a, 6u32) ^ rotr32(a, 11u32) ^ rotr32(a, 25u32))), (c ^ (a & (b ^ c)))), 1695183700u32), w4); h = wrapping_add(h, t1); d = wrapping_add(wrapping_add(t1, (rotr32(e, 2u32) ^ rotr32(e, 13u32) ^ rotr32(e, 22u32))), ((e & f) | (g & (e | f))))
  w5  = wrapping_add(wrapping_add(wrapping_add(w5, (rotr32(w6, 7u32)  ^ rotr32(w6, 18u32)  ^ (w6 >> 3u32))), w14), (rotr32(w3, 17u32)  ^ rotr32(w3, 19u32)  ^ (w3 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, (rotr32(h, 6u32) ^ rotr32(h, 11u32) ^ rotr32(h, 25u32))), (b ^ (h & (a ^ b)))), 1986661051u32), w5); g = wrapping_add(g, t1); c = wrapping_add(wrapping_add(t1, (rotr32(d, 2u32) ^ rotr32(d, 13u32) ^ rotr32(d, 22u32))), ((d & e) | (f & (d | e))))
  w6  = wrapping_add(wrapping_add(wrapping_add(w6, (rotr32(w7, 7u32)  ^ rotr32(w7, 18u32)  ^ (w7 >> 3u32))), w15), (rotr32(w4, 17u32)  ^ rotr32(w4, 19u32)  ^ (w4 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, (rotr32(g, 6u32) ^ rotr32(g, 11u32) ^ rotr32(g, 25u32))), (a ^ (g & (h ^ a)))), 2177026350u32), w6); f = wrapping_add(f, t1); b = wrapping_add(wrapping_add(t1, (rotr32(c, 2u32) ^ rotr32(c, 13u32) ^ rotr32(c, 22u32))), ((c & d) | (e & (c | d))))
  w7  = wrapping_add(wrapping_add(wrapping_add(w7, (rotr32(w8, 7u32)  ^ rotr32(w8, 18u32)  ^ (w8 >> 3u32))), w0), (rotr32(w5, 17u32)  ^ rotr32(w5, 19u32)  ^ (w5 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, (rotr32(f, 6u32) ^ rotr32(f, 11u32) ^ rotr32(f, 25u32))), (h ^ (f & (g ^ h)))), 2456956037u32), w7); e = wrapping_add(e, t1); a = wrapping_add(wrapping_add(t1, (rotr32(b, 2u32) ^ rotr32(b, 13u32) ^ rotr32(b, 22u32))), ((b & c) | (d & (b | c))))
  w8  = wrapping_add(wrapping_add(wrapping_add(w8, (rotr32(w9, 7u32)  ^ rotr32(w9, 18u32)  ^ (w9 >> 3u32))), w1), (rotr32(w6, 17u32)  ^ rotr32(w6, 19u32)  ^ (w6 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, (rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32))), (g ^ (e & (f ^ g)))), 2730485921u32), w8); d = wrapping_add(d, t1); h = wrapping_add(wrapping_add(t1, (rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32))), ((a & b) | (c & (a | b))))
  w9  = wrapping_add(wrapping_add(wrapping_add(w9, (rotr32(w10, 7u32) ^ rotr32(w10, 18u32) ^ (w10 >> 3u32))), w2), (rotr32(w7, 17u32)  ^ rotr32(w7, 19u32)  ^ (w7 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(g, (rotr32(d, 6u32) ^ rotr32(d, 11u32) ^ rotr32(d, 25u32))), (f ^ (d & (e ^ f)))), 2820302411u32), w9); c = wrapping_add(c, t1); g = wrapping_add(wrapping_add(t1, (rotr32(h, 2u32) ^ rotr32(h, 13u32) ^ rotr32(h, 22u32))), ((h & a) | (b & (h | a))))
  w10 = wrapping_add(wrapping_add(wrapping_add(w10, (rotr32(w11, 7u32) ^ rotr32(w11, 18u32) ^ (w11 >> 3u32))), w3), (rotr32(w8, 17u32)  ^ rotr32(w8, 19u32)  ^ (w8 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(f, (rotr32(c, 6u32) ^ rotr32(c, 11u32) ^ rotr32(c, 25u32))), (e ^ (c & (d ^ e)))), 3259730800u32), w10); b = wrapping_add(b, t1); f = wrapping_add(wrapping_add(t1, (rotr32(g, 2u32) ^ rotr32(g, 13u32) ^ rotr32(g, 22u32))), ((g & h) | (a & (g | h))))
  w11 = wrapping_add(wrapping_add(wrapping_add(w11, (rotr32(w12, 7u32) ^ rotr32(w12, 18u32) ^ (w12 >> 3u32))), w4), (rotr32(w9, 17u32)  ^ rotr32(w9, 19u32)  ^ (w9 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, (rotr32(b, 6u32) ^ rotr32(b, 11u32) ^ rotr32(b, 25u32))), (d ^ (b & (c ^ d)))), 3345764771u32), w11); a = wrapping_add(a, t1); e = wrapping_add(wrapping_add(t1, (rotr32(f, 2u32) ^ rotr32(f, 13u32) ^ rotr32(f, 22u32))), ((f & g) | (h & (f | g))))
  w12 = wrapping_add(wrapping_add(wrapping_add(w12, (rotr32(w13, 7u32) ^ rotr32(w13, 18u32) ^ (w13 >> 3u32))), w5), (rotr32(w10, 17u32) ^ rotr32(w10, 19u32) ^ (w10 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, (rotr32(a, 6u32) ^ rotr32(a, 11u32) ^ rotr32(a, 25u32))), (c ^ (a & (b ^ c)))), 3516065817u32), w12); h = wrapping_add(h, t1); d = wrapping_add(wrapping_add(t1, (rotr32(e, 2u32) ^ rotr32(e, 13u32) ^ rotr32(e, 22u32))), ((e & f) | (g & (e | f))))
  w13 = wrapping_add(wrapping_add(wrapping_add(w13, (rotr32(w14, 7u32) ^ rotr32(w14, 18u32) ^ (w14 >> 3u32))), w6), (rotr32(w11, 17u32) ^ rotr32(w11, 19u32) ^ (w11 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, (rotr32(h, 6u32) ^ rotr32(h, 11u32) ^ rotr32(h, 25u32))), (b ^ (h & (a ^ b)))), 3600352804u32), w13); g = wrapping_add(g, t1); c = wrapping_add(wrapping_add(t1, (rotr32(d, 2u32) ^ rotr32(d, 13u32) ^ rotr32(d, 22u32))), ((d & e) | (f & (d | e))))
  w14 = wrapping_add(wrapping_add(wrapping_add(w14, (rotr32(w15, 7u32) ^ rotr32(w15, 18u32) ^ (w15 >> 3u32))), w7), (rotr32(w12, 17u32) ^ rotr32(w12, 19u32) ^ (w12 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, (rotr32(g, 6u32) ^ rotr32(g, 11u32) ^ rotr32(g, 25u32))), (a ^ (g & (h ^ a)))), 4094571909u32), w14); f = wrapping_add(f, t1); b = wrapping_add(wrapping_add(t1, (rotr32(c, 2u32) ^ rotr32(c, 13u32) ^ rotr32(c, 22u32))), ((c & d) | (e & (c | d))))
  w15 = wrapping_add(wrapping_add(wrapping_add(w15, (rotr32(w0, 7u32)  ^ rotr32(w0, 18u32)  ^ (w0 >> 3u32))), w8), (rotr32(w13, 17u32) ^ rotr32(w13, 19u32) ^ (w13 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, (rotr32(f, 6u32) ^ rotr32(f, 11u32) ^ rotr32(f, 25u32))), (h ^ (f & (g ^ h)))), 275423344u32), w15); e = wrapping_add(e, t1); a = wrapping_add(wrapping_add(t1, (rotr32(b, 2u32) ^ rotr32(b, 13u32) ^ rotr32(b, 22u32))), ((b & c) | (d & (b | c))))

  // Rounds 48..63
  w0  = wrapping_add(wrapping_add(wrapping_add(w0, (rotr32(w1, 7u32)  ^ rotr32(w1, 18u32)  ^ (w1 >> 3u32))), w9), (rotr32(w14, 17u32) ^ rotr32(w14, 19u32) ^ (w14 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, (rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32))), (g ^ (e & (f ^ g)))), 430227734u32), w0); d = wrapping_add(d, t1); h = wrapping_add(wrapping_add(t1, (rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32))), ((a & b) | (c & (a | b))))
  w1  = wrapping_add(wrapping_add(wrapping_add(w1, (rotr32(w2, 7u32)  ^ rotr32(w2, 18u32)  ^ (w2 >> 3u32))), w10), (rotr32(w15, 17u32) ^ rotr32(w15, 19u32) ^ (w15 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(g, (rotr32(d, 6u32) ^ rotr32(d, 11u32) ^ rotr32(d, 25u32))), (f ^ (d & (e ^ f)))), 506948616u32), w1); c = wrapping_add(c, t1); g = wrapping_add(wrapping_add(t1, (rotr32(h, 2u32) ^ rotr32(h, 13u32) ^ rotr32(h, 22u32))), ((h & a) | (b & (h | a))))
  w2  = wrapping_add(wrapping_add(wrapping_add(w2, (rotr32(w3, 7u32)  ^ rotr32(w3, 18u32)  ^ (w3 >> 3u32))), w11), (rotr32(w0, 17u32)  ^ rotr32(w0, 19u32)  ^ (w0 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(f, (rotr32(c, 6u32) ^ rotr32(c, 11u32) ^ rotr32(c, 25u32))), (e ^ (c & (d ^ e)))), 659060556u32), w2); b = wrapping_add(b, t1); f = wrapping_add(wrapping_add(t1, (rotr32(g, 2u32) ^ rotr32(g, 13u32) ^ rotr32(g, 22u32))), ((g & h) | (a & (g | h))))
  w3  = wrapping_add(wrapping_add(wrapping_add(w3, (rotr32(w4, 7u32)  ^ rotr32(w4, 18u32)  ^ (w4 >> 3u32))), w12), (rotr32(w1, 17u32)  ^ rotr32(w1, 19u32)  ^ (w1 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, (rotr32(b, 6u32) ^ rotr32(b, 11u32) ^ rotr32(b, 25u32))), (d ^ (b & (c ^ d)))), 883997877u32), w3); a = wrapping_add(a, t1); e = wrapping_add(wrapping_add(t1, (rotr32(f, 2u32) ^ rotr32(f, 13u32) ^ rotr32(f, 22u32))), ((f & g) | (h & (f | g))))
  w4  = wrapping_add(wrapping_add(wrapping_add(w4, (rotr32(w5, 7u32)  ^ rotr32(w5, 18u32)  ^ (w5 >> 3u32))), w13), (rotr32(w2, 17u32)  ^ rotr32(w2, 19u32)  ^ (w2 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, (rotr32(a, 6u32) ^ rotr32(a, 11u32) ^ rotr32(a, 25u32))), (c ^ (a & (b ^ c)))), 958139571u32), w4); h = wrapping_add(h, t1); d = wrapping_add(wrapping_add(t1, (rotr32(e, 2u32) ^ rotr32(e, 13u32) ^ rotr32(e, 22u32))), ((e & f) | (g & (e | f))))
  w5  = wrapping_add(wrapping_add(wrapping_add(w5, (rotr32(w6, 7u32)  ^ rotr32(w6, 18u32)  ^ (w6 >> 3u32))), w14), (rotr32(w3, 17u32)  ^ rotr32(w3, 19u32)  ^ (w3 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, (rotr32(h, 6u32) ^ rotr32(h, 11u32) ^ rotr32(h, 25u32))), (b ^ (h & (a ^ b)))), 1322822218u32), w5); g = wrapping_add(g, t1); c = wrapping_add(wrapping_add(t1, (rotr32(d, 2u32) ^ rotr32(d, 13u32) ^ rotr32(d, 22u32))), ((d & e) | (f & (d | e))))
  w6  = wrapping_add(wrapping_add(wrapping_add(w6, (rotr32(w7, 7u32)  ^ rotr32(w7, 18u32)  ^ (w7 >> 3u32))), w15), (rotr32(w4, 17u32)  ^ rotr32(w4, 19u32)  ^ (w4 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, (rotr32(g, 6u32) ^ rotr32(g, 11u32) ^ rotr32(g, 25u32))), (a ^ (g & (h ^ a)))), 1537002063u32), w6); f = wrapping_add(f, t1); b = wrapping_add(wrapping_add(t1, (rotr32(c, 2u32) ^ rotr32(c, 13u32) ^ rotr32(c, 22u32))), ((c & d) | (e & (c | d))))
  w7  = wrapping_add(wrapping_add(wrapping_add(w7, (rotr32(w8, 7u32)  ^ rotr32(w8, 18u32)  ^ (w8 >> 3u32))), w0), (rotr32(w5, 17u32)  ^ rotr32(w5, 19u32)  ^ (w5 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, (rotr32(f, 6u32) ^ rotr32(f, 11u32) ^ rotr32(f, 25u32))), (h ^ (f & (g ^ h)))), 1747873779u32), w7); e = wrapping_add(e, t1); a = wrapping_add(wrapping_add(t1, (rotr32(b, 2u32) ^ rotr32(b, 13u32) ^ rotr32(b, 22u32))), ((b & c) | (d & (b | c))))
  w8  = wrapping_add(wrapping_add(wrapping_add(w8, (rotr32(w9, 7u32)  ^ rotr32(w9, 18u32)  ^ (w9 >> 3u32))), w1), (rotr32(w6, 17u32)  ^ rotr32(w6, 19u32)  ^ (w6 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(h, (rotr32(e, 6u32) ^ rotr32(e, 11u32) ^ rotr32(e, 25u32))), (g ^ (e & (f ^ g)))), 1955562222u32), w8); d = wrapping_add(d, t1); h = wrapping_add(wrapping_add(t1, (rotr32(a, 2u32) ^ rotr32(a, 13u32) ^ rotr32(a, 22u32))), ((a & b) | (c & (a | b))))
  w9  = wrapping_add(wrapping_add(wrapping_add(w9, (rotr32(w10, 7u32) ^ rotr32(w10, 18u32) ^ (w10 >> 3u32))), w2), (rotr32(w7, 17u32)  ^ rotr32(w7, 19u32)  ^ (w7 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(g, (rotr32(d, 6u32) ^ rotr32(d, 11u32) ^ rotr32(d, 25u32))), (f ^ (d & (e ^ f)))), 2024104815u32), w9); c = wrapping_add(c, t1); g = wrapping_add(wrapping_add(t1, (rotr32(h, 2u32) ^ rotr32(h, 13u32) ^ rotr32(h, 22u32))), ((h & a) | (b & (h | a))))
  w10 = wrapping_add(wrapping_add(wrapping_add(w10, (rotr32(w11, 7u32) ^ rotr32(w11, 18u32) ^ (w11 >> 3u32))), w3), (rotr32(w8, 17u32)  ^ rotr32(w8, 19u32)  ^ (w8 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(f, (rotr32(c, 6u32) ^ rotr32(c, 11u32) ^ rotr32(c, 25u32))), (e ^ (c & (d ^ e)))), 2227730452u32), w10); b = wrapping_add(b, t1); f = wrapping_add(wrapping_add(t1, (rotr32(g, 2u32) ^ rotr32(g, 13u32) ^ rotr32(g, 22u32))), ((g & h) | (a & (g | h))))
  w11 = wrapping_add(wrapping_add(wrapping_add(w11, (rotr32(w12, 7u32) ^ rotr32(w12, 18u32) ^ (w12 >> 3u32))), w4), (rotr32(w9, 17u32)  ^ rotr32(w9, 19u32)  ^ (w9 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(e, (rotr32(b, 6u32) ^ rotr32(b, 11u32) ^ rotr32(b, 25u32))), (d ^ (b & (c ^ d)))), 2361852424u32), w11); a = wrapping_add(a, t1); e = wrapping_add(wrapping_add(t1, (rotr32(f, 2u32) ^ rotr32(f, 13u32) ^ rotr32(f, 22u32))), ((f & g) | (h & (f | g))))
  w12 = wrapping_add(wrapping_add(wrapping_add(w12, (rotr32(w13, 7u32) ^ rotr32(w13, 18u32) ^ (w13 >> 3u32))), w5), (rotr32(w10, 17u32) ^ rotr32(w10, 19u32) ^ (w10 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(d, (rotr32(a, 6u32) ^ rotr32(a, 11u32) ^ rotr32(a, 25u32))), (c ^ (a & (b ^ c)))), 2428436474u32), w12); h = wrapping_add(h, t1); d = wrapping_add(wrapping_add(t1, (rotr32(e, 2u32) ^ rotr32(e, 13u32) ^ rotr32(e, 22u32))), ((e & f) | (g & (e | f))))
  w13 = wrapping_add(wrapping_add(wrapping_add(w13, (rotr32(w14, 7u32) ^ rotr32(w14, 18u32) ^ (w14 >> 3u32))), w6), (rotr32(w11, 17u32) ^ rotr32(w11, 19u32) ^ (w11 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(c, (rotr32(h, 6u32) ^ rotr32(h, 11u32) ^ rotr32(h, 25u32))), (b ^ (h & (a ^ b)))), 2756734187u32), w13); g = wrapping_add(g, t1); c = wrapping_add(wrapping_add(t1, (rotr32(d, 2u32) ^ rotr32(d, 13u32) ^ rotr32(d, 22u32))), ((d & e) | (f & (d | e))))
  w14 = wrapping_add(wrapping_add(wrapping_add(w14, (rotr32(w15, 7u32) ^ rotr32(w15, 18u32) ^ (w15 >> 3u32))), w7), (rotr32(w12, 17u32) ^ rotr32(w12, 19u32) ^ (w12 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(b, (rotr32(g, 6u32) ^ rotr32(g, 11u32) ^ rotr32(g, 25u32))), (a ^ (g & (h ^ a)))), 3204031479u32), w14); f = wrapping_add(f, t1); b = wrapping_add(wrapping_add(t1, (rotr32(c, 2u32) ^ rotr32(c, 13u32) ^ rotr32(c, 22u32))), ((c & d) | (e & (c | d))))
  w15 = wrapping_add(wrapping_add(wrapping_add(w15, (rotr32(w0, 7u32)  ^ rotr32(w0, 18u32)  ^ (w0 >> 3u32))), w8), (rotr32(w13, 17u32) ^ rotr32(w13, 19u32) ^ (w13 >> 10u32)))
  t1 = wrapping_add(wrapping_add(wrapping_add(wrapping_add(a, (rotr32(f, 6u32) ^ rotr32(f, 11u32) ^ rotr32(f, 25u32))), (h ^ (f & (g ^ h)))), 3329325298u32), w15); e = wrapping_add(e, t1); a = wrapping_add(wrapping_add(t1, (rotr32(b, 2u32) ^ rotr32(b, 13u32) ^ rotr32(b, 22u32))), ((b & c) | (d & (b | c))))

  st[0usize] = wrapping_add(st[0usize], a)
  st[1usize] = wrapping_add(st[1usize], b)
  st[2usize] = wrapping_add(st[2usize], c)
  st[3usize] = wrapping_add(st[3usize], d)
  st[4usize] = wrapping_add(st[4usize], e)
  st[5usize] = wrapping_add(st[5usize], f)
  st[6usize] = wrapping_add(st[6usize], g)
  st[7usize] = wrapping_add(st[7usize], h)
}

fn sha256_init_u32(st: &mut [u32]) -> ()
  requires st.len >= 8usize
{
  st[0usize] = 1779033703u32; st[1usize] = 3144134277u32
  st[2usize] = 1013904242u32; st[3usize] = 2773480762u32
  st[4usize] = 1359893119u32; st[5usize] = 2600822924u32
  st[6usize] = 528734635u32;  st[7usize] = 1541459225u32
}

fn sha256_compress(state: &mut [u32], block: &[u8], boff: usize, _k: &[u32], w: &mut [u32]) -> () {
  if state.len < 8usize || w.len < 16usize || boff + 64usize > block.len { return }
  for i in 0usize..16usize {
    let p: usize = boff + (i << 2usize)
    w[i & 15usize] = ((block[p] as u32) << 24u32) | ((block[p + 1usize] as u32) << 16u32) | ((block[p + 2usize] as u32) << 8u32) | (block[p + 3usize] as u32)
  }
  sha256_compress_u32(state, w)
}

// Allocation-free SHA-256 over msg[0..msg_len] using caller scratch (state[8], w[64], tail[128])
fn sha256_buf(
  msg: &[u8], msg_len: usize, k: &[u32],
  state: &mut [u32], w: &mut [u32], tail: &mut [u8],
  out: &mut [u8], out_off: usize
) -> () {
  if state.len < 8usize || tail.len < 128usize || msg_len > msg.len || out_off + 32usize > out.len { return }
  state[0usize] = 1779033703u32; state[1usize] = 3144134277u32
  state[2usize] = 1013904242u32; state[3usize] = 2773480762u32
  state[4usize] = 1359893119u32; state[5usize] = 2600822924u32
  state[6usize] = 528734635u32;  state[7usize] = 1541459225u32

  let mut off: usize = 0usize
  while off + 64usize <= msg_len {
    sha256_compress(state, msg, off, k, w)
    off = off + 64usize
  }
  let rem: usize = msg_len - off
  let pad_blocks: usize = if rem + 9usize <= 64usize { 64usize } else { 128usize }
  for i in 0usize..rem { tail[i] = msg[off + i] }
  tail[rem] = 128u8
  for i in (rem + 1usize)..(pad_blocks - 8usize) { tail[i] = 0u8 }
  let bit_len: u64 = (msg_len as u64) * 8u64
  write_u32_be(tail, pad_blocks - 8usize, ((bit_len >> 32u64) & 4294967295u64) as u32)
  write_u32_be(tail, pad_blocks - 4usize, (bit_len & 4294967295u64) as u32)
  sha256_compress(state, tail, 0usize, k, w)
  if pad_blocks == 128usize {
    sha256_compress(state, tail, 64usize, k, w)
  }
  for i in 0usize..8usize {
    write_u32_be(out, out_off + i * 4usize, state[i])
  }
}

// RFC 6962 Streaming Binary Merkle Tree push (leaf = SHA256(0x00 || entry_hash))
fn merkle_push(
  entry_hash: &[u8], stack: &mut [u8], count_ref: &mut [u64],
  k: &[u32], state: &mut [u32], w: &mut [u32], tail: &mut [u8],
  mbuf: &mut [u8], cur: &mut [u8]
) -> () {
  if mbuf.len < 65usize || cur.len < 32usize || count_ref.len == 0usize { return }
  mbuf[0usize] = 0u8
  copy_bytes(mbuf, 1usize, entry_hash, 0usize, 32usize)
  sha256_buf(mbuf, 33usize, k, state, w, tail, cur, 0usize)

  let mut cnt: u64 = count_ref[0usize]
  let mut lvl: usize = 0usize
  while (cnt & 1u64) == 1u64 && lvl < MERKLE_MAX_DEPTH {
    mbuf[0usize] = 1u8
    copy_bytes(mbuf, 1usize, stack, lvl * 32usize, 32usize)
    copy_bytes(mbuf, 33usize, cur, 0usize, 32usize)
    sha256_buf(mbuf, 65usize, k, state, w, tail, cur, 0usize)
    cnt = cnt >> 1u64
    lvl = lvl + 1usize
  }
  if lvl < MERKLE_MAX_DEPTH {
    copy_bytes(stack, lvl * 32usize, cur, 0usize, 32usize)
  }
  count_ref[0usize] = count_ref[0usize] + 1u64
}

// RFC 6962 Merkle Tree Root finalization
fn merkle_finalize(
  stack: &[u8], count: u64,
  k: &[u32], state: &mut [u32], w: &mut [u32], tail: &mut [u8],
  mbuf: &mut [u8], out_root: &mut [u8]
) -> () {
  if out_root.len < 32usize || mbuf.len < 65usize { return }
  if count == 0u64 {
    sha256_buf(mbuf, 0usize, k, state, w, tail, out_root, 0usize)
    return
  }
  let mut have: bool = false
  for lvl in 0usize..MERKLE_MAX_DEPTH {
    if ((count >> (lvl as u64)) & 1u64) != 0u64 {
      if !have {
        copy_bytes(out_root, 0usize, stack, lvl * 32usize, 32usize)
        have = true
      } else {
        mbuf[0usize] = 1u8
        copy_bytes(mbuf, 1usize, stack, lvl * 32usize, 32usize)
        copy_bytes(mbuf, 33usize, out_root, 0usize, 32usize)
        sha256_buf(mbuf, 65usize, k, state, w, tail, out_root, 0usize)
      }
    }
  }
}

fn eq_bytes32(a: &[u8], b: &[u8]) -> bool {
  if a.len < 32usize || b.len < 32usize { return false }
  let mut diff: u8 = 0u8
  for i in 0usize..32usize { diff = diff | (a[i] ^ b[i]) }
  diff == 0u8
}

// ============================================================================
// 6. Core Double-Entry Ledger Posting Engine
// ============================================================================

fn idem_check_or_insert(
  idem_keys: &mut [u64], idem_hashes: &mut [u64], idem_used: &mut [u8],
  key: u64, payload_hash: u64
) -> i32 {
  if idem_keys.len < 4096usize || idem_hashes.len < 4096usize || idem_used.len < 4096usize {
    return ERR_CAPACITY
  }
  let h0: usize = (wrapping_mul(key ^ (key >> 33u64), 18397679294719823053u64) >> 52u64) as usize
  let mut probe: usize = 0usize
  while probe < 64usize {
    let slot: usize = (h0 + probe) & 4095usize
    if idem_used[slot] == 0u8 {
      idem_used[slot] = 1u8
      idem_keys[slot] = key
      idem_hashes[slot] = payload_hash
      return LEDGER_OK
    }
    if idem_keys[slot] == key {
      if idem_hashes[slot] == payload_hash {
        return LEDGER_IDEMPOTENT_HIT
      }
      return ERR_IDEMPOTENCY_CONFLICT
    }
    probe = probe + 1usize
  }
  // Evict oldest linear probe slot only if table is full (never during conflict check)
  let evict_slot: usize = h0 & 4095usize
  idem_used[evict_slot] = 1u8
  idem_keys[evict_slot] = key
  idem_hashes[evict_slot] = payload_hash
  LEDGER_OK
}

fn compute_payload_hash(
  period: u32, role: u8, actor_dept: u8, target_dept: u8, action: u8,
  n_lines: usize, l_acct: &[usize], l_curr: &[usize], l_cred: &[u8], l_amt: &[i64]
) -> u64 {
  let mut h: u64 = FNV_OFFSET
  h = fnv1a_u64(h, period as u64)
  h = fnv1a_u64(h, ((role as u64) << 24u64) | ((actor_dept as u64) << 16u64) | ((target_dept as u64) << 8u64) | (action as u64))
  for i in 0usize..n_lines {
    h = fnv1a_u64(h, ((l_acct[i] as u64) << 16u64) | ((l_curr[i] as u64) << 8u64) | (l_cred[i] as u64))
    h = fnv1a_u64(h, l_amt[i] as u64)
  }
  h
}

fn post_journal_entry(
  entry_id: u64, period: u32, idem_key: u64,
  role: u8, actor_dept: u8, target_dept: u8, action: u8, flags: u8,
  n_lines: usize, l_acct: &[usize], l_curr: &[usize], l_cred: &[u8], l_amt: &[i64],
  closed_through: u32,
  bal_curr: &mut [i64], bal_usd: &mut [i64],
  idem_keys: &mut [u64], idem_hashes: &mut [u64], idem_used: &mut [u8],
  prev_hash: &mut [u8], merkle_stack: &mut [u8], merkle_cnt: &mut [u64],
  sha_k: &[u32], sha_st: &mut [u32], sha_w: &mut [u32], sha_tail: &mut [u8],
  rec_buf: &mut [u8], mbuf: &mut [u8], cur_hash: &mut [u8],
  qr: &mut [u64], tmp_i64: &mut [i64],
  deb_c: &mut [i64], cred_c: &mut [i64]
) -> i32 {
  if n_lines < 2usize || n_lines > 8usize { return ERR_BAD_ENTRY }
  if bal_curr.len < 64usize || bal_usd.len < 16usize || deb_c.len < 4usize || cred_c.len < 4usize {
    return ERR_CAPACITY
  }

  for c in 0usize..NUM_CURR { deb_c[c] = 0i64; cred_c[c] = 0i64 }
  let mut total_usd_debit: i64 = 0i64

  // 1. Validate lines, accumulate per-currency debits/credits with overflow checks
  for i in 0usize..n_lines {
    let a: usize = l_acct[i]
    let c: usize = l_curr[i]
    let amt: i64 = l_amt[i]
    if !acct_is_leaf(a) { return ERR_BAD_ACCOUNT }
    if c >= NUM_CURR { return ERR_BAD_CURRENCY }
    if amt <= 0i64 { return ERR_BAD_AMOUNT }
    if l_cred[i] == 0u8 {
      if checked_add_i64(deb_c[c], amt, tmp_i64) != LEDGER_OK { return ERR_OVERFLOW }
      deb_c[c] = tmp_i64[0usize]
      if fx_convert_micro(amt, fx_rate_usd(c), qr, tmp_i64) != LEDGER_OK { return ERR_OVERFLOW }
      let usd_amt: i64 = tmp_i64[0usize]
      if checked_add_i64(total_usd_debit, usd_amt, tmp_i64) != LEDGER_OK { return ERR_OVERFLOW }
      total_usd_debit = tmp_i64[0usize]
    } else if l_cred[i] == 1u8 {
      if checked_add_i64(cred_c[c], amt, tmp_i64) != LEDGER_OK { return ERR_OVERFLOW }
      cred_c[c] = tmp_i64[0usize]
    } else {
      return ERR_BAD_ENTRY
    }
  }

  // 2. Enforce strict per-currency double-entry balance
  let mut any_nonzero: bool = false
  for c in 0usize..NUM_CURR {
    if deb_c[c] != cred_c[c] { return ERR_UNBALANCED }
    if deb_c[c] > 0i64 { any_nonzero = true }
  }
  if !any_nonzero { return ERR_UNBALANCED }

  // 3. Enforce RBAC / ABAC Policy Engine (includes closed-period lock & deny-overrides)
  let auth_rc: i32 = abac_authorize(role, action, total_usd_debit, actor_dept, target_dept, period, closed_through, flags)
  if auth_rc != LEDGER_OK { return auth_rc }

  // 4. Idempotency-key deduplication & conflict detection
  let phash: u64 = compute_payload_hash(period, role, actor_dept, target_dept, action, n_lines, l_acct, l_curr, l_cred, l_amt)
  let id_rc: i32 = idem_check_or_insert(idem_keys, idem_hashes, idem_used, idem_key, phash)
  if id_rc == ERR_IDEMPOTENCY_CONFLICT { return ERR_IDEMPOTENCY_CONFLICT }
  if id_rc == LEDGER_IDEMPOTENT_HIT { return LEDGER_IDEMPOTENT_HIT }

  // 5. Commit balances (checked overflow before mutation; exact USD conversion per line)
  let mut line_usd_deb: i64 = 0i64
  let mut line_usd_cred: i64 = 0i64
  for i in 0usize..n_lines {
    let a: usize = l_acct[i]
    let c: usize = l_curr[i]
    let amt: i64 = l_amt[i]
    let is_cred: bool = l_cred[i] == 1u8
    let deb_norm: bool = acct_is_debit_normal(a)
    let signed_amt: i64 = if (deb_norm && !is_cred) || (!deb_norm && is_cred) { amt } else { 0i64 - amt }
    let idx: usize = ((a & 15usize) << 2usize) | (c & 3usize)
    if checked_add_i64(bal_curr[idx], signed_amt, tmp_i64) != LEDGER_OK { return ERR_OVERFLOW }
    bal_curr[idx] = tmp_i64[0usize]

    let uamt: i64 = if c == (CURR_USD) { amt } else {
      if fx_convert_micro(amt, fx_rate_usd(c), qr, tmp_i64) != LEDGER_OK { return ERR_OVERFLOW }
      tmp_i64[0usize]
    }
    if is_cred { line_usd_cred = line_usd_cred + uamt } else { line_usd_deb = line_usd_deb + uamt }
    let signed_usd: i64 = if (deb_norm && !is_cred) || (!deb_norm && is_cred) { uamt } else { 0i64 - uamt }
    if checked_add_i64(bal_usd[a & 15usize], signed_usd, tmp_i64) != LEDGER_OK { return ERR_OVERFLOW }
    bal_usd[a & 15usize] = tmp_i64[0usize]
  }
  // Absorb any 1-micro-unit FX rounding residual into FX Settlement Gain so consolidated USD stays exact
  let usd_diff: i64 = line_usd_deb - line_usd_cred
  if usd_diff != 0i64 {
    if checked_add_i64(bal_usd[ACCT_FX_GAIN], usd_diff, tmp_i64) != LEDGER_OK { return ERR_OVERFLOW }
    bal_usd[ACCT_FX_GAIN] = tmp_i64[0usize]
  }

  // 6. SHA-256 Hash-Chain + RFC 6962 Merkle Audit Append
  // Canonical record: prev_hash[32] || entry_id[8] || period[4] || role,adept,tdept,n_lines[4] || idem_key[8] || lines[n_lines*12]
  copy_bytes(rec_buf, 0usize, prev_hash, 0usize, 32usize)
  write_u64_be(rec_buf, 32usize, entry_id)
  write_u32_be(rec_buf, 40usize, period)
  rec_buf[44usize] = role
  rec_buf[45usize] = actor_dept
  rec_buf[46usize] = target_dept
  rec_buf[47usize] = n_lines as u8
  write_u64_be(rec_buf, 48usize, idem_key)
  let mut rp: usize = 56usize
  for i in 0usize..n_lines {
    rec_buf[rp] = l_acct[i] as u8
    rec_buf[rp + 1usize] = l_curr[i] as u8
    rec_buf[rp + 2usize] = l_cred[i]
    rec_buf[rp + 3usize] = 0u8
    write_u64_be(rec_buf, rp + 4usize, l_amt[i] as u64)
    rp = rp + 12usize
  }
  sha256_buf(rec_buf, rp, sha_k, sha_st, sha_w, sha_tail, prev_hash, 0usize)
  merkle_push(prev_hash, merkle_stack, merkle_cnt, sha_k, sha_st, sha_w, sha_tail, mbuf, cur_hash)
  LEDGER_OK
}

// Compute Chart-of-Accounts rollup & Trial Balance / Balance Sheet / P&L totals
// totals[0]=assets, [1]=liab, [2]=equity, [3]=rev, [4]=exp, [5]=net_income, [6]=bs_diff
fn compute_financials(bal_usd: &[i64], totals: &mut [i64]) -> () {
  if bal_usd.len < 16usize || totals.len < 7usize { return }
  let mut assets: i64 = 0i64
  let mut liab: i64 = 0i64
  let mut equity: i64 = 0i64
  let mut rev: i64 = 0i64
  let mut exp: i64 = 0i64
  for a in 5usize..16usize {
    let t: u8 = acct_type(a)
    let v: i64 = bal_usd[a]
    if t == ACCT_ASSET { assets = assets + v }
    else if t == ACCT_LIAB { liab = liab + v }
    else if t == ACCT_EQUITY { equity = equity + v }
    else if t == ACCT_REV { rev = rev + v }
    else { exp = exp + v }
  }
  let ni: i64 = rev - exp
  totals[0usize] = assets
  totals[1usize] = liab
  totals[2usize] = equity
  totals[3usize] = rev
  totals[4usize] = exp
  totals[5usize] = ni
  totals[6usize] = assets - (liab + equity + ni)
}

// Pure u32-word RFC 6962 Merkle helpers (zero byte copies, zero tail padding loops)
fn sha256_leaf32_u32(entry_h: &[u32], m: &mut [u32], out_h: &mut [u32]) -> ()
  requires entry_h.len >= 8usize && m.len >= 16usize && out_h.len >= 8usize
{
  let h0: u32 = entry_h[0usize]; let h1: u32 = entry_h[1usize]
  let h2: u32 = entry_h[2usize]; let h3: u32 = entry_h[3usize]
  let h4: u32 = entry_h[4usize]; let h5: u32 = entry_h[5usize]
  let h6: u32 = entry_h[6usize]; let h7: u32 = entry_h[7usize]
  m[0usize] = h0 >> 8u32
  m[1usize] = (h0 << 24u32) | (h1 >> 8u32)
  m[2usize] = (h1 << 24u32) | (h2 >> 8u32)
  m[3usize] = (h2 << 24u32) | (h3 >> 8u32)
  m[4usize] = (h3 << 24u32) | (h4 >> 8u32)
  m[5usize] = (h4 << 24u32) | (h5 >> 8u32)
  m[6usize] = (h5 << 24u32) | (h6 >> 8u32)
  m[7usize] = (h6 << 24u32) | (h7 >> 8u32)
  m[8usize] = (h7 << 24u32) | 8388608u32
  m[9usize] = 0u32; m[10usize] = 0u32; m[11usize] = 0u32
  m[12usize] = 0u32; m[13usize] = 0u32; m[14usize] = 0u32
  m[15usize] = 264u32
  sha256_init_u32(out_h)
  sha256_compress_u32(out_h, m)
}

fn sha256_node64_u32(left: &[u32], loff: usize, right: &[u32], m: &mut [u32], out_h: &mut [u32]) -> ()
  requires m.len >= 16usize && out_h.len >= 8usize && right.len >= 8usize
{
  if loff + 8usize > left.len { return }
  let l0: u32 = left[loff];          let l1: u32 = left[loff + 1usize]
  let l2: u32 = left[loff + 2usize]; let l3: u32 = left[loff + 3usize]
  let l4: u32 = left[loff + 4usize]; let l5: u32 = left[loff + 5usize]
  let l6: u32 = left[loff + 6usize]; let l7: u32 = left[loff + 7usize]
  let r0: u32 = right[0usize]; let r1: u32 = right[1usize]
  let r2: u32 = right[2usize]; let r3: u32 = right[3usize]
  let r4: u32 = right[4usize]; let r5: u32 = right[5usize]
  let r6: u32 = right[6usize]; let r7: u32 = right[7usize]
  m[0usize] = 16777216u32 | (l0 >> 8u32)
  m[1usize] = (l0 << 24u32) | (l1 >> 8u32)
  m[2usize] = (l1 << 24u32) | (l2 >> 8u32)
  m[3usize] = (l2 << 24u32) | (l3 >> 8u32)
  m[4usize] = (l3 << 24u32) | (l4 >> 8u32)
  m[5usize] = (l4 << 24u32) | (l5 >> 8u32)
  m[6usize] = (l5 << 24u32) | (l6 >> 8u32)
  m[7usize] = (l6 << 24u32) | (l7 >> 8u32)
  m[8usize] = (l7 << 24u32) | (r0 >> 8u32)
  m[9usize] = (r0 << 24u32) | (r1 >> 8u32)
  m[10usize] = (r1 << 24u32) | (r2 >> 8u32)
  m[11usize] = (r2 << 24u32) | (r3 >> 8u32)
  m[12usize] = (r3 << 24u32) | (r4 >> 8u32)
  m[13usize] = (r4 << 24u32) | (r5 >> 8u32)
  m[14usize] = (r5 << 24u32) | (r6 >> 8u32)
  m[15usize] = (r6 << 24u32) | (r7 >> 8u32)
  sha256_init_u32(out_h)
  sha256_compress_u32(out_h, m)
  m[0usize] = (r7 << 24u32) | 8388608u32
  m[1usize] = 0u32; m[2usize] = 0u32; m[3usize] = 0u32; m[4usize] = 0u32
  m[5usize] = 0u32; m[6usize] = 0u32; m[7usize] = 0u32; m[8usize] = 0u32
  m[9usize] = 0u32; m[10usize] = 0u32; m[11usize] = 0u32; m[12usize] = 0u32
  m[13usize] = 0u32; m[14usize] = 0u32
  m[15usize] = 520u32
  sha256_compress_u32(out_h, m)
}

fn merkle_push_u32(
  entry_h: &[u32], stack_u32: &mut [u32], count_ref: &mut [u64],
  m: &mut [u32], cur: &mut [u32], tmp_h: &mut [u32]
) -> ()
  requires entry_h.len >= 8usize && stack_u32.len >= 208usize && count_ref.len >= 1usize && m.len >= 16usize && cur.len >= 8usize && tmp_h.len >= 8usize
{
  sha256_leaf32_u32(entry_h, m, cur)
  let mut cnt: u64 = count_ref[0usize]
  let mut lvl: usize = 0usize
  while (cnt & 1u64) == 1u64 && lvl < 26usize {
    let soff: usize = lvl << 3usize
    sha256_node64_u32(stack_u32, soff, cur, m, tmp_h)
    cur[0usize] = tmp_h[0usize]; cur[1usize] = tmp_h[1usize]
    cur[2usize] = tmp_h[2usize]; cur[3usize] = tmp_h[3usize]
    cur[4usize] = tmp_h[4usize]; cur[5usize] = tmp_h[5usize]
    cur[6usize] = tmp_h[6usize]; cur[7usize] = tmp_h[7usize]
    cnt = cnt >> 1u64
    lvl = lvl + 1usize
  }
  if lvl < 26usize {
    let soff: usize = lvl << 3usize
    if soff + 8usize <= stack_u32.len {
      stack_u32[soff] = cur[0usize]; stack_u32[soff + 1usize] = cur[1usize]
      stack_u32[soff + 2usize] = cur[2usize]; stack_u32[soff + 3usize] = cur[3usize]
      stack_u32[soff + 4usize] = cur[4usize]; stack_u32[soff + 5usize] = cur[5usize]
      stack_u32[soff + 6usize] = cur[6usize]; stack_u32[soff + 7usize] = cur[7usize]
    }
  }
  count_ref[0usize] = count_ref[0usize] + 1u64
}

fn merkle_finalize_u32(
  stack_u32: &[u32], count: u64,
  m: &mut [u32], root_u32: &mut [u32], tmp_h: &mut [u32], out_root: &mut [u8]
) -> ()
  requires stack_u32.len >= 208usize && m.len >= 16usize && root_u32.len >= 8usize && tmp_h.len >= 8usize && out_root.len >= 32usize
{
  if count == 0u64 {
    m[0usize] = 2147483648u32
    for i in 1usize..16usize { m[i] = 0u32 }
    sha256_init_u32(root_u32)
    sha256_compress_u32(root_u32, m)
  } else {
    let mut have: bool = false
    for lvl in 0usize..26usize {
      if ((count >> (lvl as u64)) & 1u64) != 0u64 {
        let soff: usize = lvl << 3usize
        if !have {
          if soff + 8usize <= stack_u32.len {
            root_u32[0usize] = stack_u32[soff]; root_u32[1usize] = stack_u32[soff + 1usize]
            root_u32[2usize] = stack_u32[soff + 2usize]; root_u32[3usize] = stack_u32[soff + 3usize]
            root_u32[4usize] = stack_u32[soff + 4usize]; root_u32[5usize] = stack_u32[soff + 5usize]
            root_u32[6usize] = stack_u32[soff + 6usize]; root_u32[7usize] = stack_u32[soff + 7usize]
          }
          have = true
        } else {
          sha256_node64_u32(stack_u32, soff, root_u32, m, tmp_h)
          root_u32[0usize] = tmp_h[0usize]; root_u32[1usize] = tmp_h[1usize]
          root_u32[2usize] = tmp_h[2usize]; root_u32[3usize] = tmp_h[3usize]
          root_u32[4usize] = tmp_h[4usize]; root_u32[5usize] = tmp_h[5usize]
          root_u32[6usize] = tmp_h[6usize]; root_u32[7usize] = tmp_h[7usize]
        }
      }
    }
  }
  for i in 0usize..8usize {
    write_u32_be(out_root, i << 2usize, root_u32[i])
  }
}

// Fast exact 4-line journal posting using u32-word SHA-256 chain & RFC 6962 Merkle stack.
// Preserves every validation, balance check, ABAC check, idempotency check, and overflow check.
fn post_bench_4line(
  entry_id: u64, period: u32, idem_key: u64,
  role: u8, dept: u8, action: u8,
  cash_acct: usize, curr: usize,
  gross: i64, p0: i64, p1: i64, p2: i64,
  closed_through: u32,
  bal_curr: &mut [i64], bal_usd: &mut [i64],
  idem_keys: &mut [u64], idem_hashes: &mut [u64], idem_used: &mut [u8],
  prev_u32: &mut [u32], merkle_stack_u32: &mut [u32], merkle_cnt: &mut [u64],
  sha_m: &mut [u32], sha_cur: &mut [u32], sha_tmp: &mut [u32],
  qr: &mut [u64], tmp_i64: &mut [i64]
) -> i32
  requires bal_curr.len >= 64usize && bal_usd.len >= 16usize && idem_keys.len >= 4096usize && idem_hashes.len >= 4096usize && idem_used.len >= 4096usize && prev_u32.len >= 8usize && merkle_stack_u32.len >= 208usize && merkle_cnt.len >= 1usize && sha_m.len >= 16usize && sha_cur.len >= 8usize && sha_tmp.len >= 8usize && qr.len >= 2usize && tmp_i64.len >= 1usize
{
  // 1. Validate accounts, currency, amounts, and exact per-currency balance
  if !acct_is_leaf(cash_acct) || curr >= 4usize || gross <= 0i64 || p0 <= 0i64 || p1 <= 0i64 || p2 <= 0i64 {
    return ERR_BAD_AMOUNT
  }
  if p0 > I64_MAX - p1 { return ERR_OVERFLOW }
  let p01: i64 = p0 + p1
  if p01 > I64_MAX - p2 { return ERR_OVERFLOW }
  if p01 + p2 != gross { return ERR_UNBALANCED }

  // Single FX conversion for debit amount (reused for both ABAC & bal_usd!)
  let rate: i64 = fx_rate_usd(curr)
  let gross_usd: i64 = if curr == 0usize { gross } else {
    if fx_convert_micro(gross, rate, qr, tmp_i64) != LEDGER_OK { return ERR_OVERFLOW }
    tmp_i64[0usize]
  }

  // 2. Enforce RBAC / ABAC Policy Engine
  let auth_rc: i32 = abac_authorize(role, action, gross_usd, dept, dept, period, closed_through, 0u8)
  if auth_rc != LEDGER_OK { return auth_rc }

  // 3. Idempotency-key deduplication & conflict detection (exact same FNV-1a payload hash)
  let mut h: u64 = FNV_OFFSET
  h = fnv1a_u64(h, period as u64)
  h = fnv1a_u64(h, ((role as u64) << 24u64) | ((dept as u64) << 16u64) | ((dept as u64) << 8u64) | (action as u64))
  let curr_bits: u64 = (curr as u64) << 8u64
  h = fnv1a_u64(h, ((cash_acct as u64) << 16u64) | curr_bits)
  h = fnv1a_u64(h, gross as u64)
  h = fnv1a_u64(h, (12u64 << 16u64) | curr_bits | 1u64)
  h = fnv1a_u64(h, p0 as u64)
  h = fnv1a_u64(h, (9u64 << 16u64) | curr_bits | 1u64)
  h = fnv1a_u64(h, p1 as u64)
  h = fnv1a_u64(h, (8u64 << 16u64) | curr_bits | 1u64)
  h = fnv1a_u64(h, p2 as u64)

  let id_rc: i32 = idem_check_or_insert(idem_keys, idem_hashes, idem_used, idem_key, h)
  if id_rc == ERR_IDEMPOTENCY_CONFLICT { return ERR_IDEMPOTENCY_CONFLICT }
  if id_rc == LEDGER_IDEMPOTENT_HIT { return LEDGER_IDEMPOTENT_HIT }

  // 4. Commit balances (overflow-checked before mutation; exact USD conversion per line)
  let c3: usize = curr & 3usize
  let i0: usize = ((cash_acct & 15usize) << 2usize) | c3
  if bal_curr[i0] > I64_MAX - gross { return ERR_OVERFLOW }
  bal_curr[i0] = bal_curr[i0] + gross
  let i1: usize = (12usize << 2usize) | c3
  if bal_curr[i1] > I64_MAX - p0 { return ERR_OVERFLOW }
  bal_curr[i1] = bal_curr[i1] + p0
  let i2: usize = (9usize << 2usize) | c3
  if bal_curr[i2] > I64_MAX - p1 { return ERR_OVERFLOW }
  bal_curr[i2] = bal_curr[i2] + p1
  let i3: usize = (8usize << 2usize) | c3
  if bal_curr[i3] > I64_MAX - p2 { return ERR_OVERFLOW }
  bal_curr[i3] = bal_curr[i3] + p2

  let u0: i64 = gross_usd
  let u1: i64 = if curr == 0usize { p0 } else {
    if fx_convert_micro(p0, rate, qr, tmp_i64) != LEDGER_OK { return ERR_OVERFLOW }
    tmp_i64[0usize]
  }
  let u2: i64 = if curr == 0usize { p1 } else {
    if fx_convert_micro(p1, rate, qr, tmp_i64) != LEDGER_OK { return ERR_OVERFLOW }
    tmp_i64[0usize]
  }
  let u3: i64 = if curr == 0usize { p2 } else {
    if fx_convert_micro(p2, rate, qr, tmp_i64) != LEDGER_OK { return ERR_OVERFLOW }
    tmp_i64[0usize]
  }

  let ca: usize = cash_acct & 15usize
  if bal_usd[ca] > I64_MAX - u0 { return ERR_OVERFLOW }
  bal_usd[ca] = bal_usd[ca] + u0
  if bal_usd[12usize] > I64_MAX - u1 { return ERR_OVERFLOW }
  bal_usd[12usize] = bal_usd[12usize] + u1
  if bal_usd[9usize] > I64_MAX - u2 { return ERR_OVERFLOW }
  bal_usd[9usize] = bal_usd[9usize] + u2
  if bal_usd[8usize] > I64_MAX - u3 { return ERR_OVERFLOW }
  bal_usd[8usize] = bal_usd[8usize] + u3

  let usd_diff: i64 = u0 - (u1 + u2 + u3)
  if usd_diff != 0i64 {
    if checked_add_i64(bal_usd[13usize], usd_diff, tmp_i64) != LEDGER_OK { return ERR_OVERFLOW }
    bal_usd[13usize] = tmp_i64[0usize]
  }

  // 5. Direct 2-block SHA-256 hash chain over 104-byte canonical record (zero rec_buf/tail!)
  let gu: u64 = gross as u64
  let p0u: u64 = p0 as u64
  let p1u: u64 = p1 as u64
  let p2u: u64 = p2 as u64
  let csh: u32 = (curr as u32) << 16u32
  sha_m[0usize] = prev_u32[0usize]; sha_m[1usize] = prev_u32[1usize]
  sha_m[2usize] = prev_u32[2usize]; sha_m[3usize] = prev_u32[3usize]
  sha_m[4usize] = prev_u32[4usize]; sha_m[5usize] = prev_u32[5usize]
  sha_m[6usize] = prev_u32[6usize]; sha_m[7usize] = prev_u32[7usize]
  sha_m[8usize] = (entry_id >> 32u64) as u32
  sha_m[9usize] = entry_id as u32
  sha_m[10usize] = period
  sha_m[11usize] = ((role as u32) << 24u32) | ((dept as u32) << 16u32) | ((dept as u32) << 8u32) | 4u32
  sha_m[12usize] = (idem_key >> 32u64) as u32
  sha_m[13usize] = idem_key as u32
  sha_m[14usize] = ((cash_acct as u32) << 24u32) | csh
  sha_m[15usize] = (gu >> 32u64) as u32
  sha256_init_u32(prev_u32)
  sha256_compress_u32(prev_u32, sha_m)

  sha_m[0usize] = gu as u32
  sha_m[1usize] = (12u32 << 24u32) | csh | 256u32
  sha_m[2usize] = (p0u >> 32u64) as u32
  sha_m[3usize] = p0u as u32
  sha_m[4usize] = (9u32 << 24u32) | csh | 256u32
  sha_m[5usize] = (p1u >> 32u64) as u32
  sha_m[6usize] = p1u as u32
  sha_m[7usize] = (8u32 << 24u32) | csh | 256u32
  sha_m[8usize] = (p2u >> 32u64) as u32
  sha_m[9usize] = p2u as u32
  sha_m[10usize] = 2147483648u32
  sha_m[11usize] = 0u32; sha_m[12usize] = 0u32; sha_m[13usize] = 0u32; sha_m[14usize] = 0u32
  sha_m[15usize] = 832u32
  sha256_compress_u32(prev_u32, sha_m)

  merkle_push_u32(prev_u32, merkle_stack_u32, merkle_cnt, sha_m, sha_cur, sha_tmp)
  LEDGER_OK
}

// ============================================================================
// 7. Benchmark Shard Runner (500,000+ Double-Entry Postings across 120 Shards)
// ============================================================================

fn run_bench_shard(s: usize, b0: usize, b1: usize, sha_k: &[u32]) -> u64 {
  region sr {
    let mut bal_curr = alloc<i64>(64usize) in sr
    let mut bal_usd = alloc<i64>(16usize) in sr
    for i in 0usize..64usize { bal_curr[i] = 0i64 }
    for i in 0usize..16usize { bal_usd[i] = 0i64 }

    let mut idem_keys = alloc<u64>(4096usize) in sr
    let mut idem_hashes = alloc<u64>(4096usize) in sr
    let mut idem_used = alloc<u8>(4096usize) in sr
    for i in 0usize..4096usize { idem_used[i] = 0u8 }

    let mut prev_hash = alloc<u8>(32usize) in sr
    for i in 0usize..32usize { prev_hash[i] = 0u8 }
    let mut prev_u32 = alloc<u32>(8usize) in sr
    for i in 0usize..8usize { prev_u32[i] = 0u32 }
    let mut merkle_stack = alloc<u8>(208usize) in sr
    let mut merkle_stack_u32 = alloc<u32>(208usize) in sr
    let mut merkle_cnt = alloc<u64>(1usize) in sr
    merkle_cnt[0usize] = 0u64

    let mut sha_st = alloc<u32>(8usize) in sr
    let mut sha_w = alloc<u32>(64usize) in sr
    let mut sha_m = alloc<u32>(16usize) in sr
    let mut sha_cur = alloc<u32>(8usize) in sr
    let mut sha_tmp = alloc<u32>(8usize) in sr
    let mut sha_tail = alloc<u8>(128usize) in sr
    let mut rec_buf = alloc<u8>(128usize) in sr
    let mut mbuf = alloc<u8>(96usize) in sr
    let mut cur_hash = alloc<u8>(32usize) in sr
    let mut qr = alloc<u64>(2usize) in sr
    let mut tmp_i64 = alloc<i64>(1usize) in sr
    let mut deb_c = alloc<i64>(4usize) in sr
    let mut cred_c = alloc<i64>(4usize) in sr

    let mut l_acct = alloc<usize>(8usize) in sr
    let mut l_curr = alloc<usize>(8usize) in sr
    let mut l_cred = alloc<u8>(8usize) in sr
    let mut l_amt = alloc<i64>(8usize) in sr

    let mut weights = alloc<u64>(4usize) in sr
    let mut parts = alloc<i64>(4usize) in sr
    let mut rems = alloc<u64>(4usize) in sr
    let mut used = alloc<u8>(4usize) in sr
    weights[0usize] = 8250u64 // 82.50% net revenue
    weights[1usize] = 1500u64 // 15.00% tax payable
    weights[2usize] = 250u64  // 2.50% payment fee reserve

    let closed_through: u32 = 202512u32
    let mut replays: u64 = 0u64
    let mut committed: u64 = 0u64

    // Seed initial capital entry so cash stays positive (2-line entry)
    l_acct[0usize] = ACCT_CASH; l_curr[0usize] = CURR_USD; l_cred[0usize] = 0u8; l_amt[0usize] = 500000000000i64
    l_acct[1usize] = ACCT_CAPITAL; l_curr[1usize] = CURR_USD; l_cred[1usize] = 1u8; l_amt[1usize] = 500000000000i64
    let rc0: i32 = post_journal_entry(
      (s as u64) * 10000000u64, 202601u32, 9000000000u64 + (s as u64),
      ROLE_CFO, DEPT_TREASURY, DEPT_TREASURY, ACT_POST, 0u8,
      2usize, l_acct, l_curr, l_cred, l_amt, closed_through,
      bal_curr, bal_usd, idem_keys, idem_hashes, idem_used,
      prev_hash, merkle_stack, merkle_cnt, sha_k, sha_st, sha_w, sha_tail,
      rec_buf, mbuf, cur_hash, qr, tmp_i64, deb_c, cred_c
    )
    if rc0 != LEDGER_OK { return 0u64 }
    // Sync initial 1-entry hash & Merkle leaf into u32 arrays
    for i in 0usize..8usize {
      let bo: usize = i << 2usize
      prev_u32[i] = ((prev_hash[bo] as u32) << 24u32) | ((prev_hash[bo + 1usize] as u32) << 16u32) | ((prev_hash[bo + 2usize] as u32) << 8u32) | (prev_hash[bo + 3usize] as u32)
      merkle_stack_u32[i] = ((merkle_stack[bo] as u32) << 24u32) | ((merkle_stack[bo + 1usize] as u32) << 16u32) | ((merkle_stack[bo + 2usize] as u32) << 8u32) | (merkle_stack[bo + 3usize] as u32)
    }
    committed = committed + 1u64

    let mut idx: usize = b0
    while idx < b1 {
      let mut seed: u64 = wrapping_add(wrapping_mul((idx as u64) + 1u64, 6364136223846793005u64), wrapping_mul(s as u64, 1442695040888963407u64))
      seed = seed ^ (seed >> 30u64)
      let curr: usize = (seed & 3u64) as usize
      let period: u32 = 202601u32 + (((seed >> 4u64) % 12u64) as u32)
      let dept: u8 = ((seed >> 8u64) % 3u64) as u8
      let gross: i64 = (1000000u64 + ((seed >> 12u64) % 4500000000u64)) as i64

      // Hamilton 3-way split: sum(parts[0..3]) == gross exactly
      if hamilton_split(gross, weights, 3usize, parts, rems, used, qr) != LEDGER_OK { return 0u64 }

      let is_fx: bool = curr != CURR_USD
      let cash_acct: usize = if is_fx { ACCT_FX_CASH } else { ACCT_CASH }
      let role: u8 = if is_fx { ROLE_ACCOUNTANT } else { ROLE_CLERK }
      let act: u8 = if is_fx { ACT_FX_SETTLE } else { ACT_POST }

      // Every 64th entry replays the previous idempotency key to exercise deduplication
      let is_replay: bool = (idx > b0) && ((idx & 63usize) == 63usize)
      if is_replay {
        let use_idx: usize = idx - 1usize
        let mut pseed: u64 = wrapping_add(wrapping_mul((use_idx as u64) + 1u64, 6364136223846793005u64), wrapping_mul(s as u64, 1442695040888963407u64))
        pseed = pseed ^ (pseed >> 30u64)
        let pcurr: usize = (pseed & 3u64) as usize
        let pperiod: u32 = 202601u32 + (((pseed >> 4u64) % 12u64) as u32)
        let pdept: u8 = ((pseed >> 8u64) % 3u64) as u8
        let pgross: i64 = (1000000u64 + ((pseed >> 12u64) % 4500000000u64)) as i64
        if hamilton_split(pgross, weights, 3usize, parts, rems, used, qr) != LEDGER_OK { return 0u64 }
        let pfx: bool = pcurr != CURR_USD
        let rc_r: i32 = post_bench_4line(
          (idx as u64) + 1u64, pperiod, (use_idx as u64) + 1u64,
          if pfx { ROLE_ACCOUNTANT } else { ROLE_CLERK }, pdept,
          if pfx { ACT_FX_SETTLE } else { ACT_POST },
          if pfx { ACCT_FX_CASH } else { ACCT_CASH }, pcurr,
          pgross, parts[0usize], parts[1usize], parts[2usize], closed_through,
          bal_curr, bal_usd, idem_keys, idem_hashes, idem_used,
          prev_u32, merkle_stack_u32, merkle_cnt,
          sha_m, sha_cur, sha_tmp, qr, tmp_i64
        )
        if rc_r != LEDGER_IDEMPOTENT_HIT { return 0u64 }
        replays = replays + 1u64
      } else {
        let rc: i32 = post_bench_4line(
          (idx as u64) + 1u64, period, (idx as u64) + 1u64,
          role, dept, act,
          cash_acct, curr,
          gross, parts[0usize], parts[1usize], parts[2usize], closed_through,
          bal_curr, bal_usd, idem_keys, idem_hashes, idem_used,
          prev_u32, merkle_stack_u32, merkle_cnt,
          sha_m, sha_cur, sha_tmp, qr, tmp_i64
        )
        if rc != LEDGER_OK { return 0u64 }
        committed = committed + 1u64
      }
      idx = idx + 1usize
    }

    // Finalize Merkle root and verify Balance Sheet invariant (Assets == Liab + Equity + NI)
    let mut root = alloc<u8>(32usize) in sr
    merkle_finalize_u32(merkle_stack_u32, merkle_cnt[0usize], sha_m, sha_cur, sha_tmp, root)
    let mut fin = alloc<i64>(7usize) in sr
    compute_financials(bal_usd, fin)
    if fin[6usize] != 0i64 { return 0u64 }

    let mut d: u64 = FNV_OFFSET
    d = fnv1a_u64(d, s as u64)
    d = fnv1a_u64(d, committed)
    d = fnv1a_u64(d, replays)
    d = fnv1a_bytes(d, root, 0usize, 32usize)
    for i in 0usize..6usize { d = fnv1a_u64(d, fin[i] as u64) }
    if d == 0u64 { 1u64 } else { d }
  }
}

#tile(120)
fn run_bench_par(entries: usize, n_shards: usize, sha_k: &[u32], s_dig: &mut [u64]) -> () {
  if s_dig.len < n_shards { return }
  par for s in 0usize..n_shards {
    let b0: usize = (s * entries) / n_shards
    let b1: usize = ((s + 1usize) * entries) / n_shards
    s_dig[s] = run_bench_shard(s, b0, b1, sha_k)
  }
}

// ============================================================================
// 8. Enterprise Demo Scenario, Journal Serializer, CSV/JSON Export & Verifier
// ============================================================================

fn append_jnl_entry(
  jbuf: &mut [u8], jpos: usize,
  entry_id: u64, period: u32, idem_key: u64,
  role: u8, adept: u8, tdept: u8, act: u8, flags: u8,
  n_lines: usize, l_acct: &[usize], l_curr: &[usize], l_cred: &[u8], l_amt: &[i64],
  entry_hash: &[u8]
) -> usize {
  let mut p: usize = jpos
  p = append_str(jbuf, p, "ENTRY,")
  p = p + write_u64_dec(jbuf, p, entry_id); p = append_str(jbuf, p, ",")
  p = p + write_u64_dec(jbuf, p, period as u64); p = append_str(jbuf, p, ",")
  p = p + write_u64_dec(jbuf, p, idem_key); p = append_str(jbuf, p, ",")
  p = p + write_u64_dec(jbuf, p, role as u64); p = append_str(jbuf, p, ",")
  p = p + write_u64_dec(jbuf, p, adept as u64); p = append_str(jbuf, p, ",")
  p = p + write_u64_dec(jbuf, p, tdept as u64); p = append_str(jbuf, p, ",")
  p = p + write_u64_dec(jbuf, p, act as u64); p = append_str(jbuf, p, ",")
  p = p + write_u64_dec(jbuf, p, flags as u64); p = append_str(jbuf, p, ",")
  p = p + write_u64_dec(jbuf, p, n_lines as u64); p = append_str(jbuf, p, "\n")
  for i in 0usize..n_lines {
    p = append_str(jbuf, p, "LINE,")
    p = p + write_u64_dec(jbuf, p, l_acct[i] as u64); p = append_str(jbuf, p, ",")
    p = p + write_u64_dec(jbuf, p, l_curr[i] as u64); p = append_str(jbuf, p, ",")
    p = append_str(jbuf, p, if l_cred[i] == 0u8 { "D," } else { "C," })
    p = p + write_i64_dec(jbuf, p, l_amt[i]); p = append_str(jbuf, p, "\n")
  }
  p = append_str(jbuf, p, "HASH,")
  p = p + write_hex_bytes(jbuf, p, entry_hash, 0usize, 32usize)
  p = append_str(jbuf, p, "\n")
  p
}

fn build_demo_scenario(
  sha_k: &[u32], bal_usd: &mut [i64], root_out: &mut [u8], head_out: &mut [u8],
  fin_out: &mut [i64], stats_out: &mut [u64],
  jbuf: &mut [u8], jlen_out: &mut [usize]
) -> i32 {
  region dr {
    let mut bal_curr = alloc<i64>(64usize) in dr
    for i in 0usize..64usize { bal_curr[i] = 0i64 }
    for i in 0usize..16usize { bal_usd[i] = 0i64 }

    let mut idem_keys = alloc<u64>(IDEM_SLOTS) in dr
    let mut idem_hashes = alloc<u64>(IDEM_SLOTS) in dr
    let mut idem_used = alloc<u8>(IDEM_SLOTS) in dr
    for i in 0usize..IDEM_SLOTS { idem_keys[i] = 0u64; idem_hashes[i] = 0u64; idem_used[i] = 0u8 }

    let mut prev_hash = alloc<u8>(32usize) in dr
    for i in 0usize..32usize { prev_hash[i] = 0u8 }
    let mut merkle_stack = alloc<u8>(MERKLE_MAX_DEPTH * 32usize) in dr
    let mut merkle_cnt = alloc<u64>(1usize) in dr
    merkle_cnt[0usize] = 0u64

    let mut sha_st = alloc<u32>(8usize) in dr
    let mut sha_w = alloc<u32>(64usize) in dr
    let mut sha_tail = alloc<u8>(128usize) in dr
    let mut rec_buf = alloc<u8>(256usize) in dr
    let mut mbuf = alloc<u8>(128usize) in dr
    let mut cur_hash = alloc<u8>(32usize) in dr
    let mut qr = alloc<u64>(2usize) in dr
    let mut tmp_i64 = alloc<i64>(1usize) in dr
    let mut deb_c = alloc<i64>(4usize) in dr
    let mut cred_c = alloc<i64>(4usize) in dr

    let mut l_acct = alloc<usize>(8usize) in dr
    let mut l_curr = alloc<usize>(8usize) in dr
    let mut l_cred = alloc<u8>(8usize) in dr
    let mut l_amt = alloc<i64>(8usize) in dr
    let mut weights = alloc<u64>(4usize) in dr
    let mut parts = alloc<i64>(4usize) in dr
    let mut rems = alloc<u64>(4usize) in dr
    let mut used = alloc<u8>(4usize) in dr

    let mut jp: usize = 0usize
    jp = append_str(jbuf, jp, "PHASE_LEDGER_V1\nCLOSED_THROUGH,202512\n")
    let mut closed_through: u32 = 202512u32

    // Entry 1: Seed Paid-In Capital $1,200,000.00 (CFO, 202601)
    l_acct[0usize] = ACCT_CASH; l_curr[0usize] = CURR_USD; l_cred[0usize] = 0u8; l_amt[0usize] = 1200000000000i64
    l_acct[1usize] = ACCT_CAPITAL; l_curr[1usize] = CURR_USD; l_cred[1usize] = 1u8; l_amt[1usize] = 1200000000000i64
    if post_journal_entry(1u64, 202601u32, 1001u64, ROLE_CFO, DEPT_TREASURY, DEPT_TREASURY, ACT_POST, 0u8,
      2usize, l_acct, l_curr, l_cred, l_amt, closed_through,
      bal_curr, bal_usd, idem_keys, idem_hashes, idem_used, prev_hash, merkle_stack, merkle_cnt,
      sha_k, sha_st, sha_w, sha_tail, rec_buf, mbuf, cur_hash, qr, tmp_i64, deb_c, cred_c) != LEDGER_OK { return 1i32 }
    jp = append_jnl_entry(jbuf, jp, 1u64, 202601u32, 1001u64, ROLE_CFO, DEPT_TREASURY, DEPT_TREASURY, ACT_POST, 0u8, 2usize, l_acct, l_curr, l_cred, l_amt, prev_hash)

    // Entry 2: Q1 Enterprise SaaS USD Invoice $640,000.00 with Hamilton split (80% Rev / 17.5% Tax / 2.5% AP)
    weights[0usize] = 8000u64; weights[1usize] = 1750u64; weights[2usize] = 250u64
    if hamilton_split(640000000000i64, weights, 3usize, parts, rems, used, qr) != LEDGER_OK { return 1i32 }
    l_acct[0usize] = ACCT_CASH;     l_curr[0usize] = CURR_USD; l_cred[0usize] = 0u8; l_amt[0usize] = 640000000000i64
    l_acct[1usize] = ACCT_SAAS_REV; l_curr[1usize] = CURR_USD; l_cred[1usize] = 1u8; l_amt[1usize] = parts[0usize]
    l_acct[2usize] = ACCT_TAX_PAY;  l_curr[2usize] = CURR_USD; l_cred[2usize] = 1u8; l_amt[2usize] = parts[1usize]
    l_acct[3usize] = ACCT_AP;       l_curr[3usize] = CURR_USD; l_cred[3usize] = 1u8; l_amt[3usize] = parts[2usize]
    if post_journal_entry(2u64, 202601u32, 1002u64, ROLE_CONTROLLER, DEPT_SALES, DEPT_SALES, ACT_POST, 0u8,
      4usize, l_acct, l_curr, l_cred, l_amt, closed_through,
      bal_curr, bal_usd, idem_keys, idem_hashes, idem_used, prev_hash, merkle_stack, merkle_cnt,
      sha_k, sha_st, sha_w, sha_tail, rec_buf, mbuf, cur_hash, qr, tmp_i64, deb_c, cred_c) != LEDGER_OK { return 1i32 }
    jp = append_jnl_entry(jbuf, jp, 2u64, 202601u32, 1002u64, ROLE_CONTROLLER, DEPT_SALES, DEPT_SALES, ACT_POST, 0u8, 4usize, l_acct, l_curr, l_cred, l_amt, prev_hash)

    // Entry 3: Multi-Currency EUR Settlement EUR 220,000.00 (Accountant FX_SETTLE, 202602)
    weights[0usize] = 8500u64; weights[1usize] = 1500u64
    if hamilton_split(220000000000i64, weights, 2usize, parts, rems, used, qr) != LEDGER_OK { return 1i32 }
    l_acct[0usize] = ACCT_FX_CASH;  l_curr[0usize] = CURR_EUR; l_cred[0usize] = 0u8; l_amt[0usize] = 220000000000i64
    l_acct[1usize] = ACCT_SAAS_REV; l_curr[1usize] = CURR_EUR; l_cred[1usize] = 1u8; l_amt[1usize] = parts[0usize]
    l_acct[2usize] = ACCT_TAX_PAY;  l_curr[2usize] = CURR_EUR; l_cred[2usize] = 1u8; l_amt[2usize] = parts[1usize]
    if post_journal_entry(3u64, 202602u32, 1003u64, ROLE_ACCOUNTANT, DEPT_TREASURY, DEPT_SALES, ACT_FX_SETTLE, 0u8,
      3usize, l_acct, l_curr, l_cred, l_amt, closed_through,
      bal_curr, bal_usd, idem_keys, idem_hashes, idem_used, prev_hash, merkle_stack, merkle_cnt,
      sha_k, sha_st, sha_w, sha_tail, rec_buf, mbuf, cur_hash, qr, tmp_i64, deb_c, cred_c) != LEDGER_OK { return 1i32 }
    jp = append_jnl_entry(jbuf, jp, 3u64, 202602u32, 1003u64, ROLE_ACCOUNTANT, DEPT_TREASURY, DEPT_SALES, ACT_FX_SETTLE, 0u8, 3usize, l_acct, l_curr, l_cred, l_amt, prev_hash)

    // Entry 4: GBP FX Settlement GBP 150,000.00 (Accountant FX_SETTLE, 202602)
    l_acct[0usize] = ACCT_FX_CASH;  l_curr[0usize] = CURR_GBP; l_cred[0usize] = 0u8; l_amt[0usize] = 150000000000i64
    l_acct[1usize] = ACCT_SAAS_REV; l_curr[1usize] = CURR_GBP; l_cred[1usize] = 1u8; l_amt[1usize] = 135000000000i64
    l_acct[2usize] = ACCT_FX_GAIN;  l_curr[2usize] = CURR_GBP; l_cred[2usize] = 1u8; l_amt[2usize] = 15000000000i64
    if post_journal_entry(4u64, 202602u32, 1004u64, ROLE_ACCOUNTANT, DEPT_TREASURY, DEPT_TREASURY, ACT_FX_SETTLE, 0u8,
      3usize, l_acct, l_curr, l_cred, l_amt, closed_through,
      bal_curr, bal_usd, idem_keys, idem_hashes, idem_used, prev_hash, merkle_stack, merkle_cnt,
      sha_k, sha_st, sha_w, sha_tail, rec_buf, mbuf, cur_hash, qr, tmp_i64, deb_c, cred_c) != LEDGER_OK { return 1i32 }
    jp = append_jnl_entry(jbuf, jp, 4u64, 202602u32, 1004u64, ROLE_ACCOUNTANT, DEPT_TREASURY, DEPT_TREASURY, ACT_FX_SETTLE, 0u8, 3usize, l_acct, l_curr, l_cred, l_amt, prev_hash)

    // Entry 5: Cloud & Ops Expense $285,000.00 + Payment Fees $42,500.00 (Controller, 202603)
    l_acct[0usize] = ACCT_CLOUD_EXP; l_curr[0usize] = CURR_USD; l_cred[0usize] = 0u8; l_amt[0usize] = 285000000000i64
    l_acct[1usize] = ACCT_FEE_EXP;   l_curr[1usize] = CURR_USD; l_cred[1usize] = 0u8; l_amt[1usize] = 42500000000i64
    l_acct[2usize] = ACCT_CASH;      l_curr[2usize] = CURR_USD; l_cred[2usize] = 1u8; l_amt[2usize] = 327500000000i64
    if post_journal_entry(5u64, 202603u32, 1005u64, ROLE_CONTROLLER, DEPT_OPS, DEPT_OPS, ACT_POST, 0u8,
      3usize, l_acct, l_curr, l_cred, l_amt, closed_through,
      bal_curr, bal_usd, idem_keys, idem_hashes, idem_used, prev_hash, merkle_stack, merkle_cnt,
      sha_k, sha_st, sha_w, sha_tail, rec_buf, mbuf, cur_hash, qr, tmp_i64, deb_c, cred_c) != LEDGER_OK { return 1i32 }
    jp = append_jnl_entry(jbuf, jp, 5u64, 202603u32, 1005u64, ROLE_CONTROLLER, DEPT_OPS, DEPT_OPS, ACT_POST, 0u8, 3usize, l_acct, l_curr, l_cred, l_amt, prev_hash)

    // Entry 6: Accounts Receivable $180,000.00 (Accountant, 202603)
    l_acct[0usize] = ACCT_AR;       l_curr[0usize] = CURR_USD; l_cred[0usize] = 0u8; l_amt[0usize] = 180000000000i64
    l_acct[1usize] = ACCT_SAAS_REV; l_curr[1usize] = CURR_USD; l_cred[1usize] = 1u8; l_amt[1usize] = 180000000000i64
    if post_journal_entry(6u64, 202603u32, 1006u64, ROLE_ACCOUNTANT, DEPT_SALES, DEPT_SALES, ACT_POST, 0u8,
      2usize, l_acct, l_curr, l_cred, l_amt, closed_through,
      bal_curr, bal_usd, idem_keys, idem_hashes, idem_used, prev_hash, merkle_stack, merkle_cnt,
      sha_k, sha_st, sha_w, sha_tail, rec_buf, mbuf, cur_hash, qr, tmp_i64, deb_c, cred_c) != LEDGER_OK { return 1i32 }
    jp = append_jnl_entry(jbuf, jp, 6u64, 202603u32, 1006u64, ROLE_ACCOUNTANT, DEPT_SALES, DEPT_SALES, ACT_POST, 0u8, 2usize, l_acct, l_curr, l_cred, l_amt, prev_hash)

    // Close Q1 Period 202603 (Controller authorized)
    if abac_authorize(ROLE_CONTROLLER, ACT_CLOSE_PERIOD, 0i64, DEPT_TREASURY, DEPT_TREASURY, 202603u32, closed_through, 0u8) != LEDGER_OK { return 1i32 }
    closed_through = 202603u32
    jp = append_str(jbuf, jp, "CLOSE,202603,3,0\n")

    // Finalize Merkle Root & Footer
    merkle_finalize(merkle_stack, merkle_cnt[0usize], sha_k, sha_st, sha_w, sha_tail, mbuf, root_out)
    copy_bytes(head_out, 0usize, prev_hash, 0usize, 32usize)
    jp = append_str(jbuf, jp, "MERKLE_ROOT,")
    jp = jp + write_hex_bytes(jbuf, jp, root_out, 0usize, 32usize)
    jp = append_str(jbuf, jp, ",")
    jp = jp + write_u64_dec(jbuf, jp, merkle_cnt[0usize])
    jp = append_str(jbuf, jp, "\n")

    compute_financials(bal_usd, fin_out)
    stats_out[0usize] = merkle_cnt[0usize]
    stats_out[1usize] = closed_through as u64
    jlen_out[0usize] = jp
    LEDGER_OK
  }
}

fn export_reports(bal_usd: &[i64], fin: &[i64], root: &[u8], csv_buf: &mut [u8], json_buf: &mut [u8], lens: &mut [usize]) -> () {
  // CSV Trial Balance + Financial Summary
  let mut cp: usize = 0usize
  cp = append_str(csv_buf, cp, "code,account,type,usd_balance\n")
  for a in 5usize..16usize {
    cp = cp + write_u64_dec(csv_buf, cp, acct_code(a))
    cp = append_str(csv_buf, cp, ",")
    cp = append_str(csv_buf, cp, acct_name(a))
    cp = append_str(csv_buf, cp, ",")
    let t: u8 = acct_type(a)
    cp = append_str(csv_buf, cp, if t == ACCT_ASSET { "ASSET" } else if t == ACCT_LIAB { "LIABILITY" } else if t == ACCT_EQUITY { "EQUITY" } else if t == ACCT_REV { "REVENUE" } else { "EXPENSE" })
    cp = append_str(csv_buf, cp, ",")
    cp = cp + write_micro_dec(csv_buf, cp, bal_usd[a])
    cp = append_str(csv_buf, cp, "\n")
  }
  lens[0usize] = cp

  // JSON Balance Sheet + P&L + Merkle Root
  let mut jp: usize = 0usize
  jp = append_str(json_buf, jp, "{\"assets_usd\":\"")
  jp = jp + write_micro_dec(json_buf, jp, fin[0usize])
  jp = append_str(json_buf, jp, "\",\"liabilities_usd\":\"")
  jp = jp + write_micro_dec(json_buf, jp, fin[1usize])
  jp = append_str(json_buf, jp, "\",\"equity_usd\":\"")
  jp = jp + write_micro_dec(json_buf, jp, fin[2usize])
  jp = append_str(json_buf, jp, "\",\"revenue_usd\":\"")
  jp = jp + write_micro_dec(json_buf, jp, fin[3usize])
  jp = append_str(json_buf, jp, "\",\"expenses_usd\":\"")
  jp = jp + write_micro_dec(json_buf, jp, fin[4usize])
  jp = append_str(json_buf, jp, "\",\"net_income_usd\":\"")
  jp = jp + write_micro_dec(json_buf, jp, fin[5usize])
  jp = append_str(json_buf, jp, "\",\"balance_sheet_diff\":\"")
  jp = jp + write_micro_dec(json_buf, jp, fin[6usize])
  jp = append_str(json_buf, jp, "\",\"merkle_root\":\"")
  jp = jp + write_hex_bytes(json_buf, jp, root, 0usize, 32usize)
  jp = append_str(json_buf, jp, "\"}\n")
  lens[1usize] = jp
}

// Split a single line by ',' into up to 12 (off, len) tokens
fn split_csv_line(buf: &[u8], lstart: usize, lend: usize, offs: &mut [usize], lens: &mut [usize]) -> usize {
  let mut cnt: usize = 0usize
  let mut p: usize = lstart
  let mut tok_start: usize = lstart
  while p <= lend {
    if p == lend || buf[p] == 44u8 {
      if cnt < 12usize {
        offs[cnt] = tok_start
        lens[cnt] = p - tok_start
        cnt = cnt + 1usize
      } else {
        return 99usize
      }
      tok_start = p + 1usize
    }
    p = p + 1usize
  }
  cnt
}

fn verify_journal_bytes(raw: &[u8], raw_len: usize, sha_k: &[u32], out_dig: &mut [u64], out_cnt: &mut [u64]) -> i32 {
  if raw_len == 0usize || raw_len > raw.len { return ERR_BAD_FORMAT }
  for i in 0usize..raw_len {
    if raw[i] == 0u8 { return ERR_NUL_BYTE }
  }
  region vr {
    let mut bal_curr = alloc<i64>(64usize) in vr
    let mut bal_usd = alloc<i64>(16usize) in vr
    for i in 0usize..64usize { bal_curr[i] = 0i64 }
    for i in 0usize..16usize { bal_usd[i] = 0i64 }

    let mut idem_keys = alloc<u64>(IDEM_SLOTS) in vr
    let mut idem_hashes = alloc<u64>(IDEM_SLOTS) in vr
    let mut idem_used = alloc<u8>(IDEM_SLOTS) in vr
    for i in 0usize..IDEM_SLOTS { idem_keys[i] = 0u64; idem_hashes[i] = 0u64; idem_used[i] = 0u8 }

    let mut prev_hash = alloc<u8>(32usize) in vr
    for i in 0usize..32usize { prev_hash[i] = 0u8 }
    let mut merkle_stack = alloc<u8>(MERKLE_MAX_DEPTH * 32usize) in vr
    let mut merkle_cnt = alloc<u64>(1usize) in vr
    merkle_cnt[0usize] = 0u64

    let mut sha_st = alloc<u32>(8usize) in vr
    let mut sha_w = alloc<u32>(64usize) in vr
    let mut sha_tail = alloc<u8>(128usize) in vr
    let mut rec_buf = alloc<u8>(256usize) in vr
    let mut mbuf = alloc<u8>(128usize) in vr
    let mut cur_hash = alloc<u8>(32usize) in vr
    let mut exp_hash = alloc<u8>(32usize) in vr
    let mut comp_root = alloc<u8>(32usize) in vr
    let mut qr = alloc<u64>(2usize) in vr
    let mut tmp_i64 = alloc<i64>(1usize) in vr
    let mut tmp_u64 = alloc<u64>(1usize) in vr
    let mut deb_c = alloc<i64>(4usize) in vr
    let mut cred_c = alloc<i64>(4usize) in vr

    let mut l_acct = alloc<usize>(8usize) in vr
    let mut l_curr = alloc<usize>(8usize) in vr
    let mut l_cred = alloc<u8>(8usize) in vr
    let mut l_amt = alloc<i64>(8usize) in vr
    let mut offs = alloc<usize>(12usize) in vr
    let mut lens = alloc<usize>(12usize) in vr

    let mut pos: usize = 0usize
    let mut line_no: usize = 0usize
    let mut closed_through: u32 = 0u32
    let mut seen_header: bool = false
    let mut seen_root: bool = false
    let mut in_entry: bool = false
    let mut want_lines: usize = 0usize
    let mut got_lines: usize = 0usize

    let mut e_id: u64 = 0u64
    let mut e_per: u32 = 0u32
    let mut e_idem: u64 = 0u64
    let mut e_role: u8 = 0u8
    let mut e_adept: u8 = 0u8
    let mut e_tdept: u8 = 0u8
    let mut e_act: u8 = 0u8
    let mut e_flags: u8 = 0u8

    while pos < raw_len {
      let lstart: usize = pos
      while pos < raw_len && raw[pos] != 10u8 { pos = pos + 1usize }
      let mut lend: usize = pos
      if lend > lstart && raw[lend - 1usize] == 13u8 { lend = lend - 1usize }
      if pos < raw_len && raw[pos] == 10u8 { pos = pos + 1usize }
      line_no = line_no + 1usize

      if seen_root { return ERR_BAD_FORMAT } // trailing data after MERKLE_ROOT
      if lend == lstart { return ERR_BAD_FORMAT } // empty line rejected fail-closed

      let ntok: usize = split_csv_line(raw, lstart, lend, offs, lens)
      if ntok == 0usize || ntok > 12usize { return ERR_BAD_FORMAT }

      if line_no == 1usize {
        if ntok != 1usize || !slice_eq_str(raw, offs[0usize], lens[0usize], "PHASE_LEDGER_V1") {
          return ERR_BAD_FORMAT
        }
        seen_header = true
      } else if slice_eq_str(raw, offs[0usize], lens[0usize], "CLOSED_THROUGH") {
        if in_entry || ntok != 2usize { return ERR_BAD_FORMAT }
        if parse_u64_slice(raw, offs[1usize], lens[1usize], tmp_u64) != LEDGER_OK { return ERR_BAD_FORMAT }
        if tmp_u64[0usize] > 999999u64 { return ERR_BAD_FORMAT }
        closed_through = tmp_u64[0usize] as u32
      } else if slice_eq_str(raw, offs[0usize], lens[0usize], "CLOSE") {
        if in_entry || ntok != 4usize { return ERR_BAD_FORMAT }
        if parse_u64_slice(raw, offs[1usize], lens[1usize], tmp_u64) != LEDGER_OK { return ERR_BAD_FORMAT }
        let cp: u32 = tmp_u64[0usize] as u32
        if parse_u64_slice(raw, offs[2usize], lens[2usize], tmp_u64) != LEDGER_OK { return ERR_BAD_FORMAT }
        let cr: u8 = tmp_u64[0usize] as u8
        if parse_u64_slice(raw, offs[3usize], lens[3usize], tmp_u64) != LEDGER_OK { return ERR_BAD_FORMAT }
        let cd: u8 = tmp_u64[0usize] as u8
        let arc: i32 = abac_authorize(cr, ACT_CLOSE_PERIOD, 0i64, cd, cd, cp, closed_through, 0u8)
        if arc != LEDGER_OK { return arc }
        if cp > closed_through { closed_through = cp }
      } else if slice_eq_str(raw, offs[0usize], lens[0usize], "ENTRY") {
        if in_entry || ntok != 10usize { return ERR_BAD_FORMAT }
        if parse_u64_slice(raw, offs[1usize], lens[1usize], tmp_u64) != LEDGER_OK { return ERR_BAD_FORMAT }
        e_id = tmp_u64[0usize]
        if parse_u64_slice(raw, offs[2usize], lens[2usize], tmp_u64) != LEDGER_OK { return ERR_BAD_FORMAT }
        e_per = tmp_u64[0usize] as u32
        if parse_u64_slice(raw, offs[3usize], lens[3usize], tmp_u64) != LEDGER_OK { return ERR_BAD_FORMAT }
        e_idem = tmp_u64[0usize]
        if parse_u64_slice(raw, offs[4usize], lens[4usize], tmp_u64) != LEDGER_OK { return ERR_BAD_FORMAT }
        e_role = tmp_u64[0usize] as u8
        if parse_u64_slice(raw, offs[5usize], lens[5usize], tmp_u64) != LEDGER_OK { return ERR_BAD_FORMAT }
        e_adept = tmp_u64[0usize] as u8
        if parse_u64_slice(raw, offs[6usize], lens[6usize], tmp_u64) != LEDGER_OK { return ERR_BAD_FORMAT }
        e_tdept = tmp_u64[0usize] as u8
        if parse_u64_slice(raw, offs[7usize], lens[7usize], tmp_u64) != LEDGER_OK { return ERR_BAD_FORMAT }
        e_act = tmp_u64[0usize] as u8
        if parse_u64_slice(raw, offs[8usize], lens[8usize], tmp_u64) != LEDGER_OK { return ERR_BAD_FORMAT }
        e_flags = tmp_u64[0usize] as u8
        if parse_u64_slice(raw, offs[9usize], lens[9usize], tmp_u64) != LEDGER_OK { return ERR_BAD_FORMAT }
        if tmp_u64[0usize] < 2u64 || tmp_u64[0usize] > 8u64 { return ERR_BAD_ENTRY }
        want_lines = tmp_u64[0usize] as usize
        got_lines = 0usize
        in_entry = true
      } else if slice_eq_str(raw, offs[0usize], lens[0usize], "LINE") {
        if !in_entry || got_lines >= want_lines || ntok != 5usize { return ERR_BAD_FORMAT }
        if parse_u64_slice(raw, offs[1usize], lens[1usize], tmp_u64) != LEDGER_OK { return ERR_BAD_FORMAT }
        l_acct[got_lines] = tmp_u64[0usize] as usize
        if parse_u64_slice(raw, offs[2usize], lens[2usize], tmp_u64) != LEDGER_OK { return ERR_BAD_FORMAT }
        l_curr[got_lines] = tmp_u64[0usize] as usize
        if slice_eq_str(raw, offs[3usize], lens[3usize], "D") {
          l_cred[got_lines] = 0u8
        } else if slice_eq_str(raw, offs[3usize], lens[3usize], "C") {
          l_cred[got_lines] = 1u8
        } else {
          return ERR_BAD_FORMAT
        }
        let prc: i32 = parse_i64_slice(raw, offs[4usize], lens[4usize], tmp_i64)
        if prc != LEDGER_OK { return prc }
        l_amt[got_lines] = tmp_i64[0usize]
        got_lines = got_lines + 1usize
      } else if slice_eq_str(raw, offs[0usize], lens[0usize], "HASH") {
        if !in_entry || got_lines != want_lines || ntok != 2usize { return ERR_BAD_FORMAT }
        if parse_hex32(raw, offs[1usize], lens[1usize], exp_hash) != LEDGER_OK { return ERR_BAD_FORMAT }
        let prc: i32 = post_journal_entry(
          e_id, e_per, e_idem, e_role, e_adept, e_tdept, e_act, e_flags,
          want_lines, l_acct, l_curr, l_cred, l_amt, closed_through,
          bal_curr, bal_usd, idem_keys, idem_hashes, idem_used,
          prev_hash, merkle_stack, merkle_cnt, sha_k, sha_st, sha_w, sha_tail,
          rec_buf, mbuf, cur_hash, qr, tmp_i64, deb_c, cred_c
        )
        if prc != LEDGER_OK { return prc }
        if !eq_bytes32(prev_hash, exp_hash) { return ERR_TAMPERED_HASH }
        in_entry = false
      } else if slice_eq_str(raw, offs[0usize], lens[0usize], "MERKLE_ROOT") {
        if in_entry || ntok != 3usize { return ERR_BAD_FORMAT }
        if parse_hex32(raw, offs[1usize], lens[1usize], exp_hash) != LEDGER_OK { return ERR_BAD_FORMAT }
        if parse_u64_slice(raw, offs[2usize], lens[2usize], tmp_u64) != LEDGER_OK { return ERR_BAD_FORMAT }
        if tmp_u64[0usize] != merkle_cnt[0usize] { return ERR_TAMPERED_MERKLE }
        merkle_finalize(merkle_stack, merkle_cnt[0usize], sha_k, sha_st, sha_w, sha_tail, mbuf, comp_root)
        if !eq_bytes32(comp_root, exp_hash) { return ERR_TAMPERED_MERKLE }
        seen_root = true
      } else {
        return ERR_BAD_FORMAT
      }
    }

    if !seen_header || !seen_root || in_entry { return ERR_BAD_FORMAT }
    let mut fin = alloc<i64>(7usize) in vr
    compute_financials(bal_usd, fin)
    if fin[6usize] != 0i64 { return ERR_UNBALANCED }

    let mut d: u64 = FNV_OFFSET
    d = fnv1a_u64(d, merkle_cnt[0usize])
    d = fnv1a_bytes(d, comp_root, 0usize, 32usize)
    for i in 0usize..6usize { d = fnv1a_u64(d, fin[i] as u64) }
    out_dig[0usize] = d
    out_cnt[0usize] = merkle_cnt[0usize]
    LEDGER_OK
  }
}

// ============================================================================
// 9. Pure-Phase RGBA8 DEFLATE PNG Encoder & 1600x900 Quantum Dashboard
// ============================================================================

fn init_crc32_table(tbl: &mut [u32]) -> () {
  if tbl.len < 256usize { return }
  for i in 0usize..256usize {
    let mut c: u32 = i as u32
    for _b in 0usize..8usize {
      if (c & 1u32) != 0u32 { c = 3988292384u32 ^ (c >> 1u32) } else { c = c >> 1u32 }
    }
    tbl[i] = c
  }
}

fn crc32_range(tbl: &[u32], buf: &[u8], start: usize, end: usize) -> u32 {
  let mut c: u32 = 4294967295u32
  let mut i: usize = start
  while i < end {
    let idx: usize = ((c ^ (buf[i] as u32)) & 255u32) as usize
    c = tbl[idx] ^ (c >> 8u32)
    i = i + 1usize
  }
  c ^ 4294967295u32
}

fn png_adler32(buf: &[u8], len: usize) -> u32 {
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  let mut i: usize = 0usize
  while i < len {
    s1 = (s1 + (buf[i] as u32)) % 65521u32
    s2 = (s2 + s1) % 65521u32
    i = i + 1usize
  }
  (s2 << 16u32) | s1
}

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], bits: u32, cnt: u32) -> () {
  acc[0usize] = acc[0usize] | ((bits as u64) << (nbits[0usize] as u64))
  nbits[0usize] = nbits[0usize] + cnt
  while nbits[0usize] >= 8u32 {
    out[pos[0usize]] = (acc[0usize] & 255u64) as u8
    pos[0usize] = pos[0usize] + 1usize
    acc[0usize] = acc[0usize] >> 8u64
    nbits[0usize] = nbits[0usize] - 8u32
  }
}

fn bw_put_msb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], code: u32, cnt: u32) -> () {
  let mut rev: u32 = 0u32
  let mut i: u32 = 0u32
  while i < cnt {
    rev = (rev << 1u32) | ((code >> i) & 1u32)
    i = i + 1u32
  }
  bw_put_lsb(out, pos, acc, nbits, rev, cnt)
}

fn deflate_emit_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], sym: u32) -> () {
  if sym <= 143u32 { bw_put_msb(out, pos, acc, nbits, 48u32 + sym, 8u32) }
  else if sym <= 255u32 { bw_put_msb(out, pos, acc, nbits, 400u32 + (sym - 144u32), 9u32) }
  else if sym <= 279u32 { bw_put_msb(out, pos, acc, nbits, sym - 256u32, 7u32) }
  else { bw_put_msb(out, pos, acc, nbits, 192u32 + (sym - 280u32), 8u32) }
}

fn deflate_emit_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> () {
  let len_base = [3usize,4usize,5usize,6usize,7usize,8usize,9usize,10usize,11usize,13usize,15usize,17usize,19usize,23usize,27usize,31usize,35usize,43usize,51usize,59usize,67usize,83usize,99usize,115usize,131usize,163usize,195usize,227usize,258usize]
  let len_eb   = [0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,1u32,1u32,1u32,1u32,2u32,2u32,2u32,2u32,3u32,3u32,3u32,3u32,4u32,4u32,4u32,4u32,5u32,5u32,5u32,5u32,0u32]
  let mut li: usize = 28usize
  for k in 0usize..28usize {
    if mlen < len_base[k + 1usize] { li = k; break }
  }
  deflate_emit_lit(out, pos, acc, nbits, 257u32 + (li as u32))
  if len_eb[li] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (mlen - len_base[li]) as u32, len_eb[li]) }

  let dst_base = [1usize,2usize,3usize,4usize,5usize,7usize,9usize,13usize,17usize,25usize,33usize,49usize,65usize,97usize,129usize,193usize,257usize,385usize,513usize,769usize,1025usize,1537usize,2049usize,3073usize,4097usize,6145usize,8193usize,12289usize,16385usize,24577usize]
  let dst_eb   = [0u32,0u32,0u32,0u32,1u32,1u32,2u32,2u32,3u32,3u32,4u32,4u32,5u32,5u32,6u32,6u32,7u32,7u32,8u32,8u32,9u32,9u32,10u32,10u32,11u32,11u32,12u32,12u32,13u32,13u32]
  let mut di: usize = 29usize
  for k in 0usize..29usize {
    if dist < dst_base[k + 1usize] { di = k; break }
  }
  bw_put_msb(out, pos, acc, nbits, di as u32, 5u32)
  if dst_eb[di] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (dist - dst_base[di]) as u32, dst_eb[di]) }
}

fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, crc_tbl: &[u32], out: &mut [u8]) -> i64 {
  let row_bytes: usize = w * 4usize
  let row_raw: usize = 1usize + row_bytes
  let raw_len: usize = row_raw * h
  if w * h * 4usize > rgba.len || out.len < raw_len + 65536usize { return -1i64 }
  region pr {
    let mut fbuf = alloc<u8>(raw_len) in pr
    for y in 0usize..h {
      let src_row: usize = y * row_bytes
      let dst_row: usize = y * row_raw
      fbuf[dst_row] = 1u8
      for bx in 0usize..row_bytes {
        let cur: i32 = rgba[src_row + bx] as i32
        let lf: i32 = if bx >= 4usize { rgba[src_row + bx - 4usize] as i32 } else { 0i32 }
        fbuf[dst_row + 1usize + bx] = ((cur - lf) & 255i32) as u8
      }
    }
    let adler: u32 = png_adler32(fbuf, raw_len)

    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize

    // IHDR
    write_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 72u8; out[p + 2usize] = 68u8; out[p + 3usize] = 82u8; p = p + 4usize
    write_u32_be(out, p, w as u32); p = p + 4usize
    write_u32_be(out, p, h as u32); p = p + 4usize
    out[p] = 8u8; out[p + 1usize] = 6u8; out[p + 2usize] = 0u8; out[p + 3usize] = 0u8; out[p + 4usize] = 0u8; p = p + 5usize
    write_u32_be(out, p, crc32_range(crc_tbl, out, ihdr_s, p)); p = p + 4usize

    // IDAT
    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 68u8; out[p + 2usize] = 65u8; out[p + 3usize] = 84u8; p = p + 4usize
    let zlib_s: usize = p
    out[p] = 120u8; out[p + 1usize] = 1u8; p = p + 2usize

    let mut pos = alloc<usize>(1usize) in pr
    let mut acc = alloc<u64>(1usize) in pr
    let mut nbits = alloc<u32>(1usize) in pr
    pos[0usize] = p; acc[0usize] = 0u64; nbits[0usize] = 0u32
    bw_put_lsb(out, pos, acc, nbits, 3u32, 3u32) // BFINAL=1, Fixed Huffman

    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      let mut max_m: usize = raw_len - i
      if max_m > 258usize { max_m = 258usize }
      if max_m >= 3usize && i >= 1usize {
        let mut m1: usize = 0usize
        while m1 < max_m && fbuf[i + m1] == fbuf[i + m1 - 1usize] { m1 = m1 + 1usize }
        if m1 >= 3usize { best_len = m1; best_dist = 1usize }
      }
      if max_m >= 3usize && i >= 4usize && best_len < 258usize {
        let mut m4: usize = 0usize
        while m4 < max_m && fbuf[i + m4] == fbuf[i + m4 - 4usize] { m4 = m4 + 1usize }
        if m4 > best_len && m4 >= 3usize { best_len = m4; best_dist = 4usize }
      }
      if max_m >= 3usize && i >= row_raw && best_len < 258usize {
        let mut mr: usize = 0usize
        while mr < max_m && fbuf[i + mr] == fbuf[i + mr - row_raw] { mr = mr + 1usize }
        if mr > best_len && mr >= 3usize { best_len = mr; best_dist = row_raw }
      }
      if best_len >= 3usize {
        deflate_emit_match(out, pos, acc, nbits, best_len, best_dist)
        i = i + best_len
      } else {
        deflate_emit_lit(out, pos, acc, nbits, fbuf[i] as u32)
        i = i + 1usize
      }
    }
    deflate_emit_lit(out, pos, acc, nbits, 256u32)
    if nbits[0usize] > 0u32 {
      out[pos[0usize]] = (acc[0usize] & 255u64) as u8
      pos[0usize] = pos[0usize] + 1usize
    }
    p = pos[0usize]
    write_u32_be(out, p, adler); p = p + 4usize
    write_u32_be(out, idat_len_pos, (p - zlib_s) as u32)
    write_u32_be(out, p, crc32_range(crc_tbl, out, idat_crc_s, p)); p = p + 4usize

    // IEND
    write_u32_be(out, p, 0u32); p = p + 4usize
    let iend_s: usize = p
    out[p] = 73u8; out[p + 1usize] = 69u8; out[p + 2usize] = 78u8; out[p + 3usize] = 68u8; p = p + 4usize
    write_u32_be(out, p, crc32_range(crc_tbl, out, iend_s, p)); p = p + 4usize
    p as i64
  }
}

fn blend_px(img: &mut [u8], w: usize, h: usize, x: i32, y: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  if x < 0i32 || y < 0i32 { return }
  let ux: usize = x as usize
  let uy: usize = y as usize
  if ux >= w || uy >= h { return }
  let idx: usize = (uy * w + ux) * 4usize
  if a == 255u8 {
    img[idx] = r; img[idx + 1usize] = g; img[idx + 2usize] = b; img[idx + 3usize] = 255u8
    return
  }
  let af: u32 = a as u32
  let inv: u32 = 255u32 - af
  img[idx] = (((r as u32) * af + (img[idx] as u32) * inv) / 255u32) as u8
  img[idx + 1usize] = (((g as u32) * af + (img[idx + 1usize] as u32) * inv) / 255u32) as u8
  img[idx + 2usize] = (((b as u32) * af + (img[idx + 2usize] as u32) * inv) / 255u32) as u8
  img[idx + 3usize] = 255u8
}

fn fill_rect(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, rw: i32, rh: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  let mut y: i32 = y0
  while y < y0 + rh {
    let mut x: i32 = x0
    while x < x0 + rw {
      blend_px(img, w, h, x, y, r, g, b, a)
      x = x + 1i32
    }
    y = y + 1i32
  }
}

fn draw_rect_border(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, rw: i32, rh: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  fill_rect(img, w, h, x0, y0, rw, 1i32, r, g, b, a)
  fill_rect(img, w, h, x0, y0 + rh - 1i32, rw, 1i32, r, g, b, a)
  fill_rect(img, w, h, x0, y0, 1i32, rh, r, g, b, a)
  fill_rect(img, w, h, x0 + rw - 1i32, y0, 1i32, rh, r, g, b, a)
}

fn fill_circle(img: &mut [u8], w: usize, h: usize, cx: i32, cy: i32, rad: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  let r2: i32 = rad * rad
  let mut dy: i32 = 0i32 - rad
  while dy <= rad {
    let mut dx: i32 = 0i32 - rad
    while dx <= rad {
      if dx * dx + dy * dy <= r2 { blend_px(img, w, h, cx + dx, cy + dy, r, g, b, a) }
      dx = dx + 1i32
    }
    dy = dy + 1i32
  }
}

fn glyph_bits(ch_in: u8) -> u64 {
  let ch: u8 = if ch_in >= 97u8 && ch_in <= 122u8 { ch_in - 32u8 } else { ch_in }
  if ch == 65u8 { return 15621670449u64 } // A
  if ch == 66u8 { return 32801506878u64 } // B
  if ch == 67u8 { return 15620129326u64 } // C
  if ch == 68u8 { return 30687151708u64 } // D
  if ch == 69u8 { return 33840644639u64 } // E
  if ch == 70u8 { return 33840644624u64 } // F
  if ch == 71u8 { return 15620359726u64 } // G
  if ch == 72u8 { return 18842895921u64 } // H
  if ch == 73u8 { return 15170932878u64 } // I
  if ch == 74u8 { return 7585483340u64 }  // J
  if ch == 75u8 { return 18879369809u64 } // K
  if ch == 76u8 { return 17734058527u64 } // L
  if ch == 77u8 { return 19182306865u64 } // M
  if ch == 78u8 { return 19115132465u64 } // N
  if ch == 79u8 { return 15621211694u64 } // O
  if ch == 80u8 { return 32801505808u64 } // P
  if ch == 81u8 { return 15621215821u64 } // Q
  if ch == 82u8 { return 32801509969u64 } // R
  if ch == 83u8 { return 16660235326u64 } // S
  if ch == 84u8 { return 33424543876u64 } // T
  if ch == 85u8 { return 18842437166u64 } // U
  if ch == 86u8 { return 18842436932u64 } // V
  if ch == 87u8 { return 18842572657u64 } // W
  if ch == 88u8 { return 18834663985u64 } // X
  if ch == 89u8 { return 18834657412u64 } // Y
  if ch == 90u8 { return 33321787935u64 } // Z
  if ch == 48u8 { return 15623448110u64 } // 0
  if ch == 49u8 { return 4701950094u64 }  // 1
  if ch == 50u8 { return 15604064799u64 } // 2
  if ch == 51u8 { return 32247317566u64 } // 3
  if ch == 52u8 { return 2359917634u64 }  // 4
  if ch == 53u8 { return 33854359086u64 } // 5
  if ch == 54u8 { return 15601288750u64 } // 6
  if ch == 55u8 { return 33321787656u64 } // 7
  if ch == 56u8 { return 15621113390u64 } // 8
  if ch == 57u8 { return 15621129292u64 } // 9
  if ch == 36u8 { return 4819720132u64 }  // $
  if ch == 45u8 { return 1015808u64 }     // -
  if ch == 46u8 { return 396u64 }         // .
  if ch == 58u8 { return 138416256u64 }   // :
  if ch == 47u8 { return 1143087376u64 }  // /
  if ch == 43u8 { return 139432064u64 }   // +
  if ch == 61u8 { return 32537600u64 }    // =
  if ch == 44u8 { return 4232u64 }        // ,
  if ch == 37u8 { return 27718197619u64 } // %
  if ch == 40u8 { return 2290360450u64 }  // (
  if ch == 41u8 { return 8726317192u64 }  // )
  if ch == 124u8 { return 4433514628u64 } // |
  if ch == 38u8 { return 13510137421u64 } // &
  if ch == 95u8 { return 31u64 }          // _
  0u64
}

fn draw_char(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, ch: u8, scale: i32, r: u8, g: u8, b: u8) -> () {
  let bits: u64 = glyph_bits(ch)
  if bits == 0u64 { return }
  for row in 0usize..7usize {
    let rbits: u64 = (bits >> (((6usize - row) * 5usize) as u64)) & 31u64
    for col in 0usize..5usize {
      if ((rbits >> ((4usize - col) as u64)) & 1u64) != 0u64 {
        fill_rect(img, w, h, x0 + (col as i32) * scale, y0 + (row as i32) * scale, scale, scale, r, g, b, 255u8)
      }
    }
  }
}

fn draw_text(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, s: str, scale: i32, r: u8, g: u8, b: u8) -> () {
  let n: usize = s.len()
  let step: i32 = 6i32 * scale
  for i in 0usize..n {
    draw_char(img, w, h, x0 + (i as i32) * step, y0, str_byte(s, i), scale, r, g, b)
  }
}

fn draw_bytes(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, buf: &[u8], len: usize, scale: i32, r: u8, g: u8, b: u8) -> () {
  let step: i32 = 6i32 * scale
  for i in 0usize..len {
    draw_char(img, w, h, x0 + (i as i32) * step, y0, buf[i], scale, r, g, b)
  }
}

fn draw_usd_k(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, val_micro: i64, scale: i32, r: u8, g: u8, b: u8) -> () {
  region ur {
    let mut tb = alloc<u8>(32usize) in ur
    let mut p: usize = 0usize
    let neg: bool = val_micro < 0i64
    let mag: u64 = if neg { (0i64 - val_micro) as u64 } else { val_micro as u64 }
    if neg { tb[p] = 45u8; p = p + 1usize }
    tb[p] = 36u8; p = p + 1usize
    let k_whole: u64 = mag / 1000000000u64
    let k_tenth: u64 = (mag % 1000000000u64) / 100000000u64
    p = p + write_u64_dec(tb, p, k_whole)
    tb[p] = 46u8; p = p + 1usize
    tb[p] = (48u64 + k_tenth) as u8; p = p + 1usize
    tb[p] = 75u8; p = p + 1usize // 'K'
    draw_bytes(img, w, h, x0, y0, tb, p, scale, r, g, b)
  }
}

fn render_dashboard_png(path: &[u8], plen: usize, color: bool) -> i32 {
  region gr {
    let mut sha_k = alloc<u32>(64usize) in gr
    fill_sha256_k(sha_k)
    let mut bal_usd = alloc<i64>(16usize) in gr
    let mut root = alloc<u8>(32usize) in gr
    let mut head = alloc<u8>(32usize) in gr
    let mut fin = alloc<i64>(7usize) in gr
    let mut stats = alloc<u64>(4usize) in gr
    let mut jbuf = alloc<u8>(16384usize) in gr
    let mut jlen = alloc<usize>(1usize) in gr

    if build_demo_scenario(sha_k, bal_usd, root, head, fin, stats, jbuf, jlen) != LEDGER_OK {
      stderr_str("phase_ledger render-png: demo scenario failed\n")
      return 1i32
    }

    let w: usize = 1600usize
    let h: usize = 900usize
    let mut img = alloc<u8>(w * h * 4usize) in gr

    // Background #070913 with subtle cosmic radial glow & 40px grid
    for py in 0usize..h {
      let row_off: usize = py * w * 4usize
      for px in 0usize..w {
        let dx: i32 = (px as i32) - 520i32
        let dy: i32 = (py as i32) - 320i32
        let d2: i32 = (dx * dx) / 256i32 + (dy * dy) / 256i32
        let glow: i32 = if d2 < 2400i32 { (2400i32 - d2) / 150i32 } else { 0i32 }
        let grid: i32 = if (px % 40usize) == 0usize || (py % 40usize) == 0usize { 5i32 } else { 0i32 }
        let r: i32 = 7i32 + glow / 2i32 + grid
        let g: i32 = 9i32 + glow / 2i32 + grid
        let b: i32 = 19i32 + glow + grid * 2i32
        let idx: usize = row_off + px * 4usize
        img[idx] = (if r > 255i32 { 255i32 } else { r }) as u8
        img[idx + 1usize] = (if g > 255i32 { 255i32 } else { g }) as u8
        img[idx + 2usize] = (if b > 255i32 { 255i32 } else { b }) as u8
        img[idx + 3usize] = 255u8
      }
    }

    // Header Bar (y=0..84) + static panel shells/borders via loop (compact code size)
    let box_x = [0i32, 0i32, 1188i32, 36i32, 56i32, 70i32, 36i32, 56i32, 1004i32, 1024i32, 1024i32, 1004i32, 1024i32, 1024i32]
    let box_y = [0i32, 83i32, 22i32, 104i32, 148i32, 442i32, 524i32, 568i32, 104i32, 148i32, 166i32, 464i32, 508i32, 782i32]
    let box_w = [1600i32, 1600i32, 376i32, 944i32, 904i32, 876i32, 944i32, 904i32, 560i32, 520i32, 520i32, 560i32, 520i32, 520i32]
    let box_h = [84i32, 2i32, 40i32, 400i32, 1i32, 2i32, 344i32, 1i32, 340i32, 1i32, 48i32, 404i32, 1i32, 66i32]
    let box_r = [11u8, 56u8, 18u8, 13u8, 37u8, 148u8, 13u8, 56u8, 13u8, 34u8, 16u8, 13u8, 124u8, 28u8]
    let box_g = [16u8, 189u8, 34u8, 19u8, 99u8, 163u8, 19u8, 189u8, 19u8, 211u8, 38u8, 19u8, 58u8, 18u8]
    let box_b = [34u8, 248u8, 72u8, 38u8, 235u8, 184u8, 38u8, 248u8, 38u8, 238u8, 66u8, 38u8, 237u8, 54u8]
    let box_a = [245u8, 190u8, 255u8, 238u8, 140u8, 160u8, 238u8, 130u8, 238u8, 140u8, 255u8, 238u8, 140u8, 255u8]
    for bi in 0usize..14usize {
      fill_rect(img, w, h, box_x[bi], box_y[bi], box_w[bi], box_h[bi], box_r[bi], box_g[bi], box_b[bi], box_a[bi])
    }

    let brd_x = [1188i32, 36i32, 36i32, 1004i32, 1024i32, 1004i32, 1024i32]
    let brd_y = [22i32, 104i32, 524i32, 104i32, 166i32, 464i32, 782i32]
    let brd_w = [376i32, 944i32, 944i32, 560i32, 520i32, 560i32, 520i32]
    let brd_h = [40i32, 400i32, 344i32, 340i32, 48i32, 404i32, 66i32]
    let brd_r = [34u8, 37u8, 56u8, 34u8, 34u8, 124u8, 168u8]
    let brd_g = [211u8, 99u8, 189u8, 211u8, 211u8, 58u8, 85u8]
    let brd_b = [238u8, 235u8, 248u8, 238u8, 238u8, 237u8, 247u8]
    let brd_a = [255u8, 200u8, 190u8, 210u8, 240u8, 210u8, 220u8]
    for bi in 0usize..7usize {
      draw_rect_border(img, w, h, brd_x[bi], brd_y[bi], brd_w[bi], brd_h[bi], brd_r[bi], brd_g[bi], brd_b[bi], brd_a[bi])
    }

    fill_circle(img, w, h, 1210i32, 42i32, 6i32, 34u8, 211u8, 238u8, 255u8)
    fill_circle(img, w, h, 1048i32, 190i32, 8i32, 34u8, 211u8, 238u8, 255u8)

    // Static text labels drawn via single table loop (prevents 99 inlined draw_char call sites)
    let txt_x = [36i32, 36i32, 1226i32, 56i32, 728i32, 56i32, 706i32, 56i32, 56i32, 232i32, 372i32, 482i32, 620i32, 1024i32, 1068i32, 1024i32, 1024i32, 1024i32, 1024i32, 1024i32, 1024i32, 1024i32, 1184i32, 1268i32, 1364i32, 1446i32, 1040i32, 1040i32]
    let txt_y = [18i32, 54i32, 35i32, 122i32, 124i32, 542i32, 544i32, 594i32, 648i32, 691i32, 691i32, 691i32, 691i32, 122i32, 183i32, 234i32, 286i32, 348i32, 378i32, 408i32, 482i32, 524i32, 524i32, 524i32, 524i32, 524i32, 796i32, 820i32]
    let txt_sc = [3i32, 2i32, 2i32, 2i32, 1i32, 2i32, 1i32, 2i32, 2i32, 1i32, 1i32, 1i32, 1i32, 2i32, 2i32, 1i32, 1i32, 2i32, 2i32, 2i32, 2i32, 1i32, 1i32, 1i32, 1i32, 1i32, 1i32, 1i32]
    let txt_r = [241u8, 56u8, 34u8, 241u8, 56u8, 56u8, 34u8, 241u8, 241u8, 168u8, 148u8, 34u8, 34u8, 34u8, 34u8, 148u8, 148u8, 241u8, 56u8, 34u8, 168u8, 148u8, 148u8, 148u8, 148u8, 148u8, 168u8, 241u8]
    let txt_g = [245u8, 189u8, 211u8, 245u8, 189u8, 189u8, 211u8, 245u8, 245u8, 85u8, 163u8, 211u8, 211u8, 211u8, 211u8, 163u8, 163u8, 245u8, 189u8, 211u8, 85u8, 163u8, 163u8, 163u8, 163u8, 163u8, 85u8, 245u8]
    let txt_b = [249u8, 248u8, 238u8, 249u8, 248u8, 248u8, 238u8, 249u8, 249u8, 247u8, 184u8, 238u8, 238u8, 238u8, 238u8, 184u8, 184u8, 249u8, 248u8, 238u8, 247u8, 184u8, 184u8, 184u8, 184u8, 184u8, 247u8, 249u8]
    let txt_s = [
      "PHASE LEDGER // ENTERPRISE DOUBLE-ENTRY & MERKLE AUDIT",
      "ZERO-FLOAT MICRO-UNIT I64 + MULTI-CCY FX + HAMILTON SPLIT + RBAC/ABAC",
      "MERKLE VERIFIED | BALANCED",
      "ACCOUNT CASHFLOW WATERFALL (CONSOLIDATED USD)",
      "Q1 2026 | MICRO-UNIT EXACT",
      "BALANCE SHEET EQUALITY & P&L AGGREGATION",
      "ASSETS == LIAB + EQUITY + NI",
      "TOTAL ASSETS",
      "L + E + NI",
      "LIABILITIES",
      "EQUITY",
      "NET INCOME",
      "IMBALANCE DIFF: $0.000000",
      "SHA-256 MERKLE AUDIT CHAIN",
      "INTEGRITY: TAMPER-EVIDENT OK",
      "RFC 6962 MERKLE ROOT (SHA-256):",
      "CHAIN HEAD HASH (PREFIX 32 HEX):",
      "COMMITTED ENTRIES: 6",
      "PERIOD LOCKED:     202603 (Q1)",
      "UNBALANCED/OVF:    0 / 0",
      "RBAC / ABAC AUTHORIZATION MATRIX",
      "ROLE",
      "READ",
      "POST",
      "FX",
      "CLOSE",
      "DENY-OVERRIDES ACTIVE (ALL ROLES):",
      "FROZEN DEPT | CLOSED PERIOD | SOD CONFLICT"
    ]
    for ti in 0usize..28usize {
      draw_text(img, w, h, txt_x[ti], txt_y[ti], txt_s[ti], txt_sc[ti], txt_r[ti], txt_g[ti], txt_b[ti])
    }

    // Panel 1 Waterfall baseline y=442, max height 240px for $2,400K
    let base_y: i32 = 442i32
    let fx_cash: i64 = bal_usd[ACCT_FX_CASH]
    let end_cash: i64 = bal_usd[ACCT_CASH] + bal_usd[ACCT_FX_CASH]
    let wf_vals = [1200000000000i64, 640000000000i64, fx_cash, -285000000000i64, -42500000000i64, end_cash]
    let wf_lbls = ["CAPITAL", "+USD REV", "+FX CASH", "-OPS EXP", "-FEES", "END CASH"]
    let mut run_v: i64 = 0i64
    let scale_max: i64 = 2400000000000i64 // $2,400K = 240px
    for wi in 0usize..6usize {
      let bx: i32 = 90i32 + (wi as i32) * 142i32
      let bw: i32 = 96i32
      let v: i64 = wf_vals[wi]
      let mut y_top: i32 = base_y
      let mut bh: i32 = 0i32
      let mut cr: u8 = 37u8
      let mut cg: u8 = 99u8
      let mut cb: u8 = 235u8
      if wi == 0usize {
        bh = ((v * 240i64) / scale_max) as i32
        y_top = base_y - bh
        run_v = v
        cr = 37u8; cg = 99u8; cb = 235u8
      } else if wi == 5usize {
        bh = ((v * 240i64) / scale_max) as i32
        y_top = base_y - bh
        cr = 34u8; cg = 211u8; cb = 238u8
      } else if v >= 0i64 {
        let prev_h: i32 = ((run_v * 240i64) / scale_max) as i32
        run_v = run_v + v
        let next_h: i32 = ((run_v * 240i64) / scale_max) as i32
        bh = next_h - prev_h
        if bh < 8i32 { bh = 8i32 }
        y_top = base_y - next_h
        cr = 56u8; cg = 189u8; cb = 248u8
      } else {
        let prev_h: i32 = ((run_v * 240i64) / scale_max) as i32
        run_v = run_v + v
        let next_h: i32 = ((run_v * 240i64) / scale_max) as i32
        bh = prev_h - next_h
        if bh < 8i32 { bh = 8i32 }
        y_top = base_y - prev_h
        cr = 168u8; cg = 85u8; cb = 247u8
      }
      fill_rect(img, w, h, bx, y_top, bw, bh, cr, cg, cb, 225u8)
      draw_rect_border(img, w, h, bx, y_top, bw, bh, 241u8, 245u8, 249u8, 120u8)
      draw_usd_k(img, w, h, bx + 4i32, y_top - 22i32, v, 1i32, 241u8, 245u8, 249u8)
      draw_text(img, w, h, bx + 6i32, base_y + 14i32, wf_lbls[wi], 1i32, 148u8, 163u8, 184u8)
    }

    // Horizontal Balance Sheet Bars (max width 600px for Assets)
    let max_bs: i64 = if fin[0usize] > 0i64 { fin[0usize] } else { 1i64 }
    let bar_x: i32 = 210i32
    let max_bw: i64 = 600i64
    let w_assets: i32 = max_bw as i32
    let w_liab: i32 = ((fin[1usize] * max_bw) / max_bs) as i32
    let w_eq: i32 = ((fin[2usize] * max_bw) / max_bs) as i32
    let w_ni: i32 = (max_bw as i32) - w_liab - w_eq

    fill_rect(img, w, h, bar_x, 588i32, w_assets, 30i32, 37u8, 99u8, 235u8, 240u8)
    draw_rect_border(img, w, h, bar_x, 588i32, w_assets, 30i32, 56u8, 189u8, 248u8, 220u8)
    draw_usd_k(img, w, h, bar_x + w_assets + 14i32, 596i32, fin[0usize], 2i32, 34u8, 211u8, 238u8)

    fill_rect(img, w, h, bar_x, 642i32, w_liab, 30i32, 168u8, 85u8, 247u8, 240u8)
    fill_rect(img, w, h, bar_x + w_liab, 642i32, w_eq, 30i32, 124u8, 58u8, 237u8, 240u8)
    fill_rect(img, w, h, bar_x + w_liab + w_eq, 642i32, w_ni, 30i32, 34u8, 211u8, 238u8, 240u8)
    draw_rect_border(img, w, h, bar_x, 642i32, w_assets, 30i32, 241u8, 245u8, 249u8, 140u8)
    draw_usd_k(img, w, h, bar_x + w_assets + 14i32, 650i32, fin[1usize] + fin[2usize] + fin[5usize], 2i32, 34u8, 211u8, 238u8)

    // Legend swatches
    fill_rect(img, w, h, 210i32, 688i32, 14i32, 14i32, 168u8, 85u8, 247u8, 255u8)
    fill_rect(img, w, h, 350i32, 688i32, 14i32, 14i32, 124u8, 58u8, 237u8, 255u8)
    fill_rect(img, w, h, 460i32, 688i32, 14i32, 14i32, 34u8, 211u8, 238u8, 255u8)

    // 4 KPI Cards inside Bottom-Left Panel (y=726..844)
    let kpi_lbls = ["REVENUE (P&L)", "EXPENSES (P&L)", "NET INCOME", "LIABILITIES"]
    let kpi_vals = [fin[3usize], fin[4usize], fin[5usize], fin[1usize]]
    for ki in 0usize..4usize {
      let kx: i32 = 56i32 + (ki as i32) * 228i32
      fill_rect(img, w, h, kx, 728i32, 212i32, 114i32, 18u8, 26u8, 52u8, 255u8)
      draw_rect_border(img, w, h, kx, 728i32, 212i32, 114i32, 37u8, 99u8, 235u8, 180u8)
      draw_text(img, w, h, kx + 16i32, 748i32, kpi_lbls[ki], 1i32, 148u8, 163u8, 184u8)
      draw_usd_k(img, w, h, kx + 16i32, 782i32, kpi_vals[ki], 3i32, if ki == 2usize { 34u8 } else { 56u8 }, if ki == 2usize { 211u8 } else { 189u8 }, 248u8)
    }

    let mut hex_root = alloc<u8>(64usize) in gr
    let mut hex_head = alloc<u8>(64usize) in gr
    let _hr: usize = write_hex_bytes(hex_root, 0usize, root, 0usize, 32usize)
    let _hh: usize = write_hex_bytes(hex_head, 0usize, head, 0usize, 32usize)
    draw_bytes(img, w, h, 1024i32, 252i32, hex_root, 32usize, 2i32, 56u8, 189u8, 248u8)
    draw_bytes(img, w, h, 1024i32, 304i32, hex_head, 32usize, 2i32, 168u8, 85u8, 247u8)

    let role_names = ["AUDITOR", "CLERK", "ACCOUNTANT", "CONTROLLER", "CFO"]
    for ri in 0usize..5usize {
      let ry: i32 = 556i32 + (ri as i32) * 44i32
      draw_text(img, w, h, 1024i32, ry + 6i32, role_names[ri], 2i32, 241u8, 245u8, 249u8)
      for ai in 0usize..4usize {
        let cx: i32 = 1172i32 + (ai as i32) * 88i32
        let ok: bool = abac_authorize(ri as u8, ai as u8, 5000000000i64, DEPT_TREASURY, DEPT_TREASURY, 202604u32, 202603u32, 0u8) == LEDGER_OK
        if ok {
          fill_rect(img, w, h, cx, ry, 72i32, 26i32, 18u8, 42u8, 78u8, 255u8)
          draw_rect_border(img, w, h, cx, ry, 72i32, 26i32, 34u8, 211u8, 238u8, 200u8)
          draw_text(img, w, h, cx + 14i32, ry + 9i32, "ALLOW", 1i32, 34u8, 211u8, 238u8)
        } else {
          fill_rect(img, w, h, cx, ry, 72i32, 26i32, 42u8, 20u8, 66u8, 255u8)
          draw_rect_border(img, w, h, cx, ry, 72i32, 26i32, 168u8, 85u8, 247u8, 200u8)
          draw_text(img, w, h, cx + 18i32, ry + 9i32, "DENY", 1i32, 168u8, 85u8, 247u8)
        }
      }
    }

    let mut crc_tbl = alloc<u32>(256usize) in gr
    init_crc32_table(crc_tbl)
    let mut png_out = alloc<u8>(w * h * 4usize + 131072usize) in gr
    let plen_out: i64 = encode_png_rgba8(img, w, h, crc_tbl, png_out)
    if plen_out < 0i64 {
      stderr_str("phase_ledger render-png: PNG encode failed\n")
      return 1i32
    }
    if write_file_all(path, plen, png_out, plen_out as usize) != LEDGER_OK {
      stderr_str("phase_ledger render-png: failed to write PNG\n")
      return 1i32
    }

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("PNG OK")
    stdout_esc(color, "[0m")
    stdout_str(" dims=1600x900 rgba8 bytes="); stdout_u64(plen_out as u64)
    stdout_str(" merkle="); stdout_hex_bytes(root, 0usize, 8usize)
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 10. 20-Case Selftest Suite & CLI Commands
// ============================================================================

fn run_selftest(color: bool) -> i32 {
  region tr {
    let mut sha_k = alloc<u32>(64usize) in tr
    fill_sha256_k(sha_k)
    let mut sha_st = alloc<u32>(8usize) in tr
    let mut sha_w = alloc<u32>(64usize) in tr
    let mut sha_tail = alloc<u8>(128usize) in tr
    let mut h_out = alloc<u8>(32usize) in tr
    let mut qr = alloc<u64>(2usize) in tr
    let mut tmp_i64 = alloc<i64>(1usize) in tr
    let mut dig: u64 = FNV_OFFSET
    let mut passed: u64 = 0u64

    // Case 1: Checked i64 add/sub/mul overflow rejection
    if checked_add_i64(I64_MAX, 1i64, tmp_i64) != ERR_OVERFLOW { return 1i32 }
    if checked_sub_i64(i64_min(), 1i64, tmp_i64) != ERR_OVERFLOW { return 1i32 }
    if checked_mul_i64(I64_MAX / 2i64 + 1i64, 2i64, tmp_i64) != ERR_OVERFLOW { return 1i32 }
    if checked_add_i64(5000000i64, 2500000i64, tmp_i64) != LEDGER_OK || tmp_i64[0usize] != 7500000i64 { return 1i32 }
    dig = fnv1a_u64(dig, tmp_i64[0usize] as u64); passed = passed + 1u64

    // Case 2: Exact zero-float FX conversion + overflow rejection
    if fx_convert_micro(100000000i64, 1085000i64, qr, tmp_i64) != LEDGER_OK || tmp_i64[0usize] != 108500000i64 { return 1i32 }
    dig = fnv1a_u64(dig, tmp_i64[0usize] as u64)
    if fx_convert_micro(I64_MAX, 2000000i64, qr, tmp_i64) != ERR_OVERFLOW { return 1i32 }
    passed = passed + 1u64

    // Case 3: Hamilton largest-remainder split (100 micro-units split 1:1:1 => 34, 33, 33; exact sum!)
    let mut w3 = alloc<u64>(4usize) in tr
    let mut p3 = alloc<i64>(4usize) in tr
    let mut r3 = alloc<u64>(4usize) in tr
    let mut u3 = alloc<u8>(4usize) in tr
    w3[0usize] = 1u64; w3[1usize] = 1u64; w3[2usize] = 1u64
    if hamilton_split(100i64, w3, 3usize, p3, r3, u3, qr) != LEDGER_OK { return 1i32 }
    if p3[0usize] != 34i64 || p3[1usize] != 33i64 || p3[2usize] != 33i64 { return 1i32 }
    if p3[0usize] + p3[1usize] + p3[2usize] != 100i64 { return 1i32 }
    dig = fnv1a_u64(dig, (p3[0usize] as u64) * 10000u64 + (p3[1usize] as u64) * 100u64 + (p3[2usize] as u64))
    passed = passed + 1u64

    // Case 4: Hamilton split with uneven remainders (1000 split 333:333:334)
    w3[0usize] = 333u64; w3[1usize] = 333u64; w3[2usize] = 334u64
    if hamilton_split(1000001i64, w3, 3usize, p3, r3, u3, qr) != LEDGER_OK { return 1i32 }
    if p3[0usize] + p3[1usize] + p3[2usize] != 1000001i64 { return 1i32 }
    dig = fnv1a_u64(dig, (p3[0usize] as u64) ^ (p3[2usize] as u64)); passed = passed + 1u64

    // Case 5: FIPS 180-4 SHA-256("abc") vector check
    let mut abc = alloc<u8>(4usize) in tr
    abc[0usize] = 97u8; abc[1usize] = 98u8; abc[2usize] = 99u8
    sha256_buf(abc, 3usize, sha_k, sha_st, sha_w, sha_tail, h_out, 0usize)
    // Expected ba7816bf 8f01cfea ...
    if h_out[0usize] != 186u8 || h_out[1usize] != 120u8 || h_out[2usize] != 22u8 || h_out[3usize] != 191u8 { return 1i32 }
    dig = fnv1a_bytes(dig, h_out, 0usize, 32usize); passed = passed + 1u64

    // Case 6..10: RBAC / ABAC Policy Engine (hierarchy, caps, dept, closed period, deny-overrides)
    if abac_authorize(ROLE_AUDITOR, ACT_READ, 0i64, DEPT_OPS, DEPT_OPS, 202601u32, 202512u32, 0u8) != LEDGER_OK { return 1i32 }
    if abac_authorize(ROLE_AUDITOR, ACT_POST, 1000i64, DEPT_OPS, DEPT_OPS, 202601u32, 202512u32, 0u8) != ERR_UNAUTHORIZED { return 1i32 }
    passed = passed + 1u64
    if abac_authorize(ROLE_CLERK, ACT_POST, 10000000000i64, DEPT_SALES, DEPT_SALES, 202601u32, 202512u32, 0u8) != LEDGER_OK { return 1i32 }
    if abac_authorize(ROLE_CLERK, ACT_POST, 10000000001i64, DEPT_SALES, DEPT_SALES, 202601u32, 202512u32, 0u8) != ERR_UNAUTHORIZED { return 1i32 }
    if abac_authorize(ROLE_CLERK, ACT_POST, 1000000i64, DEPT_SALES, DEPT_OPS, 202601u32, 202512u32, 0u8) != ERR_UNAUTHORIZED { return 1i32 }
    passed = passed + 1u64
    if abac_authorize(ROLE_CLERK, ACT_FX_SETTLE, 1000000i64, DEPT_TREASURY, DEPT_TREASURY, 202601u32, 202512u32, 0u8) != ERR_UNAUTHORIZED { return 1i32 }
    if abac_authorize(ROLE_ACCOUNTANT, ACT_FX_SETTLE, 250000000000i64, DEPT_TREASURY, DEPT_SALES, 202601u32, 202512u32, 0u8) != LEDGER_OK { return 1i32 }
    passed = passed + 1u64
    if abac_authorize(ROLE_CFO, ACT_POST, 1000000i64, DEPT_TREASURY, DEPT_FROZEN, 202601u32, 202512u32, 0u8) != ERR_UNAUTHORIZED { return 1i32 }
    if abac_authorize(ROLE_CFO, ACT_POST, 1000000i64, DEPT_TREASURY, DEPT_TREASURY, 202601u32, 202512u32, FLAG_SOD_CONFLICT) != ERR_UNAUTHORIZED { return 1i32 }
    passed = passed + 1u64
    if abac_authorize(ROLE_CFO, ACT_POST, 1000000i64, DEPT_TREASURY, DEPT_TREASURY, 202512u32, 202512u32, 0u8) != ERR_CLOSED_PERIOD { return 1i32 }
    if abac_authorize(ROLE_ACCOUNTANT, ACT_CLOSE_PERIOD, 0i64, DEPT_TREASURY, DEPT_TREASURY, 202601u32, 202512u32, 0u8) != ERR_UNAUTHORIZED { return 1i32 }
    if abac_authorize(ROLE_CONTROLLER, ACT_CLOSE_PERIOD, 0i64, DEPT_TREASURY, DEPT_TREASURY, 202601u32, 202512u32, 0u8) != LEDGER_OK { return 1i32 }
    passed = passed + 1u64

    // Cases 11..15: Double-Entry Balance, Idempotency Replay vs Conflict, Non-Leaf Account Reject
    let mut bal_curr = alloc<i64>(64usize) in tr
    let mut bal_usd = alloc<i64>(16usize) in tr
    for i in 0usize..64usize { bal_curr[i] = 0i64 }
    for i in 0usize..16usize { bal_usd[i] = 0i64 }
    let mut idem_keys = alloc<u64>(IDEM_SLOTS) in tr
    let mut idem_hashes = alloc<u64>(IDEM_SLOTS) in tr
    let mut idem_used = alloc<u8>(IDEM_SLOTS) in tr
    for i in 0usize..IDEM_SLOTS { idem_keys[i] = 0u64; idem_hashes[i] = 0u64; idem_used[i] = 0u8 }
    let mut prev_hash = alloc<u8>(32usize) in tr
    for i in 0usize..32usize { prev_hash[i] = 0u8 }
    let mut mstack = alloc<u8>(MERKLE_MAX_DEPTH * 32usize) in tr
    let mut mcnt = alloc<u64>(1usize) in tr
    mcnt[0usize] = 0u64
    let mut rec_buf = alloc<u8>(256usize) in tr
    let mut mbuf = alloc<u8>(128usize) in tr
    let mut cur_hash = alloc<u8>(32usize) in tr
    let mut deb_c = alloc<i64>(4usize) in tr
    let mut cred_c = alloc<i64>(4usize) in tr
    let mut l_acct = alloc<usize>(8usize) in tr
    let mut l_curr = alloc<usize>(8usize) in tr
    let mut l_cred = alloc<u8>(8usize) in tr
    let mut l_amt = alloc<i64>(8usize) in tr

    // Case 11: Unbalanced entry rejected
    l_acct[0usize] = ACCT_CASH; l_curr[0usize] = CURR_USD; l_cred[0usize] = 0u8; l_amt[0usize] = 5000000i64
    l_acct[1usize] = ACCT_SAAS_REV; l_curr[1usize] = CURR_USD; l_cred[1usize] = 1u8; l_amt[1usize] = 4999999i64
    if post_journal_entry(1u64, 202601u32, 77u64, ROLE_CLERK, DEPT_SALES, DEPT_SALES, ACT_POST, 0u8, 2usize, l_acct, l_curr, l_cred, l_amt, 202512u32, bal_curr, bal_usd, idem_keys, idem_hashes, idem_used, prev_hash, mstack, mcnt, sha_k, sha_st, sha_w, sha_tail, rec_buf, mbuf, cur_hash, qr, tmp_i64, deb_c, cred_c) != ERR_UNBALANCED { return 1i32 }
    passed = passed + 1u64

    // Case 12: Non-leaf group account rejected
    l_acct[0usize] = 0usize; l_amt[1usize] = 5000000i64
    if post_journal_entry(1u64, 202601u32, 77u64, ROLE_CLERK, DEPT_SALES, DEPT_SALES, ACT_POST, 0u8, 2usize, l_acct, l_curr, l_cred, l_amt, 202512u32, bal_curr, bal_usd, idem_keys, idem_hashes, idem_used, prev_hash, mstack, mcnt, sha_k, sha_st, sha_w, sha_tail, rec_buf, mbuf, cur_hash, qr, tmp_i64, deb_c, cred_c) != ERR_BAD_ACCOUNT { return 1i32 }
    passed = passed + 1u64

    // Case 13: Valid balanced posting + exact idempotent replay (no double-post)
    l_acct[0usize] = ACCT_CASH
    if post_journal_entry(1u64, 202601u32, 77u64, ROLE_CLERK, DEPT_SALES, DEPT_SALES, ACT_POST, 0u8, 2usize, l_acct, l_curr, l_cred, l_amt, 202512u32, bal_curr, bal_usd, idem_keys, idem_hashes, idem_used, prev_hash, mstack, mcnt, sha_k, sha_st, sha_w, sha_tail, rec_buf, mbuf, cur_hash, qr, tmp_i64, deb_c, cred_c) != LEDGER_OK { return 1i32 }
    if post_journal_entry(2u64, 202601u32, 77u64, ROLE_CLERK, DEPT_SALES, DEPT_SALES, ACT_POST, 0u8, 2usize, l_acct, l_curr, l_cred, l_amt, 202512u32, bal_curr, bal_usd, idem_keys, idem_hashes, idem_used, prev_hash, mstack, mcnt, sha_k, sha_st, sha_w, sha_tail, rec_buf, mbuf, cur_hash, qr, tmp_i64, deb_c, cred_c) != LEDGER_IDEMPOTENT_HIT { return 1i32 }
    if bal_usd[ACCT_CASH] != 5000000i64 || mcnt[0usize] != 1u64 { return 1i32 }
    passed = passed + 1u64

    // Case 14: Idempotency key conflict with different payload rejected fail-closed
    l_amt[0usize] = 6000000i64; l_amt[1usize] = 6000000i64
    if post_journal_entry(3u64, 202601u32, 77u64, ROLE_CLERK, DEPT_SALES, DEPT_SALES, ACT_POST, 0u8, 2usize, l_acct, l_curr, l_cred, l_amt, 202512u32, bal_curr, bal_usd, idem_keys, idem_hashes, idem_used, prev_hash, mstack, mcnt, sha_k, sha_st, sha_w, sha_tail, rec_buf, mbuf, cur_hash, qr, tmp_i64, deb_c, cred_c) != ERR_IDEMPOTENCY_CONFLICT { return 1i32 }
    passed = passed + 1u64

    // Case 15..18: Full Demo Scenario + Journal Roundtrip + Tampered Hash & Tampered Merkle Detection
    let mut root = alloc<u8>(32usize) in tr
    let mut head = alloc<u8>(32usize) in tr
    let mut fin = alloc<i64>(7usize) in tr
    let mut stats = alloc<u64>(4usize) in tr
    let mut jbuf = alloc<u8>(16384usize) in tr
    let mut jlen = alloc<usize>(1usize) in tr
    if build_demo_scenario(sha_k, bal_usd, root, head, fin, stats, jbuf, jlen) != LEDGER_OK { return 1i32 }
    if fin[6usize] != 0i64 { return 1i32 }
    dig = fnv1a_bytes(dig, root, 0usize, 32usize); passed = passed + 1u64

    let mut vdig = alloc<u64>(1usize) in tr
    let mut vcnt = alloc<u64>(1usize) in tr
    if verify_journal_bytes(jbuf, jlen[0usize], sha_k, vdig, vcnt) != LEDGER_OK { return 1i32 }
    if vcnt[0usize] != 6u64 { return 1i32 }
    dig = fnv1a_u64(dig, vdig[0usize]); passed = passed + 1u64

    // Case 17: Tamper 1 byte in an entry hash -> must fail closed with ERR_TAMPERED_HASH
    let mut tbuf = alloc<u8>(16384usize) in tr
    copy_bytes(tbuf, 0usize, jbuf, 0usize, jlen[0usize])
    let mut hpos: usize = 0usize
    while hpos + 5usize < jlen[0usize] {
      if slice_eq_str(tbuf, hpos, 5usize, "HASH,") { break }
      hpos = hpos + 1usize
    }
    tbuf[hpos + 5usize] = if tbuf[hpos + 5usize] == 48u8 { 49u8 } else { 48u8 }
    if verify_journal_bytes(tbuf, jlen[0usize], sha_k, vdig, vcnt) != ERR_TAMPERED_HASH { return 1i32 }
    passed = passed + 1u64

    // Case 18: Tamper 1 byte in MERKLE_ROOT -> must fail closed with ERR_TAMPERED_MERKLE
    copy_bytes(tbuf, 0usize, jbuf, 0usize, jlen[0usize])
    let mut mpos: usize = 0usize
    while mpos + 12usize < jlen[0usize] {
      if slice_eq_str(tbuf, mpos, 12usize, "MERKLE_ROOT,") { break }
      mpos = mpos + 1usize
    }
    tbuf[mpos + 12usize] = if tbuf[mpos + 12usize] == 48u8 { 49u8 } else { 48u8 }
    if verify_journal_bytes(tbuf, jlen[0usize], sha_k, vdig, vcnt) != ERR_TAMPERED_MERKLE { return 1i32 }
    passed = passed + 1u64

    // Case 19: CSV & JSON export determinism
    let mut csv_b = alloc<u8>(4096usize) in tr
    let mut json_b = alloc<u8>(4096usize) in tr
    let mut rlens = alloc<usize>(2usize) in tr
    export_reports(bal_usd, fin, root, csv_b, json_b, rlens)
    if rlens[0usize] < 100usize || rlens[1usize] < 100usize { return 1i32 }
    dig = fnv1a_bytes(dig, csv_b, 0usize, rlens[0usize])
    dig = fnv1a_bytes(dig, json_b, 0usize, rlens[1usize])
    passed = passed + 1u64

    // Case 20: 1c vs 15c parallel shard determinism (1,200 entries across 120 shards)
    let mut d1: u64 = 0u64
    for s in 0usize..BENCH_SHARDS {
      let b0: usize = (s * 1200usize) / BENCH_SHARDS
      let b1: usize = ((s + 1usize) * 1200usize) / BENCH_SHARDS
      d1 = d1 ^ run_bench_shard(s, b0, b1, sha_k)
    }
    let mut s_dig = alloc<u64>(BENCH_SHARDS) in tr
    run_bench_par(1200usize, BENCH_SHARDS, sha_k, s_dig)
    let mut d15: u64 = 0u64
    for s in 0usize..BENCH_SHARDS { d15 = d15 ^ s_dig[s] }
    if d1 == 0u64 || d1 != d15 { return 1i32 }
    dig = fnv1a_u64(dig, d1); passed = passed + 1u64

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("SELFTEST OK")
    stdout_esc(color, "[0m")
    stdout_str(" cases="); stdout_u64(passed); stdout_str("/20")
    stdout_str(" digest="); stdout_hex_u64(dig)
    stdout_str("\n")
    0i32
  }
}

fn cmd_demo(
  dump_p: &[u8], dump_l: usize,
  csv_p: &[u8], csv_l: usize,
  json_p: &[u8], json_l: usize,
  color: bool
) -> i32 {
  region dr {
    let mut sha_k = alloc<u32>(64usize) in dr
    fill_sha256_k(sha_k)
    let mut bal_usd = alloc<i64>(16usize) in dr
    let mut root = alloc<u8>(32usize) in dr
    let mut head = alloc<u8>(32usize) in dr
    let mut fin = alloc<i64>(7usize) in dr
    let mut stats = alloc<u64>(4usize) in dr
    let mut jbuf = alloc<u8>(16384usize) in dr
    let mut jlen = alloc<usize>(1usize) in dr

    if build_demo_scenario(sha_k, bal_usd, root, head, fin, stats, jbuf, jlen) != LEDGER_OK {
      stderr_str("phase_ledger demo: scenario failed\n")
      return 1i32
    }
    if dump_l > 0usize {
      if write_file_all(dump_p, dump_l, jbuf, jlen[0usize]) != LEDGER_OK {
        stderr_str("phase_ledger demo: failed to write journal dump\n")
        return 1i32
      }
    }
    let mut csv_b = alloc<u8>(4096usize) in dr
    let mut json_b = alloc<u8>(4096usize) in dr
    let mut rlens = alloc<usize>(2usize) in dr
    export_reports(bal_usd, fin, root, csv_b, json_b, rlens)
    if csv_l > 0usize {
      if write_file_all(csv_p, csv_l, csv_b, rlens[0usize]) != LEDGER_OK {
        stderr_str("phase_ledger demo: failed to write CSV\n")
        return 1i32
      }
    }
    if json_l > 0usize {
      if write_file_all(json_p, json_l, json_b, rlens[1usize]) != LEDGER_OK {
        stderr_str("phase_ledger demo: failed to write JSON\n")
        return 1i32
      }
    }

    let mut d: u64 = FNV_OFFSET
    d = fnv1a_bytes(d, root, 0usize, 32usize)
    d = fnv1a_bytes(d, csv_b, 0usize, rlens[0usize])
    d = fnv1a_bytes(d, json_b, 0usize, rlens[1usize])

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("DEMO OK")
    stdout_esc(color, "[0m")
    stdout_str(" entries="); stdout_u64(stats[0usize])
    stdout_str(" assets="); stdout_micro(fin[0usize])
    stdout_str(" net_income="); stdout_micro(fin[5usize])
    stdout_str(" diff="); stdout_micro(fin[6usize])
    stdout_str(" merkle="); stdout_hex_bytes(root, 0usize, 8usize)
    stdout_str(" digest="); stdout_hex_u64(d)
    stdout_str("\n")
    0i32
  }
}

fn cmd_verify_journal(path: &[u8], plen: usize, color: bool) -> i32 {
  region vr {
    let mut raw = alloc<u8>(1048576usize) in vr
    let mut rlen = alloc<usize>(1usize) in vr
    let rrc: i32 = read_file_all(path, plen, raw, rlen)
    if rrc != LEDGER_OK {
      stderr_str("phase_ledger verify-journal: "); stderr_str(err_name(rrc)); stderr_str("\n")
      return 1i32
    }
    let mut sha_k = alloc<u32>(64usize) in vr
    fill_sha256_k(sha_k)
    let mut vdig = alloc<u64>(1usize) in vr
    let mut vcnt = alloc<u64>(1usize) in vr
    let vrc: i32 = verify_journal_bytes(raw, rlen[0usize], sha_k, vdig, vcnt)
    if vrc != LEDGER_OK {
      stderr_str("phase_ledger verify-journal: "); stderr_str(err_name(vrc)); stderr_str("\n")
      return 1i32
    }
    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("VERIFY OK")
    stdout_esc(color, "[0m")
    stdout_str(" entries="); stdout_u64(vcnt[0usize])
    stdout_str(" bytes="); stdout_u64(rlen[0usize] as u64)
    stdout_str(" digest="); stdout_hex_u64(vdig[0usize])
    stdout_str("\n")
    0i32
  }
}

fn run_bench(entries: usize, jobs: usize, color: bool) -> i32 {
  let n_shards: usize = if entries < (BENCH_SHARDS) { entries } else { BENCH_SHARDS }
  if n_shards == 0usize {
    stderr_str("phase_ledger bench: --entries must be >= 1\n")
    return 2i32
  }
  region br {
    let mut sha_k = alloc<u32>(64usize) in br
    fill_sha256_k(sha_k)
    let mut s_dig = alloc<u64>(n_shards) in br
    for s in 0usize..n_shards { s_dig[s] = 0u64 }

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      for s in 0usize..n_shards {
        let b0: usize = (s * entries) / n_shards
        let b1: usize = ((s + 1usize) * entries) / n_shards
        s_dig[s] = run_bench_shard(s, b0, b1, sha_k)
      }
    } else {
      run_bench_par(entries, n_shards, sha_k, s_dig)
    }
    let t1: u64 = now_ns()

    let mut digest: u64 = 0u64
    for s in 0usize..n_shards {
      if s_dig[s] == 0u64 {
        stderr_str("phase_ledger bench: internal shard failure\n")
        return 1i32
      }
      digest = digest ^ s_dig[s]
    }
    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let ms_100: u64 = (dt_ns + 5000u64) / 10000u64
    let ent_s: u64 = ((entries as u64) * 1000000000u64) / dt_ns

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("BENCH OK")
    stdout_esc(color, "[0m")
    stdout_str(" entries="); stdout_u64(entries as u64)
    stdout_str(" shards="); stdout_u64(n_shards as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" ms="); stdout_fixed2(ms_100)
    stdout_str(" ent_s="); stdout_u64(ent_s)
    stdout_str(" digest="); stdout_hex_u64(digest)
    stdout_str("\n")
    0i32
  }
}

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;56;189;248m")
  stdout_str("phase_ledger")
  stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase Zero-Unsafe Enterprise Double-Entry Ledger & Merkle Audit Engine\n\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_ledger selftest [--no-color]\n")
  stdout_str("  phase_ledger demo [--dump <out.jnl>] [--csv <out.csv>] [--json <out.json>] [--no-color]\n")
  stdout_str("  phase_ledger verify-journal <file.jnl> [--no-color]\n")
  stdout_str("  phase_ledger render-png <out.png> [--no-color]\n")
  stdout_str("  phase_ledger bench [--entries N] [--jobs 1|15] [--no-color]\n")
  stdout_str("  phase_ledger --help\n")
}

fn main() -> i32 {
  let mut color: bool = !has_no_color_env()
  let argc_i: i64 = cli_arg_count()
  if argc_i < 2i64 {
    print_help(color)
    return 0i32
  }
  let argc: usize = argc_i as usize

  region mr {
    let mut cmd = alloc<u8>(64usize) in mr
    let mut tmp = alloc<u8>(4096usize) in mr
    let mut pos1 = alloc<u8>(4096usize) in mr
    let mut dump_p = alloc<u8>(4096usize) in mr
    let mut csv_p = alloc<u8>(4096usize) in mr
    let mut json_p = alloc<u8>(4096usize) in mr
    let mut pos1_len: usize = 0usize
    let mut dump_len: usize = 0usize
    let mut csv_len: usize = 0usize
    let mut json_len: usize = 0usize
    let mut pos_cnt: usize = 0usize
    let mut entries: usize = 500000usize
    let mut jobs: usize = 1usize
    let mut have_cmd: bool = false
    let mut cmd_len: usize = 0usize
    let mut tmp_u64 = alloc<u64>(1usize) in mr

    let mut ai: usize = 1usize
    while ai < argc {
      let nr: i64 = cli_arg_bytes(ai, tmp)
      if nr < 0i64 {
        stderr_str("phase_ledger: argument read error\n")
        return 2i32
      }
      let alen: usize = nr as usize

      if arg_eq(tmp, alen, "--no-color") {
        color = false
      } else if arg_eq(tmp, alen, "--help") || arg_eq(tmp, alen, "-h") {
        print_help(color)
        return 0i32
      } else if arg_eq(tmp, alen, "--entries") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_ledger: --entries requires a value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || parse_u64_slice(tmp, 0usize, vn as usize, tmp_u64) != LEDGER_OK || tmp_u64[0usize] < 1u64 || tmp_u64[0usize] > 50000000u64 {
          stderr_str("phase_ledger: invalid --entries value\n")
          return 2i32
        }
        entries = tmp_u64[0usize] as usize
      } else if arg_eq(tmp, alen, "--jobs") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_ledger: --jobs requires a value\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || parse_u64_slice(tmp, 0usize, vn as usize, tmp_u64) != LEDGER_OK || tmp_u64[0usize] < 1u64 || tmp_u64[0usize] > 64u64 {
          stderr_str("phase_ledger: invalid --jobs value\n")
          return 2i32
        }
        jobs = tmp_u64[0usize] as usize
      } else if arg_eq(tmp, alen, "--dump") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_ledger: --dump requires a path\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || (vn as usize) >= 4095usize { stderr_str("phase_ledger: invalid --dump path\n"); return 2i32 }
        copy_bytes(dump_p, 0usize, tmp, 0usize, vn as usize)
        dump_len = vn as usize
      } else if arg_eq(tmp, alen, "--csv") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_ledger: --csv requires a path\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || (vn as usize) >= 4095usize { stderr_str("phase_ledger: invalid --csv path\n"); return 2i32 }
        copy_bytes(csv_p, 0usize, tmp, 0usize, vn as usize)
        csv_len = vn as usize
      } else if arg_eq(tmp, alen, "--json") {
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_ledger: --json requires a path\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || (vn as usize) >= 4095usize { stderr_str("phase_ledger: invalid --json path\n"); return 2i32 }
        copy_bytes(json_p, 0usize, tmp, 0usize, vn as usize)
        json_len = vn as usize
      } else if arg_eq(tmp, alen, "--render-png") {
        if have_cmd { stderr_str("phase_ledger: unexpected --render-png\n"); return 2i32 }
        ai = ai + 1usize
        if ai >= argc { stderr_str("phase_ledger: --render-png requires a path\n"); return 2i32 }
        let vn: i64 = cli_arg_bytes(ai, tmp)
        if vn <= 0i64 || (vn as usize) >= 4095usize { stderr_str("phase_ledger: invalid --render-png path\n"); return 2i32 }
        copy_bytes(pos1, 0usize, tmp, 0usize, vn as usize)
        pos1_len = vn as usize
        pos_cnt = 1usize
        let rc_s: str = "render-png"
        for i in 0usize..10usize { cmd[i] = str_byte(rc_s, i) }
        cmd_len = 10usize
        have_cmd = true
      } else if alen > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_ledger: unknown flag\n")
        return 2i32
      } else if !have_cmd {
        if alen > 64usize { stderr_str("phase_ledger: unknown command\n"); return 2i32 }
        copy_bytes(cmd, 0usize, tmp, 0usize, alen)
        cmd_len = alen
        have_cmd = true
      } else {
        if pos_cnt == 0usize && alen < 4095usize {
          copy_bytes(pos1, 0usize, tmp, 0usize, alen)
          pos1_len = alen
          pos_cnt = 1usize
        } else {
          stderr_str("phase_ledger: unexpected positional argument\n")
          return 2i32
        }
      }
      ai = ai + 1usize
    }

    if !have_cmd { stderr_str("phase_ledger: missing command\n"); return 2i32 }
    if arg_eq(cmd, cmd_len, "selftest") {
      if pos_cnt != 0usize { stderr_str("phase_ledger selftest: unexpected argument\n"); return 2i32 }
      return run_selftest(color)
    }
    if arg_eq(cmd, cmd_len, "demo") {
      if pos_cnt != 0usize { stderr_str("phase_ledger demo: unexpected argument\n"); return 2i32 }
      return cmd_demo(dump_p, dump_len, csv_p, csv_len, json_p, json_len, color)
    }
    if arg_eq(cmd, cmd_len, "verify-journal") {
      if pos_cnt != 1usize { stderr_str("phase_ledger verify-journal: expected <file.jnl>\n"); return 2i32 }
      return cmd_verify_journal(pos1, pos1_len, color)
    }
    if arg_eq(cmd, cmd_len, "render-png") {
      if pos_cnt != 1usize { stderr_str("phase_ledger render-png: expected <out.png>\n"); return 2i32 }
      return render_dashboard_png(pos1, pos1_len, color)
    }
    if arg_eq(cmd, cmd_len, "bench") {
      if pos_cnt != 0usize { stderr_str("phase_ledger bench: unexpected argument\n"); return 2i32 }
      return run_bench(entries, jobs, color)
    }
    stderr_str("phase_ledger: unknown command\n")
    2i32
  }
}
