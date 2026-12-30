// std/cap.ph: Pure safe Phase unforgeable scoped capabilities & linear leases
// (Austral capability-based security + Move linear resource semantics).
// Authority-sealed keyed MAC tokens, monotonic attenuation for FsScope/NetScope,
// cascading revocation, and fail-closed double-use / unconsumed / forged checks.

pub const CAP_OK: i64 = 0
pub const CAP_ERR_FORGED: i64 = -1
pub const CAP_ERR_REVOKED: i64 = -2
pub const CAP_ERR_ESCALATION: i64 = -3
pub const CAP_ERR_SCOPE_DENIED: i64 = -4
pub const CAP_ERR_DOUBLE_USE: i64 = -5
pub const CAP_ERR_UNCONSUMED: i64 = -6
pub const CAP_ERR_INVALID_PATH: i64 = -7
pub const CAP_ERR_INVALID_SCOPE: i64 = -8
pub const CAP_ERR_WRONG_KIND: i64 = -9

pub const CAP_KIND_NONE: u64 = 0u64
pub const CAP_KIND_FS: u64 = 1u64
pub const CAP_KIND_NET: u64 = 2u64
pub const CAP_KIND_LEASE: u64 = 3u64

pub const CAP_PERM_READ: u64 = 1u64
pub const CAP_PERM_WRITE: u64 = 2u64
pub const CAP_PERM_EXEC: u64 = 4u64
pub const CAP_PERM_CONNECT: u64 = 8u64
pub const CAP_PERM_LISTEN: u64 = 16u64
pub const CAP_PERM_FS_ALL: u64 = 7u64
pub const CAP_PERM_NET_ALL: u64 = 24u64

pub const CAP_STATE_LIVE: u8 = 1u8
pub const CAP_STATE_REVOKED: u8 = 2u8
pub const CAP_STATE_CONSUMED: u8 = 3u8
pub const CAP_STATE_RELEASED: u8 = 4u8

pub struct CapToken {
  pub id: u64,
  pub kind: u64,
  pub perms: u64,
  pub scope_hash: u64,
  pub tag: u64,
}

pub struct FsScope {
  pub tok: CapToken,
  pub prefix: tensor<u8>[0],
  pub prefix_len: usize,
  pub err: i64,
}

pub struct NetScope {
  pub tok: CapToken,
  pub host: tensor<u8>[0],
  pub host_len: usize,
  pub port_lo: i64,
  pub port_hi: i64,
  pub err: i64,
}

pub struct LinearLease {
  pub tok: CapToken,
  pub resource_id: u64,
  pub consumed: bool,
  pub err: i64,
}

pub struct CapAuthority {
  pub secret: u64,
  pub slot_id: tensor<u64>[0],
  pub slot_parent: tensor<u64>[0],
  pub slot_kind: tensor<u64>[0],
  pub slot_perms: tensor<u64>[0],
  pub slot_scope_hash: tensor<u64>[0],
  pub slot_tag: tensor<u64>[0],
  pub slot_state: tensor<u8>[0],
  pub n: usize,
  pub cap: usize,
  pub next_id: u64,
  pub active_leases: usize,
}

fn cap_mix64(h: u64, x: u64) -> u64 {
  let mut z = wrapping_add(h ^ x, 0x9e3779b97f4a7c15u64)
  z = wrapping_mul(z ^ (z >> 30u64), 0xbf58476d1ce4e5b9u64)
  z = wrapping_mul(z ^ (z >> 27u64), 0x94d049bb133111ebu64)
  z ^ (z >> 31u64)
}

fn cap_compute_tag(secret: u64, id: u64, kind: u64, perms: u64, scope_hash: u64) -> u64 {
  let mut h = cap_mix64(secret, 0x517cc1b727220a95u64)
  h = cap_mix64(h, id)
  h = cap_mix64(h, kind)
  h = cap_mix64(h, perms)
  h = cap_mix64(h, scope_hash)
  cap_mix64(h, secret ^ 0xa5a55a5af0f00f0fu64)
}

fn cap_hash_bytes(s: &[u8], len: usize, domain: u64) -> u64 {
  let mut h = cap_mix64(0xcbf29ce484222325u64, domain)
  let m = if len < s.len { len } else { s.len }
  for i in 0..s.len {
    if i >= m {
      break
    }
    h = cap_mix64(h, (s[i] as u64) + ((i as u64) << 8u64))
  }
  cap_mix64(h, m as u64)
}

fn cap_hash_str(s: str, domain: u64) -> u64 {
  let mut h = cap_mix64(0xcbf29ce484222325u64, domain)
  let m = s.len
  for i in 0..m {
    h = cap_mix64(h, (str_byte(s, i) as u64) + ((i as u64) << 8u64))
  }
  cap_mix64(h, m as u64)
}

fn cap_copy_str(s: str) -> tensor<u8>[0] {
  let m = s.len
  let mut out = tensor<u8>[m](0u8)
  for i in 0..m {
    out[i] = str_byte(s, i)
  }
  out
}

fn cap_empty_token() -> CapToken {
  CapToken(0u64, CAP_KIND_NONE, 0u64, 0u64, 0u64)
}

fn cap_perms_subset(req: u64, allowed: u64) -> bool {
  req != 0u64 && (req & allowed) == req
}

pub fn cap_authority_new(seed: u64) -> CapAuthority {
  let cap: usize = 32
  let secret = cap_mix64(seed ^ 0x243f6a8885a308d3u64, 0x13198a2e03707344u64)
  CapAuthority(
    secret,
    tensor<u64>[cap](0u64),
    tensor<u64>[cap](0u64),
    tensor<u64>[cap](0u64),
    tensor<u64>[cap](0u64),
    tensor<u64>[cap](0u64),
    tensor<u64>[cap](0u64),
    tensor<u8>[cap](0u8),
    0,
    cap,
    1u64,
    0,
  )
}

fn cap_reserve(auth: &mut CapAuthority, need: usize) {
  if need <= auth.cap {
    return
  }
  let mut ncap = if auth.cap < 32 { 32 } else { auth.cap }
  while ncap < need {
    ncap = ncap * 2
  }
  let mut nid = tensor<u64>[ncap](0u64)
  let mut np = tensor<u64>[ncap](0u64)
  let mut nk = tensor<u64>[ncap](0u64)
  let mut nperm = tensor<u64>[ncap](0u64)
  let mut nsh = tensor<u64>[ncap](0u64)
  let mut ntag = tensor<u64>[ncap](0u64)
  let mut nst = tensor<u8>[ncap](0u8)

  let oid = auth.slot_id.as_flat()
  let op = auth.slot_parent.as_flat()
  let ok = auth.slot_kind.as_flat()
  let operm = auth.slot_perms.as_flat()
  let osh = auth.slot_scope_hash.as_flat()
  let otag = auth.slot_tag.as_flat()
  let ost = auth.slot_state.as_flat()

  for i in 0..auth.n {
    nid[i] = oid[i]
    np[i] = op[i]
    nk[i] = ok[i]
    nperm[i] = operm[i]
    nsh[i] = osh[i]
    ntag[i] = otag[i]
    nst[i] = ost[i]
  }
  auth.slot_id = nid
  auth.slot_parent = np
  auth.slot_kind = nk
  auth.slot_perms = nperm
  auth.slot_scope_hash = nsh
  auth.slot_tag = ntag
  auth.slot_state = nst
  auth.cap = ncap
}

fn cap_find_slot(auth: &CapAuthority, id: u64) -> usize {
  if id == 0u64 {
    return auth.n
  }
  let ids = auth.slot_id.as_flat()
  for i in 0..auth.n {
    if ids[i] == id {
      return i
    }
  }
  auth.n
}

fn cap_mint_slot(
  auth: &mut CapAuthority,
  parent_id: u64,
  kind: u64,
  perms: u64,
  scope_hash: u64,
) -> CapToken {
  cap_reserve(auth, auth.n + 1)
  let idx = auth.n
  auth.n = idx + 1
  let id = auth.next_id
  auth.next_id = id + 1u64
  let tag = cap_compute_tag(auth.secret, id, kind, perms, scope_hash)

  let mut fid = auth.slot_id.as_flat_mut()
  fid[idx] = id
  let mut fp = auth.slot_parent.as_flat_mut()
  fp[idx] = parent_id
  let mut fk = auth.slot_kind.as_flat_mut()
  fk[idx] = kind
  let mut fperm = auth.slot_perms.as_flat_mut()
  fperm[idx] = perms
  let mut fsh = auth.slot_scope_hash.as_flat_mut()
  fsh[idx] = scope_hash
  let mut ftag = auth.slot_tag.as_flat_mut()
  ftag[idx] = tag
  let mut fst = auth.slot_state.as_flat_mut()
  fst[idx] = CAP_STATE_LIVE

  CapToken(id, kind, perms, scope_hash, tag)
}

// Verify that a CapToken was genuinely minted by this authority, has not been
// tampered with (permissions/scope/kind), and has not been revoked/consumed.
pub fn cap_verify_token(auth: &CapAuthority, tok: &CapToken) -> i64 {
  if tok.id == 0u64 || tok.kind == CAP_KIND_NONE {
    return CAP_ERR_FORGED
  }
  let expected_tag = cap_compute_tag(auth.secret, tok.id, tok.kind, tok.perms, tok.scope_hash)
  if expected_tag != tok.tag {
    return CAP_ERR_FORGED
  }
  let idx = cap_find_slot(auth, tok.id)
  if idx >= auth.n {
    return CAP_ERR_FORGED
  }
  let sk = auth.slot_kind.as_flat()
  let sp = auth.slot_perms.as_flat()
  let sh = auth.slot_scope_hash.as_flat()
  let st = auth.slot_tag.as_flat()
  let state = auth.slot_state.as_flat()

  if sk[idx] != tok.kind || sp[idx] != tok.perms || sh[idx] != tok.scope_hash || st[idx] != tok.tag {
    return CAP_ERR_FORGED
  }
  if state[idx] == CAP_STATE_REVOKED {
    return CAP_ERR_REVOKED
  }
  if state[idx] == CAP_STATE_CONSUMED || state[idx] == CAP_STATE_RELEASED {
    return CAP_ERR_DOUBLE_USE
  }
  if state[idx] != CAP_STATE_LIVE {
    return CAP_ERR_FORGED
  }
  CAP_OK
}

// Revoke a capability token and cascade revocation to every attenuated descendant.
pub fn cap_revoke(auth: &mut CapAuthority, tok: &CapToken) -> i64 {
  let vc = cap_verify_token(auth, tok)
  if vc != CAP_OK {
    return vc
  }
  let root_idx = cap_find_slot(auth, tok.id)
  if root_idx >= auth.n {
    return CAP_ERR_FORGED
  }
  let n = auth.n
  let mut queue = tensor<u64>[n](0u64)
  let mut qh: usize = 0
  let mut qt: usize = 0
  queue[qt] = tok.id
  qt += 1

  while qh < qt {
    let cur_id = queue[qh]
    qh += 1
    let idx = cap_find_slot(auth, cur_id)
    if idx < auth.n {
      let st = auth.slot_state.as_flat()
      let sk = auth.slot_kind.as_flat()
      let was_live_lease = st[idx] == CAP_STATE_LIVE && sk[idx] == CAP_KIND_LEASE
      if was_live_lease && auth.active_leases > 0 {
        auth.active_leases = auth.active_leases - 1
      }
      let mut stm = auth.slot_state.as_flat_mut()
      stm[idx] = CAP_STATE_REVOKED
    }
    let parents = auth.slot_parent.as_flat()
    let ids = auth.slot_id.as_flat()
    let states = auth.slot_state.as_flat()
    for i in 0..auth.n {
      if parents[i] == cur_id && states[i] == CAP_STATE_LIVE && qt < n {
        queue[qt] = ids[i]
        qt += 1
      }
    }
  }
  CAP_OK
}

// Strict canonical POSIX path validator: must start with '/', forbid NUL, '\\',
// empty segments '//', '.' and '..' traversal segments.
fn cap_is_safe_abs_path(s: str) -> bool {
  let m = s.len
  if m == 0 {
    return false
  }
  if str_byte(s, 0) != ('/' as u8) {
    return false
  }
  if m == 1 {
    return true
  }
  // Reject trailing slash on non-root path so prefix comparison is canonical.
  if str_byte(s, m - 1) == ('/' as u8) {
    return false
  }
  let mut seg_start: usize = 1
  for i in 1..m {
    let b = str_byte(s, i)
    if b == 0u8 || b == ('\\' as u8) {
      return false
    }
    if b == ('/' as u8) {
      let seg_len = i - seg_start
      if seg_len == 0 {
        return false
      }
      if seg_len == 1 && str_byte(s, seg_start) == ('.' as u8) {
        return false
      }
      let is_dotdot = seg_len == 2 && str_byte(s, seg_start) == ('.' as u8) && str_byte(s, seg_start + 1) == ('.' as u8)
      if is_dotdot {
        return false
      }
      seg_start = i + 1
    }
  }
  let tail_len = m - seg_start
  if tail_len == 0 {
    return false
  }
  if tail_len == 1 && str_byte(s, seg_start) == ('.' as u8) {
    return false
  }
  let tail_dotdot = tail_len == 2 && str_byte(s, seg_start) == ('.' as u8) && str_byte(s, seg_start + 1) == ('.' as u8)
  if tail_dotdot {
    return false
  }
  true
}

// True iff `candidate` is equal to `prefix` or a strict slash-delimited child of `prefix`.
fn cap_path_within(prefix: &[u8], prefix_len: usize, candidate: str) -> bool {
  if !cap_is_safe_abs_path(candidate) {
    return false
  }
  if prefix_len == 0 || prefix_len > prefix.len {
    return false
  }
  let clen = candidate.len
  if prefix_len == 1 && prefix[0] == ('/' as u8) {
    return true
  }
  if clen < prefix_len {
    return false
  }
  for i in 0..prefix_len {
    if str_byte(candidate, i) != prefix[i] {
      return false
    }
  }
  if clen == prefix_len {
    return true
  }
  str_byte(candidate, prefix_len) == ('/' as u8)
}

pub fn cap_mint_fs_root(auth: &mut CapAuthority, root_path: str, perms: u64) -> FsScope {
  if !cap_is_safe_abs_path(root_path) {
    return FsScope(cap_empty_token(), tensor<u8>[0](0u8), 0, CAP_ERR_INVALID_PATH)
  }
  if !cap_perms_subset(perms, CAP_PERM_FS_ALL) {
    return FsScope(cap_empty_token(), tensor<u8>[0](0u8), 0, CAP_ERR_INVALID_SCOPE)
  }
  let sh = cap_hash_str(root_path, 0x4653u64)
  let tok = cap_mint_slot(auth, 0u64, CAP_KIND_FS, perms, sh)
  let buf = cap_copy_str(root_path)
  FsScope(tok, buf, root_path.len, CAP_OK)
}

pub fn cap_attenuate_fs(
  auth: &mut CapAuthority,
  parent: &FsScope,
  sub_path: str,
  perms: u64,
) -> FsScope {
  let vc = cap_verify_token(auth, &parent.tok)
  if vc != CAP_OK {
    return FsScope(cap_empty_token(), tensor<u8>[0](0u8), 0, vc)
  }
  if parent.tok.kind != CAP_KIND_FS {
    return FsScope(cap_empty_token(), tensor<u8>[0](0u8), 0, CAP_ERR_WRONG_KIND)
  }
  // Verify parent prefix bytes and length match its authority-sealed scope_hash.
  if parent.prefix_len != parent.prefix.len {
    return FsScope(cap_empty_token(), tensor<u8>[0](0u8), 0, CAP_ERR_FORGED)
  }
  let p_hash = cap_hash_bytes(parent.prefix.as_flat(), parent.prefix_len, 0x4653u64)
  if p_hash != parent.tok.scope_hash {
    return FsScope(cap_empty_token(), tensor<u8>[0](0u8), 0, CAP_ERR_FORGED)
  }
  // Enforce monotonic permission attenuation (no escalation).
  if !cap_perms_subset(perms, parent.tok.perms) {
    return FsScope(cap_empty_token(), tensor<u8>[0](0u8), 0, CAP_ERR_ESCALATION)
  }
  if !cap_is_safe_abs_path(sub_path) {
    return FsScope(cap_empty_token(), tensor<u8>[0](0u8), 0, CAP_ERR_INVALID_PATH)
  }
  if !cap_path_within(parent.prefix.as_flat(), parent.prefix_len, sub_path) {
    return FsScope(cap_empty_token(), tensor<u8>[0](0u8), 0, CAP_ERR_SCOPE_DENIED)
  }
  let sh = cap_hash_str(sub_path, 0x4653u64)
  let tok = cap_mint_slot(auth, parent.tok.id, CAP_KIND_FS, perms, sh)
  let buf = cap_copy_str(sub_path)
  FsScope(tok, buf, sub_path.len, CAP_OK)
}

pub fn cap_fs_check(auth: &CapAuthority, scope: &FsScope, path: str, req_perms: u64) -> i64 {
  let vc = cap_verify_token(auth, &scope.tok)
  if vc != CAP_OK {
    return vc
  }
  if scope.tok.kind != CAP_KIND_FS {
    return CAP_ERR_WRONG_KIND
  }
  if scope.prefix_len != scope.prefix.len {
    return CAP_ERR_FORGED
  }
  let sh = cap_hash_bytes(scope.prefix.as_flat(), scope.prefix_len, 0x4653u64)
  if sh != scope.tok.scope_hash {
    return CAP_ERR_FORGED
  }
  if !cap_perms_subset(req_perms, scope.tok.perms) {
    return CAP_ERR_ESCALATION
  }
  if !cap_is_safe_abs_path(path) {
    return CAP_ERR_INVALID_PATH
  }
  if !cap_path_within(scope.prefix.as_flat(), scope.prefix_len, path) {
    return CAP_ERR_SCOPE_DENIED
  }
  CAP_OK
}

fn cap_net_scope_hash(host: str, port_lo: i64, port_hi: i64) -> u64 {
  let mut h = cap_hash_str(host, 0x4e4554u64)
  h = cap_mix64(h, port_lo as u64)
  cap_mix64(h, port_hi as u64)
}

fn cap_net_scope_hash_bytes(host: &[u8], host_len: usize, port_lo: i64, port_hi: i64) -> u64 {
  let mut h = cap_hash_bytes(host, host_len, 0x4e4554u64)
  h = cap_mix64(h, port_lo as u64)
  cap_mix64(h, port_hi as u64)
}

fn cap_is_valid_host(host: str) -> bool {
  let m = host.len
  if m == 0 || m > 253 {
    return false
  }
  let first = str_byte(host, 0)
  let last = str_byte(host, m - 1)
  if first == ('.' as u8) || first == ('-' as u8) || last == ('.' as u8) || last == ('-' as u8) {
    return false
  }
  let mut prev: u8 = 0u8
  for i in 0..m {
    let b = str_byte(host, i)
    let is_lo = b >= ('a' as u8) && b <= ('z' as u8)
    let is_dig = b >= ('0' as u8) && b <= ('9' as u8)
    let is_sym = b == ('.' as u8) || b == ('-' as u8)
    let is_star = i == 0 && b == ('*' as u8)
    if !is_lo && !is_dig && !is_sym && !is_star {
      return false
    }
    if b == ('.' as u8) && prev == ('.' as u8) {
      return false
    }
    prev = b
  }
  if first == ('*' as u8) {
    if m < 4 || str_byte(host, 1) != ('.' as u8) || str_byte(host, 2) == ('.' as u8) {
      return false
    }
  }
  true
}

// Host containment: exact match, or wildcard `*.domain` matches `sub.domain`.
fn cap_host_within(parent: &[u8], plen: usize, child: str) -> bool {
  if !cap_is_valid_host(child) || plen == 0 || plen > parent.len {
    return false
  }
  let clen = child.len
  if plen >= 3 && parent[0] == ('*' as u8) && parent[1] == ('.' as u8) {
    let suf_len = plen - 1
    if clen <= suf_len {
      return false
    }
    let start = clen - suf_len
    for i in 0..suf_len {
      if str_byte(child, start + i) != parent[1 + i] {
        return false
      }
    }
    return true
  }
  if clen != plen {
    return false
  }
  for i in 0..plen {
    if str_byte(child, i) != parent[i] {
      return false
    }
  }
  true
}

pub fn cap_mint_net_root(
  auth: &mut CapAuthority,
  host: str,
  port_lo: i64,
  port_hi: i64,
  perms: u64,
) -> NetScope {
  if !cap_is_valid_host(host) || port_lo < 1 || port_hi > 65535 || port_lo > port_hi {
    return NetScope(cap_empty_token(), tensor<u8>[0](0u8), 0, 0, 0, CAP_ERR_INVALID_SCOPE)
  }
  if !cap_perms_subset(perms, CAP_PERM_NET_ALL) {
    return NetScope(cap_empty_token(), tensor<u8>[0](0u8), 0, 0, 0, CAP_ERR_INVALID_SCOPE)
  }
  let sh = cap_net_scope_hash(host, port_lo, port_hi)
  let tok = cap_mint_slot(auth, 0u64, CAP_KIND_NET, perms, sh)
  let buf = cap_copy_str(host)
  NetScope(tok, buf, host.len, port_lo, port_hi, CAP_OK)
}

pub fn cap_attenuate_net(
  auth: &mut CapAuthority,
  parent: &NetScope,
  host: str,
  port_lo: i64,
  port_hi: i64,
  perms: u64,
) -> NetScope {
  let vc = cap_verify_token(auth, &parent.tok)
  if vc != CAP_OK {
    return NetScope(cap_empty_token(), tensor<u8>[0](0u8), 0, 0, 0, vc)
  }
  if parent.tok.kind != CAP_KIND_NET {
    return NetScope(cap_empty_token(), tensor<u8>[0](0u8), 0, 0, 0, CAP_ERR_WRONG_KIND)
  }
  if parent.host_len != parent.host.len {
    return NetScope(cap_empty_token(), tensor<u8>[0](0u8), 0, 0, 0, CAP_ERR_FORGED)
  }
  let ph = cap_net_scope_hash_bytes(parent.host.as_flat(), parent.host_len, parent.port_lo, parent.port_hi)
  if ph != parent.tok.scope_hash {
    return NetScope(cap_empty_token(), tensor<u8>[0](0u8), 0, 0, 0, CAP_ERR_FORGED)
  }
  if !cap_perms_subset(perms, parent.tok.perms) {
    return NetScope(cap_empty_token(), tensor<u8>[0](0u8), 0, 0, 0, CAP_ERR_ESCALATION)
  }
  if port_lo < parent.port_lo || port_hi > parent.port_hi || port_lo > port_hi {
    return NetScope(cap_empty_token(), tensor<u8>[0](0u8), 0, 0, 0, CAP_ERR_SCOPE_DENIED)
  }
  if !cap_host_within(parent.host.as_flat(), parent.host_len, host) {
    return NetScope(cap_empty_token(), tensor<u8>[0](0u8), 0, 0, 0, CAP_ERR_SCOPE_DENIED)
  }
  let sh = cap_net_scope_hash(host, port_lo, port_hi)
  let tok = cap_mint_slot(auth, parent.tok.id, CAP_KIND_NET, perms, sh)
  let buf = cap_copy_str(host)
  NetScope(tok, buf, host.len, port_lo, port_hi, CAP_OK)
}

pub fn cap_net_check(
  auth: &CapAuthority,
  scope: &NetScope,
  host: str,
  port: i64,
  req_perms: u64,
) -> i64 {
  let vc = cap_verify_token(auth, &scope.tok)
  if vc != CAP_OK {
    return vc
  }
  if scope.tok.kind != CAP_KIND_NET {
    return CAP_ERR_WRONG_KIND
  }
  if scope.host_len != scope.host.len {
    return CAP_ERR_FORGED
  }
  let sh = cap_net_scope_hash_bytes(scope.host.as_flat(), scope.host_len, scope.port_lo, scope.port_hi)
  if sh != scope.tok.scope_hash {
    return CAP_ERR_FORGED
  }
  if !cap_perms_subset(req_perms, scope.tok.perms) {
    return CAP_ERR_ESCALATION
  }
  if port < scope.port_lo || port > scope.port_hi {
    return CAP_ERR_SCOPE_DENIED
  }
  if !cap_host_within(scope.host.as_flat(), scope.host_len, host) {
    return CAP_ERR_SCOPE_DENIED
  }
  CAP_OK
}

// Acquire a single-use linear lease backed by an unrevoked capability token.
pub fn cap_acquire_lease(
  auth: &mut CapAuthority,
  parent_tok: &CapToken,
  resource_id: u64,
) -> LinearLease {
  let vc = cap_verify_token(auth, parent_tok)
  if vc != CAP_OK {
    return LinearLease(cap_empty_token(), resource_id, true, vc)
  }
  if parent_tok.kind != CAP_KIND_FS && parent_tok.kind != CAP_KIND_NET {
    return LinearLease(cap_empty_token(), resource_id, true, CAP_ERR_WRONG_KIND)
  }
  let sh = cap_mix64(parent_tok.scope_hash, resource_id)
  let tok = cap_mint_slot(auth, parent_tok.id, CAP_KIND_LEASE, parent_tok.perms, sh)
  auth.active_leases = auth.active_leases + 1
  LinearLease(tok, resource_id, false, CAP_OK)
}

fn cap_close_lease(auth: &mut CapAuthority, lease: &mut LinearLease, next_state: u8) -> i64 {
  if lease.tok.kind != CAP_KIND_LEASE {
    return CAP_ERR_FORGED
  }
  let expected_tag = cap_compute_tag(
    auth.secret,
    lease.tok.id,
    lease.tok.kind,
    lease.tok.perms,
    lease.tok.scope_hash,
  )
  if expected_tag != lease.tok.tag {
    return CAP_ERR_FORGED
  }
  let idx = cap_find_slot(auth, lease.tok.id)
  if idx >= auth.n {
    return CAP_ERR_FORGED
  }
  let st = auth.slot_state.as_flat()
  let cur_state = st[idx]
  if cur_state == CAP_STATE_REVOKED {
    lease.consumed = true
    return CAP_ERR_REVOKED
  }
  if lease.consumed || cur_state != CAP_STATE_LIVE {
    lease.consumed = true
    return CAP_ERR_DOUBLE_USE
  }
  let mut stm = auth.slot_state.as_flat_mut()
  stm[idx] = next_state
  lease.consumed = true
  if auth.active_leases > 0 {
    auth.active_leases = auth.active_leases - 1
  }
  CAP_OK
}

// Consume a linear lease exactly once. Fail-closed on forged, revoked, or double-use.
pub fn cap_lease_consume(auth: &mut CapAuthority, lease: &mut LinearLease) -> i64 {
  cap_close_lease(auth, lease, CAP_STATE_CONSUMED)
}

// Release a linear lease explicitly without performing the action. Fail-closed on double-release.
pub fn cap_lease_release(auth: &mut CapAuthority, lease: &mut LinearLease) -> i64 {
  cap_close_lease(auth, lease, CAP_STATE_RELEASED)
}

pub fn cap_lease_is_active(auth: &CapAuthority, lease: &LinearLease) -> bool {
  if lease.consumed {
    return false
  }
  cap_verify_token(auth, &lease.tok) == CAP_OK
}

pub fn cap_active_lease_count(auth: &CapAuthority) -> usize {
  auth.active_leases
}

// Linear obligation audit at scope boundary: fails closed if any LinearLease
// was dropped without explicit consume or release.
pub fn cap_audit_all_closed(auth: &CapAuthority) -> i64 {
  if auth.active_leases > 0 {
    return CAP_ERR_UNCONSUMED
  }
  let states = auth.slot_state.as_flat()
  let kinds = auth.slot_kind.as_flat()
  for i in 0..auth.n {
    if kinds[i] == CAP_KIND_LEASE && states[i] == CAP_STATE_LIVE {
      return CAP_ERR_UNCONSUMED
    }
  }
  CAP_OK
}
