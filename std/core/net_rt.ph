// Audited OS-boundary adapters for POSIX IPv4 TCP sockets and kqueue polling (macOS ARM64).
//
// Replaces unguarded socket/setsockopt/getsockopt/bind/listen/accept/connect/recv/send/
// __fcntl/kqueue/kevent calls across apps/phase_lb.
// Every extern "C" call is strictly confined to explicit `unsafe { ... }` blocks.
// Public signatures expose zero raw pointers (only slices, fds, and scalars).

extern "C" {
  fn socket(domain: i32, ty: i32, proto: i32) -> i32;
  fn setsockopt(fd: i32, level: i32, optname: i32, optval: *u8, optlen: u32) -> i32;
  fn getsockopt(fd: i32, level: i32, optname: i32, optval: *mut u8, optlen: *mut u32) -> i32;
  fn getsockname(fd: i32, addr: *mut u8, addrlen: *mut u32) -> i32;
  fn bind(fd: i32, addr: *u8, addrlen: u32) -> i32;
  fn listen(fd: i32, backlog: i32) -> i32;
  fn accept(fd: i32, addr: *mut u8, addrlen: *mut u32) -> i32;
  fn connect(fd: i32, addr: *u8, addrlen: u32) -> i32;
  fn recv(fd: i32, buf: *mut u8, len: usize, flags: i32) -> i64;
  fn send(fd: i32, buf: *u8, len: usize, flags: i32) -> i64;
  fn close(fd: i32) -> i32;
  fn __fcntl(fd: i32, cmd: i32, arg: i64) -> i32;
  fn kqueue() -> i32;
  fn kevent(kq: i32, changelist: *u8, nchanges: i32, eventlist: *mut u8, nevents: i32, timeout: *u8) -> i32;
  fn __error() -> *mut i32;
  fn getaddrinfo(node: *u8, service: *u8, hints: *u8, res: *mut u64) -> i32;
  fn freeaddrinfo(res: *mut u8) -> ();
}

// macOS ARM64 ABI constants (verified against system headers)
const RT_AF_INET: i32 = 2i32;
const RT_AF_INET6: i32 = 30i32;
const RT_SOCK_STREAM: i32 = 1i32;
const RT_SOCK_DGRAM: i32 = 2i32;
const RT_SOL_SOCKET: i32 = 65535i32;
const RT_SO_REUSEADDR: i32 = 4i32;
const RT_SO_REUSEPORT: i32 = 512i32;
const RT_SO_RCVTIMEO: i32 = 4102i32;
const RT_SO_SNDTIMEO: i32 = 4101i32;
const RT_SO_NOSIGPIPE: i32 = 4130i32;
const RT_SO_ERROR: i32 = 4103i32;
const RT_IPPROTO_TCP: i32 = 6i32;
const RT_TCP_NODELAY: i32 = 1i32;
const RT_F_GETFL: i32 = 3i32;
const RT_F_SETFL: i32 = 4i32;
const RT_O_NONBLOCK: i32 = 4i32;
const RT_EINPROGRESS: i32 = 36i32;

const RT_EVFILT_READ: u16 = 65535u16;
const RT_EVFILT_WRITE: u16 = 65534u16;
const RT_EV_ADD: u16 = 1u16;
const RT_EV_DELETE: u16 = 2u16;
const RT_EV_ENABLE: u16 = 4u16;
const RT_EV_ONESHOT: u16 = 16u16;
const RT_EV_EOF: u16 = 32768u16;
const RT_EV_ERROR: u16 = 16384u16;

const RT_POLL_READ: i32 = 1i32;
const RT_POLL_WRITE: i32 = 2i32;
const RT_POLL_EOF: i32 = 4i32;
const RT_POLL_ERR: i32 = 8i32;

fn last_errno() -> i32 {
  let mut e: i32 = 0i32
  unsafe {
    let ep: *mut i32 = __error()
    if (ep as usize) != 0usize {
      e = *ep
    }
  }
  e
}

fn parse_ipv4_octets(addr: &[u8], out4: &mut [u8]) -> bool {
  let n: usize = addr.len()
  if n < 7usize || n > 15usize || out4.len() < 4usize {
    return false
  }
  let mut oct: usize = 0usize
  let mut val: u32 = 0u32
  let mut digits: usize = 0usize
  for i in 0usize..n {
    let b: u8 = addr[i]
    if b == 46u8 {
      if digits == 0usize || oct >= 3usize || val > 255u32 {
        return false
      }
      out4[oct] = val as u8
      oct = oct + 1usize
      val = 0u32
      digits = 0usize
    } else if b >= 48u8 && b <= 57u8 {
      if digits >= 3usize {
        return false
      }
      val = val * 10u32 + ((b - 48u8) as u32)
      digits = digits + 1usize
    } else {
      return false
    }
  }
  if oct != 3usize || digits == 0usize || val > 255u32 {
    return false
  }
  out4[3usize] = val as u8
  true
}

fn build_sockaddr_in(addr: &[u8], port: i32, out16: &mut [u8]) -> bool {
  if port < 0i32 || port > 65535i32 || out16.len() < 16usize {
    return false
  }
  let mut ip4 = tensor<u8>[4usize](0u8)
  if !parse_ipv4_octets(addr, ip4.as_flat_mut()) {
    return false
  }
  for i in 0usize..16usize {
    out16[i] = 0u8
  }
  out16[0usize] = 16u8
  out16[1usize] = RT_AF_INET as u8
  let p: u32 = port as u32
  out16[2usize] = ((p >> 8u32) & 255u32) as u8
  out16[3usize] = (p & 255u32) as u8
  out16[4usize] = ip4[0usize]
  out16[5usize] = ip4[1usize]
  out16[6usize] = ip4[2usize]
  out16[7usize] = ip4[3usize]
  true
}

fn write_u16_le(buf: &mut [u8], off: usize, v: u16) -> () {
  buf[off] = (v & 255u16) as u8
  buf[off + 1usize] = ((v >> 8u16) & 255u16) as u8
}

fn write_u64_le(buf: &mut [u8], off: usize, v: u64) -> () {
  for i in 0usize..8usize {
    buf[off + i] = ((v >> ((i * 8usize) as u64)) & 255u64) as u8
  }
}

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
  (buf[off] as u16) | ((buf[off + 1usize] as u16) << 8u16)
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
  let mut v: u64 = 0u64
  for i in 0usize..8usize {
    v = v | ((buf[off + i] as u64) << ((i * 8usize) as u64))
  }
  v
}

pub fn rt_sock_close(fd: i32) -> i32 {
  if fd < 0i32 {
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = close(fd)
  }
  rc
}

pub fn rt_sock_set_reuseaddr(fd: i32) -> i32 {
  if fd < 0i32 {
    return -1i32
  }
  let mut one = tensor<u8>[4usize](0u8)
  one[0usize] = 1u8
  let mut rc: i32 = -1i32
  unsafe {
    rc = setsockopt(fd, RT_SOL_SOCKET, RT_SO_REUSEADDR, &one[0usize] as *u8, 4u32)
  }
  rc
}

pub fn rt_sock_set_nodelay(fd: i32) -> i32 {
  if fd < 0i32 {
    return -1i32
  }
  let mut one = tensor<u8>[4usize](0u8)
  one[0usize] = 1u8
  let mut rc: i32 = -1i32
  unsafe {
    rc = setsockopt(fd, RT_IPPROTO_TCP, RT_TCP_NODELAY, &one[0usize] as *u8, 4u32)
  }
  rc
}

pub fn rt_sock_set_nonblock(fd: i32, on: bool) -> i32 {
  if fd < 0i32 {
    return -1i32
  }
  let mut fl: i32 = -1i32
  unsafe {
    fl = __fcntl(fd, RT_F_GETFL, 0i64)
  }
  if fl < 0i32 {
    return -1i32
  }
  let nfl: i32 = if on { fl | RT_O_NONBLOCK } else { fl & (!RT_O_NONBLOCK) }
  let mut rc: i32 = -1i32
  unsafe {
    rc = __fcntl(fd, RT_F_SETFL, nfl as i64)
  }
  rc
}

pub fn rt_sock_get_error(fd: i32) -> i32 {
  if fd < 0i32 {
    return -1i32
  }
  let mut val = tensor<i32>[1usize](0i32)
  let mut len = tensor<u32>[1usize](4u32)
  let mut rc: i32 = -1i32
  unsafe {
    rc = getsockopt(fd, RT_SOL_SOCKET, RT_SO_ERROR, (&mut val[0usize] as *mut i32) as *mut u8, &mut len[0usize] as *mut u32)
  }
  if rc != 0i32 {
    return -1i32
  }
  val[0usize]
}

pub fn rt_sock_local_port(fd: i32) -> i32 {
  if fd < 0i32 {
    return -1i32
  }
  let mut sa = tensor<u8>[16usize](0u8)
  let mut len = tensor<u32>[1usize](16u32)
  let mut rc: i32 = -1i32
  unsafe {
    rc = getsockname(fd, &mut sa[0usize] as *mut u8, &mut len[0usize] as *mut u32)
  }
  if rc != 0i32 {
    return -1i32
  }
  ((sa[2usize] as i32) << 8i32) | (sa[3usize] as i32)
}

pub fn rt_tcp_listen_ipv4_opts(addr: &[u8], port: i32, backlog: i32, reuseport: bool, nosigpipe: bool, nonblock: bool) -> i32 {
  if backlog <= 0i32 {
    return -1i32
  }
  let mut sa = tensor<u8>[16usize](0u8)
  if !build_sockaddr_in(addr, port, sa.as_flat_mut()) {
    return -1i32
  }
  let mut fd: i32 = -1i32
  unsafe {
    fd = socket(RT_AF_INET, RT_SOCK_STREAM, 0i32)
  }
  if fd < 0i32 {
    return -1i32
  }
  let _r = rt_sock_set_reuseaddr(fd)
  if reuseport {
    let _rp = rt_sock_set_reuseport(fd)
  }
  if nosigpipe {
    let _ns = rt_sock_set_nosigpipe(fd)
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = bind(fd, &sa[0usize] as *u8, 16u32)
  }
  if rc != 0i32 {
    let _c = rt_sock_close(fd)
    return -1i32
  }
  unsafe {
    rc = listen(fd, backlog)
  }
  if rc != 0i32 {
    let _c = rt_sock_close(fd)
    return -1i32
  }
  if nonblock {
    if rt_sock_set_nonblock(fd, true) != 0i32 {
      let _c = rt_sock_close(fd)
      return -1i32
    }
  }
  fd
}

pub fn rt_tcp_listen_ipv4(addr: &[u8], port: i32, backlog: i32) -> i32 {
  rt_tcp_listen_ipv4_opts(addr, port, backlog, false, false, false)
}

pub fn rt_tcp_accept(lfd: i32) -> i32 {
  if lfd < 0i32 {
    return -1i32
  }
  let mut sa = tensor<u8>[16usize](0u8)
  let mut len = tensor<u32>[1usize](16u32)
  let mut cfd: i32 = -1i32
  unsafe {
    cfd = accept(lfd, &mut sa[0usize] as *mut u8, &mut len[0usize] as *mut u32)
  }
  cfd
}

pub fn rt_tcp_connect_ipv4(addr: &[u8], port: i32) -> i32 {
  if port <= 0i32 {
    return -1i32
  }
  let mut sa = tensor<u8>[16usize](0u8)
  if !build_sockaddr_in(addr, port, sa.as_flat_mut()) {
    return -1i32
  }
  let mut fd: i32 = -1i32
  unsafe {
    fd = socket(RT_AF_INET, RT_SOCK_STREAM, 0i32)
  }
  if fd < 0i32 {
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = connect(fd, &sa[0usize] as *u8, 16u32)
  }
  if rc != 0i32 {
    let _c = rt_sock_close(fd)
    return -1i32
  }
  fd
}

// Opens a non-blocking TCP connection. Returns fd >= 0 if connected immediately or EINPROGRESS.
pub fn rt_tcp_connect_ipv4_nonblock(addr: &[u8], port: i32) -> i32 {
  if port <= 0i32 {
    return -1i32
  }
  let mut sa = tensor<u8>[16usize](0u8)
  if !build_sockaddr_in(addr, port, sa.as_flat_mut()) {
    return -1i32
  }
  let mut fd: i32 = -1i32
  unsafe {
    fd = socket(RT_AF_INET, RT_SOCK_STREAM, 0i32)
  }
  if fd < 0i32 {
    return -1i32
  }
  if rt_sock_set_nonblock(fd, true) != 0i32 {
    let _c = rt_sock_close(fd)
    return -1i32
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = connect(fd, &sa[0usize] as *u8, 16u32)
  }
  if rc != 0i32 {
    let err: i32 = last_errno()
    if err != RT_EINPROGRESS {
      let _c = rt_sock_close(fd)
      return -1i32
    }
  }
  fd
}

pub fn rt_tcp_send_off(fd: i32, data: &[u8], off: usize, len: usize, flags: i32) -> i64 {
  if fd < 0i32 || off > data.len() || len > data.len() - off {
    return -1i64
  }
  if len == 0usize {
    return 0i64
  }
  let mut sent: i64 = -1i64
  unsafe {
    sent = send(fd, &data[off] as *u8, len, flags)
  }
  sent
}

pub fn rt_tcp_send(fd: i32, data: &[u8], len: usize, flags: i32) -> i64 {
  rt_tcp_send_off(fd, data, 0usize, len, flags)
}

pub fn rt_tcp_recv_off(fd: i32, out: &mut [u8], off: usize, max_len: usize, flags: i32) -> i64 {
  if fd < 0i32 || off > out.len() || max_len > out.len() - off {
    return -1i64
  }
  if max_len == 0usize {
    return 0i64
  }
  let mut got: i64 = -1i64
  unsafe {
    got = recv(fd, &mut out[off] as *mut u8, max_len, flags)
  }
  got
}

pub fn rt_tcp_recv(fd: i32, out: &mut [u8], max_len: usize, flags: i32) -> i64 {
  rt_tcp_recv_off(fd, out, 0usize, max_len, flags)
}

pub fn rt_poller_new() -> i32 {
  let mut kq: i32 = -1i32
  unsafe {
    kq = kqueue()
  }
  kq
}

fn kevent_change_one(kq: i32, fd: i32, filter: u16, flags: u16) -> i32 {
  let mut ev = tensor<u8>[32usize](0u8)
  write_u64_le(ev.as_flat_mut(), 0usize, fd as u64)
  write_u16_le(ev.as_flat_mut(), 8usize, filter)
  write_u16_le(ev.as_flat_mut(), 10usize, flags)
  let mut rc: i32 = -1i32
  unsafe {
    let null_ptr: *mut u8 = 0usize as *mut u8
    rc = kevent(kq, &ev[0usize] as *u8, 1i32, null_ptr, 0i32, null_ptr as *u8)
  }
  rc
}

pub fn rt_poller_ctl(kq: i32, fd: i32, events: i32) -> i32 {
  if kq < 0i32 || fd < 0i32 || events <= 0i32 {
    return -1i32
  }
  let mut ok: bool = true
  if (events & RT_POLL_READ) != 0i32 {
    if kevent_change_one(kq, fd, RT_EVFILT_READ, RT_EV_ADD | RT_EV_ENABLE) < 0i32 {
      ok = false
    }
  }
  if (events & RT_POLL_WRITE) != 0i32 {
    if kevent_change_one(kq, fd, RT_EVFILT_WRITE, RT_EV_ADD | RT_EV_ENABLE) < 0i32 {
      ok = false
    }
  }
  if ok { 0i32 } else { -1i32 }
}

pub fn rt_poller_ctl_oneshot(kq: i32, fd: i32, events: i32) -> i32 {
  if kq < 0i32 || fd < 0i32 || events <= 0i32 {
    return -1i32
  }
  let mut ok: bool = true
  if (events & RT_POLL_READ) != 0i32 {
    if kevent_change_one(kq, fd, RT_EVFILT_READ, RT_EV_ADD | RT_EV_ONESHOT) < 0i32 {
      ok = false
    }
  }
  if (events & RT_POLL_WRITE) != 0i32 {
    if kevent_change_one(kq, fd, RT_EVFILT_WRITE, RT_EV_ADD | RT_EV_ONESHOT) < 0i32 {
      ok = false
    }
  }
  if ok { 0i32 } else { -1i32 }
}

pub fn rt_poller_del(kq: i32, fd: i32, events: i32) -> i32 {
  if kq < 0i32 || fd < 0i32 || events <= 0i32 {
    return -1i32
  }
  let mut ok: bool = true
  if (events & RT_POLL_READ) != 0i32 {
    if kevent_change_one(kq, fd, RT_EVFILT_READ, RT_EV_DELETE) < 0i32 {
      ok = false
    }
  }
  if (events & RT_POLL_WRITE) != 0i32 {
    if kevent_change_one(kq, fd, RT_EVFILT_WRITE, RT_EV_DELETE) < 0i32 {
      ok = false
    }
  }
  if ok { 0i32 } else { -1i32 }
}

pub fn rt_poller_wait(kq: i32, out_fds: &mut [i32], out_ev: &mut [i32], timeout_ms: i32) -> i32 {
  if kq < 0i32 {
    return -1i32
  }
  let mut cap: usize = out_fds.len()
  if out_ev.len() < cap {
    cap = out_ev.len()
  }
  if cap == 0usize {
    return -1i32
  }
  if cap > 64usize {
    cap = 64usize
  }
  let mut raw_evs = tensor<u8>[2048usize](0u8)
  let mut ts = tensor<i64>[2usize](0i64)
  let mut n: i32 = -1i32
  unsafe {
    let null_u8: *u8 = 0usize as *u8
    if timeout_ms < 0i32 {
      n = kevent(kq, null_u8, 0i32, &mut raw_evs[0usize] as *mut u8, cap as i32, null_u8)
    } else {
      ts[0usize] = (timeout_ms / 1000i32) as i64
      ts[1usize] = ((timeout_ms % 1000i32) as i64) * 1000000i64
      n = kevent(kq, null_u8, 0i32, &mut raw_evs[0usize] as *mut u8, cap as i32, (&ts[0usize] as *i64) as *u8)
    }
  }
  if n <= 0i32 {
    return n
  }
  let count: usize = n as usize
  for i in 0usize..count {
    let off: usize = i * 32usize
    let ident: u64 = read_u64_le(raw_evs.as_flat(), off)
    let filt: u16 = read_u16_le(raw_evs.as_flat(), off + 8usize)
    let flags: u16 = read_u16_le(raw_evs.as_flat(), off + 10usize)
    let mut mask: i32 = 0i32
    if filt == RT_EVFILT_READ {
      mask = mask | RT_POLL_READ
    }
    if filt == RT_EVFILT_WRITE {
      mask = mask | RT_POLL_WRITE
    }
    if (flags & RT_EV_EOF) != 0u16 {
      mask = mask | RT_POLL_EOF
    }
    if (flags & RT_EV_ERROR) != 0u16 {
      mask = mask | RT_POLL_ERR
    }
    out_fds[i] = ident as i32
    out_ev[i] = mask
  }
  n
}

pub fn rt_sock_set_nosigpipe(fd: i32) -> i32 {
  if fd < 0i32 { return -1i32 }
  let mut one = tensor<u8>[4usize](0u8)
  one[0usize] = 1u8
  let mut rc: i32 = -1i32
  unsafe {
    rc = setsockopt(fd, RT_SOL_SOCKET, RT_SO_NOSIGPIPE, &one[0usize] as *u8, 4u32)
  }
  rc
}

pub fn rt_sock_set_reuseport(fd: i32) -> i32 {
  if fd < 0i32 { return -1i32 }
  let mut one = tensor<u8>[4usize](0u8)
  one[0usize] = 1u8
  let mut rc: i32 = -1i32
  unsafe {
    rc = setsockopt(fd, RT_SOL_SOCKET, RT_SO_REUSEPORT, &one[0usize] as *u8, 4u32)
  }
  rc
}

fn sock_set_timeo_ms(fd: i32, optname: i32, ms: i64) -> i32 {
  if fd < 0i32 || ms < 0i64 { return -1i32 }
  let mut tv = tensor<i64>[2usize](0i64)
  tv[0usize] = ms / 1000i64
  tv[1usize] = (ms % 1000i64) * 1000i64
  let mut rc: i32 = -1i32
  unsafe {
    rc = setsockopt(fd, RT_SOL_SOCKET, optname, (&tv[0usize] as *i64) as *u8, 16u32)
  }
  rc
}

pub fn rt_sock_set_rcvtimeo_ms(fd: i32, ms: i64) -> i32 {
  sock_set_timeo_ms(fd, RT_SO_RCVTIMEO, ms)
}

pub fn rt_sock_set_sndtimeo_ms(fd: i32, ms: i64) -> i32 {
  sock_set_timeo_ms(fd, RT_SO_SNDTIMEO, ms)
}

// Opens a connected IPv4 socket (TCP when is_tcp=true, UDP when is_tcp=false)
// using raw 4-byte network-order address and optional receive timeout in ms.
pub fn rt_sock_connect_ipv4_raw(ip4: &[u8], port: i32, is_tcp: bool, timeout_ms: i64) -> i32 {
  if ip4.len() < 4usize || port <= 0i32 || port > 65535i32 {
    return -1i32
  }
  let stype: i32 = if is_tcp { RT_SOCK_STREAM } else { RT_SOCK_DGRAM }
  let mut fd: i32 = -1i32
  unsafe {
    fd = socket(RT_AF_INET, stype, 0i32)
  }
  if fd < 0i32 {
    return -1i32
  }
  if timeout_ms > 0i64 {
    let _so: i32 = rt_sock_set_rcvtimeo_ms(fd, timeout_ms)
  }
  let mut sa = tensor<u8>[16usize](0u8)
  sa[0usize] = 16u8
  sa[1usize] = 2u8
  sa[2usize] = ((port >> 8i32) & 255i32) as u8
  sa[3usize] = (port & 255i32) as u8
  sa[4usize] = ip4[0usize]
  sa[5usize] = ip4[1usize]
  sa[6usize] = ip4[2usize]
  sa[7usize] = ip4[3usize]
  let mut rc: i32 = -1i32
  unsafe {
    rc = connect(fd, &sa[0usize] as *u8, 16u32)
  }
  if rc != 0i32 {
    let _c = rt_sock_close(fd)
    return -1i32
  }
  fd
}

// Opens a connected IPv6 socket (TCP when is_tcp=true, UDP when is_tcp=false)
// using raw 16-byte network-order address and optional receive timeout in ms.
pub fn rt_sock_connect_ipv6_raw(ip16: &[u8], port: i32, is_tcp: bool, timeout_ms: i64) -> i32 {
  if ip16.len() < 16usize || port <= 0i32 || port > 65535i32 {
    return -1i32
  }
  let stype: i32 = if is_tcp { RT_SOCK_STREAM } else { RT_SOCK_DGRAM }
  let mut fd: i32 = -1i32
  unsafe {
    fd = socket(RT_AF_INET6, stype, 0i32)
  }
  if fd < 0i32 {
    return -1i32
  }
  if timeout_ms > 0i64 {
    let _so: i32 = rt_sock_set_rcvtimeo_ms(fd, timeout_ms)
  }
  let mut sa = tensor<u8>[28usize](0u8)
  sa[0usize] = 28u8
  sa[1usize] = 30u8
  sa[2usize] = ((port >> 8i32) & 255i32) as u8
  sa[3usize] = (port & 255i32) as u8
  for k in 0usize..16usize {
    sa[8usize + k] = ip16[k]
  }
  let mut rc: i32 = -1i32
  unsafe {
    rc = connect(fd, &sa[0usize] as *u8, 28u32)
  }
  if rc != 0i32 {
    let _c = rt_sock_close(fd)
    return -1i32
  }
  fd
}

// Resolves `host` via getaddrinfo(AF_INET, SOCK_STREAM) and connects to `port`.
// Applies `timeout_ms` to both SO_SNDTIMEO and SO_RCVTIMEO when > 0.
// Returns connected socket fd >= 0, or -1 on DNS/connect failure.
pub fn rt_tcp_connect_host(host: &[u8], port: i32, timeout_ms: i64) -> i32 {
  let hlen: usize = host.len()
  if hlen == 0usize || hlen > 255usize || port <= 0i32 || port > 65535i32 {
    return -1i32
  }
  let mut hbuf = tensor<u8>[256usize](0u8)
  for i in 0usize..hlen {
    if host[i] == 0u8 { return -1i32 }
    hbuf[i] = host[i]
  }
  hbuf[hlen] = 0u8
  let mut pbuf = tensor<u8>[16usize](0u8)
  let mut tmp = tensor<u8>[16usize](0u8)
  let mut pv: i32 = port
  let mut pn: usize = 0usize
  while pv > 0i32 && pn < 15usize {
    tmp[pn] = (48i32 + (pv % 10i32)) as u8
    pv = pv / 10i32
    pn = pn + 1usize
  }
  for k in 0usize..pn {
    pbuf[k] = tmp[pn - 1usize - k]
  }
  pbuf[pn] = 0u8
  // macOS ARM64 struct addrinfo (48 bytes): fam=4, stype=8, proto=12, alen=16, addr=32, next=40
  let mut hints = tensor<u8>[48usize](0u8)
  hints[4usize] = 2u8 // AF_INET
  hints[8usize] = 1u8 // SOCK_STREAM
  let mut res_ptr = tensor<u64>[1usize](0u64)
  let mut grc: i32 = -1i32
  unsafe {
    grc = getaddrinfo(&hbuf[0usize] as *u8, &pbuf[0usize] as *u8, &hints[0usize] as *u8, &mut res_ptr[0usize] as *mut u64)
  }
  if grc != 0i32 || res_ptr[0usize] == 0u64 {
    return -1i32
  }
  let mut cur: u64 = res_ptr[0usize]
  let mut out_fd: i32 = -1i32
  while cur != 0u64 {
    let mut ai = tensor<u8>[48usize](0u8)
    unsafe {
      let src_p: *u8 = cur as *u8
      for j in 0usize..48usize {
        ai[j] = src_p[j]
      }
    }
    let fam: i32 = ((ai[4usize] as u32) | ((ai[5usize] as u32) << 8u32) | ((ai[6usize] as u32) << 16u32) | ((ai[7usize] as u32) << 24u32)) as i32
    let stype: i32 = ((ai[8usize] as u32) | ((ai[9usize] as u32) << 8u32) | ((ai[10usize] as u32) << 16u32) | ((ai[11usize] as u32) << 24u32)) as i32
    let proto: i32 = ((ai[12usize] as u32) | ((ai[13usize] as u32) << 8u32) | ((ai[14usize] as u32) << 16u32) | ((ai[15usize] as u32) << 24u32)) as i32
    let alen: u32 = (ai[16usize] as u32) | ((ai[17usize] as u32) << 8u32) | ((ai[18usize] as u32) << 16u32) | ((ai[19usize] as u32) << 24u32)
    let mut aptr: u64 = 0u64
    let mut next_ptr: u64 = 0u64
    for b in 0usize..8usize {
      aptr = aptr | ((ai[32usize + b] as u64) << ((b * 8usize) as u64))
      next_ptr = next_ptr | ((ai[40usize + b] as u64) << ((b * 8usize) as u64))
    }
    if aptr != 0u64 && alen > 0u32 && alen <= 128u32 {
      let mut fd: i32 = -1i32
      unsafe { fd = socket(fam, stype, proto) }
      if fd >= 0i32 {
        if timeout_ms > 0i64 {
          let _s1: i32 = rt_sock_set_sndtimeo_ms(fd, timeout_ms)
          let _s2: i32 = rt_sock_set_rcvtimeo_ms(fd, timeout_ms)
        }
        let mut sa = tensor<u8>[128usize](0u8)
        let mut crc: i32 = -1i32
        unsafe {
          let sap: *u8 = aptr as *u8
          for j in 0usize..(alen as usize) {
            sa[j] = sap[j]
          }
          crc = connect(fd, &sa[0usize] as *u8, alen)
        }
        if crc == 0i32 {
          out_fd = fd
          break
        }
        let _c = rt_sock_close(fd)
      }
    }
    cur = next_ptr
  }
  unsafe {
    freeaddrinfo(res_ptr[0usize] as *mut u8)
  }
  out_fd
}
