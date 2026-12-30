// std/net.ph: Safe IPv4 TCP socket and kqueue poller helpers.
// Zero unsafe, zero extern "C", zero raw pointers.
// Delegates OS boundary calls to audited adapters in std/core/net_rt.ph.

use std::core::net_rt::{
  rt_tcp_listen_ipv4,
  rt_tcp_listen_ipv4_opts,
  rt_tcp_accept,
  rt_tcp_connect_ipv4,
  rt_tcp_connect_ipv4_nonblock,
  rt_sock_connect_ipv4_raw,
  rt_sock_connect_ipv6_raw,
  rt_tcp_connect_host,
  rt_tcp_send,
  rt_tcp_send_off,
  rt_tcp_recv,
  rt_tcp_recv_off,
  rt_sock_close,
  rt_sock_set_nonblock,
  rt_sock_set_reuseaddr,
  rt_sock_set_reuseport,
  rt_sock_set_nosigpipe,
  rt_sock_set_rcvtimeo_ms,
  rt_sock_set_sndtimeo_ms,
  rt_sock_set_nodelay,
  rt_sock_get_error,
  rt_sock_local_port,
  rt_poller_new,
  rt_poller_ctl,
  rt_poller_ctl_oneshot,
  rt_poller_del,
  rt_poller_wait
};

pub fn poll_ev_read() -> i32 { 1i32 }
pub fn poll_ev_write() -> i32 { 2i32 }
pub fn poll_ev_eof() -> i32 { 4i32 }
pub fn poll_ev_err() -> i32 { 8i32 }

pub fn tcp_listen_ipv4(addr: &[u8], port: i32, backlog: i32) -> i32 {
  rt_tcp_listen_ipv4(addr, port, backlog)
}

pub fn tcp_listen_ipv4_opts(addr: &[u8], port: i32, backlog: i32, reuseport: bool, nosigpipe: bool, nonblock: bool) -> i32 {
  rt_tcp_listen_ipv4_opts(addr, port, backlog, reuseport, nosigpipe, nonblock)
}

pub fn tcp_accept(lfd: i32) -> i32 {
  rt_tcp_accept(lfd)
}

pub fn tcp_connect_ipv4(addr: &[u8], port: i32) -> i32 {
  rt_tcp_connect_ipv4(addr, port)
}

pub fn tcp_connect_ipv4_nonblock(addr: &[u8], port: i32) -> i32 {
  rt_tcp_connect_ipv4_nonblock(addr, port)
}

pub fn sock_connect_ipv4_raw(ip4: &[u8], port: i32, is_tcp: bool, timeout_ms: i64) -> i32 {
  rt_sock_connect_ipv4_raw(ip4, port, is_tcp, timeout_ms)
}

pub fn sock_connect_ipv6_raw(ip16: &[u8], port: i32, is_tcp: bool, timeout_ms: i64) -> i32 {
  rt_sock_connect_ipv6_raw(ip16, port, is_tcp, timeout_ms)
}

pub fn tcp_connect_host(host: &[u8], port: i32, timeout_ms: i64) -> i32 {
  rt_tcp_connect_host(host, port, timeout_ms)
}

pub fn tcp_send(fd: i32, data: &[u8], flags: i32) -> i64 {
  rt_tcp_send(fd, data, data.len(), flags)
}

pub fn tcp_send_range(fd: i32, data: &[u8], len: usize, flags: i32) -> i64 {
  rt_tcp_send(fd, data, len, flags)
}

pub fn tcp_send_off(fd: i32, data: &[u8], off: usize, len: usize, flags: i32) -> i64 {
  rt_tcp_send_off(fd, data, off, len, flags)
}

pub fn tcp_recv(fd: i32, out: &mut [u8], flags: i32) -> i64 {
  rt_tcp_recv(fd, out, out.len(), flags)
}

pub fn tcp_recv_range(fd: i32, out: &mut [u8], max_len: usize, flags: i32) -> i64 {
  rt_tcp_recv(fd, out, max_len, flags)
}

pub fn tcp_recv_off(fd: i32, out: &mut [u8], off: usize, max_len: usize, flags: i32) -> i64 {
  rt_tcp_recv_off(fd, out, off, max_len, flags)
}

pub fn sock_close(fd: i32) -> i32 {
  rt_sock_close(fd)
}

pub fn sock_set_nonblock(fd: i32, on: bool) -> i32 {
  rt_sock_set_nonblock(fd, on)
}

pub fn sock_set_reuseaddr(fd: i32) -> i32 {
  rt_sock_set_reuseaddr(fd)
}

pub fn sock_set_reuseport(fd: i32) -> i32 {
  rt_sock_set_reuseport(fd)
}

pub fn sock_set_nosigpipe(fd: i32) -> i32 {
  rt_sock_set_nosigpipe(fd)
}

pub fn sock_set_rcvtimeo_ms(fd: i32, ms: i64) -> i32 {
  rt_sock_set_rcvtimeo_ms(fd, ms)
}

pub fn sock_set_sndtimeo_ms(fd: i32, ms: i64) -> i32 {
  rt_sock_set_sndtimeo_ms(fd, ms)
}

pub fn sock_set_nodelay(fd: i32) -> i32 {
  rt_sock_set_nodelay(fd)
}

pub fn sock_get_error(fd: i32) -> i32 {
  rt_sock_get_error(fd)
}

pub fn sock_local_port(fd: i32) -> i32 {
  rt_sock_local_port(fd)
}

pub fn poller_new() -> i32 {
  rt_poller_new()
}

pub fn poller_ctl(kq: i32, fd: i32, events: i32) -> i32 {
  rt_poller_ctl(kq, fd, events)
}

pub fn poller_ctl_oneshot(kq: i32, fd: i32, events: i32) -> i32 {
  rt_poller_ctl_oneshot(kq, fd, events)
}

pub fn poller_del(kq: i32, fd: i32, events: i32) -> i32 {
  rt_poller_del(kq, fd, events)
}

pub fn poller_wait(kq: i32, out_fds: &mut [i32], out_ev: &mut [i32], timeout_ms: i32) -> i32 {
  rt_poller_wait(kq, out_fds, out_ev, timeout_ms)
}
