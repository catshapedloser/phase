// Self-contained unit tests for std/net.ph safe IPv4 TCP socket and kqueue poller helpers.

use std::net::{
  tcp_listen_ipv4,
  tcp_listen_ipv4_opts,
  tcp_accept,
  tcp_connect_ipv4,
  tcp_connect_ipv4_nonblock,
  tcp_send,
  tcp_send_off,
  tcp_recv,
  tcp_recv_off,
  sock_close,
  sock_set_nonblock,
  sock_set_nosigpipe,
  sock_set_rcvtimeo_ms,
  sock_set_nodelay,
  sock_get_error,
  sock_local_port,
  poller_new,
  poller_ctl,
  poller_ctl_oneshot,
  poller_del,
  poller_wait,
  poll_ev_read,
  poll_ev_write
};

fn str_bytes(s: str, out: &mut [u8]) -> usize {
  let n: usize = s.len()
  for i in 0usize..n { out[i] = str_byte(s, i) }
  n
}

fn main() -> i32 {
  // Case 1: invalid inputs fail closed
  let mut bad_ip = tensor<u8>[16usize](0u8)
  let bn: usize = str_bytes("999.0.0.1", bad_ip.as_flat_mut())
  if tcp_listen_ipv4(&bad_ip[0usize..bn], 0i32, 8i32) >= 0i32 { return 1i32 }
  let mut ip = tensor<u8>[16usize](0u8)
  let in_: usize = str_bytes("127.0.0.1", ip.as_flat_mut())
  if tcp_listen_ipv4(&ip[0usize..in_], 70000i32, 8i32) >= 0i32 { return 2i32 }
  if tcp_connect_ipv4(&ip[0usize..in_], -1i32) >= 0i32 { return 3i32 }
  if sock_close(-1i32) != -1i32 { return 4i32 }
  if sock_get_error(-1i32) != -1i32 { return 5i32 }

  // Case 2: listen on ephemeral port 0 + query local port
  let lfd: i32 = tcp_listen_ipv4(&ip[0usize..in_], 0i32, 8i32)
  if lfd < 0i32 { return 6i32 }
  let port: i32 = sock_local_port(lfd)
  if port <= 0i32 || port > 65535i32 { let _c = sock_close(lfd); return 7i32 }

  // Case 3: kqueue registration + connect + poll + accept + round-trip
  let kq: i32 = poller_new()
  if kq < 0i32 { let _c = sock_close(lfd); return 8i32 }
  if poller_ctl(kq, lfd, poll_ev_read()) != 0i32 { return 9i32 }

  let cfd: i32 = tcp_connect_ipv4(&ip[0usize..in_], port)
  if cfd < 0i32 { return 10i32 }
  if sock_set_nodelay(cfd) != 0i32 { return 11i32 }
  if sock_get_error(cfd) != 0i32 { return 12i32 }

  let mut out_fds = tensor<i32>[4usize](-1i32)
  let mut out_ev = tensor<i32>[4usize](0i32)
  let nev: i32 = poller_wait(kq, out_fds.as_flat_mut(), out_ev.as_flat_mut(), 1000i32)
  if nev < 1i32 || out_fds[0usize] != lfd || (out_ev[0usize] & poll_ev_read()) == 0i32 {
    return 13i32
  }

  let sfd: i32 = tcp_accept(lfd)
  if sfd < 0i32 { return 14i32 }
  let mut tx = tensor<u8>[11usize](0u8)
  let _ = str_bytes("hello_phase", tx.as_flat_mut())
  if tcp_send(cfd, tx.as_flat(), 0i32) != 11i64 { return 15i32 }
  let mut rx = tensor<u8>[32usize](0u8)
  let rn: i64 = tcp_recv(sfd, rx.as_flat_mut(), 0i32)
  if rn != 11i64 || rx[0usize] != 104u8 || rx[10usize] != 101u8 { return 16i32 }

  // Echo back
  if tcp_send(sfd, &rx[0usize..11usize], 0i32) != 11i64 { return 17i32 }
  let mut rx2 = tensor<u8>[32usize](0u8)
  let rn2: i64 = tcp_recv(cfd, rx2.as_flat_mut(), 0i32)
  if rn2 != 11i64 || rx2[6usize] != 112u8 { return 18i32 }

  // Case 4: non-blocking toggle on/off + non-blocking connect polled for write
  if sock_set_nonblock(cfd, true) != 0i32 { return 19i32 }
  if sock_set_nonblock(cfd, false) != 0i32 { return 20i32 }
  let nbfd: i32 = tcp_connect_ipv4_nonblock(&ip[0usize..in_], port)
  if nbfd < 0i32 { return 21i32 }
  if poller_ctl(kq, nbfd, poll_ev_write()) != 0i32 { return 22i32 }
  let nev2: i32 = poller_wait(kq, out_fds.as_flat_mut(), out_ev.as_flat_mut(), 1000i32)
  if nev2 < 1i32 { return 23i32 }
  let sfd2: i32 = tcp_accept(lfd)
  if sfd2 < 0i32 { return 24i32 }
  let _del = poller_del(kq, lfd, poll_ev_read())
  let _c1 = sock_close(sfd2)
  let _c2 = sock_close(nbfd)

  // Case 5: real loopback HTTP/1.1 GET -> 200 OK with opts/oneshot/offset slice I/O
  let hlfd: i32 = tcp_listen_ipv4_opts(&ip[0usize..in_], 0i32, 8i32, true, true, true)
  if hlfd < 0i32 { return 25i32 }
  let hport: i32 = sock_local_port(hlfd)
  if hport <= 0i32 { return 26i32 }
  if poller_ctl_oneshot(kq, hlfd, poll_ev_read()) != 0i32 { return 27i32 }
  let hcfd: i32 = tcp_connect_ipv4(&ip[0usize..in_], hport)
  if hcfd < 0i32 { return 28i32 }
  if sock_set_nosigpipe(hcfd) != 0i32 { return 29i32 }
  if sock_set_rcvtimeo_ms(hcfd, 1000i64) != 0i32 { return 30i32 }
  let nev3: i32 = poller_wait(kq, out_fds.as_flat_mut(), out_ev.as_flat_mut(), 1000i32)
  if nev3 < 1i32 || out_fds[0usize] != hlfd || (out_ev[0usize] & poll_ev_read()) == 0i32 {
    return 31i32
  }
  let hsfd: i32 = tcp_accept(hlfd)
  if hsfd < 0i32 { return 32i32 }
  let _snb = sock_set_nonblock(hsfd, false)
  let mut req = tensor<u8>[64usize](0u8)
  let req_len: usize = str_bytes("GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", req.as_flat_mut())
  if tcp_send_off(hcfd, req.as_flat(), 0usize, req_len, 0i32) != (req_len as i64) { return 33i32 }
  let mut hrx = tensor<u8>[128usize](0u8)
  let hrn: i64 = tcp_recv_off(hsfd, hrx.as_flat_mut(), 4usize, 124usize, 0i32)
  if hrn < 16i64 || hrx[4usize] != 71u8 || hrx[8usize] != 47u8 { return 34i32 }
  let mut resp = tensor<u8>[64usize](0u8)
  let resp_len: usize = str_bytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", resp.as_flat_mut())
  if tcp_send_off(hsfd, resp.as_flat(), 0usize, resp_len, 0i32) != (resp_len as i64) { return 35i32 }
  let mut hrx2 = tensor<u8>[128usize](0u8)
  let hrn2: i64 = tcp_recv_off(hcfd, hrx2.as_flat_mut(), 0usize, 128usize, 0i32)
  if hrn2 != (resp_len as i64) || hrx2[9usize] != 50u8 || hrx2[resp_len - 2usize] != 111u8 || hrx2[resp_len - 1usize] != 107u8 {
    return 36i32
  }

  // Case 6: closed fd and out-of-bounds offset/len fail closed
  let _ch1 = sock_close(hsfd)
  let _ch2 = sock_close(hcfd)
  let _ch3 = sock_close(hlfd)
  if tcp_send_off(hcfd, req.as_flat(), 0usize, 4usize, 0i32) >= 0i64 { return 37i32 }
  if tcp_recv_off(hcfd, hrx.as_flat_mut(), 0usize, 4usize, 0i32) >= 0i64 { return 38i32 }
  if tcp_send_off(cfd, req.as_flat(), 60usize, 10usize, 0i32) != -1i64 { return 39i32 }
  if tcp_recv_off(cfd, hrx.as_flat_mut(), 120usize, 20usize, 0i32) != -1i64 { return 40i32 }

  let _c3 = sock_close(sfd)
  let _c4 = sock_close(cfd)
  let _c5 = sock_close(lfd)
  let _c6 = sock_close(kq)

  println("STD_NET_TEST_PASS cases=6 port={} http_port={}", port, hport)
  0i32
}
