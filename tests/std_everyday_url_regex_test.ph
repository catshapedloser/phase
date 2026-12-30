// Pure safe Phase tests for std/{bytes,collections,everyday,url,regex}.ph additions.
// Zero unsafe, zero unproven contracts, fail-closed edge coverage + ReDoS linearity test.

fn check_ok(cond: bool, label: str) -> i32 {
  if !cond {
    eprintln("FAIL: {label}")
    return 1
  }
  0
}

fn format_bytes(s: str) -> tensor<u8>[0] {
  let b = s.as_bytes()
  slice_copy(b, 0, b.len)
}

fn url_is(s: str, scheme: str, host: str, port: i64, path: str, query: str) -> bool {
  let u = parse_url(s.as_bytes())
  u.ok && u.scheme == scheme && u.host == host && u.port == port && u.path == path && u.query == query
}

fn main() -> i32 {
  let mut errs: i32 = 0

  // 1. std/bytes find_byte_from & find_str
  let mut sample = buf()
  sb_push_str(&mut sample, "alpha://beta/gamma?x=1")
  let sb = sb_bytes(&sample)
  errs += check_ok(find_s(&sb, "://") == 5, "find_s ://")
  errs += check_ok(find_s(&sb, "zzz") == -1, "find_s missing")
  errs += check_ok(find_b(&sb, '/', 0) == 6, "find_b first /")
  errs += check_ok(find_b(&sb, '/', 8) == 12, "find_b third /")
  errs += check_ok(find_b(&sb, '?', 100) == -1, "find_b out of range")

  // 2. std/collections MinHeap
  let mut h = heap()
  heap_push(&mut h, 40)
  heap_push(&mut h, -5)
  heap_push(&mut h, 12)
  heap_push(&mut h, 0)
  heap_push(&mut h, -5)
  errs += check_ok(heap_len(&h) == 5, "heap len 5")
  errs += check_ok(heap_pop(&mut h) == -5, "heap pop 1")
  errs += check_ok(heap_pop(&mut h) == -5, "heap pop 2")
  errs += check_ok(heap_pop(&mut h) == 0, "heap pop 3")
  errs += check_ok(heap_pop(&mut h) == 12, "heap pop 4")
  errs += check_ok(heap_pop(&mut h) == 40, "heap pop 5")
  errs += check_ok(heap_len(&h) == 0, "heap empty")

  // 3. std/collections DequeI64 (bounded ring + unbounded grow)
  let mut r = deque(3)
  dq_push(&mut r, 10)
  dq_push(&mut r, 20)
  dq_push(&mut r, 30)
  dq_push(&mut r, 40)
  errs += check_ok(dq_len(&r) == 3, "ring len 3")
  errs += check_ok(dq_pop(&mut r) == 20, "ring pop 20")
  errs += check_ok(dq_pop(&mut r) == 30, "ring pop 30")
  errs += check_ok(dq_pop(&mut r) == 40, "ring pop 40")
  let mut u = deque(0)
  for i in 0..40 { dq_push(&mut u, i) }
  errs += check_ok(dq_len(&u) == 40, "unbounded deque len 40")
  errs += check_ok(dq_pop(&mut u) == 0, "unbounded deque pop 0")

  // 4. std/collections OrderedMapI64 (O(1) insert/move_end/pop_first/freelist/rehash)
  let mut om = omap()
  for i in 0..200 {
    omap_set(&mut om, i, i * 10)
    omap_move_end(&mut om, i)
    if om.n > 16 { let _ = omap_pop_first(&mut om) }
  }
  errs += check_ok(omap_len(&om) == 16, "omap bounded by eviction")
  errs += check_ok(!omap_has(&om, 0), "omap evicted 0")
  errs += check_ok(omap_has(&om, 199) && omap_get(&om, 199) == 1990, "omap kept 199")
  omap_move_end(&mut om, 184)
  let evicted = omap_pop_first(&mut om)
  errs += check_ok(evicted == 1850, "omap move_end spared 184")

  // A map of any size that loses a key for each new one has to rebuild now and then, not every
  // time. Right after a rebuild no slot is taken by a key that has gone.
  for size in 1usize..400usize {
    let mut lru = omap()
    let mut rebuilds = 0
    for i in 0..1000 {
      let gone = omap_len(&lru) >= size
      if gone { let _ = omap_pop_first(&mut lru) }
      omap_set(&mut lru, i, i)
      if gone && lru.used == lru.n { rebuilds += 1 }
    }
    if rebuilds > 250 { println("omap of {size}: {rebuilds} rebuilds in 1000 inserts") }
    errs += check_ok(rebuilds <= 250, "omap rebuilds now and then")
    errs += check_ok(omap_len(&lru) == size && omap_get(&lru, 999) == 999, "omap keeps the newest")
  }

  // 5. std/collections Vec2I64, vi_sort_pairs, sm_sort_keys, ss_inter/diff, json_get
  let mut g = vec2(3)
  v2_push(&mut g, 1, 7)
  v2_push(&mut g, 1, 9)
  let r1 = v2_row(&g, 1)
  errs += check_ok(r1.len == 2 && r1[0] == 7 && r1[1] == 9, "vec2 row order")

  let mut pa = vec()
  let mut pb = vec()
  vi_push(&mut pa, 5)
  vi_push(&mut pb, 2)
  vi_push(&mut pa, 1)
  vi_push(&mut pb, 9)
  vi_push(&mut pa, 5)
  vi_push(&mut pb, 1)
  vi_sort_pairs(&mut pa, &mut pb)
  errs += check_ok(pa.data[0] == 1 && pa.data[1] == 5 && pb.data[1] == 1 && pb.data[2] == 2, "vi_sort_pairs")

  let mut jb = buf()
  sb_push_str(&mut jb, "{\"a\":1,\"a\":2,\"name\":\"phase\"}")
  let jv = json(&sb_bytes(&jb))
  errs += check_ok(jv.ok && json_get(&jv, "a") == "2" && json_get(&jv, "name") == "phase", "json_get last-wins")

  // 6. std/everyday hex & RFC 4648 base64
  let mut raw_b = buf()
  sb_push_str(&mut raw_b, "foobar")
  let raw = sb_bytes(&raw_b)
  errs += check_ok(to_b64(&raw) == "Zm9vYmFy", "base64 foobar")
  let hx = to_hex(&raw)
  errs += check_ok(hx == "666f6f626172", "hex_encode foobar")
  errs += check_ok(from_hex(&hx) == "foobar", "hex_decode foobar")
  let mut bad_hex = buf()
  sb_push_str(&mut bad_hex, "zz")
  let mut out_hex = buf()
  errs += check_ok(!try_hex_decode(sb_bytes(&bad_hex).as_flat(), &mut out_hex), "try_hex_decode fail-closed")

  // 7. std/url RFC 3986
  let mut u1b = buf()
  sb_push_str(&mut u1b, "https://api.example.com:8443/v1/items?a=1&b=2")
  let u1 = url(&sb_bytes(&u1b))
  errs += check_ok(u1.ok && u1.scheme == "https" && u1.host == "api.example.com" && u1.port == 8443 && u1.path == "/v1/items" && u1.query == "a=1&b=2", "parse_url full")
  let mut u2b = buf()
  sb_push_str(&mut u2b, "not-a-url")
  let u2 = url(&sb_bytes(&u2b))
  errs += check_ok(!u2.ok, "parse_url fail-closed")

  // 8. std/regex Pike VM (captures + alternation + ReDoS linearity + invalid pattern fail-closed)
  let mut md_b = buf()
  sb_push_str(&mut md_b, "Nested [outer [inner](u1)] and [ok](http://x)!")
  let m = re_findall("\\[([^\\[\\]]+)\\]\\(([^()]+)\\)", &sb_bytes(&md_b))
  errs += check_ok(m.n == 4 && m[0] == "inner" && m[1] == "u1" && m[2] == "ok" && m[3] == "http://x", "regex_findall captures")

  let mut redos_b = buf()
  for i in 0..20 { sb_push_ch(&mut redos_b, 'a') }
  let redos = sb_bytes(&redos_b)
  errs += check_ok(re_match("a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?a?aaaaaaaaaaaaaaaaaaaa", &redos), "regex ReDoS linear-time match")
  errs += check_ok(!re_compile("[unclosed").ok && !re_compile("(a)\\1").ok && !re_compile("(?=a)b").ok && !re_compile("a{2,1}").ok, "regex refuses what it can't do")
  let log_line = format_bytes("error: disk full")
  errs += check_ok(re_match("^error", &log_line) && !re_match("^disk", &log_line), "regex ^ is the start")
  errs += check_ok(re_match("full$", &log_line) && !re_match("disk$", &log_line), "regex $ is the end")
  errs += check_ok(re_match("\\bdisk\\b", &log_line) && !re_match("\\bdis\\b", &log_line), "regex word edges")
  errs += check_ok(re_match("^\\D+$", &log_line) && re_match("l{2}$", &log_line) && !re_match("l{3}", &log_line), "regex counts and opposites")
  let few = re_findall("(?:e|d).*?r", &log_line)
  errs += check_ok(few.n == 1 && few[0] == "er", "regex as few as possible")

  // Addresses that used to name the wrong site, or a port that isn't there.
  errs += check_ok(url_is("https://user:secret@example.com/p", "https", "example.com", 0, "/p", ""), "url drops the name and password")
  errs += check_ok(url_is("http://good.com:80@evil.com/", "http", "evil.com", 0, "/", ""), "url goes by the last @")
  errs += check_ok(url_is("http://[::1]:8080/x", "http", "::1", 8080, "/x", ""), "url reads IPv6")
  errs += check_ok(url_is("https://Example.com/page?q=1#top", "https", "example.com", 0, "/page", "q=1"), "url leaves out the # part")
  errs += check_ok(url_is("http://e.com?x@y:2/z", "http", "e.com", 0, "", "x@y:2/z"), "url ends the site at ?")
  errs += check_ok(!parse_url("http://e.com:65536/".as_bytes()).ok && !parse_url("http://e.com:99999999999999999999/".as_bytes()).ok, "url refuses ports that can't be")
  errs += check_ok(!parse_url("http://good.com\\@evil.com/".as_bytes()).ok && !parse_url("http://[::1/".as_bytes()).ok, "url refuses what programs read in two ways")

  if errs == 0 {
    println("ALL STD EVERYDAY/URL/REGEX TESTS PASSED")
  }
  errs
}
