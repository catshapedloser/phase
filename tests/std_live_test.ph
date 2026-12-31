// std::live against counting everything again after every edit, on many list lengths and ranges.
use std::live::{LiveCounts, live_bytes, live_counts};

fn main() {
    let mut luck = 7
    let mut checks = 0
    region r {
        let mut a = alloc<i64>(300) in r
        let mut b = alloc<u8>(300) in r
        let ranges = [1, 2, 3, 16, 17, 100, 255, 256, 257, 1000, 4097]
        for round in 0..660 {
            let most = ranges[round % 11]
            let n = round % 300
            for i in 0..n {
                luck = (luck * 1103515245 + 12345) % 2147483648
                a[i] = luck / 65536 % most
                b[i] = (a[i] % 256) as u8
            }
            let small = most == 256
            let mut live = if small { live_bytes(&b[0..n]) } else { live_counts(&a[0..n], most) }
            for step in 0..60 {
                luck = (luck * 1103515245 + 12345) % 2147483648
                let v = luck / 65536 % most
                luck = (luck * 1103515245 + 12345) % 2147483648
                if n > 0 {
                    let at = luck / 65536 % n
                    live.change(a[at], v)
                    a[at] = v
                }
                // The same question three times in a row, then a new one, also from outside the range.
                let cut = (step / 3 * 37 + round) % (most + 3) - 1
                let mut want = 0
                let mut same = 0
                for i in 0..n { if a[i] >= cut { want += 1 }; if a[i] == cut { same += 1 } }
                if live.at_least(cut) != want { stop("at_least is wrong") }
                if live.below(cut) != n - want { stop("below is wrong") }
                if live.count(cut) != same || live.total() != n { stop("count or total is wrong") }
                if n > 0 {
                    let k = luck / 65536 % n
                    let v = live.nth(k)
                    let mut less = 0
                    let mut upto = 0
                    for i in 0..n { if a[i] < v { less += 1 }; if a[i] <= v { upto += 1 } }
                    if less > k || upto <= k { stop("nth is wrong") }
                }
                checks += 5
            }
            live.add(0)
            if live.total() != n + 1 { stop("add is wrong") }
            live.remove(0)
            if live.at_least(0) != n { stop("remove is wrong") }
        }
    }
    println("{checks} checks")
    println("LIVE_OK")
}
