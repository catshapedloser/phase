//! Checks that are left out because the compiler has a proof, and the switch that tests those proofs.
//!
//! `phasec build --test-proofs`, or `PHASE_TEST_PROOFS=1` for any command, writes every such check
//! anyway. One that fails stops the program with `WRONG_PROOF`, what went wrong and the line, before
//! anything outside the list is touched. That is always a mistake in the compiler, never in the program.
//!
//! `PHASE_TEST_PROOFS=all` is for testing the switch itself: it takes every check for one that was dropped
//! wrongly, so each program that reads outside a list has to be caught by the switch. Nothing is left out.
//!
//! Whether a check is written is decided in `Checks::want` and nowhere else: only this file can count one
//! as left out. The safety lists build every program both ways (`tests/safety`).
use super::*;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

static TESTING: AtomicBool = AtomicBool::new(false);

/// From here on, everything this process builds tests its proofs.
pub fn test_proofs() {
    TESTING.store(true, Relaxed);
}


/// What a program says first when a check was left out that it needed.
pub(super) const WRONG_PROOF: &str = "a dropped check was wrong: ";

/// Why a check may be left out.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Proof {
    /// It may not.
    None,
    /// From what is known about names, see `Facts`.
    Fact,
    /// From ranges and differences, see `wuffs_bce.rs`.
    Range,
}

impl Proof {
    pub(super) fn range(proven: bool) -> Self {
        if proven { Self::Range } else { Self::None }
    }
}

pub(super) struct Checks {
    testing: bool,
    /// `PHASE_TEST_PROOFS=all`. Never on without `testing`.
    all: bool,
    dropped: usize,
    dropped_by_range: usize,
    written: usize,
}

impl Checks {
    pub(super) fn new() -> Self {
        let asked = std::env::var("PHASE_TEST_PROOFS").unwrap_or_default();
        let all = asked == "all";
        let testing = all || TESTING.load(Relaxed) || !matches!(asked.as_str(), "" | "0");
        Self { testing, all, dropped: 0, dropped_by_range: 0, written: 0 }
    }

    /// Whether proofs are tested when the program runs.
    pub(super) fn testing(&self) -> bool {
        self.testing
    }

    /// Whether even checks without a proof count as dropped.
    pub(super) fn testing_all(&self) -> bool {
        self.all
    }

    /// `None`: leave the check out. `Some(start)`: write it, and `start` comes before what it says.
    pub(super) fn want(&mut self, proof: Proof) -> Option<&'static str> {
        if proof == Proof::None && !self.all {
            self.written += 1;
            return Some("");
        }
        self.dropped += 1;
        self.dropped_by_range += usize::from(proof == Proof::Range);
        self.testing.then_some(WRONG_PROOF)
    }

    /// For `PHASE_OPT_REPORT=1`: left out, written, and left out because of ranges.
    pub(super) fn counts(&self) -> (usize, usize, usize) {
        (self.dropped, self.written, self.dropped_by_range)
    }
}

impl<'a> FnEmitter<'a> {
    /// For code in one straight line, such as the inside of a block loop: stops unless places `from + k` up to
    /// `from + k + group` are in a list of `len`. `place` is `i64 from, i64 len, i32 line`.
    pub(super) fn retest_block(&mut self, place: &str, k: &str, group: usize) {
        const NAME: &str = "__phase_retest_block";
        if !self.mod_emit.fn_defs.iter().any(|f| f.contains(NAME) && f.starts_with("define")) {
            let (msg, _) = self.mod_emit.intern_c_string(&format!("{WRONG_PROOF}index out of bounds"));
            let file = self.mod_emit.source_file_ptr();
            self.mod_emit.fn_defs.push(format!(
                "define internal void @{NAME}(i64 %from, i64 %len, i32 %line, i64 %k, i64 %group) {{\n\
                 \x20 %at = add i64 %from, %k\n\
                 \x20 %end = add i64 %at, %group\n\
                 \x20 %starts = icmp ult i64 %at, %len\n\
                 \x20 %ends = icmp ule i64 %end, %len\n\
                 \x20 %ok = and i1 %starts, %ends\n\
                 \x20 br i1 %ok, label %fine, label %wrong\n\
                 wrong:\n\
                 \x20 call void @phase_trap(ptr {msg}, ptr {file}, i32 %line)\n\
                 \x20 unreachable\n\
                 fine:\n\
                 \x20 ret void\n\
                 }}"
            ));
        }
        self.emit_line(format!("call void @{NAME}({place}, i64 {k}, i64 {group})"));
    }
}
