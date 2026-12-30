//! Which functions can end the program on purpose, and through whom.
//!
//! `phasec verify` lists every one of them, the library's own functions included, so nobody has
//! to read a whole program to learn that saving a file may end it. Every kind of expression is
//! matched by name: a new kind doesn't compile until someone decides what it runs.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use phase_ast::*;
use serde::{Deserialize, Serialize};

/// Built-in calls that end the program, and how to name them in the report: always for `stop`
/// (which the library calls `__phase_std_stop`), when the check fails for `ensure`.
const STOPPERS: [(&str, &str); 3] =
    [("stop", "stop"), ("__phase_std_stop", "stop"), ("ensure", "ensure")];

/// C functions that end the process or never come back. `abort` is a crash without a reason.
const C_STOPPERS: &[&str] = &[
    "abort", "exit", "_exit", "_Exit", "quick_exit", "raise", "longjmp", "siglongjmp", "_longjmp",
    "pthread_exit", "thrd_exit", "__builtin_trap", "__assert_fail", "__assert_rtn", "err", "errx", "verr", "verrx",
    // They end the process from outside, or put another program in its place.
    "kill", "killpg", "tgkill", "pthread_kill", "alarm", "syscall", "reboot",
    "execl", "execlp", "execle", "execv", "execve", "execvp", "execvpe", "execvP", "fexecve",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StopReach {
    pub fn_name: String,
    /// What it runs itself: `stop`, `ensure`, or a C function such as `C's abort`.
    pub directly: Vec<String>,
    /// Functions it calls that can end the program.
    pub through: Vec<String>,
}

/// What one function runs, before asking what those functions run in turn.
#[derive(Default)]
struct Runs<'a> {
    names: BTreeSet<&'a str>,
}

pub struct Stops {
    pub reach: Vec<StopReach>,
    /// Functions that call C's `abort` themselves: a crash nobody explained, like `assert(false)`.
    pub aborts: Vec<String>,
}

/// `methods` maps a call or index expression to the Phase function it runs.
pub fn find_stops(prog: &Program, methods: &[&HashMap<NodeId, String>]) -> Stops {
    let mut c_fns: BTreeSet<&str> = BTreeSet::new();
    let mut runs: BTreeMap<&str, Runs> = BTreeMap::new();
    for item in &prog.items {
        let (name, contracts, body) = match &item.body {
            ItemBody::Fn(f) => (&f.sig.name, &f.contracts, &f.body),
            ItemBody::QKernel(q) => (&q.name, &q.contracts, &q.body),
            ItemBody::Extern(e) => {
                c_fns.extend(e.sigs.iter().map(|s| s.name.as_str()));
                continue;
            }
            _ => continue,
        };
        let mut walk = Walk { methods, runs: Runs::default() };
        for c in contracts {
            walk.expr(&c.expr);
        }
        walk.block(body);
        runs.insert(name, walk.runs);
    }

    let directly = |r: &Runs| -> Vec<String> {
        let own = STOPPERS.iter().filter(|(s, _)| {
            r.names.contains(s) && !runs.contains_key(s) && !c_fns.contains(s)
        });
        let c = C_STOPPERS.iter().filter(|s| r.names.contains(**s) && c_fns.contains(**s));
        own.map(|(_, says)| says.to_string()).chain(c.map(|s| format!("C's {s}"))).collect()
    };
    let mut can: BTreeSet<&str> =
        runs.iter().filter(|(_, r)| !directly(r).is_empty()).map(|(n, _)| *n).collect();
    loop {
        let more: Vec<&str> = runs
            .iter()
            .filter(|(n, r)| !can.contains(*n) && r.names.iter().any(|c| can.contains(c)))
            .map(|(n, _)| *n)
            .collect();
        if more.is_empty() {
            break;
        }
        can.extend(more);
    }
    let reach = can
        .iter()
        .map(|n| StopReach {
            fn_name: n.to_string(),
            directly: directly(&runs[n]),
            through: runs[n]
                .names
                .iter()
                .filter(|c| can.contains(*c) && *c != n)
                .map(|c| c.to_string())
                .collect(),
        })
        .collect();
    let aborts = runs
        .iter()
        .filter(|(_, r)| c_fns.contains("abort") && r.names.contains("abort"))
        .map(|(n, _)| n.to_string())
        .collect();
    Stops { reach, aborts }
}

struct Walk<'a, 'm> {
    methods: &'m [&'a HashMap<NodeId, String>],
    runs: Runs<'a>,
}

impl<'a> Walk<'a, '_> {
    fn block(&mut self, b: &'a Block) {
        b.stmts.iter().for_each(|s| self.stmt(s));
        if let Some(t) = &b.tail {
            self.tail(t);
        }
    }

    fn stmt(&mut self, s: &'a Stmt) {
        match s {
            Stmt::Tail(t) => self.tail(t),
            Stmt::ParBlock { body, .. } | Stmt::Unsafe { body, .. } => self.block(body),
            Stmt::ParFor { iter, body, .. } | Stmt::For { iter, body, .. } => {
                self.expr(iter);
                self.block(body);
            }
            Stmt::While { cond, body, .. } => {
                self.expr(cond);
                self.block(body);
            }
        }
    }

    fn tail(&mut self, t: &'a TailStmt) {
        match t {
            TailStmt::Let { init: e, .. }
            | TailStmt::Invariant { cond: e, .. }
            | TailStmt::Assert { cond: e, .. }
            | TailStmt::Expr(e) => self.expr(e),
            TailStmt::Assign { lhs, rhs, .. } => {
                self.expr(lhs);
                self.expr(rhs);
            }
            TailStmt::Return { value, .. } | TailStmt::Break { value, .. } => {
                value.iter().for_each(|e| self.expr(e))
            }
            TailStmt::Continue { .. } => {}
        }
    }

    fn args(&mut self, args: &'a [Arg]) {
        args.iter().for_each(|a| self.expr(&a.value));
    }

    fn expr(&mut self, e: &'a Expr) {
        for m in self.methods {
            if let Some(name) = m.get(&e.id) {
                self.runs.names.insert(name);
            }
        }
        match &e.kind {
            // Any mention counts, not only a call: a function handed to another may be run there.
            ExprKind::Path(p) => {
                if let Some(last) = p.segments.last() {
                    self.runs.names.insert(last);
                }
            }
            ExprKind::Literal(_)
            | ExprKind::Unit
            | ExprKind::QRegNew { .. }
            | ExprKind::TensorContract { .. } => {}
            ExprKind::Tuple(es) | ExprKind::Array(es) => es.iter().for_each(|e| self.expr(e)),
            ExprKind::Block(b) | ExprKind::Region { body: b, .. } => self.block(b),
            ExprKind::Alloc { size: e, .. }
            | ExprKind::Unary { expr: e, .. }
            | ExprKind::Cast { expr: e, .. }
            | ExprKind::FieldAccess { target: e, .. }
            | ExprKind::Closure { body: e, .. } => self.expr(e),
            ExprKind::TensorNew { dims, args, .. } => {
                dims.iter().for_each(|e| self.expr(e));
                self.args(args);
            }
            ExprKind::MpsNew { length, chi, args, .. } => {
                self.expr(length);
                self.expr(chi);
                self.args(args);
            }
            ExprKind::Binary { lhs: a, rhs: b, .. } | ExprKind::Range { start: a, end: b, .. } => {
                self.expr(a);
                self.expr(b);
            }
            ExprKind::Index { target, indices } => {
                self.expr(target);
                indices.iter().for_each(|e| self.expr(e));
            }
            ExprKind::Call { callee, args, .. } => {
                self.expr(callee);
                self.args(args);
            }
            ExprKind::If { .. } => self.if_chain(e),
            ExprKind::Match { scrutinee, arms } => {
                self.expr(scrutinee);
                arms.iter().for_each(|a| self.expr(&a.body));
            }
            ExprKind::ParReduce { init, iter, body, .. } => {
                self.expr(init);
                self.expr(iter);
                self.block(body);
            }
        }
    }

    /// A long `else if` chain is walked in a loop, so its length can't use up the stack.
    fn if_chain(&mut self, mut e: &'a Expr) {
        while let ExprKind::If { cond, then_block, else_branch } = &e.kind {
            self.expr(cond);
            self.block(then_block);
            match else_branch {
                Some(ElseBranch::If(next)) => e = next,
                Some(ElseBranch::Block(b)) => return self.block(b),
                None => return,
            }
        }
        self.expr(e);
    }
}
