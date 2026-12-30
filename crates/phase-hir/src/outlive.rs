//! Refuses programs in which a view is used after the memory it looks at was freed.
//!
//! A *view* is any value that points at memory something else owns: `&T`, `&[T]`, `str`,
//! a closure, or a struct, enum, tuple or array holding one. An *owner* is a slot (a variable
//! or an unnamed value), a region, or something the caller lent. The pass walks the steps of
//! the build (`steps.rs`) and keeps, for every slot, what the views in it look at. When an
//! owner is freed (its scope ends, it gets a new value, it is handed over, its region
//! closes), views of it go stale, and using a stale view is `E_USE_AFTER_FREE`.
//!
//! Nothing here names a library function. A Phase function is summed up from its own steps
//! (what its result looks at, what it stores where, what it frees, which closures it calls
//! with what), and so is a closure: what it caught are its first parameters. A built-in one
//! that returns a view is taken to look at everything it was given.
//!
//! Every field is followed on its own, by a [`Path`]. A look says which part of its owner it
//! sees (`field`), and in which part of the value holding it it sits (`part`). So a stale view
//! in one field doesn't spoil the others, and giving that field a new value mends it.

use crate::steps::{self, At, Body, Code, Run, Step, What, Why};
use crate::{HirType, TypeDiag};
use phase_ast::Mode;
use phase_lexer::Span;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Owner {
    /// A variable, an unnamed value or a region of the body being walked.
    Slot(usize),
    /// What a parameter points at, by position. The caller keeps it alive.
    Lent(usize),
    /// Views the caller stored inside a parameter.
    Inside(usize),
    /// The region the caller allocates in (`fn f(..) in r`).
    CallerRegion,
    /// Memory that a function's result owns itself (a struct with a view into its own part).
    Itself,
    /// Something of a function that has ended by the time anyone looks.
    Gone,
    /// The code of a function or closure, so that a call knows what runs.
    Code(usize),
    /// What a closure that is about to run is given.
    Waiting(usize),
    /// Follows the memory of one part of a parameter to where it ends up.
    Probe(usize, usize),
}

impl Owner {
    #[inline]
    fn key(self) -> (u8, usize, usize) {
        match self {
            Owner::Slot(a) => (0, a, 0),
            Owner::Lent(a) => (1, a, 0),
            Owner::Inside(a) => (2, a, 0),
            Owner::CallerRegion => (3, 0, 0),
            Owner::Itself => (4, 0, 0),
            Owner::Gone => (5, 0, 0),
            Owner::Code(a) => (6, a, 0),
            Owner::Waiting(a) => (7, a, 0),
            Owner::Probe(a, b) => (8, a, b),
        }
    }
}

impl Ord for Owner {
    #[inline]
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.key().cmp(&other.key())
    }
}

impl PartialOrd for Owner {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// A way from a value to a part of it: field names, outermost first, 16 bits each. The items
/// of a list share one path. `ANY` ends a path that goes on in a way that isn't known, and
/// `BEHIND` goes through the view found there, for the caller to work out: `src BEHIND name`
/// of a parameter `p` is `(*p.src).name`. Every `Owner::Inside` has at least one `BEHIND`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
struct Path(u128);

const ANY: u16 = u16::MAX;
const BEHIND: u16 = u16::MAX - 1;
/// One item of a list, and it isn't known which.
const SOME: u16 = u16::MAX - 2;

impl Path {
    const WHOLE: Path = Path(0);
    const UNKNOWN: Path = Path(ANY as u128);
    /// Longer paths end in `ANY`, so a list of lists of lists can't make them endless.
    const MOST: u32 = 6;

    fn len(self) -> u32 {
        (u128::BITS - self.0.leading_zeros()).div_ceil(16)
    }
    fn step(self, i: u32) -> u16 {
        (self.0 >> (16 * i)) as u16
    }
    fn exact(self) -> bool {
        self.len() == 0 || self.step(self.len() - 1) != ANY
    }
    fn push(self, step: u16) -> Path {
        let n = self.len();
        match step {
            _ if step == 0 || !self.exact() => self,
            _ if n == Self::MOST => Path(self.0 | (ANY as u128) << (16 * (n - 1))),
            _ => Path(self.0 | (step as u128) << (16 * n)),
        }
    }
    /// `more`, starting from here.
    fn then(self, more: Path) -> Path {
        (0..more.len()).fold(self, |p, i| p.push(more.step(i)))
    }
    /// Without the `BEHIND` it ends in.
    fn before_view(self) -> Path {
        match self.len() {
            n if n > 0 && self.step(n - 1) == BEHIND => {
                Path(self.0 & !((u16::MAX as u128) << (16 * (n - 1))))
            }
            _ => self,
        }
    }
    fn skip(self, n: u32) -> Path {
        Path(self.0 >> (16 * n))
    }
    fn is_in(self, outer: Path) -> bool {
        let n = outer.len();
        outer.exact() && self.0 & ((1u128 << (16 * n)) - 1) == outer.0
    }
    /// Whether one may be inside the other.
    fn meets(self, other: Path) -> bool {
        let n = self.len().min(other.len());
        for i in 0..n {
            let (a, b) = (self.step(i), other.step(i));
            if a == ANY || b == ANY {
                return true;
            }
            if a != b && !(a == SOME && b != BEHIND || b == SOME && a != BEHIND) {
                return false;
            }
        }
        true
    }
    /// Whether this may be all of `outer` or a part of it, and nothing around it.
    fn may_be_in(self, outer: Path) -> bool {
        outer.exact() && self.len() >= outer.len() && self.meets(outer)
            && (0..outer.len()).all(|i| self.step(i) != ANY)
    }
    /// Whether `part` is surely a smaller part of this.
    fn is_around(self, part: Path) -> bool {
        self != part && part.exact() && part.is_in(self)
    }
    /// What is left of this path once `outer` is opened.
    fn below(self, outer: Path) -> Path {
        if self.is_in(outer) { self.skip(outer.len()) } else { Path::UNKNOWN }
    }
}

/// One thing a view may look at. `slot` means the place itself rather than memory it
/// owns, which survives the place getting a new value. `many` is set for one of several
/// places that share a path. `write` is set when it came through a `&mut`, so what it leads
/// to can be replaced. `home` is for a value that lives there and is no view of it: a tensor
/// in a region. `guess` is set when a closure that the caller gave may have stored it: the
/// caller knows which one, and works out the truth. `stale` is 0, or a cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Look {
    owner: Owner,
    /// The part of the owner it looks at.
    field: Path,
    /// The part of the value holding this look that it sits in.
    part: Path,
    slot: bool,
    many: bool,
    write: bool,
    home: bool,
    guess: bool,
    stale: u32,
}

impl Look {
    #[inline]
    fn flags(self) -> u8 {
        u8::from(self.slot)
            | (u8::from(self.many) << 1)
            | (u8::from(self.write) << 2)
            | (u8::from(self.home) << 3)
            | (u8::from(self.guess) << 4)
    }
}

/// Compare `owner` first (matches original grouping for fast separation across distinct
/// owners), then scalar fields and low path words so comparisons settle without checking
/// zero high `u128` halves or five separate `bool` branches.
impl Ord for Look {
    #[inline]
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        let ord = self.owner.cmp(&other.owner);
        if ord != std::cmp::Ordering::Equal {
            return ord;
        }
        let ord = (self.field.0 as u64).cmp(&(other.field.0 as u64));
        if ord != std::cmp::Ordering::Equal {
            return ord;
        }
        let ord = (self.part.0 as u64).cmp(&(other.part.0 as u64));
        if ord != std::cmp::Ordering::Equal {
            return ord;
        }
        let ord = self.stale.cmp(&other.stale);
        if ord != std::cmp::Ordering::Equal {
            return ord;
        }
        let ord = self.flags().cmp(&other.flags());
        if ord != std::cmp::Ordering::Equal {
            return ord;
        }
        let ord = ((self.field.0 >> 64) as u64).cmp(&((other.field.0 >> 64) as u64));
        if ord != std::cmp::Ordering::Equal {
            return ord;
        }
        ((self.part.0 >> 64) as u64).cmp(&((other.part.0 >> 64) as u64))
    }
}

impl PartialOrd for Look {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Look {
    fn at(self, more: Path) -> Look {
        Look { field: self.field.then(more), ..self }
    }
    /// Somewhere in what it looks at, or, for a value with views in it that the caller made,
    /// in what any of those look at.
    fn vague(self) -> Look {
        Look { field: self.field.before_view().then(Path::UNKNOWN), ..self }
    }
    /// This look as seen from part `f` of the value it sits in.
    fn opened(self, f: Path) -> Option<Look> {
        if !self.part.meets(f) {
            return None;
        }
        if self.part.may_be_in(f) {
            return Some(Look { part: self.part.skip(f.len()), ..self });
        }
        // One look stands for all the views in a value that the caller made.
        let made = matches!(self.owner, Owner::Lent(_) | Owner::Inside(_));
        if made && self.part.exact() && f.exact() && self.field.exact() {
            let field = self.field.before_view().then(f.below(self.part)).push(BEHIND);
            return Some(Look { part: Path::WHOLE, field, ..self });
        }
        let l = Look { part: Path::UNKNOWN, ..self };
        Some(if made { l.vague() } else { l })
    }
}

/// Copy-on-write sorted, deduplicated flat set of [`Look`] values (`8` bytes via `Option`
/// niche). Empty sets allocate zero bytes, clones bump one refcount, and shared subsets skip
/// merges in one pointer comparison while preserving exact order and equality.
#[derive(Debug, Clone, Default)]
struct Looks(Option<Rc<Vec<Look>>>);

impl PartialEq for Looks {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.ptr_eq(other) || self.as_slice() == other.as_slice()
    }
}

impl Eq for Looks {}

impl Looks {
    #[inline]
    const fn new() -> Self {
        Looks(None)
    }
    #[inline]
    fn from_sorted_vec(v: Vec<Look>) -> Self {
        if v.is_empty() { Looks(None) } else { Looks(Some(Rc::new(v))) }
    }
    #[inline]
    fn ptr_eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (None, None) => true,
            (Some(a), Some(b)) => Rc::ptr_eq(a, b),
            _ => false,
        }
    }
    #[inline]
    fn is_empty(&self) -> bool {
        self.0.as_ref().is_none_or(|v| v.is_empty())
    }
    #[inline]
    fn len(&self) -> usize {
        self.0.as_ref().map_or(0, |v| v.len())
    }
    #[inline]
    fn first(&self) -> Option<&Look> {
        self.0.as_deref().and_then(|v| v.first())
    }
    #[inline]
    fn as_slice(&self) -> &[Look] {
        self.0.as_deref().map_or(&[], Vec::as_slice)
    }
    fn vec_mut(&mut self) -> &mut Vec<Look> {
        Rc::make_mut(self.0.get_or_insert_with(|| Rc::new(Vec::new())))
    }
    fn insert(&mut self, l: Look) -> bool {
        match self.as_slice().binary_search(&l) {
            Ok(_) => false,
            Err(i) => {
                self.vec_mut().insert(i, l);
                true
            }
        }
    }
    fn retain<F: FnMut(&Look) -> bool>(&mut self, mut f: F) {
        let slice = self.as_slice();
        if slice.is_empty() {
            return;
        }
        let mut drop_idx = None;
        for (i, l) in slice.iter().enumerate() {
            if !f(l) {
                drop_idx = Some(i);
                break;
            }
        }
        let Some(first_drop) = drop_idx else { return };
        let v = self.vec_mut();
        let mut i = first_drop;
        let mut keep = first_drop;
        while i < v.len() {
            if i == first_drop || !f(&v[i]) {
                i += 1;
            } else {
                v[keep] = v[i];
                keep += 1;
                i += 1;
            }
        }
        v.truncate(keep);
        if v.is_empty() {
            self.0 = None;
        }
    }
    #[inline]
    fn iter(&self) -> std::slice::Iter<'_, Look> {
        self.as_slice().iter()
    }
    fn extend_sorted_looks(&mut self, other: &Looks) -> bool {
        if other.is_empty() || self.ptr_eq(other) {
            return false;
        }
        if self.is_empty() {
            *self = other.clone();
            return true;
        }
        self.extend_sorted(other.as_slice())
    }
    fn extend_sorted(&mut self, other: &[Look]) -> bool {
        if other.is_empty() {
            return false;
        }
        let a = self.as_slice();
        if a.is_empty() {
            self.0 = Some(Rc::new(other.to_vec()));
            return true;
        }
        if other.len() == 1 {
            return self.insert(other[0]);
        }
        if a.len() == other.len() && a == other {
            return false;
        }
        // Fast path: strictly greater disjoint tail appends in place (COW only when shared).
        if a[a.len() - 1] < other[0] {
            self.vec_mut().extend_from_slice(other);
            return true;
        }
        // Single-pass read-only scan up to the first element in `other` missing from `a`.
        let mut i = 0;
        let mut j = 0;
        while i < a.len() && j < other.len() {
            match a[i].cmp(&other[j]) {
                std::cmp::Ordering::Less => i += 1,
                std::cmp::Ordering::Equal => {
                    i += 1;
                    j += 1;
                }
                std::cmp::Ordering::Greater => break,
            }
        }
        if j == other.len() {
            return false;
        }
        if i == a.len() {
            self.vec_mut().extend_from_slice(&other[j..]);
            return true;
        }
        let mut merged = Vec::with_capacity(a.len() + (other.len() - j));
        merged.extend_from_slice(&a[..i]);
        merged.push(other[j]);
        j += 1;
        while i < a.len() && j < other.len() {
            match a[i].cmp(&other[j]) {
                std::cmp::Ordering::Less => {
                    merged.push(a[i]);
                    i += 1;
                }
                std::cmp::Ordering::Equal => {
                    merged.push(a[i]);
                    i += 1;
                    j += 1;
                }
                std::cmp::Ordering::Greater => {
                    merged.push(other[j]);
                    j += 1;
                }
            }
        }
        merged.extend_from_slice(&a[i..]);
        merged.extend_from_slice(&other[j..]);
        self.0 = Some(Rc::new(merged));
        true
    }
    fn difference_into(&self, other: &Looks) -> Vec<Look> {
        let a = self.as_slice();
        if a.is_empty() || self.ptr_eq(other) {
            return Vec::new();
        }
        let b = other.as_slice();
        let mut out = Vec::new();
        let mut i = 0;
        let mut j = 0;
        while i < a.len() && j < b.len() {
            match a[i].cmp(&b[j]) {
                std::cmp::Ordering::Less => {
                    out.push(a[i]);
                    i += 1;
                }
                std::cmp::Ordering::Equal => {
                    i += 1;
                    j += 1;
                }
                std::cmp::Ordering::Greater => j += 1,
            }
        }
        out.extend_from_slice(&a[i..]);
        out
    }
    fn from_vec(mut v: Vec<Look>) -> Self {
        if v.is_empty() {
            return Looks(None);
        }
        if v.len() > 1 {
            v.sort_unstable();
            v.dedup();
        }
        Looks(Some(Rc::new(v)))
    }
    fn replace_in_place(&mut self, f: &dyn Fn(&Look) -> Look) {
        let slice = self.as_slice();
        if !slice.iter().any(|l| f(l) != *l) {
            return;
        }
        let v = self.vec_mut();
        for l in v.iter_mut() {
            *l = f(l);
        }
        if v.len() > 1 {
            v.sort_unstable();
            v.dedup();
        }
    }
}

impl IntoIterator for Looks {
    type Item = Look;
    type IntoIter = std::vec::IntoIter<Look>;
    fn into_iter(self) -> Self::IntoIter {
        match self.0 {
            None => Vec::new().into_iter(),
            Some(rc) => Rc::try_unwrap(rc).unwrap_or_else(|r| (*r).clone()).into_iter(),
        }
    }
}

impl<'a> IntoIterator for &'a Looks {
    type Item = &'a Look;
    type IntoIter = std::slice::Iter<'a, Look>;
    fn into_iter(self) -> Self::IntoIter {
        self.as_slice().iter()
    }
}

impl FromIterator<Look> for Looks {
    fn from_iter<T: IntoIterator<Item = Look>>(iter: T) -> Self {
        Looks::from_vec(iter.into_iter().collect())
    }
}

impl Extend<Look> for Looks {
    fn extend<T: IntoIterator<Item = Look>>(&mut self, iter: T) {
        let extra = iter.into_iter();
        let (lo, _) = extra.size_hint();
        if lo == 0 && self.is_empty() {
            let mut v = Vec::new();
            for l in extra {
                v.push(l);
            }
            if !v.is_empty() {
                if v.len() > 1 {
                    v.sort_unstable();
                    v.dedup();
                }
                self.0 = Some(Rc::new(v));
            }
            return;
        }
        let mut added = false;
        for l in extra {
            if self.len() < 4 {
                self.insert(l);
            } else {
                self.vec_mut().push(l);
                added = true;
            }
        }
        if added {
            let v = self.vec_mut();
            v.sort_unstable();
            v.dedup();
        }
    }
}

impl From<[Look; 1]> for Looks {
    fn from(a: [Look; 1]) -> Self {
        Looks(Some(Rc::new(vec![a[0]])))
    }
}

impl From<[Look; 2]> for Looks {
    fn from(a: [Look; 2]) -> Self {
        if a[0] < a[1] {
            Looks(Some(Rc::new(vec![a[0], a[1]])))
        } else if a[0] == a[1] {
            Looks(Some(Rc::new(vec![a[0]])))
        } else {
            Looks(Some(Rc::new(vec![a[1], a[0]])))
        }
    }
}

fn look(owner: Owner, slot: bool) -> Look {
    let (field, part) = (Path::WHOLE, Path::WHOLE);
    Look { owner, field, part, slot, many: false, write: false, home: false, guess: false, stale: 0 }
}

/// Into the memory an owner holds, rather than the owner's own slot.
fn into_memory(ls: Looks) -> Looks {
    ls.into_iter().map(|l| Look { slot: false, ..l }).collect()
}

/// Sits in a part of a value that isn't known.
fn blurred(ls: Looks) -> Looks {
    ls.into_iter().filter_map(|l| l.opened(Path::UNKNOWN)).collect()
}

/// Into memory somewhere in what an owner holds.
fn somewhere_in(ls: Looks) -> Looks {
    ls.into_iter().map(|l| Look { slot: false, ..l.vague() }).collect()
}

/// The part `f` of a value that holds these looks.
fn open_slice(ls: &[Look], f: Path) -> Looks {
    ls.iter().filter_map(|l| l.opened(f)).collect()
}

/// The part `f` of a value that holds these looks.
fn open(ls: &Looks, f: Path) -> Looks {
    open_slice(ls.as_slice(), f)
}

/// Now in part `f` of a larger value.
fn put_in(ls: Looks, f: Path) -> Looks {
    ls.into_iter().map(|l| Look { part: f.then(l.part), ..l }).collect()
}

/// Hybrid sparse borrow state: `Owner::Slot(s)` is kept sorted in a compact 16-byte/entry
/// `Vec<(usize, Looks)>` (2x smaller than `(Owner, Looks)`, zero enum tag compare), while rare
/// non-slot owners (`Lent`, `Inside`, `CallerRegion`, `Waiting`, `Probe`) stay in `other`.
/// Combined with COW `Looks` (`Option<Rc<_>>`), clones only bump refcounts and shared subsets
/// skip merges in one pointer comparison.
#[derive(Clone, Default)]
struct State {
    slots: Vec<(usize, Looks)>,
    other: Vec<(Owner, Looks)>,
}

impl State {
    fn for_each_mut(&mut self, mut f: impl FnMut(&mut Looks)) {
        for (_, ls) in &mut self.slots {
            if !ls.is_empty() {
                f(ls);
            }
        }
        for (_, ls) in &mut self.other {
            if !ls.is_empty() {
                f(ls);
            }
        }
    }
    fn iter_non_empty(&self) -> impl Iterator<Item = (Owner, &Looks)> {
        self.slots
            .iter()
            .filter(|(_, ls)| !ls.is_empty())
            .map(|(s, ls)| (Owner::Slot(*s), ls))
            .chain(self.other.iter().filter(|(_, ls)| !ls.is_empty()).map(|(o, ls)| (*o, ls)))
    }
    #[inline]
    fn join_vec<K: Copy + Ord>(dst: &mut Vec<(K, Looks)>, mut src: Vec<(K, Looks)>) -> bool {
        let mut new = false;
        if dst.is_empty() {
            for (k, ls) in src {
                if !ls.is_empty() {
                    dst.push((k, ls));
                    new = true;
                }
            }
            return new;
        }
        if src.is_empty() {
            return false;
        }
        let mut i = 0;
        let mut j = 0;
        let mut found_new = false;
        while i < dst.len() && j < src.len() {
            match dst[i].0.cmp(&src[j].0) {
                std::cmp::Ordering::Less => i += 1,
                std::cmp::Ordering::Equal => {
                    if !src[j].1.is_empty() {
                        new |= dst[i].1.extend_sorted_looks(&src[j].1);
                    }
                    i += 1;
                    j += 1;
                }
                std::cmp::Ordering::Greater => {
                    if !src[j].1.is_empty() {
                        found_new = true;
                        break;
                    }
                    j += 1;
                }
            }
        }
        if !found_new {
            while j < src.len() && src[j].1.is_empty() {
                j += 1;
            }
            if j == src.len() {
                return new;
            }
            for pair in src.drain(j..) {
                if !pair.1.is_empty() {
                    dst.push(pair);
                    new = true;
                }
            }
            return new;
        }
        let old = std::mem::take(dst);
        let mut merged = Vec::with_capacity(old.len() + (src.len() - j));
        let mut it_a = old.into_iter();
        merged.extend(it_a.by_ref().take(i));
        let mut it_a = it_a.peekable();
        let mut it_b = src.into_iter().skip(j).filter(|(_, ls)| !ls.is_empty()).peekable();
        if let Some(first_b) = it_b.next() {
            merged.push(first_b);
            new = true;
        }
        while let (Some(a), Some(b)) = (it_a.peek(), it_b.peek()) {
            match a.0.cmp(&b.0) {
                std::cmp::Ordering::Less => {
                    if let Some(pair) = it_a.next() {
                        merged.push(pair);
                    }
                }
                std::cmp::Ordering::Equal => {
                    if let (Some((k, mut la)), Some((_, lb))) = (it_a.next(), it_b.next()) {
                        new |= la.extend_sorted_looks(&lb);
                        merged.push((k, la));
                    }
                }
                std::cmp::Ordering::Greater => {
                    if let Some(pair) = it_b.next() {
                        new = true;
                        merged.push(pair);
                    }
                }
            }
        }
        merged.extend(it_a);
        for pair in it_b {
            new = true;
            merged.push(pair);
        }
        *dst = merged;
        new
    }
    #[inline]
    fn join_vec_ref<K: Copy + Ord>(dst: &mut Vec<(K, Looks)>, src: &[(K, Looks)]) -> bool {
        let mut new = false;
        if dst.is_empty() {
            for (k, ls) in src {
                if !ls.is_empty() {
                    dst.push((*k, ls.clone()));
                    new = true;
                }
            }
            return new;
        }
        if src.is_empty() {
            return false;
        }
        let mut i = 0;
        let mut j = 0;
        let mut found_new = false;
        while i < dst.len() && j < src.len() {
            match dst[i].0.cmp(&src[j].0) {
                std::cmp::Ordering::Less => i += 1,
                std::cmp::Ordering::Equal => {
                    if !src[j].1.is_empty() {
                        new |= dst[i].1.extend_sorted_looks(&src[j].1);
                    }
                    i += 1;
                    j += 1;
                }
                std::cmp::Ordering::Greater => {
                    if !src[j].1.is_empty() {
                        found_new = true;
                        break;
                    }
                    j += 1;
                }
            }
        }
        if !found_new {
            while j < src.len() && src[j].1.is_empty() {
                j += 1;
            }
            if j == src.len() {
                return new;
            }
            for (k, ls) in &src[j..] {
                if !ls.is_empty() {
                    dst.push((*k, ls.clone()));
                    new = true;
                }
            }
            return new;
        }
        let old = std::mem::take(dst);
        let mut merged = Vec::with_capacity(old.len() + (src.len() - j));
        let mut it_a = old.into_iter();
        merged.extend(it_a.by_ref().take(i));
        let mut it_a = it_a.peekable();
        let mut it_b = src[j..].iter().filter(|(_, ls)| !ls.is_empty()).peekable();
        if let Some((k, ls)) = it_b.next() {
            merged.push((*k, ls.clone()));
            new = true;
        }
        while let (Some(a), Some(b)) = (it_a.peek(), it_b.peek()) {
            match a.0.cmp(&b.0) {
                std::cmp::Ordering::Less => {
                    if let Some(pair) = it_a.next() {
                        merged.push(pair);
                    }
                }
                std::cmp::Ordering::Equal => {
                    if let (Some((k, mut la)), Some((_, lb))) = (it_a.next(), it_b.next()) {
                        new |= la.extend_sorted_looks(&lb);
                        merged.push((k, la));
                    }
                }
                std::cmp::Ordering::Greater => {
                    if let Some((k, ls)) = it_b.next() {
                        new = true;
                        merged.push((*k, ls.clone()));
                    }
                }
            }
        }
        merged.extend(it_a);
        for (k, ls) in it_b {
            new = true;
            merged.push((*k, ls.clone()));
        }
        *dst = merged;
        new
    }
    /// Whether anything is new.
    fn join(&mut self, other: State) -> bool {
        let a = Self::join_vec(&mut self.slots, other.slots);
        let b = Self::join_vec(&mut self.other, other.other);
        a || b
    }
    /// Borrowed counterpart of [`State::join`]: avoids cloning the entire `State` on
    /// `Step::Maybe` edges, cloning `Looks` only by bumping `Rc` refcounts.
    fn join_ref(&mut self, other: &State) -> bool {
        let a = Self::join_vec_ref(&mut self.slots, &other.slots);
        let b = Self::join_vec_ref(&mut self.other, &other.other);
        a || b
    }
    #[inline]
    fn put(&mut self, o: Owner, ls: Looks) {
        if let Owner::Slot(s) = o {
            match self.slots.binary_search_by_key(&s, |(k, _)| *k) {
                Ok(i) => {
                    if ls.is_empty() {
                        self.slots.remove(i);
                    } else {
                        self.slots[i].1 = ls;
                    }
                }
                Err(i) if !ls.is_empty() => self.slots.insert(i, (s, ls)),
                Err(_) => {}
            }
            return;
        }
        match self.other.binary_search_by_key(&o, |(k, _)| *k) {
            Ok(i) => {
                if ls.is_empty() {
                    self.other.remove(i);
                } else {
                    self.other[i].1 = ls;
                }
            }
            Err(i) if !ls.is_empty() => self.other.insert(i, (o, ls)),
            Err(_) => {}
        }
    }
    #[inline]
    fn remove(&mut self, o: Owner) {
        if let Owner::Slot(s) = o {
            if let Ok(i) = self.slots.binary_search_by_key(&s, |(k, _)| *k) {
                self.slots.remove(i);
            }
            return;
        }
        if let Ok(i) = self.other.binary_search_by_key(&o, |(k, _)| *k) {
            self.other.remove(i);
        }
    }
    #[inline]
    fn get_mut(&mut self, o: Owner) -> Option<&mut Looks> {
        if let Owner::Slot(s) = o {
            return self
                .slots
                .binary_search_by_key(&s, |(k, _)| *k)
                .ok()
                .map(|i| &mut self.slots[i].1);
        }
        self.other
            .binary_search_by_key(&o, |(k, _)| *k)
            .ok()
            .map(|i| &mut self.other[i].1)
    }
    #[inline]
    fn entry_or_default(&mut self, o: Owner) -> &mut Looks {
        if let Owner::Slot(s) = o {
            return match self.slots.binary_search_by_key(&s, |(k, _)| *k) {
                Ok(i) => &mut self.slots[i].1,
                Err(i) => {
                    self.slots.insert(i, (s, Looks::new()));
                    &mut self.slots[i].1
                }
            };
        }
        match self.other.binary_search_by_key(&o, |(k, _)| *k) {
            Ok(i) => &mut self.other[i].1,
            Err(i) => {
                self.other.insert(i, (o, Looks::new()));
                &mut self.other[i].1
            }
        }
    }
    #[inline]
    fn of_ref(&self, o: Owner) -> &[Look] {
        if let Owner::Slot(s) = o {
            return self
                .slots
                .binary_search_by_key(&s, |(k, _)| *k)
                .ok()
                .map_or(&[], |i| self.slots[i].1.as_slice());
        }
        self.other
            .binary_search_by_key(&o, |(k, _)| *k)
            .ok()
            .map_or(&[], |i| self.other[i].1.as_slice())
    }
    #[inline]
    fn of(&self, o: Owner) -> Looks {
        if let Owner::Slot(s) = o {
            return self
                .slots
                .binary_search_by_key(&s, |(k, _)| *k)
                .ok()
                .map_or_else(Looks::new, |i| self.slots[i].1.clone());
        }
        self.other
            .binary_search_by_key(&o, |(k, _)| *k)
            .ok()
            .map_or_else(Looks::new, |i| self.other[i].1.clone())
    }
    fn any_look(&self, mut f: impl FnMut(&Look) -> bool) -> bool {
        self.slots.iter().any(|(_, ls)| ls.iter().any(&mut f))
            || self.other.iter().any(|(_, ls)| ls.iter().any(&mut f))
    }
    fn mark(&mut self, f: &dyn Fn(&Look) -> Look) {
        self.for_each_mut(|ls| ls.replace_in_place(f));
    }
    #[inline]
    fn forget_slots(&mut self, from: usize, to: usize, ends: &[bool]) {
        self.slots
            .retain(|(s, _)| !((from..to).contains(s) && !ends.get(*s).copied().unwrap_or(false)));
    }
    fn clear_waiting(&mut self) {
        self.other.retain(|(o, _)| !matches!(o, Owner::Waiting(_)));
    }
    /// Everything stored behind these looks.
    fn load(&self, ls: &Looks) -> Looks {
        self.load_slice(ls.as_slice(), BEHIND)
    }
    fn load_slice(&self, ls: &[Look], on: u16) -> Looks {
        let mut out = Looks::new();
        for l in ls {
            let h = self.of_ref(l.owner);
            if !h.is_empty() {
                out.extend(h.iter().filter_map(|x| x.opened(l.field)));
            }
            if let Owner::Lent(p) | Owner::Inside(p) = l.owner {
                let field = l.field.push(on);
                let inside = look(Owner::Inside(p), false);
                out.insert(Look { field, many: true, write: true, ..inside });
            }
        }
        out
    }
    /// Stores a value in the place `at`.
    fn store(&mut self, at: &Look, ls: &[Look]) {
        if ls.is_empty() {
            return;
        }
        let field = at.field;
        let dst = self.entry_or_default(at.owner);
        dst.extend(ls.iter().map(|l| Look { part: field.then(l.part), ..*l }));
    }
    /// These looks, and everything that can be reached through them.
    fn deep_slice(&self, ls: &[Look]) -> Looks {
        let mut all = Looks::from_sorted_vec(ls.to_vec());
        let mut next = all.clone();
        while !next.is_empty() {
            // How many views deep makes no difference here.
            let loaded = self.load_slice(next.as_slice(), ANY);
            let diff = loaded.difference_into(&all);
            if diff.is_empty() {
                break;
            }
            all.extend_sorted(&diff);
            next = Looks::from_sorted_vec(diff);
        }
        all
    }
    fn deep(&self, ls: &Looks) -> Looks {
        self.deep_slice(ls.as_slice())
    }
}

/// What a caller needs to know about a body, with parameters by position.
#[derive(Clone, PartialEq, Default)]
struct Summary {
    ret: Looks,
    /// What is stored in which owner. `Look::part` says where in it.
    stores: BTreeSet<(Owner, Look)>,
    frees: BTreeSet<(Owner, Path)>,
    /// Memory of a parameter that every result takes over: (parameter, part of it, part of
    /// the result). `None` before the first result.
    keeps: Option<BTreeSet<(usize, Path, Path)>>,
    /// Memory of a parameter that ends up somewhere: (parameter, part of it, where, in what
    /// part). What lives in a region stays there.
    moves: BTreeSet<(usize, Path, Owner, Path)>,
    /// Closures it was given and calls: where each came from, and what it is given at which
    /// position. `None` for a call with nothing.
    calls: BTreeSet<(Owner, Path, Option<(usize, Look)>)>,
    /// It copies a `T` without moving it, which is wrong for one that owns memory.
    copies: bool,
    /// It is wrong, for this cause, if a closure it is given stores a view of what that
    /// closure is given.
    doubt: Option<u32>,
}

#[derive(Clone)]
struct Cause {
    code: &'static str,
    why: String,
    fix: String,
}

const TWICE: &str = "this owns memory that is not moved out of where it is, so two values would \
                     free it; lend it with `&`, or copy what is in it";

/// What a body is run with: what each value looks at, and where the memory it owns is.
type Given = Vec<(Owner, Option<(Owner, Path)>)>;

struct Pass<'a> {
    bodies: &'a [Body],
    by_name: HashMap<&'a str, usize>,
    sums: Vec<Summary>,
    callers: Vec<BTreeSet<usize>>,
    /// The body being walked.
    now: usize,
    fields: HashMap<String, u16>,
    causes: Vec<Cause>,
    cause_map: HashMap<String, u32>,
    shown: bool,
    sum: Summary,
    /// Which slots of the body something may look at.
    seen_slots: Vec<bool>,
    waiting: usize,
    /// The step being walked.
    span: Span,
    diags: Vec<TypeDiag>,
    seen: HashSet<(u32, u32)>,
}

pub(crate) fn check(bodies: &[Body]) -> Vec<TypeDiag> {
    let mut p = Pass {
        bodies,
        by_name: HashMap::new(),
        sums: vec![Summary::default(); bodies.len()],
        callers: vec![BTreeSet::new(); bodies.len()],
        now: 0,
        fields: HashMap::new(),
        causes: vec![Cause { code: "E_USE_AFTER_FREE", why: String::new(), fix: String::new() }],
        cause_map: HashMap::new(),
        shown: std::env::var_os("PHASE_SHOW_LOOKS").is_some(),
        sum: Summary::default(),
        seen_slots: Vec::new(),
        waiting: 0,
        span: Span::default(),
        diags: Vec::new(),
        seen: HashSet::new(),
    };
    for (i, b) in bodies.iter().enumerate() {
        p.by_name.extend(b.name.as_deref().map(|n| (n, i)));
    }
    // Sum bodies up until nothing changes, what is called first, revisiting only callers of
    // what changed.
    let order = p.callees_first();
    let mut rank = vec![0; bodies.len()];
    order.iter().enumerate().for_each(|(i, b)| rank[*b] = i);
    let mut todo: BTreeSet<usize> = (0..bodies.len()).collect();
    let mut found: Vec<Vec<TypeDiag>> = vec![Vec::new(); bodies.len()];
    let mut left = 20 * bodies.len() + 200;
    while let Some(i) = todo.pop_first() {
        let i = order[i];
        let s = p.walk(i);
        found[i] = std::mem::take(&mut p.diags);
        p.seen.clear();
        if p.sums[i] == s {
            continue;
        }
        p.sums[i] = s;
        todo.extend(p.callers[i].iter().map(|c| rank[*c]));
        if left == 0 {
            return vec![TypeDiag {
                code: "E_MEMORY_CHECK_UNFINISHED".into(),
                message: "the functions here call each other in too many ways to follow what \
                          each one frees; split them up"
                    .into(),
                span: bodies[i].steps.first().map_or(Span::default(), |s| s.1),
                node_id: None,
            }];
        }
        left -= 1;
    }
    // The last walk of a body saw the last word on everything it calls.
    let mut all: Vec<TypeDiag> = found.into_iter().flatten().collect();
    all.sort_by_key(|d| (d.span.start, d.span.end));
    all
}

/// Whether a value of this type may take memory along when it goes somewhere else.
fn gives(t: &HirType) -> bool {
    steps::frees(t) || steps::unknown(t)
}

fn is_ref(t: &HirType) -> bool {
    matches!(t, HirType::Ref { .. } | HirType::MutRef { .. } | HirType::RefSlice { .. })
}

fn is_list(t: &HirType) -> bool {
    match t {
        HirType::Ref { inner, .. } | HirType::MutRef { inner, .. } => is_list(inner),
        HirType::Tensor { .. } | HirType::RefSlice { .. } | HirType::Slice { .. } => true,
        t => matches!(t, HirType::Str),
    }
}

/// Whether a `&mut` can be reached in a value of this type, and one to something that frees
/// memory when it is replaced.
fn writes(t: &HirType) -> (bool, bool) {
    let any = |it: &mut dyn Iterator<Item = &HirType>| {
        it.map(writes).fold((false, false), |a, b| (a.0 | b.0, a.1 | b.1))
    };
    match t {
        HirType::MutRef { inner, .. } => {
            (steps::holds(inner), gives(inner) || writes(inner).1)
        }
        HirType::RefSlice { is_mut: true, elem, .. } => (steps::holds(elem), gives(elem)),
        HirType::Ref { inner: t, .. }
        | HirType::RefSlice { elem: t, .. }
        | HirType::Slice { elem: t }
        | HirType::Array { elem: t, .. }
        | HirType::Tensor { elem: t, .. } => writes(t),
        HirType::Tuple(ts) => any(&mut ts.iter()),
        HirType::Struct { fields, .. } => any(&mut fields.iter().map(|f| &f.1)),
        HirType::Enum { variants, .. } => any(&mut variants.iter().flat_map(|v| &v.1)),
        HirType::Infer(_) | HirType::Named(_) => (true, true),
        t if steps::unknown(t) => (true, true),
        _ => (false, false),
    }
}

/// Which code a closure runs. `None` when the caller handed it in.
fn codes(closure: &Looks) -> BTreeSet<Option<usize>> {
    // What it caught sits in parts of its own.
    let own = closure.iter().filter(|l| l.part.len() == 0 || !l.part.exact());
    own.filter_map(|l| match l.owner {
        Owner::Code(c) => Some(Some(c)),
        Owner::Lent(_) | Owner::Inside(_) => Some(None),
        _ => None,
    })
    .collect()
}

impl<'a> Pass<'a> {
    fn callees_first(&self) -> Vec<usize> {
        let calls = |i: usize| -> Vec<usize> {
            let of = self.bodies[i].steps.iter().filter_map(|(s, _)| match s {
                Step::Run(Run { what: What::Known(n), .. }) | Step::Code(_, Code::Fn(n)) => {
                    self.by_name.get(n.as_str()).copied()
                }
                Step::Code(_, Code::Closure(c)) => Some(*c),
                _ => None,
            });
            of.collect()
        };
        let mut seen = vec![false; self.bodies.len()];
        let mut out = Vec::new();
        for i in 0..self.bodies.len() {
            // What is left to visit of each body on the way down.
            let mut way = Vec::new();
            if !std::mem::replace(&mut seen[i], true) {
                way.push((i, calls(i)));
            }
            while let Some((b, left)) = way.last_mut() {
                match left.pop() {
                    Some(c) if !std::mem::replace(&mut seen[c], true) => way.push((c, calls(c))),
                    Some(_) => {}
                    None => {
                        out.push(*b);
                        way.pop();
                    }
                }
            }
        }
        out
    }

    fn field(&mut self, f: &str) -> Path {
        if f == steps::ITEM {
            return Path::WHOLE.push(SOME);
        }
        let next = (self.fields.len() + 1).min(ANY as usize) as u16;
        let id = *self.fields.entry(f.to_string()).or_insert(next);
        Path::WHOLE.push(if id < SOME { id } else { ANY })
    }

    fn path(&mut self, fields: &[String]) -> Path {
        fields.iter().fold(Path::WHOLE, |p, f| p.then(self.field(f)))
    }

    fn cause(&mut self, why: String, fix: &str) -> u32 {
        self.cause_code("E_USE_AFTER_FREE", why, fix)
    }

    fn cause_code(&mut self, code: &'static str, why: String, fix: &str) -> u32 {
        if let Some(&id) = self.cause_map.get(&why) {
            return id;
        }
        let id = self.causes.len() as u32;
        self.cause_map.insert(why.clone(), id);
        self.causes.push(Cause { code, why, fix: fix.to_string() });
        id
    }

    fn name_of(&self, o: Owner) -> String {
        let b = &self.bodies[self.now];
        let slot = match o {
            Owner::Slot(s) => Some(s),
            Owner::Lent(i) => b.params.get(i).copied(),
            _ => None,
        };
        let name = slot.map(|s| b.slots[s].name.as_str()).filter(|n| *n != "tmp");
        name.map_or("the value it looks at".into(), |n| format!("`{n}`"))
    }

    fn report(&mut self, message: String, span: Span) {
        self.report_code("E_USE_AFTER_FREE", message, span);
    }

    fn report_code(&mut self, code: &str, message: String, span: Span) {
        if self.seen.insert((span.start, span.end)) {
            self.diags.push(TypeDiag { code: code.into(), message, span, node_id: None });
        }
    }

    fn use_views(&mut self, ls: &Looks, what: &str, span: Span) {
        let mut stale = ls.iter().filter(|l| l.stale != 0).peekable();
        if let Some(l) = stale.peek().filter(|l| l.guess) {
            self.sum.doubt.get_or_insert(l.stale);
        }
        if let Some(l) = stale.find(|l| !l.guess) {
            let c = &self.causes[l.stale as usize];
            let why = format!("{what} looks at memory that is already freed: {}; {}", c.why, c.fix);
            self.report_code(c.code, why, span);
        }
    }

    /// Views of part `field` of `o` go stale. `held_only` is for a part that only gets a new
    /// value: views of its own slot, or of something around it, find the new value there.
    fn free(&mut self, st: &mut State, o: Owner, field: Path, held_only: bool, cause: u32) {
        if let Owner::Lent(_) | Owner::Inside(_) = o {
            self.sum.frees.insert((o, field));
        }
        if matches!(o, Owner::Slot(s) if self.bodies[self.now].slots[s].lent) {
            let who = self.name_of(o);
            self.report(
                format!(
                    "{who} is a copy of an item in the list this loop walks over, and this frees \
                     memory that the list still owns; change the item in its own place, `list[i]`"
                ),
                self.span,
            );
        }
        st.mark(&|l| {
            let hit = l.owner == o
                && l.stale == 0
                && l.field.meets(field)
                && !(held_only && (l.slot || l.field.is_around(field)));
            if hit { Look { stale: cause, ..*l } } else { *l }
        });
    }

    /// The memory of part `was` of `from` goes to part `field` of `to`. Views of the memory
    /// follow it. References to the place it was in go stale.
    fn give(
        &mut self,
        st: &mut State,
        (from, was): (Owner, Path),
        (to, field): (Owner, Path),
        maybe: bool,
        line: u32,
    ) {
        let hits = |l: &Look| l.owner == from && l.stale == 0 && l.field.meets(was);
        if from == to || !st.any_look(hits) {
            return;
        }
        let moved = self.cause_code(
            "E_BORROW_ALIAS",
            format!("{} is moved away on line {line}", self.name_of(from)),
            "take the view again from where it lives now",
        );
        let rewrite = |ls: &mut Looks| {
            if !ls.iter().any(hits) {
                return;
            }
            let mut out = Vec::with_capacity(ls.len() + 1);
            for l in ls.iter() {
                if !hits(l) {
                    out.push(*l);
                } else if l.slot {
                    out.push(Look { stale: moved, ..*l });
                } else {
                    if maybe || !l.field.is_in(was) {
                        out.push(*l);
                    }
                    let field = field.then(l.field.below(was));
                    out.push(Look { owner: to, field, ..*l });
                }
            }
            *ls = Looks::from_vec(out);
        };
        st.for_each_mut(rewrite);
    }

    /// What can be in a slot of this type.
    fn settle(&self, slot: usize, mut ls: Looks) -> Looks {
        let ty = &self.bodies[self.now].slots[slot].ty;
        if !steps::holds(ty) {
            ls.retain(|l| l.home && gives(ty));
        }
        let write = match ty {
            HirType::MutRef { .. } | HirType::RefSlice { is_mut: true, .. } => true,
            // What it looks at can't be replaced through it, only what lies behind that.
            t if steps::looks(t) => false,
            _ => return ls,
        };
        ls.into_iter().map(|l| Look { write, ..l }).collect()
    }

    fn set(&self, st: &mut State, slot: usize, ls: Looks) {
        st.put(Owner::Slot(slot), self.settle(slot, ls));
    }

    /// A view of `at`.
    fn view(&mut self, st: &State, at: &At, span: Span) -> Looks {
        let f = self.path(&at.fields);
        let from = match at.behind {
            true => st.of(Owner::Slot(at.slot)),
            false => [look(Owner::Slot(at.slot), true)].into(),
        };
        if at.behind && !(at.fields.is_empty() && at.inner) {
            self.use_views(&from, "this", span);
        }
        let seen = |l: Look| Look {
            many: l.many || at.many,
            slot: l.slot && !at.inner,
            ..l.at(f)
        };
        let to: Looks = from.into_iter().map(seen).collect();
        if at.inner {
            // The memory of what is there may have gone with its region.
            let mut gone = Vec::new();
            for l in to.iter() {
                let h = st.of_ref(l.owner);
                for x in h {
                    if let Some(ox) = x.opened(l.field) {
                        if ox.home {
                            gone.push(ox);
                        }
                    }
                }
            }
            let gone = Looks::from_vec(gone);
            self.use_views(&gone, "this", span);
        }
        to
    }

    fn start(&mut self, b: &Body) -> State {
        let mut st = State::default();
        for (i, &slot) in b.params.iter().enumerate() {
            let ty = &b.slots[slot].ty;
            let slice = matches!(ty, HirType::RefSlice { .. })
                || matches!(ty, HirType::Ref { inner, .. } | HirType::MutRef { inner, .. }
                    if matches!(**inner, HirType::Slice { .. }));
            let lent = look(Owner::Lent(i), !slice);
            // The views in a parameter that is a value of its own.
            let field = Path::WHOLE.push(BEHIND);
            let inside = Look { field, write: true, ..look(Owner::Inside(i), false) };
            let from: Looks = match ty {
                t if is_ref(t) => [lent].into(),
                HirType::Infer(_) => [lent, inside].into(),
                _ => [inside].into(),
            };
            self.set(&mut st, slot, from);
            if gives(ty) {
                for (k, p) in steps::parts(ty).iter().enumerate() {
                    let l = look(Owner::Slot(slot), false).at(self.path(p));
                    st.put(Owner::Probe(i, k), [l].into());
                }
            }
        }
        st
    }

    fn walk(&mut self, body: usize) -> Summary {
        self.now = body;
        self.sum = Summary::default();
        self.waiting = 0;
        let b = &self.bodies[body];
        let mut place = vec![0; b.labels];
        let mut ends = vec![false; b.slots.len()];
        for &p in &b.params {
            ends[p] = true;
        }
        // Nothing can look at the others.
        self.seen_slots = b.slots.iter().map(|s| gives(&s.ty)).collect();
        for (i, (s, _)) in b.steps.iter().enumerate() {
            match s {
                Step::Label(l) => place[*l] = i,
                Step::End(s, why) => {
                    ends[*s] = true;
                    self.seen_slots[*s] |= *why == Why::Region;
                }
                Step::Look(_, at) if !at.behind => self.seen_slots[at.slot] = true,
                _ => {}
            }
        }
        let shown = self.shown;
        let mut labels: Vec<Option<State>> = vec![None; b.labels];
        let mut start = self.start(b);
        let mut now = Some(start.clone());
        let mut pc = 0;
        while let Some((step, span)) = b.steps.get(pc) {
            pc += 1;
            if let Step::Label(l) = step {
                if let Some(st) = now.take() {
                    labels[*l].get_or_insert_default().join(st);
                }
                now.clone_from(&labels[*l]);
                continue;
            }
            let Some(st) = &mut now else { continue };
            if shown {
                eprintln!("{:?} {:?}", st.slots, st.other);
            }
            match step {
                Step::Maybe(l) => drop(labels[*l].get_or_insert_default().join_ref(st)),
                Step::Jump(l) => {
                    let new = labels[*l].is_none();
                    let st = now.take().unwrap_or_default();
                    // Every round only adds looks, and there are only so many.
                    if (labels[*l].get_or_insert_default().join(st) || new) && place[*l] < pc {
                        pc = place[*l];
                    }
                }
                Step::Return(ret) => {
                    let mut st = now.take().unwrap_or_default();
                    self.leave(&mut st, *ret, *span);
                    // A closure can run again, with what it left in the things it caught.
                    let mut added = false;
                    for &s in &b.params[..b.caught] {
                        let o = Owner::Slot(s);
                        let moved = st.of(o);
                        st.remove(o);
                        if !moved.is_empty() {
                            added |= start.entry_or_default(o).extend_sorted(moved.as_slice());
                        }
                    }
                    if added {
                        now = Some(start.clone());
                        pc = 0;
                    }
                }
                Step::Forget(from, to) => st.forget_slots(*from, *to, &ends),
                Step::Run(r) => self.run(st, r, *span),
                step => self.step(st, b, step, *span),
            }
        }
        std::mem::take(&mut self.sum)
    }

    fn step(&mut self, st: &mut State, b: &Body, step: &Step, span: Span) {
        let line = span.line;
        self.span = span;
        let held = |st: &State, slot: usize| st.of(Owner::Slot(slot));
        match step {
            Step::Move(p, to) => {
                let was = self.path(&p.fields);
                self.give(st, (Owner::Slot(p.slot), was), (Owner::Slot(*to), Path::WHOLE), false, line);
            }
            Step::New(to) => self.set(st, *to, Looks::new()),
            Step::Look(to, at) => {
                let ls = self.view(st, at, span);
                self.set(st, *to, ls);
            }
            Step::Load(to, at) => {
                let ls = if at.behind {
                    let at = self.view(st, at, span);
                    st.load(&at)
                } else {
                    let f = self.path(&at.fields);
                    open(&held(st, at.slot), f)
                };
                let what = match (at.behind, at.fields.is_empty()) {
                    (false, true) => self.name_of(Owner::Slot(at.slot)),
                    _ => "this".into(),
                };
                let ls = self.settle(*to, ls);
                self.use_views(&ls, &what, span);
                st.put(Owner::Slot(*to), ls);
            }
            Step::Put(to, from, more) => {
                let (f, t) = (self.path(&from.fields), self.path(&to.fields));
                let ls = put_in(open(&held(st, from.slot), f), t);
                let mut all = if *more { held(st, to.slot) } else { Looks::new() };
                all.extend(self.settle(to.slot, ls));
                st.put(Owner::Slot(to.slot), all);
                if gives(&b.slots[from.slot].ty) {
                    self.give(st, (Owner::Slot(from.slot), f), (Owner::Slot(to.slot), t), false, line);
                }
            }
            Step::Renew(to, parts) => {
                let place = held(st, *to);
                for l in place.iter().filter(|l| l.stale == 0) {
                    let c = self.cause_code(
                        "E_BORROW_ALIAS",
                        format!(
                            "{} gets a new value on line {line}, which frees the old one",
                            self.name_of(l.owner)
                        ),
                        "take the view again after that line, or keep a copy",
                    );
                    for p in parts {
                        let f = l.field.then(self.path(p));
                        self.free(st, l.owner, f, true, c);
                    }
                }
                st.put(Owner::Slot(*to), place);
            }
            Step::Store(to, from, whole) => {
                let at = held(st, *to);
                self.use_views(&at, "the place written to", span);
                let live: Vec<Look> = at.iter().filter(|l| l.stale == 0).copied().collect();
                if gives(&b.slots[*from].ty) {
                    let from = (Owner::Slot(*from), Path::WHOLE);
                    for l in &live {
                        self.give(st, from, (l.owner, l.field), live.len() > 1, line);
                    }
                }
                let new = held(st, *from);
                if let ([l], true) = (&live[..], *whole && at.len() == 1) {
                    let known = matches!(l.owner, Owner::Slot(_) | Owner::Lent(_));
                    if known && l.slot && !l.many && l.field.exact() {
                        // Exactly this place, so what was in it before is gone.
                        let held = st.entry_or_default(l.owner);
                        held.retain(|x| !x.part.is_in(l.field));
                    }
                }
                live.iter().filter(|_| !new.is_empty()).for_each(|l| st.store(l, new.as_slice()));
            }
            Step::Spend(at, by) => {
                let who = self.name_of(Owner::Slot(at.slot));
                let c = match by.as_str() {
                    "_" => self.cause(
                        format!("{who} is thrown away by `_` on line {line}"),
                        "keep it under a name for as long as the view is used",
                    ),
                    _ => self.handed(&who, by, line),
                };
                let f = self.path(&at.fields);
                self.free(st, Owner::Slot(at.slot), f, false, c);
            }
            Step::Twice(true) => self.sum.copies = true,
            Step::Twice(false) => self.report_code("E_USE_AFTER_MOVE", TWICE.into(), span),
            Step::Alloc(to, region, home) => {
                let o = region.map_or(Owner::CallerRegion, Owner::Slot);
                let l = Look { home: *home, ..look(o, false) };
                st.entry_or_default(Owner::Slot(*to)).insert(l);
            }
            Step::Item(to, list, made) => {
                let at = held(st, *list);
                let mut ls = st.load(&at);
                if *made {
                    ls.extend(somewhere_in(at));
                    ls = blurred(ls);
                } else {
                    let vague = |l| Look { part: Path::UNKNOWN, many: true, ..l };
                    ls.extend(at.into_iter().map(vague));
                }
                ls.retain(|l| !l.home);
                self.set(st, *to, ls);
            }
            Step::Lent(to, list, parts, all) => {
                let item = self.path(&[steps::ITEM.into()]);
                let at = held(st, *list);
                for p in parts {
                    let p = self.path(p);
                    let part = if *all { item.then(p) } else { p };
                    let mine = |l: &Look| {
                        let field = l.field.then(item).then(p);
                        Look { field, part, slot: false, home: true, many: true, ..*l }
                    };
                    st.entry_or_default(Owner::Slot(*to)).extend(at.iter().map(mine));
                }
            }
            Step::Vague(v) => {
                let at = held(st, *v);
                let mut ls = blurred(at.iter().copied().map(Look::vague).collect());
                ls.extend(st.load(&at));
                st.put(Owner::Slot(*v), ls);
            }
            Step::Use(v, what) => {
                let ls = held(st, *v);
                self.use_views(&ls, what, span);
                if let Some(ls) = st.get_mut(Owner::Slot(*v)) {
                    ls.retain(|l| l.stale == 0);
                }
            }
            Step::Code(to, code) => {
                let c = match code {
                    Code::Fn(n) => self.by_name.get(n.as_str()).copied(),
                    Code::Closure(i) => Some(*i),
                };
                if let Some(c) = c {
                    st.entry_or_default(Owner::Slot(*to)).insert(look(Owner::Code(c), true));
                }
            }
            // A closure keeps its copy of a view it caught.
            Step::End(s, _) if b.slots[*s].caught && !b.slots[*s].owned => {}
            Step::End(s, why) => self.end(st, *s, *why, line),
            _ => {}
        }
    }

    fn end(&mut self, st: &mut State, slot: usize, why: Why, line: u32) {
        let o = Owner::Slot(slot);
        if self.bodies[self.now].slots[slot].lent {
            self.give_back(st, slot);
        }
        let seen = self.seen_slots[slot];
        if seen && st.any_look(|l| l.owner == o && l.stale == 0) {
            let name = self.name_of(o);
            let named = name.starts_with('`');
            let c = match why {
                Why::Region => self.cause(
                    format!("region {name} frees everything in it when it closes"),
                    "use it inside the region, or allocate it in an outer one",
                ),
                Why::Line => self.cause(
                    format!("the value made on line {line} has no name of its own, so it is freed when that line ends"),
                    "give it a name first with `let`",
                ),
                Why::Block if named => self.cause(
                    format!("{name} is freed when its block ends"),
                    "hand back the owned value itself, or make the owner outside this block",
                ),
                Why::Block => self.cause(
                    "the value made here has no name of its own, so it is freed when its block ends".into(),
                    "give it a name first with `let`, in the place that needs it for longest",
                ),
            };
            // A value that lives in a region goes with it, wherever it was put.
            let mut homes: Vec<(Owner, Path)> = Vec::new();
            for (at, ls) in st.iter_non_empty() {
                for l in ls.iter() {
                    if l.home && l.owner == o {
                        homes.push((at, l.part));
                    }
                }
            }
            for (at, part) in homes {
                self.free(st, at, part, true, c);
            }
            self.free(st, o, Path::WHOLE, false, c);
        }
        st.remove(o);
    }

    /// The loop goes on to the next item. What this one owns was the list's all along, so
    /// views of that go on, and only references to the copy itself are lost.
    fn give_back(&mut self, st: &mut State, slot: usize) {
        let o = Owner::Slot(slot);
        let c = self.cause(
            format!("{} is a copy of an item, and the next one takes its place", self.name_of(o)),
            "take a reference to the item in the list itself, `&list[i]`",
        );
        st.mark(&|l| if l.owner == o && l.slot && l.stale == 0 { Look { stale: c, ..*l } } else { *l });
        let homes: Vec<Look> = st.of(o).into_iter().filter(|l| l.home).collect();
        for (i, l) in homes.iter().enumerate() {
            let more = homes[i + 1..].iter().any(|m| m.part == l.part);
            self.give(st, (o, l.part), (l.owner, l.field), more, 0);
        }
    }

    fn handed(&mut self, who: &str, to: &str, line: u32) -> u32 {
        self.cause_code(
            "E_BORROW_ALIAS",
            format!("{who} is handed over to `{to}` on line {line}, which frees it"),
            "lend it with `&` instead, or finish with the view first",
        )
    }

    /// Everything here has ended: views of it must not get out.
    fn leave(&mut self, st: &mut State, ret: usize, span: Span) {
        let ret = Owner::Slot(ret);
        let back = st.of(ret);
        self.use_views(&back, "the value handed back", span);
        let closure = self.bodies[self.now].name.is_none();
        let outside = ["something stored outside this function", "something stored outside this closure"];
        let out = |l: &Look| -> Option<Look> {
            let owner = match l.owner {
                o if o == ret => Owner::Itself,
                Owner::Slot(_) | Owner::Waiting(_) | Owner::Probe(..) => return None,
                o => o,
            };
            (l.stale == 0).then_some(Look { owner, ..*l })
        };
        self.sum.ret.extend(back.iter().filter_map(out));
        let other_refs: Vec<(Owner, Looks)> = st
            .other
            .iter()
            .filter(|(o, _)| matches!(o, Owner::Lent(_) | Owner::Inside(_) | Owner::CallerRegion))
            .map(|(o, ls)| (*o, ls.iter().filter(|l| !l.guess).copied().collect()))
            .collect();
        for (o, ls) in other_refs {
            self.use_views(&ls, outside[closure as usize], span);
            self.sum.stores.extend(ls.iter().filter_map(out).map(|l| (o, l)));
        }
        // Where the memory of the parameters went.
        let mut keeps = BTreeSet::new();
        let b = &self.bodies[self.now];
        for (i, slot) in b.params.iter().enumerate().filter(|p| gives(&b.slots[*p.1].ty)) {
            let mut whole = BTreeSet::new();
            for (k, p) in steps::parts(&b.slots[*slot].ty).iter().enumerate() {
                let (f, ls) = (self.path(p), st.of(Owner::Probe(i, k)));
                let went = ls.iter().filter_map(out).filter(|l| !matches!(l.owner, Owner::Code(_)));
                self.sum.moves.extend(went.map(|l| (i, f, l.owner, l.field)));
                let to = ls.first().filter(|l| ls.len() == 1 && l.owner == ret && l.stale == 0);
                let to = to.map(|l| l.field).filter(|t| t.exact());
                keeps.extend(to.map(|t| (i, f, t)));
                whole.insert(to.filter(|t| *t == f));
            }
            if !whole.is_empty() && !whole.contains(&None) {
                keeps.retain(|k| k.0 != i);
                keeps.insert((i, Path::WHOLE, Path::WHOLE));
            }
        }
        self.sum.keeps = Some(match self.sum.keeps.take() {
            Some(k) => &k & &keeps,
            None => keeps,
        });
    }

    /// Keeps looks in the state, so that they go stale with everything else.
    fn wait(&mut self, st: &mut State, ls: Looks) -> Owner {
        self.waiting += 1;
        let o = Owner::Waiting(self.waiting);
        st.put(o, ls);
        o
    }

    /// What `l`, from the summary of `body`, is here.
    fn here(&self, st: &State, body: usize, given: &Given, l: &Look) -> Looks {
        let arg = |i: usize| given.get(i).map(|g| st.of(g.0)).unwrap_or_default();
        match l.owner {
            Owner::Lent(i) => {
                let seen = |g: Look| Look {
                    slot: g.slot && l.slot,
                    many: g.many || l.many,
                    part: l.part,
                    home: l.home,
                    ..g.at(l.field)
                };
                arg(i).into_iter().filter(|g| !g.home).map(seen).collect()
            }
            Owner::Inside(i) => {
                // Step by step, through every view on the way.
                let split = |p: Path| {
                    let n = (0..p.len()).take_while(|k| p.step(*k) < BEHIND).count() as u32;
                    ((0..n).fold(Path::WHOLE, |q, k| q.push(p.step(k))), p.skip(n))
                };
                let b = &self.bodies[body];
                let by_ref = b.params.get(i).is_some_and(|p| is_ref(&b.slots[*p].ty));
                let (first, mut rest) = split(l.field);
                let mut ls = if by_ref {
                    st.load(&arg(i).into_iter().map(|g| g.at(first)).collect())
                } else {
                    open(&arg(i), first)
                };
                while rest.len() > 0 && rest.step(0) == BEHIND {
                    let (on, left) = split(rest.skip(1));
                    ls = ls.into_iter().map(|g| g.at(on)).collect();
                    if left.len() > 0 && left.step(0) == BEHIND {
                        ls = st.load(&ls);
                    }
                    rest = left;
                }
                if rest.len() > 0 {
                    ls = blurred(st.deep(&ls).into_iter().map(Look::vague).collect());
                }
                let seen = |g: Look| Look { slot: g.slot && l.slot, ..g };
                put_in(ls.into_iter().map(seen).collect(), l.part)
            }
            _ => [*l].into(),
        }
    }

    /// Lists every body that runs when this closure is called, with what each is given.
    fn enter(
        &mut self,
        st: &mut State,
        closure: &Looks,
        memory: Option<(Owner, Path)>,
        args: &Given,
        runs: &mut Vec<(usize, Given)>,
        depth: u32,
    ) {
        for c in codes(closure) {
            let Some(c) = c else {
                self.calls_given(st, closure, args);
                continue;
            };
            let mut given = Given::new();
            for i in 0..self.bodies[c].caught {
                let f = self.field(&format!("|{i}"));
                let looks = self.wait(st, open(closure, f));
                given.push((looks, memory.map(|m| (m.0, m.1.then(f)))));
            }
            given.extend(args.iter().copied());
            self.runs(st, c, given, runs, depth);
        }
    }

    fn runs(
        &mut self,
        st: &mut State,
        body: usize,
        given: Given,
        runs: &mut Vec<(usize, Given)>,
        depth: u32,
    ) {
        self.callers[body].insert(self.now);
        let calls = self.sums[body].calls.clone();
        let from: BTreeSet<(Owner, Path)> = calls.iter().map(|c| (c.0, c.1)).collect();
        for (o, f) in from.into_iter().filter(|_| depth > 0) {
            let at = Look { field: f, ..look(o, true) };
            let closure = self.here(st, body, &given, &at);
            let closure = closure.into_iter().map(|l| Look { slot: true, ..l }).collect();
            let mut args: BTreeMap<usize, Looks> = BTreeMap::new();
            for (_, _, arg) in calls.iter().filter(|c| (c.0, c.1) == (o, f)) {
                let Some((i, l)) = arg else { continue };
                let ls = self.here(st, body, &given, l);
                args.entry(*i).or_default().extend(ls);
            }
            let n = args.keys().last().map_or(0, |n| n + 1);
            let args = (0..n).map(|i| (self.wait(st, args.remove(&i).unwrap_or_default()), None));
            let args = args.collect();
            self.enter(st, &closure, None, &args, runs, depth - 1);
        }
        runs.push((body, given));
    }

    /// Notes for the caller that a closure it gave runs, and with what.
    fn calls_given(&mut self, st: &State, closure: &Looks, args: &Given) {
        let name = self.bodies[self.now].name.clone().unwrap_or("the closure".into());
        let gone = self.cause(
            format!("it belongs to `{name}`, which frees it before it returns"),
            "copy what is in it instead of keeping the view",
        );
        let out = |l: Look| match l.owner {
            Owner::Slot(_) | Owner::Waiting(_) | Owner::Probe(..) => {
                Look { owner: Owner::Gone, stale: gone, ..l }
            }
            _ => l,
        };
        let own = closure.iter().filter(|l| l.part.len() == 0 || !l.part.exact());
        for c in own.filter(|l| matches!(l.owner, Owner::Lent(_) | Owner::Inside(_))) {
            self.sum.calls.insert((c.owner, c.field, None));
            for (i, (o, _)) in args.iter().enumerate() {
                let ls = st.of(*o).into_iter().map(|l| (c.owner, c.field, Some((i, out(l)))));
                self.sum.calls.extend(ls);
            }
        }
    }

    fn run(&mut self, st: &mut State, r: &Run, span: Span) {
        let line = span.line;
        let to = Owner::Slot(r.to);
        // The other side can read everything it is given, however deep.
        for g in &r.given {
            let all = st.deep_slice(st.of_ref(Owner::Slot(g.slot)));
            self.use_views(&all, "this", g.span);
        }
        let mut everything = Looks::new();
        for g in &r.given {
            let d = st.deep_slice(st.of_ref(Owner::Slot(g.slot)));
            everything.extend_sorted(d.as_slice());
        }
        let given: Given = r
            .given
            .iter()
            .map(|g| (Owner::Slot(g.slot), Some((Owner::Slot(g.slot), Path::WHOLE))))
            .collect();
        let mut runs = Vec::new();
        let calls_before = self.sum.calls.len();
        let mut unknown = false;
        let mut kept_by = None;
        match &r.what {
            What::Known(n) => {
                let Some(&body) = self.by_name.get(n.as_str()) else { return };
                self.runs(st, body, given.clone(), &mut runs, 6);
                kept_by = Some(vec![body]);
            }
            What::Value(f, at) => {
                let closure = st.of(Owner::Slot(*f));
                let all = st.deep(&closure);
                self.use_views(&all, "this", span);
                everything.extend(all);
                let memory = (!at.behind).then(|| (Owner::Slot(at.slot), self.path(&at.fields)));
                self.enter(st, &closure, memory, &given, &mut runs, 6);
                let of = codes(&closure);
                unknown = of.is_empty() || of.contains(&None);
                kept_by = Some(of.into_iter().flatten().collect());
            }
            What::Builtin => {
                // It may call a closure it is given, with anything it is given.
                let any = blurred(everything.iter().copied().map(Look::vague).collect());
                for g in r.given.iter().filter(|g| matches!(g.ty, HirType::Fn { .. })) {
                    let args: Given = (0..4).map(|_| (self.wait(st, any.clone()), None)).collect();
                    self.enter(st, &st.of(Owner::Slot(g.slot)), None, &args, &mut runs, 6);
                }
            }
        }

        for (body, _) in &runs {
            let (sum, b) = (&self.sums[*body], &self.bodies[*body]);
            let generic = |t: &HirType| match t {
                HirType::MutRef { inner, .. } => matches!(**inner, HirType::TypeParam { .. }),
                _ => false,
            };
            let writes = b.params.iter().zip(&r.given).any(|(p, g)| match &g.ty {
                HirType::MutRef { inner, .. } => generic(&b.slots[*p].ty) && steps::owns(inner),
                _ => false,
            });
            if sum.copies && (writes || steps::owns(&self.bodies[self.now].slots[r.to].ty)) {
                self.report_code("E_USE_AFTER_MOVE", TWICE.into(), span);
            }
            let Some(c) = self.sums[*body].doubt else { continue };
            if self.sum.calls.len() > calls_before {
                self.sum.doubt.get_or_insert(c);
            }
            let links = |r: &(usize, Given)| {
                let own = |o: Owner| matches!(o, Owner::Lent(i) | Owner::Inside(i) if i >= self.bodies[r.0].caught);
                r.0 != *body && self.sums[r.0].stores.iter().any(|s| own(s.1.owner))
            };
            if runs.iter().any(links) {
                let stale = Look { stale: c, ..look(Owner::Gone, false) };
                self.use_views(&[stale].into(), "what the closure given here stores", span);
            }
        }

        let mut result = Looks::new();
        if unknown || r.what == What::Builtin {
            // The result may look at all it was given.
            for g in &r.given {
                let ls = st.of(Owner::Slot(g.slot));
                let part = Path::UNKNOWN;
                if is_list(&g.ty) && !unknown {
                    // Of a list or text, the result can only look at its own memory.
                    let deeper = Looks::from_sorted_vec(st.deep(&ls).difference_into(&ls));
                    result.extend(blurred(somewhere_in(deeper)));
                    result.extend(into_memory(ls.iter().map(|l| Look { part, ..*l }).collect()));
                } else {
                    result.extend(blurred(somewhere_in(st.deep(&ls))));
                }
            }
            if let What::Value(f, _) = &r.what {
                let ls = st.deep(&st.of(Owner::Slot(*f)));
                result.extend(blurred(somewhere_in(ls)));
            }
            result.retain(|l| l.stale == 0 && !l.home && !matches!(l.owner, Owner::Code(_)));
        }

        // What the call can free: memory it replaces, and what it is handed for good.
        // `by` is the value it is done through.
        let mut frees: BTreeSet<(Owner, Path, Option<Owner>)> = BTreeSet::new();
        for (body, given) in &runs {
            for (o, field) in &self.sums[*body].frees {
                let (Owner::Lent(i) | Owner::Inside(i)) = *o else { continue };
                let by = given.get(i).map(|g| g.0);
                // Through something inside an argument, only a `&mut` can replace anything.
                let inside = matches!(o, Owner::Inside(_));
                for l in self.here(st, *body, given, &look(*o, true).at(*field)) {
                    if (!inside || l.write) && l.stale == 0 {
                        frees.insert((l.owner, l.field, by));
                    }
                }
            }
        }
        let freed: Vec<(Owner, Path)> = frees.iter().map(|f| (f.0, f.1)).collect();
        let mut into = Looks::new();
        for g in r.given.iter().filter(|_| unknown) {
            let (stores, replaces) = writes(&g.ty);
            let reach = st.deep(&st.of(Owner::Slot(g.slot)));
            let reach = reach.iter().filter(|l| l.write);
            if replaces {
                let by = Some(Owner::Slot(g.slot));
                frees.extend(reach.clone().map(|l| (l.owner, l.field, by)));
            }
            if stores {
                into.extend(reach.copied());
            }
        }
        for (o, field, by) in frees {
            let who = self.name_of(o);
            let what = if r.name.is_empty() { "this call".into() } else { format!("`{}`", r.name) };
            let code = if matches!(r.name.as_str(), "push" | "grow") {
                "E_BORROW_ALIAS"
            } else {
                "E_USE_AFTER_FREE"
            };
            let c = self.cause_code(
                code,
                format!("{what} on line {line} can give {who} new memory and free the old"),
                "take the view again after that line, or keep a copy",
            );
            // The view it is done through leads to the new memory from now on.
            let kept: Vec<Look> = by.map_or(vec![], |w| {
                st.of(w).into_iter().filter(|l| l.write).collect()
            });
            self.free(st, o, field, true, c);
            if let Some(ls) = by.and_then(|w| st.get_mut(w)) {
                ls.retain(|l| !kept.iter().any(|k| Look { stale: l.stale, ..*k } == *l));
                ls.extend(kept);
            }
        }
        let result = self.wait(st, result);

        // Memory of an argument that the result takes over moves there, and isn't freed.
        for body in kept_by.iter().flatten() {
            let sure = kept_by.as_ref().is_some_and(|k| k.len() == 1) && !unknown;
            let Some((_, given)) = runs.iter().rev().find(|r| r.0 == *body).cloned() else { continue };
            for (i, field, within) in self.sums[*body].keeps.clone().into_iter().flatten() {
                if let Some((o, f)) = given.get(i).and_then(|g| g.1) {
                    self.give(st, (o, f.then(field)), (to, within), !sure, line);
                }
            }
        }
        for g in r.given.iter().filter(|g| r.what != What::Builtin && gives(&g.ty)) {
            let c = self.handed("the value it looks at", &r.name, line);
            self.free(st, Owner::Slot(g.slot), Path::WHOLE, false, c);
        }
        if let What::Value(f, at) = &r.what {
            let ty = &self.bodies[self.now].slots[*f].ty;
            if !at.behind && matches!(ty, HirType::Fn { mode, .. } if *mode != Mode::Copy) {
                let c = self.cause(
                    format!("`{}` owns what it caught, and calling it on line {line} frees that", r.name),
                    "let it catch a reference made before it, or finish with the view first",
                );
                let f = self.path(&at.fields);
                self.free(st, Owner::Slot(at.slot), f, true, c);
            }
        }
        // Two arguments of one call: one must not free what the other looks at.
        for g in &r.given {
            let all = st.deep(&st.of(Owner::Slot(g.slot)));
            self.use_views(&all, "this call can read it after freeing it, as this", g.span);
        }

        for l in into.iter().filter(|l| l.stale == 0) {
            let new = everything.iter().filter(|x| x.stale == 0 && !x.home);
            // What type it is stored as isn't known here, and a slice sees the memory itself.
            let new = new.map(|x| Look { guess: true, ..*x }).collect();
            st.store(&l.vague(), blurred(into_memory(new)).as_slice());
        }
        let region = r.region.map(|r| r.map_or(Owner::CallerRegion, Owner::Slot));
        let own = |ls: Looks| -> Looks {
            let own = |l: Look| match l.owner {
                Owner::Itself => Some(Look { owner: to, ..l }),
                Owner::CallerRegion => region.map(|r| Look { owner: r, ..l }),
                _ => Some(l),
            };
            ls.into_iter().filter_map(own).collect()
        };
        let mut back = Looks::new();
        for (body, given) in &runs {
            let sum = self.sums[*body].clone();
            let main = kept_by.as_ref().is_some_and(|k| k.contains(body));
            for (i, f, dst, part) in &sum.moves {
                let mut ls = given.get(*i).map_or(Looks::new(), |g| open(&st.of(g.0), *f));
                ls.retain(|l| l.home);
                if *dst == Owner::Itself {
                    back.extend(put_in(ls, *part).into_iter().filter(|_| main));
                } else if !ls.is_empty() {
                    let at = own(self.here(st, *body, given, &look(*dst, true).at(*part)));
                    at.iter().for_each(|d| st.store(d, ls.as_slice()));
                }
            }
            for (dst, l) in &sum.stores {
                let mut ls = own(self.here(st, *body, given, &Look { part: Path::WHOLE, ..*l }));
                if !main {
                    // The one that ran it may have freed that since.
                    let c = self.handed("the value it looks at", &r.name, line);
                    let hit = |l: &Look| {
                        let mut at = freed.iter().filter(|f| f.0 == l.owner);
                        l.stale == 0 && !l.slot && at.any(|f| f.1.meets(l.field))
                    };
                    let mark = |l: Look| if hit(&l) { Look { stale: c, ..l } } else { l };
                    ls = ls.into_iter().map(mark).collect();
                }
                for d in own(self.here(st, *body, given, &look(*dst, true).at(l.part))) {
                    st.store(&d, ls.as_slice());
                }
            }
            if main {
                for l in &sum.ret {
                    back.extend(own(self.here(st, *body, given, l)));
                }
            }
        }
        back.extend(st.of(result));
        if unknown && gives(&self.bodies[self.now].slots[r.to].ty) {
            // It may hold a view of a part of itself.
            back.extend(blurred([look(to, false).at(Path::UNKNOWN)].into()));
        }
        // Something it was given for good, with a view that went along, isn't freed twice.
        st.clear_waiting();
        self.set(st, r.to, back);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(steps: &[u16]) -> Path {
        steps.iter().fold(Path::WHOLE, |p, s| p.push(*s))
    }

    #[test]
    fn paths_meet_only_when_one_may_be_in_the_other() {
        let (a, ab, ac) = (path(&[1]), path(&[1, 2]), path(&[1, 3]));
        assert!(ab.meets(a) && a.meets(ab) && ab.meets(Path::WHOLE) && !ab.meets(ac));
        assert!(ab.is_in(a) && !a.is_in(ab) && a.is_around(ab) && !a.is_around(a));
        assert_eq!(ab.below(a), path(&[2]));
        assert_eq!(a.then(path(&[2])), ab);
    }

    #[test]
    fn a_path_that_is_not_known_meets_all_it_may_be() {
        let vague = path(&[1, ANY]);
        assert!(vague.meets(path(&[1, 2])) && vague.meets(path(&[1])) && !vague.meets(path(&[2])));
        assert!(!vague.exact() && !path(&[1, 2]).is_in(vague) && !path(&[1]).is_around(vague));
        assert_eq!(vague.then(path(&[2])), vague);
        let long = path(&[1, 2, 3, 4, 5, 6, 7]);
        assert!(!long.exact() && long.meets(path(&[1, 2, 3, 4, 5, 6])));
        assert!(!long.meets(path(&[1, 9])));
    }
}
