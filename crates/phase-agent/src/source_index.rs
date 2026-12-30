//! One source file, with answers about it that every error report needs.
//!
//! An error report asks the same things for each error: what is on this line, which names are known
//! here, where is this function. Reading the whole file again for each error made a file with many
//! errors cost the square of its size, or worse. `Source` reads the file once for each kind of
//! question, the first time somebody asks it.
//!
//! Every answer is the one a fresh read of the file would give. The tests at the end hold each
//! answer against the plain way of finding it, at every place in the text.

use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;
use std::ops::Deref;

pub(super) struct Source<'a> {
    text: &'a str,
    /// Where each line starts. A line break at the very end starts one more, empty line.
    line_starts: Vec<usize>,
    masked: OnceCell<String>,
    braces: OnceCell<(Vec<usize>, Vec<usize>)>,
    names: OnceCell<Names>,
    lets: OnceCell<Lets<'a>>,
    fns: OnceCell<HashMap<&'a str, usize>>,
    structs: OnceCell<TypeNames<'a>>,
    soas: OnceCell<TypeNames<'a>>,
    no_prelude: OnceCell<bool>,
    imports: RefCell<HashMap<String, Option<ImportFix>>>,
}

/// Start, end and new text of the edit that adds an import, why, and what it does.
pub(super) type ImportFix = (usize, usize, String, String, String);

/// Type name -> where it stands after its keyword, in file order.
type TypeNames<'a> = HashMap<&'a str, Vec<(usize, usize)>>;

impl Deref for Source<'_> {
    type Target = str;
    fn deref(&self) -> &str {
        self.text
    }
}

pub(super) fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// The end of the run of name letters that starts at `from`.
fn word_end(bytes: &[u8], from: usize) -> usize {
    let len = bytes[from..].iter().take_while(|&&b| is_ident_byte(b)).count();
    from + len
}

fn skip_blanks(bytes: &[u8], from: usize) -> usize {
    let len = bytes[from..].iter().take_while(|b| matches!(b, b' ' | b'\t')).count();
    from + len
}

/// The spans of the names that follow `kw` and a blank, in file order.
fn names_after<'t>(text: &'t str, kw: &str) -> impl Iterator<Item = (usize, usize)> + 't {
    let bytes = text.as_bytes();
    let kw_len = kw.len();
    let found: Vec<usize> = text.match_indices(kw).map(|(at, _)| at).collect();
    found.into_iter().filter_map(move |at| {
        let after = at + kw_len;
        let whole_word = at == 0 || !is_ident_byte(bytes[at - 1]);
        if !whole_word || !matches!(bytes.get(after), Some(b' ' | b'\t')) {
            return None;
        }
        let start = skip_blanks(bytes, after);
        let end = word_end(bytes, start);
        (start < end).then_some((start, end))
    })
}

impl<'a> Source<'a> {
    pub(super) fn new(text: &'a str) -> Self {
        let mut line_starts = vec![0];
        line_starts.extend(text.match_indices('\n').map(|(at, _)| at + 1));
        Self {
            text,
            line_starts,
            masked: OnceCell::new(),
            braces: OnceCell::new(),
            names: OnceCell::new(),
            lets: OnceCell::new(),
            fns: OnceCell::new(),
            structs: OnceCell::new(),
            soas: OnceCell::new(),
            no_prelude: OnceCell::new(),
            imports: RefCell::default(),
        }
    }

    /// How many lines `str::lines` would give.
    pub(super) fn line_count(&self) -> usize {
        let last_is_empty = self.line_starts.last() == Some(&self.text.len());
        self.line_starts.len() - usize::from(last_is_empty)
    }

    /// The same text as `str::lines` gives for line `n`, counted from 0.
    pub(super) fn line(&self, n: usize) -> Option<&'a str> {
        if n >= self.line_count() {
            return None;
        }
        self.text[self.line_start(n)..self.line_start(n + 1)].lines().next()
    }

    /// Where line `n` starts, or the end of the file past the last line.
    pub(super) fn line_start(&self, n: usize) -> usize {
        self.line_starts.get(n).copied().unwrap_or(self.text.len())
    }

    /// The number of line breaks before byte `at`.
    pub(super) fn line_of(&self, at: usize) -> usize {
        self.line_starts.partition_point(|&start| start <= at) - 1
    }

    /// The text with comments and strings blanked out, byte for byte in place.
    pub(super) fn masked(&self) -> &str {
        self.masked.get_or_init(|| super::mask_comments_and_strings(self.text))
    }

    /// How many `{` and `}` stand before byte `at`, comments and strings left out.
    pub(super) fn braces_before(&self, at: usize) -> (usize, usize) {
        let (opens, closes) = self.braces.get_or_init(|| {
            let all = |c| self.masked().match_indices(c).map(|(at, _)| at).collect();
            (all('{'), all('}'))
        });
        (
            opens.partition_point(|&p| p < at),
            closes.partition_point(|&p| p < at),
        )
    }

    pub(super) fn no_prelude(&self) -> bool {
        *self.no_prelude.get_or_init(|| super::has_no_prelude_attr(self.text))
    }

    /// The import that is missing for `name`: the same for every place the name is used.
    pub(super) fn import_fix(
        &self,
        name: &str,
        find: impl FnOnce() -> Option<ImportFix>,
    ) -> Option<ImportFix> {
        if let Some(known) = self.imports.borrow().get(name) {
            return known.clone();
        }
        let fix = find();
        self.imports.borrow_mut().insert(name.to_string(), fix.clone());
        fix
    }

    /// The names that can be meant at byte `at`.
    pub(super) fn names(&self) -> &Names {
        self.names.get_or_init(|| Names::read(self.masked()))
    }

    /// Where the last `let` before byte `before` puts the name `ident`. `ident` is one whole word.
    pub(super) fn last_let(&self, before: usize, ident: &str) -> Option<usize> {
        self.text.get(..before)?;
        let lets = self.lets.get_or_init(|| Lets::read(self.text));
        // The text may stop in the middle of a longer name; what is left of it counts as the name.
        let near = lets.starts.partition_point(|&s| s < before);
        if near > 0 {
            let start = lets.starts[near - 1];
            if start + ident.len() == before && self.text.get(start..before) == Some(ident) {
                return Some(start);
            }
        }
        let starts = lets.by_name.get(ident)?;
        let fits = starts.partition_point(|&s| s + ident.len() <= before);
        fits.checked_sub(1).map(|i| starts[i])
    }

    /// Where the first `fn NAME` that is followed by `(`, `<` or a space starts.
    pub(super) fn first_fn(&self, name: &str) -> Option<usize> {
        let fns = self.fns.get_or_init(|| {
            let bytes = self.text.as_bytes();
            let mut fns = HashMap::new();
            for (at, _) in self.text.match_indices("fn ") {
                let end = word_end(bytes, at + 3);
                if (at == 0 || !is_ident_byte(bytes[at - 1]))
                    && matches!(bytes.get(end), Some(b'(' | b'<' | b' '))
                {
                    fns.entry(&self.text[at + 3..end]).or_insert(at);
                }
            }
            fns
        });
        fns.get(name).copied()
    }

    /// Every place outside comments and strings where `kw` (`struct` or `soa`) names the type `name`.
    pub(super) fn type_names(&self, name: &str, is_soa: bool) -> &[(usize, usize)] {
        let (cell, kw) = if is_soa {
            (&self.soas, "soa")
        } else {
            (&self.structs, "struct")
        };
        cell.get_or_init(|| read_type_names(self.text, kw))
            .get(name)
            .map_or(&[], Vec::as_slice)
    }
}

fn read_type_names<'t>(text: &'t str, kw: &str) -> TypeNames<'t> {
    let bytes = text.as_bytes();
    let mut found = TypeNames::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"//") {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i..].starts_with(b"/*") {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == b'"' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                i += 1;
                if bytes[i - 1] == b'"' {
                    break;
                }
            }
            continue;
        }
        let after = i + kw.len();
        if (i == 0 || !is_ident_byte(bytes[i - 1]))
            && bytes[i..].starts_with(kw.as_bytes())
            && bytes.get(after).is_some_and(u8::is_ascii_whitespace)
        {
            let blanks = bytes[after..].iter().take_while(|b| b.is_ascii_whitespace()).count();
            let start = after + blanks;
            let end = word_end(bytes, start);
            found.entry(&text[start..end]).or_default().push((start, end));
        }
        i += 1;
    }
    found
}

struct Lets<'a> {
    starts: Vec<usize>,
    by_name: HashMap<&'a str, Vec<usize>>,
}

impl<'a> Lets<'a> {
    fn read(text: &'a str) -> Self {
        let mut lets = Lets {
            starts: Vec::new(),
            by_name: HashMap::new(),
        };
        for (start, end) in names_after(text, "let") {
            lets.starts.push(start);
            lets.by_name.entry(&text[start..end]).or_default().push(start);
        }
        lets
    }
}

/// The names a misspelled one could have meant.
pub(super) struct Names {
    masked: String,
    /// Each name once, with the first byte from which it is known (0: everywhere).
    known: Vec<Known>,
    /// The spans after `let mut`, `let` and `for`, for a question from inside such a name.
    bound: [Vec<(usize, usize)>; 3],
    scopes: Scopes,
}

struct Known {
    name: String,
    lower: String,
    letters: u64,
    from: usize,
}

fn can_be_name(word: &str) -> bool {
    word.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && !matches!(word, "mut" | "ref" | "self" | "let" | "fn" | "return")
}

impl Names {
    fn read(masked: &str) -> Self {
        let mut from: HashMap<&str, usize> = HashMap::new();
        let bound = ["let mut", "let", "for"].map(|kw| names_after(masked, kw).collect::<Vec<_>>());
        for &(start, end) in bound.iter().flatten() {
            let first = from.entry(&masked[start..end]).or_insert(end);
            *first = end.min(*first);
        }
        // Constants and functions may be used above the line that declares them.
        for kw in ["const", "fn"] {
            for (start, end) in names_after(masked, kw) {
                from.insert(&masked[start..end], 0);
            }
        }
        let known = from
            .into_iter()
            .filter(|(name, _)| can_be_name(name))
            .map(|(name, from)| {
                let lower = name.to_ascii_lowercase();
                Known {
                    name: name.to_string(),
                    letters: letters(&lower),
                    lower,
                    from,
                }
            })
            .collect();
        Self {
            masked: masked.to_string(),
            known,
            bound,
            scopes: Scopes::read(masked),
        }
    }

    /// The known name closest to `ident` at byte `at`, no more than two slips away. Of two equally
    /// close names it is the first by the alphabet.
    pub(super) fn closest(&self, at: usize, ident: &str) -> Option<String> {
        if ident.len() < 2 {
            return None;
        }
        let at = if self.masked.is_char_boundary(at) {
            at
        } else {
            self.masked.len()
        };
        let mut best = Closest::to(ident);
        for k in self.known.iter().filter(|k| k.from <= at) {
            best.offer(&k.name, &k.lower, k.letters);
        }
        for spans in &self.bound {
            let near = spans.partition_point(|&(start, _)| start < at);
            if near > 0 && at < spans[near - 1].1 {
                let cut = &self.masked[spans[near - 1].0..at];
                if can_be_name(cut) {
                    best.offer_name(cut);
                }
            }
        }
        for param in self.scopes.params_at(&self.masked, at) {
            best.offer_name(param);
        }
        best.found.map(|(_, name)| name.to_string())
    }
}

struct Closest<'c> {
    ident: &'c str,
    lower: String,
    letters: u64,
    most: usize,
    found: Option<(usize, &'c str)>,
}

impl<'c> Closest<'c> {
    fn to(ident: &'c str) -> Self {
        let lower = ident.to_ascii_lowercase();
        Self {
            ident,
            letters: letters(&lower),
            lower,
            most: if ident.len() <= 3 { 1 } else { 2 },
            found: None,
        }
    }

    fn offer_name(&mut self, name: &'c str) {
        let lower = name.to_ascii_lowercase();
        self.offer(name, &lower, letters(&lower));
    }

    fn offer(&mut self, name: &'c str, lower: &str, their_letters: u64) {
        if name == self.ident || !letters_within(self.letters, their_letters, self.most) {
            return;
        }
        if let Some(d) = slips_within(&self.lower, lower, self.most)
            && self.found.is_none_or(|best| (d, name) < best)
        {
            self.found = Some((d, name));
        }
    }
}

/// Which letters a word uses, one bit each.
pub(super) fn letters(word: &str) -> u64 {
    word.chars().fold(0, |set, c| set | 1 << (c as u32 % 64))
}

/// False only when the words are more than `most` slips apart: one slip changes at most two bits.
pub(super) fn letters_within(a: u64, b: u64, most: usize) -> bool {
    (a ^ b).count_ones() as usize <= 2 * most
}

/// `levenshtein_distance(a, b)` when it is at most `most`. Only looks at the cells near the middle
/// line, since any path through the others costs more than that.
pub(super) fn slips_within(a: &str, b: &str, most: usize) -> Option<usize> {
    const WIDEST: usize = 40;
    let (a_len, b_len) = (a.len(), b.len());
    if !a.is_ascii() || !b.is_ascii() || a_len == 0 || b_len == 0 || b_len >= WIDEST {
        let d = super::levenshtein_distance(a, b);
        return (d <= most).then_some(d);
    }
    if a_len.abs_diff(b_len) > most {
        return None;
    }
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let far = most + 1;
    let mut before = [far; WIDEST + 1];
    let mut above = [far; WIDEST + 1];
    let mut row = [far; WIDEST + 1];
    for (j, cell) in above.iter_mut().enumerate().take(most.min(b_len) + 1) {
        *cell = j;
    }
    for i in 1..=a_len {
        let from = i.saturating_sub(most).max(1);
        let to = (i + most).min(b_len);
        row[from - 1] = if from == 1 { i.min(far) } else { far };
        let mut least = row[from - 1];
        for j in from..=to {
            let miss = usize::from(a[i - 1] != b[j - 1]);
            let mut cost = (above[j] + 1).min(row[j - 1] + 1).min(above[j - 1] + miss);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                cost = cost.min(before[j - 2] + 1);
            }
            row[j] = cost.min(far);
            least = least.min(row[j]);
        }
        if to < b_len {
            row[to + 1] = far;
        }
        // Two swapped letters reach back over one row, so one bad row isn't the end.
        if least > most && above[..=b_len].iter().all(|&c| c > most) {
            return None;
        }
        (before, above, row) = (above, row, before);
    }
    (above[b_len] <= most).then_some(above[b_len])
}

/// Which functions are open at each place, to know whose parameters can be meant there.
struct Scopes {
    changes: Vec<ScopeChange>,
    /// The open scopes as a chain: the scope around this one, and the parameters it brings.
    open: Vec<(usize, Vec<String>)>,
}

struct ScopeChange {
    /// The brace that makes the change.
    at: usize,
    /// For a function: where its `fn` stands. The text between is read as one piece.
    head: Option<usize>,
    /// The innermost open scope after the brace, 0 for none.
    inner: usize,
}

/// The next place of one letter, asked for from places that only move forward.
struct Next<'t> {
    text: &'t str,
    letter: char,
    at: Option<usize>,
}

impl<'t> Next<'t> {
    fn new(text: &'t str, letter: char) -> Self {
        Self {
            text,
            letter,
            at: text.find(letter),
        }
    }

    fn from(&mut self, from: usize) -> Option<usize> {
        if self.at.is_some_and(|at| at < from) {
            self.at = self.text[from..].find(self.letter).map(|i| from + i);
        }
        self.at
    }
}

impl Scopes {
    fn read(text: &str) -> Self {
        let bytes = text.as_bytes();
        let mut scopes = Scopes {
            changes: Vec::new(),
            open: vec![(0, Vec::new())],
        };
        let mut inner = 0;
        let mut paren = Next::new(text, '(');
        let mut brace = Next::new(text, '{');
        let mut semi = Next::new(text, ';');
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i..].starts_with(b"fn")
                && matches!(bytes.get(i + 2), Some(b' ' | b'\t'))
                && (i == 0 || !is_ident_byte(bytes[i - 1]))
                && let Some(lp) = paren.from(i + 3)
                && let Some(open) = brace.from(lp + 1)
                && semi.from(lp + 1).is_none_or(|semi| semi > open)
                && let Some(rp) = text[lp + 1..open].rfind(')')
            {
                scopes.open.push((inner, param_names(&text[lp + 1..lp + 1 + rp])));
                inner = scopes.open.len() - 1;
                scopes.changes.push(ScopeChange {
                    at: open,
                    head: Some(i),
                    inner,
                });
                i = open + 1;
                continue;
            }
            if matches!(bytes[i], b'{' | b'}') {
                if bytes[i] == b'{' {
                    scopes.open.push((inner, Vec::new()));
                    inner = scopes.open.len() - 1;
                } else {
                    inner = scopes.open[inner].0;
                }
                scopes.changes.push(ScopeChange {
                    at: i,
                    head: None,
                    inner,
                });
            }
            i += 1;
        }
        scopes
    }

    /// The parameters of every function open at byte `at`.
    fn params_at<'s>(&'s self, text: &str, at: usize) -> impl Iterator<Item = &'s str> {
        let done = self.changes.partition_point(|c| c.at < at);
        let mut inner = done.checked_sub(1).map_or(0, |i| self.changes[i].inner);
        // Before its `{` a function is not open yet, and its head is text like any other.
        if let Some(head) = self.changes.get(done).and_then(|c| c.head)
            && head < at
        {
            let mut fresh = 0usize;
            for b in &text.as_bytes()[head..at] {
                match b {
                    b'{' => fresh += 1,
                    b'}' if fresh > 0 => fresh -= 1,
                    b'}' => inner = self.open[inner].0,
                    _ => {}
                }
            }
        }
        std::iter::successors((inner != 0).then_some(inner), |&scope| {
            Some(self.open[scope].0).filter(|&around| around != 0)
        })
        .flat_map(|scope| self.open[scope].1.iter().map(String::as_str))
    }
}

pub(super) fn param_names(params: &str) -> Vec<String> {
    params
        .split(',')
        .filter_map(|part| part.split_once(':'))
        .map(|(lhs, _)| lhs.trim().trim_start_matches("mut ").trim())
        .filter(|name| !name.is_empty() && name.bytes().all(is_ident_byte))
        .map(str::to_string)
        .collect()
}

/// Each answer against the plain way of finding it: read everything, every time.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnostics::{
        DiagEdit, FixApplicability, apply_edits_to_source, levenshtein_distance,
        mask_comments_and_strings, render_unified_diff,
    };

    struct Dice(u64);

    impl Dice {
        fn roll(&mut self, sides: usize) -> usize {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (self.0 >> 33) as usize % sides
        }
        fn text(&mut self, pieces: &[&str], most: usize) -> String {
            (0..self.roll(most)).map(|_| pieces[self.roll(pieces.len())]).collect()
        }
    }

    const CODE: &[&str] = &[
        "fn ", "fn\t", "fn", "let ", "let mut ", "let", "for ", "const ", "mut ", "(", ")", "{",
        "}", "{", "}", ";", ",", ": i64", ":", " ", "\t", "\n", "\r\n", "\"", "'", "\\", "//", "/*",
        "*/", "abc", "abd", "ab", "x", "count", "cuont", "Count", "_a1", "9", "é", "=", "&mut ",
        "&", "struct ", "soa ", "return ", "fn abc(count: i64, mut x: &i64) {", "region r",
    ];

    fn plain_after_kw(text: &str, kw: &str, list: &mut Vec<String>) {
        let bytes = text.as_bytes();
        let mut offset = 0;
        while let Some(rel) = text[offset..].find(kw) {
            let abs = offset + rel;
            let start = abs + kw.len();
            if (abs == 0 || !is_ident_byte(bytes[abs - 1]))
                && start < bytes.len()
                && matches!(bytes[start], b' ' | b'\t')
            {
                let p = skip_blanks(bytes, start);
                let word = &text[p..word_end(bytes, p)];
                if can_be_name(word) {
                    list.push(word.to_string());
                }
            }
            offset = start;
        }
    }

    fn plain_params(text: &str, list: &mut Vec<String>) {
        let bytes = text.as_bytes();
        let mut open: Vec<Vec<String>> = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'f'
                && i + 2 < bytes.len()
                && bytes[i + 1] == b'n'
                && matches!(bytes[i + 2], b' ' | b'\t')
                && (i == 0 || !is_ident_byte(bytes[i - 1]))
            {
                let tail = &text[i + 3..];
                if let Some(lp) = tail.find('(')
                    && let Some(brace) = tail[lp + 1..].find('{')
                    && !tail[lp + 1..lp + 1 + brace].contains(';')
                    && let Some(rp) = tail[lp + 1..lp + 1 + brace].rfind(')')
                {
                    open.push(param_names(&tail[lp + 1..lp + 1 + rp]));
                    i += 3 + lp + 1 + brace + 1;
                    continue;
                }
            }
            if bytes[i] == b'{' {
                open.push(Vec::new());
            } else if bytes[i] == b'}' {
                open.pop();
            }
            i += 1;
        }
        list.extend(open.into_iter().flatten());
    }

    fn plain_closest(src: &str, before: usize, ident: &str) -> Option<String> {
        let masked = mask_comments_and_strings(src);
        let prefix = masked.get(..before.min(masked.len())).unwrap_or(&masked);
        let mut names = Vec::new();
        for kw in ["let mut", "let", "for"] {
            plain_after_kw(prefix, kw, &mut names);
        }
        for kw in ["const", "fn"] {
            plain_after_kw(&masked, kw, &mut names);
        }
        plain_params(prefix, &mut names);
        if ident.len() < 2 {
            return None;
        }
        let most = if ident.len() <= 3 { 1 } else { 2 };
        names
            .into_iter()
            .filter(|name| name != ident)
            .map(|name| {
                let (a, b) = (ident.to_ascii_lowercase(), name.to_ascii_lowercase());
                (levenshtein_distance(&a, &b), name)
            })
            .filter(|&(d, _)| d <= most)
            .min()
            .map(|(_, name)| name)
    }

    fn plain_last_let(src: &str, before: usize, ident: &str) -> Option<usize> {
        let text = src.get(..before)?;
        let bytes = text.as_bytes();
        let mut best = None;
        let mut offset = 0;
        while let Some(rel) = text[offset..].find("let") {
            let abs = offset + rel;
            let after = abs + 3;
            if (abs == 0 || !is_ident_byte(bytes[abs - 1]))
                && after < bytes.len()
                && matches!(bytes[after], b' ' | b'\t')
            {
                let p = skip_blanks(bytes, after);
                let end = p + ident.len();
                if text[p..].starts_with(ident)
                    && (end == bytes.len() || !is_ident_byte(bytes[end]))
                {
                    best = Some(p);
                }
            }
            offset = after;
        }
        best
    }

    #[test]
    fn answers_match_a_fresh_read_at_every_place() {
        let mut dice = Dice(7);
        for _ in 0..1500 {
            let text = dice.text(CODE, 60);
            let src = Source::new(&text);
            let lines: Vec<&str> = text.lines().collect();
            assert_eq!(src.line_count(), lines.len(), "{text:?}");
            for n in 0..lines.len() + 2 {
                assert_eq!(src.line(n), lines.get(n).copied(), "{text:?} line {n}");
            }
            for at in 0..=text.len() {
                let breaks = text.as_bytes()[..at].iter().filter(|&&b| b == b'\n').count();
                assert_eq!(src.line_of(at), breaks, "{text:?} at {at}");
                for ident in ["abc", "count", "x", "acb", "coun", "le"] {
                    assert_eq!(
                        src.names().closest(at, ident),
                        plain_closest(&text, at, ident),
                        "{text:?} at {at} for {ident}"
                    );
                    assert_eq!(
                        src.last_let(at, ident),
                        plain_last_let(&text, at, ident),
                        "{text:?} at {at} for {ident}"
                    );
                }
            }
        }
    }

    #[test]
    fn near_words_have_the_same_distance() {
        let mut dice = Dice(11);
        let long = "a_name_that_is_longer_than_the_rows_kept_at_hand";
        for _ in 0..200_000 {
            let a = dice.text(&["a", "b", "c", "_", "1"], 9);
            let b = dice.text(&["a", "b", "c", "_", "é"], 9);
            let (a, b) = if dice.roll(50) == 0 {
                (format!("{long}{a}"), format!("{long}{b}"))
            } else {
                (a, b)
            };
            let d = levenshtein_distance(&a, &b);
            for most in [1, 2] {
                let near = (d <= most).then_some(d);
                assert_eq!(slips_within(&a, &b, most), near, "{a} {b}");
                assert!(near.is_none() || letters_within(letters(&a), letters(&b), most));
            }
        }
    }

    fn plain_diff(path: &str, src: &str, edits: &[DiagEdit]) -> Option<String> {
        let patched = apply_edits_to_source(src, edits).ok()?;
        let (old, new): (Vec<&str>, Vec<&str>) = (src.lines().collect(), patched.lines().collect());
        let mut top = 0;
        while top < old.len() && top < new.len() && old[top] == new[top] {
            top += 1;
        }
        let (mut old_end, mut new_end) = (old.len(), new.len());
        while old_end > top && new_end > top && old[old_end - 1] == new[new_end - 1] {
            old_end -= 1;
            new_end -= 1;
        }
        if patched == src || (top == old_end && top == new_end) {
            return None;
        }
        let from = top.saturating_sub(1);
        let old_to = (old_end + 1).min(old.len());
        let new_to = (new_end + 1).min(new.len());
        let mut out = format!(
            "--- a/{path}\n+++ b/{path}\n@@ -{},{} +{},{} @@\n",
            from + 1,
            old_to.saturating_sub(from),
            from + 1,
            new_to.saturating_sub(from)
        );
        let parts = [
            (" ", &old[from..top]),
            ("-", &old[top..old_end]),
            ("+", &new[top..new_end]),
            (" ", &old[old_end..old_to]),
        ];
        for (sign, lines) in parts {
            lines.iter().for_each(|line| out += &format!("{sign}{line}\n"));
        }
        Some(out)
    }

    #[test]
    fn a_diff_of_the_touched_lines_is_the_diff_of_the_file() {
        let mut dice = Dice(13);
        // Few different lines, so that the lines around an edit often look like the edited ones.
        let pieces = ["a", "a", "b", "\n", "\n", "\n", "\r\n", "\r", "é", "a\n"];
        for _ in 0..200_000 {
            let text = dice.text(&pieces, 16);
            let edits: Vec<DiagEdit> = (0..1 + dice.roll(3))
                .map(|_| {
                    let start = dice.roll(text.len() + 1);
                    DiagEdit {
                        start: start as u32,
                        end: (start + dice.roll(4)) as u32,
                        replacement: dice.text(&pieces, 4),
                        description: String::new(),
                        applicability: FixApplicability::MachineApplicable,
                    }
                })
                .collect();
            assert_eq!(
                render_unified_diff("f.ph", &text, &edits),
                plain_diff("f.ph", &text, &edits),
                "{text:?} {edits:?}"
            );
        }
    }

    #[test]
    fn a_letter_of_two_bytes_before_a_type_is_no_trouble() {
        let text = "fn f(c: char) { f('é') }\n// struct P {\nstruct P { ab: i64 }\n";
        let at = text.rfind("P {").expect("the declaration");
        assert_eq!(Source::new(text).type_names("P", false), &[(at, at + 1)]);
    }
}
