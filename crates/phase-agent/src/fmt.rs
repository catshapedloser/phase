use std::fmt::Write;

use phase_ast::*;
use phase_graph::{EdgeKind, EdgeSlot, GraphIr, NodeKind, ast_to_graph};
use phase_lexer::{LexError, Span, Token, TokenKind, tokenize};
use phase_parser::{ParseDiag, parse_as_written};
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum FormatError {
    #[error("lexer error: {0}")]
    Lex(#[from] LexError),
    #[error("parse error: {0:?}")]
    Parse(Vec<ParseDiag>),
    #[error("tidying this file would change what it means, so it is left as it was; please report it")]
    MeaningChanged,
}

/// The widest line that a block may share with what stands around it.
const WIDTH: usize = 100;

#[derive(Debug, Clone)]
struct CommentEntry {
    start: u32,
    line: u32,
    is_standalone: bool,
    text: String,
    used: bool,
}

/// Tidies the layout. The words, texts and comments stay the ones that were written, in their order:
/// a file where that can't be done is an error, never a changed file.
pub fn format_source(src: &str) -> Result<String, FormatError> {
    let mut tidy = format_once(src)?;
    // A comment that moves can open up a line, so go on until nothing changes any more.
    for _ in 0..4 {
        match format_once(&tidy) {
            Ok(again) if again != tidy => tidy = again,
            _ => break,
        }
    }
    Ok(tidy)
}

fn format_once(src: &str) -> Result<String, FormatError> {
    let tokens = tokenize(0, src)?;
    let prog = parse_as_written(&tokens).map_err(FormatError::Parse)?;
    let written = Words::of(src, &tokens);
    let mut kept = None;
    for careful in [false, true] {
        let tidy = as_windows_wrote(src, format_with(src, &tokens, &prog, careful));
        let Ok(tokens) = tokenize(0, &tidy) else { continue };
        let words = Words::of(&tidy, &tokens);
        if !words.same(&written) || !parse_as_written(&tokens).is_ok_and(|again| ast_structurally_eq(&prog, &again)) {
            continue;
        }
        if words.together == written.together {
            return Ok(tidy);
        }
        // Everything is there, but a comment stands beside another word than it did.
        kept = Some(tidy);
    }
    kept.ok_or(FormatError::MeaningChanged)
}

/// Formats an AST `Program` while preserving standalone and inline comments from `src`.
pub fn format_source_preserving_comments(src: &str, prog: &Program) -> String {
    let tokens = tokenize(0, src).unwrap_or_default();
    as_windows_wrote(src, format_with(src, &tokens, prog, false))
}

fn format_with(src: &str, tokens: &[Token], prog: &Program, careful: bool) -> String {
    let mut f = Formatter::with_line_starts(extract_comments(src, tokens), compute_line_starts(src));
    f.src = src.to_string();
    f.blank = src.lines().map(|l| l.trim().is_empty()).collect();
    f.impls = impl_blocks(tokens);
    f.tokens = tokens.to_vec();
    f.depths = tokens.iter().scan(0usize, |depth, t| {
        let before = *depth;
        match t.kind {
            TokenKind::LParen | TokenKind::LBracket => *depth += 1,
            TokenKind::RParen | TokenKind::RBracket => *depth = depth.saturating_sub(1),
            _ => {}
        }
        Some(before)
    }).collect();
    f.careful = careful;
    f.format_program_inner(prog);
    f.finish()
}

/// A file from Windows keeps its line ends, and the mark that Notepad puts in front.
fn as_windows_wrote(src: &str, tidy: String) -> String {
    let mark = if src.starts_with('\u{feff}') && !tidy.starts_with('\u{feff}') { "\u{feff}" } else { "" };
    let tidy = format!("{mark}{tidy}");
    match src.find('\n') {
        Some(at) if src[..at].ends_with('\r') => tidy.replace("\r\n", "\n").replace('\n', "\r\n"),
        _ => tidy,
    }
}

/// Whether two texts differ in their layout only: the same words, texts and comments, in the same order.
pub fn differ_in_layout_only(a: &str, b: &str) -> bool {
    match (tokenize(0, a), tokenize(0, b)) {
        (Ok(in_a), Ok(in_b)) => Words::of(a, &in_a).same(&Words::of(b, &in_b)),
        _ => false,
    }
}

/// What somebody wrote, apart from its layout.
struct Words {
    code: Vec<String>,
    comments: Vec<String>,
    /// Both, in the order they stand in.
    together: Vec<String>,
}

impl Words {
    /// Commas, brackets and line ends are layout: what they mean is checked by reading the text again.
    /// `println("{}", x)` and `println("{x}")` have the same words.
    fn of(src: &str, tokens: &[Token]) -> Words {
        let mut w = Words { code: Vec::new(), comments: Vec::new(), together: Vec::new() };
        let comments = extract_comments(src, tokens);
        let mut comments = comments.iter().peekable();
        for (i, t) in tokens.iter().enumerate() {
            while let Some(c) = comments.next_if(|c| c.start < t.span.start) {
                w.comment(c);
            }
            let in_call = i >= 2 && tokens[i - 1].kind == TokenKind::LParen && FILLS_IN.contains(&&tokens[i - 2].lexeme[..]);
            match &t.kind {
                TokenKind::Semi | TokenKind::Comma | TokenKind::LParen | TokenKind::RParen => {}
                TokenKind::StrLit(text) if in_call => w.filled_in(text),
                _ => w.word(t.lexeme.clone()),
            }
        }
        comments.for_each(|c| w.comment(c));
        w
    }

    fn word(&mut self, word: String) {
        self.together.push(word.clone());
        self.code.push(word);
    }

    fn comment(&mut self, c: &CommentEntry) {
        let text = c.text.replace("\r\n", "\n");
        self.together.push(text.clone());
        self.comments.push(text);
    }

    fn filled_in(&mut self, text: &str) {
        let Ok(parts) = fmt_spec::parse_interpolated_string(text) else { return self.word(format!("{text:?}")) };
        self.word(format!("{:?}", fmt_spec::encode_template(&parts)));
        for part in parts {
            if let fmt_spec::RawFmtSegment::Expr { expr_src, .. } = part {
                let inside = Words::of(&expr_src, &tokenize(0, &expr_src).unwrap_or_default());
                inside.code.into_iter().for_each(|word| self.word(word));
            }
        }
    }

    fn same(&self, other: &Words) -> bool {
        self.code == other.code && self.comments == other.comments
    }
}

/// The calls that fill in the `{ }` of their text.
const FILLS_IN: [&str; 7] = ["println", "print", "eprintln", "eprint", "stop", "format", "__phase_std_stop"];

/// `impl Card { }` in the source. The parser keeps only the methods in it.
#[derive(Clone)]
struct ImplBlock {
    name: String,
    start: u32,
    line: u32,
    open: u32,
    close: u32,
    close_line: u32,
}

fn impl_blocks(tokens: &[Token]) -> Vec<ImplBlock> {
    let mut found: Vec<ImplBlock> = Vec::new();
    let mut depth = 0usize;
    let mut inside = false;
    for (i, t) in tokens.iter().enumerate() {
        match t.kind {
            TokenKind::LBrace => depth += 1,
            TokenKind::RBrace => {
                depth = depth.saturating_sub(1);
                if let Some(block) = found.last_mut().filter(|_| depth == 0 && inside) {
                    (block.close, block.close_line) = (t.span.end, t.span.line);
                    inside = false;
                }
            }
            _ => {}
        }
        let [is, name, open, ..] = &tokens[i..] else { continue };
        if depth == 0 && is.lexeme == "impl" && open.kind == TokenKind::LBrace && matches!(name.kind, TokenKind::Ident(_)) {
            inside = true;
            let (start, line, open) = (is.span.start, is.span.line, open.span.end);
            found.push(ImplBlock { name: name.lexeme.clone(), start, line, open, close: u32::MAX, close_line: u32::MAX });
        }
    }
    found
}

pub fn format_program(prog: &Program) -> String {
    let mut f = Formatter::new(Vec::new());
    f.format_program_inner(prog);
    f.finish()
}

fn compute_line_starts(src: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (idx, b) in src.bytes().enumerate() {
        if b == b'\n' {
            starts.push(idx + 1);
        }
    }
    starts
}

/// Checks structural AST equality ignoring `NodeId` numbering differences and `Span` locations.
pub fn ast_structurally_eq(a: &Program, b: &Program) -> bool {
    let mut ga = ast_to_graph(a);
    let mut gb = ast_to_graph(b);
    normalize_graph_for_structural_eq(&mut ga);
    normalize_graph_for_structural_eq(&mut gb);
    ga == gb
}

/// Checks structural Graph IR equality ignoring source byte/line/col spans.
pub fn graph_structurally_eq(a: &GraphIr, b: &GraphIr) -> bool {
    let mut ga = a.clone();
    let mut gb = b.clone();
    normalize_graph_for_structural_eq(&mut ga);
    normalize_graph_for_structural_eq(&mut gb);
    ga == gb
}

fn normalize_graph_for_structural_eq(g: &mut GraphIr) {
    // `{ x = 1 }` and `{ x = 1; }` are the same: only a value at the end of a block is handed back.
    let blocks_with_value: std::collections::HashSet<u32> =
        g.edges.iter().filter(|e| e.slot == EdgeSlot::Tail).map(|e| e.src).collect();
    let kinds: Vec<NodeKind> = g.nodes.iter().map(|n| n.kind).collect();
    let mut last = std::collections::HashMap::new();
    for e in g.edges.iter().filter(|e| e.slot == EdgeSlot::Stmt && !blocks_with_value.contains(&e.src)) {
        let order = last.entry(e.src).or_insert(e.order);
        *order = e.order.max(*order);
    }
    for e in g.edges.iter_mut().filter(|e| e.slot == EdgeSlot::Stmt && last.get(&e.src) == Some(&e.order)) {
        use NodeKind::*;
        if matches!(kinds[e.dst as usize], Let | Assign | Return | Break | Continue | Invariant | Assert) {
            (e.slot, e.order) = (EdgeSlot::Tail, 0);
        }
    }
    for sp in &mut g.spans {
        sp.start_byte = 0;
        sp.end_byte = 0;
        sp.line = 1;
        sp.col = 1;
    }
    // Strip auxiliary span-id tags (`s:...`) from TypeRef aux_str while keeping mode tags (`m:...`)
    for s in &mut g.strings {
        // Names that the parser made up have a number in them that says nothing.
        if s.starts_with("__phase_") || s.starts_with("__matches_") {
            *s = s.replace(|c: char| c.is_ascii_digit(), "");
        }
        if s.starts_with("m:") || s.contains(";s:") {
            if let Some((m_part, _)) = s.split_once(";s:") {
                *s = m_part.to_string();
            }
        }
    }
    // Recompute edge sort order cleanly
    g.edges
        .sort_by_key(|e| (e.src, e.order, e.kind as u8, e.slot as u8, e.dst));
    let _ = EdgeKind::AstChild;
}

/// Every comment stands between two tokens, so the lexer has already told texts and comments apart.
fn extract_comments(src: &str, tokens: &[Token]) -> Vec<CommentEntry> {
    let mut comments = Vec::new();
    let ends = tokens.iter().filter(|t| t.span.end > t.span.start).map(|t| (t.span.start as usize, t.span.end as usize));
    let mut line = 1u32;
    let (mut at, mut counted) = (0usize, 0usize);
    for (start, end) in ends.chain([(src.len(), src.len())]) {
        let mut i = at;
        while let Some(n) = src.get(i..start).and_then(|gap| gap.find('/')) {
            i += n;
            let end = comment_end(src, i);
            if end == i {
                break;
            }
            line += src[counted..i].matches('\n').count() as u32;
            counted = i;
            let line_start = src[..i].rfind('\n').map_or(0, |n| n + 1);
            comments.push(CommentEntry {
                start: i as u32,
                line,
                is_standalone: at <= line_start,
                text: src[i..end].trim_end().to_string(),
                used: false,
            });
            i = end;
        }
        at = at.max(end);
    }
    comments
}

/// Where the comment that starts at `at` ends, or `at` when there is none.
fn comment_end(src: &str, at: usize) -> usize {
    let rest = &src.as_bytes()[at..];
    if rest.starts_with(b"//") {
        return src[at..].find('\n').map_or(src.len(), |n| at + n);
    }
    if !rest.starts_with(b"/*") {
        return at;
    }
    let (mut depth, mut i) = (1usize, 2usize);
    while i < rest.len() && depth > 0 {
        let step = match &rest[i..] {
            [b'/', b'*', ..] => { depth += 1; 2 }
            [b'*', b'/', ..] => { depth -= 1; 2 }
            _ => 1,
        };
        i += step;
    }
    at + i
}

struct Formatter {
    out: String,
    indent: usize,
    comments: Vec<CommentEntry>,
    line_starts: Vec<usize>,
    src: String,
    /// For each line of the source, whether nothing stands on it.
    blank: Vec<bool>,
    /// Inside the `main` that the parser made around a script.
    in_script: bool,
    tokens: Vec<Token>,
    /// How many `(` and `[` are open before each token.
    depths: Vec<usize>,
    impls: Vec<ImplBlock>,
    /// Checks each piece against what was written, and copies what it can't write itself.
    careful: bool,
}

impl Formatter {
    fn new(comments: Vec<CommentEntry>) -> Self {
        Self::with_line_starts(comments, Vec::new())
    }

    fn with_line_starts(comments: Vec<CommentEntry>, line_starts: Vec<usize>) -> Self {
        Self {
            out: String::new(),
            indent: 0,
            comments,
            line_starts,
            src: String::new(),
            blank: Vec::new(),
            in_script: false,
            tokens: Vec::new(),
            depths: Vec::new(),
            impls: Vec::new(),
            careful: false,
        }
    }

    fn byte_to_line(&self, byte_off: u32) -> Option<u32> {
        if self.line_starts.is_empty() || byte_off == 0 {
            return None;
        }
        let target = (byte_off as usize).saturating_sub(1);
        let idx = match self.line_starts.binary_search(&target) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        };
        Some((idx + 1) as u32)
    }

    fn span_end_line(&self, sp: phase_lexer::Span) -> Option<u32> {
        if sp.line == 0 || sp.end == 0 {
            return None;
        }
        self.byte_to_line(sp.end).map(|l| l.max(sp.line))
    }

    fn finish(mut self) -> String {
        self.emit_standalone_comments_before(u32::MAX);
        while self.out.ends_with('\n') {
            self.out.pop();
        }
        if !self.out.is_empty() {
            self.out.push('\n');
        }
        self.out
    }

    fn push_indent(&mut self) {
        for _ in 0..self.indent {
            self.out.push_str("  ");
        }
    }

    fn emit_standalone_comments_before(&mut self, before_line: u32) {
        self.emit_comments_above(before_line, 0);
    }

    /// The comments that stood before what starts at `start` on `before_line`.
    fn emit_comments_above(&mut self, before_line: u32, start: u32) {
        if before_line == 0 {
            return;
        }
        for i in 0..self.comments.len() {
            let c = &mut self.comments[i];
            // One from the end of a line that has no end any more gets a line of its own.
            if !c.used && (c.line < before_line || c.start < start) {
                c.used = true;
                let (line, text) = (c.line, c.text.clone());
                self.keep_blank_line(line);
                self.push_indent();
                self.out.push_str(&text);
                self.out.push('\n');
            }
        }
    }

    /// One empty line before what stood on `line`, if there was one. Never at the start of a block.
    fn keep_blank_line(&mut self, line: u32) {
        let was_blank = line >= 2 && self.blank.get(line as usize - 2) == Some(&true);
        let starts_here = self.out.is_empty() || self.out.ends_with("{\n") || self.out.ends_with("\n\n");
        if was_blank && !starts_here {
            self.out.push('\n');
        }
    }

    fn emit_inline_comment_on(&mut self, line: u32) {
        self.emit_inline_comment_before(line, u32::MAX);
    }

    /// The comments at the end of `line`, up to a place in the source where the next thing starts.
    fn emit_inline_comment_before(&mut self, line: u32, limit: u32) {
        if line == 0 {
            return;
        }
        for c in &mut self.comments {
            if !c.used && !c.is_standalone && c.line == line && c.start < limit {
                c.used = true;
                self.out.push(' ');
                self.out.push_str(&c.text);
            }
        }
    }

    fn format_program_inner(&mut self, prog: &Program) {
        // A script is written without the `main` that the parser put around it, each line where it was.
        let mut parts: Vec<(u32, Part)> = Vec::new();
        for item in &prog.items {
            match script_lines(item) {
                Some(stmts) => {
                    parts.extend(stmts.iter().enumerate().map(|(i, s)| (stmt_span(s).start, Part::Line(stmts, i))))
                }
                None => parts.push((item.span.start, Part::Item(item))),
            }
        }
        let unread = self.not_in_the_tree();
        parts.extend(unread.iter().map(|sp| (sp.start, Part::Text(*sp))));
        if parts.iter().any(|p| !matches!(p.1, Part::Item(_))) {
            parts.sort_by_key(|p| p.0);
        }
        let mut before: Option<&Part> = None;
        let mut inside = None;
        let mut copied = 0;
        for (n, (_, part)) in parts.iter().enumerate() {
            if let Part::Line(stmts, i) = part {
                if stmt_span(&stmts[*i]).start < copied {
                    continue;
                }
                copied = self.end_of_split(&stmts[*i..]);
            }
            let next_start = parts.get(n + 1).map_or(u32::MAX, |p| p.0).max(1);
            let first_line = match part {
                Part::Text(sp) => sp.line,
                Part::Item(item) => item.attrs.first().map_or(item.span.line, |a| a.span.line.min(item.span.line)),
                Part::Line(stmts, i) => stmt_first_line(&stmts[*i]),
            };
            let together = before.is_none_or(|b| b.goes_with(part));
            if !together && !self.out.ends_with("\n\n") {
                self.out.push('\n');
            }
            self.enter_impl(&mut inside, Some(part));
            self.emit_comments_above(first_line, part.start());
            if together {
                self.keep_blank_line(first_line);
            }
            match part {
                Part::Item(item) => self.format_item(item),
                Part::Line(stmts, i) => {
                    self.in_script = true;
                    let more = stmts.get(i + 1).is_some_and(|s| stmt_starts_with_brace(s) && self.brace_was_written(stmt_start(s)));
                    let rest = &stmts[*i..];
                    let next = rest.iter().map(|s| stmt_start(s)).find(|start| *start >= copied);
                    self.format_line(rest, more, if copied > 0 { next.unwrap_or(u32::MAX) } else { next_start });
                    self.in_script = false;
                }
                Part::Text(sp) => {
                    self.copy(*sp);
                    self.emit_inline_comment_before(self.span_end_line(*sp).unwrap_or(sp.line), next_start);
                    self.out.push('\n');
                }
            }
            before = Some(part);
        }
        self.enter_impl(&mut inside, None);
    }

    /// One statement on a line of its own, with the comment that stood beside it.
    fn format_line(&mut self, stmts: &[Stmt], needs_semi: bool, next_start: u32) {
        let stmt = &stmts[0];
        let line = stmt_line(stmt);
        let mut end = self.stmt_end_line(stmt).unwrap_or(line);
        let split = self.end_of_split(stmts);
        if split > 0 {
            let whole = Span { start: self.start_of_let(stmt_span(stmt).start), end: split, ..stmt_span(stmt) };
            self.push_indent();
            self.copy(whole);
            end = self.span_end_line(whole).unwrap_or(end);
        } else {
            self.format_stmt(stmt, needs_semi && matches!(stmt, Stmt::Tail(_)));
        }
        self.emit_inline_comment_before(line, next_start);
        if end > line {
            self.emit_inline_comment_before(end, next_start);
        }
        self.out.push('\n');
    }

    /// The parser makes several statements of `let [a, b] = xs`. When careful, the end of the one that was
    /// written, and 0 when the first of these stands for itself.
    fn end_of_split(&self, stmts: &[Stmt]) -> u32 {
        let Some(first) = stmts.first().map(stmt_span).filter(|sp| self.careful && sp.end > sp.start) else { return 0 };
        let mut end = first.end;
        let more = stmts.iter().skip(1).map(stmt_span).take_while(|sp| {
            let within = sp.start < end;
            end = if within { end.max(sp.end) } else { end };
            within
        });
        let split = more.count() > 0 || self.start_of_let(first.start) < first.start;
        if split { end } else { 0 }
    }

    /// Where the `let` is, for a name inside `let [a, b] = xs`.
    fn start_of_let(&self, name: u32) -> u32 {
        let Some(at) = self.token_at(name) else { return name };
        let inside = |t: &&Token| {
            matches!(t.kind, TokenKind::LBracket | TokenKind::Comma | TokenKind::Underscore | TokenKind::KwMut | TokenKind::Ident(_))
        };
        let before = self.tokens[..at].iter().rev().take_while(inside).count();
        match self.tokens[..at - before].last() {
            Some(t) if before > 0 && t.kind == TokenKind::KwLet => t.span.start,
            _ => name,
        }
    }

    /// What the parser reads past at the top of a file: `#![no_prelude]` and an `impl` with nothing in it.
    fn not_in_the_tree(&self) -> Vec<Span> {
        let mut found = Vec::new();
        let mut depth = 0usize;
        for (i, t) in self.tokens.iter().enumerate() {
            match t.kind {
                TokenKind::LBrace => depth += 1,
                TokenKind::RBrace => depth = depth.saturating_sub(1),
                TokenKind::Hash if depth == 0 && self.tokens.get(i + 1).is_some_and(|t| t.kind == TokenKind::Bang) => {
                    let end = self.tokens[i..].iter().find(|t| t.kind == TokenKind::RBracket);
                    found.extend(end.map(|end| t.span.merge(end.span)));
                }
                _ => {}
            }
        }
        for b in &self.impls {
            let empty = !self.tokens.iter().any(|t| t.span.start >= b.open && t.span.end < b.close && t.kind != TokenKind::Semi);
            if empty && b.close != u32::MAX {
                found.push(Span { file_id: 0, start: b.start, end: b.close, line: b.line, col: 1 });
            }
        }
        found
    }

    /// Writes what stood there, letter for letter, with the comments in it.
    fn copy(&mut self, sp: Span) {
        let Some(text) = self.src.get(sp.start as usize..sp.end as usize) else { return };
        self.out.push_str(text);
        for c in &mut self.comments {
            c.used |= (sp.start..sp.end).contains(&c.start);
        }
    }

    /// When careful, takes back what was written since `from` if it isn't what stood in the source, and
    /// copies that. A piece whose brackets don't match is left to the piece around it.
    fn copy_if_changed(&mut self, from: usize, sp: Span, used: &[bool]) -> bool {
        if !self.careful || sp.end <= sp.start {
            return false;
        }
        let Some(source) = self.src.get(sp.start as usize..sp.end as usize) else { return false };
        let words = |text: &str| tokenize(0, text).ok().map(|tokens| (Words::of(text, &tokens).together, tokens));
        let Some((before, tokens)) = words(source) else { return false };
        if words(&self.out[from..]).is_some_and(|(now, _)| now == before) {
            return false;
        }
        let mut open = Vec::new();
        for t in &tokens {
            let closes = match t.kind {
                TokenKind::LParen | TokenKind::LBrace | TokenKind::LBracket => {
                    open.push(&t.kind);
                    continue;
                }
                TokenKind::RParen => TokenKind::LParen,
                TokenKind::RBrace => TokenKind::LBrace,
                TokenKind::RBracket => TokenKind::LBracket,
                _ => continue,
            };
            if open.pop() != Some(&closes) {
                return false;
            }
        }
        if !open.is_empty() {
            return false;
        }
        self.out.truncate(from);
        self.comments.iter_mut().zip(used).for_each(|(c, used)| c.used = *used);
        self.copy(sp);
        true
    }

    fn used_comments(&self) -> Vec<bool> {
        if self.careful { self.comments.iter().map(|c| c.used).collect() } else { Vec::new() }
    }

    /// The token that starts at this place in the source.
    fn token_at(&self, start: u32) -> Option<usize> {
        let i = self.tokens.partition_point(|t| t.span.start < start);
        self.tokens[i..].iter().position(|t| t.span.end > t.span.start).map(|n| i + n).filter(|i| self.tokens[*i].span.start == start)
    }

    fn format_item(&mut self, item: &Item) {
        let (from, used) = (self.out.len(), self.used_comments());
        self.format_item_inner(item);
        let start = item.attrs.first().map_or(item.span, |a| a.span.merge(item.span));
        let Some(end) = self.span_end_line(item.span).filter(|_| self.careful) else { return };
        // The comment beside it belongs to it, so it is compared too.
        let beside = self.comments.iter().filter(|c| !c.is_standalone && c.line == end && c.start >= item.span.end);
        let whole = beside.fold(start, |sp, c| Span { end: sp.end.max(c.start + c.text.len() as u32), ..sp });
        let from = from + self.out[from..].len() - self.out[from..].trim_start().len();
        if self.copy_if_changed(from, whole, &used) {
            self.out.push('\n');
        }
    }

    fn format_item_inner(&mut self, item: &Item) {
        for attr in &item.attrs {
            self.emit_standalone_comments_before(attr.span.line);
            self.push_indent();
            self.format_attr(attr);
            self.emit_inline_comment_on(attr.span.line);
            self.out.push('\n');
        }
        self.push_indent();
        if item.is_pub {
            self.out.push_str("pub ");
        }
        let item_end = self.span_end_line(item.span).unwrap_or(item.span.line);
        match &item.body {
            ItemBody::Mod { name } => {
                let _ = write!(self.out, "mod {name};");
                self.emit_inline_comment_on(item.span.line);
            }
            ItemBody::InlineMod { name, items } => {
                let _ = write!(self.out, "mod {name} {{");
                if !items.is_empty() {
                    self.out.push('\n');
                    self.indent += 1;
                    for inner in items {
                        self.format_item(inner);
                        self.out.push('\n');
                    }
                    self.indent -= 1;
                    self.push_indent();
                }
                self.out.push('}');
                self.emit_inline_comment_on(item.span.line);
            }
            ItemBody::Use(up) => {
                self.out.push_str("use ");
                self.format_path(&up.path);
                if let Some(group) = &up.group {
                    self.out.push_str("::{");
                    self.out.push_str(&group.join(", "));
                    self.out.push('}');
                }
                self.out.push(';');
                self.emit_inline_comment_on(item.span.line);
            }
            ItemBody::Const { name, ty, value } => {
                let _ = write!(self.out, "const {name}: ");
                self.format_type(ty);
                self.out.push_str(" = ");
                self.format_expr(value);
                self.out.push(';');
                self.emit_inline_comment_on(item_end);
                if item_end != item.span.line {
                    self.emit_inline_comment_on(item.span.line);
                }
            }
            ItemBody::TypeAlias {
                name,
                type_params,
                ty,
            } => {
                let _ = write!(self.out, "type {name}");
                self.format_type_params(type_params);
                self.out.push_str(" = ");
                self.format_type(ty);
                self.out.push(';');
                self.emit_inline_comment_on(item_end);
                if item_end != item.span.line {
                    self.emit_inline_comment_on(item.span.line);
                }
            }
            ItemBody::Struct(s) => {
                if let Some(m) = s.mode {
                    self.format_mode(m);
                    self.out.push(' ');
                }
                let _ = write!(self.out, "struct {}", s.name);
                self.format_type_params(&s.type_params);
                let plain = !s.fields.is_empty() && s.fields.iter().all(|f| f.attrs.is_empty());
                let flat = |f: &mut Self| {
                    for (i, field) in s.fields.iter().enumerate() {
                        f.out.push_str(if i > 0 { ", " } else { " { " });
                        let _ = write!(f.out, "{}{}: ", if field.is_pub { "pub " } else { "" }, field.name);
                        f.format_type(&field.ty);
                    }
                    f.out.push_str(" }");
                    true
                };
                if plain && self.on_one_line(item.span) && self.fits(flat) {
                    self.emit_inline_comment_on(item_end);
                    self.out.push('\n');
                    return;
                }
                self.out.push_str(" {");
                self.emit_inline_comment_before(item.span.line, s.fields.first().map_or(item.span.end, |f| f.span.start));
                self.out.push('\n');
                self.indent += 1;
                for (i, f) in s.fields.iter().enumerate() {
                    let next_start = s.fields.get(i + 1).map_or(item.span.end, |f| f.span.start);
                    self.emit_comments_above(f.span.line, f.span.start);
                    for a in &f.attrs {
                        self.push_indent();
                        self.format_attr(a);
                        self.out.push('\n');
                    }
                    self.push_indent();
                    if f.is_pub {
                        self.out.push_str("pub ");
                    }
                    let _ = write!(self.out, "{}: ", f.name);
                    self.format_type(&f.ty);
                    self.out.push(',');
                    self.emit_inline_comment_before(f.span.line, next_start);
                    self.out.push('\n');
                }
                if item.span.line > 0 {
                    let close_line = self
                        .span_end_line(item.span)
                        .unwrap_or_else(|| {
                            s.fields
                                .last()
                                .map(|f| f.span.line + 1)
                                .unwrap_or(item.span.line + 1)
                        });
                    self.emit_standalone_comments_before(close_line);
                }
                self.indent -= 1;
                self.push_indent();
                self.out.push('}');
                self.emit_inline_comment_on(item_end);
            }
            ItemBody::SoaTable(s) => {
                if let Some(m) = s.mode {
                    self.format_mode(m);
                    self.out.push(' ');
                }
                let _ = write!(self.out, "soa table {}", s.name);
                self.format_type_params(&s.type_params);
                self.out.push_str(" {");
                self.emit_inline_comment_before(item.span.line, s.fields.first().map_or(item.span.end, |f| f.span.start));
                self.out.push('\n');
                self.indent += 1;
                for (i, f) in s.fields.iter().enumerate() {
                    let next_start = s.fields.get(i + 1).map_or(item.span.end, |f| f.span.start);
                    self.emit_comments_above(f.span.line, f.span.start);
                    self.push_indent();
                    if f.is_cold {
                        self.out.push_str("@cold ");
                    }
                    if f.is_pub {
                        self.out.push_str("pub ");
                    }
                    let _ = write!(self.out, "{}: ", f.name);
                    self.format_type(&f.ty);
                    self.out.push(',');
                    self.emit_inline_comment_before(f.span.line, next_start);
                    self.out.push('\n');
                }
                if item.span.line > 0 {
                    let close_line = self
                        .span_end_line(item.span)
                        .unwrap_or_else(|| {
                            s.fields
                                .last()
                                .map(|f| f.span.line + 1)
                                .unwrap_or(item.span.line + 1)
                        });
                    self.emit_standalone_comments_before(close_line);
                }
                self.indent -= 1;
                self.push_indent();
                self.out.push('}');
                self.emit_inline_comment_on(item_end);
            }
            ItemBody::Enum(e) => {
                if let Some(m) = e.mode {
                    self.format_mode(m);
                    self.out.push(' ');
                }
                let _ = write!(self.out, "enum {}", e.name);
                self.format_type_params(&e.type_params);
                self.out.push_str(" {");
                self.emit_inline_comment_before(item.span.line, e.variants.first().map_or(item.span.end, |v| v.span.start));
                self.out.push('\n');
                self.indent += 1;
                for (i, v) in e.variants.iter().enumerate() {
                    let next_start = e.variants.get(i + 1).map_or(item.span.end, |v| v.span.start);
                    self.emit_comments_above(v.span.line, v.span.start);
                    self.push_indent();
                    self.out.push_str(&v.name);
                    if !v.payload.is_empty() {
                        self.out.push('(');
                        for (idx, p) in v.payload.iter().enumerate() {
                            if idx > 0 {
                                self.out.push_str(", ");
                            }
                            self.format_type(p);
                        }
                        self.out.push(')');
                    }
                    self.out.push(',');
                    self.emit_inline_comment_before(v.span.line, next_start);
                    self.out.push('\n');
                }
                if item.span.line > 0 {
                    let close_line = self
                        .span_end_line(item.span)
                        .unwrap_or_else(|| {
                            e.variants
                                .last()
                                .map(|v| v.span.line + 1)
                                .unwrap_or(item.span.line + 1)
                        });
                    self.emit_standalone_comments_before(close_line);
                }
                self.indent -= 1;
                self.push_indent();
                self.out.push('}');
                self.emit_inline_comment_on(item_end);
            }
            ItemBody::Extern(ext) => {
                self.out.push_str("extern ");
                self.format_str_lit(&ext.abi);
                if ext.is_braced {
                    self.out.push_str(" {");
                    self.emit_inline_comment_on(item.span.line);
                    self.out.push('\n');
                    self.indent += 1;
                    for sig in &ext.sigs {
                        self.emit_comments_above(sig.span.line, sig.span.start);
                        self.push_indent();
                        self.format_fn_sig(sig);
                        self.out.push(';');
                        self.emit_inline_comment_on(sig.span.line);
                        self.out.push('\n');
                    }
                    if item.span.line > 0 {
                        let close_line = self
                            .span_end_line(item.span)
                            .unwrap_or_else(|| {
                                ext.sigs
                                    .last()
                                    .map(|s| s.span.line + 1)
                                    .unwrap_or(item.span.line + 1)
                            });
                        self.emit_standalone_comments_before(close_line);
                    }
                    self.indent -= 1;
                    self.push_indent();
                    self.out.push('}');
                    if item_end > item.span.line {
                        self.emit_inline_comment_on(item_end);
                    }
                } else if let Some(sig) = ext.sigs.first() {
                    self.out.push(' ');
                    self.format_fn_sig(sig);
                    self.out.push(';');
                    self.emit_inline_comment_on(sig.span.line);
                }
            }
            ItemBody::Fn(f) => {
                self.format_fn_sig(&f.sig);
                let sig_end = self.span_end_line(f.sig.span).unwrap_or(f.sig.span.line);
                if !f.contracts.is_empty() || (f.body.span.line > sig_end && sig_end > 0) {
                    self.emit_inline_comment_on(sig_end);
                }
                self.format_contracts(&f.contracts);
                if f.contracts.is_empty() {
                    self.out.push(' ');
                } else {
                    self.out.push('\n');
                    self.push_indent();
                }
                self.format_block(&f.body);
                self.emit_inline_comment_on(item_end);
            }
            ItemBody::QKernel(qk) => {
                let _ = write!(self.out, "qkernel {}(", qk.name);
                self.format_params(&qk.params);
                self.out.push(')');
                if let Some(rt) = &qk.ret_type {
                    self.out.push_str(" -> ");
                    self.format_type(rt);
                }
                if !qk.contracts.is_empty() || (qk.body.span.line > qk.span.line && qk.span.line > 0)
                {
                    self.emit_inline_comment_on(qk.span.line);
                }
                self.format_contracts(&qk.contracts);
                if qk.contracts.is_empty() {
                    self.out.push(' ');
                } else {
                    self.out.push('\n');
                    self.push_indent();
                }
                self.format_block_inner(&qk.body, false);
                if item_end > qk.span.line {
                    self.emit_inline_comment_on(item_end);
                }
            }
        }
        self.out.push('\n');
    }

    fn format_attr(&mut self, attr: &Attr) {
        let _ = write!(self.out, "#{}", attr.name);
        if !attr.args.is_empty() {
            self.out.push('(');
            self.format_args(attr.span, &attr.args);
            self.out.push(')');
        }
    }

    fn format_mode(&mut self, mode: Mode) {
        self.out.push_str(match mode {
            Mode::Copy => "copy",
            Mode::Aff => "aff",
            Mode::Lin => "lin",
        });
    }

    fn format_path(&mut self, path: &Path) {
        self.out.push_str(&path.segments.join("::"));
    }

    fn format_type_params(&mut self, tps: &[TypeParam]) {
        if tps.is_empty() {
            return;
        }
        self.out.push('<');
        for (i, tp) in tps.iter().enumerate() {
            if i > 0 {
                self.out.push_str(", ");
            }
            match &tp.kind {
                TypeParamKind::Region { name } => {
                    let _ = write!(self.out, "@{name}");
                }
                TypeParamKind::Type { mode, name, bound } => {
                    if let Some(m) = mode {
                        self.format_mode(*m);
                        self.out.push(' ');
                    }
                    self.out.push_str(name);
                    if let Some(b) = bound {
                        let _ = write!(self.out, ": {b}");
                    }
                }
            }
        }
        self.out.push('>');
    }

    fn format_params(&mut self, params: &[Param]) {
        for (i, p) in params.iter().enumerate() {
            if i > 0 {
                self.out.push_str(", ");
            }
            // `self`, `&self` and `&mut self` have a type that nobody wrote.
            let written = self.src.get(p.span.start as usize..p.span.end as usize).unwrap_or("");
            if p.name == "self" && written.ends_with("self") {
                let written = written.split_whitespace().collect::<Vec<_>>().join(" ");
                self.out.push_str(&written);
                continue;
            }
            if p.is_mut {
                self.out.push_str("mut ");
            }
            let _ = write!(self.out, "{}: ", p.name);
            self.format_type(&p.ty);
        }
    }

    /// The `impl` around a method, and the method's own name. The parser names it `Card__flip`.
    fn method_of<'s>(&self, sig: &'s FnSig) -> Option<(usize, &'s str)> {
        let block = self.impls.iter().rposition(|b| (b.open..b.close).contains(&sig.span.start))?;
        let method = sig.name.strip_prefix(&self.impls[block].name)?.strip_prefix("__")?;
        let written = self.src.get(sig.span.start as usize..sig.span.end as usize)?.strip_prefix("fn")?;
        written.trim_start().starts_with(method).then_some((block, method))
    }

    /// Opens and closes the `impl` around the methods of one block.
    fn enter_impl(&mut self, now: &mut Option<usize>, part: Option<&Part>) {
        let of = match part {
            Some(Part::Item(Item { body: ItemBody::Fn(f), .. })) => self.method_of(&f.sig).map(|m| m.0),
            _ => None,
        };
        if *now == of {
            return;
        }
        if let Some(block) = now.map(|n| self.impls[n].clone()) {
            while self.out.ends_with("\n\n") {
                self.out.pop();
            }
            self.emit_standalone_comments_before(block.close_line);
            self.indent -= 1;
            self.out.push('}');
            self.emit_inline_comment_on(block.close_line);
            self.out.push_str(if part.is_some() { "\n\n" } else { "\n" });
        }
        if let (Some(n), Some(Part::Item(item))) = (of, part) {
            let block = self.impls[n].clone();
            self.emit_standalone_comments_before(block.line);
            let _ = write!(self.out, "impl {} {{", block.name);
            self.emit_inline_comment_before(block.line, item.span.start);
            self.out.push('\n');
            self.indent += 1;
        }
        *now = of;
    }

    fn format_fn_sig(&mut self, sig: &FnSig) {
        let (from, used) = (self.out.len(), self.used_comments());
        self.format_fn_sig_inner(sig);
        self.copy_if_changed(from, sig.span, &used);
    }

    fn format_fn_sig_inner(&mut self, sig: &FnSig) {
        let _ = write!(self.out, "fn {}", self.method_of(sig).map_or(&sig.name[..], |(_, method)| method));
        self.format_type_params(&sig.type_params);
        self.out.push('(');
        self.format_params(&sig.params);
        self.out.push(')');
        if let Some(r) = &sig.in_region {
            let _ = write!(self.out, " in {r}");
        }
        if let Some(rt) = &sig.ret_type {
            self.out.push_str(" -> ");
            self.format_type(rt);
        }
    }

    fn format_contracts(&mut self, contracts: &[ContractClause]) {
        for c in contracts {
            self.out.push('\n');
            self.emit_standalone_comments_before(c.span.line);
            self.push_indent();
            self.out.push_str("  ");
            match c.kind {
                ContractKind::Requires => self.out.push_str("requires "),
                ContractKind::Ensures => self.out.push_str("ensures "),
            }
            self.format_expr(&c.expr);
            let c_end = self.span_end_line(c.span).unwrap_or(c.span.line);
            self.emit_inline_comment_on(c_end);
        }
    }

    fn format_type(&mut self, ty: &TypeExpr) {
        if let Some(m) = ty.mode {
            self.format_mode(m);
            self.out.push(' ');
        }
        self.format_base_type(&ty.base);
        if let Some(r) = &ty.region {
            let _ = write!(self.out, "@{r}");
        }
    }

    fn format_base_type(&mut self, base: &BaseType) {
        match base {
            BaseType::Named { path, type_args } => {
                self.format_path(path);
                if !type_args.is_empty() {
                    self.out.push('<');
                    for (i, t) in type_args.iter().enumerate() {
                        if i > 0 {
                            self.out.push_str(", ");
                        }
                        self.format_type(t);
                    }
                    self.out.push('>');
                }
            }
            BaseType::QBit => self.out.push_str("qbit"),
            BaseType::QReg { dim } => {
                self.out.push_str("qreg<");
                self.format_const_dim(dim);
                self.out.push('>');
            }
            BaseType::Tensor { elem, dims } => {
                self.out.push_str("tensor<");
                self.format_type(elem);
                self.out.push_str(">[");
                for (i, d) in dims.iter().enumerate() {
                    if i > 0 {
                        self.out.push_str(", ");
                    }
                    self.format_expr(d);
                }
                self.out.push(']');
            }
            BaseType::Mps { elem, length, chi } => {
                self.out.push_str("mps<");
                self.format_type(elem);
                self.out.push_str(">[");
                self.format_expr(length);
                self.out.push_str("; ");
                self.format_expr(chi);
                self.out.push(']');
            }
            BaseType::Ref { is_mut, inner } => {
                self.out.push('&');
                if *is_mut {
                    self.out.push_str("mut ");
                }
                match inner.as_ref() {
                    RefInner::Slice { elem, len } => {
                        self.out.push('[');
                        self.format_type(elem);
                        if let Some(l) = len {
                            self.out.push_str("; ");
                            self.format_expr(l);
                        }
                        self.out.push(']');
                    }
                    RefInner::Type(t) => self.format_type(t),
                }
            }
            BaseType::Ptr { is_mut, inner } => {
                self.out.push('*');
                if *is_mut {
                    self.out.push_str("mut ");
                }
                self.format_type(inner);
            }
            BaseType::Array { elem, len } => {
                self.out.push('[');
                self.format_type(elem);
                self.out.push_str("; ");
                self.format_expr(len);
                self.out.push(']');
            }
            BaseType::Unit => self.out.push_str("()"),
            BaseType::Tuple(ts) => {
                self.out.push('(');
                for (i, t) in ts.iter().enumerate() {
                    if i > 0 {
                        self.out.push_str(", ");
                    }
                    self.format_type(t);
                }
                self.out.push(')');
            }
            BaseType::Fn {
                region,
                params,
                ret,
            } => {
                self.out.push_str("fn");
                if let Some(r) = region {
                    let _ = write!(self.out, "@{r}");
                }
                self.out.push('(');
                for (i, p) in params.iter().enumerate() {
                    if i > 0 {
                        self.out.push_str(", ");
                    }
                    self.format_type(p);
                }
                self.out.push(')');
                if let Some(rt) = ret {
                    self.out.push_str(" -> ");
                    self.format_type(rt);
                }
            }
        }
    }

    fn format_const_dim(&mut self, dim: &ConstDim) {
        match dim {
            ConstDim::Int { raw, .. } => self.out.push_str(raw),
            ConstDim::Ident { name, .. } => self.out.push_str(name),
            ConstDim::Expr(e) => {
                self.out.push('(');
                self.format_expr(e);
                self.out.push(')');
            }
        }
    }

    fn format_cast_type(&mut self, ct: &CastType) {
        match ct {
            CastType::Path(p) => self.format_path(p),
            CastType::Ptr { is_mut, inner } => {
                self.out.push('*');
                if *is_mut {
                    self.out.push_str("mut ");
                }
                self.format_cast_type(inner);
            }
            CastType::Paren(t) => {
                self.out.push('(');
                self.format_type(t);
                self.out.push(')');
            }
        }
    }

    fn format_block(&mut self, blk: &Block) {
        if !self.on_one_line(blk.span) || !self.fits(|f| f.format_flat_block(blk)) {
            self.format_block_inner(blk, true);
        }
    }

    /// Whether this stood on one line, with no comment in it.
    fn on_one_line(&self, sp: phase_lexer::Span) -> bool {
        self.span_end_line(sp) == Some(sp.line) && !self.has_comment_in(sp)
    }

    fn has_comment_in(&self, sp: phase_lexer::Span) -> bool {
        let end = self.span_end_line(sp).unwrap_or(sp.line);
        self.comments.iter().any(|c| !c.used && (sp.line..=end).contains(&c.line) && (c.is_standalone || end > sp.line))
    }

    /// Writes with `write`, and takes it back when it says no or the line gets too long.
    fn fits(&mut self, write: impl FnOnce(&mut Self) -> bool) -> bool {
        let from = self.out.len();
        let line = self.out.rfind('\n').map_or(0, |n| n + 1);
        let used: Vec<bool> = self.comments.iter().map(|c| c.used).collect();
        let wrote = write(self);
        let ok = wrote && !self.out[from..].contains('\n') && self.out[line..].chars().count() <= WIDTH;
        if !ok {
            self.out.truncate(from);
            self.comments.iter_mut().zip(used).for_each(|(c, used)| c.used = used);
        }
        ok
    }

    /// `{ x += 1 }`. Only for one simple thing: a block inside a block gets lines of its own.
    fn format_flat_block(&mut self, blk: &Block) -> bool {
        self.out.push_str("{ ");
        match (&blk.stmts[..], &blk.tail) {
            ([], Some(tail)) if is_simple(tail) => self.format_tail_stmt_inner(tail, false),
            ([Stmt::Tail(only)], None) if is_simple(only) => {
                self.format_tail_stmt_inner(only, false);
                self.out.push_str(if matches!(only, TailStmt::Expr(_)) { ";" } else { "" });
            }
            _ => return false,
        }
        self.out.push_str(" }");
        true
    }

    /// `if a { b } else { c }`, however many branches it has.
    fn format_flat_if(&mut self, expr: &Expr) -> bool {
        let ExprKind::If { cond, then_block, else_branch } = &expr.kind else { return false };
        self.out.push_str("if ");
        self.format_expr_no_block_ambiguity(cond);
        self.out.push(' ');
        if !self.format_flat_block(then_block) {
            return false;
        }
        match else_branch {
            Some(ElseBranch::Block(b)) => {
                self.out.push_str(" else ");
                self.format_flat_block(b)
            }
            Some(ElseBranch::If(nested)) => {
                self.out.push_str(" else ");
                self.format_flat_if(nested)
            }
            None => true,
        }
    }

    /// `println("{a} and {b}")`, with the values inside the text.
    fn format_filled_in_text(&mut self, call: Span, callee: &Expr, args: &[Arg]) -> bool {
        let fills_in = matches!(&callee.kind, ExprKind::Path(p) if p.segments.len() == 1 && FILLS_IN.contains(&p.segments[0].as_str()));
        let [Arg { name: None, value: Expr { kind: ExprKind::Literal(Literal::Str(template)), span, .. }, .. }, values @ ..] = args
        else {
            return false;
        };
        if !fills_in || values.is_empty() || values.iter().any(|a| a.name.is_some()) {
            return false;
        }
        let Ok(parts) = fmt_spec::parse_template(template) else { return false };
        let slots = parts.iter().filter(|p| matches!(p, fmt_spec::TemplatePart::Slot(_))).count();
        if slots != values.len() || self.has_comment_in(call) {
            return false;
        }
        let mut inside = Vec::new();
        for value in values {
            let from = self.out.len();
            self.format_expr(&value.value);
            inside.push(self.out.split_off(from));
        }
        let Some(text) = fill_in(parts, &inside).or_else(|| self.already_filled_in(*span, template, &inside)) else {
            return false;
        };
        // `\u{e9}` and the like stay as they were written.
        let as_written = self.written_text(*span).filter(|(written, text)| *written != quoted(text)).map(|w| w.0.to_string());
        let text = match as_written {
            Some(_) if self.already_filled_in(*span, template, &inside).is_none() => return false,
            Some(written) => written,
            None => quoted(&text),
        };
        self.format_expr_prec(callee, 15);
        let _ = write!(self.out, "({text})");
        true
    }

    /// A text from the source with its quotes, and what it says.
    fn written_text(&self, sp: Span) -> Option<(&str, &str)> {
        let token = &self.tokens[self.token_at(sp.start)?];
        match &token.kind {
            TokenKind::StrLit(text) if token.span == sp => Some((&token.lexeme, text)),
            _ => None,
        }
    }

    /// The text of the source, when the values stood inside it already.
    fn already_filled_in(&self, sp: Span, template: &str, inside: &[String]) -> Option<String> {
        let (_, text) = self.written_text(sp)?;
        let parts = fmt_spec::parse_interpolated_string(text).ok()?;
        let words = |text: &str| Some(Words::of(text, &tokenize(0, text).ok()?).code);
        let mut values = inside.iter();
        let same = parts.iter().all(|p| match p {
            fmt_spec::RawFmtSegment::Expr { expr_src, .. } => values.next().is_some_and(|v| words(v) == words(expr_src)),
            _ => true,
        });
        (same && values.next().is_none() && fmt_spec::encode_template(&parts) == template).then(|| text.to_string())
    }

    /// `x |> f |> g(2)`, for what was written that way.
    fn format_pipe(&mut self, expr: &Expr) {
        match piped(expr) {
            Some((callee, first, rest)) => {
                self.format_pipe(first);
                match self.span_end_line(first.span) {
                    Some(end) if callee.span.line > end => {
                        self.indent += 1;
                        self.break_line(end);
                        self.indent -= 1;
                    }
                    _ => self.out.push(' '),
                }
                self.out.push_str("|> ");
                self.format_expr_prec(callee, 15);
                if !rest.is_empty() {
                    self.out.push('(');
                    self.format_args(expr.span, rest);
                    self.out.push(')');
                }
            }
            None => self.format_expr_prec(expr, 6),
        }
    }

    fn format_block_inner(&mut self, blk: &Block, emit_close_inline: bool) {
        let _ = emit_close_inline;
        if blk.stmts.is_empty() && blk.tail.is_none() && !self.has_comment_in(blk.span) {
            self.out.push_str("{}");
            return;
        }
        self.out.push('{');
        let tail_start = blk.tail.as_ref().map_or(blk.span.end, |t| tail_start(t));
        let start_of = |i: usize| blk.stmts.get(i).map_or(tail_start, stmt_start);
        self.emit_inline_comment_before(blk.span.line, start_of(0));
        self.out.push('\n');
        self.indent += 1;
        let len = blk.stmts.len();
        // Between brackets the end of a line doesn't end a statement.
        let in_brackets = self.token_at(blk.span.start).is_some_and(|t| self.depths[t] > 0);
        let mut copied = 0;
        for (i, stmt) in blk.stmts.iter().enumerate() {
            if stmt_span(stmt).start < copied {
                continue;
            }
            copied = self.end_of_split(&blk.stmts[i..]);
            self.emit_comments_above(stmt_first_line(stmt), stmt_start(stmt));
            self.keep_blank_line(stmt_first_line(stmt));
            let is_last_stmt = i + 1 == len;
            let next_starts_with_brace = if let Some(next_stmt) = blk.stmts.get(i + 1) {
                stmt_starts_with_brace(next_stmt) && self.brace_was_written(stmt_start(next_stmt))
            } else if let Some(tail) = &blk.tail {
                tail_starts_with_brace(tail) && self.brace_was_written(tail_start)
            } else {
                false
            };
            let needs_semi = match stmt {
                Stmt::Tail(ts) => {
                    let value = matches!(ts, TailStmt::Expr(_));
                    let ends = is_last_stmt && blk.tail.is_none();
                    (value && ends) || (in_brackets && !ends) || next_starts_with_brace
                }
                _ => false,
            };
            let next = (i + 1..len).find(|n| start_of(*n) >= copied).unwrap_or(len);
            self.format_line(&blk.stmts[i..], needs_semi, start_of(next));
        }
        if let Some(tail) = &blk.tail {
            let tline = tail_stmt_line(tail);
            self.emit_comments_above(tail_first_line(tail), tail_start);
            self.keep_blank_line(tail_first_line(tail));
            self.push_indent();
            self.format_tail_stmt(tail);
            let t_end = self.tail_end_line(tail).unwrap_or(tline);
            self.emit_inline_comment_before(tline, blk.span.end);
            if t_end > tline {
                self.emit_inline_comment_before(t_end, blk.span.end);
            }
            self.out.push('\n');
        }
        let end_line = self
            .span_end_line(blk.span)
            .unwrap_or_else(|| blk_end_line_guess(blk));
        self.emit_standalone_comments_before(end_line);
        self.indent -= 1;
        self.push_indent();
        self.out.push('}');
    }

    fn stmt_end_line(&self, s: &Stmt) -> Option<u32> {
        match s {
            Stmt::Tail(t) => self.tail_end_line(t),
            Stmt::ParBlock { span, .. }
            | Stmt::ParFor { span, .. }
            | Stmt::For { span, .. }
            | Stmt::While { span, .. }
            | Stmt::Unsafe { span, .. } => self.span_end_line(*span),
        }
    }

    fn tail_end_line(&self, t: &TailStmt) -> Option<u32> {
        match t {
            TailStmt::Let { span, .. }
            | TailStmt::Assign { span, .. }
            | TailStmt::Return { span, .. }
            | TailStmt::Break { span, .. }
            | TailStmt::Continue { span, .. }
            | TailStmt::Invariant { span, .. }
            | TailStmt::Assert { span, .. } => self.span_end_line(*span),
            TailStmt::Expr(e) => self.span_end_line(e.span),
        }
    }

    fn format_stmt(&mut self, stmt: &Stmt, needs_semi: bool) {
        let (from, used) = (self.out.len() + 2 * self.indent, self.used_comments());
        self.format_stmt_inner(stmt);
        let span = Span { start: stmt_start(stmt), ..stmt_span(stmt) };
        self.copy_if_changed(from.min(self.out.len()), span, &used);
        if needs_semi {
            self.out.push(';');
        }
    }

    fn format_stmt_inner(&mut self, stmt: &Stmt) {
        match stmt {
            Stmt::Tail(ts) => {
                if let TailStmt::Let { attrs, .. } = ts {
                    for a in attrs {
                        self.emit_standalone_comments_before(a.span.line);
                        self.push_indent();
                        self.format_attr(a);
                        self.emit_inline_comment_on(a.span.line);
                        self.out.push('\n');
                    }
                    if !attrs.is_empty() {
                        self.emit_standalone_comments_before(tail_stmt_line(ts));
                    }
                }
                self.push_indent();
                self.format_tail_stmt_inner(ts, false);
            }
            Stmt::ParBlock { attrs, body, .. } => {
                for a in attrs {
                    self.emit_standalone_comments_before(a.span.line);
                    self.push_indent();
                    self.format_attr(a);
                    self.emit_inline_comment_on(a.span.line);
                    self.out.push('\n');
                }
                if !attrs.is_empty() {
                    self.emit_standalone_comments_before(stmt_line(stmt));
                }
                self.push_indent();
                self.out.push_str("par ");
                self.format_block(body);
            }
            Stmt::ParFor {
                attrs,
                var,
                iter,
                body,
                ..
            } => {
                for a in attrs {
                    self.emit_standalone_comments_before(a.span.line);
                    self.push_indent();
                    self.format_attr(a);
                    self.emit_inline_comment_on(a.span.line);
                    self.out.push('\n');
                }
                if !attrs.is_empty() {
                    self.emit_standalone_comments_before(stmt_line(stmt));
                }
                self.push_indent();
                let _ = write!(self.out, "par for {var} in ");
                self.format_expr_no_block_ambiguity(iter);
                self.out.push(' ');
                self.format_block(body);
            }
            Stmt::For {
                attrs,
                var,
                var_span,
                pair_var,
                iter,
                body,
                ..
            } => {
                for a in attrs {
                    self.emit_standalone_comments_before(a.span.line);
                    self.push_indent();
                    self.format_attr(a);
                    self.emit_inline_comment_on(a.span.line);
                    self.out.push('\n');
                }
                if !attrs.is_empty() {
                    self.emit_standalone_comments_before(stmt_line(stmt));
                }
                self.push_indent();
                if let Some((_, pv, _)) = pair_var {
                    let _ = write!(self.out, "for ({pv}, {var}) in ");
                } else {
                    let named = !matches!(self.token_at(var_span.start), Some(t) if self.tokens[t].kind == TokenKind::Underscore);
                    let _ = write!(self.out, "for {} in ", if named { var } else { "_" });
                }
                self.format_expr_no_block_ambiguity(iter);
                self.out.push(' ');
                self.format_block(body);
            }
            Stmt::While { cond, body, .. } => {
                self.push_indent();
                if self.src.get(cond.span.start as usize..cond.span.end as usize) == Some("loop") {
                    self.out.push_str("loop ");
                } else {
                    self.out.push_str("while ");
                    self.format_expr_no_block_ambiguity(cond);
                    self.out.push(' ');
                }
                self.format_block(body);
            }
            Stmt::Unsafe { body, .. } => {
                self.push_indent();
                self.out.push_str("unsafe ");
                self.format_block(body);
            }
        }
    }

    fn format_tail_stmt(&mut self, ts: &TailStmt) {
        let (from, used) = (self.out.len(), self.used_comments());
        self.format_whole_tail(ts);
        self.copy_if_changed(from, Span { start: tail_start(ts), ..tail_span(ts) }, &used);
    }

    fn format_whole_tail(&mut self, ts: &TailStmt) {
        if let TailStmt::Let { attrs, .. } = ts {
            for a in attrs {
                self.format_attr(a);
                self.out.push('\n');
                self.push_indent();
            }
        }
        self.format_tail_stmt_inner(ts, false);
    }

    fn format_tail_stmt_inner(&mut self, ts: &TailStmt, _emit_attrs: bool) {
        match ts {
            TailStmt::Let {
                is_mut,
                pattern,
                ty,
                init,
                ..
            } => {
                self.out.push_str("let ");
                if *is_mut {
                    self.out.push_str("mut ");
                }
                self.format_pattern(pattern);
                if let Some(t) = ty {
                    self.out.push_str(": ");
                    self.format_type(t);
                }
                self.out.push_str(" = ");
                self.format_expr(init);
            }
            TailStmt::Assign { lhs, op, rhs, .. } => {
                if !is_assign_lhs_unary(lhs) {
                    self.out.push('(');
                    self.format_expr(lhs);
                    self.out.push(')');
                } else {
                    self.format_expr(lhs);
                }
                let _ = write!(self.out, " {} ", op.as_str());
                self.format_expr(rhs);
            }
            TailStmt::Return { value, .. } => {
                self.out.push_str("return");
                if let Some(v) = value.as_ref().filter(|v| !(self.in_script && self.is_made_up_end(v))) {
                    self.out.push(' ');
                    self.format_expr(v);
                }
            }
            TailStmt::Break { value, .. } => {
                self.out.push_str("break");
                if let Some(v) = value {
                    self.out.push(' ');
                    self.format_expr(v);
                }
            }
            TailStmt::Continue { .. } => self.out.push_str("continue"),
            TailStmt::Invariant { cond, .. } => {
                self.out.push_str("invariant ");
                self.format_expr(cond);
            }
            TailStmt::Assert { cond, .. } => {
                self.out.push_str("assert ");
                self.format_expr(cond);
            }
            TailStmt::Expr(e) => self.format_expr(e),
        }
    }

    fn format_patterns(&mut self, arms: &[MatchArm]) {
        for (i, arm) in arms.iter().enumerate() {
            self.out.push_str(if i > 0 { " | " } else { "" });
            self.format_pattern(&arm.pattern);
        }
    }

    fn format_pattern(&mut self, pat: &Pattern) {
        match &pat.kind {
            PatternKind::Path(p) => self.format_path(p),
            PatternKind::VariantTuple { path, patterns } => {
                self.format_path(path);
                self.out.push('(');
                for (i, p) in patterns.iter().enumerate() {
                    if i > 0 {
                        self.out.push_str(", ");
                    }
                    self.format_pattern(p);
                }
                self.out.push(')');
            }
            PatternKind::Tuple(patterns) => {
                self.out.push('(');
                for (i, p) in patterns.iter().enumerate() {
                    if i > 0 {
                        self.out.push_str(", ");
                    }
                    self.format_pattern(p);
                }
                self.out.push(')');
            }
            PatternKind::Wildcard => self.out.push('_'),
            PatternKind::Int { raw, .. } => self.out.push_str(raw),
            PatternKind::Char(c) => self.format_char_lit(*c),
            PatternKind::Bool(b) => self.out.push_str(if *b { "true" } else { "false" }),
            PatternKind::Str(s) => self.format_str_lit(s),
        }
    }

    fn format_expr_no_block_ambiguity(&mut self, expr: &Expr) {
        let from = self.out.len();
        self.format_expr(expr);
        let mut depth = 0i32;
        let open_brace = tokenize(0, &self.out[from..]).unwrap_or_default().iter().any(|t| {
            depth += matches!(t.kind, TokenKind::LParen | TokenKind::LBracket) as i32;
            depth -= matches!(t.kind, TokenKind::RParen | TokenKind::RBracket) as i32;
            depth == 0 && t.kind == TokenKind::LBrace
        });
        if open_brace {
            self.out.insert(from, '(');
            self.out.push(')');
        }
    }

    fn format_expr(&mut self, expr: &Expr) {
        self.format_expr_prec(expr, 0);
    }

    fn format_expr_prec(&mut self, expr: &Expr, min_prec: u8) {
        let (from, used) = (self.out.len(), self.used_comments());
        self.format_expr_inner(expr, min_prec);
        if self.copy_if_changed(from, expr.span, &used) && expr_prec(expr) < min_prec && !self.out[from..].starts_with('(') {
            self.out.insert(from, '(');
            self.out.push(')');
        }
    }

    fn format_expr_inner(&mut self, expr: &Expr, min_prec: u8) {
        let p = expr_prec(expr);
        // A block that stood between brackets needs them: its lines end differently there.
        let block_in_parens = matches!(expr.kind, ExprKind::Block(_))
            && self.token_at(expr.span.start).is_some_and(|t| t > 0 && self.tokens[t - 1].kind == TokenKind::LParen);
        let need_parens = p < min_prec || (min_prec > 0 && block_in_parens);
        if need_parens {
            self.out.push('(');
        }
        match &expr.kind {
            ExprKind::Literal(lit) => match lit {
                Literal::Int { raw, .. } | Literal::Float { raw, .. } => self.out.push_str(raw),
                Literal::Str(s) => match self.written_text(expr.span).filter(|(_, text)| text == s) {
                    Some((written, _)) => self.out.push_str(&written.to_string()),
                    None => self.format_str_lit(s),
                },
                Literal::Char(c) => match self.token_at(expr.span.start).map(|t| &self.tokens[t]) {
                    Some(t) if t.kind == TokenKind::CharLit(*c) => self.out.push_str(&t.lexeme),
                    _ => self.format_char_lit(*c),
                },
                Literal::Bool(b) => self.out.push_str(if *b { "true" } else { "false" }),
            },
            ExprKind::Path(path) => self.format_path(path),
            ExprKind::Unit => self.out.push_str("()"),
            ExprKind::Tuple(elems) => {
                self.out.push('(');
                for (i, e) in elems.iter().enumerate() {
                    if i > 0 {
                        self.out.push_str(", ");
                    }
                    self.format_expr(e);
                }
                if elems.len() == 1 {
                    self.out.push(',');
                }
                self.out.push(')');
            }
            ExprKind::Array(elems) => {
                self.out.push('[');
                if let Some(times) = self.written_times(expr, elems) {
                    self.format_expr(&elems[0]);
                    let _ = write!(self.out, "; {times}");
                } else {
                    self.format_list(expr.span, elems.iter().map(|e| (None, e)));
                }
                self.out.push(']');
            }
            ExprKind::Block(blk) => self.format_block(blk),
            ExprKind::Region { name, body, .. } => {
                let _ = write!(self.out, "region {name} ");
                self.format_block(body);
            }
            ExprKind::Alloc {
                ty,
                size,
                in_region,
            } => {
                self.out.push_str("alloc<");
                self.format_type(ty);
                self.out.push_str(">(");
                self.format_expr(size);
                self.out.push(')');
                if let Some(r) = in_region {
                    let _ = write!(self.out, " in {r}");
                }
            }
            ExprKind::QRegNew { dim } => {
                self.out.push_str("qreg<");
                self.format_const_dim(dim);
                self.out.push_str(">()");
            }
            ExprKind::TensorNew {
                elem_ty,
                dims,
                args,
            } => {
                self.out.push_str("tensor<");
                self.format_type(elem_ty);
                self.out.push_str(">[");
                for (i, d) in dims.iter().enumerate() {
                    if i > 0 {
                        self.out.push_str(", ");
                    }
                    self.format_expr(d);
                }
                self.out.push_str("](");
                self.format_args(expr.span, args);
                self.out.push(')');
            }
            ExprKind::MpsNew {
                elem_ty,
                length,
                chi,
                args,
            } => {
                self.out.push_str("mps<");
                self.format_type(elem_ty);
                self.out.push_str(">[");
                self.format_expr(length);
                self.out.push_str("; ");
                self.format_expr(chi);
                self.out.push_str("](");
                self.format_args(expr.span, args);
                self.out.push(')');
            }
            ExprKind::TensorContract { terms, out_indices } => {
                self.out.push_str("contract(");
                for (i, t) in terms.iter().enumerate() {
                    if i > 0 {
                        self.out.push_str(" * ");
                    }
                    let _ = write!(self.out, "{}[{}]", t.tensor, t.indices.join(", "));
                }
                let _ = write!(self.out, " -> [{}])", out_indices.join(", "));
            }
            ExprKind::Unary { op, expr: inner } => {
                match op {
                    UnaryOp::Not => {
                        let tilde = self.src.get(expr.span.start as usize..).is_some_and(|s| s.starts_with('~'));
                        self.out.push(if tilde { '~' } else { '!' });
                    }
                    UnaryOp::Neg => self.out.push('-'),
                    UnaryOp::Deref => self.out.push('*'),
                    UnaryOp::Ref => self.out.push('&'),
                    UnaryOp::RefMut => self.out.push_str("&mut "),
                }
                self.format_expr_prec(inner, 14);
            }
            ExprKind::Binary { op, lhs, rhs } => {
                let op_prec = bin_prec(*op);
                if is_nonassoc_cmp(*op) {
                    self.format_expr_prec(lhs, op_prec + 1);
                    let _ = write!(self.out, " {} ", op.as_str());
                    self.format_expr_prec(rhs, op_prec + 1);
                } else {
                    self.format_expr_prec(lhs, op_prec);
                    let _ = write!(self.out, " {}", op.as_str());
                    match self.span_end_line(lhs.span) {
                        // A long sum or condition goes on below, where it did in the source.
                        Some(end) if self.span_end_line(rhs.span).is_some() && rhs.span.line > end => {
                            self.indent += 1;
                            self.break_line(end);
                            self.indent -= 1;
                        }
                        _ => self.out.push(' '),
                    }
                    self.format_expr_prec(rhs, op_prec + 1);
                }
            }
            ExprKind::Range {
                inclusive,
                start,
                end,
            } => {
                self.format_expr_prec(start, 3);
                self.out.push_str(if *inclusive { "..=" } else { ".." });
                self.format_expr_prec(end, 3);
            }
            ExprKind::Cast { expr: inner, ty } => {
                self.format_expr_prec(inner, 13);
                self.out.push_str(" as ");
                self.format_cast_type(ty);
            }
            ExprKind::FieldAccess { target, field } => {
                self.format_expr_prec(target, 15);
                let _ = write!(self.out, ".{field}");
            }
            ExprKind::Index { target, indices } => {
                self.format_expr_prec(target, 15);
                self.out.push('[');
                for (i, idx) in indices.iter().enumerate() {
                    if i > 0 {
                        self.out.push_str(", ");
                    }
                    self.format_expr(idx);
                }
                self.out.push(']');
            }
            ExprKind::Call {
                callee,
                args,
                in_region,
            } => {
                if in_region.is_none() && piped(expr).is_some() {
                    // A pipe sits between a comparison and `|`.
                    self.out.push_str(if min_prec > 6 { "(" } else { "" });
                    self.format_pipe(expr);
                    self.out.push_str(if min_prec > 6 { ")" } else { "" });
                    return;
                }
                if in_region.is_none() && self.format_filled_in_text(expr.span, callee, args) {
                    return;
                }
                self.format_expr_prec(callee, 15);
                if self.has_braces(callee.span) {
                    self.out.push_str(" {");
                    let inside = self.out.len();
                    self.format_args(expr.span, args);
                    if !self.out[inside..].starts_with('\n') && !args.is_empty() {
                        self.out.insert(inside, ' ');
                    }
                    if !args.is_empty() && !self.out.trim_end_matches(' ').ends_with('\n') {
                        self.out.push(' ');
                    }
                    self.out.push('}');
                    return;
                }
                self.out.push('(');
                self.format_args(expr.span, args);
                self.out.push(')');
                if let Some(r) = in_region {
                    let _ = write!(self.out, " in {r}");
                }
            }
            ExprKind::If { .. } if self.on_one_line(expr.span) && self.fits(|f| f.format_flat_if(expr)) => {}
            ExprKind::If { .. } => {
                let mut cur = expr;
                loop {
                    let ExprKind::If {
                        cond,
                        then_block,
                        else_branch,
                    } = &cur.kind
                    else {
                        self.format_expr(cur);
                        break;
                    };
                    self.out.push_str("if ");
                    self.format_expr_no_block_ambiguity(cond);
                    self.out.push(' ');
                    self.format_block_inner(then_block, else_branch.is_none());
                    match else_branch {
                        Some(ElseBranch::Block(b)) => {
                            self.out.push_str(" else ");
                            self.format_block(b);
                            break;
                        }
                        Some(ElseBranch::If(nested)) => {
                            self.out.push_str(" else ");
                            cur = nested;
                        }
                        None => break,
                    }
                }
            }
            ExprKind::Match { scrutinee, arms }
                if self.on_one_line(expr.span)
                    && self.fits(|f| {
                        f.out.push_str("match ");
                        f.format_expr_no_block_ambiguity(scrutinee);
                        f.out.push_str(" { ");
                        for (i, arms) in same_body(arms).enumerate() {
                            f.out.push_str(if i > 0 { ", " } else { "" });
                            f.format_patterns(arms);
                            f.out.push_str(" => ");
                            f.format_expr(&arms[0].body);
                        }
                        f.out.push_str(" }");
                        true
                    }) => {}
            ExprKind::Match { scrutinee, arms } => {
                self.out.push_str("match ");
                self.format_expr_no_block_ambiguity(scrutinee);
                self.out.push_str(" {");
                self.emit_inline_comment_before(expr.span.line, arms.first().map_or(expr.span.end, |a| a.span.start));
                self.out.push('\n');
                self.indent += 1;
                let mut groups = same_body(arms).peekable();
                let in_brackets = self.token_at(expr.span.start).is_some_and(|t| self.depths[t] > 0);
                while let Some(arms) = groups.next() {
                    let arm = &arms[0];
                    self.emit_comments_above(arm.span.line, arm.span.start);
                    self.keep_blank_line(arm.span.line);
                    self.push_indent();
                    self.format_patterns(arms);
                    self.out.push_str(" => ");
                    self.format_expr(&arm.body);
                    // The end of the line ends an arm, unless the next one could be read as more of it.
                    let mut next = Formatter::new(Vec::new());
                    groups.peek().into_iter().for_each(|arms| next.format_pattern(&arms[0].pattern));
                    if in_brackets && groups.peek().is_some() || next.out.starts_with(['-', '(', '[', '&', '*', '|', '.']) {
                        self.out.push(',');
                    }
                    let arm_end = self.span_end_line(arm.span).unwrap_or(arm.span.line);
                    let next_start = groups.peek().map_or(expr.span.end, |arms| arms[0].span.start);
                    self.emit_inline_comment_before(arm_end, next_start);
                    self.out.push('\n');
                }
                if expr.span.line > 0 {
                    let close_line = self
                        .span_end_line(expr.span)
                        .unwrap_or_else(|| {
                            arms.last()
                                .map(|a| a.span.line + 1)
                                .unwrap_or(expr.span.line + 1)
                        });
                    self.emit_standalone_comments_before(close_line);
                }
                self.indent -= 1;
                self.push_indent();
                self.out.push('}');
            }
            ExprKind::ParReduce {
                op,
                init,
                var,
                iter,
                body,
                ..
            } => {
                let _ = write!(self.out, "par reduce({}, ", op.as_str());
                self.format_expr(init);
                let _ = write!(self.out, ") for {var} in ");
                self.format_expr_no_block_ambiguity(iter);
                self.out.push(' ');
                self.format_block(body);
            }
            ExprKind::Closure {
                zero_arg_or_or,
                params,
                body,
            } => {
                // A closure's own `return` hands back what it says.
                let in_script = std::mem::replace(&mut self.in_script, false);
                if *zero_arg_or_or && params.is_empty() {
                    self.out.push_str("||");
                } else {
                    self.out.push('|');
                    for (i, p) in params.iter().enumerate() {
                        if i > 0 {
                            self.out.push_str(", ");
                        }
                        self.out.push_str(&p.name);
                        let written = self.token_at(p.span.start).map(|t| self.written_type(t + 1, TokenKind::Colon, self.tokens.len()));
                        self.out.push_str(&written.unwrap_or_default());
                    }
                    self.out.push('|');
                }
                let after = params.last().map_or(expr.span.start, |p| p.span.end);
                let from = self.tokens.partition_point(|t| t.span.start < after);
                let to = self.tokens.partition_point(|t| t.span.start < body.span.start);
                let close = self.tokens.get(from..to).unwrap_or_default().iter().enumerate().rposition(|(i, t)| {
                    t.kind == TokenKind::Arrow && matches!(&self.tokens[(from + i).max(1) - 1].lexeme[..], "|" | "||")
                });
                let written = close.map(|i| self.written_type(from + i, TokenKind::Arrow, to));
                self.out.push_str(&written.unwrap_or_default());
                self.out.push(' ');
                self.format_expr(body);
                self.in_script = in_script;
            }
        }
        if need_parens {
            self.out.push(')');
        }
    }

    /// The parser makes a block of `matches!(..)` and of a `match` with a list in it. Those have no `{`
    /// in front.
    fn brace_was_written(&self, start: u32) -> bool {
        self.token_at(start).is_none_or(|t| matches!(self.tokens[t].kind, TokenKind::LBrace | TokenKind::LParen))
    }

    /// Whether `Card { up: true }` was written with braces. The parser makes a call of it.
    fn has_braces(&self, callee: Span) -> bool {
        let next = self.tokens.partition_point(|t| t.span.start < callee.end);
        callee.end > callee.start && self.tokens.get(next).is_some_and(|t| t.kind == TokenKind::LBrace)
    }

    /// Whether `0i32` stands here only because the parser put it there.
    fn is_made_up_end(&self, e: &Expr) -> bool {
        is_script_end(e) && self.src.get(e.span.start as usize..e.span.end as usize) != Some("0i32")
    }

    fn format_args(&mut self, call: phase_lexer::Span, args: &[Arg]) {
        self.format_list(
            call,
            args.iter().map(|a| {
                // `Card { up }` is short for `Card { up: up }`.
                let short = a.span == a.value.span && matches!(&a.value.kind, ExprKind::Path(p) if Some(&p.segments[..]) == a.name.as_ref().map(std::slice::from_ref));
                (a.name.as_deref().filter(|_| !short), &a.value)
            }),
        );
    }

    /// The type of a closure's input or answer, when `sign` stands before it at `at`. The tree doesn't
    /// keep it.
    fn written_type(&self, at: usize, sign: TokenKind, limit: usize) -> String {
        if !self.tokens.get(at).is_some_and(|t| t.kind == sign) {
            return String::new();
        }
        let mut depth = 0i32;
        let goes_on = |t: &&Token| {
            let ends = depth <= 0 && matches!(&t.lexeme[..], "," | "|");
            depth += match &t.lexeme[..] {
                "(" | "<" | "[" => 1,
                ")" | ">" | "]" => -1,
                ">>" => -2,
                _ => 0,
            };
            !ends
        };
        let mut typed: Vec<&Token> = self.tokens[at + 1..limit].iter().take_while(goes_on).collect();
        // The bracket of an answer like `(x + 1)` isn't part of its type.
        while typed.last().is_some_and(|t| t.kind == TokenKind::LParen) {
            typed.pop();
        }
        let (Some(first), Some(last)) = (typed.first(), typed.last()) else { return String::new() };
        let sign = if sign == TokenKind::Arrow { " ->" } else { ":" };
        format!("{sign} {}", &self.src[first.span.start as usize..last.span.end as usize])
    }

    /// What stands between brackets. It starts a new line where the source did.
    fn format_list<'e>(&mut self, around: phase_lexer::Span, all: impl Iterator<Item = (Option<&'e str>, &'e Expr)>) {
        let mut line = None;
        let mut broken = false;
        for (name, e) in all {
            // Without a place in the source, everything stays on one line.
            let end = self.span_end_line(e.span);
            let new_line = match line {
                None => end.is_some() && self.opens_line(e.span),
                Some(before) => end.is_some() && e.span.line > before,
            };
            if line.is_some() {
                self.out.push(',');
            }
            if new_line {
                self.indent += usize::from(!broken);
                broken = true;
                self.break_line(line.unwrap_or(e.span.line - 1));
                self.emit_own_line_comments_before(e.span.start);
            } else if line.is_some() {
                self.out.push(' ');
            }
            if let Some(name) = name {
                let _ = write!(self.out, "{name}: ");
            }
            self.format_expr(e);
            line = Some(end.unwrap_or(0));
        }
        if broken {
            self.indent -= 1;
            let last = line.unwrap_or(0);
            if self.span_end_line(around).is_some_and(|end| end > last) {
                self.indent += 1;
                self.break_line(last);
                self.emit_own_line_comments_before(around.end);
                self.indent -= 1;
                self.out.truncate(self.out.trim_end_matches(' ').len());
                self.push_indent();
            }
        }
    }

    /// Whether nothing stands before it on its line in the source.
    fn opens_line(&self, sp: phase_lexer::Span) -> bool {
        let before = self.src.get(..sp.start as usize).unwrap_or("");
        let before = before.rsplit('\n').next().unwrap_or("").trim();
        let named = before.strip_suffix(':').is_some_and(|n| n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));
        sp.line > 1 && (before.is_empty() || named)
    }

    /// Comments with a line of their own, between the things in a list.
    fn emit_own_line_comments_before(&mut self, limit: u32) {
        for i in 0..self.comments.len() {
            let c = &mut self.comments[i];
            if !c.used && c.is_standalone && c.start < limit {
                c.used = true;
                self.out.push_str(&c.text);
                self.out.push('\n');
                self.push_indent();
            }
        }
    }

    /// Goes on below, after the comment that stood at the end of `line`.
    fn break_line(&mut self, line: u32) {
        self.emit_inline_comment_on(line);
        self.out.push('\n');
        self.push_indent();
    }

    /// `N` in `[x; N]`. The tree holds the same `x` that many times.
    fn written_times(&self, list: &Expr, elems: &[Expr]) -> Option<String> {
        let (first, last) = (elems.first()?, elems.last()?);
        if first.span != last.span || first.span.end == 0 {
            return None;
        }
        let rest = self.src.get(first.span.end as usize..list.span.end as usize)?;
        let times = rest.trim_start().strip_prefix(';').and_then(|r| r.trim_end().strip_suffix(']'));
        let times = times.map(|t| t.trim().to_string());
        times.or_else(|| (elems.len() > 1).then(|| elems.len().to_string()))
    }

    fn format_str_lit(&mut self, s: &str) {
        self.out.push_str(&quoted(s));
    }

    fn format_char_lit(&mut self, c: char) {
        self.out.push('\'');
        match c {
            '\n' => self.out.push_str("\\n"),
            '\r' => self.out.push_str("\\r"),
            '\t' => self.out.push_str("\\t"),
            '\\' => self.out.push_str("\\\\"),
            '\'' => self.out.push_str("\\'"),
            '\0' => self.out.push_str("\\0"),
            ch if ch.is_control() => {
                let _ = write!(self.out, "\\u{{{:x}}}", ch as u32);
            }
            ch => self.out.push(ch),
        }
        self.out.push('\'');
    }
}

fn quoted(s: &str) -> String {
    let mut out = String::from("\"");
    for ch in s.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\0' => out.push_str("\\0"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A text with the values in its slots, when they can stand there: a quote would end the text, and
/// `\\` means something else in there.
fn fill_in(parts: Vec<fmt_spec::TemplatePart>, values: &[String]) -> Option<String> {
    let (mut text, mut values) = (String::new(), values.iter());
    let mut want = Vec::new();
    for part in parts {
        match part {
            fmt_spec::TemplatePart::Literal(t) => text.push_str(&t.replace('{', "{{").replace('}', "}}")),
            fmt_spec::TemplatePart::Slot(spec) => {
                let value = values.next()?;
                if value.contains(['"', '\\', '\n']) {
                    return None;
                }
                let _ = write!(text, "{{{value}");
                if !spec.raw.is_empty() {
                    let _ = write!(text, ":{}", spec.raw);
                }
                text.push('}');
                want.push((value.clone(), spec.raw));
            }
        }
    }
    let read = fmt_spec::parse_interpolated_string(&text).ok()?.into_iter().filter_map(|s| match s {
        fmt_spec::RawFmtSegment::Expr { expr_src, spec } => Some((expr_src, spec.raw)),
        _ => None,
    });
    read.eq(want).then_some(text)
}

/// What stands at the top of a file.
enum Part<'a> {
    Item(&'a Item),
    /// A statement of a script, by its number.
    Line(&'a [Stmt], usize),
    /// Something that the tree doesn't hold.
    Text(Span),
}

impl Part<'_> {
    fn start(&self) -> u32 {
        match self {
            Part::Item(item) => item.attrs.first().map_or(item.span.start, |a| a.span.start.min(item.span.start)),
            Part::Line(stmts, i) => stmt_start(&stmts[*i]),
            Part::Text(sp) => sp.start,
        }
    }

    /// Whether the two may stand on lines right below each other.
    fn goes_with(&self, next: &Part) -> bool {
        match (self, next) {
            (Part::Line(..), Part::Line(..)) => true,
            (Part::Item(a), Part::Item(b)) => matches!(
                (&a.body, &b.body),
                (ItemBody::Use(_), ItemBody::Use(_))
                    | (ItemBody::Const { .. }, ItemBody::Const { .. })
                    | (ItemBody::Mod { .. }, ItemBody::Mod { .. })
                    | (ItemBody::InlineMod { .. }, ItemBody::InlineMod { .. })
            ),
            _ => false,
        }
    }
}

/// The lines of a script, when `item` is the `main` that the parser made around them. A `main` that
/// somebody wrote has a place for its name, apart from its body.
fn script_lines(item: &Item) -> Option<&[Stmt]> {
    let ItemBody::Fn(f) = &item.body else { return None };
    let made = f.sig.name == "main" && f.sig.span == f.body.span && f.body.span.end > f.body.span.start;
    let ends = matches!(f.body.tail.as_deref(), Some(TailStmt::Expr(e)) if is_script_end(e));
    (made && ends && item.attrs.is_empty()).then_some(&f.body.stmts)
}

/// The `0i32` that the parser puts at the end of a script, and after its bare `return`.
fn is_script_end(e: &Expr) -> bool {
    matches!(&e.kind, ExprKind::Literal(Literal::Int { raw, .. }) if raw == "0i32")
}

/// `f`, `x` and the rest, when `e` was written `x |> f(rest)`: then `x` stands before `f`.
fn piped(e: &Expr) -> Option<(&Expr, &Expr, &[Arg])> {
    let ExprKind::Call { callee, args, in_region: None } = &e.kind else { return None };
    let (first, rest) = args.split_first()?;
    let place = |e: &Expr| (e.span.end > e.span.start).then_some(e.span.start);
    let plain = matches!(callee.kind, ExprKind::Path(_)) && first.name.is_none();
    (plain && place(&first.value)? < place(callee)?).then_some((callee, &first.value, rest))
}

/// The parser makes one arm for each side of `a | b => ..`, all with the same body.
fn same_body(arms: &[MatchArm]) -> impl Iterator<Item = &[MatchArm]> {
    arms.chunk_by(|a, b| a.body.span == b.body.span && a.body.span.end > a.body.span.start)
}

/// Whether it has no block in it, so that it may share a line with the block around it.
fn is_simple(t: &TailStmt) -> bool {
    match t {
        TailStmt::Expr(e) => !ends_with_block(e),
        TailStmt::Let { attrs, .. } => attrs.is_empty(),
        _ => true,
    }
}

fn stmt_span(s: &Stmt) -> phase_lexer::Span {
    match s {
        Stmt::ParBlock { span, .. }
        | Stmt::ParFor { span, .. }
        | Stmt::For { span, .. }
        | Stmt::While { span, .. }
        | Stmt::Unsafe { span, .. } => *span,
        Stmt::Tail(t) => tail_span(t),
    }
}

fn tail_span(t: &TailStmt) -> Span {
    match t {
        TailStmt::Let { span, .. }
        | TailStmt::Assign { span, .. }
        | TailStmt::Return { span, .. }
        | TailStmt::Break { span, .. }
        | TailStmt::Continue { span, .. }
        | TailStmt::Invariant { span, .. }
        | TailStmt::Assert { span, .. } => *span,
        TailStmt::Expr(e) => e.span,
    }
}

/// Where a statement starts, with the `#...` above it.
fn stmt_start(s: &Stmt) -> u32 {
    let start = stmt_span(s).start;
    match s {
        Stmt::Tail(t) => tail_start(t),
        Stmt::ParBlock { attrs, .. } | Stmt::ParFor { attrs, .. } | Stmt::For { attrs, .. } => {
            attrs.first().map_or(start, |a| a.span.start.min(start))
        }
        _ => start,
    }
}

fn tail_start(t: &TailStmt) -> u32 {
    let start = tail_span(t).start;
    match t {
        TailStmt::Let { attrs, .. } => attrs.first().map_or(start, |a| a.span.start.min(start)),
        _ => start,
    }
}

fn expr_prec(e: &Expr) -> u8 {
    match &e.kind {
        ExprKind::If { .. }
        | ExprKind::Match { .. }
        | ExprKind::ParReduce { .. }
        | ExprKind::Closure { .. } => 1,
        ExprKind::Range { .. } => 2,
        ExprKind::Binary { op, .. } => bin_prec(*op),
        ExprKind::Cast { .. } => 13,
        ExprKind::Unary { .. } => 14,
        ExprKind::FieldAccess { .. } | ExprKind::Index { .. } | ExprKind::Call { .. } => 15,
        _ => 16,
    }
}

fn bin_prec(op: BinOp) -> u8 {
    match op {
        BinOp::OrOr => 3,
        BinOp::AndAnd => 4,
        BinOp::Eq | BinOp::Neq | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => 5,
        BinOp::BitOr => 6,
        BinOp::BitXor => 7,
        BinOp::BitAnd => 8,
        BinOp::Shl | BinOp::Shr => 9,
        BinOp::Add | BinOp::Sub => 10,
        BinOp::Mul | BinOp::Div | BinOp::Rem | BinOp::MatMul => 11,
    }
}

fn is_nonassoc_cmp(op: BinOp) -> bool {
    matches!(
        op,
        BinOp::Eq | BinOp::Neq | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge
    )
}

fn is_assign_lhs_unary(e: &Expr) -> bool {
    !matches!(
        e.kind,
        ExprKind::Binary { .. }
            | ExprKind::Range { .. }
            | ExprKind::Cast { .. }
            | ExprKind::If { .. }
            | ExprKind::Match { .. }
            | ExprKind::ParReduce { .. }
            | ExprKind::Closure { .. }
    )
}

fn ends_with_block(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Block(_) | ExprKind::Region { .. } | ExprKind::Match { .. } | ExprKind::ParReduce { .. } => true,
        ExprKind::If { .. } => true,
        ExprKind::Binary { rhs, .. } => ends_with_block(rhs),
        ExprKind::Range { end, .. } => ends_with_block(end),
        ExprKind::Unary { expr, .. } => ends_with_block(expr),
        ExprKind::Closure { body, .. } => ends_with_block(body),
        _ => false,
    }
}

fn stmt_starts_with_brace(s: &Stmt) -> bool {
    match s {
        Stmt::Tail(ts) => tail_starts_with_brace(ts),
        _ => false,
    }
}

fn tail_starts_with_brace(ts: &TailStmt) -> bool {
    match ts {
        TailStmt::Expr(e) => expr_starts_with_brace(e),
        TailStmt::Assign { lhs, .. } => is_assign_lhs_unary(lhs) && expr_starts_with_brace(lhs),
        _ => false,
    }
}

fn expr_starts_with_brace(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Block(_) => true,
        ExprKind::Cast { expr, .. } => expr_starts_with_brace(expr),
        ExprKind::FieldAccess { target, .. } | ExprKind::Index { target, .. } => {
            expr_starts_with_brace(target)
        }
        ExprKind::Call { callee, .. } => expr_starts_with_brace(callee),
        ExprKind::Binary { op, lhs, .. } => {
            expr_prec(lhs) >= bin_prec(*op) && expr_starts_with_brace(lhs)
        }
        ExprKind::Range { start, .. } => expr_prec(start) >= 3 && expr_starts_with_brace(start),
        _ => false,
    }
}

fn stmt_first_line(s: &Stmt) -> u32 {
    match s {
        Stmt::Tail(t) => tail_first_line(t),
        Stmt::ParBlock { attrs, span, .. }
        | Stmt::ParFor { attrs, span, .. }
        | Stmt::For { attrs, span, .. } => attrs.first().map(|a| a.span.line).unwrap_or(span.line),
        Stmt::While { span, .. } | Stmt::Unsafe { span, .. } => span.line,
    }
}

fn tail_first_line(t: &TailStmt) -> u32 {
    match t {
        TailStmt::Let { attrs, span, .. } => attrs.first().map(|a| a.span.line).unwrap_or(span.line),
        _ => tail_stmt_line(t),
    }
}

fn stmt_line(s: &Stmt) -> u32 {
    match s {
        Stmt::Tail(t) => tail_stmt_line(t),
        Stmt::ParBlock { span, .. }
        | Stmt::ParFor { span, .. }
        | Stmt::For { span, .. }
        | Stmt::While { span, .. }
        | Stmt::Unsafe { span, .. } => span.line,
    }
}

fn tail_stmt_line(t: &TailStmt) -> u32 {
    match t {
        TailStmt::Let { span, .. }
        | TailStmt::Assign { span, .. }
        | TailStmt::Return { span, .. }
        | TailStmt::Break { span, .. }
        | TailStmt::Continue { span, .. }
        | TailStmt::Invariant { span, .. }
        | TailStmt::Assert { span, .. } => span.line,
        TailStmt::Expr(e) => e.span.line,
    }
}

fn expr_max_line(e: &Expr) -> u32 {
    let mut m = e.span.line;
    match &e.kind {
        ExprKind::Block(b) | ExprKind::Region { body: b, .. } => {
            m = m.max(blk_end_line_guess(b));
        }
        ExprKind::If { .. } => {
            let mut cur = e;
            loop {
                let ExprKind::If {
                    cond,
                    then_block,
                    else_branch,
                } = &cur.kind
                else {
                    m = m.max(expr_max_line(cur));
                    break;
                };
                m = m
                    .max(cur.span.line)
                    .max(expr_max_line(cond))
                    .max(blk_end_line_guess(then_block));
                match else_branch {
                    Some(ElseBranch::Block(b)) => {
                        m = m.max(blk_end_line_guess(b));
                        break;
                    }
                    Some(ElseBranch::If(e2)) => {
                        cur = e2;
                    }
                    None => break,
                }
            }
        }
        ExprKind::Match { scrutinee, arms } => {
            m = m.max(expr_max_line(scrutinee));
            for a in arms {
                m = m.max(a.span.line).max(expr_max_line(&a.body));
            }
        }
        ExprKind::ParReduce { init, iter, body, .. } => {
            m = m
                .max(expr_max_line(init))
                .max(expr_max_line(iter))
                .max(blk_end_line_guess(body));
        }
        ExprKind::Closure { body, .. } => m = m.max(expr_max_line(body)),
        ExprKind::Binary { lhs, rhs, .. } | ExprKind::Range { start: lhs, end: rhs, .. } => {
            m = m.max(expr_max_line(lhs)).max(expr_max_line(rhs));
        }
        ExprKind::Unary { expr, .. } | ExprKind::Cast { expr, .. } | ExprKind::FieldAccess { target: expr, .. } => {
            m = m.max(expr_max_line(expr));
        }
        ExprKind::Call { callee, args, .. } => {
            m = m.max(expr_max_line(callee));
            for a in args {
                m = m.max(expr_max_line(&a.value));
            }
        }
        ExprKind::Index { target, indices } => {
            m = m.max(expr_max_line(target));
            for i in indices {
                m = m.max(expr_max_line(i));
            }
        }
        ExprKind::Tuple(es) | ExprKind::Array(es) => {
            for e2 in es {
                m = m.max(expr_max_line(e2));
            }
        }
        _ => {}
    }
    m
}

fn stmt_max_line(s: &Stmt) -> u32 {
    match s {
        Stmt::Tail(t) => tail_max_line(t),
        Stmt::ParBlock { body, span, .. }
        | Stmt::ParFor { body, span, .. }
        | Stmt::For { body, span, .. }
        | Stmt::While { body, span, .. }
        | Stmt::Unsafe { body, span, .. } => span.line.max(blk_end_line_guess(body)),
    }
}

fn tail_max_line(t: &TailStmt) -> u32 {
    match t {
        TailStmt::Let { span, init, .. } => span.line.max(expr_max_line(init)),
        TailStmt::Assign { span, lhs, rhs, .. } => {
            span.line.max(expr_max_line(lhs)).max(expr_max_line(rhs))
        }
        TailStmt::Return { span, value, .. } | TailStmt::Break { span, value, .. } => {
            value.as_ref().map(|v| span.line.max(expr_max_line(v))).unwrap_or(span.line)
        }
        TailStmt::Invariant { span, cond, .. } | TailStmt::Assert { span, cond, .. } => {
            span.line.max(expr_max_line(cond))
        }
        TailStmt::Continue { span, .. } => span.line,
        TailStmt::Expr(e) => expr_max_line(e),
    }
}

fn blk_end_line_guess(blk: &Block) -> u32 {
    let mut max_line = blk.span.line;
    for s in &blk.stmts {
        max_line = max_line.max(stmt_max_line(s));
    }
    if let Some(t) = &blk.tail {
        max_line = max_line.max(tail_max_line(t));
    }
    max_line.saturating_add(1)
}
