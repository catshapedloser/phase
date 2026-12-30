use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, BufRead, Write};
use std::process::ExitCode;
use std::sync::{mpsc, Arc, Condvar, Mutex};

use serde_json::{json, Value};

/// Read a single LSP JSON-RPC frame (`Content-Length: N\r\n\r\n<body>`).
#[cfg(test)]
fn read_frame<R: BufRead>(reader: &mut R) -> io::Result<Option<Value>> {
    Ok(read_frame_sized(reader)?.map(|(msg, _)| msg))
}

/// One read from the client: a message and its body length, end of input, or an error.
type Frame = io::Result<Option<(Value, usize)>>;

fn read_frame_sized<R: BufRead>(reader: &mut R) -> Frame {
    let mut content_length: Option<usize> = None;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = line.trim_end_matches(|c| c == '\r' || c == '\n');
        if trimmed.is_empty() {
            break;
        }
        if let Some(rest) = trimmed.strip_prefix("Content-Length:") {
            content_length = rest.trim().parse::<usize>().ok();
        }
    }
    let len = match content_length {
        Some(l) => l,
        None => return Ok(None),
    };
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    let val: Value = serde_json::from_slice(&buf)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(Some((val, len)))
}

/// Write a single LSP JSON-RPC frame to stdout/writer.
pub fn write_frame<W: Write>(writer: &mut W, msg: &Value) -> io::Result<()> {
    let body = serde_json::to_vec(msg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    write!(writer, "Content-Length: {}\r\n\r\n", body.len())?;
    writer.write_all(&body)?;
    writer.flush()
}

/// Convert a 0-based byte offset into `(line, character)` (0-based).
fn offset_to_pos(src: &str, offset: usize) -> (u32, u32) {
    let mut line: u32 = 0;
    let mut col: u32 = 0;
    for (i, ch) in src.char_indices() {
        if i >= offset {
            break;
        }
        if ch == '\n' {
            line += 1;
            col = 0;
        } else {
            col += 1;
        }
    }
    (line, col)
}

/// Return a short display filename from a document URI.
fn uri_basename(uri: &str) -> &str {
    uri.rsplit('/').next().unwrap_or(uri)
}

/// Return deterministically sorted URIs from the open document store.
fn sorted_uris(docs: &HashMap<String, String>) -> Vec<&String> {
    let mut uris: Vec<&String> = docs.keys().collect();
    uris.sort();
    uris
}

/// Extract LSP DocumentSymbol entries for `fn`, `struct`, and `enum` declarations.
pub fn extract_document_symbols(src: &str) -> Vec<Value> {
    let mut symbols = Vec::new();
    for (line_idx, line) in src.lines().enumerate() {
        let trimmed = line.trim_start();
        let (kind, rest) = if let Some(r) = trimmed.strip_prefix("pub fn ") {
            (12u32, r)
        } else if let Some(r) = trimmed.strip_prefix("fn ") {
            (12u32, r)
        } else if let Some(r) = trimmed.strip_prefix("pub struct ") {
            (23u32, r)
        } else if let Some(r) = trimmed.strip_prefix("struct ") {
            (23u32, r)
        } else if let Some(r) = trimmed.strip_prefix("pub enum ") {
            (10u32, r)
        } else if let Some(r) = trimmed.strip_prefix("enum ") {
            (10u32, r)
        } else {
            continue;
        };
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if name.is_empty() {
            continue;
        }
        let col = line.find(&name).unwrap_or(0) as u32;
        let end_col = col + name.len() as u32;
        let line_u = line_idx as u32;
        let range = json!({
            "start": { "line": line_u, "character": col },
            "end": { "line": line_u, "character": end_col }
        });
        symbols.push(json!({
            "name": name,
            "kind": kind,
            "range": range,
            "selectionRange": range
        }));
    }
    symbols
}

/// Find a symbol definition across the active document first, then all open workspace documents.
fn find_definition_location(
    docs: &HashMap<String, String>,
    current_uri: &str,
    word: &str,
) -> Option<Value> {
    if let Some(text) = docs.get(current_uri) {
        if let Some(sym) = extract_document_symbols(text)
            .into_iter()
            .find(|s| s.get("name").and_then(|v| v.as_str()) == Some(word))
        {
            return Some(json!({
                "uri": current_uri,
                "range": sym["selectionRange"]
            }));
        }
    }
    for uri in sorted_uris(docs) {
        if uri == current_uri {
            continue;
        }
        if let Some(text) = docs.get(uri) {
            if let Some(sym) = extract_document_symbols(text)
                .into_iter()
                .find(|s| s.get("name").and_then(|v| v.as_str()) == Some(word))
            {
                return Some(json!({
                    "uri": uri,
                    "range": sym["selectionRange"]
                }));
            }
        }
    }
    None
}

/// Find a hover signature across the active document first, then all open workspace documents.
fn find_hover_signature(
    docs: &HashMap<String, String>,
    current_uri: &str,
    word: &str,
) -> Option<String> {
    if let Some(src) = docs.get(current_uri) {
        if let Some(sig) = lookup_symbol_hover(src, word) {
            return Some(sig);
        }
    }
    for uri in sorted_uris(docs) {
        if uri == current_uri {
            continue;
        }
        if let Some(src) = docs.get(uri) {
            if let Some(sig) = lookup_symbol_hover(src, word) {
                return Some(format!("{sig}\n// defined in {}", uri_basename(uri)));
            }
        }
    }
    None
}

/// Collect exact identifier occurrences across all open documents (skipping `//` line comments).
fn find_references_in_docs(
    docs: &HashMap<String, String>,
    word: &str,
    include_declaration: bool,
) -> Vec<Value> {
    let mut locs = Vec::new();
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let word_bytes = word.as_bytes();
    if word_bytes.is_empty() {
        return locs;
    }
    for uri in sorted_uris(docs) {
        let src = match docs.get(uri) {
            Some(s) => s,
            None => continue,
        };
        let decl_positions: HashSet<(u32, u32)> = if include_declaration {
            HashSet::new()
        } else {
            extract_document_symbols(src)
                .into_iter()
                .filter(|s| s.get("name").and_then(|v| v.as_str()) == Some(word))
                .filter_map(|s| {
                    let l = s.pointer("/selectionRange/start/line")?.as_u64()? as u32;
                    let c = s.pointer("/selectionRange/start/character")?.as_u64()? as u32;
                    Some((l, c))
                })
                .collect()
        };
        for (line_idx, raw_line) in src.lines().enumerate() {
            let line = raw_line.split("//").next().unwrap_or(raw_line);
            let bytes = line.as_bytes();
            let mut pos = 0;
            while pos + word_bytes.len() <= bytes.len() {
                if &bytes[pos..pos + word_bytes.len()] == word_bytes {
                    let left_ok = pos == 0 || !is_ident(bytes[pos - 1]);
                    let right_idx = pos + word_bytes.len();
                    let right_ok = right_idx == bytes.len() || !is_ident(bytes[right_idx]);
                    if left_ok && right_ok {
                        let line_u = line_idx as u32;
                        let col_u = pos as u32;
                        if include_declaration || !decl_positions.contains(&(line_u, col_u)) {
                            locs.push(json!({
                                "uri": uri,
                                "range": {
                                    "start": { "line": line_u, "character": col_u },
                                    "end": { "line": line_u, "character": col_u + word_bytes.len() as u32 }
                                }
                            }));
                        }
                        pos = right_idx;
                        continue;
                    }
                }
                pos += 1;
            }
        }
    }
    locs
}

/// `find_references_in_docs(docs, name, false).len()` for many names at once, reading
/// every document a single time. Names must be non-empty identifiers, as
/// `extract_document_symbols` returns them. Keep the counting rules the same as above.
fn count_references<'a>(
    docs: &HashMap<String, String>,
    names: impl Iterator<Item = &'a str>,
) -> HashMap<&'a str, usize> {
    let mut counts: HashMap<&str, usize> = names.map(|n| (n, 0)).collect();
    if counts.is_empty() {
        return counts;
    }
    for src in docs.values() {
        // A line declares at most one symbol: line -> (column, name).
        let decls: HashMap<u64, (u64, String)> = extract_document_symbols(src)
            .into_iter()
            .filter_map(|s| {
                let name = s.get("name")?.as_str()?;
                let l = s.pointer("/selectionRange/start/line")?.as_u64()?;
                let c = s.pointer("/selectionRange/start/character")?.as_u64()?;
                Some((l, (c, name.to_string())))
            })
            .collect();
        for (line_idx, raw_line) in src.lines().enumerate() {
            let line = raw_line.split("//").next().unwrap_or(raw_line);
            let bytes = line.as_bytes();
            let decl = decls.get(&(line_idx as u64));
            let mut end = 0;
            while end < bytes.len() {
                let start = end;
                while end < bytes.len() && is_ident_byte(bytes[end]) {
                    end += 1;
                }
                if start == end {
                    end += 1;
                    continue;
                }
                // Identifier bytes are ASCII, so these are char boundaries.
                let word = &line[start..end];
                if let Some(count) = counts.get_mut(word) {
                    if !matches!(decl, Some((c, n)) if *c == start as u64 && n == word) {
                        *count += 1;
                    }
                }
            }
        }
    }
    counts
}

/// Run real Phase lexer + parser + HIR check and convert diagnostics to LSP format.
#[allow(dead_code)]
pub fn compute_diagnostics(src: &str) -> Vec<Value> {
    compute_diagnostics_for_path(None, src)
}

/// Run Phase `std_loader` resolution + lexer + parser + HIR check and convert diagnostics to LSP format.
pub fn compute_diagnostics_for_path(file_path: Option<&std::path::Path>, src: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let resolved = match crate::std_loader::resolve_std_source(file_path, src) {
        Ok(s) => s,
        Err(e) => {
            out.push(json!({
                "range": {
                    "start": { "line": 0, "character": 0 },
                    "end": { "line": 0, "character": 1 }
                },
                "severity": 1,
                "source": "phasec-lsp",
                "code": "E_STD_IMPORT",
                "message": e
            }));
            return out;
        }
    };
    let span_to_range = |start: usize, end: usize| {
        if start >= src.len() {
            ((0u32, 0u32), (0u32, 1u32))
        } else {
            let clamped_end = end.max(start + 1).min(src.len());
            (offset_to_pos(src, start), offset_to_pos(src, clamped_end))
        }
    };
    let toks = match phase_lexer::tokenize(0, &resolved) {
        Ok(toks) => toks,
        Err(e) => {
            out.push(json!({
                "range": {
                    "start": { "line": 0, "character": 0 },
                    "end": { "line": 0, "character": 1 }
                },
                "severity": 1,
                "source": "phasec-lsp",
                "code": "E_LEX",
                "message": e.to_string()
            }));
            return out;
        }
    };
    let prog = match phase_parser::parse_program(&toks) {
        Ok(p) => p,
        Err(diags) => {
            for d in &diags {
                let ((sl, sc), (el, ec)) = span_to_range(d.span.start as usize, d.span.end as usize);
                out.push(json!({
                    "range": {
                        "start": { "line": sl, "character": sc },
                        "end": { "line": el, "character": ec }
                    },
                    "severity": 1,
                    "source": "phasec-lsp",
                    "code": d.code,
                    "message": d.message
                }));
            }
            return out;
        }
    };
    if let Err(diags) = phase_hir::check_program(&prog) {
        for d in &diags {
            let ((sl, sc), (el, ec)) = span_to_range(d.span.start as usize, d.span.end as usize);
            out.push(json!({
                "range": {
                    "start": { "line": sl, "character": sc },
                    "end": { "line": el, "character": ec }
                },
                "severity": 1,
                "source": "phasec-lsp",
                "code": d.code,
                "message": d.message
            }));
        }
    }
    out
}

/// Handle a single incoming LSP message, returning optional response/notifications.
pub fn handle_message(
    msg: &Value,
    docs: &mut HashMap<String, String>,
) -> (Vec<Value>, bool) {
    let method = msg.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let id = msg.get("id").cloned();
    let params = msg.get("params").unwrap_or(&Value::Null);
    let mut out = Vec::new();
    let mut should_exit = false;

    match method {
        "initialize" => {
            index_workspace_from_init(params, docs);
            if let Some(id_val) = id {
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": {
                        "serverInfo": { "name": "phasec-lsp", "version": "1.0.0" },
                        "capabilities": {
                            "workspace": {
                                "workspaceFolders": {
                                    "supported": true,
                                    "changeNotifications": true
                                }
                            },
                            "textDocumentSync": 1,
                            "documentSymbolProvider": true,
                            "workspaceSymbolProvider": true,
                            "documentHighlightProvider": true,
                            "foldingRangeProvider": true,
                            "selectionRangeProvider": true,
                            "inlayHintProvider": true,
                            "codeLensProvider": {
                                "resolveProvider": true
                            },
                            "linkedEditingRangeProvider": true,
                            "semanticTokensProvider": {
                                "legend": {
                                    "tokenTypes": ["keyword", "type", "function", "number", "string", "comment"],
                                    "tokenModifiers": []
                                },
                                "full": true,
                                "range": true
                            },
                            "diagnosticProvider": {
                                "interFileDependencies": false,
                                "workspaceDiagnostics": true
                            },
                            "hoverProvider": true,
                            "definitionProvider": true,
                            "typeDefinitionProvider": true,
                            "implementationProvider": true,
                            "callHierarchyProvider": true,
                            "typeHierarchyProvider": true,
                            "documentLinkProvider": {
                                "resolveProvider": false
                            },
                            "documentOnTypeFormattingProvider": {
                                "firstTriggerCharacter": "}",
                                "moreTriggerCharacter": ["\n"]
                            },
                            "referencesProvider": true,
                            "renameProvider": {
                                "prepareProvider": true
                            },
                            "signatureHelpProvider": {
                                "triggerCharacters": ["(", ","]
                            },
                            "codeActionProvider": true,
                            "documentFormattingProvider": true,
                            "documentRangeFormattingProvider": true,
                            "completionProvider": {
                                "resolveProvider": true
                            },
                            "executeCommandProvider": {
                                "commands": [
                                    "phasec.verify",
                                    "phasec.formatDocument",
                                    "phasec.listTests",
                                    "phasec.runTest"
                                ]
                            }
                        }
                    }
                }));
            }
        }
        "initialized" => {}
        "shutdown" => {
            if let Some(id_val) = id {
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": Value::Null
                }));
            }
        }
        "exit" => {
            should_exit = true;
        }
        "textDocument/didOpen" => {
            if let (Some(uri), Some(text)) = (
                params.pointer("/textDocument/uri").and_then(|v| v.as_str()),
                params.pointer("/textDocument/text").and_then(|v| v.as_str()),
            ) {
                docs.insert(uri.to_string(), text.to_string());
                let path_opt = file_uri_to_path(uri);
                let diags = compute_diagnostics_for_path(path_opt.as_deref(), text);
                out.push(json!({
                    "jsonrpc": "2.0",
                    "method": "textDocument/publishDiagnostics",
                    "params": { "uri": uri, "diagnostics": diags }
                }));
            }
        }
        "textDocument/didChange" => {
            if let (Some(uri), Some(text)) = (
                params.pointer("/textDocument/uri").and_then(|v| v.as_str()),
                params
                    .pointer("/contentChanges/0/text")
                    .and_then(|v| v.as_str()),
            ) {
                docs.insert(uri.to_string(), text.to_string());
                let path_opt = file_uri_to_path(uri);
                let diags = compute_diagnostics_for_path(path_opt.as_deref(), text);
                out.push(json!({
                    "jsonrpc": "2.0",
                    "method": "textDocument/publishDiagnostics",
                    "params": { "uri": uri, "diagnostics": diags }
                }));
            }
        }
        "textDocument/hover" => {
            if let Some(id_val) = id {
                let uri = params
                    .pointer("/textDocument/uri")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let line = params
                    .pointer("/position/line")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let col = params
                    .pointer("/position/character")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let result = docs
                    .get(uri)
                    .and_then(|src| {
                        let word = word_at_position(src, line, col)?;
                        let sig = find_hover_signature(docs, uri, &word)?;
                        Some(json!({
                            "contents": {
                                "kind": "markdown",
                                "value": format!("```phase\n{sig}\n```")
                            }
                        }))
                    })
                    .unwrap_or(Value::Null);
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": result
                }));
            }
        }
        "textDocument/didSave" => {
            if let Some(uri) = params.pointer("/textDocument/uri").and_then(|v| v.as_str()) {
                if let Some(text) = docs.get(uri) {
                    let path_opt = file_uri_to_path(uri);
                    let diags = compute_diagnostics_for_path(path_opt.as_deref(), text);
                    out.push(json!({
                        "jsonrpc": "2.0",
                        "method": "textDocument/publishDiagnostics",
                        "params": { "uri": uri, "diagnostics": diags }
                    }));
                }
            }
        }
        "textDocument/didClose" => {
            if let Some(uri) = params.pointer("/textDocument/uri").and_then(|v| v.as_str()) {
                docs.remove(uri);
            }
        }
        "workspace/didChangeWorkspaceFolders" => {
            if let Some(added) = params.pointer("/event/added").and_then(|v| v.as_array()) {
                for folder in added {
                    if let Some(uri) = folder.get("uri").and_then(|v| v.as_str()) {
                        if let Some(root) = file_uri_to_path(uri) {
                            index_workspace_dir(&root, docs, 6, 500);
                        }
                    }
                }
            }
        }
        "workspace/didChangeWatchedFiles" => {
            if let Some(changes) = params.get("changes").and_then(|v| v.as_array()) {
                for ch in changes {
                    let Some(uri) = ch.get("uri").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    let change_type = ch.get("type").and_then(|v| v.as_u64()).unwrap_or(0);
                    if change_type == 3 {
                        docs.remove(uri);
                    } else if let Some(path) = file_uri_to_path(uri) {
                        if path.extension().and_then(|e| e.to_str()) == Some("ph") {
                            if let Ok(text) = std::fs::read_to_string(&path) {
                                docs.insert(uri.to_string(), text);
                            }
                        }
                    }
                }
            }
        }
        "textDocument/implementation" => {
            if let Some(id_val) = id {
                let locs = match (
                    params.pointer("/textDocument/uri").and_then(|v| v.as_str()),
                    params.pointer("/position/line").and_then(|v| v.as_u64()),
                    params.pointer("/position/character").and_then(|v| v.as_u64()),
                ) {
                    (Some(uri), Some(line), Some(col)) => {
                        if let Some(src) = doc_lookup(docs, uri) {
                            if let Some(word) = word_at_position(src, line as usize, col as usize) {
                                find_implementation_locations(docs, &word)
                            } else {
                                Vec::new()
                            }
                        } else {
                            Vec::new()
                        }
                    }
                    _ => Vec::new(),
                };
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": locs
                }));
            }
        }
        "textDocument/typeDefinition" => {
            if let Some(id_val) = id {
                let uri = params
                    .pointer("/textDocument/uri")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let line = params
                    .pointer("/position/line")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let col = params
                    .pointer("/position/character")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let result = find_type_definition_location(docs, uri, line, col)
                    .unwrap_or(Value::Null);
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": result
                }));
            }
        }
        "textDocument/prepareCallHierarchy" => {
            if let Some(id_val) = id {
                let uri = params
                    .pointer("/textDocument/uri")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let line = params
                    .pointer("/position/line")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let col = params
                    .pointer("/position/character")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let items = prepare_call_hierarchy(docs, uri, line, col);
                let result = if items.is_empty() {
                    Value::Null
                } else {
                    Value::Array(items)
                };
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": result
                }));
            }
        }
        "callHierarchy/incomingCalls" => {
            if let Some(id_val) = id {
                let target_name = params
                    .pointer("/item/name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let calls = compute_incoming_calls(docs, target_name);
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": calls
                }));
            }
        }
        "callHierarchy/outgoingCalls" => {
            if let Some(id_val) = id {
                let item_uri = params
                    .pointer("/item/uri")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let item_name = params
                    .pointer("/item/name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let calls = compute_outgoing_calls(docs, item_uri, item_name);
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": calls
                }));
            }
        }
        "textDocument/definition" => {
            if let Some(id_val) = id {
                let uri = params
                    .pointer("/textDocument/uri")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let line = params
                    .pointer("/position/line")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let col = params
                    .pointer("/position/character")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let result = doc_lookup(docs, uri)
                    .and_then(|text| {
                        let word = word_at_position(text, line, col)?;
                        let norm = file_uri_to_path(uri)
                            .map(|p| path_to_file_uri(&p))
                            .unwrap_or_else(|| uri.to_string());
                        find_definition_location(docs, &norm, &word)
                    })
                    .unwrap_or(Value::Null);
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": result
                }));
            }
        }
        "textDocument/references" => {
            if let Some(id_val) = id {
                let uri = params
                    .pointer("/textDocument/uri")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let line = params
                    .pointer("/position/line")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let col = params
                    .pointer("/position/character")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let include_decl = params
                    .pointer("/context/includeDeclaration")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let result = docs
                    .get(uri)
                    .and_then(|text| {
                        let word = word_at_position(text, line, col)?;
                        Some(find_references_in_docs(docs, &word, include_decl))
                    })
                    .unwrap_or_default();
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": result
                }));
            }
        }
        "workspace/symbol" => {
            if let Some(id_val) = id {
                let query = params
                    .get("query")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let mut results = Vec::new();
                for uri in sorted_uris(docs) {
                    if let Some(src) = docs.get(uri) {
                        for sym in extract_document_symbols(src) {
                            let name = sym.get("name").and_then(|v| v.as_str()).unwrap_or("");
                            if query.is_empty() || name.to_ascii_lowercase().contains(&query) {
                                results.push(json!({
                                    "name": name,
                                    "kind": sym["kind"],
                                    "location": {
                                        "uri": uri,
                                        "range": sym["selectionRange"]
                                    }
                                }));
                            }
                        }
                    }
                }
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": results
                }));
            }
        }
        "textDocument/formatting" => {
            if let Some(id_val) = id {
                let uri = params
                    .pointer("/textDocument/uri")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let edits = match doc_lookup(docs, uri) {
                    Some(src) => match phase_agent::fmt::format_source(src) {
                        Ok(formatted) if formatted != *src => {
                            let (end_line, end_col) = offset_to_pos(src, src.len());
                            vec![json!({
                                "range": {
                                    "start": { "line": 0, "character": 0 },
                                    "end": { "line": end_line, "character": end_col }
                                },
                                "newText": formatted
                            })]
                        }
                        _ => Vec::new(),
                    },
                    None => Vec::new(),
                };
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": edits
                }));
            }
        }
        "textDocument/prepareRename" => {
            if let Some(id_val) = id {
                let uri = params
                    .pointer("/textDocument/uri")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let line = params
                    .pointer("/position/line")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let col = params
                    .pointer("/position/character")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let result = docs
                    .get(uri)
                    .and_then(|s| word_range_at_position(s, line, col))
                    .and_then(|(word, start_c, end_c)| {
                        if is_keyword_or_builtin(&word) {
                            return None;
                        }
                        Some(json!({
                            "range": {
                                "start": { "line": line as u32, "character": start_c },
                                "end": { "line": line as u32, "character": end_c }
                            },
                            "placeholder": word
                        }))
                    })
                    .unwrap_or(Value::Null);
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": result
                }));
            }
        }
        "textDocument/rename" => {
            if let Some(id_val) = id {
                let uri = params
                    .pointer("/textDocument/uri")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let line = params
                    .pointer("/position/line")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let col = params
                    .pointer("/position/character")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let new_name = params
                    .get("newName")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if !is_valid_rename_ident(new_name) {
                    out.push(json!({
                        "jsonrpc": "2.0",
                        "id": id_val,
                        "error": {
                            "code": -32602,
                            "message": format!("Invalid Phase identifier for rename: '{}'", new_name)
                        }
                    }));
                } else {
                    let target = docs
                        .get(uri)
                        .and_then(|s| word_at_position(s, line, col))
                        .filter(|w| !is_keyword_or_builtin(w));
                    let result = match target {
                        Some(word) => {
                            let refs = find_references_in_docs(docs, &word, true);
                            let mut changes: serde_json::Map<String, Value> = serde_json::Map::new();
                            for loc in refs {
                                if let (Some(u), Some(range)) = (
                                    loc.get("uri").and_then(|v| v.as_str()),
                                    loc.get("range"),
                                ) {
                                    let entry = changes
                                        .entry(u.to_string())
                                        .or_insert_with(|| Value::Array(Vec::new()));
                                    if let Some(arr) = entry.as_array_mut() {
                                        arr.push(json!({
                                            "range": range.clone(),
                                            "newText": new_name
                                        }));
                                    }
                                }
                            }
                            json!({ "changes": changes })
                        }
                        None => Value::Null,
                    };
                    out.push(json!({
                        "jsonrpc": "2.0",
                        "id": id_val,
                        "result": result
                    }));
                }
            }
        }
        "textDocument/signatureHelp" => {
            if let Some(id_val) = id {
                let uri = params
                    .pointer("/textDocument/uri")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let line = params
                    .pointer("/position/line")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let col = params
                    .pointer("/position/character")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let result = docs
                    .get(uri)
                    .and_then(|s| call_context_at_position(s, line, col))
                    .and_then(|(fn_name, active_param)| {
                        let sig = find_hover_signature(docs, uri, &fn_name)?;
                        let param_labels = parse_fn_parameters(&sig);
                        let active_idx = if param_labels.is_empty() {
                            0
                        } else {
                            active_param.min(param_labels.len() - 1)
                        };
                        let params_json: Vec<Value> = param_labels
                            .into_iter()
                            .map(|p| json!({ "label": p }))
                            .collect();
                        Some(json!({
                            "signatures": [{
                                "label": sig,
                                "parameters": params_json
                            }],
                            "activeSignature": 0,
                            "activeParameter": active_idx
                        }))
                    })
                    .unwrap_or(Value::Null);
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": result
                }));
            }
        }
        "textDocument/codeAction" => {
            if let Some(id_val) = id {
                let uri = params
                    .pointer("/textDocument/uri")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let mut actions = Vec::new();
                if let Some(src) = docs.get(uri) {
                    let path_opt = file_uri_to_path(uri);
                    let resolved = crate::std_loader::resolve_std_source(path_opt.as_deref(), src)
                        .unwrap_or_else(|_| src.to_string());
                    let report = phase_agent::diagnostics::check_source_json(0, uri, &resolved);
                    for diag in &report.diagnostics {
                        for edit in &diag.edits {
                            if (edit.start as usize) > src.len() {
                                continue;
                            }
                            let s = (edit.start as usize).min(src.len());
                            let e = (edit.end as usize).min(src.len()).max(s);
                            if !src.is_char_boundary(s) || !src.is_char_boundary(e) {
                                continue;
                            }
                            let (sl, sc) = offset_to_pos(src, s);
                            let (el, ec) = offset_to_pos(src, e);
                            let is_preferred = matches!(
                                edit.applicability,
                                phase_agent::FixApplicability::MachineApplicable
                            );
                            actions.push(json!({
                                "title": format!("{}: {}", diag.code, edit.description),
                                "kind": "quickfix",
                                "isPreferred": is_preferred,
                                "edit": {
                                    "changes": {
                                        uri: [{
                                            "range": {
                                                "start": { "line": sl, "character": sc },
                                                "end": { "line": el, "character": ec }
                                            },
                                            "newText": edit.replacement
                                        }]
                                    }
                                }
                            }));
                        }
                    }
                    if let Ok(formatted) = phase_agent::fmt::format_source(src) {
                        if formatted != *src {
                            let (end_line, end_col) = offset_to_pos(src, src.len());
                            actions.push(json!({
                                "title": "Format Phase document (phasec fmt)",
                                "kind": "source.fixAll",
                                "edit": {
                                    "changes": {
                                        uri: [{
                                            "range": {
                                                "start": { "line": 0, "character": 0 },
                                                "end": { "line": end_line, "character": end_col }
                                            },
                                            "newText": formatted
                                        }]
                                    }
                                }
                            }));
                        }
                    }
                }
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": actions
                }));
            }
        }
        "textDocument/documentHighlight" => {
            if let Some(id_val) = id {
                let uri = params
                    .pointer("/textDocument/uri")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let line = params
                    .pointer("/position/line")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let col = params
                    .pointer("/position/character")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let result = docs
                    .get(uri)
                    .and_then(|text| word_at_position(text, line, col).map(|w| compute_document_highlights(text, &w)))
                    .unwrap_or_default();
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": result
                }));
            }
        }
        "textDocument/foldingRange" => {
            if let Some(id_val) = id {
                let uri = params
                    .pointer("/textDocument/uri")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let ranges = docs
                    .get(uri)
                    .map(|text| compute_folding_ranges(text))
                    .unwrap_or_default();
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": ranges
                }));
            }
        }
        "textDocument/semanticTokens/full" => {
            if let Some(id_val) = id {
                let uri = params
                    .pointer("/textDocument/uri")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let data = doc_lookup(docs, uri)
                    .map(|text| compute_semantic_tokens(text))
                    .unwrap_or_default();
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": { "data": data }
                }));
            }
        }
        "textDocument/selectionRange" => {
            if let Some(id_val) = id {
                let uri = params
                    .pointer("/textDocument/uri")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let positions = params
                    .get("positions")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                let ranges = docs
                    .get(uri)
                    .map(|text| {
                        positions
                            .iter()
                            .map(|p| {
                                let line = p.get("line").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                                let col = p.get("character").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                                compute_selection_range(text, line, col)
                            })
                            .collect::<Vec<Value>>()
                    })
                    .unwrap_or_default();
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": ranges
                }));
            }
        }
        "textDocument/inlayHint" => {
            if let Some(id_val) = id {
                let uri = params
                    .pointer("/textDocument/uri")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let start_line = params
                    .pointer("/range/start/line")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let end_line = params
                    .pointer("/range/end/line")
                    .and_then(|v| v.as_u64())
                    .map(|v| v as usize);
                let hints = compute_inlay_hints(docs, uri, start_line, end_line);
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": hints
                }));
            }
        }
        "textDocument/codeLens" => {
            if let Some(id_val) = id {
                let uri = params
                    .pointer("/textDocument/uri")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let lenses = compute_code_lenses(docs, uri);
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": lenses
                }));
            }
        }
        "textDocument/linkedEditingRange" => {
            if let Some(id_val) = id {
                let uri = params
                    .pointer("/textDocument/uri")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let line = params
                    .pointer("/position/line")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let col = params
                    .pointer("/position/character")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let result = docs
                    .get(uri)
                    .and_then(|text| compute_linked_editing_range(text, line, col))
                    .unwrap_or(Value::Null);
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": result
                }));
            }
        }
        "textDocument/completion" => {
            if let Some(id_val) = id {
                let uri = params
                    .pointer("/textDocument/uri")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let items = build_completion_items(docs, uri);
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": {
                        "isIncomplete": false,
                        "items": items
                    }
                }));
            }
        }
        "textDocument/documentSymbol" => {
            if let Some(id_val) = id {
                let uri = params
                    .pointer("/textDocument/uri")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let syms = doc_lookup(docs, uri)
                    .map(|src| extract_document_symbols(src))
                    .unwrap_or_default();
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": syms
                }));
            }
        }
        "textDocument/diagnostic" => {
            if let Some(id_val) = id {
                let uri = params
                    .pointer("/textDocument/uri")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let path_opt = file_uri_to_path(uri);
                let items = doc_lookup(docs, uri)
                    .map(|src| compute_diagnostics_for_path(path_opt.as_deref(), src))
                    .unwrap_or_default();
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": {
                        "kind": "full",
                        "items": items
                    }
                }));
            }
        }
        "workspace/diagnostic" => {
            if let Some(id_val) = id {
                let mut reports = Vec::new();
                for uri in sorted_uris(docs) {
                    let path_opt = file_uri_to_path(uri);
                    let items = compute_diagnostics_for_path(path_opt.as_deref(), &docs[uri]);
                    reports.push(json!({
                        "kind": "full",
                        "uri": uri,
                        "items": items
                    }));
                }
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": {
                        "items": reports
                    }
                }));
            }
        }
        "textDocument/semanticTokens/range" => {
            if let Some(id_val) = id {
                let uri = params
                    .pointer("/textDocument/uri")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let start_line = params
                    .pointer("/range/start/line")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as u32;
                let end_line = params
                    .pointer("/range/end/line")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(u32::MAX as u64) as u32;
                let data = doc_lookup(docs, uri)
                    .map(|text| compute_semantic_tokens_range(text, start_line, end_line))
                    .unwrap_or_default();
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": { "data": data }
                }));
            }
        }
        "textDocument/rangeFormatting" => {
            if let Some(id_val) = id {
                let uri = params
                    .pointer("/textDocument/uri")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let start_line = params
                    .pointer("/range/start/line")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let end_line = params
                    .pointer("/range/end/line")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let end_char = params
                    .pointer("/range/end/character")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let edits = match doc_lookup(docs, uri) {
                    Some(src) => compute_range_formatting_edits(src, start_line, end_line, end_char),
                    None => Vec::new(),
                };
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": edits
                }));
            }
        }
        "textDocument/prepareTypeHierarchy" => {
            if let Some(id_val) = id {
                let uri = params
                    .pointer("/textDocument/uri")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let line = params
                    .pointer("/position/line")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let col = params
                    .pointer("/position/character")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let items = prepare_type_hierarchy(docs, uri, line, col);
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": items
                }));
            }
        }
        "typeHierarchy/supertypes" => {
            if let Some(id_val) = id {
                let name = params
                    .pointer("/item/name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let items = compute_type_hierarchy_supertypes(docs, name);
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": items
                }));
            }
        }
        "typeHierarchy/subtypes" => {
            if let Some(id_val) = id {
                let name = params
                    .pointer("/item/name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let items = compute_type_hierarchy_subtypes(docs, name);
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": items
                }));
            }
        }
        "textDocument/onTypeFormatting" => {
            if let Some(id_val) = id {
                let uri = params
                    .pointer("/textDocument/uri")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let line = params
                    .pointer("/position/line")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let ch = params
                    .get("ch")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let tab_size = params
                    .pointer("/options/tabSize")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(4) as usize;
                let insert_spaces = params
                    .pointer("/options/insertSpaces")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let edits = match doc_lookup(docs, uri) {
                    Some(src) => compute_on_type_formatting_edits(src, line, ch, tab_size, insert_spaces),
                    None => Vec::new(),
                };
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": edits
                }));
            }
        }
        "textDocument/documentLink" => {
            if let Some(id_val) = id {
                let uri = params
                    .pointer("/textDocument/uri")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let links = compute_document_links(docs, uri);
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": links
                }));
            }
        }
        "workspace/executeCommand" => {
            if let Some(id_val) = id {
                let cmd = params.get("command").and_then(|v| v.as_str()).unwrap_or("");
                let args = params
                    .get("arguments")
                    .and_then(|v| v.as_array())
                    .map(|a| a.as_slice())
                    .unwrap_or(&[]);
                let result = execute_lsp_command(docs, cmd, args);
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": result
                }));
            }
        }
        "completionItem/resolve" => {
            if let Some(id_val) = id {
                let resolved = resolve_completion_item(docs, params);
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": resolved
                }));
            }
        }
        "codeLens/resolve" => {
            if let Some(id_val) = id {
                let resolved = resolve_code_lens(docs, params);
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": resolved
                }));
            }
        }
        _ => {
            if let Some(id_val) = id {
                out.push(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "error": {
                        "code": -32601,
                        "message": format!("method not found: {method}")
                    }
                }));
            }
        }
    }

    (out, should_exit)
}

/// Bytes of unhandled messages held before the reader stops taking more from stdin.
const QUEUE_LIMIT: usize = 16 << 20;

/// Size of the unhandled messages, and the signal that it went down.
type Queued = Arc<(Mutex<usize>, Condvar)>;

/// The document a `didChange` replaces and its new text, if it has both.
fn changed_text(msg: &Value) -> Option<(&str, &str)> {
    if msg.get("method")?.as_str()? != "textDocument/didChange" {
        return None;
    }
    Some((
        msg.pointer("/params/textDocument/uri")?.as_str()?,
        msg.pointer("/params/contentChanges/0/text")?.as_str()?,
    ))
}

/// True if a later change to `uri` is already waiting, so checking this one is wasted.
/// Closing that document, shutdown and exit end the search.
fn is_superseded(uri: &str, waiting: &VecDeque<Frame>) -> bool {
    for frame in waiting {
        let Ok(Some((next, _))) = frame else {
            return false;
        };
        if changed_text(next).is_some_and(|(u, _)| u == uri) {
            return true;
        }
        match next.get("method").and_then(|v| v.as_str()) {
            Some("shutdown" | "exit") => return false,
            Some("textDocument/didClose")
                if next.pointer("/params/textDocument/uri").and_then(|v| v.as_str())
                    == Some(uri) =>
            {
                return false;
            }
            _ => {}
        }
    }
    false
}

/// Read stdin into the queue until it ends or fails.
fn read_stdin(tx: mpsc::Sender<Frame>, queued: Queued) {
    let mut reader = io::BufReader::new(io::stdin().lock());
    loop {
        let frame = read_frame_sized(&mut reader);
        let last = !matches!(frame, Ok(Some(_)));
        let size = match &frame {
            Ok(Some((_, size))) => *size,
            _ => 0,
        };
        let (lock, taken) = &*queued;
        *lock.lock().unwrap() += size;
        if tx.send(frame).is_err() || last {
            return;
        }
        let guard = lock.lock().unwrap();
        drop(taken.wait_while(guard, |total| *total > QUEUE_LIMIT).unwrap());
    }
}

/// Handle messages in arrival order. Every text change is applied, but a document
/// that already has a newer change waiting is not checked.
fn serve<W: Write>(rx: &mpsc::Receiver<Frame>, queued: &Queued, writer: &mut W) -> ExitCode {
    let mut docs: HashMap<String, String> = HashMap::new();
    let mut waiting: VecDeque<Frame> = VecDeque::new();
    loop {
        waiting.extend(rx.try_iter());
        let frame = match waiting.pop_front() {
            Some(frame) => frame,
            None => match rx.recv() {
                Ok(frame) => frame,
                // The reader died without reporting an end or an error.
                Err(_) => return ExitCode::FAILURE,
            },
        };
        match frame {
            Ok(Some((msg, size))) => {
                let (lock, taken) = &**queued;
                *lock.lock().unwrap() -= size;
                taken.notify_one();
                // Pick up what arrived while we were blocked in `recv`.
                waiting.extend(rx.try_iter());
                if let Some((uri, text)) = changed_text(&msg) {
                    if is_superseded(uri, &waiting) {
                        docs.insert(uri.to_string(), text.to_string());
                        continue;
                    }
                }
                let (responses, should_exit) = handle_message(&msg, &mut docs);
                for resp in responses {
                    if write_frame(writer, &resp).is_err() {
                        return ExitCode::FAILURE;
                    }
                }
                if should_exit {
                    return ExitCode::SUCCESS;
                }
            }
            Ok(None) => return ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("phasec lsp error: {e}");
                return ExitCode::FAILURE;
            }
        }
    }
}

pub fn cmd_lsp(_stdio: bool) -> ExitCode {
    let (tx, rx) = mpsc::channel();
    let queued = Queued::default();
    let for_reader = queued.clone();
    // A separate reader lets `serve` see which changes are already out of date.
    if let Err(e) = std::thread::Builder::new()
        .name("lsp-stdin".to_string())
        .spawn(move || read_stdin(tx, for_reader))
    {
        eprintln!("phasec lsp error: cannot start the input thread: {e}");
        return ExitCode::FAILURE;
    }
    serve(&rx, &queued, &mut io::stdout().lock())
}

fn word_at_position(src: &str, line: usize, col: usize) -> Option<String> {
    let ln = src.lines().nth(line)?;
    let bytes = ln.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let idx = col.min(bytes.len().saturating_sub(1));
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    if !is_ident(bytes[idx]) {
        return None;
    }
    let mut start = idx;
    while start > 0 && is_ident(bytes[start - 1]) {
        start -= 1;
    }
    let mut end = idx + 1;
    while end < bytes.len() && is_ident(bytes[end]) {
        end += 1;
    }
    Some(ln[start..end].to_string())
}

fn word_range_at_position(src: &str, line: usize, col: usize) -> Option<(String, u32, u32)> {
    let ln = src.lines().nth(line)?;
    let bytes = ln.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let idx = col.min(bytes.len().saturating_sub(1));
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    if !is_ident(bytes[idx]) {
        return None;
    }
    let mut start = idx;
    while start > 0 && is_ident(bytes[start - 1]) {
        start -= 1;
    }
    let mut end = idx + 1;
    while end < bytes.len() && is_ident(bytes[end]) {
        end += 1;
    }
    Some((ln[start..end].to_string(), start as u32, end as u32))
}

fn is_keyword_or_builtin(word: &str) -> bool {
    matches!(
        word,
        "fn" | "pub" | "let" | "mut" | "return" | "if" | "else" | "for" | "in" | "par"
            | "while" | "struct" | "enum" | "match" | "region" | "requires" | "ensures"
            | "true" | "false" | "i8" | "i16" | "i32" | "i64" | "u8" | "u16" | "u32"
            | "u64" | "usize" | "f32" | "f64" | "bool" | "void"
    )
}

fn is_valid_rename_ident(name: &str) -> bool {
    let mut chars = name.bytes();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == b'_' => {}
        _ => return false,
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == b'_') {
        return false;
    }
    !is_keyword_or_builtin(name)
}

/// Find the enclosing function call name and active 0-based parameter index at (line, col).
fn call_context_at_position(src: &str, line: usize, col: usize) -> Option<(String, usize)> {
    let raw_line = src.lines().nth(line)?;
    let code_line = raw_line.split("//").next().unwrap_or(raw_line);
    let bytes = code_line.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let cursor = col.min(bytes.len());
    let mut depth: i32 = 0;
    let mut commas: usize = 0;
    let mut i = cursor;
    while i > 0 {
        i -= 1;
        match bytes[i] {
            b')' => depth += 1,
            b',' if depth == 0 => commas += 1,
            b'(' => {
                if depth == 0 {
                    // Read identifier immediately before '('
                    let mut end = i;
                    while end > 0 && bytes[end - 1].is_ascii_whitespace() {
                        end -= 1;
                    }
                    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
                    let mut start = end;
                    while start > 0 && is_ident(bytes[start - 1]) {
                        start -= 1;
                    }
                    if start < end {
                        let name = &code_line[start..end];
                        if !is_keyword_or_builtin(name) {
                            return Some((name.to_string(), commas));
                        }
                    }
                    return None;
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    None
}

fn parse_fn_parameters(sig: &str) -> Vec<String> {
    let open = match sig.find('(') {
        Some(idx) => idx,
        None => return Vec::new(),
    };
    let close = match sig[open + 1..].find(')') {
        Some(rel) => open + 1 + rel,
        None => return Vec::new(),
    };
    let inner = sig[open + 1..close].trim();
    if inner.is_empty() {
        return Vec::new();
    }
    inner
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn lookup_symbol_hover(src: &str, word: &str) -> Option<String> {
    for raw in src.lines() {
        let s = raw.trim();
        for kw in ["fn ", "pub fn ", "struct ", "pub struct ", "enum ", "pub enum "] {
            if let Some(rest) = s.strip_prefix(kw) {
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if name == word {
                    return Some(s.trim_end_matches('{').trim().to_string());
                }
            }
        }
    }
    None
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_phase_keyword(word: &str) -> bool {
    matches!(
        word,
        "fn" | "pub"
            | "let"
            | "mut"
            | "const"
            | "struct"
            | "enum"
            | "if"
            | "else"
            | "for"
            | "in"
            | "while"
            | "return"
            | "match"
            | "region"
            | "par"
            | "requires"
            | "ensures"
            | "true"
            | "false"
            | "break"
            | "continue"
    )
}

fn is_phase_builtin_type(word: &str) -> bool {
    matches!(
        word,
        "i8" | "i16"
            | "i32"
            | "i64"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "f16"
            | "bf16"
            | "f32"
            | "f64"
            | "usize"
            | "bool"
            | "str"
            | "char"
    )
}

/// Compute DocumentHighlight entries for exact word-boundary matches (skips // line comments).
/// Tags declarations (`fn name`, `struct name`, `enum name`, `let [mut] name`) as Write (3), others as Read (2).
fn compute_document_highlights(src: &str, target: &str) -> Vec<Value> {
    if target.is_empty() {
        return Vec::new();
    }
    let tbytes = target.as_bytes();
    let mut highlights = Vec::new();
    for (line_idx, line) in src.lines().enumerate() {
        let code = match line.find("//") {
            Some(pos) => &line[..pos],
            None => line,
        };
        let bytes = code.as_bytes();
        let mut i = 0usize;
        while i + tbytes.len() <= bytes.len() {
            if &bytes[i..i + tbytes.len()] == tbytes {
                let before_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
                let after_ok =
                    i + tbytes.len() == bytes.len() || !is_ident_byte(bytes[i + tbytes.len()]);
                if before_ok && after_ok {
                    let prefix = code[..i].trim_end();
                    let is_write = prefix.ends_with("fn")
                        || prefix.ends_with("struct")
                        || prefix.ends_with("enum")
                        || prefix.ends_with("let")
                        || prefix.ends_with("mut")
                        || prefix.ends_with("const");
                    let kind = if is_write { 3u32 } else { 2u32 };
                    highlights.push(json!({
                        "range": {
                            "start": { "line": line_idx, "character": i },
                            "end": { "line": line_idx, "character": i + tbytes.len() }
                        },
                        "kind": kind
                    }));
                    i += tbytes.len();
                    continue;
                }
            }
            i += 1;
        }
    }
    highlights
}

/// Compute FoldingRange entries for multi-line `{ ... }` blocks and 2+ consecutive `//` comment lines.
fn compute_folding_ranges(src: &str) -> Vec<Value> {
    let mut ranges = Vec::new();
    let mut brace_stack: Vec<usize> = Vec::new();
    let mut comment_start: Option<usize> = None;
    let mut comment_end: usize = 0;

    for (line_idx, line) in src.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("//") {
            if comment_start.is_none() {
                comment_start = Some(line_idx);
            }
            comment_end = line_idx;
            continue;
        } else if let Some(cs) = comment_start.take() {
            if comment_end > cs {
                ranges.push(json!({
                    "startLine": cs,
                    "endLine": comment_end,
                    "kind": "comment"
                }));
            }
        }

        let code = match line.find("//") {
            Some(pos) => &line[..pos],
            None => line,
        };
        let mut in_str = false;
        let mut escaped = false;
        for ch in code.chars() {
            if in_str {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_str = false;
                }
                continue;
            }
            match ch {
                '"' => in_str = true,
                '{' => brace_stack.push(line_idx),
                '}' => {
                    if let Some(open_line) = brace_stack.pop() {
                        if line_idx > open_line {
                            ranges.push(json!({
                                "startLine": open_line,
                                "endLine": line_idx,
                                "kind": "region"
                            }));
                        }
                    }
                }
                _ => {}
            }
        }
    }
    if let Some(cs) = comment_start {
        if comment_end > cs {
            ranges.push(json!({
                "startLine": cs,
                "endLine": comment_end,
                "kind": "comment"
            }));
        }
    }
    ranges.sort_by_key(|r| {
        (
            r["startLine"].as_u64().unwrap_or(0),
            r["endLine"].as_u64().unwrap_or(0),
        )
    });
    ranges
}

/// Compute delta-encoded LSP SemanticTokens data (`[deltaLine, deltaStart, length, tokenType, 0]`).
/// Legend indices: 0=keyword, 1=type, 2=function, 3=number, 4=string, 5=comment.
fn compute_semantic_tokens(src: &str) -> Vec<u32> {
    let mut data: Vec<u32> = Vec::new();
    let mut prev_line: u32 = 0;
    let mut prev_col: u32 = 0;

    let mut push_tok = |line: u32, col: u32, len: u32, tok_type: u32| {
        if len == 0 {
            return;
        }
        let dline = line - prev_line;
        let dcol = if dline == 0 { col - prev_col } else { col };
        data.push(dline);
        data.push(dcol);
        data.push(len);
        data.push(tok_type);
        data.push(0);
        prev_line = line;
        prev_col = col;
    };

    for (line_idx, line) in src.lines().enumerate() {
        let li = line_idx as u32;
        let bytes = line.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if b.is_ascii_whitespace() {
                i += 1;
                continue;
            }
            if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                push_tok(li, i as u32, (bytes.len() - i) as u32, 5);
                break;
            }
            if b == b'"' {
                let start = i;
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
                push_tok(li, start as u32, (i - start) as u32, 4);
                continue;
            }
            if b.is_ascii_digit() {
                let start = i;
                i += 1;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
                {
                    i += 1;
                }
                push_tok(li, start as u32, (i - start) as u32, 3);
                continue;
            }
            if b.is_ascii_alphabetic() || b == b'_' {
                let start = i;
                i += 1;
                while i < bytes.len() && is_ident_byte(bytes[i]) {
                    i += 1;
                }
                let word = &line[start..i];
                let after = line[i..].trim_start();
                let tok_type = if is_phase_keyword(word) {
                    Some(0u32)
                } else if is_phase_builtin_type(word) {
                    Some(1u32)
                } else if after.starts_with('(') {
                    Some(2u32)
                } else if word.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
                    Some(1u32)
                } else {
                    None
                };
                if let Some(tt) = tok_type {
                    push_tok(li, start as u32, (i - start) as u32, tt);
                }
                continue;
            }
            i += 1;
        }
    }
    data
}

/// Compute delta-encoded LSP SemanticTokens filtered to inclusive `[start_line, end_line]`.
fn compute_semantic_tokens_range(src: &str, start_line: u32, end_line: u32) -> Vec<u32> {
    if start_line > end_line {
        return Vec::new();
    }
    let full = compute_semantic_tokens(src);
    let mut out: Vec<u32> = Vec::new();
    let mut abs_line: u32 = 0;
    let mut abs_col: u32 = 0;
    let mut prev_out_line: u32 = 0;
    let mut prev_out_col: u32 = 0;

    for chunk in full.chunks_exact(5) {
        let dline = chunk[0];
        let dcol = chunk[1];
        let len = chunk[2];
        let tok_type = chunk[3];
        let tok_mod = chunk[4];
        abs_line += dline;
        abs_col = if dline == 0 { abs_col + dcol } else { dcol };
        if abs_line > end_line {
            break;
        }
        if abs_line >= start_line {
            let out_dline = abs_line - prev_out_line;
            let out_dcol = if out_dline == 0 {
                abs_col - prev_out_col
            } else {
                abs_col
            };
            out.push(out_dline);
            out.push(out_dcol);
            out.push(len);
            out.push(tok_type);
            out.push(tok_mod);
            prev_out_line = abs_line;
            prev_out_col = abs_col;
        }
    }
    out
}

/// Format only the requested `[start_line, end_line]` range in `src`, preserving outside lines.
/// Uses `phase_agent::fmt::format_source` when the whole file is covered, otherwise re-indents
/// the selected lines with 4-space brace depth tracking while keeping trailing newlines intact.
fn compute_range_formatting_edits(
    src: &str,
    start_line: usize,
    end_line: usize,
    end_char: usize,
) -> Vec<Value> {
    let lines: Vec<&str> = src.lines().collect();
    if lines.is_empty() || start_line >= lines.len() || start_line > end_line {
        return Vec::new();
    }
    let inclusive_end = if end_char == 0 && end_line > start_line {
        (end_line - 1).min(lines.len() - 1)
    } else {
        end_line.min(lines.len() - 1)
    };
    if start_line == 0 && inclusive_end + 1 >= lines.len() {
        if let Ok(formatted) = phase_agent::fmt::format_source(src) {
            if formatted != src {
                let (el, ec) = offset_to_pos(src, src.len());
                return vec![json!({
                    "range": {
                        "start": { "line": 0, "character": 0 },
                        "end": { "line": el, "character": ec }
                    },
                    "newText": formatted
                })];
            }
        }
        return Vec::new();
    }

    let mut depth: usize = 0;
    for line in &lines[..start_line] {
        let masked = mask_comments_and_strings(line);
        for b in masked {
            if b == b'{' {
                depth += 1;
            } else if b == b'}' {
                depth = depth.saturating_sub(1);
            }
        }
    }

    let mut orig_slice = String::new();
    let mut fmt_slice = String::new();
    for idx in start_line..=inclusive_end {
        let line = lines[idx];
        if idx > start_line {
            orig_slice.push('\n');
            fmt_slice.push('\n');
        }
        orig_slice.push_str(line);

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let leading_closes = trimmed
            .bytes()
            .take_while(|&b| b == b'}')
            .count();
        let line_depth = depth.saturating_sub(leading_closes);
        for _ in 0..line_depth {
            fmt_slice.push_str("    ");
        }
        fmt_slice.push_str(trimmed);

        let masked = mask_comments_and_strings(trimmed);
        for b in masked {
            if b == b'{' {
                depth += 1;
            } else if b == b'}' {
                depth = depth.saturating_sub(1);
            }
        }
    }

    // A line inside a long text or comment isn't layout.
    let mut whole: Vec<&str> = lines[..start_line].to_vec();
    whole.push(&fmt_slice);
    whole.extend(&lines[inclusive_end + 1..]);
    let is_program = phase_lexer::tokenize(0, src).is_ok();
    if fmt_slice == orig_slice || (is_program && !phase_agent::fmt::differ_in_layout_only(src, &whole.join("\n"))) {
        return Vec::new();
    }
    vec![json!({
        "range": {
            "start": { "line": start_line as u32, "character": 0 },
            "end": { "line": inclusive_end as u32, "character": lines[inclusive_end].len() as u32 }
        },
        "newText": fmt_slice
    })]
}

/// Compute nested SelectionRange chain: identifier -> line -> enclosing `{}` blocks -> full document.
fn compute_selection_range(src: &str, line: usize, col: usize) -> Value {
    let lines: Vec<&str> = src.lines().collect();
    let last_line = lines.len().saturating_sub(1);
    let last_col = lines.last().map(|l| l.len()).unwrap_or(0);
    let doc_range = json!({
        "start": { "line": 0, "character": 0 },
        "end": { "line": last_line, "character": last_col }
    });

    let mut chain: Vec<Value> = Vec::new();
    if let Some((_w, s, e)) = word_range_at_position(src, line, col) {
        chain.push(json!({
            "start": { "line": line, "character": s },
            "end": { "line": line, "character": e }
        }));
    }
    if line < lines.len() {
        let line_len = lines[line].len();
        let line_range = json!({
            "start": { "line": line, "character": 0 },
            "end": { "line": line, "character": line_len }
        });
        if chain.last() != Some(&line_range) {
            chain.push(line_range);
        }
    }

    // Find enclosing brace blocks from innermost to outermost.
    let mut stack: Vec<(usize, usize)> = Vec::new();
    let mut enclosing: Vec<(usize, usize, usize, usize)> = Vec::new();
    for (li, l) in lines.iter().enumerate() {
        let code = match l.find("//") {
            Some(pos) => &l[..pos],
            None => *l,
        };
        for (ci, ch) in code.char_indices() {
            if ch == '{' {
                stack.push((li, ci));
            } else if ch == '}' {
                if let Some((ol, oc)) = stack.pop() {
                    let after_open = (li, ci) >= (line, col);
                    let before_close = (ol, oc) <= (line, col);
                    if after_open && before_close {
                        enclosing.push((ol, oc, li, ci + 1));
                    }
                }
            }
        }
    }
    for (ol, oc, cl, cc) in enclosing {
        let br = json!({
            "start": { "line": ol, "character": oc },
            "end": { "line": cl, "character": cc }
        });
        if chain.last() != Some(&br) {
            chain.push(br);
        }
    }
    if chain.last() != Some(&doc_range) {
        chain.push(doc_range);
    }

    let mut node: Option<Value> = None;
    for r in chain.into_iter().rev() {
        node = Some(match node {
            Some(parent) => json!({ "range": r, "parent": parent }),
            None => json!({ "range": r }),
        });
    }
    node.unwrap_or_else(|| json!({ "range": { "start": { "line": 0, "character": 0 }, "end": { "line": 0, "character": 0 } } }))
}

/// Extract parameter names (without type annotations) from a function signature.
fn extract_param_names(sig: &str) -> Vec<String> {
    parse_fn_parameters(sig)
        .into_iter()
        .filter_map(|p| {
            let name = p.split(':').next()?.trim();
            let name = name.strip_prefix("mut ").unwrap_or(name).trim();
            if name.is_empty() || name == "self" || name == "&self" || name == "&mut self" {
                None
            } else {
                Some(name.to_string())
            }
        })
        .collect()
}

/// Strip line comments (`// ...`) and replace quoted string interiors with spaces
/// while keeping byte offsets identical to the original line.
fn mask_comments_and_strings(line: &str) -> Vec<u8> {
    let mut out = line.as_bytes().to_vec();
    let mut i = 0usize;
    let mut in_str = false;
    while i < out.len() {
        if in_str {
            if out[i] == b'\\' && i + 1 < out.len() {
                out[i] = b' ';
                out[i + 1] = b' ';
                i += 2;
                continue;
            }
            if out[i] == b'"' {
                out[i] = b' ';
                in_str = false;
                i += 1;
                continue;
            }
            out[i] = b' ';
            i += 1;
            continue;
        }
        if out[i] == b'/' && i + 1 < out.len() && out[i + 1] == b'/' {
            for b in &mut out[i..] {
                *b = b' ';
            }
            break;
        }
        if out[i] == b'"' {
            out[i] = b' ';
            in_str = true;
            i += 1;
            continue;
        }
        i += 1;
    }
    out
}

/// Compute parameter name InlayHints for calls inside `uri` using open workspace signatures.
fn compute_inlay_hints(
    docs: &HashMap<String, String>,
    uri: &str,
    start_line: usize,
    end_line: Option<usize>,
) -> Vec<Value> {
    let src = match docs.get(uri) {
        Some(s) => s,
        None => return Vec::new(),
    };
    let mut hints = Vec::new();
    for (line_idx, line) in src.lines().enumerate() {
        if line_idx < start_line {
            continue;
        }
        if let Some(end) = end_line {
            if line_idx > end {
                break;
            }
        }
        let trimmed = line.trim_start();
        if trimmed.starts_with("fn ")
            || trimmed.starts_with("pub fn ")
            || trimmed.starts_with("//")
        {
            continue;
        }
        let masked = mask_comments_and_strings(line);
        let raw_bytes = line.as_bytes();
        let mut i = 0usize;
        while i < masked.len() {
            if masked[i] == b'(' && i > 0 {
                let mut end_ident = i;
                while end_ident > 0 && masked[end_ident - 1] == b' ' {
                    end_ident -= 1;
                }
                let mut start_ident = end_ident;
                while start_ident > 0 && is_ident_byte(masked[start_ident - 1]) {
                    start_ident -= 1;
                }
                if start_ident < end_ident && start_ident == end_ident.saturating_sub(end_ident - start_ident) {
                    let callee = &line[start_ident..end_ident];
                    if !is_keyword_or_builtin(callee) {
                        if let Some(sig) = find_hover_signature(docs, uri, callee) {
                            if sig.contains("fn ") {
                                let param_names = extract_param_names(&sig);
                                if !param_names.is_empty() {
                                    // Find matching closing paren at depth 0 on this line.
                                    let mut depth = 1usize;
                                    let mut j = i + 1;
                                    let mut arg_start = i + 1;
                                    let mut arg_idx = 0usize;
                                    while j < masked.len() && depth > 0 {
                                        match masked[j] {
                                            b'(' | b'[' | b'{' => depth += 1,
                                            b')' | b']' | b'}' => {
                                                depth -= 1;
                                                if depth == 0 && arg_idx < param_names.len() {
                                                    let seg = &line[arg_start..j];
                                                    let lead_ws = seg.len() - seg.trim_start().len();
                                                    let arg_trim = seg.trim();
                                                    if !arg_trim.is_empty()
                                                        && arg_trim != param_names[arg_idx]
                                                    {
                                                        let col = arg_start + lead_ws;
                                                        hints.push(json!({
                                                            "position": { "line": line_idx, "character": col },
                                                            "label": format!("{}:", param_names[arg_idx]),
                                                            "kind": 2,
                                                            "paddingRight": true
                                                        }));
                                                    }
                                                }
                                            }
                                            b',' if depth == 1 => {
                                                if arg_idx < param_names.len() {
                                                    let seg = &line[arg_start..j];
                                                    let lead_ws = seg.len() - seg.trim_start().len();
                                                    let arg_trim = seg.trim();
                                                    if !arg_trim.is_empty()
                                                        && arg_trim != param_names[arg_idx]
                                                    {
                                                        let col = arg_start + lead_ws;
                                                        hints.push(json!({
                                                            "position": { "line": line_idx, "character": col },
                                                            "label": format!("{}:", param_names[arg_idx]),
                                                            "kind": 2,
                                                            "paddingRight": true
                                                        }));
                                                    }
                                                }
                                                arg_idx += 1;
                                                arg_start = j + 1;
                                            }
                                            _ => {}
                                        }
                                        let _ = raw_bytes;
                                        j += 1;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            i += 1;
        }
    }
    hints
}

/// Compute CodeLens entries for functions (reference counts) and `#test` functions (Run test).
fn compute_code_lenses(docs: &HashMap<String, String>, uri: &str) -> Vec<Value> {
    let src = match doc_lookup(docs, uri) {
        Some(s) => s,
        None => return Vec::new(),
    };
    let lines: Vec<&str> = src.lines().collect();
    let mut lenses = Vec::new();
    let symbols = extract_document_symbols(src);
    let ref_counts = count_references(
        docs,
        symbols
            .iter()
            .filter(|s| s.get("kind").and_then(|v| v.as_u64()) == Some(12))
            .filter_map(|s| s.get("name").and_then(|v| v.as_str())),
    );
    for sym in &symbols {
        let kind = sym.get("kind").and_then(|v| v.as_u64()).unwrap_or(0);
        if kind != 12 {
            // SymbolKind::Function = 12
            continue;
        }
        let name = match sym.get("name").and_then(|v| v.as_str()) {
            Some(n) => n,
            None => continue,
        };
        let line_idx = sym
            .pointer("/range/start/line")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as usize;
        let range = json!({
            "start": { "line": line_idx, "character": 0 },
            "end": { "line": line_idx, "character": 0 }
        });
        let is_test = line_idx > 0 && lines.get(line_idx - 1).map(|l| l.trim() == "#test").unwrap_or(false);
        if is_test {
            lenses.push(json!({
                "range": range,
                "command": {
                    "title": "Run test",
                    "command": "phasec.runTest",
                    "arguments": [uri, name]
                }
            }));
        }
        let ref_count = ref_counts.get(name).copied().unwrap_or(0);
        let ref_title = if ref_count == 1 {
            "1 reference".to_string()
        } else {
            format!("{ref_count} references")
        };
        lenses.push(json!({
            "range": range,
            "command": {
                "title": ref_title,
                "command": "phasec.showReferences",
                "arguments": [uri, line_idx, name]
            }
        }));
    }
    lenses
}

/// Compute LinkedEditingRanges for the identifier at `(line, col)` in the active document.
fn compute_linked_editing_range(src: &str, line: usize, col: usize) -> Option<Value> {
    let word = word_at_position(src, line, col)?;
    if is_keyword_or_builtin(&word) {
        return None;
    }
    let highlights = compute_document_highlights(src, &word);
    if highlights.len() < 2 {
        return None;
    }
    let ranges: Vec<Value> = highlights
        .into_iter()
        .filter_map(|h| h.get("range").cloned())
        .collect();
    if ranges.len() < 2 {
        return None;
    }
    Some(json!({
        "ranges": ranges
    }))
}

#[derive(Clone, Debug)]
struct FnSpanInfo {
    uri: String,
    name: String,
    start_line: usize,
    end_line: usize,
    sel_start_col: u32,
    sel_end_col: u32,
    body_start_line: usize,
    body_start_col: usize,
}

impl FnSpanInfo {
    fn to_call_hierarchy_item(&self) -> Value {
        json!({
            "name": self.name,
            "kind": 12,
            "uri": self.uri,
            "range": {
                "start": { "line": self.start_line as u32, "character": 0 },
                "end": { "line": self.end_line as u32, "character": 0 }
            },
            "selectionRange": {
                "start": { "line": self.start_line as u32, "character": self.sel_start_col },
                "end": { "line": self.start_line as u32, "character": self.sel_end_col }
            }
        })
    }
}

fn collect_fn_spans(uri: &str, src: &str) -> Vec<FnSpanInfo> {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        let lead = line.len() - trimmed.len();
        let (prefix_len, rest) = if let Some(r) = trimmed.strip_prefix("pub fn ") {
            (7usize, r)
        } else if let Some(r) = trimmed.strip_prefix("fn ") {
            (3usize, r)
        } else {
            continue;
        };
        let name_end = rest
            .bytes()
            .position(|b| !is_ident_byte(b))
            .unwrap_or(rest.len());
        if name_end == 0 {
            continue;
        }
        let name = rest[..name_end].to_string();
        let sel_start_col = (lead + prefix_len) as u32;
        let sel_end_col = sel_start_col + name_end as u32;

        let mut depth: i32 = 0;
        let mut started = false;
        let mut end_line = idx;
        let mut body_start_line = idx;
        let mut body_start_col = 0usize;
        'scan: for (li, ltext) in lines.iter().enumerate().skip(idx) {
            let masked = mask_comments_and_strings(ltext);
            for (ci, &b) in masked.iter().enumerate() {
                if b == b'{' {
                    if !started {
                        started = true;
                        body_start_line = li;
                        body_start_col = ci + 1;
                    }
                    depth += 1;
                } else if b == b'}' && started {
                    depth -= 1;
                    if depth == 0 {
                        end_line = li;
                        break 'scan;
                    }
                }
            }
            if started {
                end_line = li;
            }
        }
        if started {
            out.push(FnSpanInfo {
                uri: uri.to_string(),
                name,
                start_line: idx,
                end_line,
                sel_start_col,
                sel_end_col,
                body_start_line,
                body_start_col,
            });
        }
    }
    out
}

fn find_fn_span_in_docs(
    docs: &HashMap<String, String>,
    preferred_uri: &str,
    name: &str,
) -> Option<FnSpanInfo> {
    if let Some(src) = docs.get(preferred_uri) {
        if let Some(info) = collect_fn_spans(preferred_uri, src)
            .into_iter()
            .find(|f| f.name == name)
        {
            return Some(info);
        }
    }
    for uri in sorted_uris(docs) {
        if uri == preferred_uri {
            continue;
        }
        if let Some(src) = docs.get(uri) {
            if let Some(info) = collect_fn_spans(uri, src)
                .into_iter()
                .find(|f| f.name == name)
            {
                return Some(info);
            }
        }
    }
    None
}

fn find_calls_in_fn_body(src: &str, f: &FnSpanInfo) -> Vec<(String, Value)> {
    let lines: Vec<&str> = src.lines().collect();
    let mut hits = Vec::new();
    for li in f.body_start_line..=f.end_line.min(lines.len().saturating_sub(1)) {
        let line = lines[li];
        let masked = mask_comments_and_strings(line);
        let start_col = if li == f.body_start_line {
            f.body_start_col
        } else {
            0
        };
        let mut i = start_col;
        while i < masked.len() {
            if is_ident_byte(masked[i]) && !masked[i].is_ascii_digit() {
                let s = i;
                while i < masked.len() && is_ident_byte(masked[i]) {
                    i += 1;
                }
                let ident = &line[s..i];
                if !is_keyword_or_builtin(ident) {
                    let mut j = i;
                    while j < masked.len() && (masked[j] == b' ' || masked[j] == b'\t') {
                        j += 1;
                    }
                    if j < masked.len() && masked[j] == b'(' {
                        hits.push((
                            ident.to_string(),
                            json!({
                                "start": { "line": li as u32, "character": s as u32 },
                                "end": { "line": li as u32, "character": i as u32 }
                            }),
                        ));
                    }
                }
            } else {
                i += 1;
            }
        }
    }
    hits
}

fn prepare_call_hierarchy(
    docs: &HashMap<String, String>,
    uri: &str,
    line: usize,
    col: usize,
) -> Vec<Value> {
    let word = match docs.get(uri).and_then(|s| word_at_position(s, line, col)) {
        Some(w) if !is_keyword_or_builtin(&w) => w,
        _ => return Vec::new(),
    };
    match find_fn_span_in_docs(docs, uri, &word) {
        Some(info) => vec![info.to_call_hierarchy_item()],
        None => Vec::new(),
    }
}

fn compute_incoming_calls(docs: &HashMap<String, String>, target_name: &str) -> Vec<Value> {
    if target_name.is_empty() {
        return Vec::new();
    }
    let mut results = Vec::new();
    for uri in sorted_uris(docs) {
        let Some(src) = docs.get(uri) else {
            continue;
        };
        for caller in collect_fn_spans(uri, src) {
            let from_ranges: Vec<Value> = find_calls_in_fn_body(src, &caller)
                .into_iter()
                .filter(|(name, _)| name == target_name)
                .map(|(_, range)| range)
                .collect();
            if !from_ranges.is_empty() {
                results.push(json!({
                    "from": caller.to_call_hierarchy_item(),
                    "fromRanges": from_ranges
                }));
            }
        }
    }
    results
}

fn compute_outgoing_calls(
    docs: &HashMap<String, String>,
    item_uri: &str,
    item_name: &str,
) -> Vec<Value> {
    let Some(caller) = find_fn_span_in_docs(docs, item_uri, item_name) else {
        return Vec::new();
    };
    let Some(src) = docs.get(&caller.uri) else {
        return Vec::new();
    };
    let mut grouped: HashMap<String, Vec<Value>> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    for (callee, range) in find_calls_in_fn_body(src, &caller) {
        if !grouped.contains_key(&callee) {
            order.push(callee.clone());
        }
        grouped.entry(callee).or_default().push(range);
    }
    let mut results = Vec::new();
    for callee in order {
        if let Some(target) = find_fn_span_in_docs(docs, &caller.uri, &callee) {
            let from_ranges = grouped.remove(&callee).unwrap_or_default();
            results.push(json!({
                "to": target.to_call_hierarchy_item(),
                "fromRanges": from_ranges
            }));
        }
    }
    results
}

fn extract_leading_type_ident(raw: &str) -> Option<String> {
    let mut s = raw.trim_start();
    loop {
        if let Some(rest) = s.strip_prefix("&mut ") {
            s = rest.trim_start();
        } else if let Some(rest) = s.strip_prefix('&') {
            s = rest.trim_start();
        } else {
            break;
        }
    }
    let end = s.bytes().position(|b| !is_ident_byte(b)).unwrap_or(s.len());
    if end == 0 {
        return None;
    }
    let cand = &s[..end];
    if is_phase_builtin_type(cand) || is_phase_keyword(cand) {
        None
    } else {
        Some(cand.to_string())
    }
}

fn find_type_decl_location(
    docs: &HashMap<String, String>,
    current_uri: &str,
    type_name: &str,
) -> Option<Value> {
    let mut uris: Vec<&str> = Vec::new();
    if docs.contains_key(current_uri) {
        uris.push(current_uri);
    }
    for u in sorted_uris(docs) {
        if u != current_uri {
            uris.push(u.as_str());
        }
    }
    for uri in uris {
        let Some(src) = docs.get(uri) else {
            continue;
        };
        for sym in extract_document_symbols(src) {
            let kind = sym.get("kind").and_then(|v| v.as_u64()).unwrap_or(0);
            let name = sym.get("name").and_then(|v| v.as_str()).unwrap_or("");
            if (kind == 23 || kind == 10) && name == type_name {
                return Some(json!({
                    "uri": uri,
                    "range": sym["selectionRange"]
                }));
            }
        }
    }
    None
}

fn infer_var_type_in_src(src: &str, var_name: &str) -> Option<String> {
    let needle = format!("{var_name}:");
    for line in src.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("//") {
            continue;
        }
        let mut search_from = 0usize;
        while let Some(pos) = trimmed[search_from..].find(&needle) {
            let abs = search_from + pos;
            let before_ok = abs == 0 || !is_ident_byte(trimmed.as_bytes()[abs - 1]);
            if before_ok {
                let after = &trimmed[abs + needle.len()..];
                if let Some(ty) = extract_leading_type_ident(after) {
                    return Some(ty);
                }
            }
            search_from = abs + needle.len();
        }
    }
    None
}

fn find_type_definition_location(
    docs: &HashMap<String, String>,
    current_uri: &str,
    line: usize,
    col: usize,
) -> Option<Value> {
    let src = docs.get(current_uri)?;
    let word = word_at_position(src, line, col)?;
    if is_phase_keyword(&word) || is_phase_builtin_type(&word) {
        return None;
    }
    if let Some(loc) = find_type_decl_location(docs, current_uri, &word) {
        return Some(loc);
    }
    if let Some(ty_name) = infer_var_type_in_src(src, &word) {
        if let Some(loc) = find_type_decl_location(docs, current_uri, &ty_name) {
            return Some(loc);
        }
    }
    if let Some(sig) = find_hover_signature(docs, current_uri, &word) {
        if let Some((_, ret)) = sig.split_once("->") {
            if let Some(ret_ty) = extract_leading_type_ident(ret) {
                return find_type_decl_location(docs, current_uri, &ret_ty);
            }
        }
    }
    None
}

fn doc_lookup<'a>(docs: &'a HashMap<String, String>, uri: &str) -> Option<&'a String> {
    if let Some(s) = docs.get(uri) {
        return Some(s);
    }
    let path = file_uri_to_path(uri)?;
    let norm = path_to_file_uri(&path);
    docs.get(&norm)
}

fn file_uri_to_path(uri: &str) -> Option<std::path::PathBuf> {
    let raw = uri.strip_prefix("file://")?;
    let mut decoded = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                decoded.push((hi * 16 + lo) as char);
                i += 3;
                continue;
            }
        }
        decoded.push(bytes[i] as char);
        i += 1;
    }
    let path = std::path::PathBuf::from(decoded);
    if path.as_os_str().is_empty() {
        None
    } else {
        Some(path)
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn path_to_file_uri(path: &std::path::Path) -> String {
    let s = path.to_string_lossy().replace(' ', "%20");
    if s.starts_with('/') {
        format!("file://{s}")
    } else {
        format!("file:///{s}")
    }
}

fn should_skip_workspace_dir(name: &str) -> bool {
    matches!(
        name,
        ".git" | "target" | "node_modules" | ".phase" | "progress" | "__pycache__"
    )
}

fn index_workspace_dir(
    root: &std::path::Path,
    docs: &mut HashMap<String, String>,
    max_depth: usize,
    max_files: usize,
) -> usize {
    if !root.is_dir() {
        return 0;
    }
    let mut stack: Vec<(std::path::PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    let mut indexed = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        if indexed >= max_files || depth > max_depth {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut paths: Vec<std::path::PathBuf> = entries
            .filter_map(|e| e.ok().map(|ent| ent.path()))
            .collect();
        paths.sort();
        for path in paths {
            if indexed >= max_files {
                break;
            }
            if path.is_dir() {
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    if !should_skip_workspace_dir(name) && depth < max_depth {
                        stack.push((path, depth + 1));
                    }
                }
            } else if path.extension().and_then(|e| e.to_str()) == Some("ph") {
                if let Ok(meta) = std::fs::metadata(&path) {
                    if meta.len() > 512 * 1024 {
                        continue;
                    }
                }
                let uri = path_to_file_uri(&path);
                if docs.contains_key(&uri) {
                    continue;
                }
                if let Ok(text) = std::fs::read_to_string(&path) {
                    docs.insert(uri, text);
                    indexed += 1;
                }
            }
        }
    }
    indexed
}

fn index_workspace_from_init(params: &Value, docs: &mut HashMap<String, String>) -> usize {
    let mut total = 0usize;
    if let Some(folders) = params.get("workspaceFolders").and_then(|v| v.as_array()) {
        for folder in folders {
            if let Some(uri) = folder.get("uri").and_then(|v| v.as_str()) {
                if let Some(path) = file_uri_to_path(uri) {
                    total += index_workspace_dir(&path, docs, 6, 500);
                }
            }
        }
    }
    if let Some(root_uri) = params.get("rootUri").and_then(|v| v.as_str()) {
        if let Some(path) = file_uri_to_path(root_uri) {
            total += index_workspace_dir(&path, docs, 6, 500);
        }
    }
    if let Some(root_path) = params.get("rootPath").and_then(|v| v.as_str()) {
        total += index_workspace_dir(std::path::Path::new(root_path), docs, 6, 500);
    }
    total
}

fn find_implementation_locations(
    docs: &HashMap<String, String>,
    target: &str,
) -> Vec<Value> {
    let mut out = Vec::new();
    for uri in sorted_uris(docs) {
        let Some(src) = docs.get(uri) else {
            continue;
        };
        for (line_idx, raw_line) in src.lines().enumerate() {
            let masked = mask_comments_and_strings(raw_line);
            let line = String::from_utf8_lossy(&masked);
            let trimmed = line.trim_start();
            let rest = if let Some(r) = trimmed.strip_prefix("impl ") {
                r.trim_start()
            } else {
                continue;
            };
            // Match `impl Target for Type` or `impl Trait for Target` or `impl Target`
            let mut matched_col: Option<usize> = None;
            let tokens: Vec<&str> = rest
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .filter(|t| !t.is_empty())
                .collect();
            if let Some(first) = tokens.first() {
                if *first == target {
                    matched_col = raw_line.find(target);
                } else if tokens.len() >= 3 && tokens[1] == "for" && tokens[2] == target {
                    // Locate second occurrence / after "for "
                    if let Some(for_pos) = raw_line.find("for ") {
                        matched_col = raw_line[for_pos + 4..]
                            .find(target)
                            .map(|off| for_pos + 4 + off);
                    }
                }
            }
            if let Some(col) = matched_col {
                out.push(json!({
                    "uri": uri,
                    "range": {
                        "start": { "line": line_idx, "character": col },
                        "end": { "line": line_idx, "character": col + target.len() }
                    }
                }));
            }
        }
    }
    out
}

fn find_type_hierarchy_item_in_docs(
    docs: &HashMap<String, String>,
    preferred_uri: &str,
    type_name: &str,
) -> Option<Value> {
    let mut uris: Vec<&str> = Vec::new();
    let pref_norm = file_uri_to_path(preferred_uri).map(|p| path_to_file_uri(&p));
    for u in sorted_uris(docs) {
        if u == preferred_uri || pref_norm.as_deref() == Some(u.as_str()) {
            uris.insert(0, u.as_str());
        } else {
            uris.push(u.as_str());
        }
    }
    for uri in uris {
        let Some(src) = docs.get(uri) else {
            continue;
        };
        for (line_idx, raw_line) in src.lines().enumerate() {
            let masked = mask_comments_and_strings(raw_line);
            let line = String::from_utf8_lossy(&masked);
            let trimmed = line.trim_start();
            let after_pub = trimmed.strip_prefix("pub ").map(str::trim_start).unwrap_or(trimmed);
            let (kind_num, kw, rest) = if let Some(r) = after_pub.strip_prefix("trait ") {
                (11u64, "trait", r.trim_start())
            } else if let Some(r) = after_pub.strip_prefix("struct ") {
                (23u64, "struct", r.trim_start())
            } else if let Some(r) = after_pub.strip_prefix("enum ") {
                (10u64, "enum", r.trim_start())
            } else {
                continue;
            };
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if name != type_name {
                continue;
            }
            let col = raw_line.find(&name).unwrap_or(0);
            let end_col = col + name.len();
            let line_len = raw_line.chars().count();
            return Some(json!({
                "name": name,
                "kind": kind_num,
                "uri": uri,
                "detail": format!("{kw} {name}"),
                "range": {
                    "start": { "line": line_idx, "character": 0 },
                    "end": { "line": line_idx, "character": line_len }
                },
                "selectionRange": {
                    "start": { "line": line_idx, "character": col },
                    "end": { "line": line_idx, "character": end_col }
                }
            }));
        }
    }
    None
}

fn prepare_type_hierarchy(
    docs: &HashMap<String, String>,
    uri: &str,
    line: usize,
    col: usize,
) -> Option<Vec<Value>> {
    let src = doc_lookup(docs, uri)?;
    let word = word_at_position(src, line, col)?;
    if is_phase_keyword(&word) || is_phase_builtin_type(&word) {
        return None;
    }
    find_type_hierarchy_item_in_docs(docs, uri, &word).map(|item| vec![item])
}

fn collect_impl_trait_pairs(docs: &HashMap<String, String>) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    for uri in sorted_uris(docs) {
        let Some(src) = docs.get(uri) else {
            continue;
        };
        for raw_line in src.lines() {
            let masked = mask_comments_and_strings(raw_line);
            let line = String::from_utf8_lossy(&masked);
            let trimmed = line.trim_start();
            let Some(rest) = trimmed.strip_prefix("impl ") else {
                continue;
            };
            let tokens: Vec<&str> = rest
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .filter(|t| !t.is_empty())
                .collect();
            if tokens.len() >= 3 && tokens[1] == "for" {
                let pair = (tokens[0].to_string(), tokens[2].to_string());
                if !pairs.contains(&pair) {
                    pairs.push(pair);
                }
            }
        }
    }
    pairs
}

fn compute_type_hierarchy_supertypes(
    docs: &HashMap<String, String>,
    type_name: &str,
) -> Vec<Value> {
    if type_name.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (trait_name, target_name) in collect_impl_trait_pairs(docs) {
        if target_name == type_name {
            if let Some(item) = find_type_hierarchy_item_in_docs(docs, "", &trait_name) {
                out.push(item);
            }
        }
    }
    out
}

fn compute_type_hierarchy_subtypes(
    docs: &HashMap<String, String>,
    trait_name: &str,
) -> Vec<Value> {
    if trait_name.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (t_name, target_name) in collect_impl_trait_pairs(docs) {
        if t_name == trait_name {
            if let Some(item) = find_type_hierarchy_item_in_docs(docs, "", &target_name) {
                out.push(item);
            }
        }
    }
    out
}

fn compute_on_type_formatting_edits(
    src: &str,
    line_idx: usize,
    ch: &str,
    tab_size: usize,
    insert_spaces: bool,
) -> Vec<Value> {
    if ch != "}" && ch != "\n" {
        return Vec::new();
    }
    let lines: Vec<&str> = src.lines().collect();
    if line_idx >= lines.len() {
        return Vec::new();
    }
    let mut depth: isize = 0;
    for prev in &lines[..line_idx] {
        let masked = mask_comments_and_strings(prev);
        for b in masked {
            if b == b'{' {
                depth += 1;
            } else if b == b'}' {
                depth = (depth - 1).max(0);
            }
        }
    }
    let current = lines[line_idx];
    let trimmed = current.trim_start();
    if trimmed.starts_with('}') {
        depth = (depth - 1).max(0);
    }
    let existing_ws_len = current.len() - trimmed.len();
    let unit = if insert_spaces {
        " ".repeat(tab_size.clamp(1, 8))
    } else {
        "\t".to_string()
    };
    let desired_ws = unit.repeat(depth.max(0) as usize);
    if &current[..existing_ws_len] == desired_ws.as_str() {
        return Vec::new();
    }
    vec![json!({
        "range": {
            "start": { "line": line_idx, "character": 0 },
            "end": { "line": line_idx, "character": existing_ws_len }
        },
        "newText": desired_ws
    })]
}

fn compute_document_links(docs: &HashMap<String, String>, uri: &str) -> Vec<Value> {
    let Some(src) = doc_lookup(docs, uri) else {
        return Vec::new();
    };
    let dir_prefix = uri
        .rfind('/')
        .map(|i| &uri[..=i])
        .unwrap_or("file:///");
    let mut links = Vec::new();
    for (line_idx, raw_line) in src.lines().enumerate() {
        let masked = mask_comments_and_strings(raw_line);
        let line = String::from_utf8_lossy(&masked);
        let trimmed = line.trim_start();
        let after_pub = trimmed.strip_prefix("pub ").map(str::trim_start).unwrap_or(trimmed);
        let (kw_len, rest) = if let Some(r) = after_pub.strip_prefix("mod ") {
            (4usize, r.trim_start())
        } else if let Some(r) = after_pub.strip_prefix("use ") {
            (4usize, r.trim_start())
        } else if let Some(r) = after_pub.strip_prefix("import ") {
            (7usize, r.trim_start())
        } else {
            continue;
        };
        let _ = kw_len;
        let mod_name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if mod_name.is_empty() {
            continue;
        }
        let cand_file = format!("{dir_prefix}{mod_name}.ph");
        let cand_mod = format!("{dir_prefix}{mod_name}/mod.ph");
        let target_uri = if doc_lookup(docs, &cand_file).is_some() {
            Some(cand_file)
        } else if doc_lookup(docs, &cand_mod).is_some() {
            Some(cand_mod)
        } else {
            sorted_uris(docs)
                .into_iter()
                .find(|u| {
                    uri_basename(u) == format!("{mod_name}.ph")
                        || u.ends_with(&format!("/{mod_name}/mod.ph"))
                })
                .cloned()
        };
        let Some(target) = target_uri else {
            continue;
        };
        let search_start = raw_line.len().saturating_sub(trimmed.len());
        let col = raw_line[search_start..]
            .find(&mod_name)
            .map(|off| search_start + off)
            .unwrap_or(0);
        links.push(json!({
            "range": {
                "start": { "line": line_idx, "character": col },
                "end": { "line": line_idx, "character": col + mod_name.len() }
            },
            "target": target
        }));
    }
    links
}

fn extract_doc_comment_above(lines: &[&str], decl_line: usize) -> Option<String> {
    let mut doc_lines: Vec<String> = Vec::new();
    let mut idx = decl_line;
    while idx > 0 {
        idx -= 1;
        let trimmed = lines[idx].trim();
        if let Some(rest) = trimmed.strip_prefix("///") {
            doc_lines.push(rest.trim_start().to_string());
        } else if let Some(rest) = trimmed.strip_prefix("//") {
            if trimmed.starts_with("///") {
                continue;
            }
            doc_lines.push(rest.trim_start().to_string());
        } else if trimmed.starts_with('#') {
            // Skip attribute lines like #test or #repr(C) sitting between docs and fn.
            continue;
        } else {
            break;
        }
    }
    if doc_lines.is_empty() {
        return None;
    }
    doc_lines.reverse();
    Some(doc_lines.join("\n"))
}

fn find_symbol_signature_and_docs(
    docs: &HashMap<String, String>,
    label: &str,
) -> Option<(String, Option<String>)> {
    let needles = [
        format!("fn {label}("),
        format!("fn {label}<"),
        format!("struct {label}"),
        format!("enum {label}"),
        format!("trait {label}"),
    ];
    for uri in sorted_uris(docs) {
        let Some(src) = docs.get(uri) else {
            continue;
        };
        let raw_lines: Vec<&str> = src.lines().collect();
        for (line_idx, raw_line) in raw_lines.iter().enumerate() {
            let masked_bytes = mask_comments_and_strings(raw_line);
            let mline = String::from_utf8_lossy(&masked_bytes);
            let mtrim = mline.trim_start();
            let matched = needles.iter().any(|n| {
                let Some(pos) = mtrim.find(n.as_str()) else {
                    return false;
                };
                // Must start at decl keyword boundary (beginning of line or after "pub ").
                let prefix = &mtrim[..pos];
                let ok_prefix = prefix.is_empty() || prefix == "pub " || prefix == "async " || prefix == "pub async ";
                if !ok_prefix {
                    return false;
                }
                let after = &mtrim[pos + n.len()..];
                n.ends_with('(')
                    || n.ends_with('<')
                    || after.is_empty()
                    || after.starts_with('{')
                    || after.starts_with('<')
                    || after.starts_with(' ')
                    || after.starts_with(':')
            });
            if matched {
                let sig = raw_lines
                    .get(line_idx)
                    .map(|l| l.trim().trim_end_matches('{').trim().to_string())
                    .unwrap_or_else(|| label.to_string());
                let doc = extract_doc_comment_above(&raw_lines, line_idx);
                return Some((sig, doc));
            }
        }
    }
    None
}

fn resolve_completion_item(docs: &HashMap<String, String>, item: &Value) -> Value {
    let mut out = item.clone();
    let label = item.get("label").and_then(|v| v.as_str()).unwrap_or("");
    if label.is_empty() {
        return out;
    }
    let kind = item.get("kind").and_then(|v| v.as_u64()).unwrap_or(0);
    if out.get("detail").is_none() || out.get("documentation").is_none() {
        if let Some((sig, doc)) = find_symbol_signature_and_docs(docs, label) {
            if out.get("detail").is_none() {
                out["detail"] = json!(sig);
            }
            if out.get("documentation").is_none() {
                if let Some(d) = doc {
                    out["documentation"] = json!({
                        "kind": "markdown",
                        "value": d
                    });
                }
            }
            return out;
        }
    }
    if out.get("detail").is_none() && kind == 14 {
        out["detail"] = json!("Phase keyword");
    } else if out.get("detail").is_none() && kind == 25 {
        out["detail"] = json!("Phase primitive type");
    }
    out
}

fn resolve_code_lens(docs: &HashMap<String, String>, lens: &Value) -> Value {
    let mut out = lens.clone();
    if out.get("command").is_some() {
        return out;
    }
    let Some(data) = lens.get("data") else {
        return out;
    };
    let kind = data.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    let uri = data.get("uri").and_then(|v| v.as_str()).unwrap_or("");
    let name = data.get("name").and_then(|v| v.as_str()).unwrap_or("");
    let line = data.get("line").and_then(|v| v.as_u64()).unwrap_or(0);
    match kind {
        "test" => {
            out["command"] = json!({
                "title": "Run test",
                "command": "phasec.runTest",
                "arguments": [uri, name]
            });
        }
        "verify" => {
            out["command"] = json!({
                "title": "Verify contracts",
                "command": "phasec.verify",
                "arguments": [uri]
            });
        }
        "references" => {
            let ref_count = find_references_in_docs(docs, name, false).len();
            let title = if ref_count == 1 {
                "1 reference".to_string()
            } else {
                format!("{ref_count} references")
            };
            out["command"] = json!({
                "title": title,
                "command": "phasec.showReferences",
                "arguments": [uri, line, name]
            });
        }
        _ => {}
    }
    out
}

fn discover_tests_in_src(src: &str, filter: &str) -> Vec<Value> {
    let raw_lines: Vec<&str> = src.lines().collect();
    let mut tests = Vec::new();
    for (idx, line) in raw_lines.iter().enumerate() {
        if line.trim() != "#test" {
            continue;
        }
        for (next_idx, next_raw) in raw_lines.iter().enumerate().skip(idx + 1) {
            let masked_bytes = mask_comments_and_strings(next_raw);
            let mline = String::from_utf8_lossy(&masked_bytes);
            let mtrim = mline.trim_start();
            if mtrim.is_empty() || mtrim.starts_with('#') {
                continue;
            }
            let after_fn = mtrim
                .strip_prefix("pub fn ")
                .or_else(|| mtrim.strip_prefix("fn "));
            if let Some(rest) = after_fn {
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !name.is_empty() && (filter.is_empty() || name.contains(filter)) {
                    tests.push(json!({
                        "name": name,
                        "line": next_idx
                    }));
                }
            }
            break;
        }
    }
    tests
}

fn execute_lsp_command(
    docs: &HashMap<String, String>,
    command: &str,
    args: &[Value],
) -> Value {
    let uri = args.first().and_then(|v| v.as_str()).unwrap_or("");
    match command {
        "phasec.verify" => {
            let Some(src) = doc_lookup(docs, uri) else {
                return json!({
                    "ok": false,
                    "command": command,
                    "uri": uri,
                    "error": "document not found in workspace"
                });
            };
            let path_opt = file_uri_to_path(uri);
            let resolved = match crate::std_loader::resolve_std_source(path_opt.as_deref(), src) {
                Ok(s) => s,
                Err(e) => {
                    return json!({
                        "ok": false,
                        "command": command,
                        "uri": uri,
                        "error": e
                    });
                }
            };
            match phase_agent::verify::verify_program(&resolved) {
                Ok(report) => json!({
                    "ok": report.ok,
                    "command": command,
                    "uri": uri,
                    "discharged": report.discharged_contracts.len(),
                    "unproven": report.unproven_contracts.len(),
                    "elided_bounds_checks": report.elided_bounds_checks.len(),
                    "checked_bounds_checks": report.checked_bounds_checks.len(),
                    "proven_no_overflow_ops": report.proven_no_overflow_ops,
                    "witness_sha256": report.witness_sha256,
                    "proof_latency_ms": report.proof_latency_ms
                }),
                Err(e) => json!({
                    "ok": false,
                    "command": command,
                    "uri": uri,
                    "error": e.to_string()
                }),
            }
        }
        "phasec.formatDocument" => {
            let Some(src) = doc_lookup(docs, uri) else {
                return json!({
                    "ok": false,
                    "command": command,
                    "uri": uri,
                    "error": "document not found in workspace"
                });
            };
            match phase_agent::fmt::format_source(src) {
                Ok(formatted) => {
                    let changed = formatted != *src;
                    json!({
                        "ok": true,
                        "command": command,
                        "uri": uri,
                        "changed": changed,
                        "edit_count": if changed { 1 } else { 0 },
                        "formatted": formatted
                    })
                }
                Err(e) => json!({
                    "ok": false,
                    "command": command,
                    "uri": uri,
                    "error": e.to_string()
                }),
            }
        }
        "phasec.listTests" => {
            let Some(src) = doc_lookup(docs, uri) else {
                return json!({
                    "ok": false,
                    "command": command,
                    "uri": uri,
                    "error": "document not found in workspace"
                });
            };
            let filter = args.get(1).and_then(|v| v.as_str()).unwrap_or("");
            let tests = discover_tests_in_src(src, filter);
            json!({
                "ok": true,
                "command": command,
                "uri": uri,
                "count": tests.len(),
                "tests": tests
            })
        }
        "phasec.runTest" => {
            let Some(src) = doc_lookup(docs, uri) else {
                return json!({
                    "ok": false,
                    "command": command,
                    "uri": uri,
                    "error": "document not found in workspace"
                });
            };
            let target = args.get(1).and_then(|v| v.as_str()).unwrap_or("");
            let found = discover_tests_in_src(src, target);
            let exact = found
                .iter()
                .find(|t| t.get("name").and_then(|v| v.as_str()) == Some(target))
                .cloned();
            let path = file_uri_to_path(uri)
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|| uri.to_string());
            json!({
                "ok": exact.is_some(),
                "command": command,
                "uri": uri,
                "test": target,
                "found": exact.is_some(),
                "cli": format!("phasec test \"{path}\" --filter \"{target}\"")
            })
        }
        _ => json!({
            "ok": false,
            "command": command,
            "error": format!("unknown command: {command}")
        }),
    }
}

fn build_completion_items(docs: &HashMap<String, String>, current_uri: &str) -> Vec<Value> {
    let mut items = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    const KEYWORDS: &[&str] = &[
        "fn", "pub", "struct", "enum", "let", "mut", "return", "if", "else",
        "while", "for", "par", "region", "requires", "ensures", "assert", "in",
    ];
    for kw in KEYWORDS {
        seen.insert((*kw).to_string());
        items.push(json!({ "label": kw, "kind": 14 }));
    }
    const TYPES: &[&str] = &[
        "i32", "i64", "u8", "u32", "u64", "f32", "f64", "bool", "usize",
    ];
    for ty in TYPES {
        seen.insert((*ty).to_string());
        items.push(json!({ "label": ty, "kind": 25 }));
    }
    if let Some(src) = docs.get(current_uri) {
        for sym in extract_document_symbols(src) {
            if let Some(name) = sym.get("name").and_then(|v| v.as_str()) {
                if seen.insert(name.to_string()) {
                    let kind = match sym.get("kind").and_then(|v| v.as_u64()).unwrap_or(0) {
                        12 => 3,  // Function
                        23 => 22, // Struct
                        10 => 13, // Enum
                        _ => 6,   // Variable
                    };
                    items.push(json!({ "label": name, "kind": kind }));
                }
            }
        }
    }
    for uri in sorted_uris(docs) {
        if uri == current_uri {
            continue;
        }
        if let Some(src) = docs.get(uri) {
            let detail = uri_basename(uri);
            for sym in extract_document_symbols(src) {
                if let Some(name) = sym.get("name").and_then(|v| v.as_str()) {
                    if seen.insert(name.to_string()) {
                        let kind = match sym.get("kind").and_then(|v| v.as_u64()).unwrap_or(0) {
                            12 => 3,
                            23 => 22,
                            10 => 13,
                            _ => 6,
                        };
                        items.push(json!({
                            "label": name,
                            "kind": kind,
                            "detail": detail
                        }));
                    }
                }
            }
        }
    }
    items
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lsp_frame_roundtrip() {
        let msg = json!({"jsonrpc":"2.0","id":1,"method":"initialize"});
        let mut buf = Vec::new();
        write_frame(&mut buf, &msg).unwrap();
        let mut cursor = io::Cursor::new(buf);
        let decoded = read_frame(&mut cursor).unwrap().unwrap();
        assert_eq!(decoded, msg);
    }

    #[test]
    fn test_lsp_initialize_and_shutdown() {
        let mut docs = HashMap::new();
        let (out, exit) = handle_message(
            &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            &mut docs,
        );
        assert!(!exit);
        assert_eq!(out[0]["result"]["serverInfo"]["name"], "phasec-lsp");
        assert_eq!(out[0]["result"]["capabilities"]["documentSymbolProvider"], true);
        assert_eq!(out[0]["result"]["capabilities"]["workspaceSymbolProvider"], true);
        assert_eq!(out[0]["result"]["capabilities"]["referencesProvider"], true);
        assert_eq!(out[0]["result"]["capabilities"]["documentFormattingProvider"], true);

        let (out2, exit2) = handle_message(
            &json!({"jsonrpc":"2.0","id":2,"method":"shutdown"}),
            &mut docs,
        );
        assert!(!exit2);
        assert!(out2[0]["result"].is_null());

        let (_, exit3) = handle_message(&json!({"jsonrpc":"2.0","method":"exit"}), &mut docs);
        assert!(exit3);
    }

    #[test]
    fn test_lsp_document_symbols() {
        let src = "pub struct Point { x: i64 }\nenum Dir { Up }\npub fn main() -> i64 { return 0 }\n";
        let syms = extract_document_symbols(src);
        assert_eq!(syms.len(), 3);
        assert_eq!(syms[0]["name"], "Point");
        assert_eq!(syms[1]["name"], "Dir");
        assert_eq!(syms[2]["name"], "main");
    }

    #[test]
    fn test_lsp_did_open_publishes_diagnostics() {
        let mut docs = HashMap::new();
        let (out, _) = handle_message(
            &json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": {
                    "textDocument": {
                        "uri": "file:///ok.ph",
                        "text": "fn main() -> i64 { return 0 }\n"
                    }
                }
            }),
            &mut docs,
        );
        assert_eq!(out[0]["method"], "textDocument/publishDiagnostics");
        assert_eq!(out[0]["params"]["diagnostics"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn test_lsp_hover_fn_signature() {
        let mut docs = HashMap::new();
        let src = "fn add_i64(a: i64, b: i64) -> i64 {\n    return a + b;\n}\nfn main() -> i64 {\n    return add_i64(1, 2);\n}\n";
        let _ = handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///t.ph","text":src}}}),
            &mut docs,
        );
        let (out_hit, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":7,"method":"textDocument/hover","params":{"textDocument":{"uri":"file:///t.ph"},"position":{"line":4,"character":13}}}),
            &mut docs,
        );
        let val = out_hit[0]["result"]["contents"]["value"].as_str().unwrap_or("");
        assert!(val.contains("fn add_i64(a: i64, b: i64) -> i64"), "got: {val}");
        let (out_miss, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":8,"method":"textDocument/hover","params":{"textDocument":{"uri":"file:///t.ph"},"position":{"line":4,"character":0}}}),
            &mut docs,
        );
        assert!(out_miss[0]["result"].is_null());
    }

    #[test]
    fn test_lsp_definition_and_completion() {
        let mut docs = HashMap::new();
        let src = "struct Vec2 { x: f64, y: f64 }\nfn dot(a: f64, b: f64) -> f64 {\n    return a * b;\n}\nfn main() -> i64 {\n    let _r = dot(1.0, 2.0);\n    return 0;\n}\n";
        let _ = handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///def.ph","text":src}}}),
            &mut docs,
        );
        // Go to definition on `dot` call at line 5, char 14
        let (def_hit, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":10,"method":"textDocument/definition","params":{"textDocument":{"uri":"file:///def.ph"},"position":{"line":5,"character":14}}}),
            &mut docs,
        );
        assert_eq!(def_hit[0]["result"]["uri"], "file:///def.ph");
        assert_eq!(def_hit[0]["result"]["range"]["start"]["line"], 1);
        assert_eq!(def_hit[0]["result"]["range"]["start"]["character"], 3);

        // Miss on whitespace
        let (def_miss, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":11,"method":"textDocument/definition","params":{"textDocument":{"uri":"file:///def.ph"},"position":{"line":5,"character":0}}}),
            &mut docs,
        );
        assert!(def_miss[0]["result"].is_null());

        // Completion includes keywords, types, and document symbols
        let (comp, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":12,"method":"textDocument/completion","params":{"textDocument":{"uri":"file:///def.ph"},"position":{"line":5,"character":4}}}),
            &mut docs,
        );
        let items = comp[0]["result"]["items"].as_array().unwrap();
        let has_label = |lbl: &str| items.iter().any(|i| i["label"] == lbl);
        assert!(has_label("fn"));
        assert!(has_label("i64"));
        assert!(has_label("Vec2"));
        assert!(has_label("dot"));
        assert!(has_label("main"));
    }

    #[test]
    fn test_lsp_did_change_and_did_close() {
        let mut docs = HashMap::new();
        let (bad, _) = handle_message(
            &json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didOpen",
                "params": {
                    "textDocument": {
                        "uri": "file:///c.ph",
                        "text": "fn main() -> i64 { return ; }\n"
                    }
                }
            }),
            &mut docs,
        );
        assert!(!bad[0]["params"]["diagnostics"].as_array().unwrap().is_empty());

        let (fixed, _) = handle_message(
            &json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didChange",
                "params": {
                    "textDocument": { "uri": "file:///c.ph" },
                    "contentChanges": [{ "text": "fn main() -> i64 { return 0; }\n" }]
                }
            }),
            &mut docs,
        );
        assert_eq!(fixed[0]["params"]["diagnostics"].as_array().unwrap().len(), 0);

        let _ = handle_message(
            &json!({
                "jsonrpc": "2.0",
                "method": "textDocument/didClose",
                "params": { "textDocument": { "uri": "file:///c.ph" } }
            }),
            &mut docs,
        );
        let (syms, _) = handle_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 20,
                "method": "textDocument/documentSymbol",
                "params": { "textDocument": { "uri": "file:///c.ph" } }
            }),
            &mut docs,
        );
        assert_eq!(syms[0]["result"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn test_lsp_cross_file_definition_hover_and_completion() {
        let mut docs = HashMap::new();
        let math_src = "pub fn square_i64(x: i64) -> i64 {\n    return x * x;\n}\n";
        let main_src = "fn main() -> i64 {\n    return square_i64(7);\n}\n";
        let _ = handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/math.ph","text":math_src}}}),
            &mut docs,
        );
        let _ = handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/main.ph","text":main_src}}}),
            &mut docs,
        );

        let (def, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":30,"method":"textDocument/definition","params":{"textDocument":{"uri":"file:///ws/main.ph"},"position":{"line":1,"character":14}}}),
            &mut docs,
        );
        assert_eq!(def[0]["result"]["uri"], "file:///ws/math.ph");
        assert_eq!(def[0]["result"]["range"]["start"]["line"], 0);
        assert_eq!(def[0]["result"]["range"]["start"]["character"], 7);

        let (hov, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":31,"method":"textDocument/hover","params":{"textDocument":{"uri":"file:///ws/main.ph"},"position":{"line":1,"character":14}}}),
            &mut docs,
        );
        let val = hov[0]["result"]["contents"]["value"].as_str().unwrap_or("");
        assert!(val.contains("pub fn square_i64(x: i64) -> i64"), "got: {val}");
        assert!(val.contains("math.ph"), "got: {val}");

        let (comp, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":32,"method":"textDocument/completion","params":{"textDocument":{"uri":"file:///ws/main.ph"},"position":{"line":1,"character":4}}}),
            &mut docs,
        );
        let items = comp[0]["result"]["items"].as_array().unwrap();
        let sq = items.iter().find(|i| i["label"] == "square_i64").unwrap();
        assert_eq!(sq["detail"], "math.ph");
    }

    #[test]
    fn test_lsp_workspace_symbol_search() {
        let mut docs = HashMap::new();
        let _ = handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/a.ph","text":"pub struct TensorBuf { len: usize }\npub fn tensor_sum() -> i64 { return 0; }\n"}}}),
            &mut docs,
        );
        let _ = handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/b.ph","text":"fn helper() -> i64 { return 1; }\n"}}}),
            &mut docs,
        );
        let (res, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":40,"method":"workspace/symbol","params":{"query":"tensor"}}),
            &mut docs,
        );
        let arr = res[0]["result"].as_array().unwrap();
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["name"], "TensorBuf");
        assert_eq!(arr[0]["location"]["uri"], "file:///ws/a.ph");
        assert_eq!(arr[1]["name"], "tensor_sum");
    }

    #[test]
    fn test_lsp_find_references_include_and_exclude_decl() {
        let mut docs = HashMap::new();
        let lib_src = "pub fn scale(v: i64) -> i64 {\n    // scale comment ignored\n    return v * 2;\n}\n";
        let app_src = "fn run() -> i64 {\n    let a = scale(3);\n    let b = scale(a) + scale_extra(1);\n    return b;\n}\n";
        let _ = handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/lib.ph","text":lib_src}}}),
            &mut docs,
        );
        let _ = handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/app.ph","text":app_src}}}),
            &mut docs,
        );

        // Include declaration: 1 decl in lib.ph + 2 calls in app.ph (scale_extra ignored, comment ignored)
        let (all_refs, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":50,"method":"textDocument/references","params":{"textDocument":{"uri":"file:///ws/app.ph"},"position":{"line":1,"character":14},"context":{"includeDeclaration":true}}}),
            &mut docs,
        );
        let all_arr = all_refs[0]["result"].as_array().unwrap();
        assert_eq!(all_arr.len(), 3, "got: {all_arr:?}");

        // Exclude declaration: 2 calls in app.ph only
        let (call_refs, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":51,"method":"textDocument/references","params":{"textDocument":{"uri":"file:///ws/app.ph"},"position":{"line":1,"character":14},"context":{"includeDeclaration":false}}}),
            &mut docs,
        );
        let call_arr = call_refs[0]["result"].as_array().unwrap();
        assert_eq!(call_arr.len(), 2, "got: {call_arr:?}");
        assert!(call_arr.iter().all(|l| l["uri"] == "file:///ws/app.ph"));
    }

    #[test]
    fn test_lsp_document_formatting() {
        let mut docs = HashMap::new();
        let messy = "fn   main( )  ->   i64  { return   1+2; }\n";
        let _ = handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///fmt.ph","text":messy}}}),
            &mut docs,
        );
        let (res, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":60,"method":"textDocument/formatting","params":{"textDocument":{"uri":"file:///fmt.ph"},"options":{"tabSize":4,"insertSpaces":true}}}),
            &mut docs,
        );
        let edits = res[0]["result"].as_array().unwrap();
        assert_eq!(edits.len(), 1);
        let new_text = edits[0]["newText"].as_str().unwrap();
        assert!(new_text.contains("fn main() -> i64"), "got: {new_text}");
    }

    #[test]
    fn test_lsp_prepare_rename_and_cross_file_rename() {
        let mut docs = HashMap::new();
        let lib_src = "pub fn mix(v: i64) -> i64 {\n    // mix comment untouched\n    return v + 1;\n}\n";
        let app_src = "fn run() -> i64 {\n    let a = mix(2);\n    return mix(a) + mixer(1);\n}\n";
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/lib.ph","text":lib_src}}}),
            &mut docs,
        );
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/app.ph","text":app_src}}}),
            &mut docs,
        );

        let (prep_ok, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":70,"method":"textDocument/prepareRename","params":{"textDocument":{"uri":"file:///ws/app.ph"},"position":{"line":1,"character":13}}}),
            &mut docs,
        );
        assert_eq!(prep_ok[0]["result"]["placeholder"], "mix");
        assert_eq!(prep_ok[0]["result"]["range"]["start"]["character"], 12);
        assert_eq!(prep_ok[0]["result"]["range"]["end"]["character"], 15);

        let (prep_kw, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":71,"method":"textDocument/prepareRename","params":{"textDocument":{"uri":"file:///ws/app.ph"},"position":{"line":1,"character":5}}}),
            &mut docs,
        );
        assert!(prep_kw[0]["result"].is_null());

        let (bad_name, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":72,"method":"textDocument/rename","params":{"textDocument":{"uri":"file:///ws/app.ph"},"position":{"line":1,"character":13},"newName":"fn"}}),
            &mut docs,
        );
        assert_eq!(bad_name[0]["error"]["code"], -32602);

        let (ren, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":73,"method":"textDocument/rename","params":{"textDocument":{"uri":"file:///ws/app.ph"},"position":{"line":1,"character":13},"newName":"blend"}}),
            &mut docs,
        );
        let changes = ren[0]["result"]["changes"].as_object().unwrap();
        assert_eq!(changes["file:///ws/lib.ph"].as_array().unwrap().len(), 1);
        assert_eq!(changes["file:///ws/app.ph"].as_array().unwrap().len(), 2);
        assert_eq!(changes["file:///ws/lib.ph"][0]["newText"], "blend");
    }

    #[test]
    fn test_lsp_signature_help_active_param_and_nested_calls() {
        let mut docs = HashMap::new();
        let math_src = "pub fn lerp(a: f64, b: f64, t: f64) -> f64 {\n    return a + (b - a) * t;\n}\n";
        let main_src = "fn main() -> i64 {\n    let _x = lerp(1.0, add(2, 3), 0.5);\n    return 0;\n}\n";
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/math.ph","text":math_src}}}),
            &mut docs,
        );
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/main.ph","text":main_src}}}),
            &mut docs,
        );
        let (sig, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":80,"method":"textDocument/signatureHelp","params":{"textDocument":{"uri":"file:///ws/main.ph"},"position":{"line":1,"character":33}}}),
            &mut docs,
        );
        assert_eq!(sig[0]["result"]["activeParameter"], 2);
        assert_eq!(sig[0]["result"]["signatures"][0]["parameters"].as_array().unwrap().len(), 3);
        let label = sig[0]["result"]["signatures"][0]["label"].as_str().unwrap();
        assert!(label.contains("pub fn lerp(a: f64, b: f64, t: f64) -> f64"), "got: {label}");
    }

    #[test]
    fn test_lsp_code_action_format_fix() {
        let mut docs = HashMap::new();
        let messy = "fn   main( )  ->   i64  { return   1+2; }\n";
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ca.ph","text":messy}}}),
            &mut docs,
        );
        let (out, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":90,"method":"textDocument/codeAction","params":{"textDocument":{"uri":"file:///ca.ph"},"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":1}},"context":{"diagnostics":[]}}}),
            &mut docs,
        );
        let actions = out[0]["result"].as_array().unwrap();
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0]["kind"], "source.fixAll");
        let new_text = actions[0]["edit"]["changes"]["file:///ca.ph"][0]["newText"].as_str().unwrap();
        assert!(new_text.contains("fn main() -> i64"), "got: {new_text}");
    }

    #[test]
    fn test_lsp_initialize_v050_capabilities() {
        let mut docs = HashMap::new();
        let (out, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":99,"method":"initialize","params":{}}),
            &mut docs,
        );
        assert_eq!(out[0]["result"]["serverInfo"]["version"], "1.0.0");
        assert_eq!(out[0]["result"]["capabilities"]["typeHierarchyProvider"], true);
        assert_eq!(out[0]["result"]["capabilities"]["documentLinkProvider"]["resolveProvider"], false);
        assert_eq!(
            out[0]["result"]["capabilities"]["documentOnTypeFormattingProvider"]["firstTriggerCharacter"],
            "}"
        );
        assert_eq!(out[0]["result"]["capabilities"]["implementationProvider"], true);
        assert_eq!(out[0]["result"]["capabilities"]["workspace"]["workspaceFolders"]["supported"], true);
        assert_eq!(out[0]["result"]["capabilities"]["typeDefinitionProvider"], true);
        assert_eq!(out[0]["result"]["capabilities"]["callHierarchyProvider"], true);
        assert_eq!(out[0]["result"]["capabilities"]["inlayHintProvider"], true);
        assert_eq!(out[0]["result"]["capabilities"]["codeLensProvider"]["resolveProvider"], true);
        assert_eq!(out[0]["result"]["capabilities"]["linkedEditingRangeProvider"], true);
        assert_eq!(out[0]["result"]["capabilities"]["renameProvider"]["prepareProvider"], true);
        assert_eq!(out[0]["result"]["capabilities"]["codeActionProvider"], true);
        assert_eq!(out[0]["result"]["capabilities"]["documentHighlightProvider"], true);
        assert_eq!(out[0]["result"]["capabilities"]["foldingRangeProvider"], true);
        assert_eq!(out[0]["result"]["capabilities"]["selectionRangeProvider"], true);
        assert_eq!(out[0]["result"]["capabilities"]["semanticTokensProvider"]["full"], true);
        assert_eq!(
            out[0]["result"]["capabilities"]["signatureHelpProvider"]["triggerCharacters"],
            json!(["(", ","])
        );
    }

    #[test]
    fn test_lsp_document_highlight_read_write_and_comment_skip() {
        let mut docs = HashMap::new();
        let code = "fn add(a: i64, b: i64) -> i64 {
    // add in comment
    return a + b;
}
fn main() -> i64 { return add(1, 2); }
";
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///hl.ph","text":code}}}),
            &mut docs,
        );
        let (out, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":101,"method":"textDocument/documentHighlight","params":{"textDocument":{"uri":"file:///hl.ph"},"position":{"line":4,"character":27}}}),
            &mut docs,
        );
        let arr = out[0]["result"].as_array().unwrap();
        assert_eq!(arr.len(), 2, "expected decl + call, skipping comment: {arr:?}");
        assert_eq!(arr[0]["kind"], 3); // Write (declaration)
        assert_eq!(arr[1]["kind"], 2); // Read (call site)
    }

    #[test]
    fn test_lsp_folding_range_blocks_and_comments() {
        let mut docs = HashMap::new();
        let code = "// header line 1
// header line 2
fn f(x: i64) -> i64 {
    if x > 0 {
        return x;
    }
    return 0;
}
";
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///fold.ph","text":code}}}),
            &mut docs,
        );
        let (out, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":102,"method":"textDocument/foldingRange","params":{"textDocument":{"uri":"file:///fold.ph"}}}),
            &mut docs,
        );
        let arr = out[0]["result"].as_array().unwrap();
        assert_eq!(arr.len(), 3, "expected comment + fn + if ranges: {arr:?}");
        assert_eq!(arr[0]["kind"], "comment");
        assert_eq!(arr[0]["startLine"], 0);
        assert_eq!(arr[0]["endLine"], 1);
        assert_eq!(arr[1]["startLine"], 2);
        assert_eq!(arr[1]["endLine"], 7);
        assert_eq!(arr[2]["startLine"], 3);
        assert_eq!(arr[2]["endLine"], 5);
    }

    #[test]
    fn test_lsp_semantic_tokens_full_delta_encoding() {
        let mut docs = HashMap::new();
        let code = "fn foo(x: i64) -> i64 { return x + 42; } // hi
";
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///sem.ph","text":code}}}),
            &mut docs,
        );
        let (out, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":103,"method":"textDocument/semanticTokens/full","params":{"textDocument":{"uri":"file:///sem.ph"}}}),
            &mut docs,
        );
        let data = out[0]["result"]["data"].as_array().unwrap();
        assert_eq!(data.len() % 5, 0);
        let tok_types: Vec<u64> = data.chunks(5).map(|c| c[3].as_u64().unwrap()).collect();
        // fn(kw=0), foo(fn=2), i64(type=1), i64(type=1), return(kw=0), 42(num=3), // hi(comment=5)
        assert_eq!(tok_types, vec![0, 2, 1, 1, 0, 3, 5], "got data: {data:?}");
    }

    #[test]
    fn test_lsp_selection_range_nesting() {
        let mut docs = HashMap::new();
        let code = "fn main() -> i64 {
    let val = 7;
    return val;
}
";
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///sel.ph","text":code}}}),
            &mut docs,
        );
        let (out, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":104,"method":"textDocument/selectionRange","params":{"textDocument":{"uri":"file:///sel.ph"},"positions":[{"line":2,"character":12}]}}),
            &mut docs,
        );
        let arr = out[0]["result"].as_array().unwrap();
        assert_eq!(arr.len(), 1);
        let mut depth = 0;
        let mut cur = &arr[0];
        loop {
            depth += 1;
            match cur.get("parent") {
                Some(p) => cur = p,
                None => break,
            }
        }
        assert!(depth >= 3, "expected ident->line->block->doc nesting, got depth={depth}: {:?}", arr[0]);
    }

    #[test]
    fn test_lsp_inlay_hints_cross_file() {
        let mut docs = HashMap::new();
        let lib_src = "pub fn add_pair(left: i64, right: i64) -> i64 { return left + right; }\n";
        let main_src = "fn main() -> i64 {\n    let left = 10;\n    // add_pair(1, 2)\n    return add_pair(left, 20);\n}\n";
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/lib.ph","text":lib_src}}}),
            &mut docs,
        );
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/main.ph","text":main_src}}}),
            &mut docs,
        );
        let (out, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":201,"method":"textDocument/inlayHint","params":{"textDocument":{"uri":"file:///ws/main.ph"},"range":{"start":{"line":0,"character":0},"end":{"line":4,"character":0}}}}),
            &mut docs,
        );
        let hints = out[0]["result"].as_array().unwrap();
        assert_eq!(hints.len(), 1, "expected only right: hint (left matches param name): {hints:?}");
        assert_eq!(hints[0]["label"], "right:");
        assert_eq!(hints[0]["kind"], 2);
        assert_eq!(hints[0]["position"]["line"], 3);
    }

    #[test]
    fn test_lsp_code_lens_refs_and_run_test() {
        let mut docs = HashMap::new();
        let lib_src = "pub fn scale(x: i64) -> i64 { return x * 2; }\n#test\nfn test_scale() -> i64 { return scale(3); }\n";
        let main_src = "fn main() -> i64 { return scale(5); }\n";
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/lib.ph","text":lib_src}}}),
            &mut docs,
        );
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/main.ph","text":main_src}}}),
            &mut docs,
        );
        let (out, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":202,"method":"textDocument/codeLens","params":{"textDocument":{"uri":"file:///ws/lib.ph"}}}),
            &mut docs,
        );
        let lenses = out[0]["result"].as_array().unwrap();
        let titles: Vec<&str> = lenses
            .iter()
            .filter_map(|l| l.pointer("/command/title").and_then(|v| v.as_str()))
            .collect();
        assert!(titles.contains(&"2 references"), "expected '2 references' for scale, got {titles:?}");
        assert!(titles.contains(&"Run test"), "expected 'Run test' for #test fn, got {titles:?}");
    }

    #[test]
    fn test_lsp_linked_editing_range() {
        let mut docs = HashMap::new();
        let code = "fn main() -> i64 {\n    let count = 1;\n    return count + count;\n}\n";
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///lnk.ph","text":code}}}),
            &mut docs,
        );
        let (out, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":203,"method":"textDocument/linkedEditingRange","params":{"textDocument":{"uri":"file:///lnk.ph"},"position":{"line":1,"character":9}}}),
            &mut docs,
        );
        let ranges = out[0]["result"]["ranges"].as_array().unwrap();
        assert_eq!(ranges.len(), 3, "expected 3 linked ranges for count: {ranges:?}");
        let (out_kw, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":204,"method":"textDocument/linkedEditingRange","params":{"textDocument":{"uri":"file:///lnk.ph"},"position":{"line":1,"character":5}}}),
            &mut docs,
        );
        assert!(out_kw[0]["result"].is_null(), "keyword should return null linkedEditingRange");
    }

    #[test]
    fn test_lsp_call_hierarchy_cross_file() {
        let mut docs = HashMap::new();
        let math_src = "pub fn leaf(x: i64) -> i64 { return x + 1; }\npub fn mid(x: i64) -> i64 { return leaf(x) + leaf(x); }\n";
        let main_src = "fn main() -> i64 {\n    // leaf(99)\n    return mid(5);\n}\n";
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/math.ph","text":math_src}}}),
            &mut docs,
        );
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/main.ph","text":main_src}}}),
            &mut docs,
        );
        let (prep, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":301,"method":"textDocument/prepareCallHierarchy","params":{"textDocument":{"uri":"file:///ws/main.ph"},"position":{"line":2,"character":12}}}),
            &mut docs,
        );
        let item = prep[0]["result"][0].clone();
        assert_eq!(item["name"], "mid");
        assert_eq!(item["uri"], "file:///ws/math.ph");

        let (inc, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":302,"method":"callHierarchy/incomingCalls","params":{"item":item}}),
            &mut docs,
        );
        let inc_arr = inc[0]["result"].as_array().unwrap();
        assert_eq!(inc_arr.len(), 1);
        assert_eq!(inc_arr[0]["from"]["name"], "main");

        let (outg, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":303,"method":"callHierarchy/outgoingCalls","params":{"item":item}}),
            &mut docs,
        );
        let out_arr = outg[0]["result"].as_array().unwrap();
        assert_eq!(out_arr.len(), 1);
        assert_eq!(out_arr[0]["to"]["name"], "leaf");
        assert_eq!(out_arr[0]["fromRanges"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn test_lsp_type_definition_cross_file() {
        let mut docs = HashMap::new();
        let types_src = "pub struct Vec2 { x: f64, y: f64 }\n";
        let main_src = "fn make(v: &Vec2) -> Vec2 { return Vec2 { x: 0.0, y: 0.0 }; }\nfn use_it(p: &Vec2) -> i64 {\n    let local: Vec2 = make(p);\n    return 0;\n}\n";
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/types.ph","text":types_src}}}),
            &mut docs,
        );
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/main.ph","text":main_src}}}),
            &mut docs,
        );
        // Cursor on variable `p` (line 1, col 10) -> resolves to struct Vec2 in types.ph
        let (out_var, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":310,"method":"textDocument/typeDefinition","params":{"textDocument":{"uri":"file:///ws/main.ph"},"position":{"line":1,"character":10}}}),
            &mut docs,
        );
        assert_eq!(out_var[0]["result"]["uri"], "file:///ws/types.ph");
        assert_eq!(out_var[0]["result"]["range"]["start"]["line"], 0);
        // Cursor on fn `make` (line 2, col 23) -> resolves return type Vec2 in types.ph
        let (out_fn, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":311,"method":"textDocument/typeDefinition","params":{"textDocument":{"uri":"file:///ws/main.ph"},"position":{"line":2,"character":23}}}),
            &mut docs,
        );
        assert_eq!(out_fn[0]["result"]["uri"], "file:///ws/types.ph");
    }

    #[test]
    fn test_lsp_code_action_quick_fix() {
        let mut docs = HashMap::new();
        let bad_src = "fn main() -> i64 {\n    let x = 1;\n    x = 2;\n    return x;\n}\n";
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///qf.ph","text":bad_src}}}),
            &mut docs,
        );
        let (out, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":320,"method":"textDocument/codeAction","params":{"textDocument":{"uri":"file:///qf.ph"}}}),
            &mut docs,
        );
        let actions = out[0]["result"].as_array().unwrap();
        let has_quickfix = actions.iter().any(|a| a["kind"] == "quickfix");
        assert!(has_quickfix, "expected at least one quickfix action: {actions:?}");
    }

    #[test]
    fn test_lsp_initialize_indexes_unopened_workspace_files() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("phase_lsp_ws_{nanos}"));
        let skip_dir = dir.join("target");
        std::fs::create_dir_all(&skip_dir).unwrap();
        let lib_path = dir.join("lib.ph");
        let main_path = dir.join("main.ph");
        let skip_path = skip_dir.join("skip.ph");
        std::fs::write(&lib_path, "pub fn ws_magic(x: i64) -> i64 { return x + 1; }\n").unwrap();
        std::fs::write(&main_path, "fn run() -> i64 { return ws_magic(41); }\n").unwrap();
        std::fs::write(&skip_path, "pub fn should_ignore() -> i64 { return 0; }\n").unwrap();

        let mut docs = HashMap::new();
        let ws_uri = path_to_file_uri(&dir);
        let (init_out, _) = handle_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 400,
                "method": "initialize",
                "params": {
                    "workspaceFolders": [{ "uri": ws_uri, "name": "tmp" }]
                }
            }),
            &mut docs,
        );
        assert_eq!(init_out[0]["result"]["serverInfo"]["version"], "1.0.0");
        assert!(docs.contains_key(&path_to_file_uri(&lib_path)));
        assert!(docs.contains_key(&path_to_file_uri(&main_path)));
        assert!(!docs.contains_key(&path_to_file_uri(&skip_path)));

        let (sym_out, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":401,"method":"workspace/symbol","params":{"query":"ws_magic"}}),
            &mut docs,
        );
        let syms = sym_out[0]["result"].as_array().unwrap();
        assert_eq!(syms.len(), 1);
        assert_eq!(syms[0]["name"], "ws_magic");

        let (def_out, _) = handle_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 402,
                "method": "textDocument/definition",
                "params": {
                    "textDocument": { "uri": path_to_file_uri(&main_path) },
                    "position": { "line": 0, "character": 27 }
                }
            }),
            &mut docs,
        );
        assert_eq!(def_out[0]["result"]["uri"], path_to_file_uri(&lib_path));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_lsp_did_change_workspace_folders_and_watched_files() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("phase_lsp_watch_{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        let f_path = dir.join("watched.ph");
        std::fs::write(&f_path, "pub fn alpha() -> i64 { return 1; }\n").unwrap();
        let f_uri = path_to_file_uri(&f_path);

        let mut docs = HashMap::new();
        handle_message(
            &json!({
                "jsonrpc": "2.0",
                "method": "workspace/didChangeWorkspaceFolders",
                "params": { "event": { "added": [{ "uri": path_to_file_uri(&dir), "name": "extra" }], "removed": [] } }
            }),
            &mut docs,
        );
        assert!(docs.get(&f_uri).unwrap().contains("alpha"));

        std::fs::write(&f_path, "pub fn beta() -> i64 { return 2; }\n").unwrap();
        handle_message(
            &json!({
                "jsonrpc": "2.0",
                "method": "workspace/didChangeWatchedFiles",
                "params": { "changes": [{ "uri": f_uri, "type": 2 }] }
            }),
            &mut docs,
        );
        assert!(docs.get(&f_uri).unwrap().contains("beta"));

        handle_message(
            &json!({
                "jsonrpc": "2.0",
                "method": "workspace/didChangeWatchedFiles",
                "params": { "changes": [{ "uri": f_uri, "type": 3 }] }
            }),
            &mut docs,
        );
        assert!(!docs.contains_key(&f_uri));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_lsp_implementation_cross_file() {
        let mut docs = HashMap::new();
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/trait.ph","text":"pub trait Drawable { fn area() -> f64; }\n"}}}),
            &mut docs,
        );
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/circle.ph","text":"impl Drawable for Circle { fn area() -> f64 { return 3.14; } }\n"}}}),
            &mut docs,
        );
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/rect.ph","text":"// impl Drawable for Fake\nimpl Drawable for Rect { fn area() -> f64 { return 4.0; } }\n"}}}),
            &mut docs,
        );
        let (out, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":410,"method":"textDocument/implementation","params":{"textDocument":{"uri":"file:///ws/trait.ph"},"position":{"line":0,"character":12}}}),
            &mut docs,
        );
        let locs = out[0]["result"].as_array().unwrap();
        assert_eq!(locs.len(), 2, "expected 2 impls, got {locs:?}");
        assert_eq!(locs[0]["uri"], "file:///ws/circle.ph");
        assert_eq!(locs[1]["uri"], "file:///ws/rect.ph");
        assert_eq!(locs[1]["range"]["start"]["line"], 1);
    }

    #[test]
    fn test_lsp_pull_diagnostics_document_and_workspace() {
        let mut docs = HashMap::new();
        let (init_out, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":500,"method":"initialize","params":{}}),
            &mut docs,
        );
        assert_eq!(init_out[0]["result"]["serverInfo"]["version"], "1.0.0");
        assert_eq!(
            init_out[0]["result"]["capabilities"]["diagnosticProvider"]["workspaceDiagnostics"],
            true
        );
        assert_eq!(
            init_out[0]["result"]["capabilities"]["semanticTokensProvider"]["range"],
            true
        );
        assert_eq!(
            init_out[0]["result"]["capabilities"]["documentRangeFormattingProvider"],
            true
        );

        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/a.ph","text":"fn ok() -> i64 { return 1 }\n"}}}),
            &mut docs,
        );
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/b.ph","text":"fn bad() -> i64 { let x: i64 = 1; x = 2; return x }\n"}}}),
            &mut docs,
        );

        let (doc_diag, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":501,"method":"textDocument/diagnostic","params":{"textDocument":{"uri":"file:///ws/b.ph"}}}),
            &mut docs,
        );
        assert_eq!(doc_diag[0]["result"]["kind"], "full");
        let b_items = doc_diag[0]["result"]["items"].as_array().unwrap();
        assert!(!b_items.is_empty(), "expected diagnostics for immutable assign");

        let (ws_diag, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":502,"method":"workspace/diagnostic","params":{}}),
            &mut docs,
        );
        let reports = ws_diag[0]["result"]["items"].as_array().unwrap();
        assert_eq!(reports.len(), 2);
        assert_eq!(reports[0]["uri"], "file:///ws/a.ph");
        assert!(reports[0]["items"].as_array().unwrap().is_empty());
        assert_eq!(reports[1]["uri"], "file:///ws/b.ph");
        assert!(!reports[1]["items"].as_array().unwrap().is_empty());
    }

    #[test]
    fn test_lsp_semantic_tokens_range_clips_to_viewport() {
        let mut docs = HashMap::new();
        let code = "fn alpha() -> i64 {\n    let x: i64 = 42;\n    return x;\n}\n";
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/tok.ph","text":code}}}),
            &mut docs,
        );
        let (out, _) = handle_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 510,
                "method": "textDocument/semanticTokens/range",
                "params": {
                    "textDocument": { "uri": "file:///ws/tok.ph" },
                    "range": {
                        "start": { "line": 1, "character": 0 },
                        "end": { "line": 1, "character": 20 }
                    }
                }
            }),
            &mut docs,
        );
        let data = out[0]["result"]["data"].as_array().unwrap();
        assert!(!data.is_empty() && data.len() % 5 == 0);
        let mut abs_line = 0u64;
        for chunk in data.chunks_exact(5) {
            abs_line += chunk[0].as_u64().unwrap();
            assert_eq!(abs_line, 1, "expected only line 1 tokens, got line {abs_line}");
        }
    }

    #[test]
    fn test_lsp_range_formatting_preserves_outside_lines() {
        let mut docs = HashMap::new();
        let code = "fn main() -> i64 {\nlet x: i64 = 1;\n  let y: i64 = 2;\nreturn x + y;\n}\n";
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/fmt.ph","text":code}}}),
            &mut docs,
        );
        let (out, _) = handle_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 520,
                "method": "textDocument/rangeFormatting",
                "params": {
                    "textDocument": { "uri": "file:///ws/fmt.ph" },
                    "range": {
                        "start": { "line": 1, "character": 0 },
                        "end": { "line": 2, "character": 17 }
                    }
                }
            }),
            &mut docs,
        );
        let edits = out[0]["result"].as_array().unwrap();
        assert_eq!(edits.len(), 1);
        assert_eq!(edits[0]["range"]["start"]["line"], 1);
        assert_eq!(edits[0]["range"]["end"]["line"], 2);
        assert_eq!(edits[0]["newText"], "    let x: i64 = 1;\n    let y: i64 = 2;");
    }

    #[test]
    fn test_lsp_doc_lookup_space_uri_on_symbols_and_tokens() {
        let mut docs = HashMap::new();
        docs.insert(
            "file:///Volumes/My%20Disk/space.ph".to_string(),
            "fn demo() -> i64 { return 7 }\n".to_string(),
        );
        let raw_uri = "file:///Volumes/My Disk/space.ph";
        let (sym_out, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":530,"method":"textDocument/documentSymbol","params":{"textDocument":{"uri":raw_uri}}}),
            &mut docs,
        );
        assert_eq!(sym_out[0]["result"].as_array().unwrap().len(), 1);
        let (tok_out, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":531,"method":"textDocument/semanticTokens/full","params":{"textDocument":{"uri":raw_uri}}}),
            &mut docs,
        );
        assert!(!tok_out[0]["result"]["data"].as_array().unwrap().is_empty());
        let (diag_out, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":532,"method":"textDocument/diagnostic","params":{"textDocument":{"uri":raw_uri}}}),
            &mut docs,
        );
        assert_eq!(diag_out[0]["result"]["kind"], "full");
        assert!(diag_out[0]["result"]["items"].as_array().unwrap().is_empty());
    }

    #[test]
    fn test_lsp_type_hierarchy_cross_file() {
        let mut docs = HashMap::new();
        let traits_src = "pub trait Drawable { fn draw(&self) -> i64; }\n";
        let shapes_src = "// impl Drawable for Ghost\npub struct Circle { r: i64 }\nimpl Drawable for Circle { fn draw(&self) -> i64 { return self.r; } }\n";
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/traits.ph","text":traits_src}}}),
            &mut docs,
        );
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/shapes.ph","text":shapes_src}}}),
            &mut docs,
        );
        let (prep_trait, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":601,"method":"textDocument/prepareTypeHierarchy","params":{"textDocument":{"uri":"file:///ws/traits.ph"},"position":{"line":0,"character":12}}}),
            &mut docs,
        );
        let trait_items = prep_trait[0]["result"].as_array().unwrap();
        assert_eq!(trait_items.len(), 1);
        assert_eq!(trait_items[0]["name"], "Drawable");
        assert_eq!(trait_items[0]["kind"], 11);

        let (sub_out, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":602,"method":"typeHierarchy/subtypes","params":{"item":trait_items[0]}}),
            &mut docs,
        );
        let subs = sub_out[0]["result"].as_array().unwrap();
        assert_eq!(subs.len(), 1);
        assert_eq!(subs[0]["name"], "Circle");
        assert_eq!(subs[0]["uri"], "file:///ws/shapes.ph");

        let (sup_out, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":603,"method":"typeHierarchy/supertypes","params":{"item":subs[0]}}),
            &mut docs,
        );
        let sups = sup_out[0]["result"].as_array().unwrap();
        assert_eq!(sups.len(), 1);
        assert_eq!(sups[0]["name"], "Drawable");
        assert_eq!(sups[0]["uri"], "file:///ws/traits.ph");
    }

    #[test]
    fn test_lsp_on_type_formatting_indents_brace_and_newline() {
        let mut docs = HashMap::new();
        let code = "fn main() -> i64 {\nlet x: i64 = 1;\n    }\n";
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/ot.ph","text":code}}}),
            &mut docs,
        );
        let (nl_out, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":610,"method":"textDocument/onTypeFormatting","params":{"textDocument":{"uri":"file:///ws/ot.ph"},"position":{"line":1,"character":0},"ch":"\n","options":{"tabSize":4,"insertSpaces":true}}}),
            &mut docs,
        );
        let nl_edits = nl_out[0]["result"].as_array().unwrap();
        assert_eq!(nl_edits.len(), 1);
        assert_eq!(nl_edits[0]["newText"], "    ");

        let (br_out, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":611,"method":"textDocument/onTypeFormatting","params":{"textDocument":{"uri":"file:///ws/ot.ph"},"position":{"line":2,"character":5},"ch":"}","options":{"tabSize":4,"insertSpaces":true}}}),
            &mut docs,
        );
        let br_edits = br_out[0]["result"].as_array().unwrap();
        assert_eq!(br_edits.len(), 1);
        assert_eq!(br_edits[0]["newText"], "");
    }

    #[test]
    fn test_lsp_document_links_resolves_workspace_modules() {
        let mut docs = HashMap::new();
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/math.ph","text":"pub fn sq(x: i64) -> i64 { return x * x; }\n"}}}),
            &mut docs,
        );
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/util.ph","text":"pub fn one() -> i64 { return 1; }\n"}}}),
            &mut docs,
        );
        let app_src = "// mod ghost;\nmod math;\nuse util::one;\nmod missing;\n";
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/app.ph","text":app_src}}}),
            &mut docs,
        );
        let (links_out, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":620,"method":"textDocument/documentLink","params":{"textDocument":{"uri":"file:///ws/app.ph"}}}),
            &mut docs,
        );
        let links = links_out[0]["result"].as_array().unwrap();
        assert_eq!(links.len(), 2);
        assert_eq!(links[0]["target"], "file:///ws/math.ph");
        assert_eq!(links[1]["target"], "file:///ws/util.ph");
    }

    #[test]
    fn test_lsp_v090_doc_lookup_space_uri() {
        let mut docs = HashMap::new();
        docs.insert(
            "file:///Volumes/My%20Disk/traits.ph".to_string(),
            "pub trait Shape { fn area(&self) -> i64; }\n".to_string(),
        );
        docs.insert(
            "file:///Volumes/My%20Disk/app.ph".to_string(),
            "mod traits;\nfn run() -> i64 {\nreturn 0;\n}\n".to_string(),
        );
        let raw_traits = "file:///Volumes/My Disk/traits.ph";
        let raw_app = "file:///Volumes/My Disk/app.ph";

        let (prep, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":630,"method":"textDocument/prepareTypeHierarchy","params":{"textDocument":{"uri":raw_traits},"position":{"line":0,"character":12}}}),
            &mut docs,
        );
        assert_eq!(prep[0]["result"][0]["name"], "Shape");

        let (ot, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":631,"method":"textDocument/onTypeFormatting","params":{"textDocument":{"uri":raw_app},"position":{"line":2,"character":0},"ch":"\n","options":{"tabSize":4,"insertSpaces":true}}}),
            &mut docs,
        );
        assert_eq!(ot[0]["result"][0]["newText"], "    ");

        let (links, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":632,"method":"textDocument/documentLink","params":{"textDocument":{"uri":raw_app}}}),
            &mut docs,
        );
        assert_eq!(links[0]["result"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn test_lsp_execute_command_verify_format_and_list_tests() {
        let mut docs = HashMap::new();
        let src = "fn add_pos(a: i64, b: i64) -> i64 requires(a >= 0 && a <= 100 && b >= 0 && b <= 100) {\n    return a + b;\n}\n#test\nfn test_alpha() {\n    assert(2 + 3 == 5);\n}\n#test\nfn test_beta() {\n    assert(1 + 1 == 2);\n}\n";
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/cmd.ph","text":src}}}),
            &mut docs,
        );
        let (verify_out, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":701,"method":"workspace/executeCommand","params":{"command":"phasec.verify","arguments":["file:///ws/cmd.ph"]}}),
            &mut docs,
        );
        assert_eq!(verify_out[0]["result"]["ok"], true, "verify result: {}", verify_out[0]["result"]);
        assert!(verify_out[0]["result"]["discharged"].as_u64().unwrap_or(0) >= 1, "verify result: {}", verify_out[0]["result"]);
        assert!(!verify_out[0]["result"]["witness_sha256"].as_str().unwrap_or("").is_empty());

        let (fmt_out, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":702,"method":"workspace/executeCommand","params":{"command":"phasec.formatDocument","arguments":["file:///ws/cmd.ph"]}}),
            &mut docs,
        );
        assert_eq!(fmt_out[0]["result"]["ok"], true);
        assert!(fmt_out[0]["result"]["formatted"].as_str().unwrap_or("").contains("fn add_pos"));

        let (tests_out, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":703,"method":"workspace/executeCommand","params":{"command":"phasec.listTests","arguments":["file:///ws/cmd.ph", "alpha"]}}),
            &mut docs,
        );
        assert_eq!(tests_out[0]["result"]["ok"], true);
        assert_eq!(tests_out[0]["result"]["count"], 1);
        assert_eq!(tests_out[0]["result"]["tests"][0]["name"], "test_alpha");

        let (run_out, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":704,"method":"workspace/executeCommand","params":{"command":"phasec.runTest","arguments":["file:///ws/cmd.ph", "test_alpha"]}}),
            &mut docs,
        );
        assert_eq!(run_out[0]["result"]["ok"], true);
        assert_eq!(run_out[0]["result"]["found"], true);
    }

    #[test]
    fn test_lsp_completion_item_resolve_adds_detail_and_docs() {
        let mut docs = HashMap::new();
        let src = "/// Doubles a 64-bit integer.\n/// Preserves sign.\npub fn double_val(x: i64) -> i64 {\n    return x * 2;\n}\n";
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/math.ph","text":src}}}),
            &mut docs,
        );
        let (res, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":710,"method":"completionItem/resolve","params":{"label":"double_val","kind":3}}),
            &mut docs,
        );
        assert_eq!(res[0]["result"]["detail"], "pub fn double_val(x: i64) -> i64");
        assert!(res[0]["result"]["documentation"]["value"]
            .as_str()
            .unwrap_or("")
            .contains("Doubles a 64-bit integer."));
    }

    #[test]
    fn test_lsp_code_lens_resolve_hydrates_command() {
        let mut docs = HashMap::new();
        let lib = "pub fn leaf() -> i64 { return 7; }\n";
        let app = "fn main() -> i64 { return leaf() + leaf(); }\n";
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/lib.ph","text":lib}}}),
            &mut docs,
        );
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/app.ph","text":app}}}),
            &mut docs,
        );
        let (ref_lens, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":720,"method":"codeLens/resolve","params":{"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":0}},"data":{"kind":"references","uri":"file:///ws/lib.ph","name":"leaf","line":0}}}),
            &mut docs,
        );
        assert_eq!(ref_lens[0]["result"]["command"]["title"], "2 references");
        assert_eq!(ref_lens[0]["result"]["command"]["command"], "phasec.showReferences");

        let (ver_lens, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":721,"method":"codeLens/resolve","params":{"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":0}},"data":{"kind":"verify","uri":"file:///ws/lib.ph","name":"leaf","line":0}}}),
            &mut docs,
        );
        assert_eq!(ver_lens[0]["result"]["command"]["command"], "phasec.verify");
    }

    #[test]
    fn test_lsp_v100_doc_lookup_space_uri() {
        let mut docs = HashMap::new();
        docs.insert(
            "file:///Volumes/My%20Disk/demo.ph".to_string(),
            "#test\nfn test_space() { assert(1 == 1); }\n".to_string(),
        );
        let raw = "file:///Volumes/My Disk/demo.ph";
        let (out, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":730,"method":"workspace/executeCommand","params":{"command":"phasec.listTests","arguments":[raw]}}),
            &mut docs,
        );
        assert_eq!(out[0]["result"]["ok"], true);
        assert_eq!(out[0]["result"]["count"], 1);
    }

    #[test]
    fn tidying_some_lines_never_changes_a_long_text() {
        let src = "fn f() {\nlet a = \"one\n two {\n   three\"\ng(a)\n}\n";
        assert!(compute_range_formatting_edits(src, 1, 4, 9).is_empty());
        let plain = "fn f() {\ng(1)\n}\n";
        assert_eq!(compute_range_formatting_edits(plain, 1, 1, 4).len(), 1);
    }

    #[test]
    fn test_lsp_std_prelude_no_prelude_shadowing_and_verify() {
        let mut docs = HashMap::new();

        // 1. Auto-prelude resolves cleanly with zero diagnostics.
        let prelude_src = "let ls = lines()\nprintln(\"{ls.n}\")\n";
        let (open_out, _) = handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/prelude.ph","text":prelude_src}}}),
            &mut docs,
        );
        let diags = open_out[0]["params"]["diagnostics"].as_array().unwrap();
        assert!(diags.is_empty(), "expected 0 diagnostics for auto-prelude, got: {diags:?}");

        // 2. `#![no_prelude]` opt-out rejects unbound `lines()`.
        let no_prelude_src = "#![no_prelude]\nlet ls = lines()\nprintln(\"{ls.n}\")\n";
        let (np_out, _) = handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/no_prelude.ph","text":no_prelude_src}}}),
            &mut docs,
        );
        let np_diags = np_out[0]["params"]["diagnostics"].as_array().unwrap();
        assert!(!np_diags.is_empty(), "expected diagnostic when #![no_prelude] opts out of lines()");

        // 3. User-defined fn/var shadows prelude without collision.
        let shadow_src = "fn trim(x: i64) -> i64 {\n  x + 10\n}\nlet lines = 7\nlet v = trim(lines)\nprintln(\"{v}\")\n";
        let (sh_out, _) = handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/shadow.ph","text":shadow_src}}}),
            &mut docs,
        );
        let sh_diags = sh_out[0]["params"]["diagnostics"].as_array().unwrap();
        assert!(sh_diags.is_empty(), "expected 0 diagnostics when shadowing prelude, got: {sh_diags:?}");

        // 4. `phasec.verify` resolves std prelude before verification.
        let verify_src = "fn check_lines() -> usize {\n  let ls = lines()\n  ls.n\n}\n";
        handle_message(
            &json!({"jsonrpc":"2.0","method":"textDocument/didOpen","params":{"textDocument":{"uri":"file:///ws/verify_std.ph","text":verify_src}}}),
            &mut docs,
        );
        let (ver_out, _) = handle_message(
            &json!({"jsonrpc":"2.0","id":731,"method":"workspace/executeCommand","params":{"command":"phasec.verify","arguments":["file:///ws/verify_std.ph"]}}),
            &mut docs,
        );
        assert_eq!(ver_out[0]["result"]["ok"], true, "phasec.verify with prelude failed: {}", ver_out[0]["result"]);
    }

    #[test]
    fn test_lsp_count_references_matches_find_references() {
        // Pieces chosen to hit the odd cases: names inside `fn` itself (`f`, `n`),
        // comments, strings, `//` inside a string, non-ASCII neighbours, CRLF.
        const PIECES: &[&str] = &[
            "fn ", "pub fn ", "struct ", "pub struct ", "enum ", "  ", " ", "f", "n", "fn", "pub",
            "a", "ab", "a_1", "_", "1", "(", ")", "{", "}", ".", "\"", "//", "/", "\u{e9}",
            "\n", "\n", "\n", "\r\n", "\t",
        ];
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = |bound: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % bound as u64) as usize
        };
        for round in 0..4000 {
            let mut docs = HashMap::new();
            for d in 0..1 + next(3) {
                let mut src = String::new();
                for _ in 0..next(120) {
                    src.push_str(PIECES[next(PIECES.len())]);
                }
                docs.insert(format!("file:///r/{d}.ph"), src);
            }
            let mut names: Vec<String> = ["f", "n", "fn", "pub", "a", "ab", "a_1", "_", "1", "zz"]
                .iter()
                .map(|s| s.to_string())
                .collect();
            for src in docs.values() {
                for sym in extract_document_symbols(src) {
                    names.push(sym["name"].as_str().unwrap().to_string());
                }
            }
            let counts = count_references(&docs, names.iter().map(String::as_str));
            for name in &names {
                assert_eq!(
                    counts[name.as_str()],
                    find_references_in_docs(&docs, name, false).len(),
                    "round {round}, name {name:?}, docs {docs:?}"
                );
            }
        }
    }

    #[test]
    fn test_lsp_code_lens_reads_workspace_once() {
        // One rescan per function takes minutes here; one pass takes well under a second.
        let src: String = (0..6000).map(|i| format!("fn g{i}() -> i64 {{ g0() }}\n")).collect();
        let mut docs = HashMap::new();
        docs.insert("file:///ws/big.ph".to_string(), src);
        let start = std::time::Instant::now();
        let lenses = compute_code_lenses(&docs, "file:///ws/big.ph");
        assert!(start.elapsed().as_secs() < 20, "code lens took {:?}", start.elapsed());
        assert_eq!(lenses.len(), 6000);
        assert_eq!(lenses[0]["command"]["title"], "6000 references");
        assert_eq!(lenses[1]["command"]["title"], "0 references");
    }

    /// Run `serve` with every message already waiting, and return what it wrote.
    fn serve_queued(messages: &[Value]) -> (Vec<Value>, ExitCode) {
        let (tx, rx) = mpsc::channel();
        let queued = Queued::default();
        for msg in messages {
            tx.send(Ok(Some((msg.clone(), 1)))).unwrap();
            *queued.0.lock().unwrap() += 1;
        }
        tx.send(Ok(None)).unwrap();
        let mut bytes = Vec::new();
        let code = serve(&rx, &queued, &mut bytes);
        let mut reader = io::Cursor::new(bytes);
        let mut out = Vec::new();
        while let Some(msg) = read_frame(&mut reader).unwrap() {
            out.push(msg);
        }
        (out, code)
    }

    #[test]
    fn test_lsp_superseded_changes_are_applied_but_not_checked() {
        let change = |uri: &str, text: &str| json!({"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":uri},"contentChanges":[{"text":text}]}});
        let symbols = |id: u64, uri: &str| json!({"jsonrpc":"2.0","id":id,"method":"textDocument/documentSymbol","params":{"textDocument":{"uri":uri}}});
        let close = |uri: &str| json!({"jsonrpc":"2.0","method":"textDocument/didClose","params":{"textDocument":{"uri":uri}}});
        let (a, b) = ("file:///q/a.ph", "file:///q/b.ph");
        let published = |out: &[Value]| -> Vec<(String, usize)> {
            out.iter()
                .filter(|m| m["method"] == "textDocument/publishDiagnostics")
                .map(|m| {
                    let uri = m["params"]["uri"].as_str().unwrap().to_string();
                    (uri, m["params"]["diagnostics"].as_array().unwrap().len())
                })
                .collect()
        };

        // Two documents in turn: only the last version of each is checked, and the
        // request in the middle sees the text that came before it.
        let (out, code) = serve_queued(&[
            change(a, "fn one( {"),
            change(b, "fn two( {"),
            symbols(1, a),
            change(a, "fn three() -> i64 { 3 }\n"),
            change(b, "fn four() -> i64 { 4 }\n"),
        ]);
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(out[0]["id"], 1);
        assert_eq!(out[0]["result"][0]["name"], "one");
        assert_eq!(published(&out), [(a.to_string(), 0), (b.to_string(), 0)]);

        // A close, a shutdown or an exit between two changes keeps the first check.
        for barrier in [
            close(a),
            json!({"jsonrpc":"2.0","id":2,"method":"shutdown"}),
            json!({"jsonrpc":"2.0","method":"exit"}),
        ] {
            let (out, _) = serve_queued(&[change(a, "fn x() {}\n"), barrier.clone(), change(a, "fn y() {}\n")]);
            let expected = if barrier["method"] == "exit" { 1 } else { 2 };
            assert_eq!(published(&out).len(), expected, "{barrier}");
        }

        // A change with no text does not stand in for the one before it.
        let empty = json!({"jsonrpc":"2.0","method":"textDocument/didChange","params":{"textDocument":{"uri":a},"contentChanges":[]}});
        let (out, _) = serve_queued(&[change(a, "fn x( {"), empty]);
        assert_eq!(published(&out).len(), 1);

        // 100 quick keystrokes are one check, of the newest text.
        let mut burst: Vec<Value> = (0..99).map(|_| change(a, "fn x( {")).collect();
        burst.push(change(a, "fn x() {}\n"));
        let (out, _) = serve_queued(&burst);
        assert_eq!(published(&out), [(a.to_string(), 0)]);
    }
}
