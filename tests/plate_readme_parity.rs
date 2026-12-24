use std::path::Path;

const MAX_PLATE_BYTES: usize = 250_000;
const PROXIMITY_WINDOW_CHARS: usize = 80;

const STOPWORDS: &[&str] = &[
    "the", "and", "for", "with", "not", "all", "per", "from", "into", "see", "via", "only",
    "under", "after", "both", "each", "any", "are", "was", "has", "have", "can", "may", "its",
    "our", "but", "use", "using", "non", "pre", "post", "sub", "new", "old", "live", "raw", "full",
    "true", "false", "that", "this", "when", "without", "behind", "across", "every", "single",
    "host", "method", "mode", "light", "dark", "theme", "drawn", "project", "rev", "dwg", "dec",
    "crate", "wire", "pass", "based", "count", "axis", "starts", "mean", "min", "max", "avg",
    "distinct", "subtle", "total", "in", "on", "of", "to", "at", "by", "as", "or",
];

#[derive(Debug, Clone, PartialEq, Eq)]
struct SvgTextNode {
    text: String,
    is_axis_tick: bool,
}

#[derive(Debug, Clone)]
struct ReadmeUnit {
    body: String,
    header: String,
}

#[derive(Debug, Clone)]
struct TokenMatch {
    start: usize,
    end: usize,
    text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnitReq<'a> {
    ExactSuffix(&'a str),
    Ms,
    Us,
    Bytes,
    Seconds,
    Bit,
    Kilo,
    Mega,
    Cidr(&'a str),
    ExitCode(&'a str),
    SampleN(&'a str),
    PglRule(&'a str),
}

fn decode_xml_entities(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';') {
            let ent = &after[..semi];
            match ent {
                "amp" => out.push('&'),
                "lt" => out.push('<'),
                "gt" => out.push('>'),
                "quot" => out.push('"'),
                "apos" => out.push('\''),
                _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                    if let Ok(cp) = u32::from_str_radix(&ent[2..], 16) {
                        if let Some(ch) = char::from_u32(cp) {
                            out.push(ch);
                        }
                    }
                }
                _ if ent.starts_with('#') => {
                    if let Ok(cp) = ent[1..].parse::<u32>() {
                        if let Some(ch) = char::from_u32(cp) {
                            out.push(ch);
                        }
                    }
                }
                _ => {
                    out.push('&');
                    out.push_str(ent);
                    out.push(';');
                }
            }
            rest = &after[semi + 1..];
        } else {
            out.push('&');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

fn strip_inner_tags(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_tag = false;
    for ch in raw.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    decode_xml_entities(&out).trim().to_string()
}

fn extract_svg_elements(svg: &str, tag: &str) -> Vec<SvgTextNode> {
    let open_prefix = format!("<{tag}");
    let close_tag = format!("</{tag}>");
    let mut out = Vec::new();
    let mut pos = 0;

    while let Some(rel_start) = svg[pos..].find(&open_prefix) {
        let start = pos + rel_start;
        let after_name = start + open_prefix.len();
        let next_byte = svg.as_bytes().get(after_name).copied().unwrap_or(b' ');
        if !matches!(next_byte, b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'/') {
            pos = after_name;
            continue;
        }
        let Some(rel_gt) = svg[after_name..].find('>') else {
            break;
        };
        let open_end = after_name + rel_gt;
        let attrs = &svg[after_name..open_end];
        if attrs.trim_end().ends_with('/') {
            pos = open_end + 1;
            continue;
        }
        let content_start = open_end + 1;
        let Some(rel_close) = svg[content_start..].find(&close_tag) else {
            break;
        };
        let content_end = content_start + rel_close;
        let text = strip_inner_tags(&svg[content_start..content_end]);
        if !text.is_empty() {
            let is_axis_tick = attrs.contains("data-axis-tick=\"true\"")
                || attrs.contains("data-axis-tick='true'");
            out.push(SvgTextNode { text, is_axis_tick });
        }
        pos = content_end + close_tag.len();
    }
    out
}

fn is_table_separator(line: &str) -> bool {
    let t = line.trim();
    t.starts_with('|')
        && t.ends_with('|')
        && t.contains('-')
        && t.bytes()
            .all(|b| matches!(b, b'|' | b'-' | b':' | b' ' | b'\t'))
}

fn split_prose_sentences(line: &str) -> Vec<String> {
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i + 2 < bytes.len() {
        if bytes[i] == b'.' && bytes[i + 1].is_ascii_whitespace() {
            let prev_ok =
                i == 0 || !(bytes[i - 1].is_ascii_uppercase() || bytes[i - 1].is_ascii_digit());
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            let next_ok = j < bytes.len()
                && (bytes[j].is_ascii_uppercase()
                    || bytes[j].is_ascii_digit()
                    || matches!(bytes[j], b'(' | b'['));
            if prev_ok && next_ok {
                let seg = line[start..=i].trim();
                if !seg.is_empty() {
                    out.push(seg.to_string());
                }
                start = j;
                i = j;
                continue;
            }
        }
        i += 1;
    }
    let tail = line[start..].trim();
    if !tail.is_empty() {
        out.push(tail.to_string());
    }
    out
}

fn split_readme_units(readme: &str) -> Vec<ReadmeUnit> {
    let plain = readme.replace(['`', '*'], "");
    let lines: Vec<&str> = plain.lines().collect();
    let mut units = Vec::new();
    let mut current_hdr = String::new();
    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i].trim();
        if line.is_empty() {
            current_hdr.clear();
            i += 1;
            continue;
        }
        if line.starts_with('|') {
            if i + 1 < lines.len() && is_table_separator(lines[i + 1]) {
                current_hdr = line.to_string();
                units.push(ReadmeUnit {
                    body: line.to_string(),
                    header: String::new(),
                });
                i += 2;
                continue;
            }
            if is_table_separator(line) {
                i += 1;
                continue;
            }
            units.push(ReadmeUnit {
                body: line.to_string(),
                header: current_hdr.clone(),
            });
            i += 1;
            continue;
        }
        current_hdr.clear();
        for sent in split_prose_sentences(line) {
            units.push(ReadmeUnit {
                body: sent,
                header: String::new(),
            });
        }
        i += 1;
    }
    units
}

fn parse_grouped_number(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    while i + 3 < bytes.len()
        && bytes[i] == b','
        && bytes[i + 1].is_ascii_digit()
        && bytes[i + 2].is_ascii_digit()
        && bytes[i + 3].is_ascii_digit()
    {
        i += 4;
    }
    i
}

fn extract_number_tokens(line: &str) -> Vec<TokenMatch> {
    let bytes = line.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0;

    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        let int_end = parse_grouped_number(bytes, start);

        // 1. Ratio: <int> \s* / \s* <int>
        let mut r = int_end;
        while r < bytes.len() && bytes[r].is_ascii_whitespace() {
            r += 1;
        }
        if r < bytes.len() && bytes[r] == b'/' {
            let mut r2 = r + 1;
            while r2 < bytes.len() && bytes[r2].is_ascii_whitespace() {
                r2 += 1;
            }
            if r2 < bytes.len() && bytes[r2].is_ascii_digit() {
                let rhs_end = parse_grouped_number(bytes, r2);
                tokens.push(TokenMatch {
                    start,
                    end: rhs_end,
                    text: line[start..rhs_end].to_string(),
                });
                i = rhs_end;
                continue;
            }
        }

        // 2. Dotted 3-part or 4-part (semver / IPv4)
        let mut d = start;
        let mut dot_groups = 0usize;
        while d < bytes.len() && bytes[d].is_ascii_digit() {
            d += 1;
        }
        let mut scan = d;
        while dot_groups < 3
            && scan + 1 < bytes.len()
            && bytes[scan] == b'.'
            && bytes[scan + 1].is_ascii_digit()
        {
            scan += 1;
            while scan < bytes.len() && bytes[scan].is_ascii_digit() {
                scan += 1;
            }
            dot_groups += 1;
        }
        if dot_groups >= 2 {
            tokens.push(TokenMatch {
                start,
                end: scan,
                text: line[start..scan].to_string(),
            });
            i = scan;
            continue;
        }

        // 3. Decimal / comma / percentage number
        let mut end = int_end;
        if end + 1 < bytes.len() && bytes[end] == b'.' && bytes[end + 1].is_ascii_digit() {
            end += 1;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
        }
        if end < bytes.len() && bytes[end] == b'%' {
            end += 1;
        }
        tokens.push(TokenMatch {
            start,
            end,
            text: line[start..end].to_string(),
        });
        i = end;
    }

    tokens
}

fn has_valid_left_boundary(bytes: &[u8], start: usize) -> bool {
    if start == 0 {
        return true;
    }
    let prev = bytes[start - 1];
    if prev.is_ascii_digit() {
        return false;
    }
    if (prev == b'.' || prev == b',') && start >= 2 && bytes[start - 2].is_ascii_digit() {
        return false;
    }
    true
}

fn has_valid_right_boundary(bytes: &[u8], end: usize, is_percent: bool) -> bool {
    if end >= bytes.len() {
        return true;
    }
    let next = bytes[end];
    if next.is_ascii_digit() || next == b'%' {
        return false;
    }
    if !is_percent
        && (next == b'.' || next == b',')
        && end + 1 < bytes.len()
        && bytes[end + 1].is_ascii_digit()
    {
        return false;
    }
    true
}

fn find_token_spans(text: &str, token: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    if let Some((left_raw, right_raw)) = token.split_once('/') {
        let left = left_raw.trim();
        let right = right_raw.trim();
        let mut pos = 0;
        while let Some(rel) = text[pos..].find(left) {
            let start = pos + rel;
            let after_left = start + left.len();
            if has_valid_left_boundary(bytes, start) {
                let mut cur = after_left;
                while cur < bytes.len() && bytes[cur].is_ascii_whitespace() {
                    cur += 1;
                }
                if cur < bytes.len() && bytes[cur] == b'/' {
                    cur += 1;
                    while cur < bytes.len() && bytes[cur].is_ascii_whitespace() {
                        cur += 1;
                    }
                    let end = cur + right.len();
                    if text[cur..].starts_with(right) && has_valid_right_boundary(bytes, end, false)
                    {
                        out.push((start, end));
                    }
                }
            }
            pos = start + 1;
        }
        return out;
    }

    let is_pct = token.ends_with('%');
    let mut pos = 0;
    while let Some(rel) = text[pos..].find(token) {
        let start = pos + rel;
        let end = start + token.len();
        if has_valid_left_boundary(bytes, start) && has_valid_right_boundary(bytes, end, is_pct) {
            out.push((start, end));
        }
        pos = start + 1;
    }
    out
}

fn is_non_quantity_identifier(line: &str, start: usize, end: usize, tok: &str) -> bool {
    let before = &line[..start];
    let after = &line[end..];
    if matches!(line.trim(), "1" | "2" | "3" | "4") {
        return true;
    }
    if before.trim().is_empty()
        && (after.starts_with(". ")
            || after.starts_with(") ")
            || after.trim_start().starts_with("/ "))
    {
        return true;
    }
    if before.trim_end().ends_with('·') && after.starts_with(") ") {
        return true;
    }
    if !tok.contains('.') {
        let non_qty_suffix = [
            "RE", "UTF-", "CRC-", "SHA-", "SMT", "x86_", "v", "p", "S", "Z", "u",
        ];
        for pfx in non_qty_suffix {
            if let Some(stem) = before.strip_suffix(pfx) {
                let left_ok =
                    stem.is_empty() || !stem.as_bytes().last().is_some_and(u8::is_ascii_alphabetic);
                let tok_ok = matches!(
                    tok,
                    "0" | "1"
                        | "2"
                        | "3"
                        | "4"
                        | "5"
                        | "6"
                        | "7"
                        | "8"
                        | "32"
                        | "50"
                        | "64"
                        | "86"
                        | "95"
                        | "99"
                        | "256"
                );
                if left_ok && tok_ok {
                    if pfx == "S" {
                        let next_ok =
                            after.is_empty() || after.starts_with([':', '^', ',', '}', ' ']);
                        if next_ok {
                            return true;
                        }
                    } else if pfx == "u" {
                        if matches!(tok, "8" | "16" | "32" | "64") {
                            return true;
                        }
                    } else {
                        return true;
                    }
                }
            }
        }
        if tok.len() <= 2
            && before.ends_with(['_', '\\'])
            && (after.is_empty() || after.starts_with([']', '/', ',', ':', ' ']))
        {
            return true;
        }
        if before.ends_with("0x") || (tok == "0" && after.starts_with('x')) {
            return true;
        }
        if before.len() >= 3 {
            let b = before.as_bytes();
            let n = b.len();
            if b[n - 1] == b':'
                && b[n - 2].is_ascii_digit()
                && b[n - 3] == b'S'
                && (n == 3 || !b[n - 4].is_ascii_alphabetic())
            {
                return true;
            }
        }
    }
    false
}

fn split_subclause(line: &str, start: usize, end: usize) -> (&str, usize, usize) {
    let left_idx = line[..start]
        .rfind(['·', '|', ';'])
        .map(|i| {
            let ch_len = line[i..].chars().next().map_or(1, char::len_utf8);
            i + ch_len
        })
        .unwrap_or(0);
    let right_idx = line[end..]
        .find(['·', '|', ';'])
        .map(|o| end + o)
        .unwrap_or(line.len());
    let raw = &line[left_idx..right_idx];
    let trimmed_start = raw.len() - raw.trim_start().len();
    let sub = raw.trim();
    (
        sub,
        start - left_idx - trimmed_start,
        end - left_idx - trimmed_start,
    )
}

fn extract_unit_requirement<'a>(
    clause: &'a str,
    rel_start: usize,
    rel_end: usize,
    tok: &'a str,
) -> Option<UnitReq<'a>> {
    let before = &clause[..rel_start];
    let after = &clause[rel_end..];
    if before.ends_with('/') && !tok.contains('/') {
        let prev = before[..before.len() - 1].chars().next_back();
        if prev.is_none() || matches!(prev, Some(' ' | '(' | '>' | ':' | '×' | 'x' | '-')) {
            return Some(UnitReq::Cidr(tok));
        }
    }
    let before_low = before.to_ascii_lowercase();
    if before_low.trim_end().ends_with("exit") && before.ends_with(char::is_whitespace) {
        return Some(UnitReq::ExitCode(tok));
    }
    if before_low.ends_with("n = ") || before_low.ends_with("n=") {
        return Some(UnitReq::SampleN(tok));
    }
    if before.ends_with("PGL") {
        return Some(UnitReq::PglRule(tok));
    }

    let trimmed_after = after.trim_start();
    let next_is_non_alpha = |rest: &str| {
        rest.is_empty() || !rest.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
    };
    let next_is_non_alpha_or_dash = |rest: &str| {
        rest.is_empty()
            || !rest
                .as_bytes()
                .first()
                .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'-')
    };

    for u in ["KiB", "MiB", "GiB"] {
        if let Some(r) = trimmed_after.strip_prefix(u) {
            if next_is_non_alpha(r) {
                return Some(UnitReq::ExactSuffix(u));
            }
        }
    }
    if let Some(r) = trimmed_after.strip_prefix("ms") {
        if next_is_non_alpha(r) {
            return Some(UnitReq::Ms);
        }
    }
    if let Some(r) = trimmed_after
        .strip_prefix("us")
        .or_else(|| trimmed_after.strip_prefix("µs"))
    {
        if next_is_non_alpha(r) {
            return Some(UnitReq::Us);
        }
    }
    if let Some(r) = trimmed_after.strip_prefix("bytes") {
        if next_is_non_alpha_or_dash(r) {
            return Some(UnitReq::Bytes);
        }
    } else if let Some(r) = trimmed_after.strip_prefix("byte") {
        if next_is_non_alpha_or_dash(r) {
            return Some(UnitReq::Bytes);
        }
    } else if let Some(r) = trimmed_after.strip_prefix('B') {
        if next_is_non_alpha_or_dash(r) {
            return Some(UnitReq::Bytes);
        }
    }
    if trimmed_after.starts_with("/CPU-s")
        || trimmed_after.starts_with("/wall-s")
        || trimmed_after
            .strip_prefix("/s")
            .is_some_and(next_is_non_alpha)
        || trimmed_after
            .strip_prefix('s')
            .is_some_and(next_is_non_alpha)
    {
        return Some(UnitReq::Seconds);
    }
    if after.strip_prefix("-bit").is_some_and(next_is_non_alpha) {
        return Some(UnitReq::Bit);
    }
    if after.starts_with("k/s") || after.strip_prefix('k').is_some_and(next_is_non_alpha) {
        return Some(UnitReq::Kilo);
    }
    if after.starts_with("M/s") || after.strip_prefix('M').is_some_and(next_is_non_alpha) {
        return Some(UnitReq::Mega);
    }
    None
}

fn contains_unit_word(haystack: &str, needle: &str, case_sensitive: bool) -> bool {
    let h = if case_sensitive {
        haystack.to_string()
    } else {
        haystack.to_ascii_lowercase()
    };
    let n = if case_sensitive {
        needle.to_string()
    } else {
        needle.to_ascii_lowercase()
    };
    let bytes = h.as_bytes();
    let mut pos = 0;
    while let Some(rel) = h[pos..].find(&n) {
        let s = pos + rel;
        let e = s + n.len();
        let left_ok = s == 0 || !bytes[s - 1].is_ascii_alphabetic();
        let right_ok = e >= bytes.len()
            || !(bytes[e].is_ascii_alphabetic() || (needle == "B" && bytes[e] == b'-'));
        if left_ok && right_ok {
            return true;
        }
        pos = s + 1;
    }
    false
}

fn unit_req_matches(req: UnitReq<'_>, scoped: &str) -> bool {
    match req {
        UnitReq::ExactSuffix(u) => contains_unit_word(scoped, u, false),
        UnitReq::Ms => contains_unit_word(scoped, "ms", false),
        UnitReq::Us => contains_unit_word(scoped, "us", false) || scoped.contains("µs"),
        UnitReq::Bytes => {
            contains_unit_word(scoped, "B", true)
                || contains_unit_word(scoped, "byte", false)
                || contains_unit_word(scoped, "bytes", false)
        }
        UnitReq::Seconds => {
            contains_unit_word(scoped, "s", false)
                || scoped.contains("/s")
                || scoped.contains("/CPU-s")
                || scoped.contains("/wall-s")
                || scoped.to_ascii_lowercase().contains("sec")
        }
        UnitReq::Bit => {
            let low = scoped.to_ascii_lowercase();
            low.contains("-bit")
                || low.contains("bitvec")
                || contains_unit_word(scoped, "bit", false)
                || contains_unit_word(scoped, "bits", false)
        }
        UnitReq::Kilo => contains_unit_word(scoped, "k", false) || scoped.contains(",000"),
        UnitReq::Mega => contains_unit_word(scoped, "M", true),
        UnitReq::Cidr(tok) => {
            let pat = format!("/{tok}");
            let bytes = scoped.as_bytes();
            let mut pos = 0;
            while let Some(rel) = scoped[pos..].find(&pat) {
                let end = pos + rel + pat.len();
                if end >= bytes.len() || !bytes[end].is_ascii_digit() {
                    return true;
                }
                pos += rel + 1;
            }
            false
        }
        UnitReq::ExitCode(tok) => {
            let low = scoped.to_ascii_lowercase();
            low.contains(&format!("exit {tok}"))
        }
        UnitReq::SampleN(tok) => {
            let low = scoped.to_ascii_lowercase();
            low.contains(&format!("n = {tok}")) || low.contains(&format!("n={tok}"))
        }
        UnitReq::PglRule(tok) => scoped.contains(&format!("PGL{tok}")),
    }
}

fn extract_clause_words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            cur.push(ch);
        } else if !cur.is_empty() {
            push_if_keyword(&cur, &mut out);
            cur.clear();
        }
    }
    if !cur.is_empty() {
        push_if_keyword(&cur, &mut out);
    }
    out
}

fn push_if_keyword(raw: &str, out: &mut Vec<String>) {
    let trimmed = raw.trim_matches(|c| c == '_' || c == '-');
    if trimmed.len() < 2 || !trimmed.as_bytes()[0].is_ascii_alphabetic() {
        return;
    }
    let lw = trimmed.to_ascii_lowercase();
    if matches!(
        lw.as_str(),
        "ms" | "us" | "s" | "b" | "k" | "m" | "n" | "x" | "v" | "p"
    ) {
        return;
    }
    if !STOPWORDS.contains(&lw.as_str()) {
        out.push(lw);
    }
}

fn word_stem_in_text(kw: &str, text: &str) -> bool {
    let text_low = text.to_ascii_lowercase();
    let bytes = text_low.as_bytes();
    let stem = if kw.len() <= 4 {
        kw
    } else {
        let s = kw.trim_end_matches('s');
        if s.len() >= 6 {
            &s[..5]
        } else {
            s
        }
    };
    let mut pos = 0;
    while let Some(rel) = text_low[pos..].find(stem) {
        let s = pos + rel;
        let e = s + stem.len();
        let left_ok = s == 0 || !bytes[s - 1].is_ascii_alphanumeric();
        if left_ok {
            if kw.len() <= 4 {
                let tail = &text_low[e..];
                let right_ok = tail.is_empty()
                    || !tail.as_bytes()[0].is_ascii_alphanumeric()
                    || (tail.starts_with('s')
                        && (tail.len() == 1 || !tail.as_bytes()[1].is_ascii_alphanumeric()))
                    || (tail.starts_with("es")
                        && (tail.len() == 2 || !tail.as_bytes()[2].is_ascii_alphanumeric()));
                if right_ok {
                    return true;
                }
            } else {
                return true;
            }
        }
        pos = s + 1;
    }
    false
}

fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn ceil_char_boundary(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

fn number_matches_readme_context(
    units: &[ReadmeUnit],
    line: &str,
    start: usize,
    end: usize,
    tok: &str,
) -> bool {
    let (sub, rs, re) = split_subclause(line, start, end);
    let unit_req = extract_unit_requirement(sub, rs, re, tok);
    let right_words: Vec<String> = extract_clause_words(&sub[re..])
        .into_iter()
        .take(2)
        .collect();
    let left_all = extract_clause_words(&sub[..rs]);
    let left_words: Vec<String> = left_all
        .iter()
        .rev()
        .take(2)
        .cloned()
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();

    let is_small_bare_int =
        tok.bytes().all(|b| b.is_ascii_digit()) && tok.parse::<u64>().is_ok_and(|v| v <= 9);

    let req_ctx: Vec<String> = if is_small_bare_int {
        if !right_words.is_empty() {
            right_words
        } else {
            left_words
        }
    } else {
        let mut combined = right_words;
        combined.extend(left_words);
        if combined.is_empty() {
            extract_clause_words(line)
        } else {
            combined
        }
    };

    for unit in units {
        for (s_idx, e_idx) in find_token_spans(&unit.body, tok) {
            let win_start =
                floor_char_boundary(&unit.body, s_idx.saturating_sub(PROXIMITY_WINDOW_CHARS));
            let win_end =
                ceil_char_boundary(&unit.body, e_idx.saturating_add(PROXIMITY_WINDOW_CHARS));
            let win = &unit.body[win_start..win_end];
            let scoped = if unit.header.is_empty() {
                win.to_string()
            } else {
                format!("{} {win}", unit.header)
            };
            if let Some(req) = unit_req {
                if !unit_req_matches(req, &scoped) {
                    continue;
                }
            }
            if !req_ctx.is_empty() && !req_ctx.iter().any(|k| word_stem_in_text(k, &scoped)) {
                continue;
            }
            return true;
        }
    }
    false
}

fn parse_axis_tick_value(label: &str) -> Result<f64, String> {
    let trimmed = label.trim();
    let (num_part, mult) = if let Some(s) = trimmed.strip_suffix(" ms") {
        (s, 1.0)
    } else if let Some(s) = trimmed.strip_suffix("M/s") {
        (s, 1_000_000.0)
    } else if let Some(s) = trimmed.strip_suffix('M') {
        (s, 1_000_000.0)
    } else if let Some(s) = trimmed.strip_suffix('k') {
        (s, 1_000.0)
    } else {
        (trimmed, 1.0)
    };
    let clean = num_part.replace(',', "");
    if clean.is_empty() || !clean.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return Err(format!("invalid axis tick label {label:?}"));
    }
    clean
        .parse::<f64>()
        .map(|v| v * mult)
        .map_err(|e| format!("axis tick parse error for {label:?}: {e}"))
}

fn verify_axis_ticks_are_uniform_from_zero(ticks: &[String], svg_name: &str) {
    assert!(
        (2..=10).contains(&ticks.len()),
        "{svg_name}: expected 2..=10 axis ticks, got {}",
        ticks.len()
    );
    let vals: Vec<f64> = ticks
        .iter()
        .map(|t| parse_axis_tick_value(t).expect("valid numeric axis tick"))
        .collect();
    assert!(
        vals[0].abs() < 1e-9,
        "{svg_name}: axis ticks must start at 0, got {:?}",
        ticks
    );
    let step = vals[1] - vals[0];
    assert!(
        step > 0.0,
        "{svg_name}: axis tick step must be positive, got {:?}",
        ticks
    );
    for pair in vals.windows(2) {
        let diff = (pair[1] - pair[0]) - step;
        assert!(
            diff.abs() <= step * 1e-6,
            "{svg_name}: non-uniform axis ticks {:?}",
            ticks
        );
    }
}

fn verify_embedded_woff2_data_uris(svg: &str, svg_name: &str) {
    let prefix = "data:font/woff2;base64,";
    let mut count = 0usize;
    let mut pos = 0;
    while let Some(rel) = svg[pos..].find(prefix) {
        let start = pos + rel + prefix.len();
        let end = svg[start..]
            .find(['"', '\'', ')'])
            .map(|o| start + o)
            .unwrap_or(svg.len());
        let b64 = &svg[start..end];
        assert!(
            b64.len() >= 100,
            "{svg_name}: embedded WOFF2 blob #{count} unexpectedly short"
        );
        assert!(
            b64.starts_with("d09GMg"),
            "{svg_name}: embedded WOFF2 blob #{count} does not carry wOF2 header"
        );
        count += 1;
        pos = end;
    }
    assert!(
        count >= 3,
        "{svg_name}: expected embedded WOFF2 @font-face rules (>= 3), found {count}"
    );
}

#[test]
fn test_architecture_plates_numbers_and_figures_match_readme() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let readme = std::fs::read_to_string(root.join("README.md")).expect("README.md must exist");
    let readme_units = split_readme_units(&readme);

    let plate_paths = [
        "assets/faultvfs-plate.svg",
        "assets/faultvfs-plate-dark.svg",
    ];
    let mut visible_by_plate: Vec<Vec<String>> = Vec::new();
    let mut missing: Vec<(String, String, String)> = Vec::new();

    for rel_svg in plate_paths {
        let full = root.join(rel_svg);
        let raw_bytes = std::fs::read(&full).expect("plate SVG must exist");
        assert!(
            raw_bytes.len() < MAX_PLATE_BYTES,
            "{rel_svg}: {} bytes exceeds 250 KB limit ({MAX_PLATE_BYTES} bytes)",
            raw_bytes.len()
        );
        let svg_text = String::from_utf8(raw_bytes).expect("plate SVG must be UTF-8");

        let text_nodes = extract_svg_elements(&svg_text, "text");
        assert!(!text_nodes.is_empty(), "{rel_svg}: no <text> nodes found");

        let axis_ticks: Vec<String> = text_nodes
            .iter()
            .filter(|n| n.is_axis_tick)
            .map(|n| n.text.clone())
            .collect();
        if !axis_ticks.is_empty() {
            verify_axis_ticks_are_uniform_from_zero(&axis_ticks, rel_svg);
        }

        visible_by_plate.push(text_nodes.iter().map(|n| n.text.clone()).collect());

        let mut checked_lines: Vec<String> = text_nodes
            .iter()
            .filter(|n| !n.is_axis_tick)
            .map(|n| n.text.clone())
            .collect();
        for tag in ["title", "desc"] {
            for node in extract_svg_elements(&svg_text, tag) {
                checked_lines.push(node.text);
            }
        }

        for line in checked_lines {
            for tok in extract_number_tokens(&line) {
                if is_non_quantity_identifier(&line, tok.start, tok.end, &tok.text) {
                    continue;
                }
                if !number_matches_readme_context(
                    &readme_units,
                    &line,
                    tok.start,
                    tok.end,
                    &tok.text,
                ) {
                    missing.push((rel_svg.to_string(), tok.text, line.clone()));
                }
            }
        }
    }

    assert!(
        missing.is_empty(),
        "Plate numbers missing unit/context match in README.md: {missing:#?}"
    );
    assert_eq!(
        visible_by_plate[0], visible_by_plate[1],
        "light and dark plates must carry identical visible text sequences"
    );

    // Negative self-checks: stray "0" or unstated numbers must NOT pass.
    assert!(!number_matches_readme_context(
        &readme_units,
        "0 external network calls",
        0,
        1,
        "0"
    ));
    assert!(!number_matches_readme_context(
        &readme_units,
        "0 widgets",
        0,
        1,
        "0"
    ));
    assert!(!number_matches_readme_context(
        &readme_units,
        "987654 ms latency",
        0,
        6,
        "987654"
    ));
}

#[test]
fn test_architecture_plates_embed_woff2_fonts_under_250kb() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for rel_svg in [
        "assets/faultvfs-plate.svg",
        "assets/faultvfs-plate-dark.svg",
    ] {
        let raw_bytes = std::fs::read(root.join(rel_svg)).expect("plate SVG must exist");
        assert!(
            raw_bytes.len() < MAX_PLATE_BYTES,
            "{rel_svg}: {} bytes exceeds 250 KB limit ({MAX_PLATE_BYTES} bytes)",
            raw_bytes.len()
        );
        let svg_text = String::from_utf8(raw_bytes).expect("plate SVG must be UTF-8");
        verify_embedded_woff2_data_uris(&svg_text, rel_svg);
    }
}
