use std::path::Path;

const MAX_PLATE_BYTES: usize = 250_000;

#[derive(Debug, Clone, PartialEq, Eq)]
struct SvgTextNode {
    text: String,
    is_axis_tick: bool,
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

/// Extracts number tokens using the same grammar as pii-masking-proxy:
/// ratios (`a / b`), semver (`x.y.z`), and decimal/comma/percentage numbers.
fn extract_number_tokens(line: &str) -> Vec<String> {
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

        // 1. Check ratio: <int> \s* / \s* <int>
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
                tokens.push(line[start..rhs_end].to_string());
                i = rhs_end;
                continue;
            }
        }

        // 2. Check semver: <digits>.<digits>.<digits>
        let mut d1 = start;
        while d1 < bytes.len() && bytes[d1].is_ascii_digit() {
            d1 += 1;
        }
        if d1 + 1 < bytes.len() && bytes[d1] == b'.' && bytes[d1 + 1].is_ascii_digit() {
            let mut d2 = d1 + 1;
            while d2 < bytes.len() && bytes[d2].is_ascii_digit() {
                d2 += 1;
            }
            if d2 + 1 < bytes.len() && bytes[d2] == b'.' && bytes[d2 + 1].is_ascii_digit() {
                let mut d3 = d2 + 1;
                while d3 < bytes.len() && bytes[d3].is_ascii_digit() {
                    d3 += 1;
                }
                tokens.push(line[start..d3].to_string());
                i = d3;
                continue;
            }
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
        tokens.push(line[start..end].to_string());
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

fn number_token_in_readme(readme_plain: &str, token: &str) -> bool {
    let bytes = readme_plain.as_bytes();
    if let Some((left_raw, right_raw)) = token.split_once('/') {
        let left = left_raw.trim();
        let right = right_raw.trim();
        let mut pos = 0;
        while let Some(rel) = readme_plain[pos..].find(left) {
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
                    if readme_plain[cur..].starts_with(right)
                        && has_valid_right_boundary(bytes, cur + right.len(), false)
                    {
                        return true;
                    }
                }
            }
            pos = start + 1;
        }
        return false;
    }

    let is_pct = token.ends_with('%');
    let mut pos = 0;
    while let Some(rel) = readme_plain[pos..].find(token) {
        let start = pos + rel;
        let end = start + token.len();
        if has_valid_left_boundary(bytes, start) && has_valid_right_boundary(bytes, end, is_pct) {
            return true;
        }
        pos = start + 1;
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
        // "wOF2" in base64 starts with "d09GMg"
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
    let readme_plain = readme.replace(['`', '*'], "");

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
                if !number_token_in_readme(&readme_plain, &tok) {
                    missing.push((rel_svg.to_string(), tok, line.clone()));
                }
            }
        }
    }

    assert!(
        missing.is_empty(),
        "Plate numbers missing from README.md: {missing:#?}"
    );
    assert_eq!(
        visible_by_plate[0], visible_by_plate[1],
        "light and dark plates must carry identical visible text sequences"
    );

    // Self-check: an arbitrary number absent from README must be rejected by the matcher.
    assert!(
        !number_token_in_readme(&readme_plain, "987654"),
        "matcher must reject numbers not stated in README.md"
    );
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
