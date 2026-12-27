//! RFC 9110 proactive content (`Accept`) and language (`Accept-Language`)
//! negotiation helpers for `forge-http`.

use core::cmp::Reverse;

type MediaScore = (u16, u8, usize, Reverse<usize>);
type LanguageScore = (u16, u8, Reverse<usize>);

struct ParsedMediaCandidate {
    media_type: String,
    subtype: String,
    params: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
struct MediaRange {
    media_type: String,
    subtype: String,
    params: Vec<(String, String)>,
    q_millis: u16,
}

#[derive(Debug, Clone)]
struct LanguageRange {
    tag: String,
    q_millis: u16,
}

/// Selects the best supported media type matching an RFC 9110 `Accept` header.
///
/// Honors quality weights (`q=0.0..=1.0`), explicitly excludes any media type
/// whose most specific matching range has `q=0`, prefers higher media-range
/// specificity (`type/subtype` > `type/*` > `*/*`), and breaks ties
/// deterministically by the server's `supported` preference order.
pub fn select_media_type(accept_header: &str, supported: &[&str]) -> Option<String> {
    if supported.is_empty() {
        return None;
    }
    if accept_header.trim().is_empty() {
        return Some(supported[0].to_owned());
    }

    let ranges = parse_accept_ranges(accept_header);
    if ranges.is_empty() {
        return None;
    }

    let mut best: Option<(MediaScore, &str)> = None;

    for (idx, &candidate) in supported.iter().enumerate() {
        let Some(parsed) = parse_media_type_candidate(candidate) else {
            continue;
        };

        // Determine the effective (specificity, q_millis) for this candidate from the
        // most specific matching Accept range(s).
        let mut best_match: Option<(u8, usize, u16)> = None;
        for range in &ranges {
            let Some((spec_tier, matched_params)) =
                media_range_specificity(range, &parsed.media_type, &parsed.subtype, &parsed.params)
            else {
                continue;
            };
            let current = (spec_tier, matched_params, range.q_millis);
            if best_match.is_none_or(|prev| {
                (spec_tier, matched_params) > (prev.0, prev.1)
                    || ((spec_tier, matched_params) == (prev.0, prev.1) && range.q_millis > prev.2)
            }) {
                best_match = Some(current);
            }
        }

        let Some((spec_tier, matched_params, q_millis)) = best_match else {
            continue;
        };
        if q_millis == 0 {
            continue;
        }

        let score = (q_millis, spec_tier, matched_params, Reverse(idx));
        if best.is_none_or(|(prev_score, _)| score > prev_score) {
            best = Some((score, candidate));
        }
    }

    best.map(|(_, selected)| selected.to_owned())
}

/// Selects the best supported language tag matching an RFC 9110 `Accept-Language` header.
///
/// Supports exact matches (for example `tr-TR` -> `tr-TR`), primary language
/// prefix fallback (for example `tr-TR` -> `tr`, `en-US` -> `en`, and `en` -> `en-US`),
/// wildcard `*`, quality weights (`q=0.0..=1.0`), `q=0` exclusion, and deterministic
/// tie-breaking by server `supported` preference order.
pub fn select_language(accept_language: &str, supported: &[&str]) -> Option<String> {
    if supported.is_empty() {
        return None;
    }
    if accept_language.trim().is_empty() {
        return Some(supported[0].to_owned());
    }

    let ranges = parse_language_ranges(accept_language);
    if ranges.is_empty() {
        return None;
    }

    let mut best: Option<(LanguageScore, &str)> = None;

    for (idx, &candidate) in supported.iter().enumerate() {
        let cand_lower = candidate.trim().to_ascii_lowercase();
        if cand_lower.is_empty() || !is_valid_lang_tag(&cand_lower) {
            continue;
        }

        let mut best_match: Option<(u8, u16)> = None;
        for range in &ranges {
            let Some(spec) = language_match_specificity(&range.tag, &cand_lower) else {
                continue;
            };
            if best_match
                .is_none_or(|prev| spec > prev.0 || (spec == prev.0 && range.q_millis > prev.1))
            {
                best_match = Some((spec, range.q_millis));
            }
        }

        let Some((spec, q_millis)) = best_match else {
            continue;
        };
        if q_millis == 0 {
            continue;
        }

        let score = (q_millis, spec, Reverse(idx));
        if best.is_none_or(|(prev_score, _)| score > prev_score) {
            best = Some((score, candidate));
        }
    }

    best.map(|(_, selected)| selected.to_owned())
}

fn parse_accept_ranges(header: &str) -> Vec<MediaRange> {
    let mut ranges = Vec::new();
    for raw_item in header.split(',') {
        let item = raw_item.trim();
        if item.is_empty() {
            continue;
        }
        let mut parts = item.split(';');
        let Some(media_part) = parts.next() else {
            continue;
        };
        let Some((ty_raw, sub_raw)) = media_part.trim().split_once('/') else {
            continue;
        };
        let media_type = ty_raw.trim().to_ascii_lowercase();
        let subtype = sub_raw.trim().to_ascii_lowercase();
        if media_type.is_empty()
            || subtype.is_empty()
            || (media_type == "*" && subtype != "*")
            || !is_valid_media_token(&media_type)
            || !is_valid_media_token(&subtype)
        {
            continue;
        }

        let mut q_millis: u16 = 1000;
        let mut params = Vec::new();
        let mut invalid = false;
        let mut saw_q = false;

        for raw_param in parts {
            let param = raw_param.trim();
            if param.is_empty() {
                continue;
            }
            let Some((k, v)) = param.split_once('=') else {
                invalid = true;
                break;
            };
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().trim_matches('"').to_ascii_lowercase();
            if key == "q" {
                let Some(parsed_q) = parse_qvalue(&val) else {
                    invalid = true;
                    break;
                };
                q_millis = parsed_q;
                saw_q = true;
            } else if !saw_q {
                params.push((key, val));
            }
        }

        if !invalid {
            ranges.push(MediaRange {
                media_type,
                subtype,
                params,
                q_millis,
            });
        }
    }
    ranges
}

fn parse_media_type_candidate(candidate: &str) -> Option<ParsedMediaCandidate> {
    let mut parts = candidate.trim().split(';');
    let media_part = parts.next()?;
    let (ty_raw, sub_raw) = media_part.trim().split_once('/')?;
    let media_type = ty_raw.trim().to_ascii_lowercase();
    let subtype = sub_raw.trim().to_ascii_lowercase();
    if media_type.is_empty()
        || subtype.is_empty()
        || !is_valid_media_token(&media_type)
        || !is_valid_media_token(&subtype)
    {
        return None;
    }

    let mut params = Vec::new();
    for raw_param in parts {
        let param = raw_param.trim();
        if let Some((k, v)) = param.split_once('=') {
            params.push((
                k.trim().to_ascii_lowercase(),
                v.trim().trim_matches('"').to_ascii_lowercase(),
            ));
        }
    }
    Some(ParsedMediaCandidate {
        media_type,
        subtype,
        params,
    })
}

fn media_range_specificity(
    range: &MediaRange,
    cand_type: &str,
    cand_sub: &str,
    cand_params: &[(String, String)],
) -> Option<(u8, usize)> {
    let tier = if range.media_type == "*" && range.subtype == "*" {
        1
    } else if range.media_type == cand_type && range.subtype == "*" {
        2
    } else if range.media_type == cand_type && range.subtype == cand_sub {
        3
    } else {
        return None;
    };

    for (rk, rv) in &range.params {
        if !cand_params.iter().any(|(ck, cv)| ck == rk && cv == rv) {
            return None;
        }
    }

    Some((tier, range.params.len()))
}

fn parse_language_ranges(header: &str) -> Vec<LanguageRange> {
    let mut ranges = Vec::new();
    for raw_item in header.split(',') {
        let item = raw_item.trim();
        if item.is_empty() {
            continue;
        }
        let mut parts = item.split(';');
        let Some(tag_part) = parts.next() else {
            continue;
        };
        let tag = tag_part.trim().to_ascii_lowercase();
        if tag.is_empty() || (tag != "*" && !is_valid_lang_tag(&tag)) {
            continue;
        }

        let mut q_millis: u16 = 1000;
        let mut invalid = false;
        for raw_param in parts {
            let param = raw_param.trim();
            if param.is_empty() {
                continue;
            }
            let Some((k, v)) = param.split_once('=') else {
                invalid = true;
                break;
            };
            if k.trim().eq_ignore_ascii_case("q") {
                let Some(parsed_q) = parse_qvalue(v.trim()) else {
                    invalid = true;
                    break;
                };
                q_millis = parsed_q;
            }
        }

        if !invalid {
            ranges.push(LanguageRange { tag, q_millis });
        }
    }
    ranges
}

fn language_match_specificity(range_tag: &str, candidate_tag: &str) -> Option<u8> {
    if range_tag == candidate_tag {
        return Some(4);
    }
    if range_tag == "*" {
        return Some(1);
    }
    if candidate_tag
        .strip_prefix(range_tag)
        .is_some_and(|rest| rest.starts_with('-'))
    {
        return Some(3);
    }
    if range_tag
        .strip_prefix(candidate_tag)
        .is_some_and(|rest| rest.starts_with('-'))
    {
        return Some(2);
    }
    None
}

/// Parses an RFC 9110 `qvalue` (`0.000`..=`1.000`) into exact integer thousandths (`0..=1000`).
fn parse_qvalue(raw: &str) -> Option<u16> {
    let bytes = raw.as_bytes();
    match bytes {
        [b'0'] => Some(0),
        [b'1'] => Some(1000),
        [b'0', b'.', frac @ ..] if frac.len() <= 3 && frac.iter().all(u8::is_ascii_digit) => {
            let mut value: u16 = 0;
            let mut scale: u16 = 100;
            for &digit in frac {
                value += u16::from(digit - b'0') * scale;
                scale /= 10;
            }
            Some(value)
        }
        [b'1', b'.', frac @ ..] if frac.len() <= 3 && frac.iter().all(|&b| b == b'0') => Some(1000),
        _ => None,
    }
}

fn is_valid_media_token(token: &str) -> bool {
    token == "*"
        || (!token.is_empty()
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'+' | b'_')))
}

fn is_valid_lang_tag(tag: &str) -> bool {
    !tag.is_empty()
        && !tag.starts_with('-')
        && !tag.ends_with('-')
        && !tag.contains("--")
        && tag.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}
