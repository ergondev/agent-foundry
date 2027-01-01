use thiserror::Error;

use crate::types::{
    ACP_NORMALISED_EVENT_SCHEMA_VERSION, AcpEventKind, AcpNormalisedEventV1,
    ExtensionVisibilityState, FAILURE_ENVELOPE_SCHEMA_VERSION, FailureCategory, FailureEnvelopeV1,
    FailureOrigin, FailureStage, MAX_BOUNDED_PAYLOAD_BYTES, MAX_BOUNDED_STDERR_CHARS,
    VENDOR_EXTENSION_DISPLAY_SCHEMA_VERSION, VendorExtensionDisplayMode, VendorExtensionDisplayV1,
};

/// Validation failure collecting all invariant violations discovered.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("acp contract validation failed: {violations:?}")]
pub struct ValidationError {
    pub violations: Vec<String>,
}

impl ValidationError {
    fn finish(violations: Vec<String>) -> Result<(), Self> {
        if violations.is_empty() {
            Ok(())
        } else {
            Err(Self { violations })
        }
    }
}

fn is_non_empty(value: &str) -> bool {
    !value.is_empty() && value.chars().any(|c| !c.is_whitespace())
}

fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Validates an RFC 3339 date-time string with mandatory timezone designator.
pub fn is_valid_rfc3339(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 20 {
        return false;
    }
    let parse_digits = |start: usize, len: usize| -> Option<u32> {
        let slice = bytes.get(start..start + len)?;
        if !slice.iter().all(|b| b.is_ascii_digit()) {
            return None;
        }
        std::str::from_utf8(slice).ok()?.parse::<u32>().ok()
    };

    if bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || bytes.get(10) != Some(&b'T')
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return false;
    }

    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        parse_digits(0, 4),
        parse_digits(5, 2),
        parse_digits(8, 2),
        parse_digits(11, 2),
        parse_digits(14, 2),
        parse_digits(17, 2),
    ) else {
        return false;
    };

    if !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return false;
    }

    let mut idx = 19;
    if bytes.get(idx) == Some(&b'.') {
        idx += 1;
        let frac_start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == frac_start {
            return false;
        }
    }

    match bytes.get(idx) {
        Some(b'Z') => idx + 1 == bytes.len(),
        Some(b'+' | b'-') => {
            if idx + 6 != bytes.len() || bytes.get(idx + 3) != Some(&b':') {
                return false;
            }
            let (Some(oh), Some(om)) = (parse_digits(idx + 1, 2), parse_digits(idx + 4, 2)) else {
                return false;
            };
            oh <= 23 && om <= 59
        }
        _ => false,
    }
}

/// Safely truncates `input` to at most `max_chars` Unicode scalar values.
/// Returns `(truncated_string, was_truncated)`.
pub fn truncate_utf8_chars(input: &str, max_chars: usize) -> (String, bool) {
    match input.char_indices().nth(max_chars) {
        Some((byte_idx, _)) => (input[..byte_idx].to_string(), true),
        None => (input.to_string(), false),
    }
}

/// Safely truncates `input` to at most `max_bytes` UTF-8 bytes without splitting
/// a multi-byte character. Returns `(truncated_string, was_truncated)`.
pub fn truncate_utf8_bytes(input: &str, max_bytes: usize) -> (String, bool) {
    if input.len() <= max_bytes {
        return (input.to_string(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    (input[..end].to_string(), true)
}

fn is_word_boundary_before(bytes: &[u8], idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    let prev = bytes[idx - 1];
    if !prev.is_ascii_alphanumeric() {
        return true;
    }
    // Treat escaped sequences (`\n`, `\r`, `\t`) in raw/JSON-encoded text as word boundaries.
    if matches!(prev, b'n' | b'r' | b't') && idx >= 2 {
        let mut backslashes = 0usize;
        let mut k = idx - 1;
        while k > 0 && bytes[k - 1] == b'\\' {
            backslashes += 1;
            k -= 1;
        }
        if backslashes % 2 == 1 {
            return true;
        }
    }
    false
}

fn is_escaped_delimiter_at(bytes: &[u8], idx: usize) -> bool {
    bytes.get(idx) == Some(&b'\\')
        && matches!(
            bytes.get(idx + 1),
            Some(b'n' | b'r' | b't' | b'"' | b'\'' | b'\\')
        )
}

fn is_token_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'"' | b'\'' | b',' | b'}' | b']' | b')' | b';' | b'&' | b'<' | b'>'
        )
}

fn starts_with_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

fn scan_token_end(bytes: &[u8], start: usize) -> usize {
    let mut end = start;
    while end < bytes.len()
        && !is_token_delimiter(bytes[end])
        && !is_escaped_delimiter_at(bytes, end)
    {
        end += 1;
    }
    end
}

fn scan_quoted_value_end(bytes: &[u8], start: usize) -> usize {
    let quote = bytes[start];
    let mut j = start + 1;
    while j < bytes.len() {
        if bytes[j] == b'\\' && j + 1 < bytes.len() {
            j += 2;
            continue;
        }
        if bytes[j] == quote {
            j += 1;
            break;
        }
        j += 1;
    }
    j
}

fn scan_authorization_value_end(bytes: &[u8], start: usize, cred_start: usize) -> usize {
    // Redact an `Authorization` header value to end-of-line, end-of-string,
    // escaped newline (`\r`/`\n`), or an unescaped closing quote (`"` or `'`)
    // that closes an enclosing JSON/log string.
    // Escaped quotes (`\"`, `\'`) stay inside the value, quotes that open
    // a credential/parameter (`Bearer "X"`, `oauth_token="X"`, `a = "u"`)
    // are tracked as paired quotes, and RFC 5987/7616 `ext-value` parameters
    // (`name*=charset'lang'value`) skip their two `'` delimiters so trailing
    // parameters never leak.
    let mut end = start;
    let mut in_param_quote: Option<u8> = None;
    let mut ext_value_quotes_remaining: u8 = 0;
    while end < bytes.len() {
        let b = bytes[end];
        if let Some(q) = in_param_quote {
            if b == b'\\' && end + 1 < bytes.len() {
                end += 2;
                continue;
            }
            if b == q {
                in_param_quote = None;
            }
            end += 1;
            continue;
        }
        if b == b'\\' && end + 1 < bytes.len() {
            let next = bytes[end + 1];
            if matches!(next, b'r' | b'n') {
                break;
            }
            end += 2;
            continue;
        }
        if matches!(b, b'\r' | b'\n') {
            break;
        }
        if b == b'=' {
            let mut prev = end;
            while prev > start && matches!(bytes[prev - 1], b' ' | b'\t') {
                prev -= 1;
            }
            if prev > start && bytes[prev - 1] == b'*' {
                ext_value_quotes_remaining = 2;
            } else {
                ext_value_quotes_remaining = 0;
            }
            end += 1;
            continue;
        }
        if matches!(b, b',' | b';') {
            ext_value_quotes_remaining = 0;
            end += 1;
            continue;
        }
        if matches!(b, b'"' | b'\'') {
            // RFC 7616 / RFC 5987 ext-value parameters (e.g. `username*=UTF-8''%C3%84`,
            // `username*=UTF-8'en'%C3%84`, or `username*=UTF-8'',`) contain exactly two
            // `'` delimiters regardless of what character follows.
            if b == b'\'' && ext_value_quotes_remaining > 0 {
                ext_value_quotes_remaining -= 1;
                end += 1;
                continue;
            }
            // Mid-token apostrophe inside an unquoted parameter or token
            // (e.g. `username=O'Brien`, `Custom ab'SECRET`, `Cookie: name=O'Brien; sid=...`)
            // does not close an enclosing quote.
            if b == b'\''
                && end > start
                && !matches!(bytes[end - 1], b' ' | b'\t' | b'=' | b':' | b',')
                && matches!(
                    bytes.get(end + 1),
                    Some(b'\'') | Some(b'0'..=b'9') | Some(b'a'..=b'z') | Some(b'A'..=b'Z')
                )
            {
                end += 1;
                continue;
            }
            let mut prev = end;
            while prev > start && matches!(bytes[prev - 1], b' ' | b'\t') {
                prev -= 1;
            }
            let preceded_by_param_sep = prev > start && matches!(bytes[prev - 1], b'=' | b':');
            let preceded_by_space_with_content = end > start
                && matches!(bytes[end - 1], b' ' | b'\t')
                && !matches!(
                    bytes.get(end + 1),
                    None | Some(b'}' | b']' | b',' | b'\r' | b'\n')
                );
            if end == cred_start || preceded_by_param_sep || preceded_by_space_with_content {
                in_param_quote = Some(b);
                end += 1;
                continue;
            }
            break;
        }
        end += 1;
    }
    while end > start && matches!(bytes[end - 1], b' ' | b'\t') {
        end -= 1;
    }
    end
}

fn is_sensitive_key(raw_key: &[u8]) -> bool {
    let mut norm = [0u8; 128];
    let mut len = 0usize;
    for &b in raw_key {
        if b == b'_' || b == b'-' || b == b' ' {
            continue;
        }
        if len >= norm.len() {
            return false;
        }
        norm[len] = b.to_ascii_lowercase();
        len += 1;
    }
    let s = &norm[..len];
    matches!(
        s,
        b"password"
            | b"passwd"
            | b"passphrase"
            | b"secret"
            | b"secretkey"
            | b"token"
            | b"apikey"
            | b"accesstoken"
            | b"refreshtoken"
            | b"clientsecret"
            | b"dbpassword"
            | b"cookie"
            | b"setcookie"
            | b"authorization"
            | b"proxyauthorization"
            | b"privatekey"
            | b"awssecretaccesskey"
            | b"xapikey"
    ) || s.ends_with(b"password")
        || s.ends_with(b"passphrase")
        || s.ends_with(b"secret")
        || s.ends_with(b"secretkey")
        || s.ends_with(b"token")
        || s.ends_with(b"apikey")
}

fn is_token_count_key(raw_key: &[u8]) -> bool {
    let mut norm = [0u8; 128];
    let mut len = 0usize;
    for &b in raw_key {
        if b == b'_' || b == b'-' || b == b' ' {
            continue;
        }
        if len >= norm.len() {
            return false;
        }
        norm[len] = b.to_ascii_lowercase();
        len += 1;
    }
    matches!(
        &norm[..len],
        b"maxtoken"
            | b"maxtokens"
            | b"inputtoken"
            | b"inputtokens"
            | b"outputtoken"
            | b"outputtokens"
            | b"prompttoken"
            | b"prompttokens"
            | b"completiontoken"
            | b"completiontokens"
            | b"totaltoken"
            | b"totaltokens"
            | b"cachedtoken"
            | b"cachedtokens"
            | b"reasoningtoken"
            | b"reasoningtokens"
            | b"tokencount"
            | b"numtoken"
            | b"numtokens"
            | b"budgettoken"
            | b"budgettokens"
    )
}

fn is_authorization_key(raw_key: &[u8]) -> bool {
    raw_key.eq_ignore_ascii_case(b"authorization")
        || raw_key.eq_ignore_ascii_case(b"proxy-authorization")
        || raw_key.eq_ignore_ascii_case(b"proxy_authorization")
        || raw_key.eq_ignore_ascii_case(b"proxyauthorization")
}

fn is_cookie_key(raw_key: &[u8]) -> bool {
    raw_key.eq_ignore_ascii_case(b"cookie")
        || raw_key.eq_ignore_ascii_case(b"set-cookie")
        || raw_key.eq_ignore_ascii_case(b"set_cookie")
        || raw_key.eq_ignore_ascii_case(b"setcookie")
}

/// Matches an escaped quote at `pos` (`\"`, `\\\"`, `\\\\\\\"`, `\'`, ...),
/// returning `(backslash_count, pos_after_quote, quote_byte)` when an odd
/// number of backslashes immediately precedes `"` or `'`.
fn consume_escaped_quote(bytes: &[u8], pos: usize) -> Option<(usize, usize, u8)> {
    let mut bs = 0usize;
    while pos + bs < bytes.len() && bytes[pos + bs] == b'\\' {
        bs += 1;
    }
    if bs == 0 || bs % 2 == 0 {
        return None;
    }
    let q = *bytes.get(pos + bs)?;
    if matches!(q, b'"' | b'\'') {
        Some((bs, pos + bs + 1, q))
    } else {
        None
    }
}

/// Scans an escaped-quote delimited value opened by `open_bs` backslashes plus
/// `raw_quote` (`\"` => `open_bs = 1`, `\\\"` => `open_bs = 3`, ...) starting
/// at `content_start`. Inner quotes at deeper escaping levels stay inside the
/// value, while a matching-level closing quote (`bs % ((open_bs + 1) * 2) == open_bs`)
/// closes the value and an enclosing lower-level quote stops before the outer
/// delimiter.
fn scan_escaped_quoted_value_end(
    bytes: &[u8],
    content_start: usize,
    raw_quote: u8,
    open_bs: usize,
) -> usize {
    let period = (open_bs + 1).saturating_mul(2).max(4);
    let mut j = content_start;
    while j < bytes.len() {
        if bytes[j] == raw_quote {
            let mut bs = 0usize;
            let mut p = j;
            while p > content_start && bytes[p - 1] == b'\\' {
                bs += 1;
                p -= 1;
            }
            if bs % 2 == 0 {
                // Unescaped quote (or preceded by even backslashes): closes outer string.
                return j;
            }
            if bs < open_bs {
                // Closes an enclosing escaped string: stop before its escape sequence.
                return j - bs;
            }
            if bs % period == open_bs {
                // Matching closing escaped quote at this nesting level.
                return j + 1;
            }
            // Deeper inner escaped quote: stay inside the value.
        }
        j += 1;
    }
    bytes.len()
}

/// Scans comma-separated `param=value` / `param="value"` pairs starting at `start`.
fn scan_auth_param_pairs_end(bytes: &[u8], start: usize) -> usize {
    let mut cur = start;
    loop {
        let mut p = cur;
        while p < bytes.len() && matches!(bytes[p], b' ' | b'\t') {
            p += 1;
        }
        let key_start = p;
        while p < bytes.len()
            && (bytes[p].is_ascii_alphanumeric() || matches!(bytes[p], b'_' | b'-' | b'*'))
        {
            p += 1;
        }
        if p == key_start {
            break;
        }
        while p < bytes.len() && matches!(bytes[p], b' ' | b'\t') {
            p += 1;
        }
        if bytes.get(p) != Some(&b'=') {
            break;
        }
        let mut v = p + 1;
        while v < bytes.len() && matches!(bytes[v], b' ' | b'\t') {
            v += 1;
        }
        let val_end = if v < bytes.len() && matches!(bytes[v], b'"' | b'\'') {
            scan_quoted_value_end(bytes, v)
        } else if let Some((open_bs, next_v, q)) = consume_escaped_quote(bytes, v) {
            scan_escaped_quoted_value_end(bytes, next_v, q, open_bs)
        } else {
            scan_token_end(bytes, v)
        };
        cur = val_end;
        let mut next = cur;
        while next < bytes.len() && matches!(bytes[next], b' ' | b'\t') {
            next += 1;
        }
        if bytes.get(next) == Some(&b',') {
            cur = next + 1;
            continue;
        }
        break;
    }
    cur
}

fn try_match_url_creds(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    // Must start with an ASCII letter at a word boundary, e.g. `https://user:pass@host`.
    if !is_word_boundary_before(bytes, i) || !bytes[i].is_ascii_alphabetic() {
        return None;
    }
    // Scan scheme: [A-Za-z][A-Za-z0-9+.-]{0,23}://
    let mut j = i + 1;
    let scheme_limit = (i + 24).min(bytes.len());
    while j < scheme_limit
        && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'+' | b'.' | b'-'))
    {
        j += 1;
    }
    if j + 3 > bytes.len() || &bytes[j..j + 3] != b"://" {
        return None;
    }
    let after_scheme = j + 3;
    // Scan bounded userinfo up to 256 bytes for `user:pass@`.
    let scan_limit = (after_scheme + 256).min(bytes.len());
    let mut k = after_scheme;
    let mut saw_colon = false;
    while k < scan_limit {
        let b = bytes[k];
        if b == b'@' {
            if saw_colon && k > after_scheme {
                return Some((after_scheme, k + 1));
            }
            return None;
        }
        if b == b':' {
            saw_colon = true;
        } else if b.is_ascii_whitespace()
            || matches!(b, b'/' | b'?' | b'#' | b'"' | b'\'')
            || is_escaped_delimiter_at(bytes, k)
        {
            return None;
        }
        k += 1;
    }
    None
}

fn try_match_json_secret_field(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    // Matches `"<key>"\s*:\s*"<value>"` starting at `i` where `bytes[i] == b'"'`.
    if bytes.get(i) != Some(&b'"') {
        return None;
    }
    let key_start = i + 1;
    let key_limit = (key_start + 64).min(bytes.len());
    let mut k = key_start;
    while k < key_limit
        && (bytes[k].is_ascii_alphanumeric() || matches!(bytes[k], b'_' | b'-' | b' '))
    {
        k += 1;
    }
    if k == key_start || bytes.get(k) != Some(&b'"') || !is_sensitive_key(&bytes[key_start..k]) {
        return None;
    }
    let mut j = k + 1; // right after closing quote of key
    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
        j += 1;
    }
    if bytes.get(j) != Some(&b':') {
        return None;
    }
    j += 1;
    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
        j += 1;
    }
    if bytes.get(j) != Some(&b'"') {
        return None;
    }
    let val_open_quote = j;
    j += 1;
    while j < bytes.len() {
        if bytes[j] == b'\\' && j + 1 < bytes.len() {
            j += 2;
            continue;
        }
        if bytes[j] == b'"' {
            // Return (prefix_end including opening quote, end including closing quote)
            return Some((val_open_quote + 1, j + 1));
        }
        j += 1;
    }
    // Unterminated JSON string value: redact to end of input.
    Some((val_open_quote + 1, bytes.len()))
}

fn try_match_escaped_json_secret_field(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    // Matches `\"<key>\"\s*:\s*\"<value>\"` and nested `\\\"<key>\\\"\s*:\s*\\\"<value>\\\"`.
    let (open_bs, key_start, quote) = consume_escaped_quote(bytes, i)?;
    if quote != b'"' {
        return None;
    }
    let key_limit = (key_start + 64).min(bytes.len());
    let mut k = key_start;
    while k < key_limit
        && (bytes[k].is_ascii_alphanumeric() || matches!(bytes[k], b'_' | b'-' | b' '))
    {
        k += 1;
    }
    if k == key_start || !is_sensitive_key(&bytes[key_start..k]) {
        return None;
    }
    let (close_bs, mut j, close_quote) = consume_escaped_quote(bytes, k)?;
    if close_quote != b'"' || close_bs != open_bs {
        return None;
    }
    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
        j += 1;
    }
    if bytes.get(j) != Some(&b':') {
        return None;
    }
    j += 1;
    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
        j += 1;
    }
    let (val_bs, val_content_start, val_quote) = consume_escaped_quote(bytes, j)?;
    if val_quote != b'"' || val_bs != open_bs {
        return None;
    }
    Some((
        val_content_start,
        scan_escaped_quoted_value_end(bytes, val_content_start, b'"', val_bs),
    ))
}

fn try_match_kv_secret_field(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    // Matches `key=value`, `key = value`, `key: value`, `{'key': 'value'}`,
    // `key=\"value\"`, `\\\"key\\\":\\\"value\\\"`, etc. at a word boundary.
    if !is_word_boundary_before(bytes, i) || !bytes[i].is_ascii_alphabetic() {
        return None;
    }
    let key_limit = (i + 128).min(bytes.len());
    let mut k = i;
    while k < key_limit && (bytes[k].is_ascii_alphanumeric() || matches!(bytes[k], b'_' | b'-')) {
        k += 1;
    }
    let key = &bytes[i..k];
    if !is_sensitive_key(key) {
        return None;
    }
    let mut sep = k;
    // Skip optional closing quote around the key (e.g. Python dict `{'password': 'X'}`,
    // `\"password\": \"X\"`, or doubly-escaped `\\\"password\\\":\\\"X\\\"`).
    if let Some((_, next_sep, _)) = consume_escaped_quote(bytes, sep) {
        sep = next_sep;
    } else if matches!(bytes.get(sep), Some(b'"' | b'\'')) {
        sep += 1;
    }
    while sep < bytes.len() && matches!(bytes[sep], b' ' | b'\t') {
        sep += 1;
    }
    let sep_byte = *bytes.get(sep)?;
    if sep_byte != b'=' && sep_byte != b':' {
        return None;
    }
    let mut val_start = sep + 1;
    while val_start < bytes.len() && matches!(bytes[val_start], b' ' | b'\t') {
        val_start += 1;
    }
    if val_start >= bytes.len() {
        return None;
    }
    let val_end = if let Some((open_bs, content_start, q)) = consume_escaped_quote(bytes, val_start)
    {
        scan_escaped_quoted_value_end(bytes, content_start, q, open_bs)
    } else if matches!(bytes[val_start], b'"' | b'\'') {
        scan_quoted_value_end(bytes, val_start)
    } else {
        // Consume optional auth scheme (`Bearer`, `Basic`, `Token`, `ApiKey`,
        // `OAuth`, `Digest`, `AWS4-HMAC-SHA256`, or any `<scheme> <credential>`
        // pair for `Authorization`) + whitespace + credential (quoted,
        // unquoted, or comma-separated `param="value"` pairs).
        let mut j = val_start;
        let mut matched_scheme = false;
        for scheme in [
            &b"aws4-hmac-sha256"[..],
            &b"bearer"[..],
            &b"basic"[..],
            &b"token"[..],
            &b"apikey"[..],
            &b"api-key"[..],
            &b"api_key"[..],
            &b"oauth"[..],
            &b"digest"[..],
        ] {
            if starts_with_ignore_ascii_case(&bytes[j..], scheme)
                && matches!(bytes.get(j + scheme.len()), Some(b' ' | b'\t'))
            {
                j += scheme.len();
                while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                    j += 1;
                }
                matched_scheme = true;
                break;
            }
        }
        if !matched_scheme && is_authorization_key(key) {
            let mut s = j;
            while s < bytes.len()
                && (bytes[s].is_ascii_alphanumeric() || matches!(bytes[s], b'-' | b'_'))
            {
                s += 1;
            }
            if s > j && matches!(bytes.get(s), Some(b' ' | b'\t')) {
                j = s;
                while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                    j += 1;
                }
                matched_scheme = true;
            }
        }
        if is_authorization_key(key) {
            let is_bearer_or_basic =
                (starts_with_ignore_ascii_case(&bytes[val_start..], b"bearer")
                    && matches!(bytes.get(val_start + 6), Some(b' ' | b'\t')))
                    || (starts_with_ignore_ascii_case(&bytes[val_start..], b"basic")
                        && matches!(bytes.get(val_start + 5), Some(b' ' | b'\t')));
            if matched_scheme
                && is_bearer_or_basic
                && j < bytes.len()
                && !matches!(bytes[j], b'"' | b'\'')
                && consume_escaped_quote(bytes, j).is_none()
            {
                // Preserve single-token Bearer/Basic boundary for inline key=value
                // logs (e.g. `Authorization: bearer tok url=https://...`).
                let tok_end = scan_token_end(bytes, j);
                let mut after = tok_end;
                while after < bytes.len() && matches!(bytes[after], b' ' | b'\t') {
                    after += 1;
                }
                if bytes[j..tok_end].contains(&b'=')
                    || matches!(bytes.get(after), Some(b'=' | b';' | b','))
                {
                    scan_authorization_value_end(bytes, val_start, j)
                } else {
                    tok_end
                }
            } else {
                // Redact parameterized/quoted/custom Authorization values to the
                // end of the header value so escaped quotes, spaces around `=`,
                // commas, and semicolon-separated parameters never leak.
                scan_authorization_value_end(bytes, val_start, j)
            }
        } else if (starts_with_ignore_ascii_case(&bytes[val_start..], b"aws4-hmac-sha256")
            && matches!(bytes.get(val_start + 16), Some(b' ' | b'\t')))
            || (starts_with_ignore_ascii_case(&bytes[val_start..], b"digest")
                && matches!(bytes.get(val_start + 6), Some(b' ' | b'\t')))
            || (starts_with_ignore_ascii_case(&bytes[val_start..], b"oauth")
                && matches!(bytes.get(val_start + 5), Some(b' ' | b'\t')))
        {
            scan_authorization_value_end(bytes, val_start, j)
        } else if matched_scheme && j < bytes.len() {
            let mut end = if matches!(bytes[j], b'"' | b'\'') {
                scan_quoted_value_end(bytes, j)
            } else if let Some((open_bs, next_j, q)) = consume_escaped_quote(bytes, j) {
                scan_escaped_quoted_value_end(bytes, next_j, q, open_bs)
            } else {
                let pairs_end = scan_auth_param_pairs_end(bytes, j);
                if pairs_end > j {
                    pairs_end
                } else {
                    let tok_end = scan_token_end(bytes, j);
                    let mut after = tok_end;
                    while after < bytes.len() && matches!(bytes[after], b' ' | b'\t') {
                        after += 1;
                    }
                    if bytes.get(after) == Some(&b',') {
                        let more = scan_auth_param_pairs_end(bytes, after + 1);
                        if more > after + 1 { more } else { tok_end }
                    } else {
                        tok_end
                    }
                }
            };
            if end == j {
                end = scan_token_end(bytes, val_start);
            }
            end
        } else if is_cookie_key(key) {
            scan_authorization_value_end(bytes, val_start, val_start)
        } else {
            scan_token_end(bytes, val_start)
        }
    };
    if val_end <= val_start {
        return None;
    }
    Some((val_start, val_end))
}

fn try_match_cookie_header(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    if !is_word_boundary_before(bytes, i) {
        return None;
    }
    let header_len = if starts_with_ignore_ascii_case(&bytes[i..], b"set-cookie:") {
        "set-cookie:".len()
    } else if starts_with_ignore_ascii_case(&bytes[i..], b"cookie:") {
        "cookie:".len()
    } else {
        return None;
    };
    let mut val_start = i + header_len;
    while val_start < bytes.len() && matches!(bytes[val_start], b' ' | b'\t') {
        val_start += 1;
    }
    let val_end = scan_authorization_value_end(bytes, val_start, val_start);
    Some((val_start, val_end))
}

fn is_likely_base64_credential(token: &[u8]) -> bool {
    if token.len() < 12 {
        return false;
    }
    let mut saw_digit = false;
    let mut saw_b64_sym = false;
    let mut saw_lower = false;
    let mut saw_internal_upper = false;
    let mut eq_seen = false;
    let mut eq_count = 0usize;

    for (idx, &b) in token.iter().enumerate() {
        if b == b'=' {
            eq_seen = true;
            eq_count += 1;
            if eq_count > 2 {
                return false;
            }
            saw_b64_sym = true;
            continue;
        }
        if eq_seen {
            // `=` is only valid as trailing base64 padding.
            return false;
        }
        if b.is_ascii_digit() {
            saw_digit = true;
        } else if b == b'+' || b == b'/' {
            saw_b64_sym = true;
        } else if b.is_ascii_lowercase() {
            saw_lower = true;
        } else if b.is_ascii_uppercase() {
            if idx > 0 {
                saw_internal_upper = true;
            }
        } else {
            return false;
        }
    }

    saw_digit || saw_b64_sym || (saw_lower && saw_internal_upper)
}

fn preceded_by_authorization_header(bytes: &[u8], i: usize) -> bool {
    let mut j = i;
    while j > 0 && matches!(bytes[j - 1], b' ' | b'\t') {
        j -= 1;
    }
    let needle = b"authorization:";
    j >= needle.len() && bytes[j - needle.len()..j].eq_ignore_ascii_case(needle)
}

fn try_match_auth_scheme(bytes: &[u8], i: usize) -> Option<usize> {
    if !is_word_boundary_before(bytes, i) {
        return None;
    }
    let (scheme_len, is_basic) = if starts_with_ignore_ascii_case(&bytes[i..], b"bearer") {
        (6, false)
    } else if starts_with_ignore_ascii_case(&bytes[i..], b"basic") {
        (5, true)
    } else {
        return None;
    };
    let mut j = i + scheme_len;
    if !matches!(bytes.get(j), Some(b' ' | b'\t')) {
        return None;
    }
    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
        j += 1;
    }
    let token_end = scan_token_end(bytes, j);
    if token_end <= j {
        return None;
    }
    if is_basic
        && !preceded_by_authorization_header(bytes, i)
        && !is_likely_base64_credential(&bytes[j..token_end])
    {
        return None;
    }
    Some(token_end)
}

const TOKEN_PREFIXES: &[&[u8]] = &[
    b"sk_live_",
    b"sk_test_",
    b"sk-",
    b"xai-",
    b"glpat-",
    b"github_pat_",
    b"ghp_",
    b"gho_",
    b"ghs_",
    b"ghu_",
    b"xoxb-",
    b"xoxp-",
    b"xoxs-",
    b"AIza",
    b"eyJ",
];

fn try_match_aws_access_key(bytes: &[u8], i: usize) -> Option<usize> {
    if !bytes[i..].starts_with(b"AKIA") && !bytes[i..].starts_with(b"ASIA") {
        return None;
    }
    let key_end = i + 20;
    if bytes.len() < key_end {
        return None;
    }
    if !bytes[i + 4..key_end]
        .iter()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return None;
    }
    if let Some(&next) = bytes.get(key_end)
        && next.is_ascii_alphanumeric()
    {
        return None;
    }
    Some(key_end)
}

fn try_match_token_prefix(bytes: &[u8], i: usize) -> Option<usize> {
    if !is_word_boundary_before(bytes, i) {
        return None;
    }
    if let Some(end) = try_match_aws_access_key(bytes, i) {
        return Some(end);
    }
    for prefix in TOKEN_PREFIXES {
        if bytes[i..].starts_with(prefix) {
            let after_prefix = i + prefix.len();
            let end = scan_token_end(bytes, after_prefix);
            return Some(end.max(after_prefix));
        }
    }
    None
}

struct DupDetectValue<'a> {
    dup: &'a mut bool,
}

impl<'de> serde::de::DeserializeSeed<'de> for DupDetectValue<'_> {
    type Value = serde_json::Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for DupDetectValue<'_> {
    type Value = serde_json::Value;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("any valid JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Number(v.into()))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
        Ok(serde_json::Number::from_f64(v)
            .map(serde_json::Value::Number)
            .unwrap_or(serde_json::Value::Null))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(serde_json::Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok(serde_json::Value::String(v))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(serde_json::Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        let mut arr = Vec::new();
        while let Some(elem) = seq.next_element_seed(DupDetectValue { dup: self.dup })? {
            arr.push(elem);
        }
        Ok(serde_json::Value::Array(arr))
    }

    fn visit_map<A>(self, mut map_access: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        let mut map = serde_json::Map::new();
        while let Some(key) = map_access.next_key::<String>()? {
            let val = map_access.next_value_seed(DupDetectValue { dup: self.dup })?;
            if map.contains_key(&key) {
                *self.dup = true;
            }
            map.insert(key, val);
        }
        Ok(serde_json::Value::Object(map))
    }
}

fn parse_json_detect_dups(input: &str) -> Option<(serde_json::Value, bool)> {
    use serde::de::DeserializeSeed;
    let mut dup = false;
    let mut de = serde_json::Deserializer::from_str(input);
    let val = (DupDetectValue { dup: &mut dup })
        .deserialize(&mut de)
        .ok()?;
    de.end().ok()?;
    Some((val, dup))
}

const MAX_JSON_REDACT_DEPTH: usize = 32;

fn redact_json_value(val: &mut serde_json::Value, depth: usize) -> bool {
    if depth >= MAX_JSON_REDACT_DEPTH {
        *val = serde_json::Value::String("[REDACTED]".to_string());
        return true;
    }
    match val {
        serde_json::Value::Object(map) => {
            let mut changed = false;
            let keys_need_redaction = map.keys().any(|k| redact_text_secrets(k) != *k);
            if keys_need_redaction {
                changed = true;
                let old_map = std::mem::take(map);
                let mut new_map = serde_json::Map::with_capacity(old_map.len());
                for (k, mut v) in old_map {
                    let sensitive = is_sensitive_key(k.as_bytes());
                    let is_numeric_count = v.is_number() && is_token_count_key(k.as_bytes());
                    let redacted_k = redact_text_secrets(&k);
                    if sensitive && !is_numeric_count {
                        v = serde_json::Value::String("[REDACTED]".to_string());
                    } else {
                        redact_json_value(&mut v, depth + 1);
                    }
                    new_map.insert(redacted_k, v);
                }
                *map = new_map;
            } else {
                for (k, v) in map.iter_mut() {
                    if is_sensitive_key(k.as_bytes())
                        && !(v.is_number() && is_token_count_key(k.as_bytes()))
                    {
                        if v.as_str() != Some("[REDACTED]") {
                            *v = serde_json::Value::String("[REDACTED]".to_string());
                            changed = true;
                        }
                    } else if redact_json_value(v, depth + 1) {
                        changed = true;
                    }
                }
            }
            changed
        }
        serde_json::Value::Array(arr) => {
            let mut changed = false;
            for item in arr.iter_mut() {
                if redact_json_value(item, depth + 1) {
                    changed = true;
                }
            }
            changed
        }
        serde_json::Value::String(s) => {
            let trimmed = s.trim_start();
            if (trimmed.starts_with('{') || trimmed.starts_with('['))
                && let Some((mut nested, nested_has_dups)) = parse_json_detect_dups(s)
            {
                let nested_changed = redact_json_value(&mut nested, depth + 1);
                if (nested_changed || nested_has_dups)
                    && let Ok(serialised) = serde_json::to_string(&nested)
                {
                    *s = serialised;
                    return true;
                }
                return nested_changed || nested_has_dups;
            }
            let redacted = redact_text_secrets(s);
            if redacted != *s {
                *s = redacted;
                true
            } else {
                false
            }
        }
        _ => false,
    }
}

/// Redacts common credential patterns (bearer/basic tokens, API keys, PEM
/// blocks, cookies, URL credentials, JSON/KV secret fields, JWTs) from
/// diagnostic/telemetry strings.
///
/// When `input` parses as valid JSON, walks the JSON tree recursively to redact
/// sensitive keys, object keys, nested JSON strings, and decoded string values.
/// Clean JSON inputs with no secrets AND no duplicate keys at any depth are
/// returned verbatim to preserve whitespace, key order, and large-integer
/// precision. If any duplicate key is present, the re-serialised deduplicated
/// tree is returned so an earlier duplicate key's secret can never leak. Falls
/// back to a single O(n) text scanner for non-JSON or truncated inputs.
pub fn redact_secrets(input: &str) -> String {
    let trimmed = input.trim_start();
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && let Some((mut val, has_dups)) = parse_json_detect_dups(input)
    {
        let changed = redact_json_value(&mut val, 0);
        if !changed && !has_dups {
            return input.to_string();
        }
        if let Ok(serialised) = serde_json::to_string(&val) {
            return serialised;
        }
    }
    redact_text_secrets(input)
}

fn is_pem_base64_line(line: &str) -> bool {
    let trimmed = line.trim_matches(|c: char| c == ' ' || c == '\t' || c == '\r');
    trimmed.len() >= 4
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

/// Truncates any trailing PEM-like base64 lines already written to `out` when
/// an orphan `-----END ...-----` marker is encountered (its `-----BEGIN` header
/// having been truncated away). Never scans before `floor` (the byte offset
/// after the last redacted PEM marker) so repeated `-----END` markers stay O(n).
fn redact_preceding_pem_body(out: &mut String, floor: usize) {
    let floor = floor.min(out.len());
    let mut cut = out.len();
    // Walk backwards line by line removing contiguous base64 lines.
    loop {
        if cut <= floor {
            break;
        }
        let without_nl = if out.as_bytes()[cut - 1] == b'\n' {
            cut - 1
        } else {
            cut
        };
        if without_nl <= floor {
            break;
        }
        let line_start = out[floor..without_nl]
            .rfind('\n')
            .map_or(floor, |pos| floor + pos + 1);
        let line = &out[line_start..without_nl];
        if is_pem_base64_line(line) {
            cut = line_start;
        } else {
            break;
        }
    }
    out.truncate(cut);
}

fn redact_text_secrets(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut pem_floor = 0usize;

    while i < bytes.len() {
        let b = bytes[i];

        // Fast-path non-trigger bytes (whitespace, punctuation, digits, etc.)
        if b < 0x80 && !b.is_ascii_alphabetic() && b != b'-' && b != b'"' && b != b'\\' {
            out.push(b as char);
            i += 1;
            continue;
        }

        // 1. PEM blocks (`-----BEGIN ... PRIVATE KEY-----` or orphan `-----END ...-----` after truncation)
        if b == b'-' {
            if bytes[i..].starts_with(b"-----BEGIN ") {
                out.push_str("[REDACTED_PEM]");
                pem_floor = out.len();
                if let Some(end_rel) = input[i..].find("-----END ") {
                    let end_start = i + end_rel;
                    if let Some(nl_rel) = input[end_start..].find('\n') {
                        i = end_start + nl_rel + 1;
                    } else {
                        i = bytes.len();
                    }
                } else {
                    i = bytes.len();
                }
                continue;
            }
            if bytes[i..].starts_with(b"-----END ") {
                redact_preceding_pem_body(&mut out, pem_floor);
                out.push_str("[REDACTED_PEM]");
                pem_floor = out.len();
                if let Some(nl_rel) = input[i..].find('\n') {
                    i += nl_rel + 1;
                } else {
                    i = bytes.len();
                }
                continue;
            }
            out.push('-');
            i += 1;
            continue;
        }

        // 2. JSON secret fields (`"password": "..."`, `"api_key": "..."`, etc.)
        if b == b'"' {
            if let Some((val_content_start, after_closing_quote)) =
                try_match_json_secret_field(bytes, i)
            {
                out.push_str(&input[i..val_content_start]);
                out.push_str("[REDACTED]");
                if after_closing_quote <= bytes.len()
                    && after_closing_quote > val_content_start
                    && bytes[after_closing_quote - 1] == b'"'
                {
                    out.push('"');
                }
                i = after_closing_quote;
                continue;
            }
            out.push('"');
            i += 1;
            continue;
        }

        // 2b. Escaped JSON secret fields (`\"password\":\"...\"`, `\\\"password\\\":\\\"...\\\"`)
        // Count each contiguous backslash run once so scanning stays strictly O(n).
        if b == b'\\' {
            let mut run_end = i;
            while run_end < bytes.len() && bytes[run_end] == b'\\' {
                run_end += 1;
            }
            let run_len = run_end - i;
            if run_len % 2 == 1
                && bytes.get(run_end) == Some(&b'"')
                && let Some((val_content_start, after_closing_quote)) =
                    try_match_escaped_json_secret_field(bytes, i)
            {
                out.push_str(&input[i..val_content_start]);
                out.push_str("[REDACTED]");
                if after_closing_quote > val_content_start + run_len
                    && bytes.get(after_closing_quote - 1) == Some(&b'"')
                    && bytes[after_closing_quote - 1 - run_len..after_closing_quote - 1]
                        .iter()
                        .all(|&c| c == b'\\')
                {
                    out.push_str(&input[after_closing_quote - 1 - run_len..after_closing_quote]);
                }
                i = after_closing_quote;
                continue;
            }
            out.push_str(&input[i..run_end]);
            i = run_end;
            continue;
        }

        // All remaining patterns require a word boundary before `i` and ASCII alpha start.
        if b.is_ascii_alphabetic() && is_word_boundary_before(bytes, i) {
            // 3. Token prefixes (`sk-`, `sk_live_`, `glpat-`, `ghp_`, `AIza`, `eyJ`, etc.)
            if matches!(b, b's' | b'g' | b'x' | b'A' | b'e')
                && let Some(end) = try_match_token_prefix(bytes, i)
            {
                out.push_str("[REDACTED]");
                i = end;
                continue;
            }

            // 4. Case-insensitive Bearer / Basic auth with 1+ horizontal whitespace
            if matches!(b, b'b' | b'B')
                && let Some(end) = try_match_auth_scheme(bytes, i)
            {
                out.push_str("[REDACTED]");
                i = end;
                continue;
            }

            // 5. HTTP Cookie / Set-Cookie headers
            if matches!(b, b'c' | b'C' | b's' | b'S')
                && let Some((val_start, val_end)) = try_match_cookie_header(bytes, i)
            {
                out.push_str(&input[i..val_start]);
                out.push_str("[REDACTED]");
                i = val_end;
                continue;
            }

            // 6. Key=value and Key: value secret fields (`password=...`, `password: ...`,
            //    `X-Api-Key: ...`, `AWS_SECRET_ACCESS_KEY=...`, `Authorization: ...`, etc.)
            if let Some((val_start, val_end)) = try_match_kv_secret_field(bytes, i) {
                out.push_str(&input[i..val_start]);
                out.push_str("[REDACTED]");
                i = val_end;
                continue;
            }

            // 7. URL credentials (`scheme://user:pass@host`)
            if let Some((after_scheme, after_at)) = try_match_url_creds(bytes, i) {
                out.push_str(&input[i..after_scheme]);
                out.push_str("[REDACTED]@");
                i = after_at;
                continue;
            }
        }

        // Default: copy next ASCII byte or UTF-8 character verbatim.
        if b < 0x80 {
            out.push(b as char);
            i += 1;
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }

    out
}

/// Truncates `input` to `max_input_bytes` BEFORE running O(n) secret redaction,
/// then truncates the redacted output to `max_output_chars` Unicode scalar values.
pub fn redact_and_bound_chars(
    input: &str,
    max_input_bytes: usize,
    max_output_chars: usize,
) -> (String, bool) {
    let (pre_capped, pre_trunc) = truncate_utf8_bytes(input, max_input_bytes);
    let redacted = redact_secrets(&pre_capped);
    let (bounded, post_trunc) = truncate_utf8_chars(&redacted, max_output_chars);
    (bounded, pre_trunc || post_trunc)
}

/// Truncates `input` to `max_input_bytes` BEFORE running O(n) secret redaction,
/// then truncates the redacted output to `max_output_bytes` UTF-8 bytes.
pub fn redact_and_bound_bytes(
    input: &str,
    max_input_bytes: usize,
    max_output_bytes: usize,
) -> (String, bool) {
    let (pre_capped, pre_trunc) = truncate_utf8_bytes(input, max_input_bytes);
    let redacted = redact_secrets(&pre_capped);
    let (bounded, post_trunc) = truncate_utf8_bytes(&redacted, max_output_bytes);
    (bounded, pre_trunc || post_trunc)
}

/// Validates a [`FailureEnvelopeV1`] against all v1 schema and cross-field invariants.
pub fn validate_failure_envelope(env: &FailureEnvelopeV1) -> Result<(), ValidationError> {
    let mut v = Vec::new();
    if env.schema_version != FAILURE_ENVELOPE_SCHEMA_VERSION {
        v.push(format!(
            "schemaVersion must equal '{FAILURE_ENVELOPE_SCHEMA_VERSION}'"
        ));
    }
    if let Some(sig) = &env.signal
        && (!is_non_empty(sig) || sig.chars().count() > 64)
    {
        v.push("signal must be null or a non-empty string <= 64 chars".to_string());
    }
    if let Some(status) = env.http_status
        && !(100..=599).contains(&status)
    {
        v.push("httpStatus must be null or an integer in 100..=599".to_string());
    }
    if let Some(reset_at) = &env.reset_at
        && !is_valid_rfc3339(reset_at)
    {
        v.push("resetAt must be null or a valid RFC 3339 date-time string".to_string());
    }
    if !is_non_empty(&env.reason) || env.reason.chars().count() > 8192 {
        v.push("reason must be a non-empty non-whitespace string <= 8192 chars".to_string());
    }
    if let Some(stderr) = &env.bounded_stderr
        && stderr.chars().count() > MAX_BOUNDED_STDERR_CHARS
    {
        v.push(format!(
            "boundedStderr must be <= {MAX_BOUNDED_STDERR_CHARS} chars"
        ));
    }

    // Cross-field invariants
    if env.category == FailureCategory::LaunchFailure
        && env.stage == FailureStage::PreStart
        && env.exit_code == Some(64)
    {
        if env.origin != FailureOrigin::Launcher {
            v.push(
                "launch_failure at pre_start with exitCode == 64 requires origin == 'launcher'"
                    .to_string(),
            );
        }
        if env.turn_accepted {
            v.push(
                "launch_failure at pre_start with exitCode == 64 requires turnAccepted == false"
                    .to_string(),
            );
        }
    }
    if env.category == FailureCategory::UnknownStartOutcome && env.retryable {
        v.push("unknown_start_outcome requires retryable == false".to_string());
    }

    ValidationError::finish(v)
}

/// Validates an [`AcpNormalisedEventV1`] against all v1 schema and cross-field invariants.
pub fn validate_acp_normalised_event(event: &AcpNormalisedEventV1) -> Result<(), ValidationError> {
    let mut v = Vec::new();
    if event.schema_version != ACP_NORMALISED_EVENT_SCHEMA_VERSION {
        v.push(format!(
            "schemaVersion must equal '{ACP_NORMALISED_EVENT_SCHEMA_VERSION}'"
        ));
    }
    if !is_non_empty(&event.event_id) || event.event_id.chars().count() > 256 {
        v.push("eventId must be a non-empty string <= 256 chars".to_string());
    }
    if !is_non_empty(&event.session_id) || event.session_id.chars().count() > 256 {
        v.push("sessionId must be a non-empty string <= 256 chars".to_string());
    }
    if let Some(turn_id) = &event.turn_id
        && (!is_non_empty(turn_id) || turn_id.chars().count() > 256)
    {
        v.push("turnId must be null or a non-empty string <= 256 chars".to_string());
    }
    if !is_valid_rfc3339(&event.occurred_at) {
        v.push("occurredAt must be a valid RFC 3339 date-time string".to_string());
    }
    if !is_non_empty(&event.harness_name) || event.harness_name.chars().count() > 128 {
        v.push("harnessName must be a non-empty string <= 128 chars".to_string());
    }
    if let Some(payload) = &event.payload {
        if payload.len() > MAX_BOUNDED_PAYLOAD_BYTES {
            v.push(format!(
                "payload must be <= {MAX_BOUNDED_PAYLOAD_BYTES} UTF-8 bytes"
            ));
        }
    } else if event.payload_truncated {
        v.push("payloadTruncated must be false when payload is null".to_string());
    }

    match (event.event_kind, &event.failure) {
        (AcpEventKind::TurnFailure, Some(failure)) => {
            if let Err(err) = validate_failure_envelope(failure) {
                for msg in err.violations {
                    v.push(format!("failure: {msg}"));
                }
            }
        }
        (AcpEventKind::TurnFailure, None) => {
            v.push("turn.failure requires non-null failure envelope".to_string());
        }
        (_, Some(_)) => {
            v.push("non-failure eventKind requires failure to be null".to_string());
        }
        (_, None) => {}
    }

    let validate_telemetry = |t: &crate::types::VendorTelemetryV1, v: &mut Vec<String>| {
        if !is_non_empty(&t.vendor_prefix) || t.vendor_prefix.chars().count() > 128 {
            v.push("telemetry.vendorPrefix must be non-empty <= 128 chars".to_string());
        }
        if !is_non_empty(&t.frame_type) || t.frame_type.chars().count() > 128 {
            v.push("telemetry.frameType must be non-empty <= 128 chars".to_string());
        }
        if !is_non_empty(&t.reason) || t.reason.chars().count() > 1024 {
            v.push("telemetry.reason must be non-empty <= 1024 chars".to_string());
        }
        if let Some(verr) = &t.validation_error
            && (!is_non_empty(verr) || verr.chars().count() > 2048)
        {
            v.push("telemetry.validationError must be null or non-empty <= 2048 chars".to_string());
        }
        if !is_non_empty(&t.harness_name) || t.harness_name.chars().count() > 128 {
            v.push("telemetry.harnessName must be non-empty <= 128 chars".to_string());
        }
        if !is_non_empty(&t.session_id) || t.session_id.chars().count() > 256 {
            v.push("telemetry.sessionId must be non-empty <= 256 chars".to_string());
        }
        if t.byte_size > 1_073_741_824 {
            v.push("telemetry.byteSize must be <= 1073741824".to_string());
        }
    };

    if matches!(
        event.event_kind,
        AcpEventKind::VendorExtensionUnrecognised | AcpEventKind::VendorExtensionMalformed
    ) {
        match &event.telemetry {
            None => v.push("vendor extension event requires telemetry object".to_string()),
            Some(t) => {
                validate_telemetry(t, &mut v);
                if event.event_kind == AcpEventKind::VendorExtensionMalformed
                    && t.validation_error.is_none()
                {
                    v.push(
                        "vendor.extension.malformed requires non-null telemetry.validationError"
                            .to_string(),
                    );
                }
            }
        }
    } else if let Some(t) = &event.telemetry {
        validate_telemetry(t, &mut v);
    }

    ValidationError::finish(v)
}

/// Validates a [`VendorExtensionDisplayV1`] policy against all v1 invariants.
pub fn validate_vendor_extension_display(
    policy: &VendorExtensionDisplayV1,
) -> Result<(), ValidationError> {
    let mut v = Vec::new();
    if policy.schema_version != VENDOR_EXTENSION_DISPLAY_SCHEMA_VERSION {
        v.push(format!(
            "schemaVersion must equal '{VENDOR_EXTENSION_DISPLAY_SCHEMA_VERSION}'"
        ));
    }
    if policy.visibility_rules.pending_question != "always_visible" {
        v.push("visibilityRules.pending_question must equal 'always_visible'".to_string());
    }
    if policy.visibility_rules.terminal_failure != "always_visible" {
        v.push("visibilityRules.terminal_failure must equal 'always_visible'".to_string());
    }
    match policy.vendor_extension_display_mode {
        VendorExtensionDisplayMode::Hidden => {
            if policy.visibility_rules.vendor_extensions_in_progress
                != ExtensionVisibilityState::Hidden
                || policy.visibility_rules.vendor_extensions_after_done
                    != ExtensionVisibilityState::Hidden
            {
                v.push(
                    "hidden mode requires vendor_extensions_in_progress and vendor_extensions_after_done to be 'hidden'"
                        .to_string(),
                );
            }
        }
        VendorExtensionDisplayMode::CollapsedAfterDone => {
            if policy.visibility_rules.vendor_extensions_after_done
                != ExtensionVisibilityState::Collapsed
            {
                v.push(
                    "collapsed_after_done mode requires vendor_extensions_after_done to be 'collapsed'"
                        .to_string(),
                );
            }
        }
        VendorExtensionDisplayMode::Expanded => {
            if policy.visibility_rules.vendor_extensions_in_progress
                != ExtensionVisibilityState::Expanded
                || policy.visibility_rules.vendor_extensions_after_done
                    != ExtensionVisibilityState::Expanded
            {
                v.push(
                    "expanded mode requires vendor_extensions_in_progress and vendor_extensions_after_done to be 'expanded'"
                        .to_string(),
                );
            }
        }
    }

    ValidationError::finish(v)
}
