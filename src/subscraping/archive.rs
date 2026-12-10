//! Percent-decoding of archive URLs before extraction, ported from
//! `internal/archive/decode.go`.

/// Decodes up to three layers of URL encoding, then blanks any `%`-escape
/// that could not be decoded together with the hostname bytes after it, so a
/// literal `%2e` never glues two labels together.
pub fn decode_line(line: &str) -> String {
    let mut line = line.to_string();
    for _ in 0..3 {
        let decoded = decode_layer(&line);
        if decoded == line {
            break;
        }
        line = decoded;
    }
    if !line.contains('%') {
        return line;
    }
    let mut b = line.into_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            b[i] = b' ';
            while i + 1 < b.len() && hostname_byte(b[i + 1]) {
                i += 1;
                b[i] = b' ';
            }
        }
        i += 1;
    }
    String::from_utf8_lossy(&b).into_owned()
}

fn decode_layer(line: &str) -> String {
    if !line.contains(['%', '+']) {
        return line.to_string();
    }
    let s = line.as_bytes();
    let mut b = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'+' => b.push(b' '),
            b'%' if i + 2 < s.len() => match (unhex(s[i + 1]), unhex(s[i + 2])) {
                (Some(h), Some(l)) => {
                    b.push(h << 4 | l);
                    i += 2;
                }
                _ => b.extend_from_slice(b"%_"),
            },
            b'%' => b.extend_from_slice(b"%_"),
            c => b.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&b).into_owned()
}

fn unhex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hostname_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'*' | b'_' | b'.' | b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_layers() {
        assert_eq!(decode_line("http://a.example.com/%3Fx%3Db"), "http://a.example.com/?x=b");
        assert_eq!(decode_line("%252Fwww.example.com"), "/www.example.com");
    }
}
