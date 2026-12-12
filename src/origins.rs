use std::collections::BTreeSet;

pub const MAX_ORIGINS: usize = 100;
pub const PATH: &str = "/.well-known/ii-alternative-origins";

pub fn parse(origins: Vec<String>) -> Result<Vec<String>, &'static str> {
    if origins.len() > MAX_ORIGINS {
        return Err("alternative origins");
    }
    let mut seen = BTreeSet::new();
    for origin in &origins {
        if !is_https_origin(origin) || !seen.insert(origin.as_str()) {
            return Err("alternative origins");
        }
    }
    Ok(origins)
}

pub fn body(origins: &[String]) -> Vec<u8> {
    let mut out = b"{\"alternativeOrigins\":[".to_vec();
    for (index, origin) in origins.iter().enumerate() {
        if index > 0 {
            out.push(b',');
        }
        out.push(b'"');
        out.extend(origin.as_bytes());
        out.push(b'"');
    }
    out.extend(b"]}");
    out
}

fn is_https_origin(origin: &str) -> bool {
    let Some(host) = origin.strip_prefix("https://") else {
        return false;
    };
    !host.is_empty()
        && host.len() <= 200
        && host.bytes().all(|byte| {
            byte.is_ascii_graphic()
                && !matches!(
                    byte,
                    b'/' | b'?' | b'#' | b'@' | b'"' | b'\\' | b' ' | b'[' | b']'
                )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_are_stored_exactly_and_bounded() {
        let origins = parse(vec![
            "https://app.example".to_string(),
            "https://www.example:8443".to_string(),
        ])
        .unwrap();
        assert_eq!(
            body(&origins),
            br#"{"alternativeOrigins":["https://app.example","https://www.example:8443"]}"#
        );
        assert_eq!(body(&[]), br#"{"alternativeOrigins":[]}"#);
        assert!(parse(vec!["https://app.example/".to_string()]).is_err());
        assert!(parse(vec!["http://app.example".to_string()]).is_err());
        assert!(parse(vec![
            "https://app.example".to_string(),
            "https://app.example".to_string()
        ])
        .is_err());
        let many: Vec<_> = (0..MAX_ORIGINS)
            .map(|index| format!("https://a{index}.example"))
            .collect();
        assert_eq!(parse(many).unwrap().len(), MAX_ORIGINS);
        let too_many: Vec<_> = (0..=MAX_ORIGINS)
            .map(|index| format!("https://b{index}.example"))
            .collect();
        assert!(parse(too_many).is_err());
    }
}
