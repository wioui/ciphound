//! Terraform: the TLS policy of a load balancer, and the lowest version of a service.

use super::{Reading, VERSIONS, code_of};
use crate::model::{Role, Seen, Service};

/// A listener of AWS while its block is read.
struct Listener {
    line: usize,
    written: String,
    depth: usize,
    is_https: bool,
    has_policy: bool,
}

pub(super) fn read(name: &str, text: &str) -> Option<Seen> {
    let mut reading = Reading::new(name);
    let mut listener: Option<Listener> = None;
    for (index, line) in text.lines().enumerate() {
        let (at, code) = (index + 1, code_of(line));
        if code.starts_with("//") {
            continue;
        }
        if code.starts_with("resource")
            && (code.contains("\"aws_lb_listener\"") || code.contains("\"aws_alb_listener\""))
        {
            listener = Some(Listener {
                line: at,
                written: code.to_owned(),
                depth: 0,
                is_https: false,
                has_policy: false,
            });
        }
        let (key, value) = code.split_once('=').unwrap_or(("", ""));
        let (key, value) = (key.trim(), value.trim());
        let quoted = value
            .strip_prefix('"')
            .and_then(|rest| rest.split('"').next());
        match key {
            "ssl_policy" => match quoted {
                Some(policy) if !policy.contains('$') => {
                    self::policy(&mut reading, at, code, policy)
                }
                _ => reading.doubt(at, "a variable or another resource names the TLS policy"),
            },
            "minimum_protocol_version" | "min_tls_version" => match quoted {
                Some(low) if !low.contains('$') => {
                    // "TLSv1.2_2021" of CloudFront, "TLS_1_2" of Google.
                    let low = low.split("_20").next().unwrap_or(low);
                    reading.versions(at, code, &low.replace("TLS_", "TLS"), "1.3");
                }
                _ => reading.doubt(at, "a variable names the lowest version of TLS"),
            },
            _ => {}
        }
        if let Some(found) = &mut listener {
            found.has_policy |= key == "ssl_policy";
            found.is_https |= key == "protocol" && quoted == Some("HTTPS");
            found.depth += code.matches('{').count();
            let closed = code.matches('}').count();
            found.depth = found.depth.saturating_sub(closed);
            if found.depth == 0 && closed > 0 {
                if found.is_https && !found.has_policy {
                    // Without the line, AWS uses ELBSecurityPolicy-2016-08.
                    for version in &VERSIONS[1..4] {
                        reading.write(found.line, &found.written, version, Role::Protocol);
                    }
                }
                listener = None;
            }
        }
    }
    reading.seen("Terraform", Service::Tls)
}

/// The versions of a policy of AWS, by its name.
fn policy(reading: &mut Reading<'_>, at: usize, code: &str, name: &str) {
    let has = |part: &str| name.contains(part);
    let (low, high) = if !has("ELBSecurityPolicy") {
        return reading.doubt(at, "ciphound does not know this TLS policy");
    } else if has("TLS13-1-3") {
        ("1.3", "1.3")
    } else if has("TLS13-1-2") {
        ("1.2", "1.3")
    } else if has("TLS13-1-1") {
        ("1.1", "1.3")
    } else if has("TLS13-1-0") {
        ("1.0", "1.3")
    } else if has("TLS-1-2") || has("FS-1-2") {
        ("1.2", "1.2")
    } else if has("TLS-1-1") || has("FS-1-1") {
        ("1.1", "1.2")
    } else if has("TLS-1-0") || has("2016-08") || has("2015-05") || has("FS-2018-06") {
        ("1.0", "1.2")
    } else {
        return reading.doubt(at, "ciphound does not know this TLS policy");
    };
    reading.versions(at, code, low, high);
    if has("-PQ-") {
        reading.write(at, code, "X25519MLKEM768", Role::KeyExchange);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_policy_counts() {
        let listener = |extra: &str| {
            let text = format!(
                "resource \"aws_lb_listener\" \"a\" {{\n  protocol = \"HTTPS\"\n{extra}\n  default_action {{\n  }}\n}}\n"
            );
            let seen = read("main.tf", &text)?;
            let uses = seen.uses.iter();
            Some(
                uses.map(|found| (found.place.line, found.algorithm.clone()))
                    .collect::<Vec<_>>(),
            )
        };
        let missing = listener("").unwrap_or_default();
        assert_eq!(missing.len(), 3);
        assert_eq!(missing[0], (1, "TLS 1.0".to_owned()));
        let written = listener("  ssl_policy = \"ELBSecurityPolicy-TLS13-1-2-2021-06\"");
        assert_eq!(written.map(|uses| uses.len()), Some(2));
    }
}
