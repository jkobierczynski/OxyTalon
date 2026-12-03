//! Parse a target given on the command line: `host`, `host:port`, `[v6]:port`
//! or a URL (`https://user@host:8443/path?q`).

use oxytalon_model::Error;

#[derive(Debug, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
    /// Present only when a URL was given.
    pub path: Option<String>,
}

pub fn parse(input: &str, port_override: Option<u16>) -> Result<Target, Error> {
    let bad = |why: &str| Error::invalid(format!("invalid target {input:?}: {why}"));
    let (default_port, rest, is_url) = match input.split_once("://") {
        Some((scheme, rest)) => {
            let port = match scheme.to_ascii_lowercase().as_str() {
                "http" | "ws" => 80,
                "https" | "wss" => 443,
                _ => return Err(bad("scheme must be http, https, ws or wss")),
            };
            (port, rest, true)
        }
        None => (443, input, false),
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let authority = authority.rsplit_once('@').map_or(authority, |(_, a)| a);
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, after) = v6.split_once(']').ok_or_else(|| bad("unclosed ["))?;
        (h, after.strip_prefix(':'))
    } else if authority.matches(':').count() == 1 {
        let (h, p) = authority.split_once(':').expect("one colon");
        (h, Some(p))
    } else {
        (authority, None)
    };
    if host.is_empty() {
        return Err(bad("no host"));
    }
    let port = match (port_override, port) {
        (Some(p), _) => p,
        (None, Some(p)) => p
            .parse()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| bad("bad port"))?,
        (None, None) => default_port,
    };
    let path = is_url.then(|| {
        if tail.is_empty() || !tail.starts_with('/') {
            format!("/{tail}")
        } else {
            tail.to_string()
        }
    });
    if !is_url && !tail.is_empty() {
        return Err(bad("a path needs a URL with a scheme"));
    }
    Ok(Target {
        host: host.to_string(),
        port,
        path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(host: &str, port: u16, path: Option<&str>) -> Target {
        Target {
            host: host.into(),
            port,
            path: path.map(Into::into),
        }
    }

    #[test]
    fn forms() {
        assert_eq!(
            parse("example.com", None).unwrap(),
            t("example.com", 443, None)
        );
        assert_eq!(
            parse("example.com:8080", None).unwrap(),
            t("example.com", 8080, None)
        );
        assert_eq!(parse("[::1]:8080", None).unwrap(), t("::1", 8080, None));
        assert_eq!(parse("::1", None).unwrap(), t("::1", 443, None));
        assert_eq!(
            parse("http://u:p@a.test/x?y", None).unwrap(),
            t("a.test", 80, Some("/x?y"))
        );
        assert_eq!(
            parse("https://a.test", Some(9)).unwrap(),
            t("a.test", 9, Some("/"))
        );
        assert!(parse("ftp://a.test", None).is_err());
        assert!(parse("a.test:0", None).is_err());
        assert!(parse("a.test/path", None).is_err());
    }
}
