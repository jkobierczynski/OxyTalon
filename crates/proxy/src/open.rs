//! Links that open a stored message in a browser: `http://oxytalon/open/ID`,
//! asked of the proxy itself (like the CA page) by a browser that uses it.
//! The engine knows what an id stands for; the proxy only redirects the
//! browser to the address the message belongs to. Served to loopback
//! clients only, never recorded and never sent on.

use crate::ca_page::plain;

/// Where the links live on the proxy's own name.
pub const OPEN_PATH: &str = "/open/";

/// The engine's side of the links.
pub trait OpenLinks: Send + Sync + 'static {
    /// A browser followed the link `id`: the address to send it to, or `None`
    /// when there is no such link (any more).
    fn follow(&self, id: &str) -> Option<String>;
}

/// The whole answer to `method path` below [`OPEN_PATH`].
pub(crate) fn respond(method: &str, path: &str, links: &dyn OpenLinks, loopback: bool) -> Vec<u8> {
    if !loopback {
        return plain(
            403,
            "Forbidden",
            "OxyTalon: links to stored messages are for loopback clients only\n",
        );
    }
    if !method.eq_ignore_ascii_case("GET") {
        return plain(405, "Method Not Allowed", "OxyTalon: use GET\n");
    }
    let id = path.strip_prefix(OPEN_PATH).unwrap_or_default();
    let url = links.follow(id).filter(|u| {
        // It goes into a header: nothing that could end the line.
        u.bytes().all(|b| b.is_ascii_graphic())
    });
    match url {
        Some(url) => format!(
            "HTTP/1.1 302 Found\r\nLocation: {url}\r\nCache-Control: no-store\r\n\
             Referrer-Policy: no-referrer\r\nX-OxyTalon: open\r\nContent-Length: 0\r\n\
             Connection: close\r\n\r\n"
        )
        .into_bytes(),
        None => plain(
            404,
            "Not Found",
            "OxyTalon: this link is no longer valid; open the message from OxyTalon again\n",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct One(&'static str);

    impl OpenLinks for One {
        fn follow(&self, id: &str) -> Option<String> {
            (id == "abc").then(|| self.0.to_string())
        }
    }

    #[test]
    fn a_link_redirects_loopback_clients_only() {
        let ask = |method: &str, path: &str, to: &'static str, loopback: bool| {
            String::from_utf8(respond(method, path, &One(to), loopback)).unwrap()
        };
        let to = "https://shop.example/a?b=1";
        let r = ask("GET", "/open/abc", to, true);
        assert!(r.starts_with("HTTP/1.1 302 Found\r\n"), "{r}");
        assert!(r.contains(&format!("\r\nLocation: {to}\r\n")), "{r}");
        assert!(ask("GET", "/open/abc", to, false).starts_with("HTTP/1.1 403"));
        assert!(ask("GET", "/open/other", to, true).starts_with("HTTP/1.1 404"));
        assert!(ask("POST", "/open/abc", to, true).starts_with("HTTP/1.1 405"));
        let bad = "https://shop.example/\r\nSet-Cookie: a=b";
        assert!(ask("GET", "/open/abc", bad, true).starts_with("HTTP/1.1 404"));
    }
}
