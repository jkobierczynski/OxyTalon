//! Sample raw messages shared by both prototypes. Written as byte-string
//! escapes so git's line-ending handling cannot change them.

pub struct Sample {
    pub name: &'static str,
    pub bytes: &'static [u8],
}

pub const REQUESTS: &[Sample] = &[
    Sample {
        name: "GET, CRLF",
        bytes: b"GET /api/v1/users/42?expand=roles HTTP/1.1\r\n\
Host: api.example.com\r\n\
User-Agent: OxyTalon/0.1\r\n\
Accept: application/json\r\n\
Cookie: session=8f2c1e9a; theme=dark\r\n\
Connection: keep-alive\r\n\
\r\n",
    },
    Sample {
        name: "bare LF, odd spacing",
        // Double space after the method, trailing spaces, no space after a
        // colon, a tab before a value, an obs-fold line, LF-only endings
        // mixed with one CRLF, a NUL and a DEL in the body.
        bytes: b"POST  /login?next=%2Fadmin   HTTP/1.1\n\
Host:auth.example.com  \n\
Content-Type:\tapplication/x-www-form-urlencoded\n\
X-Folded: first part\r\n \tsecond part\n\
Content-Length: 29\n\
\n\
user=admin&pass=hunter2\x00&x=\x7f\n",
    },
    Sample {
        name: "binary body",
        bytes: b"PUT /uploads/avatar.png HTTP/1.1\r\n\
Host: uploads.example.com\r\n\
Content-Type: image/png\r\n\
Content-Length: 64\r\n\
\r\n\
\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x10\x00\x00\x00\x10\x08\x06\x00\x00\x00\x1f\xf3\xffa\
\x00\x00\x00\x04gAMA\x00\x00\xb1\x8f\x0b\xfca\x05\xfe\xed\xfa\xce\x80\x7f\xc3\xa9\x1b[0m\t\x00\xff",
    },
];

/// Two responses to the same request as two different users, for the diff.
pub const RESPONSE_A: &[u8] = b"HTTP/1.1 200 OK\r\n\
Date: Thu, 03 Dec 2026 10:15:02 GMT\r\n\
Content-Type: application/json\r\n\
Content-Length: 193\r\n\
Set-Cookie: session=8f2c1e9a; HttpOnly; Secure\r\n\
Cache-Control: no-store\r\n\
X-Request-Id: 7d0c2b\r\n\
\r\n\
{\n\
\x20\x20\"id\": 42,\n\
\x20\x20\"name\": \"Alice Example\",\n\
\x20\x20\"email\": \"alice@example.com\",\n\
\x20\x20\"roles\": [\n\
\x20\x20\x20\x20\"user\"\n\
  ],\n\
\x20\x20\"plan\": \"free\",\n\
\x20\x20\"last_login\": \"2026-12-02T18:40:11Z\",\n\
\x20\x20\"mfa\": true,\n\
\x20\x20\"api_key\": null\n\
}\n";

pub const RESPONSE_B: &[u8] = b"HTTP/1.1 200 OK\r\n\
Date: Thu, 03 Dec 2026 10:15:09 GMT\r\n\
Content-Type: application/json\r\n\
Content-Length: 209\r\n\
Set-Cookie: session=0b77d4e1; HttpOnly\r\n\
Cache-Control: no-store\r\n\
X-Debug: worker-3\n\
X-Request-Id: 7d0c3f\r\n\
\r\n\
{\n\
\x20\x20\"id\": 42,\n\
\x20\x20\"name\": \"Alice Example\",\n\
\x20\x20\"email\": \"alice@example.com\",\n\
\x20\x20\"roles\": [\n\
\x20\x20\x20\x20\"user\",\n\
\x20\x20\x20\x20\"admin\"\n\
  ],\n\
\x20\x20\"plan\": \"free\",\n\
\x20\x20\"last_login\": \"2026-12-02T18:40:11Z\",\n\
\x20\x20\"api_key\": \"sk_live_51Hc\\u0000Zt\"\n\
}\n";

/// A request with a JSON body of about `kib` KiB, for the editor stress test.
pub fn large_request(kib: usize) -> Vec<u8> {
    let mut body = b"[\n".to_vec();
    let mut i = 0;
    while body.len() < kib * 1024 {
        let line = format!(
            "  {{\"id\": {i}, \"name\": \"item-{i}\", \"tags\": [\"a\", \"b\"], \"price\": {}.{:02}}},\n",
            i * 7 % 1000,
            i % 100
        );
        body.extend_from_slice(line.as_bytes());
        i += 1;
    }
    body.extend_from_slice(b"  null\n]\n");
    let mut out = format!(
        "POST /api/v2/import HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend(body);
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn content_lengths_match() {
        let mut all: Vec<&[u8]> = super::REQUESTS.iter().map(|s| s.bytes).collect();
        all.extend([super::RESPONSE_A, super::RESPONSE_B]);
        for msg in all {
            let split = msg
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map(|p| p + 4)
                .or_else(|| msg.windows(2).position(|w| w == b"\n\n").map(|p| p + 2))
                .unwrap();
            let head = String::from_utf8_lossy(&msg[..split]);
            let len: Option<usize> = head
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length:"))
                .map(|v| v.trim().parse().unwrap());
            if let Some(len) = len {
                assert_eq!(len, msg.len() - split, "{head}");
            }
        }
    }
}
