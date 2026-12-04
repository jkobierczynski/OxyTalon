//! A minimal, read-only reader for SQLite database files held in memory: just
//! enough to list a table's rows (header, `sqlite_master`, table b-trees,
//! overflow pages, records). The SVN rule uses it on a `wc.db` the server
//! sent, so it never touches the file system, every offset and length is
//! checked, and page visits are capped. Written for OxyTalon from the SQLite
//! file format documentation (https://www.sqlite.org/fileformat2.html).

/// One column value of a record.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Value {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl Value {
    pub(crate) fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(s) => Some(s),
            _ => None,
        }
    }

    pub(crate) fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            _ => None,
        }
    }
}

/// The most pages one walk may visit (a loop in a hostile file ends here).
const MAX_PAGES: usize = 200_000;
/// The deepest b-tree walked.
const MAX_DEPTH: usize = 32;
/// The largest record payload read.
const MAX_PAYLOAD: usize = 4 << 20;

pub(crate) struct Db<'a> {
    data: &'a [u8],
    page_size: usize,
    usable: usize,
}

fn be16(b: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?) as usize)
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// SQLite's big-endian varint: (value, bytes used).
fn varint(b: &[u8], at: usize) -> Option<(u64, usize)> {
    let mut v = 0u64;
    for i in 0..9 {
        let byte = *b.get(at + i)?;
        if i == 8 {
            return Some(((v << 8) | u64::from(byte), 9));
        }
        v = (v << 7) | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            return Some((v, i + 1));
        }
    }
    None
}

impl<'a> Db<'a> {
    pub(crate) fn open(data: &'a [u8]) -> Option<Self> {
        if !data.starts_with(b"SQLite format 3\0") {
            return None;
        }
        let page_size = match be16(data, 16)? {
            1 => 65536,
            n if n >= 512 && n.is_power_of_two() => n,
            _ => return None,
        };
        let usable = page_size.checked_sub(usize::from(*data.get(20)?))?;
        (usable >= 480).then_some(Self {
            data,
            page_size,
            usable,
        })
    }

    /// The `user_version` pragma.
    pub(crate) fn user_version(&self) -> u32 {
        be32(self.data, 60).unwrap_or(0)
    }

    fn page(&self, n: u32) -> Option<&'a [u8]> {
        let start = (n as usize).checked_sub(1)?.checked_mul(self.page_size)?;
        self.data.get(start..start.checked_add(self.page_size)?)
    }

    /// The (root page, CREATE sql) of table `name` (case-insensitive).
    pub(crate) fn table(&self, name: &str) -> Option<(u32, String)> {
        let mut found = None;
        self.rows(1, &mut |row| {
            let is = row.first().and_then(Value::as_text) == Some("table")
                && row
                    .get(1)
                    .and_then(Value::as_text)
                    .is_some_and(|n| n.eq_ignore_ascii_case(name));
            if is {
                let root = row
                    .get(3)
                    .and_then(Value::as_int)
                    .and_then(|r| u32::try_from(r).ok());
                let sql = row
                    .get(4)
                    .and_then(Value::as_text)
                    .unwrap_or("")
                    .to_string();
                found = root.map(|r| (r, sql));
                return false;
            }
            true
        })?;
        found
    }

    /// Calls `f` with each row of the table rooted at `root`, in rowid order,
    /// until it returns false. None when the file is malformed.
    pub(crate) fn rows(&self, root: u32, f: &mut dyn FnMut(Vec<Value>) -> bool) -> Option<()> {
        let mut visited = 0;
        self.walk(root, 0, &mut visited, f).map(|_| ())
    }

    /// Returns Some(false) once `f` asked to stop.
    fn walk(
        &self,
        n: u32,
        depth: usize,
        visited: &mut usize,
        f: &mut dyn FnMut(Vec<Value>) -> bool,
    ) -> Option<bool> {
        *visited += 1;
        if depth > MAX_DEPTH || *visited > MAX_PAGES {
            return None;
        }
        let page = self.page(n)?;
        let hdr = if n == 1 { 100 } else { 0 };
        let kind = *page.get(hdr)?;
        let cells = be16(page, hdr + 3)?;
        match kind {
            0x0d => {
                for i in 0..cells {
                    let at = be16(page, hdr + 8 + i * 2)?;
                    let row = self.leaf_cell(page, at)?;
                    if !f(row) {
                        return Some(false);
                    }
                }
                Some(true)
            }
            0x05 => {
                for i in 0..cells {
                    let at = be16(page, hdr + 12 + i * 2)?;
                    let child = be32(page, at)?;
                    if !self.walk(child, depth + 1, visited, f)? {
                        return Some(false);
                    }
                }
                let right = be32(page, hdr + 8)?;
                self.walk(right, depth + 1, visited, f)
            }
            _ => None,
        }
    }

    fn leaf_cell(&self, page: &[u8], at: usize) -> Option<Vec<Value>> {
        let (len, a) = varint(page, at)?;
        let (_rowid, b) = varint(page, at + a)?;
        let len = usize::try_from(len).ok().filter(|&l| l <= MAX_PAYLOAD)?;
        let start = at + a + b;
        let u = self.usable;
        let x = u - 35;
        let local = if len <= x {
            len
        } else {
            let m = (u - 12) * 32 / 255 - 23;
            let k = m + (len - m) % (u - 4);
            if k <= x { k } else { m }
        };
        let mut payload = page.get(start..start + local)?.to_vec();
        if local < len {
            let mut next = be32(page, start + local)?;
            let mut hops = 0;
            while payload.len() < len {
                hops += 1;
                if next == 0 || hops > MAX_PAGES {
                    return None;
                }
                let p = self.page(next)?;
                let take = (len - payload.len()).min(u - 4);
                payload.extend_from_slice(p.get(4..4 + take)?);
                next = be32(p, 0)?;
            }
        }
        record(&payload)
    }
}

/// The values of a record.
fn record(p: &[u8]) -> Option<Vec<Value>> {
    let (header_len, mut h) = varint(p, 0)?;
    let header_len = usize::try_from(header_len).ok().filter(|&l| l <= p.len())?;
    let mut body = header_len;
    let mut out = Vec::new();
    while h < header_len {
        let (t, used) = varint(p, h)?;
        h += used;
        let int = |n: usize, body: usize| -> Option<i64> {
            let b = p.get(body..body + n)?;
            let mut v: i64 = if b[0] & 0x80 != 0 { -1 } else { 0 };
            for &x in b {
                v = (v << 8) | i64::from(x);
            }
            Some(v)
        };
        let (value, size) = match t {
            0 => (Value::Null, 0),
            1..=4 => (Value::Int(int(t as usize, body)?), t as usize),
            5 => (Value::Int(int(6, body)?), 6),
            6 => (Value::Int(int(8, body)?), 8),
            7 => (Value::Real(f64::from_bits(int(8, body)? as u64)), 8),
            8 => (Value::Int(0), 0),
            9 => (Value::Int(1), 0),
            10 | 11 => return None,
            n => {
                let n = usize::try_from(n).ok()?;
                let len = (n - 12) / 2;
                let bytes = p.get(body..body.checked_add(len)?)?;
                if n % 2 == 0 {
                    (Value::Blob(bytes.to_vec()), len)
                } else {
                    (
                        Value::Text(String::from_utf8_lossy(bytes).into_owned()),
                        len,
                    )
                }
            }
        };
        body += size;
        out.push(value);
    }
    Some(out)
}

/// The column names of a `CREATE TABLE name (...)` statement, in order.
pub(crate) fn columns(sql: &str) -> Vec<String> {
    let Some(open) = sql.find('(') else {
        return Vec::new();
    };
    let inner = &sql[open + 1..];
    let mut parts = Vec::new();
    let (mut depth, mut start) = (0i32, 0);
    for (i, c) in inner.char_indices() {
        match c {
            '(' => depth += 1,
            ')' if depth == 0 => {
                parts.push(&inner[start..i]);
                break;
            }
            ')' => depth -= 1,
            ',' if depth == 0 => {
                parts.push(&inner[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    const CONSTRAINTS: [&str; 5] = ["PRIMARY", "UNIQUE", "CONSTRAINT", "FOREIGN", "CHECK"];
    parts
        .iter()
        .filter_map(|p| p.split_whitespace().next())
        .map(|n| n.trim_matches(['"', '`', '[', ']']).to_string())
        .take_while(|n| !CONSTRAINTS.iter().any(|c| n.eq_ignore_ascii_case(c)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints() {
        assert_eq!(varint(&[0x05], 0), Some((5, 1)));
        assert_eq!(varint(&[0x81, 0x00], 0), Some((128, 2)));
        assert_eq!(varint(&[0x81], 0), None);
    }

    #[test]
    fn create_columns() {
        let sql = "CREATE TABLE NODES ( wc_id INTEGER NOT NULL REFERENCES WCROOT (id), local_relpath TEXT \
            NOT NULL, checksum TEXT REFERENCES PRISTINE (checksum), PRIMARY KEY (wc_id, local_relpath) )";
        assert_eq!(columns(sql), ["wc_id", "local_relpath", "checksum"]);
    }

    #[test]
    fn hostile_input_is_refused() {
        assert!(Db::open(b"not sqlite").is_none());
        let mut d = b"SQLite format 3\0".to_vec();
        d.extend_from_slice(&[0x10, 0x00]);
        d.resize(4096, 0);
        let db = Db::open(&d).unwrap();
        // Page 1 has no valid b-tree header.
        assert!(db.table("nodes").is_none());
    }

    #[test]
    fn reads_a_real_database() {
        let dir =
            std::env::temp_dir().join(format!("oxytalon-sqlite-{:x}", crate::util::rand_u64()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("t.db");
        {
            let c = rusqlite::Connection::open(&file).unwrap();
            c.execute_batch(
                "PRAGMA user_version = 31; PRAGMA page_size = 1024;
                 CREATE TABLE NODES (wc_id INTEGER, local_relpath TEXT, props BLOB, checksum TEXT);",
            )
            .unwrap();
            for i in 0..300 {
                let big = vec![7u8; if i == 5 { 5000 } else { 10 }];
                c.execute(
                    "INSERT INTO NODES VALUES (1, ?1, ?2, ?3)",
                    rusqlite::params![format!("dir/f{i}.php"), big, format!("$sha1${i:040}")],
                )
                .unwrap();
            }
        }
        let bytes = std::fs::read(&file).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let db = Db::open(&bytes).unwrap();
        assert_eq!(db.user_version(), 31);
        let (root, sql) = db.table("nodes").unwrap();
        assert_eq!(
            columns(&sql),
            ["wc_id", "local_relpath", "props", "checksum"]
        );
        let mut n = 0;
        let mut overflowed = false;
        db.rows(root, &mut |row| {
            n += 1;
            if row[1].as_text() == Some("dir/f5.php") {
                overflowed = matches!(&row[2], Value::Blob(b) if b.len() == 5000);
                assert_eq!(row[3].as_text(), Some(format!("$sha1${:040}", 5).as_str()));
            }
            true
        })
        .unwrap();
        assert_eq!(n, 300);
        assert!(overflowed);
    }
}
