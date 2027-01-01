//! A backup of the project as the parts of a stream: whoever asks for it may
//! be on another computer, and writes the file.

use std::cell::Cell;
use std::io::{BufWriter, Write};

use oxytalon_core::Engine;
use oxytalon_core::backup::BackupReq;
use oxytalon_model::Origin;
use tokio::sync::mpsc::Sender;
use tonic::Status;

use crate::{pb, to_status};

/// Bytes in a part, far below what a message may hold.
const PART: usize = 256 * 1024;

type Parts = Sender<Result<pb::BackupPart, Status>>;

struct Out<'a> {
    to: &'a Parts,
    done: &'a Cell<(u64, u64)>,
}

impl Write for Out<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let data = &bytes[..bytes.len().min(PART)];
        let (done, total) = self.done.get();
        self.to
            .blocking_send(Ok(pb::BackupPart {
                data: data.to_vec(),
                done,
                total,
                json: String::new(),
            }))
            .map_err(|_| std::io::Error::other("nobody takes the backup any more"))?;
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Make it and send it. It waits for whoever takes the parts, so it runs on a
/// blocking thread, and ends when nobody does any more.
pub(crate) fn make(engine: &Engine, actor: &Origin, req: &BackupReq, to: &Parts) {
    let done = Cell::new((0, 0));
    let mut out = BufWriter::with_capacity(PART, Out { to, done: &done });
    let made = engine
        .backup(actor, req, &mut out, &|n, of| done.set((n, of)))
        .and_then(|made| {
            out.flush()
                .map_err(|e| oxytalon_model::Error::internal(e.to_string()))?;
            serde_json::to_string(&made).map_err(|e| oxytalon_model::Error::internal(e.to_string()))
        });
    let (n, of) = done.get();
    // With nobody there, nobody needs to know.
    let _ = to.blocking_send(match made {
        Ok(json) => Ok(pb::BackupPart {
            data: Vec::new(),
            done: n,
            total: of,
            json,
        }),
        Err(e) => {
            // What is left in the buffer is of no use.
            let _ = out.into_parts();
            Err(to_status(e))
        }
    });
}
