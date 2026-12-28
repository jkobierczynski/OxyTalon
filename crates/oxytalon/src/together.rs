//! `oxytalon who`: what the people of the project have open.

use oxytalon_api::{Client, pb};
use oxytalon_model::Error;

use super::{Output, session, st};

pub(crate) async fn who(c: &mut Client, out: &Output) -> Result<(), Error> {
    let reply = c.list_open(pb::ListOpenRequest {}).await.map_err(st)?;
    let reply = reply.into_inner();
    out.ok(&reply, || text(&reply));
    Ok(())
}

fn text(r: &pb::OpenReply) -> String {
    if r.open.is_empty() {
        return "nobody has anything open in the desktop app".to_string();
    }
    let line = |o: &pb::Open| {
        let (since, things) = (session::when(o.since_ms), o.things.join(", "));
        format!("{}  since {since}  {things}", o.person)
    };
    r.open.iter().map(line).collect::<Vec<_>>().join("\n")
}
