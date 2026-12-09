//! Param Miner in the engine: names learned from the engagement's traffic.
//!
//! The passive worker calls [`Engine::harvest_words`] for every in-scope
//! proxied flow while the `discover` module is on. The names (never values)
//! are counted per host in the store's `miner_words` table; discovery's
//! parameter search tries the names learned on its targets' hosts first.

use oxytalon_miner::harvest::{Exchange, harvest};
use oxytalon_model::Error;
use oxytalon_store::{MinerWord, MinerWordQuery};

use crate::Engine;

/// Learned parameter names discovery adds per run.
pub const LEARNED_PARAMS: usize = 2_000;

impl Engine {
    /// Count the names in one exchange (decoded bodies) as seen on `host`.
    /// Failures are logged, never passed on: learning must not stop a scan.
    pub(crate) fn harvest_words(
        &self,
        host: &str,
        request_head: &[u8],
        request_body: &[u8],
        response_head: &[u8],
        response_body: &[u8],
    ) {
        let words = harvest(&Exchange {
            request_head,
            request_body,
            response_head,
            response_body,
        });
        if words.is_empty() {
            return;
        }
        let pairs: Vec<(&str, &str)> = words
            .iter()
            .map(|(k, n)| (k.as_str(), n.as_str()))
            .collect();
        if let Err(e) = self.store().record_miner_words(host, &pairs) {
            tracing::warn!(host, error = %e, "learning names failed");
        }
    }

    /// Learned words, most often seen first.
    pub fn miner_words(&self, query: &MinerWordQuery<'_>) -> Result<Vec<MinerWord>, Error> {
        self.reader().miner_words(query)
    }
}
