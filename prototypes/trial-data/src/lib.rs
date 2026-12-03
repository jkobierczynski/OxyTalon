//! Toolkit-independent parts of the desktop toolkit trial: synthetic flow
//! rows behind a paged [`RowSource`], sample raw messages, the byte/text
//! mapping used by the raw editor, a line diff and frame-time statistics.
//! Both prototypes use this crate so they show the same data.

pub mod bytes;
pub mod diff;
pub mod rows;
pub mod samples;
pub mod stats;
