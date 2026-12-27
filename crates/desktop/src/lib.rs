//! OxyTalon desktop app: a gRPC client of the project's daemon. It holds no
//! engine logic; every action is one call of the API in `oxytalon-api`.
//!
//! The non-UI parts (byte model, client layer, state) are a library so they
//! are tested without a window.

pub mod app;
pub mod body_encoding;
pub mod bytes;
pub mod client;
pub mod config;
pub mod daemon;
pub mod diff;
pub mod editor;
pub mod export;
pub mod filter_recent;
pub mod find;
pub mod fonts;
pub mod history_filter;
pub mod inspector;
pub mod inspector_edit;
pub mod keymap;
pub mod layout;
pub mod logo;
pub mod menu;
pub mod method;
pub mod modules;
pub mod nav;
pub mod notebook;
pub mod palette;
pub mod panes;
pub mod places;
pub mod scope;
pub mod selection;
pub mod state;
pub mod stepper;
pub mod syntax;
pub mod tags;
pub mod text_color;
pub mod theme;
pub mod toolbars;
pub mod versions;
pub mod workflow_data;
pub mod workflow_graph;
