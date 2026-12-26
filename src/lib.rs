//! irchub: the encrypted hub mesh ircbot connects to (safe-Rust port of the
//! C irchub).  The daemon lives in `main.rs`; everything it shares with
//! `keygen` is here.
//!
//! Module map against the C tree (see docs/ARCHITECTURE_RUST.md):
//!
//! | C file            | Rust module(s)                                    |
//! |-------------------|---------------------------------------------------|
//! | `hub.h`           | `consts` (wire contract), `state` (records, rules) |
//! | `hub_crypto.c`    | `crypto`                                          |
//! | `hub_storage.c`   | `storage`                                         |
//! | `hub_modes.c`     | `modes`, `glob_overlap` (+ `glob_overlap.c`)      |
//! | `hub_config.c`    | `config`                                          |
//! | `hub_pubip.c`     | `pubip`                                           |
//! | `hub_connlimits.c`| `connlimits`                                      |
//! | `hub_main.c`      | `main.rs`, `logging`, `net`, `tool`               |
//! | `hub_addr.c`      | `addr` (IP literals, host:port, allow/deny lists) |
//! | `hub_logic.c`     | `queue`, `ratelimit`, `auth`, `presence`, `mesh`, |
//! |                   | `opflow`, `admin`, `client`, `activity`           |
//! | `hub_console*.c`  | `console` (`mod.rs` core side, `ssh`, `ui`)       |
//! | `keygen.c`        | `bin/keygen.rs`                                   |
//!
//! `cstr` and `secret` have no C counterpart of their own: they hold the
//! libc string semantics the protocol parsers depend on and the mlock'd
//! secret buffers, and are kept in step with ircbot.rs.

#![forbid(unsafe_code)]

pub mod access;
pub mod activity;
pub mod addr;
pub mod admin;
pub mod auth;
pub mod ca_certs;
pub mod cfg_delta;
pub mod cli_fmt;
pub mod client;
pub mod clock;
pub mod config;
pub mod connlimits;
pub mod console;
pub mod consts;
pub mod crypto;
pub mod cstr;
pub mod elect;
pub mod elf_needs;
pub mod field_codec;
pub mod gacl;
pub mod glob_overlap;
pub mod logging;
pub mod mesh;
pub mod modes;
pub mod net;
pub mod netid;
pub mod opflow;
pub mod pool;
pub mod pool_rec;
pub mod presence;
pub mod presence2;
pub mod pubip;
pub mod queue;
pub mod ratelimit;
pub mod reply;
pub mod resolve;
pub mod revoke;
pub mod rollcall;
pub mod secret;
pub mod state;
pub mod stats;
pub mod storage;
pub mod sync_digest;
pub mod tool;
pub mod uhist;
pub mod update;
pub mod upgrade;
