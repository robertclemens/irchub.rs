//! Compile-time settings, limits and the wire contract shared with ircbot.
//! Mirrors hub.h: every `CMD_*` opcode, label and size here must match
//! ircbot/bot.h byte for byte.

pub const HUB_CONFIG_FILE: &str = ".irchub.cnf";
pub const MAX_CLIENTS: usize = 192;
pub const MAX_BOTS: usize = 100;
pub const MAX_PEERS: usize = 10;
pub const MAX_OPT_FLAGS: usize = 32;

/// Network option flag letter: refuse bot-originated mutations of
/// hub-authoritative records (the active set lives in `HubState::opt_flags`).
pub const OPT_HUB_ONLY_MUTATIONS: char = 'h';
/// 2.5.7: `-setup` of the first hub of a NEW network writes `opt|h|1` at this
/// stamp, the oldest a stamp can be, so any real admin choice anywhere wins
/// over it.  A hub that gives up a network of its own for a sealed id (see
/// `netid::peer_rx`) answers with an explicit clear at `HUB_OPT_DEFAULT_TS + 1`.
pub const HUB_OPT_DEFAULT_TS: i64 = 1;

/// Exactly `h` at stamp 1: the default of a new network.
pub fn opt_is_default(flags: &str, ts: i64) -> bool {
    ts == HUB_OPT_DEFAULT_TS && flags == "h"
}
/// Set for the duration of a network upgrade window: config mutations
/// (admin commands + bot deltas/pushes) are refused until every node
/// reports success, or the run aborts.
pub const OPT_CONFIG_FROZEN: char = 'F';

pub const MAX_CHAN: usize = 65;
pub const MAX_NICK: usize = 32;
/// A nick on the election and request paths stays %XX-escaped ('|' is %7C): up to 39
/// characters (what the bots hold), three bytes each, and the NUL.  A longer one is
/// refused, never cut.
pub const NICK_ESC_MAX_CHARS: usize = 39;
pub const ESC_NICK_MAX: usize = 3 * NICK_ESC_MAX_CHARS + 1;
pub const MAX_KEY: usize = 31;
pub const MAX_MASK_LEN: usize = 256;
pub const MAX_PASS: usize = 128;
pub const MAX_BUFFER: usize = 16384;
pub const SALT_SIZE: usize = 16;
pub const GCM_IV_LEN: usize = 12;
pub const GCM_TAG_LEN: usize = 16;
/// PBKDF2-HMAC-SHA256 rounds for the .irchub.cnf and .irchub.pass keys
/// (OWASP's 2023 figure).  2.5.0 moved both files here from 100k; every
/// release since carries min_from 2.5.0 or later, so only this count is read.
pub const PBKDF2_ITERATIONS: u32 = 600_000;
/// A bot that knows admin flags and oper channel bindings (uf| / uc|) says
/// "v|3" at the head of its full CMD_CONFIG_PUSH (docs/passwordless.md §3.4);
/// a push whose v| is below that is refused (record-only pushes carry no v|
/// and are taken).  Mirrored in ircbot/bot.h
/// (BOT_PROTO_VERSION).
pub const BOT_PROTO_USER_FLAGS: i32 = 3;
/// The oldest bot or hub this hub links with (2.5.1 plan D1 / D4): a bot's
/// CMD_BOT_PRESENCE or a direct peer's roster header below it drops the link
/// with a "upgrade it by hand" line.  2.5.2 raised it to 2.5.1 (every node
/// reads only PBKDF2 600k files, reports K|, and has dropped .pass.prev);
/// 2.5.4 to 2.5.3: every node speaks the sequenced link framing, presence v2
/// and the hub roll call, and every bot takes tree deltas; 2.5.5 to 2.5.4:
/// every node speaks the server pool, sync digests, config deltas and
/// request-id channel requests; 2.5.6 to 2.5.5: every hub carries presence
/// detail (G1, caps d) and the network id, every bot sends IRC_LINK field 5;
/// 2.5.7 to 2.5.6: every node writes the config version line and speaks the
/// 2.5.6 wire (the 2.5.6 fallbacks stay until 2.5.8).
pub const MESH_MIN_VERSION: &str = "2.5.6";
/// Config version line (docs/plans/2026-12-06_config_version_plan.md): every
/// .irchub.cnf starts "cv|<product>|<writer>|<min_reader>" and config::load checks it
/// before any line is parsed.  CFG_READ_FLOOR is the oldest writer this build
/// reads: the newest MIN_FROM floor below HUB_VERSION, raised with every legacy
/// removal.  CFG_MIN_READER goes into every config this build writes and never
/// exceeds CFG_READ_FLOOR, so a build an upgrade fails back to reads it.
/// CFG_VERSION_LINE_SINCE: the first version that writes the line; a config
/// without one predates it and is refused once the floor reaches it (hub.h).
/// 2.5.7 keeps CFG_READ_FLOOR at 2.5.5 on purpose: a 2.5.6 node writes the
/// line only with its first config write after it starts (no write at load),
/// so it can still hold a config without one when 2.5.7 replaces it.
pub const CFG_READ_FLOOR: &str = "2.5.5";
pub const CFG_MIN_READER: &str = "2.5.5";
pub const CFG_VERSION_LINE_SINCE: &str = "2.5.6";
pub const CFG_VERSION_MAX: usize = 15; // "NNNNN.NNNNN.NNN"
/// The line's first field: a config of the other program (renamed or copied)
/// is refused before anything in it is read or written.
pub const CFG_PRODUCT: &str = "irchub";
pub const CFG_PRODUCT_MAX: usize = 6;
pub const KEY_FP_LEN: usize = 19; // "ab12:cd34:ef56:7890"
pub const HUB_PID_FILE: &str = ".irchub.pid";
pub const HUB_PASS_FILE: &str = ".irchub.pass";
pub const HUB_LOG_FILE: &str = ".irchub.log";
pub const HUB_LOG_FILE_SIZE: i64 = 10 * 1024 * 1024;
/// CMD_ADMIN_SET_LOG_SIZE / log_size| bounds (ircbot's L| takes the same).
pub const HUB_LOG_SIZE_MIN: i64 = 1024;
pub const HUB_LOG_SIZE_MAX: i64 = 1024 * 1024 * 1024;

// Curve25519 key constants
pub const ED25519_KEY_LEN: usize = 32;
pub const X25519_KEY_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;
pub const COMBINED_KEY_LEN: usize = 64;
pub const COMBINED_KEY_B64: usize = 88;

// Log levels
pub const LOG_NONE: i32 = 0;
pub const LOG_ERROR: i32 = 1;
pub const LOG_WARNING: i32 = 2;
pub const LOG_INFO: i32 = 3;
pub const LOG_DEBUG: i32 = 4;

/// The log FILE is off by default: a production hub writes nothing to disk
/// until log_level| (or the console's "loglevel file") turns it on.  The
/// in-memory ring the SSH consoles read has its own level.
pub const HUB_DEFAULT_LOG_LEVEL: i32 = LOG_NONE;
pub const HUB_DEFAULT_CONSOLE_LOG_LEVEL: i32 = LOG_DEBUG;

// Rate limiting
pub const MAX_IP_RATE_LIMITS: usize = 500;
pub const MAX_CONNECTIONS_PER_IP: i32 = 5;
pub const MAX_FAILED_AUTH_ATTEMPTS: i32 = 3;
pub const FAILED_AUTH_BLOCK_DURATION: i64 = 300; // 5 minutes
pub const FAILED_AUTH_RESET_TIME: i64 = 3600; // 1 hour

/// D1 — churn-based (connect/close flood) throttle.  Concurrency and
/// failed-auth limits don't catch a rapid connect/close flood; this sliding
/// window does.
pub const CHURN_WINDOW_SEC: i64 = 10;
pub const CHURN_MAX_CONNS: i32 = 30;
pub const CHURN_BLOCK_SEC: i64 = 30;

/// 13b — connections not yet authenticated (MaxStartups-style random early
/// drop, `hub set conn startups S:R:F`).  Below S of them every new one is
/// taken; from S, a new one from an unknown address is refused with
/// probability R%, rising linearly to 100% at F.  A known address — a
/// configured peer, a bot in the roster, a bot or peer that authenticated
/// here within KNOWN_IP_MEMORY, a recent console login — skips the gate, and
/// so does the rate-limit table being full of live entries, which refuses
/// an unknown address instead of letting it through untracked.
pub const STARTUPS_DEF_START: i32 = 20;
pub const STARTUPS_DEF_RATE: i32 = 30;
pub const STARTUPS_DEF_FULL: i32 = 50;
/// The most S or F of `startups` may be set to (R is a percentage).  Older
/// configs held up to 100 (then MAX_CLIENTS): a load lowers those to this.
pub const STARTUPS_MAX: i32 = 64;
pub const MAX_KNOWN_IPS: usize = 256;
pub const KNOWN_IP_MEMORY: i64 = 86400;
/// One refusal warning per this, with a count.
pub const STARTUP_LOG_EVERY: i64 = 60;

/// PURGE loop suppression.  A purge is flooded to every peer and forwarded
/// on, so on a big mesh each hub sees many copies, some of them minutes late
/// when peer queues back up.  An id is random and never reused, so it is
/// remembered long and in quantity: with 5 ids for 60 s, a late copy or one
/// pushed out by newer purges was taken as new, re-applied and re-flooded,
/// and a 10-hub mesh kept a dozen purges circulating for good.  An id-less
/// purge (a hub that predates the id) can only be told apart by time, so it
/// keeps the short window — a longer one would swallow a second, deliberate
/// purge now.
pub const MAX_RECENT_PURGES: usize = 64;
/// The full config push to bots is coalesced: however many updates land in a
/// burst, the bots get one push per this many seconds, with the latest state.
pub const BOT_CONFIG_PUSH_COALESCE: i64 = 1;
/// A bot's first config on a link waits for its presence (the version says
/// whether it takes the pool's N|/S|/R| lines), at most this many seconds:
/// one full config with the pool instead of a pool-less one plus a delta.
pub const CFG_FIRST_HOLD: i64 = 2;
pub const PURGE_DEDUP_WINDOW: i64 = 3600;
pub const PURGE_ID_HEX: usize = 16;
/// Seconds a purge refuses re-creating older tombstones (the purge floor).
pub const PURGE_FLOOR_HOLD: i64 = 600;

// Forwarded-id deduplication ring — prevents packet storms
pub const MAX_SEEN_FORWARD_IDS: usize = 256;
/// The longest key the ring is given: the plan keys ("pb:<driver>:<step>",
/// "pc:<started>:<at>") are built in 96-byte buffers.  A key cut to fit would
/// make two different steps look like one.
pub const SEEN_FORWARD_ID_MAX: usize = 96;

/// Keepalive traffic (CMD_PING and the PONG it draws) is pure noise in the
/// hub log; true = never log it.  Mirrors HIDEPINGPONG in ircbot/bot.h.
pub const HIDEPINGPONG: bool = true;

/// This hub's version, reported in the bots tree beside each hub node.
/// Overridable at build time (`IRCHUB_VERSION=2.1 cargo build --release`) so a
/// release build can stamp its own version without editing the tree.  Mirrors
/// the `#ifndef HUB_VERSION` guard in hub.h.  This is the version reported in
/// the bots tree and the one every upgrade comparison is made against.
pub const HUB_VERSION: &str = match option_env!("IRCHUB_VERSION") {
    Some(v) => v,
    None => "2.5.7",
};

/// Signed-release channel for the hub (irchub-releases).  Same Ed25519 key
/// as ircbot's BOT_UPDATE_PUBKEY_B64: one key signs both repos.  An empty
/// pubkey DISABLES hub updates (fail-closed).  Mirrors hub.h.
///
/// `HUB_UPDATE_BASE` is the tree ROOT; one variant subdirectory below it holds
/// that build's manifest.  Keeping the root separate is what lets a
/// hub-orchestrated upgrade flip a hub between the C and Rust builds:
/// `update::commit` appends the variant it was told to install.
pub const HUB_UPDATE_BASE: &str =
    "https://raw.githubusercontent.com/robertclemens/irchub-releases/main/irchub";
/// The variant THIS build is.  The C hub answers "c".
pub const HUB_UPDATE_VARIANT: &str = "rs";
pub const HUB_UPDATE_URL: &str =
    "https://raw.githubusercontent.com/robertclemens/irchub-releases/main/irchub/rs/releases.txt";
pub const HUB_UPDATE_SIG_URL: &str =
    "https://raw.githubusercontent.com/robertclemens/irchub-releases/main/irchub/rs/releases.sig";
pub const HUB_UPDATE_PUBKEY_B64: &str = "qkXMh/F8TC+cnKuIwrP5TJIynfrLBD+MDUwvkyh9lBU=";
/// Hand-off note written just before an upgrade execs the new binary: the
/// restarted process reads the upgrade id from here and answers
/// CMD_UPGRADE_RESULT.
pub const HUB_UPGRADE_MARKER_FILE: &str = ".irchub.upgrade";
/// Retained previous binary/config, kept (not deleted) after an upgrade so
/// CMD_UPGRADE_ABORT can put this hub back.
pub const HUB_UPGRADE_PREV_SUFFIX: &str = ".prev";
/// How long an upgrade's leftovers stay (<exe>.prev, .irchub.cnf.prev — what
/// upgrade abort and the failback restore — and any .upgrade.stage.old.*): from
/// the newest of them, then update::tidy_tick removes them once no upgrade is
/// running here.  Shown in hub stats as the "tidy" timer (hub.h).
pub const HUB_UPGRADE_TIDY_SECS: i64 = 7 * 86400;
/// The generated installer, written 0700 and exec'd once the old process has
/// let go of its pid lock.
pub const HUB_UPGRADE_SCRIPT: &str = "hub_upgrade.sh";
/// Ceilings on what the updater will pull down.
pub const HUB_UPDATE_MAX_MANIFEST: u64 = 1024 * 1024;
pub const HUB_UPDATE_MAX_ARCHIVE: u64 = 256 * 1024 * 1024;
pub const HUB_UPDATE_FETCH_TIMEOUT: u64 = 300;
/// Per-transfer budget for manifest reads made from the event loop (PREPARE
/// answers, the console's release list): the hub serves nothing meanwhile.
pub const HUB_UPDATE_QUICK_TIMEOUT: u64 = 8;
/// The upgrade script's startup watchdog: how long the new build's daemon has
/// to be up and alive before the script keeps it.
pub const UPGRADE_WATCH_SECS: u32 = 20;
/// The bots' release tree ROOT (ircbot-releases), for the console's release
/// list and for walking a bot up via the roll-up.  Mirrors
/// HUB_BOT_RELEASE_BASE in hub.h.
pub const HUB_BOT_RELEASE_BASE: &str =
    "https://raw.githubusercontent.com/robertclemens/ircbot-releases/main/ircbot";

// Timeouts (seconds)
pub const PING_INTERVAL: i64 = 60;
pub const CLIENT_TIMEOUT: i64 = 180;
pub const CONNECT_TIMEOUT: u64 = 5;

/// D4 — pre-authentication handshake timeout.
pub const PREAUTH_TIMEOUT_SEC: i64 = 10;

/// 2.5.7 (HC-1): a bot's first frame is its uuid (BOT_UUID_TEXT_LEN, the
/// legacy frame) or uuid || nonce(BOT_AUTH_NONCE_LEN) (BOT_AUTH_V2_FRAME_LEN):
/// the v2 challenge signature, the bot's answer and the session KDF cover the
/// nonce (auth::handle_bot_authentication).
pub const BOT_UUID_TEXT_LEN: usize = 36;
pub const BOT_AUTH_NONCE_LEN: usize = 32;
pub const BOT_AUTH_V2_FRAME_LEN: usize = BOT_UUID_TEXT_LEN + BOT_AUTH_NONCE_LEN;

/// 2.5.7 (HC-5): a bot or peer link that has not both seen the other side's
/// CMD_LINK_SEQ "offer" and its "go" for ours this long after authentication
/// is dropped (client scan and every received frame).
pub const LINK_SEQ_DEADLINE: i64 = 15;

/// D2 — two-tier client buffers: unauthenticated clients get a small buffer,
/// grown to the per-type bulk size on successful auth.
pub const PREAUTH_BUF_SIZE: usize = 4096;
pub const PEER_RECONNECT_INTERVAL: i64 = 120;

// ---- Protocol commands (must match ircbot/bot.h) ---------------------------
pub const CMD_PING: u8 = 0x01;
pub const CMD_CONFIG_PUSH: u8 = 0x02;
pub const CMD_CONFIG_PULL: u8 = 0x03;
pub const CMD_CONFIG_DATA: u8 = 0x04;
pub const CMD_UPDATE_PUBKEY: u8 = 0x05;
pub const CMD_PEER_SYNC: u8 = 0x06;
pub const CMD_MESH_STATE: u8 = 0x07;
pub const CMD_SYNC_REQUEST: u8 = 0x08;
// 0x09 was CMD_INVITE_REQUEST (a bot asking every bot to invite a nick, flooded
// as invite| sync lines); removed in 2.5.3, the channel-request election does
// invites.  Never reuse the value.

pub const CMD_ADMIN_AUTH: u8 = 0x10;
pub const CMD_ADMIN_LIST_FULL: u8 = 0x11;
/// 0x12 / 0x16 / 0x17 (ADD / GET_PENDING / APPROVE) are retired with bot
/// pending/approve/authorize: bot add is the only way in.  Never reuse.
pub const CMD_ADMIN_ADD: u8 = 0x12;
pub const CMD_ADMIN_DEL: u8 = 0x13;
pub const CMD_ADMIN_REGEN_KEYS: u8 = 0x14;
pub const CMD_ADMIN_LIST_SUMMARY: u8 = 0x15;
pub const CMD_ADMIN_GET_PENDING: u8 = 0x16;
pub const CMD_ADMIN_APPROVE: u8 = 0x17;
pub const CMD_ADMIN_ADD_PEER: u8 = 0x18;
pub const CMD_ADMIN_LIST_PEERS: u8 = 0x19;
pub const CMD_ADMIN_DEL_PEER: u8 = 0x1A;
pub const CMD_ADMIN_GET_PUBKEY: u8 = 0x1B;
/// 0x1C / 0x1D (SET/GET_PRIVKEY) are retired with hub_admin (SSH console): the hub key
/// never leaves the hub, a backup is a copy of .irchub.cnf.  Never reuse the
/// values.
pub const CMD_ADMIN_SET_PRIVKEY: u8 = 0x1C; // RETIRED
pub const CMD_ADMIN_GET_PRIVKEY: u8 = 0x1D; // RETIRED
pub const CMD_ADMIN_SET_PUBKEY: u8 = 0x1E;
pub const CMD_ADMIN_SYNC_MESH: u8 = 0x1F;
pub const CMD_ADMIN_CREATE_BOT: u8 = 0x32; // 50 decimal
pub const CMD_ADMIN_REKEY_BOT: u8 = 0x20;
/// 0x21 was CMD_ADMIN_DISCONNECT_BOT (`bot kick`, home hub only); retired in
/// 2.5.5 for `bot move <bot> hub` (CMD_ADMIN_BOT_MOVE, any hub).  Reserved.
pub const CMD_ADMIN_BOT_STATUS: u8 = 0x22;
pub const CMD_BOT_KEY_UPDATE: u8 = 0x40;

// Global config management
pub const CMD_ADMIN_LIST_CHANNELS: u8 = 0x23;
pub const CMD_ADMIN_ADD_CHANNEL: u8 = 0x24;
pub const CMD_ADMIN_DEL_CHANNEL: u8 = 0x25;
pub const CMD_ADMIN_LIST_MASKS: u8 = 0x26;
pub const CMD_ADMIN_ADD_MASK: u8 = 0x27;
pub const CMD_ADMIN_DEL_MASK: u8 = 0x2B;
pub const CMD_ADMIN_LIST_OPERS: u8 = 0x2C;
pub const CMD_ADMIN_ADD_OPER: u8 = 0x2D;
pub const CMD_ADMIN_DEL_OPER: u8 = 0x2E;
/// 0x2F and 0x30 are retired — passwordless.  Kept as names so the hub can
/// answer "retired"; never reuse the values.
pub const CMD_ADMIN_SET_ADMIN_PASS: u8 = 0x2F; // RETIRED
pub const CMD_ADMIN_SET_BOT_PASS: u8 = 0x30; // RETIRED
pub const CMD_ADMIN_OP_USER: u8 = 0x31;

// Bot-to-bot op commands (via hub)
// 0x28-0x2A (CMD_OP_REQUEST / _GRANT / _FAILED) and 0x33-0x35
// (CMD_OP_FORWARD_REQUEST / _GRANT / _FAILED) were the pre-election op path: a
// bot naming another bot to op it, routed hub to hub.  The channel-request
// election (CMD_CHAN_REQUEST op) replaced it in 2.5.4; removed in 2.5.5.
// Never reuse the values.
// 0x42 was CMD_PEER_REKEY_BOT (a peer-forwarded bot rekey, never sent: bot keys
// are per bot and rekey is bot-local); its reject-only handler went in 2.5.5.
// Never reuse the value.
pub const CMD_BOT_RELAY: u8 = 0x50;
pub const CMD_BOT_MSG: u8 = 0x51;

// Tombstone purge
pub const CMD_ADMIN_PURGE_TOMBSTONES: u8 = 0x36;
pub const CMD_ADMIN_SET_PURGE_DAYS: u8 = 0x41;

// Bind IP and IP access control
pub const CMD_ADMIN_SET_BIND_IP: u8 = 0x37;
pub const CMD_ADMIN_LIST_ALLOWLIST: u8 = 0x38;
pub const CMD_ADMIN_ADD_ALLOWLIST: u8 = 0x39;
pub const CMD_ADMIN_DEL_ALLOWLIST: u8 = 0x3A;
pub const CMD_ADMIN_LIST_DENYLIST: u8 = 0x3B;
pub const CMD_ADMIN_ADD_DENYLIST: u8 = 0x3C;
pub const CMD_ADMIN_DEL_DENYLIST: u8 = 0x3D;
pub const CMD_ADMIN_SET_HUB_NAME: u8 = 0x3E;
pub const CMD_ADMIN_SET_BIND_PORT: u8 = 0x3F;
pub const CMD_ADMIN_SET_LOG_LEVEL: u8 = 0x43;
pub const CMD_ADMIN_SET_LOG_SIZE: u8 = 0x44;
pub const CMD_BOT_DELTA: u8 = 0x45;

// Named admin/oper/usermask commands (v2)
pub const CMD_ADMIN_ADD_ADMIN: u8 = 0x46;
pub const CMD_ADMIN_DEL_ADMIN: u8 = 0x47;
pub const CMD_ADMIN_ADD_OPER_RECORD: u8 = 0x48;
pub const CMD_ADMIN_DEL_OPER_RECORD: u8 = 0x49;
pub const CMD_ADMIN_ADD_USERMASK: u8 = 0x4A;
pub const CMD_ADMIN_DEL_USERMASK: u8 = 0x4B;
pub const CMD_ADMIN_SET_USERPASS: u8 = 0x4C; // RETIRED
pub const CMD_ADMIN_MATCH: u8 = 0x4D;
pub const CMD_ADMIN_LIST_ADMINS: u8 = 0x4E;
pub const CMD_ADMIN_LIST_OPERS_V2: u8 = 0x4F;
pub const CMD_ADMIN_SET_PEER_PUBKEY: u8 = 0x52;
pub const CMD_ADMIN_SET_OPT_FLAGS: u8 = 0x53;
pub const CMD_ADMIN_GET_OPT_FLAGS: u8 = 0x54;
pub const CMD_ADMIN_SET_USERKEY: u8 = 0x55;

/// ---- Bot presence (the 'bots' tree) ---------------------------------------
/// Deliberately OUTSIDE the config store.  Version / IRC server / uptime are
/// volatile runtime facts: parking them in the LWW config would persist them
/// to disk, replicate them with tombstones, drag them through the purge
/// policy and leave a dead hub's bots reading "online, uptime 40d" forever.
/// They also do not belong in the per-bot ingest whitelist {t,n,h,pub,seen,d,hl}
/// -- that bound is what makes the payload ceilings below provable.
///
/// So presence rides its own gossip: every hub reports the bots currently
/// connected to IT, peers hold that in memory only, and an entry nobody has
/// refreshed within BOT_ROSTER_TTL is simply dropped.
pub const CMD_BOT_PRESENCE: u8 = 0x56;
/// Retired 2.5.6 (presence v2 carries it, G1): read as a no-op; reserve in 2.5.7.
pub const CMD_BOT_ROSTER: u8 = 0x57;
pub const CMD_BOT_TREE: u8 = 0x58;

/// ---- Channel-access requests (unban / invite / key) -----------------------
/// A bot locked out of a managed channel (474 banned, 473 invite-only, 475
/// bad key) asks the mesh to let it back in.  The requesting bot supplies only
/// `kind|channel|rid`; the hub fills in the requester's nick and hostmask from its
/// own `n`/`h` records for that authenticated UUID.  Mirrors ircbot/bot.h.
pub const CMD_CHAN_REQUEST: u8 = 0x59;
// 0x5A (CMD_CHAN_ACTION, a blind fan-out to every bot) and 0x5C
// (CMD_CHAN_FWD_REQUEST, its hub to hub flood) were removed in 2.5.5; never
// reuse the values.
pub const CMD_CHAN_REPLY: u8 = 0x5B;
pub const CMD_CHAN_FWD_REPLY: u8 = 0x5D;

// ---- Channel-request election (docs/plans/2026-10-07_chan_election_plan.md
// in irchub) ----
// One bot acts, not every bot that could.  The hub asks its own bots whether
// they can (PROBE -> PROBE_ACK, answered at once from the bot's own state),
// hands the action to ONE ready bot picked at random (DO -> DONE), and moves
// on to the next ready bot when that one fails.  With nobody ready here the
// origin floods the question to the mesh (ELECT_FWD), each hub probes its own
// bots and answers ELECT_ACK back along the path, and the origin hands it to
// one hub with a ready bot (ELECT_DO -> ELECT_DONE, along the same path).
// A bot that has not answered when CHAN_ELECT_PROBE_WAIT runs out counts as
// a no ("no answer"): every bot the mesh admits answers probes, so it is
// never sent a blind old-style op grant / chan action (that skipped
// +bitch).  Mirrors irchub/hub.h.
//   PROBE      hub->bot  eid|kind|channel
//   PROBE_ACK  bot->hub  eid|1| or eid|0|reason
//   DO         hub->bot  eid|kind|channel|requester|nick|hostmask
//   DONE       bot->hub  eid|ok|detail or eid|fail|detail
//   ELECT_FWD  hub->hub  eid|origin_hub|kind|channel|requester|nick|hostmask|origin_ts
//   ELECT_ACK  hub->hub  eid|hub_uuid|hub_name|asked|ready|0 (the last field
//              is a reserved slot, always 0 and never read)
//   ELECT_DO   hub->hub  eid|hub_uuid|elect
//   ELECT_DONE hub->hub  eid|hub_uuid|hub_name|bot_uuid|bot_nick|status|detail
//   ELECT_END  hub->hub  eid  (2.5.4: the origin's election is over; every
//              hub frees its copy and passes it on once)
// A batched own-op election (2.5.4, docs/plans/2026-11-24_elect_batch_plan.md)
// serves several bots' own op at once: DO / DONE ids are <eid>.<target bot
// uuid>, ELECT_DO adds a 4th field "uuid,uuid,..." (the targets still
// waiting), the picked hub sends ELECT_DONE <eid>.<uuid> per target and then
// one plain ELECT_DONE (ok: all served, fail: some left).
// kind = op / invite / unban / key / mode / kick / ban; requester = a bot
// uuid, or ADMIN.  kick: nick = the target, hostmask = the reason (may be
// empty).  ban: hostmask = the mask, nick empty on the hubs and "*" in DO
// (the bot's DO parser needs a field there).
pub const CMD_CHAN_PROBE: u8 = 0x6D;
pub const CMD_CHAN_PROBE_ACK: u8 = 0x6E;
pub const CMD_CHAN_DO: u8 = 0x6F;
pub const CMD_CHAN_DONE: u8 = 0x70;
pub const CMD_CHAN_ELECT_FWD: u8 = 0x71;
pub const CMD_CHAN_ELECT_ACK: u8 = 0x72;
pub const CMD_CHAN_ELECT_DO: u8 = 0x73;
pub const CMD_CHAN_ELECT_DONE: u8 = 0x74;
pub const CMD_CHAN_ELECT_END: u8 = 0x99;
// 2.5.4 `channel who` (docs/plans/2026-11-21_channel_who_plan.md): election
// kind "who" -- any bot in the channel whose WHO list is complete answers,
// ops not needed.  The picked bot sends its view as CHAN_WHO chunks ahead of
// DONE; relay hubs pass them up the election path like ELECT_DONE; the origin
// joins them (CHAN_WHO_MAX, freed with the election) and answers the console
// channel.who.  Admin -> hub uses the same opcode, payload "#chan".
//   CHAN_WHO  bot->hub, hub->hub  eid|seq|more|<body chunk>
// Body (split anywhere; ircbot/bot.h has the lines): t| B| T| M| K| C| N|.
// A 2.5.3 bot answers the probe "unknown request" and a 2.5.3 hub drops the
// ELECT_FWD, so old nodes take no part.  Mirrors hub.h, ircbot/bot.h.
pub const CMD_CHAN_WHO: u8 = 0x95;
/// Joined body: 500 nicks + topic + key.
pub const CHAN_WHO_MAX: usize = 32768;
// Server pool (2.5.4, irchub docs/plans/2026-10-29_server_pool_plan.md §4).
// Bot -> hub, sent only to a hub that gave the link an N| (so never to 2.5.3):
//   <entry_uuid>|<kind>|<network>|<server>   kind ok / wrongnet / unverified
// pool.rs: ok names an unlearned network; wrongnet/unverified from
// POOL_STRIKES_NEEDED distinct bots (or the only bot) flags the entry.  Hub ->
// hub a new strike is forwarded and passed on:
//   <bot_uuid>|<entry_uuid>|<kind>|<network>|<server>
pub const CMD_SERVER_REPORT: u8 = 0x86;
// Bot -> hub, volatile, gated like CMD_SERVER_REPORT:
//   net|entry|link|network|why (link: connecting/up/down/idle).
// Entry may be empty or "-", and network and why may be empty, "-" or
// omitted (unknown network or no reason).
// Gossiped hub <-> hub as a roster i| line after the bot's b| row (2.5.3 hubs
// skip unknown roster tags).
pub const CMD_BOT_IRC_LINK: u8 = 0x96;
// 0x85: reserved (an unreleased load view, replaced by the R| order).
pub const POOL_VIEW_LINE_MAX: usize = 36 + 32; // POOL_UUID_LEN + 32
pub const POOL_LINK_WORD_MAX: usize = 11;
/// CMD_BOT_CHAN_STATE (bot show's channels line): comma-separated tokens, one
/// per managed channel: `@#a` opped, `%#a` halfop, `+#a` voiced, `#a` in,
/// `-#a:<why>` out (CHAN_STATE_WHYS), a final `~N` = N more that did not fit.
/// Validated whole (pool::chan_state_ok); carried in the roster as `j|`.
pub const CHAN_STATE_MAX: usize = 1024;
pub const CHAN_STATE_WHYS: &str = "joining banned invite key full disabled kicked gate noirc";
/// The bots keep a topic to this.
pub const CHAN_WHO_TOPIC_MAX: usize = 512;
/// Admin: invite a user (nick|#chan).
pub const CMD_ADMIN_INVITE_USER: u8 = 0x75;

// ---- Modes, settings, bans, flood protection (docs/modes.md, 2.4.5) --------
// Mirrors irchub/hub.h and ircbot/bot.h.
//   CMD_ADMIN_CHAN_MODE  console->hub  #chan (view) | #chan|<modes>|<arg>... | #chan|-
//   CMD_ADMIN_CHAN_SET   console->hub  <#chan|default> | <#chan|default>|<tok>|<tok>...
//   CMD_ADMIN_BAN        console->hub  list|<#c|*|""> | add|<#c|*>|<mask>|<min|perm>|<sticky 0/1>|<reason>
//                                      | del|<#c|*>|<mask>
//   CMD_ADMIN_NET_SET    console->hub  "" | flood|<cmd|msg|ctcp>|<N:S|off|default> | ignoretime|<min|default> | sendq|<B:I|default>
//   CMD_ADMIN_SET_SSH    console->hub  "" | <name>|<value|default> | conn|<name>|<value>
//   CMD_CHAN_EVENT       bot->hub      #chan|<action>|<target>|<detail>   (D42)
// CMD_CHAN_EVENT: action is deop reop kick ban unban moderevert limit
// floodtrip ignore; target (nick or mask) <= CHAN_EVENT_TARGET_MAX bytes,
// detail <= CHAN_EVENT_DETAIL_MAX, no control characters.  The hub checks the
// bounds, rate-limits per bot connection (CHAN_EVENT_MAX_PER_WINDOW per
// CHAN_EVENT_WINDOW seconds, the rest dropped) and writes one info line to
// its log ring, "chan #c <action> <target> by <botname>: <detail>".  Hub
// local: never stored, never forwarded to peers or other bots.
pub const CMD_ADMIN_CHAN_MODE: u8 = 0x76;
pub const CMD_ADMIN_CHAN_SET: u8 = 0x77;
pub const CMD_ADMIN_BAN: u8 = 0x78;
pub const CMD_ADMIN_NET_SET: u8 = 0x79;
pub const CMD_ADMIN_SET_SSH: u8 = 0x7A;
pub const CMD_CHAN_EVENT: u8 = 0x7B;
/// Admin flags / oper channel bindings from the console (user_flags plan
/// §4.1): `flags|<name>|<+x-y|letters>`, `chan|add|<name>|<#chan|*>`,
/// `chan|del|<name>|<#chan|*>`.  Answers user.flags / user.chan.  Internal
/// (console only), never on the network; reserved in ircbot/bot.h.
pub const CMD_ADMIN_USER_ACCESS: u8 = 0x7C;
/// A person's channel request from a bot (user_flags plan §5):
/// `rid|kind|#chan|user_uuid|nick|nick!user@host` bot->hub, answered
/// `rid|ok|detail` / `rid|fail|detail` hub->bot.  Mirrored in ircbot/bot.h.
pub const CMD_USER_CHAN_REQUEST: u8 = 0x7D;
pub const CMD_USER_CHAN_RESULT: u8 = 0x7E;
/// Revoked bots (irchub docs/plans/2026-10-17_bot_revoke_plan.md).  A deleted
/// bot's uuid and key stay on a permanent revoke list; when it connects it is
/// told to wipe its config and exit.  CMD_BOT_RETIRE hub->bot is empty: in
/// session a sealed frame, in the handshake the 1-byte sealed ACK is 0x7F.
/// CMD_BOT_RETIRE_ACK bot->hub: "1" config wiped, "0" wipe failed.
/// Mirrored in ircbot/bot.h.
pub const CMD_BOT_RETIRE: u8 = 0x7F;
pub const CMD_BOT_RETIRE_ACK: u8 = 0x80;
/// bot revoked (console -> hub).
pub const CMD_ADMIN_LIST_REVOKED: u8 = 0x81;
/// hub del's preview (docs/plans/2026-10-18_hub_del_refs_plan.md): console ->
/// hub "<uuid|name>"; the reply names the hubs that link to it and the bots
/// whose hl| list holds it.
pub const CMD_ADMIN_PEER_REFS: u8 = 0x82;
/// Review 6: link framing with a sequence (bot<->hub and hub<->hub).  After a
/// link authenticates each side sends "offer"; the side that sees the other's
/// offer answers "go", and every frame it seals after its go carries
/// HUB_LINK_AAD_LEN bytes of AAD: "LNK1" || direction || 64-bit counter (big
/// endian, from 0, not sent).  The counter makes a replayed or reordered frame
/// fail its tag, the direction byte a reflected one (H hub->bot, B bot->hub;
/// between hubs L from the lower uuid, G from the greater).  A node that names
/// its version without having offered is dropped (a stripped offer): every
/// node the mesh admits (MESH_MIN_VERSION) offers.
pub const CMD_LINK_SEQ: u8 = 0x83;
/// channel kick (2.5.3): console -> hub "nick|#chan|reason"; one elected bot
/// kicks (CMD_CHAN_PROBE kind "kick", the reason riding the hostmask slot).
pub const CMD_ADMIN_KICK_USER: u8 = 0x84;
/// Hub<->hub: `R|<body>` one upgrade history record, `D|keep|id:rev:started,...`
/// what the sender holds.  See `uhist`.
pub const CMD_UPGRADE_HISTORY: u8 = 0x87;
/// Hub -> all: id, get the build ready while the old one runs.
pub const CMD_UPGRADE_STAGE: u8 = 0x88;
/// node -> Hub: id|uuid|phase|code|note.
pub const CMD_UPGRADE_PROGRESS: u8 = 0x89;
/// Hub <-> Hub: P|plan, D|started|rev, B|started|rev|ts, C|started|ts.
pub const CMD_UPGRADE_PLAN: u8 = 0x8A;
/// Hub -> Bot: on|off, its production crontab line.
pub const CMD_CRON_SET: u8 = 0x8B;

// ---- Hub roll call (the upgrade gates) ----------------------------------
// An upgrade starts, and each step of a multi-step plan starts, only with every
// hub present.  The gossip that says which hubs are linked is second-hand and,
// with damped event gossip, up to 30 s old: a hub that has just died can still
// look linked (nightly 2026-11-06, test_95 "hub5 down").  So the gate asks the
// hubs themselves.  The asking hub floods ROLLCALL to its peers; each hub passes
// it on (once: the shared seen_forwards ring), remembers the link it arrived on,
// and answers ROLLCALL_ACK back down that link; a relay routes every ACK of that
// roll call the same way.  A hub that has not answered within ROLLCALL_WAIT is
// missing.  An unanswered ACK can only make the gate refuse, never pass it.
//   ROLLCALL      hub->hub  rid|origin_uuid|origin_ts
//   ROLLCALL_ACK  hub->hub  rid|hub_uuid
// Hub <-> hub only.  Every hub the mesh admits answers (MESH_MIN_VERSION
// 2.5.3 and later), so no hub announces it.  Mirrors irchub/hub.h.
pub const CMD_HUB_ROLLCALL: u8 = 0x8C;
pub const CMD_HUB_ROLLCALL_ACK: u8 = 0x8D;
/// Presence v2 (docs/plans/2026-11-14_presence_v2_plan.md, phase 1): one
/// versioned record per hub.  Hub <-> Hub only, text payload, one frame each:
/// `S|origin|epoch|seq|ttl|caps|links|bots` (ttl 0 = this peer only),
/// `G|origin:epoch:seq,...` / `W|...` (digest; W asks for a G back),
/// `R|origin` (pull: answer S ttl 0).  Unknown tags are ignored.  presence2.rs.
pub const CMD_PRESENCE2: u8 = 0x8E;
/// Phase 5 (presence v2 K): the bots tree is pushed as row deltas with the new
/// tree's hash; a bot whose hash mismatches pulls the whole tree.
pub const CMD_BOT_TREE_DELTA: u8 = 0x8F;
pub const CMD_BOT_TREE_PULL: u8 = 0x90;
/// 2.5.4: a bot's config as a line edit of the text it holds (cfg_delta.rs):
/// `"<base sha256>|<new sha256>\n"` + =n / -n / +line ops.  The bot rebuilds
/// the full text, checks both hashes and runs its full-config apply on it;
/// any doubt is a CMD_CONFIG_PULL, answered with a full CMD_CONFIG_DATA.
pub const CMD_CONFIG_DELTA: u8 = 0x91;
/// `bot resync <nick|uuid|all>`: every hub queues a full config push to the
/// named bot (or all of its bots), whatever they hold.  Hub <-> hub flood
/// `"<id>|<ts>|<bot uuid or *>"`, deduplicated by id (op_forward_seen) and
/// dropped past CFG_RESYNC_TTL; the admin request carries the bot alone.
pub const CMD_CFG_RESYNC: u8 = 0x92;
pub const CMD_ADMIN_BOT_RESYNC: u8 = 0x93;
/// `server rebalance force` (2.5.4): move one bot onto the first server of
/// its order.  Hub <-> hub flood `"<id>|<ts>|<bot uuid>"` (deduplicated by id,
/// dropped past CFG_RESYNC_TTL, only to peers that take the pool); the bot's
/// own hub sends it the frame with its own uuid, and the bot reconnects there
/// unless it is on it already.
pub const CMD_BOT_MOVE: u8 = 0x98;
/// Bot -> Hub: its channels, one token each (bot show).
pub const CMD_BOT_CHAN_STATE: u8 = 0x9A;
/// Hub -> Bot: dial this pinned hub next (bot move).
pub const CMD_BOT_HUB_MOVE: u8 = 0x9B;
/// Console: bot move <bot> hub [<to>]|server <to>.
pub const CMD_ADMIN_BOT_MOVE: u8 = 0x9C;
/// 2.5.5 `bot move` from any hub (plan H2).  A console hub the bot is not on
/// floods `"<id>|<ts>|<origin hub uuid>|<admin uuid>|<bot uuid>|<kind>|<to>"`
/// (deduplicated by id, dropped past CFG_RESYNC_TTL, only to 2.5.5 peers).
/// The bot's home hub re-checks the admin's +b from its own copy of the user
/// record, acts, and floods `"<id>|<origin hub uuid>|<reply text>"` back; the
/// origin hands the reply to the console that asked (BOT_MOVE_WAIT s, else
/// bot.no_answer).  kind hub with an empty `<to>` drops the bot's link (the
/// old `bot kick`; CMD_ADMIN_DISCONNECT_BOT 0x21 is retired and reserved).
pub const CMD_BOT_MOVE_REQ: u8 = 0x9D;
/// Hub <-> Hub flood back to the origin.
pub const CMD_BOT_MOVE_ANS: u8 = 0x9E;
/// console: acl unblock <ip> (2.5.5)
pub const CMD_ADMIN_ACL_UNBLOCK: u8 = 0x9F;
/// 2.5.5 network id (docs/plans/2026-11-28_network_id_plan.md in irchub,
/// netid.rs).  CMD_PEER_NETID: "<hex>|<P|S>|<fp>/<uuid>/<ts>,..." -- the first
/// frame both ends of a peer link send, and again on any change.  CMD_NET_ID:
/// "<hex>|<P|S>" to a bot, the first frame after its auth ACK.  A 2.5.4 node
/// ignores both.
pub const CMD_PEER_NETID: u8 = 0xA0;
pub const CMD_NET_ID: u8 = 0xA1;
/// Hub -> Bot: "<addr>/<fp>,..." -- this bot's config is held because its hub
/// list names hub keys the network does not know; "" = the hold is lifted.
/// Sent only on a change of the hold.
pub const CMD_NET_HELD: u8 = 0xA2;
/// Bot -> Hub (2.5.5): "<ip>|-" -- the address the bot dials IRC from, its
/// vhost, or "-" = the address its link comes from.  Sent after
/// CMD_NET_ID; volatile (`HubClient.bot_irc_src`, the
/// presence 'b' item's 10th field): maxperhost counts bots of one source as
/// one host (server order plan §12).
pub const CMD_BOT_IRC_SRC: u8 = 0xA4;
/// CMD_ADMIN_SET_PEER_ADDR "<#|uuid|name>|<ip|host>|<port|>" (console -> its
/// own hub, 2.5.6): a linked hub's address; an empty port keeps the current
/// one.  Answered with peer.set setting=address.
pub const CMD_ADMIN_SET_PEER_ADDR: u8 = 0xA5;
/// CMD_REKEY_ACK "ok|<pub_b64>" / "no|<pub_b64>" (hub -> bot, 2.5.7, review
/// 2026-12-13 CM-4): answers a "pub" CMD_BOT_DELTA from a bot that linked
/// with the 68-byte hello: "ok" when the key now stored for it is that one.
pub const CMD_REKEY_ACK: u8 = 0xA6;
/// CMD_BOT_FLOOD (2.5.7, review BF-3): a bot-wide ignore (ircbot botflood).
///   bot -> hub  "<kind>|<source>|<n>:<s>|<since>|<until>": kind cmd (source:
///               a user record's name), msg / ctcp (a host), quiet ("*"), or
///               "reset|*|0:0|0|0" = the bot's table is empty now (sent at
///               every link-up, before its live ignores); until 0 = lifted.
///   hub <-> hub "<id>|<ts>|<bot uuid>|<kind>|<source>|<n>:<s>|<since>|<until>",
///               flooded like CMD_CFG_RESYNC (seen ring, FLOOD_FWD_TTL).
/// Every hub keeps the volatile table `flood list` shows (HubFlood).
pub const CMD_BOT_FLOOD: u8 = 0xA7;
/// CMD_FLOOD_CLEAR (2.5.7, BF-3): `flood clear`.
///   hub -> bot  "<source>" or "*" (every ignore, and quiet mode ends); the
///               bot answers with CMD_BOT_FLOOD lines.
///   hub <-> hub "<id>|<ts>|<bot uuid>|<source or *>", flooded; the hub the
///               bot is linked to passes it on to the bot.
pub const CMD_FLOOD_CLEAR: u8 = 0xA8;
/// CMD_ADMIN_FLOOD (console -> its own hub, 2.5.7, BF-3): "list|[bot]" ->
/// flood.list with a flood record per live ignore; "clear|<bot>|<source|all>"
/// (+a) -> flood.clear.
pub const CMD_ADMIN_FLOOD: u8 = 0xA9;
/// Every bot's ignores, mesh-wide (volatile).
pub const MAX_FLOOD_ENTS: usize = 256;
/// A host or user name, as ircbot's.
pub const FLOOD_SRC_MAX: usize = 128;
/// cmd msg ctcp quiet reset (C buffer size).
pub const FLOOD_KIND_MAX: usize = 8;
/// Seconds a relayed flood frame stays valid.
pub const FLOOD_FWD_TTL: i64 = 60;
/// CMD_BOT_FLOOD per bot per CHAN_EVENT_WINDOW.
pub const FLOOD_REPORT_MAX: i32 = 80;
/// console: "show" -- this hub's network id, state, known hubs, held bots;
/// "join|<hex>|<hub add payload>" -- an empty hub (no peers, no bots, no
/// revoked bots) drops its synced store and joins that network (§6).
pub const CMD_ADMIN_NETWORK: u8 = 0xA3;
pub const NETID_HEX_LEN: usize = 32;
/// s every peer agreed, nothing changed
pub const NETID_SEAL_HOLD: i64 = 300;
/// the known-hub set (fp of each hub key)
pub const MAX_KNOWN_HUBS: usize = 64;
/// an entry nobody re-announced
pub const KNOWN_HUB_TTL: i64 = 7 * 86400;
/// each hub re-announces its set
pub const KNOWN_HUB_RESTAMP: i64 = 6 * 3600;
/// s the console waits for the home hub.
pub const BOT_MOVE_WAIT: i64 = 15;
/// remote moves in flight on one hub.
pub const BOT_MOVE_SLOTS: usize = 8;
/// console hub adds waiting on a lookup (2.5.6).
pub const ADDR_WAIT_SLOTS: usize = 4;
/// their payload, "join|" + netid + hub add.
pub const ADDR_WAIT_PAYLOAD: usize = 768;
/// longest a console waits for one lookup.
pub const ADDR_WAIT_SECS: i64 = 30;
/// reply text carried back.
pub const BOT_MOVE_ANS_MAX: usize = 2048;
/// Bots moved at once (and <= a quarter of those up).
pub const REBALANCE_WAVE_MAX: usize = 5;
/// s a wave may take before the next.
pub const REBALANCE_WAVE_WAIT: i64 = 120;
/// Console -> hub (2.5.4): the server pool.  list | add|<hp>|<k=v,...> |
/// set|<what>|<k=v,...> | del|<what>|<0|1 force> | clear|<what> | net |
/// netset|<k=v,...>.  The changing forms need +s.
pub const CMD_ADMIN_POOL: u8 = 0x97;
pub const CFG_RESYNC_TTL: i64 = 60;
/// 2.5.4 hash-first anti-entropy (irchub docs/plans/2026-11-20_sync_digest_plan.md).
/// Hub <-> hub, point-to-point: `"v|1\n"` + one `"s|<kind>|<records>|<sha256hex>\n"`
/// per record kind (sync_digest.rs) in place of the periodic full state, or
/// `"r|<kind>[,<kind>...]\n"` / `"r|*\n"` to pull a peer's records of those
/// kinds.  A peer whose version is not known yet gets the full round; so
/// does every SYNC_DIGEST_FULL_EVERY-th round (the backstop), and a kind
/// still differing after SYNC_DIGEST_STUCK repaired rounds sends the whole
/// state both ways.  As hub.h.
pub const CMD_SYNC_DIGEST: u8 = 0x94;
pub const SYNC_DIGEST_FULL_EVERY: u32 = 6;
pub const SYNC_DIGEST_STUCK: u32 = 3;
pub const SYNC_DIGEST_WARN_EVERY: i64 = 3600;
/// Seconds the asking hub waits for the answers.
pub const ROLLCALL_WAIT: i64 = 3;
/// A relayed roll call older than this is dropped.
pub const ROLLCALL_TTL: i64 = 30;
/// Seconds a relay routes the answers back.
pub const ROLLCALL_KEEP: i64 = 10;
/// Roll calls in flight here, asked or relayed.
pub const MAX_ROLLCALLS: usize = 16;
/// 16 random bytes in hex + NUL.
pub const ROLLCALL_ID_LEN: usize = 33;
pub const HUB_LINK_AAD_LEN: usize = 13;
/// Review 7: ephemeral keys of the HUBv3 hellos accepted in the last
/// HELLO_SEEN_SECS (the hello's freshness window); a repeat is a replay.
pub const HELLO_SEEN_MAX: usize = 128;
/// HM-2: twice the +-60 s skew window, +1: a fast-clocked sender's hello stays
/// acceptable that long.
pub const HELLO_SEEN_SECS: i64 = 121;
/// Revoke list ceiling; the oldest is dropped past it.
pub const MAX_REVOKED: usize = 1024;
/// Seconds an online bot gets to answer CMD_BOT_RETIRE.
pub const RETIRE_GRACE_SEC: i64 = 10;
/// rid bytes, [A-Za-z0-9-].
pub const USER_CHAN_RID_MAX: usize = 32;
/// s, per bot connection.
pub const USER_CHAN_REQ_WINDOW: i64 = 60;
/// requests per window, the rest dropped.
pub const USER_CHAN_REQ_MAX: i32 = 20;
pub const CHAN_EVENT_TARGET_MAX: usize = 120;
pub const CHAN_EVENT_DETAIL_MAX: usize = 160;
pub const CHAN_EVENT_WINDOW: i64 = 60;
pub const CHAN_EVENT_MAX_PER_WINDOW: i32 = 30;
// kind = "mode" (2.4.5, docs/modes.md §3.1): apply the stored modes of a
// channel once.  The DO payload carries nothing extra (eid|mode|channel); the
// elected bot reads the stored C| modes + c| key (it has them in its config)
// and sends the MODE line(s) that move the live modes there.  DONE ok|detail,
// or fail|reason; a `channel op` to a nick that is not authorised on a +bitch
// channel answers fail|bitch, which the origin turns into
// channel.not_authorised.
/// Seconds: local bots' answers (whole seconds: >= 2 s).
pub const CHAN_ELECT_PROBE_WAIT: i64 = 3;
/// Seconds: other hubs' answers (their probe wait + 2).
pub const CHAN_ELECT_MESH_WAIT: i64 = 5;
/// Seconds: one bot's DONE.
pub const CHAN_ELECT_DO_WAIT: i64 = 5;
/// Seconds: one hub's ELECT_DONE (it may retry its own bots).
pub const CHAN_ELECT_HUB_WAIT: i64 = 12;
/// Seconds: hard end of any election.
pub const CHAN_ELECT_TTL: i64 = 40;
/// An origin whose mesh view is still settling holds its mesh ask (Hold):
/// up to CHAN_ELECT_SETTLE s after start while configured peers are still
/// dialing, or while a peer linked less than that ago has not yet named its
/// version (sync_held).  At most CHAN_ELECT_HOLD_MAX s, once per election;
/// HOLD_MAX + PROBE + MESH + DO + HUB_WAIT stays within CHAN_ELECT_TTL.
pub const CHAN_ELECT_SETTLE: i64 = 10;
pub const CHAN_ELECT_HOLD_MAX: i64 = 10;
/// Every hub holds a copy of every election it relays, so the table is the
/// mesh's elections in flight, not this hub's: 16 filled on a 10-hub net
/// (nightly 2026-11-24).  A relay with nothing to do frees its copy
/// CHAN_ELECT_MESH_WAIT s after its answer (elect::tick).
pub const MAX_CHAN_ELECTIONS: usize = 64;
/// A bot's own request (op / invite / key / unban) may take a slot only
/// while fewer than MAX_CHAN_ELECTIONS - CHAN_ELECT_RESERVE are in flight:
/// the rest stay free for console and person requests (2026-11-24).
pub const CHAN_ELECT_RESERVE: usize = 16;
/// Own-op batching: an origin op election gathers the local bots' own op
/// requests for its channel CHAN_ELECT_BATCH_WAIT s before it probes, up to
/// CHAN_ELECT_BATCH_MAX bots; only when every hub known has
/// reported its version (which also gates ELECT_END; floor 2.5.4).
pub const CHAN_ELECT_BATCH_WAIT: i64 = 1;
pub const CHAN_ELECT_BATCH_MAX: usize = 32;
/// "Election table full": one warning, then a count every this many s.
pub const CHAN_ELECT_FULL_LOG: i64 = 60;
pub const CHAN_ELECT_REASON_MAX: usize = 48;

// Network-wide upgrade coordination (mirrors irchub/hub.h).
pub const CMD_UPGRADE_PREPARE: u8 = 0x5E;
pub const CMD_UPGRADE_READY: u8 = 0x5F;
pub const CMD_UPGRADE_COMMIT: u8 = 0x60;
pub const CMD_UPGRADE_RESULT: u8 = 0x61;
/// Longest UPGRADE_RESULT passed between hubs.
pub const UPGRADE_RESULT_RELAY_MAX: usize = 640;
pub const CMD_UPGRADE_ABORT: u8 = 0x62;
pub const CMD_ADMIN_UPGRADE_NET: u8 = 0x63;
pub const CMD_ADMIN_UPGRADE_STATUS: u8 = 0x64;

/// Sealed bot-to-bot relay across hubs (mirrors irchub/hub.h).  A
/// CMD_BOT_RELAY whose target is not connected here is stamped with a request
/// id and flooded to the peers; each delivers it as CMD_BOT_MSG to its own bot
/// or passes it on minus the link it came in on.  Loop-suppressed by the
/// shared seen-forwards ring; the target bot still checks the sealed payload
/// against the sender's key, so a peer cannot forge a command.  Hub <-> hub
/// only.  Payload: `id|origin_ts|sender_uuid|target_uuid|<sealed frame>`.
pub const CMD_BOT_RELAY_FWD: u8 = 0x65;
/// Seconds a forwarded relay stays deliverable.
pub const BOT_RELAY_FWD_TTL: i64 = 30;
/// CMD_BOT_RELAY a local bot may send per second; the rest are dropped.  Each
/// one not for a local bot goes to every peer, so one bot could fill them.
pub const BOT_RELAY_PER_SEC: i32 = 20;
/// A client with output queued that takes no byte of it for this long is
/// dropped: a bot or peer that stopped reading only looks connected.
pub const WRITE_STALL_TIMEOUT: i64 = 60;
/// 2.5.7: a bot whose own queue overflowed (its replies dropped oldest) and
/// that has taken no byte for this long is dropped: a reading bot never fills
/// its lanes, so this is a flood the bot does not read, not a slow link.
pub const OVERFLOW_STALL_TIMEOUT: i64 = 10;
/// A full DELTA/BULK lane's drop warning: one line per client this often.
pub const QUEUE_DROP_LOG_EVERY: i64 = 60;
/// A bot whose new session replaces a live one more often than this in an
/// hour is warned about: two processes with one key, or a stolen key.
pub const BOT_REPLACE_WARN_PER_HOUR: i32 = 3;

/// Drop the roll-up plan mesh-wide (mirrors irchub/hub.h).  Every hub that
/// followed a run keeps that run's plan in its own .irchub.cnf and walks any
/// bot that comes back behind it up to the target; an admin's
/// CMD_ADMIN_UPGRADE_STATUS "forget" drops it on the hub it is logged into
/// and floods this frame so every other hub drops its copy too.
/// Loop-suppressed by the seen-forwards ring, refused while the config
/// freeze (a run in flight) is up.  Hub <-> hub only.  Payload: `id|origin_ts`.
pub const CMD_UPGRADE_FORGET: u8 = 0x66;
/// Seconds a forwarded forget stays valid.
pub const UPGRADE_FORGET_TTL: i64 = 60;

/// A config broadcast (mirrors irchub/hub.h): the payload of CMD_PEER_SYNC,
/// sent by a hub to EVERY peer it is linked to (minus the one it forwards
/// for).  The receiver may rely on that when it forwards what it accepted: a
/// peer the sender is linked to right now already has the frame first hand,
/// so the forwarder skips it (the split horizon in `mesh`).  Point-to-point
/// syncs (the reply to CMD_SYNC_REQUEST, the sync a new link opens with) stay
/// CMD_PEER_SYNC.  Every hub the mesh admits knows it.
pub const CMD_PEER_BCAST: u8 = 0x67;

/// Admin -> Hub: this hub's traffic counters since it started (read-only,
/// empty payload).  Reply lines, zero rows left out:
///   stats|up=<s>
///   cfg|sent=<n>|same=<n>|lost=<n>        full config pushes to bots
///   sync|frames=<n>|noop=<n>|records=<n>|applied=<n>   PEER_SYNC/BCAST in
///   op|0x<cc>|rx=<frames>/<bytes>|tx=<frames>/<bytes>
/// "same" = a push skipped because that bot was already sent the identical
/// config; "lost" = a queued push dropped on overflow (that bot is re-sent
/// the next one in full).  rx counts every authenticated frame this hub
/// decrypted, tx every frame it sent from its outbound queues (the ping/pong
/// keepalive and direct admin/bot replies are not queued and not counted).
pub const CMD_ADMIN_STATS: u8 = 0x68;

/// Activity (last seen / last used), mirrors irchub/hub.h.  An admin/oper's
/// last_seen and a usermask's last_used are max-merged values OUTSIDE the LWW
/// config: they only ever rise, a rise is never a config change (no record
/// forward, no bot push), and every hub converges on the latest time any node
/// saw.  A node reports a record only on its first use within an
/// ACTIVITY_BUCKET (a clock hour), with that use's exact time.  A hub keeps
/// max(stored, ts) and forwards to its other peers only the lines that raised
/// its value.  PEER_SYNC / CONFIG_PUSH max-merge the same fields as repair.
/// A ban's last use (a bot saw an unauthorised member match a listed,
/// non-sticky ban) cannot ride its B| line: it lives beside the record
/// (`ConfigEntry::last_used`), is saved as a bu| line in the cnf, and a hub
/// repairs a peer by sending all of them as CMD_ACTIVITY right after the
/// link's initial sync (`activity::send_bans`).
///
///   CMD_ACTIVITY        bot -> hub, hub <-> hub.  Lines:
///                         a|<user_uuid>|<ts>          (admin or oper)
///                         m|<user_uuid>|<mask>|<ts>
///                         B|<#chan|*>|<mask>|<ts>     (a listed ban's last use)
///   CMD_ACTIVITY_QUERY  bot -> hub: <req_id>|users   or
///                                   <req_id>|masks|<user_uuid or *>
///                       ("masks" answers that user's a| line too)
///   CMD_ACTIVITY_REPLY  hub -> bot: first line <req_id>|<more>, then a|/m|
///                       lines; chunked under MAX_BUFFER, more=0 on the last.
pub const CMD_ACTIVITY: u8 = 0x69;
pub const CMD_ACTIVITY_QUERY: u8 = 0x6A;
pub const CMD_ACTIVITY_REPLY: u8 = 0x6B;
/// Report the first use per this many seconds.
pub const ACTIVITY_BUCKET: i64 = 3600;
/// A reported time this far ahead of our clock is refused: activity only
/// rises, so one bogus future stamp would stick for good.
pub const ACTIVITY_MAX_FUTURE: i64 = 300;
/// How far past this node's clock a replicated record's stamp may run
/// (`state::ts_ahead`; 2.5.7: 300 s, was 3600); room for `lww_next_ts` stepping past now under a
/// burst of edits.
pub const LWW_MAX_FUTURE: i64 = 300;
pub const ACTIVITY_REQ_ID_MAX: usize = 32;
/// After a peer link drops, ask the remaining peers for a full sync this many
/// seconds later: a forwarder may have skipped us on the strength of that
/// link in the moment before the drop reached its gossip.
pub const SYNC_RESYNC_AFTER_LINK_LOSS: i64 = 5;

// ---- SSH admin console (docs/console.md) --------------------------------
// The hub's only admin interface: an SSH server on the hub's own port, run on
// a console thread (console::ssh) that never touches HubState.  Each
// logged-in console reaches the core over its own socketpair, as an admin
// connection that is already authenticated (HubClient::internal): plaintext
// frames len(4, big-endian) || op(1) || payload.  CMD_CONSOLE is the one
// opcode that exists only there -- console -> core "sub|<topics>" /
// "get|tree" / "get|log", core -> console "<topic>|<data>" events.  It
// never appears on the network.  Mirrors irchub hub.h.
pub const CMD_CONSOLE: u8 = 0x6C;
/// core -> console: the reply to the request in flight.
pub const CONSOLE_REPLY: u8 = 0x00;
/// SSH connections not yet logged in.
pub const CONSOLE_MAX_PREAUTH: usize = 8;
/// Open consoles.
pub const CONSOLE_MAX_SESSIONS: usize = 8;
/// Connect -> running shell, seconds.
pub const CONSOLE_LOGIN_GRACE: u64 = 20;
/// Seconds without a keystroke.
pub const CONSOLE_IDLE_TIMEOUT: i64 = 1800;
/// Refused keys before the drop.
pub const CONSOLE_MAX_AUTH_TRIES: u32 = 3;
/// The first bytes of an accepted connection decide console vs. bot/peer.  A
/// sender that has not produced 4 bytes within this window is treated as the
/// bot/peer protocol (whose own pre-auth timeout then applies).
pub const CONSOLE_SNIFF_MS: i64 = 2000;
/// Core-side queue towards one console.  A reply that does not fit closes the
/// console (fail-secure); an event or log line that does not fit is dropped
/// and counted ("drop|<n>").
pub const CONSOLE_CORE_OUTQ_MAX: usize = 1024 * 1024;
/// In-memory ring of recent log lines the log view and "log on" replay.
pub const CONSOLE_LOG_RING: usize = 1024;
pub const CONSOLE_LOG_LINE_MAX: usize = 512;
pub const CONSOLE_NAME_MAX: usize = 64;
/// Largest control / session frame either side accepts.
pub const CONSOLE_FRAME_MAX: usize = 4 * 1024 * 1024;

pub const MAX_PENDING_CHAN_REQUESTS: usize = 200;
pub const CHAN_REQUEST_TIMEOUT: i64 = 45;

// ---- Network upgrade run (CMD_UPGRADE_*, CMD_ADMIN_UPGRADE_NET) -----------
// One run at a time per hub: the whole point is that exactly one plan drives
// the mesh while the config is frozen.
/// A run spans the whole mesh, not one hub's clients: every registered bot
/// (the config holds at most MAX_BOTS mesh-wide), every hub the mesh can know
/// (MAX_MESH_HUBS remote plus MAX_PEERS direct), plus this hub.  Sized to
/// MAX_CLIENTS + 1 it left 10 bots out of an 11-hub, 100-bot network.
pub const MAX_UPGRADE_NODES: usize = MAX_BOTS + MAX_MESH_HUBS + MAX_PEERS + 1;
/// Downstream routes a follower remembers for a run it is only relaying: one
/// per node it forwarded an answer for.  See `state::UpgradeRoute`.
pub const MAX_UPGRADE_ROUTES: usize = MAX_UPGRADE_NODES;
/// A selective run (CMD_ADMIN_UPGRADE_NET's 8th field) names at most this many
/// nodes; an empty selection is the whole network.
pub const MAX_UPGRADE_SELECT: usize = 16;
/// How long after a committed bot was seen back on the target its "ok" may
/// take before the driver counts it done anyway (seconds).
pub const UPGRADE_OPS_GRACE: i64 = 240;
/// The staged new binary's `-selftest` timeout.
pub const SELFTEST_TIMEOUT: u64 = 15;
/// Releases listed by the console's "upgrade releases" query, per product.
pub const MAX_UPGRADE_RELEASES: usize = 24;

// ---- Offline roll-up (upgrade plan, Task 7) -------------------------------
// A node that was down, or homed elsewhere, when a run went through comes back
// on the old build.  The hub brings it up to the last completed run's target
// by itself, ONE node at a time and WITHOUT freezing the config: a single late
// bot is not a reason to hold the whole network's config still.  Bounded on
// purpose — a node that keeps failing must not be re-committed on every
// reconnect.
/// Attempts per node, per hub lifetime.
pub const ROLLUP_MAX_TRIES: i32 = 3;
/// Seconds between attempts on one node.
pub const ROLLUP_COOLDOWN: i64 = 900;
/// Seconds after a run completes before late nodes are chased.
pub const ROLLUP_SETTLE: i64 = 20;
/// Give up on one attempt after this many seconds.
pub const ROLLUP_TIMEOUT: i64 = 300;
/// Nodes remembered in the attempt ledger.
pub const MAX_ROLLUP_TRIES: usize = 64;
/// A plan only exists while somebody is owed it: it is dropped as soon as
/// every registered bot and every known hub is on the target, and after this
/// long regardless -- a bot down for a day is likely coming back, one down for
/// months is not, and its admin can still run an upgrade by hand.
pub const ROLLUP_PLAN_TTL: i64 = 7 * 86400;
/// HL4-13: "is anyone still owed the plan" (bots x clients + roster, every
/// hub) is asked at most this often, not on every maintenance second; a
/// finished plan is dropped within a minute.
pub const ROLLUP_OWED_SECS: i64 = 60;

// Multi-step upgrades (2.5.1): a target some node cannot jump to directly is
// reached through the intermediate releases the manifests name, one ordinary
// run per step.  See `upgrade::plan_begin`.
/// Longer paths are refused at start.
pub const MAX_UPGRADE_STEPS: usize = 16;
/// Seconds between steps, and after boot.
pub const UPGRADE_PLAN_SETTLE: i64 = 60;
/// A plan with no progress for this long is dropped.
pub const UPGRADE_PLAN_TTL: i64 = 86400;
/// How long a next step waits for the mesh to relink.
pub const UPGRADE_PLAN_MESH_WAIT: i64 = 300;
/// A step cut off this often goes on hold.
pub const UPGRADE_PLAN_RERUNS: i32 = 3;
/// Nodes one plan remembers leaving behind; then it holds again.
pub const MAX_PLAN_LEFT: usize = 12;
/// The driver says it is alive this often.
pub const UPGRADE_PLAN_BEAT: i64 = 60;
/// Then another hub takes the plan over.
pub const UPGRADE_DRIVER_SILENCE: i64 = 900;
/// An `upgrade abort` is re-sent to every peer link that comes up for this
/// long, so a planner restarting onto a step when it was typed still gets it.
pub const UPGRADE_CANCEL_HOLD: i64 = 600;
/// s after a restart that its RESULT goes to every new peer link
pub const UPGRADE_RESULT_RESEND: i64 = 60;
/// Stop waiting for READY acks.
pub const UPGRADE_PREPARE_TIMEOUT: i64 = 45;
/// PREPARE also stays open this long after the node table last grew: a hub
/// several hops out is unknown to the driver until its first READY arrives.
pub const UPGRADE_PREPARE_SETTLE: i64 = 3;
/// A committed node must be back, upgraded, by now.
pub const UPGRADE_COMMIT_TIMEOUT: i64 = 420;
/// Bots go in waves so a channel never loses every bot at once.
pub const UPGRADE_BOT_WAVE_MAX: usize = 4;
/// Never commit more than 1/N of the bots at once.
pub const UPGRADE_BOT_WAVE_DIVISOR: usize = 4;
/// How long a CMD_UPGRADE_PREPARE this hub acknowledged stays commitable.  A
/// driver that stalls mid-roll has to ask again rather than commit against a
/// stale plan.
pub const UPGRADE_PREPARE_TTL: i64 = 900;
/// The absolute bound on one PREPARE: however alive the run is, a COMMIT this
/// long after the PREPARE is refused.  UPGRADE_PREPARE_TTL then counts only the
/// silence of the run (hub: the director's plan beat for this run id), not the
/// age of the PREPARE.  Mirrors ircbot/bot.h.
pub const UPGRADE_PREPARE_MAX: i64 = 21600;

pub const MESH_ANTI_ENTROPY_INTERVAL: i64 = 300;
pub const MAX_BOT_ENTRIES: usize = 64;

// ---- Modes / settings / bans records (docs/modes.md §2, 2.4.5) -------------
// C|<#chan>|<modes>|<settings>|<op>|<ts>   channel settings (console only)
// D|<modes>|<settings>|<ts>                network defaults (console only)
// B|<#chan|*>|<mask>|<expires>|<flags>|<setter>|<reason>|<op>|<ts>   one ban
// They live in `global_entries` beside c|, under the same LWW store.  Every
// field is capped at the single ingest point (storage::put_record), and the
// bulk ceilings below grow by exactly these counts x line sizes, so they stay
// hard bounds.  Mirrored in ircbot/bot.h.  MAX_BANS_TOTAL counts live bans
// AND tombstones.
/// c| and C| records each.
pub const MAX_CHANNELS: usize = MAX_BOT_ENTRIES;
/// Modes field, e.g. "+stnkl 20".
pub const C_MODES_MAX: usize = 64;
/// C| settings field.
pub const C_SETTINGS_MAX: usize = 512;
/// D| settings field.
pub const D_SETTINGS_MAX: usize = 512;
pub const BAN_MASK_MAX: usize = 120;
pub const BAN_REASON_MAX: usize = 120;
/// Admin name or bot uuid, with the NUL.
pub const BAN_SETTER_MAX: usize = 64;
pub const MAX_BANS_PER_CHAN: usize = 100;
/// Bans whose channel is "*".
pub const MAX_GLOBAL_BANS: usize = 100;
pub const MAX_BANS_TOTAL: usize = MAX_CHANNELS * MAX_BANS_PER_CHAN + MAX_GLOBAL_BANS;
// One serialized line each: tag + every field at its cap + op + 20-digit
// stamp + separators + newline, rounded up.
pub const C_LINE_MAX: usize = 704;
pub const D_LINE_MAX: usize = 640;
pub const B_LINE_MAX: usize = 448;
/// `K|<#chan>|<key>|<modes>|<ts>`: what the bots saw on IRC (learned key, M_K /
/// M_I bits).  Never existence: kept only while the channel's c| is add, one
/// per channel, dropped with it (docs/plans/2026-10-20_learned_state_purge_plan.md).
pub const K_LINE_MAX: usize = 2 + MAX_CHAN + MAX_KEY + 32;
/// M_K | M_I
pub const K_MODES_MASK: i32 = 64 | 128;
/// `bu|<#chan|*>|<mask>|<last_used>`: a ban's last use, cnf only (activity).
pub const BU_LINE_MAX: usize = MAX_CHAN + BAN_MASK_MAX + 32;
/// Server pool (irchub docs/plans/2026-10-29_server_pool_plan.md, 2.5.4): N|
/// one per network, S| one per server entry, both in `global_entries` under
/// the same LWW store (`storage::put_record`, validated by pool_rec).  Live
/// S| entries are capped at MAX_POOL_SERVERS and their tombstones, which are
/// never autopurged (they stop a re-migration reviving a deleted server), at
/// MAX_POOL_TOMBS; past that the oldest tombstone goes.  Mirrored in
/// ircbot/bot.h.
/// v1 uses POOL_DEFAULT_NET only.
pub const MAX_NETWORKS: usize = 4;
pub const MAX_POOL_SERVERS: usize = 64;
pub const MAX_POOL_TOMBS: usize = 64;
/// pool_rec::POOL_N_LINE_MAX / POOL_S_LINE_MAX spelled out: consts.rs is
/// built standalone by the testnet tools (pool.rs tests check they agree).
pub const POOL_N_LINE_MAX_CFG: usize = 2 + 16 + 32 + 64 + 8 * (64 + 1) + 4 + 3 + 3 + 20 + 16;
pub const POOL_S_LINE_MAX_CFG: usize = 2 + 36 + 16 + 253 + 5 + 3 + 4 + 8 + 64 + 3 + 20 + 16;
/// pool_rec::POOL_J_LINE_MAX (2.5.7): one J| per S| entry.
pub const POOL_J_LINE_MAX_CFG: usize = 2 + 36 + 1 + 8 + 1 + 5 + 1 + 3 + 1 + 20 + 16;
/// pool_rec::POOL_R_LINE_MAX: a bot's R| order (in its payload only).
pub const POOL_R_LINE_MAX_CFG: usize = 2 + 8 + 4 + 4 + 3 + 4 + 64 * (36 + 1) + 20 + 16;
/// pool_rec::POOL_IU_LINES_MAX: a bot's I| and U| lines (2.5.7 PL-2, HP-1;
/// in its payload only).
pub const POOL_IU_LINES_MAX_CFG: usize =
    (2 + 3 * (46 + 1 + 253 + 1) + 20 + 16) + (2 + 1 + 1 + 20 + 16);
pub const POOL_RECORDS_MAX: usize = MAX_NETWORKS * POOL_N_LINE_MAX_CFG
    + (MAX_POOL_SERVERS + MAX_POOL_TOMBS) * POOL_S_LINE_MAX_CFG
    + (MAX_POOL_SERVERS + MAX_POOL_TOMBS) * POOL_J_LINE_MAX_CFG
    + POOL_R_LINE_MAX_CFG;
/// `global_entries`: the old c/m/o rows (MAX_BOT_ENTRIES), then C, D, B, N, S,
/// and (2.5.7) J: the TLS setting of a server, one per S| entry.
pub const MAX_GLOBAL_ENTRIES: usize = MAX_BOT_ENTRIES
    + MAX_CHANNELS
    + 1
    + MAX_BANS_TOTAL
    + MAX_NETWORKS
    + MAX_POOL_SERVERS
    + MAX_POOL_TOMBS
    + MAX_POOL_SERVERS
    + MAX_POOL_TOMBS;
/// Live bans one bot may hold per channel.
pub const BOT_BANS_PER_CHAN: usize = 10;
/// Tombstone age kept when purge is off (seconds).
pub const TOMB_MIN_AGE_OFF: i64 = 7 * 86400;
/// Seconds a bot-written ban may exceed bantime.
pub const BAN_BOT_SLACK: i64 = 60;
/// Built-in bantime (minutes).
pub const BANTIME_DEFAULT_MIN: i64 = 120;
/// Seconds between expiry sweeps.
pub const BAN_SWEEP_INTERVAL: i64 = 60;
/// What C|, D|, B| and K| add to a bulk payload at their caps.
pub const MODES_RECORDS_MAX: usize = MAX_CHANNELS * C_LINE_MAX
    + D_LINE_MAX
    + MAX_BANS_TOTAL * B_LINE_MAX
    + MAX_CHANNELS * K_LINE_MAX;

pub const MAX_HUB_USER_RECORDS: usize = 40;
/// The admin floor (`access::admin_floor_restore`): +a removals stamped
/// within this many seconds of the newest one are one race and are all
/// undone; the ring of remembered 'a' flag drops.
pub const ADMIN_FLOOR_WINDOW: i64 = 60;
pub const ADMIN_DROP_LOG: usize = 16;
pub const MAX_HUB_USER_MASKS: usize = 200;
/// Admin flags and oper channel bindings (user_flags plan §3.1).  The
/// letters in their canonical order: a full, b bots, c channels, h hub,
/// o opers, u upgrades.  Mirrored in ircbot/bot.h.
/// s: server pool (2.5.4).
pub const USER_FLAG_LETTERS: &str = "abchosu";
pub const USER_FLAGS_MAX: usize = 7;
/// One uf| per user record.
pub const MAX_HUB_USER_FLAGS: usize = MAX_HUB_USER_RECORDS;
/// uc| records, live and tombstones.
pub const MAX_HUB_CHAN_BINDS: usize = 400;
/// The stamp `access::migrate` writes: older than any real record.
pub const USER_ACCESS_MIGRATE_TS: i64 = 1;

// ---- Bulk-payload ceilings (Change 5) --------------------------------------
// Hard upper bounds on generated config / sync payloads, derived entirely
// from the record-count constants above so they auto-track whatever an
// operator sets.  These bound the *allocation cap*, not the bytes actually
// sent (payloads carry only real records at real sizes).
//
// They are true hard bounds because ingest is bounded: per-bot state is
// restricted to the whitelist {t,n,h,pub,seen,d,hl} with per-key value caps in
// storage::update_entry, so a bot has at most BOT_SYNC_FIELDS entries whose
// lines never approach value[1024].  Keep this shared contract identical with
// ircbot/bot.h (MAX_CONFIG_PAYLOAD).
/// {t,n,h,pub,seen,d,hl} = 7, +slack (pm went in 2.5.5); hl has its own HL_LINE_MAX.
pub const BOT_SYNC_FIELDS: usize = 9;
pub const GLOBAL_LINE_MAX: usize = 1088;
pub const BOT_FIELD_LINE: usize = 320;
pub const USER_LINE_MAX: usize = 384;
pub const MASK_LINE_MAX: usize = 352;
pub const BLINE_MAX: usize = 448;
/// hm|<ts>|<mask>\n: a bot's own mask in its config payload.
pub const HM_LINE_MAX: usize = 3 + 20 + 1 + MAX_MASK_LEN + 1;
pub const PEER_LINE_MAX: usize = 256;
/// uf|<uuid>|<flags>|<ts>
pub const UF_LINE_MAX: usize = 96;
/// uc|<uuid>|<chan>|add/del|<ts>
pub const UC_LINE_MAX: usize = 160;
/// What uf| and uc| add to a bulk payload at their caps.
pub const USER_ACCESS_RECORDS_MAX: usize =
    MAX_HUB_USER_FLAGS * UF_LINE_MAX + MAX_HUB_CHAN_BINDS * UC_LINE_MAX;
/// rv|uuid|pub|pub_ts|nick|wiped|del_ts
pub const RV_LINE_MAX: usize = 256;
/// hs|<name>|<value>|<ts>
pub const HS_LINE_MAX: usize = 96;
/// Single-node cron settings: hs|cr.<b|h>.<uuid>.
pub const MAX_CRON_RECS: usize = 128;
/// yes, silent, manual, no, failed:<why>.
pub const CRON_STATUS_MAX: usize = 31;
/// hs| settings the registry may hold.
pub const HUB_GSETTINGS_MAX: usize = 8;
/// hl|<addr>/<fp>,...: the hubs a bot dials, pushed by the bot, stored as its
/// per-bot entry "hl" (never sent to bots).  <fp> = hex of SHA-256(the hub's
/// Ed25519 key)[0..8].  Mirrors ircbot's bot.h.
pub const HL_ADDR_MAX: usize = 80;
pub const HL_FP_LEN: usize = 16;
/// ircbot MAX_HUBS.
pub const HL_ENTRIES_MAX: usize = 10;
pub const HL_VALUE_MAX: usize = HL_ENTRIES_MAX * (HL_ADDR_MAX + 1 + HL_FP_LEN + 1);
/// b|<uuid>|hl|<value>|<ts>
pub const HL_LINE_MAX: usize = HL_VALUE_MAX + 64;
/// 2.5.7 global deny list (gacl.rs): live entries, live + tombstones, fields
/// of a gx| line, and one gx| line at its caps (C hub.h).
pub const MAX_GLOBAL_ACL_LIVE: usize = 64;
pub const MAX_GLOBAL_ACL: usize = 128;
pub const GACL_FIELDS: usize = 9;
pub const GACL_LINE_MAX: usize = 640;
const _: () = assert!(
    3 + IP_ACL_PATTERN_MAX + 3 + 2 * 20 + 3 * 37 + 3 * ACL_BY_NAME_MAX + ACL_REASON_MAX + 12
        <= GACL_LINE_MAX,
    "GACL_LINE_MAX fits a whole gx| line"
);
/// What rv| and hs| (and, 2.5.7, gx|) add to a bulk payload at their caps.
pub const REVOKE_RECORDS_MAX: usize = MAX_REVOKED * RV_LINE_MAX
    + (HUB_GSETTINGS_MAX + MAX_CRON_RECS) * HS_LINE_MAX
    + MAX_GLOBAL_ACL * GACL_LINE_MAX;
pub const PAYLOAD_SLACK: usize = 8192;

/// Bot config payload (`storage::generate_bot_payload`): globals + users +
/// masks + this bot's own fields + one b| line per other bot.
pub const MAX_CONFIG_PAYLOAD: usize = MAX_BOT_ENTRIES * GLOBAL_LINE_MAX
    + MAX_HUB_USER_RECORDS * USER_LINE_MAX
    + MAX_HUB_USER_MASKS * MASK_LINE_MAX
    + USER_ACCESS_RECORDS_MAX
    + BOT_SYNC_FIELDS * BOT_FIELD_LINE
    + MAX_BOTS * BLINE_MAX
    + HM_LINE_MAX
    + MODES_RECORDS_MAX
    + POOL_RECORDS_MAX
    + POOL_IU_LINES_MAX_CFG
    + PAYLOAD_SLACK;

/// Hub<->hub full-state sync (`mesh::generate_sync_packet`): globals + users +
/// masks + every bot's fields + peer/opt lines.
pub const MAX_SYNC_PAYLOAD: usize = MAX_BOT_ENTRIES * GLOBAL_LINE_MAX
    + MAX_HUB_USER_RECORDS * USER_LINE_MAX
    + MAX_HUB_USER_MASKS * MASK_LINE_MAX
    + USER_ACCESS_RECORDS_MAX
    + MAX_BOTS * BOT_SYNC_FIELDS * BOT_FIELD_LINE
    + MAX_BOTS * HL_LINE_MAX
    + MAX_PEERS * PEER_LINE_MAX
    + MODES_RECORDS_MAX
    + POOL_RECORDS_MAX
    + REVOKE_RECORDS_MAX
    + PAYLOAD_SLACK;

/// `config::write()` buffer: every serialized section at its bound, with the
/// per-bot term scaled by the bots actually present.  A config that does not
/// fit is NOT written (the old file is kept) — never a truncated one.
/// The persisted roll-up plan (see `PendingRollup`): `rollup|` + target,
/// variant, kind, min_from, hub_target, plan_set and two empty base slots.
pub const ROLLUP_LINE_MAX: usize = 1536;
/// The persisted multi-step plan (see `UpgradePlan`): `uplan|` + the fixed
/// fields, both paths (MAX_UPGRADE_STEPS versions each) and the selection.
/// `config::write` can emit two such lines (`uplan|` and `uplanr|`).
pub const PLAN_LINE_MAX: usize =
    512 + 2 * MAX_UPGRADE_STEPS * 65 + MAX_UPGRADE_SELECT * 80 + MAX_PLAN_LEFT * 37;
// Upgrade history (`uhist`): the last runs, one uhist| line each.
// UHIST_NODE_MAX holds a node with its string fields escaped as they come in
// practice (fully %XX-escaped they could reach about 1450 bytes); only the whole
// record is bounded, by UHIST_LINE_MAX.  The 6144 holds the header.
pub const MAX_UPGRADE_HISTORY: usize = 20;
pub const UHIST_DEFAULT_KEEP: usize = 10;
pub const UHIST_NODE_FIELDS: usize = 14;
pub const UHIST_HEADER_FIELDS: usize = 20;
pub const UHIST_NODE_MAX: usize = 1280;
pub const UHIST_LINE_MAX: usize = 6144 + MAX_UPGRADE_NODES * UHIST_NODE_MAX;
pub const UHIST_MIN_PREFIX: usize = 4;
// One upgrade history record must fit a peer frame (hub.h _Static_assert).
pub const UHIST_DIGEST_MAX: usize = 32 + MAX_UPGRADE_HISTORY * (64 + 20 + 20 + 17 + 3);
const _: () = assert!(UHIST_DIGEST_MAX + 16 <= MAX_SYNC_PAYLOAD);
const _: () = assert!(UHIST_LINE_MAX + 16 <= MAX_SYNC_PAYLOAD);
/// net_id| + every hubkey| line (`netid::format`).
pub const HUB_NETID_LINES_MAX: usize = 64 + MAX_KNOWN_HUBS * (8 + HL_FP_LEN + 64 + 24);
pub const HUB_CONFIG_FIXED_MAX: usize = 8192
    + HUB_NETID_LINES_MAX
    + MAX_UPGRADE_HISTORY * UHIST_LINE_MAX
    + ROLLUP_LINE_MAX
    + 2 * PLAN_LINE_MAX
    + MAX_BOT_ENTRIES * GLOBAL_LINE_MAX
    + MAX_HUB_USER_RECORDS * USER_LINE_MAX
    + MAX_HUB_USER_MASKS * MASK_LINE_MAX
    + USER_ACCESS_RECORDS_MAX
    + MODES_RECORDS_MAX
    + POOL_RECORDS_MAX
    + REVOKE_RECORDS_MAX
    + MAX_BANS_TOTAL * BU_LINE_MAX
    + 2 * MAX_IP_ACL_ENTRIES * IP_ACL_LINE_MAX
    + 2 * MAX_IP_ACL_ENTRIES * IP_ACL_HIT_LINE_MAX
    + 2 * MAX_IP_ACL_ENTRIES * ACL_META_LINE_MAX
    + MAX_GLOBAL_ACL * IP_ACL_HIT_LINE_MAX
    + MAX_PEERS * 512;
pub const HUB_CONFIG_PER_BOT_MAX: usize = MAX_BOT_ENTRIES * 1100;

/// Largest bulk lane payload — buffers on the config/sync paths size to this.
pub const MAX_BULK_PAYLOAD: usize = if MAX_CONFIG_PAYLOAD > MAX_SYNC_PAYLOAD {
    MAX_CONFIG_PAYLOAD
} else {
    MAX_SYNC_PAYLOAD
};

// ---- Bot-presence gossip sizing (the 'bots' tree) --------------------------
// Same macro-derived discipline as the ceilings above: every bound below
// follows from MAX_BOTS / MAX_PEERS, so raising either retracks the buffers
// automatically.  None of this touches the config store.
/// Presence view refresh (P2_DOVERLAY_MS).
pub const BOT_PRESENCE_INTERVAL: i64 = 60;
// Every bot (MESH_MIN_VERSION 2.5.3) applies CMD_BOT_TREE_DELTA and checks
// the tree hash a keepalive PING carries ("t|<fnv64hex>").
/// Every bot (MESH_MIN_VERSION 2.5.4) takes CMD_CONFIG_DELTA and checks the
/// config hash a keepalive carries ("c|<sha256hex>", a second line after any
/// t|) once it holds a base.
/// Change pushes are coalesced: news from the mesh (peer gossip, links, TTL
/// expiry) reaches bots at most once per BOT_TREE_COALESCE — it is already up
/// to a gossip interval old — while a change to this hub's own bots goes out
/// within BOT_TREE_COALESCE_LOCAL.  A quiet mesh pushes at once (leading
/// edge); the flag is held until the push, so the latest tree always lands.
pub const BOT_TREE_COALESCE: i64 = 30;
pub const BOT_TREE_COALESCE_LOCAL: i64 = 2;
/// A bot's CMD_BOT_TREE_PULLs are served at most once per this many seconds;
/// one inside the gap is held and served when it ends (presence::tree_pull).
pub const TREE_PULL_MIN_GAP: i64 = 2;
pub const BOT_ROSTER_TTL: i64 = 240;
pub const ROSTER_VERSION_MAX: usize = 15;
/// Code base: "c" / "rs".
pub const ROSTER_VARIANT_MAX: usize = 7;
/// The longest CMD_BOT_PRESENCE payload read: version|server|started|variant|
/// cron|link_ord at their caps (a 64-bit number is at most 20 digits), plus room
/// for fields a newer bot adds.  Anything longer is cut, and then the
/// link-order counter (last) is not trusted: it reads 0.
pub const BOT_PRESENCE_MAX: usize = ROSTER_VERSION_MAX
    + ROSTER_SERVER_MAX
    + 20
    + ROSTER_VARIANT_MAX
    + CRON_STATUS_MAX
    + 20
    + 5
    + 64;
pub const ROSTER_SERVER_MAX: usize = 63;
/// INET6_ADDRSTRLEN - 1: a bot's address in a roster row.
pub const ROSTER_IP_MAX: usize = 45;
pub const TREE_ROW_MAX: usize = 256;
/// One entry per (reporting hub, bot).  A hub only ever reports bots
/// connected to itself, so the mesh-wide worst case is every hub carrying
/// MAX_BOTS.
pub const MAX_BOT_ROSTER: usize = (MAX_PEERS + 1) * MAX_BOTS;
/// Tree rows: every hub node, every bot beneath one, plus the disconnected
/// tail (bounded by the bots the config knows about).
/// Hubs the tree can know mesh-wide, direct peers or not.  Presence v2
/// floods each hub's record hop by hop, so a chain or a star still draws
/// every hub; this bounds the per-origin bookkeeping.
pub const MAX_MESH_HUBS: usize = 64;
/// Hub rows are hung no deeper than this; the bots render up to depth 32.
pub const MAX_TREE_DEPTH: i32 = 30;
/// A forwarder trusts a sender's reported links (for the sync split horizon)
/// only while the report is this fresh: past two missed view refreshes
/// (P2_DOVERLAY_MS) it forwards to everyone, as a hub that never reported
/// links is.
pub const SYNC_SPLIT_HORIZON_FRESH: i64 = 2 * BOT_PRESENCE_INTERVAL + 10;
pub const MAX_TREE_ROWS: usize = MAX_MESH_HUBS + MAX_PEERS + 1 + MAX_BOT_ROSTER + MAX_BOTS;
pub const MAX_TREE_PAYLOAD: usize = MAX_TREE_ROWS * TREE_ROW_MAX + PAYLOAD_SLACK;

// ---- Mesh transport tuning (see docs/mesh.md) ------------------------------
pub const LANE_COUNT: usize = 3;
pub const MAX_QUEUE_PER_LANE: usize = 256;
/// Must hold one full bulk payload plus concurrent small-lane traffic
/// (deltas, op grants) on a connection.  Enforced cap, not a reservation, so
/// a large value costs nothing until actually queued.
pub const MAX_QUEUED_BYTES_PER_PEER: usize = 3 * MAX_BULK_PAYLOAD;

/// Change 5 guard: a single bulk payload must fit within a connection's queue
/// byte budget, else a full config/sync could never be enqueued.  Const-eval
/// so a future change that breaks the relationship fails the build rather
/// than silently dropping payloads at runtime.
const _: () = assert!(
    MAX_QUEUED_BYTES_PER_PEER >= MAX_BULK_PAYLOAD,
    "per-peer queue budget must hold at least one bulk payload"
);

pub const BULK_SOFT_BUDGET_BPS: i64 = 32 * 1024;
pub const DELTA_HARD_BUDGET_BPS: i64 = 64 * 1024;

// ---- IP allow/deny list entries --------------------------------------------
pub const MAX_IP_ACL_ENTRIES: usize = 64;
pub const IP_ACL_PATTERN_MAX: usize = 44; // canonical: 39-char IPv6 + "/128" + NUL
pub const IP_ACL_INPUT_MAX: usize = 50; // typed / loaded: 45-char IPv6 text + "/128" + NUL
pub const IP_ACL_LINE_MAX: usize = 72; // xc|<pattern>|<20-char ts>\n + NUL (C IP_ACK_LINE_MAX)
/// ah|xc|<pattern>|<20-char ts>|<20-digit hits>\n + NUL (C IP_ACL_HIT_LINE_MAX, 2.5.6)
pub const IP_ACL_HIT_LINE_MAX: usize = 96;
/// 2.5.7: who set an entry and why (am| lines, acl list BY / REASON).  The
/// reason is typed text: at most ACL_REASON_MAX bytes, no control characters
/// and no '|' (as a ban reason); the name rides field_codec, so its stored
/// form is up to 3x.
pub const ACL_REASON_MAX: usize = 120;
pub const ACL_BY_NAME_MAX: usize = 63;
/// am|xc|<pattern>|<uuid>|<name esc>|<reason>\n + NUL
pub const ACL_META_LINE_MAX: usize = 512;
const _: () = assert!(
    6 + IP_ACL_PATTERN_MAX + 37 + 3 * ACL_BY_NAME_MAX + ACL_REASON_MAX + 4 <= ACL_META_LINE_MAX,
    "ACL_META_LINE_MAX fits a whole am| line"
);

// ---- IP literals and host:port text (hub_addr.h, 2.5.5 H4) ------------------
/// Longest canonical IP text + NUL ("ffff:...:ffff" is 39; INET6_ADDRSTRLEN).
pub const HUB_IP_TEXT_MAX: usize = 46;
/// Longest IP literal text taken as input (bound before any parse).
pub const HUB_IP_INPUT_MAX: usize = 64;
/// A peer address (hub add, -setup, the config's peer| line): an IP literal
/// or a host name of at most 253 bytes, + NUL (2.5.6).
pub const HUB_ADDR_MAX: usize = 254;
/// "[" + the longest address + "]:" + 5 port digits + NUL.
pub const HUB_HOSTPORT_MAX: usize = HUB_ADDR_MAX + 8;

// ---- peer host-name lookups (hub_resolve.h, 2.5.6) ---------------------------
/// Addresses kept from one lookup, in the resolver's order.
pub const HUB_RESOLVE_MAX: usize = 4;
/// Lookups queued or running at once.
pub const HUB_RESOLVE_JOBS: usize = 16;
/// Resolver threads (RS-1).
pub const HUB_RESOLVE_THREADS: usize = 3;
/// A peer dial lookup older than this is given up on (RS-1).
pub const HUB_DIAL_RESOLVE_SECS: i64 = 15;
/// 2.5.7 PL-2: forward-confirmed reverse DNS (FCrDNS) of a bot's addresses,
/// for the I| line of its config (resolve::fcrdns_name).  Answers cached per
/// ip, least recently asked evicted.
pub const HUB_FCRDNS_CACHE: usize = 256;
/// s a confirmed name is kept
pub const HUB_FCRDNS_TTL: i64 = 3600;
/// s a miss is kept
pub const HUB_FCRDNS_NEG_TTL: i64 = 600;
/// FCrDNS lookups at once: one thread is always left for peer dials.
pub const HUB_FCRDNS_RUNNING: usize = HUB_RESOLVE_THREADS - 1;

pub const CONFIG_WRITE_DEBOUNCE_S: i64 = 5;

/// What preflight asks of the disk, in bytes.  A build's own needs come from
/// the manifest's size column; these cover what it cannot say.
pub const UPGRADE_SPACE_MARGIN: u64 = 16 * 1024 * 1024;
pub const UPGRADE_SPACE_BIN_DEFAULT: u64 = 64 * 1024 * 1024; // no size column
pub const UPGRADE_SPACE_BUILD_C: u64 = 256 * 1024 * 1024; // objects, make
pub const UPGRADE_SPACE_BUILD_RS: u64 = 1536 * 1024 * 1024; // cargo's target dir
pub const UPGRADE_MIN_INODES: u64 = 64;

/// The failback's limits, in seconds (see FAILBACK_BODY).  A source build's limit
/// and the confirm window are the reliability plan's agreed values.
pub const UPGRADE_INSTALL_SECS: u64 = 120;
pub const UPGRADE_BUILD_SECS: u64 = 1800;
pub const UPGRADE_CONFIRM_SECS: u64 = 300;
pub const UPGRADE_FAILBACK_EXPIRY: u64 = 1800;
pub const CRON_HELPER_TIMEOUT: u64 = 60; // a crontab edit that takes longer is killed
pub const CRON_CHECK_SECS: u64 = 3600; // how often a node looks at its line
pub const CRON_SILENT_SECS: u64 = 900; // no stamp for this long: no cron daemon
/// Every node of one account edits its one crontab under one lock: a helper that
/// cannot get it exits `CRON_RC_BUSY` and is run again this soon, spread by pid so
/// a queue of nodes does not meet again at the same second.
pub const CRON_RC_BUSY: i32 = 5;
pub const CRON_BUSY_RETRY_MIN: u64 = 10;
pub const CRON_BUSY_RETRY_SPAN: u64 = 21; // 10..30 s
/// A node says it is staging this often, and one silent this long has left the run.
pub const UPGRADE_STAGE_BEAT: u64 = 20;
pub const UPGRADE_STAGE_SILENCE: i64 = 90;
/// A prebuilt's stage limit.
pub const UPGRADE_STAGE_GATE: i64 = 180;
/// A stage no COMMIT came for is removed.
/// Kept as long as its PREPARE can still be committed (M-12).
pub const UPGRADE_STAGE_KEEP: u64 = UPGRADE_PREPARE_MAX as u64;
/// A staged node must be back by now.
pub const UPGRADE_SWAP_BACK: i64 = 90;
/// More than this share failing stops everything.
pub const UPGRADE_STOP_PERCENT: usize = 25;
/// How far back a node's history is read.
pub const UPGRADE_CLASS_RECORDS: usize = 5;
/// Slower than this usually: a slow host.
pub const UPGRADE_SLOW_RESTART: i64 = 120;
/// The least a known prebuilt stage, and a known source build, gets.
pub const UPGRADE_STAGE_FLOOR: i64 = 60;
pub const UPGRADE_BUILD_FLOOR: i64 = 300;
/// READY, then this long to say it can stage.
pub const ROLLUP_STAGE_WAIT: i64 = 3;

// ---- 2.5.7 clock check (clock.rs) ----------------------------------------
/// Warn above this many ms of difference to a linked hub.
pub const SKEW_WARN_MS: i64 = 30_000;
/// ... clear below (hysteresis).
pub const SKEW_CLEAR_MS: i64 = 20_000;
/// Console changes refused above (as the handshake).
pub const SKEW_REFUSE_MS: i64 = 60_000;
/// Samples before a value counts.
pub const SKEW_MIN_SAMPLES: usize = 3;
/// Offsets kept per link.
pub const SKEW_RING: usize = 5;
/// Seconds between queries on a link.
pub const SKEW_QUERY_SECS: i64 = 20;
/// ... while the ring is filling (the first `SKEW_WARM_MAX` queries).
pub const SKEW_WARM_SECS: i64 = 2;
pub const SKEW_WARM_MAX: i32 = 8;
/// A slower round trip is not a sample.
pub const SKEW_RTT_MAX_MS: i64 = 3000;
/// No sample for this long: forgotten.
pub const SKEW_STALE_MS: i64 = 150_000;
/// Clamp: ten years in ms.
pub const SKEW_MAX_MS: i64 = 10 * 366 * 86400 * 1000;
