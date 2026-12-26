//! Admin console replies as records — the builder (hub_reply.c).
//!
//! Every `CMD_ADMIN_*` reply is UTF-8 text, one record per line:
//!
//! ```text
//! ok|<code>[|k=v…]                       or
//! err|<code>|msg=<text>[|hint=<text>][|k=v…]
//! <type>|k=v|k=v…                        (data records, any number)
//! more|n=<count>                         (records that did not fit)
//! ```
//!
//! `<code>` is a dotted slug that never changes once shipped.  Values escape
//! `%` `|` `\n` `\r` as `%25 %7C %0A %0D` and nothing else; times are Unix
//! seconds, sizes bytes, booleans 0/1, lists `,`-separated, and a missing
//! value is an absent key.  The console renders them (`console::fmt`); the C
//! hub's hub_reply.c builds the same bytes.

/// A reply never grows past this; records past it are counted in `more|`.
pub const CONSOLE_REPLY_MAX: usize = 256 * 1024;
/// Room kept for the `more|` record once the reply is full.
const REPLY_MORE_RESERVE: usize = 32;

/// Keys whose values are nicks, channels or masks (C `name_key`).  Text
/// keys (reason, topic, msg, ...) are never decoded.
fn name_key(key: &str) -> bool {
    const K: [&str; 11] = [
        "nick", "mask", "chan", "chans", "setter", "by", "topic_by", "bot", "who", "pattern", "n",
    ];
    K.contains(&key)
}

/// Room for `more` bytes: growth is a new block and a wipe of the old one
/// (a reply can hold a channel key), as the C builder does.
fn grow(s: &mut zeroize::Zeroizing<String>, more: usize) {
    if s.capacity() - s.len() >= more {
        return;
    }
    let mut n = zeroize::Zeroizing::new(String::with_capacity(
        (s.len() + more).max(1024).next_power_of_two(),
    ));
    n.push_str(s);
    std::mem::swap(s, &mut n); // the old block is wiped as `n` drops
}

#[derive(Default)]
pub struct Reply {
    /// Committed records, '\n'-separated.
    p: zeroize::Zeroizing<String>,
    /// The record being built.
    line: zeroize::Zeroizing<String>,
    in_line: bool,
    /// The record being built outgrew what the reply can still take.
    over: bool,
    /// Records that did not fit.
    dropped: usize,
}

impl Reply {
    pub fn new() -> Reply {
        Reply::default()
    }

    /// Move the finished record into the reply, or count it as dropped.
    fn commit(&mut self) {
        if !self.in_line {
            return;
        }
        self.in_line = false;
        let need = self.p.len() + usize::from(!self.p.is_empty()) + self.line.len();
        if self.dropped > 0 || self.over || need > CONSOLE_REPLY_MAX - REPLY_MORE_RESERVE {
            self.dropped += 1;
            self.line.clear();
            return;
        }
        grow(&mut self.p, 1 + self.line.len());
        if !self.p.is_empty() {
            self.p.push('\n');
        }
        self.p.push_str(&self.line);
        self.line.clear();
    }

    fn start(&mut self, ty: &str) {
        self.commit();
        self.in_line = true;
        self.over = false;
        self.line.clear();
        self.add(ty);
    }

    /// Append to the record being built, unless it already cannot fit: it is
    /// then dropped whole and nothing more is buffered for it.
    fn add(&mut self, s: &str) {
        if self.over {
            return;
        }
        let room = CONSOLE_REPLY_MAX - REPLY_MORE_RESERVE;
        let used = self.p.len() + usize::from(!self.p.is_empty());
        if self.dropped > 0 || used > room || self.line.len() + s.len() > room - used {
            self.over = true;
            return;
        }
        grow(&mut self.line, s.len());
        self.line.push_str(s);
    }

    /// Result line (always the first record).
    pub fn ok(&mut self, code: &str) {
        self.start("ok|");
        self.add(code);
    }

    pub fn err(&mut self, code: &str, msg: Option<&str>, hint: Option<&str>) {
        self.start("err|");
        self.add(code);
        self.kv_opt("msg", msg);
        self.kv_opt("hint", hint);
    }

    /// Start a data record of this type; the k=v calls append to it.
    pub fn rec(&mut self, ty: &str) {
        self.start(ty);
    }

    /// key=value on the current record (escaped).  A nick, channel or mask
    /// key's value is stored and sent field-escaped (field_codec, plan H3)
    /// and shown raw: decoded first.
    pub fn kv(&mut self, key: &str, val: &str) {
        if !self.in_line {
            return;
        }
        if name_key(key) && val.contains('%') {
            let raw = crate::field_codec::unescape(val).into_owned();
            self.kv_raw(key, &raw);
        } else {
            self.kv_raw(key, val);
        }
    }

    /// reply_kvn_raw(): key=value with the reply escaping only.
    fn kv_raw(&mut self, key: &str, val: &str) {
        self.add("|");
        self.add(key);
        self.add("=");
        let mut buf = [0u8; 4];
        for c in val.chars() {
            match c {
                '%' => self.add("%25"),
                '|' => self.add("%7C"),
                '\n' => self.add("%0A"),
                '\r' => self.add("%0D"),
                '\0' => break,
                _ => self.add(c.encode_utf8(&mut buf)),
            }
        }
    }

    pub fn kv_opt(&mut self, key: &str, val: Option<&str>) {
        if let Some(v) = val {
            self.kv(key, v);
        }
    }

    pub fn kvi(&mut self, key: &str, v: i64) {
        self.kv(key, &v.to_string());
    }

    pub fn kvu(&mut self, key: &str, v: u64) {
        self.kv(key, &v.to_string());
    }

    pub fn kvb(&mut self, key: &str, v: bool) {
        self.kv(key, if v { "1" } else { "0" });
    }

    /// The finished text, with a `more|` record when needed.
    pub fn text(&mut self) -> &str {
        self.commit();
        if self.dropped > 0 {
            let m = format!(
                "{}more|n={}",
                if self.p.is_empty() { "" } else { "\n" },
                self.dropped
            );
            self.dropped = 0;
            grow(&mut self.p, m.len());
            self.p.push_str(&m);
        }
        &self.p
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_and_overflows() {
        let mut r = Reply::new();
        r.ok("x.y");
        r.kv("a", "1|2%\n\r=");
        r.rec("t");
        r.kvi("n", -3);
        assert_eq!(r.text(), "ok|x.y|a=1%7C2%25%0A%0D=\nt|n=-3");
        // name keys come stored escaped: decoded, then reply-escaped
        let mut r = Reply::new();
        r.rec("b");
        r.kv("nick", "tn%7Cbot");
        r.kv("chan", "#100%");
        r.kv("reason", "a%7Cb");
        assert_eq!(r.text(), "b|nick=tn%7Cbot|chan=#100%25|reason=a%257Cb");
        let mut r = Reply::new();
        r.ok("big");
        for _ in 0..30000 {
            r.rec("rec");
            r.kv("v", "0123456789");
        }
        let t = r.text().to_string();
        assert!(t.len() <= CONSOLE_REPLY_MAX);
        assert!(t.ends_with(&format!("more|n={}", 30000 - (t.lines().count() - 2))));
    }

    #[test]
    fn oversized_record_is_dropped_without_buffering() {
        let mut r = Reply::new();
        r.ok("x");
        r.rec("a");
        r.kv("v", &"y".repeat(CONSOLE_REPLY_MAX * 2));
        assert!(r.line.len() <= CONSOLE_REPLY_MAX);
        assert!(r.line.capacity() < CONSOLE_REPLY_MAX * 2);
        r.rec("b");
        r.kv("v", "1");
        assert_eq!(r.text(), "ok|x\nmore|n=2");
        // a record that fits the budget exactly is kept
        let mut r = Reply::new();
        r.rec("a");
        let room = CONSOLE_REPLY_MAX - REPLY_MORE_RESERVE;
        r.kv("v", &"y".repeat(room - "a|v=".len()));
        assert_eq!(r.text().len(), room);
    }
}
