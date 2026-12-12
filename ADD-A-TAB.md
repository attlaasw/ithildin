# Add your own tab to ithildin

A custom tab is **one Rust file** with one function. ithildin provides the
rest: the input box, run/stop, scrolling, copying, map pins, and sending
requests through Tor or your proxy.

## Part 1: for you

1. Open any AI chat (ChatGPT, Gemini, …). It doesn't need access to your
   computer.
2. Copy **all of Part 2** below (from "Part 2" to the end of this file) into
   the chat. Below it, describe the tab you want, for example:
   *"Make a tab that takes an IP and shows whether it's a Tor exit node."*
3. The AI answers with a file name, a file, and two lines. Then:
   - Save the file in `src/custom/`, e.g. `src/custom/tor_exit.rs`.
   - Open `src/custom/mod.rs`. Add the `mod …;` line under **①** and the
     `tool!(…)` line under **②**, inside the `vec![ ]`, after the existing
     entry.
4. In the project folder, run:
   ```sh
   cargo run --release
   ```
   Your tab is now in the `+` picker, marked *(custom)*.
5. **If it doesn't compile:** copy the error text, from the line starting
   with `error` down to the next blank line, and paste it into the chat
   together with your file. Ask the AI to fix it. Repeat until it builds.

`src/custom/subdomains.rs` is a working example you can look at or delete.
To remove a tab, delete its file and its two lines.

---

## Part 2: for the AI (paste everything from here down)

You are writing **one Rust source file** that adds a tab to *ithildin*, a
terminal OSINT/network toolkit written in Rust (edition 2024, tokio). You
can't see the rest of the code, and you don't need to. Everything you can
use is listed here. **Use nothing else.**

### What to deliver

1. A file name: lowercase, words joined with `_`, ending in `.rs`
   (e.g. `tor_exit.rs`).
2. The complete file.
3. These two lines for the user to add to `src/custom/mod.rs`
   (`<file>` is the file name without `.rs`):
   ```rust
   mod <file>;
   ```
   ```rust
   tool!("<tab name>", "<one-line description>", "<input example>", <file>::run),
   ```
   The tab name is short and lowercase. The description fits in about 40
   characters. The input example is shown greyed out in the empty input box.

### The file's shape

```rust
use crate::custom::prelude::*;

pub async fn run(input: String, out: Output) -> RunResult {
    // `input` is what the user typed (not trimmed).
    // Write results with `out`, as you go.
    // Return Ok(()) when done, or Err("message".into()) to show an error.
    Ok(())
}
```

`run` is called each time the user presses Enter. If they press Esc, the
task is cancelled at the next `.await`; you don't need to handle that.

### Everything available (from `use crate::custom::prelude::*;`)

**Writing output.** These are methods on `out: Output`. Each takes `&str`
or `String`.

| Call | Shows |
|---|---|
| `out.heading("text")` | a highlighted heading line |
| `out.text("text")` | a plain line (long lines wrap) |
| `out.field("key", "value")` | an aligned `key   value` line |
| `out.warn("text")` | a warning line |
| `out.blank()` | an empty line |
| `out.progress("text")` | short status in the status bar while running |
| `out.pin(lat, lon, "label")` | a pin on the map tab (`f64` degrees); the tab's *show on map* button appears only after its first pin |

**Network.** Requests go through Tor or the user's proxy automatically.

| Function | Returns |
|---|---|
| `http_get(&url).await` | `Result<String, String>`: the response body |
| `http_json(&url).await` | `Result<Json, String>`: the body parsed as JSON |
| `resolve(&host).await` | `Result<Vec<std::net::IpAddr>, String>`: IP addresses of a host name |

**Helpers**

| Function | Returns |
|---|---|
| `parse_ip(&text)` | `Option<std::net::IpAddr>` if the text is an IP address |
| `locate(ip)` | `Option<(f64, f64, String)>`: offline latitude, longitude and "City, Country" for an IP |

**Types:** `Output`, `RunResult` (= `Result<(), String>`), `Json`
(= `serde_json::Value`), `Duration` (= `std::time::Duration`).

**Reading JSON:** `json["key"]`, `json["a"]["b"]`, `json[0]`, then
`.as_str()` → `Option<&str>`, `.as_u64()`, `.as_i64()`, `.as_f64()`,
`.as_bool()`, `.as_array()` → `Option<&Vec<Json>>`. A missing key gives
`Json::Null`, so `.as_str()` returns `None`. It doesn't crash.

**Also usable:** the Rust standard library (`std::…`), `serde_json::…`, and
`tokio::time::sleep(Duration::from_secs(1)).await` for waiting.

### Rules

- **Never panic.** No `.unwrap()`, `.expect()`, `panic!`, or indexing that
  can go out of bounds (`v[3]`; use `v.get(3)`). Handle failures with `?`:
  - `Result<_, String>` from the functions above: just add `?`.
  - an `Option` you need: `.ok_or("what was missing")?`
  - any other error: `.map_err(|e| e.to_string())?`
- **Validate the input first.** Trim it, and return a helpful `Err(...)` if
  it's empty or the wrong kind of thing, e.g.
  `Err("enter a domain like example.com".into())`.
- **Network only through `http_get` / `http_json` / `resolve`.** Don't use
  `reqwest`, `std::net::TcpStream`, `std::process::Command`, or any crate
  not listed above. They either don't exist here or would bypass the
  user's Tor setting.
- **Prefer free APIs that need no key.** If a key is unavoidable, read it
  with `std::env::var("SERVICE_API_KEY")`. If it's missing, return an
  `Err` explaining how to set it, and mention it in your answer.
- **Never block.** No `std::thread::sleep`; use
  `tokio::time::sleep(…).await`. Don't loop forever. For repeated work,
  loop a fixed number of times.
- **URL-encode user text** that goes into a URL. Simple case:
  `input.replace(' ', "%20")`. Better: only allow the characters you
  expect, and reject the rest with an `Err`.
- **Keep it in one file**, plain and readable, with a `//!` comment at the
  top saying what the tab does.

### Complete example

This tab looks up an IP address with a free public API and pins it on the
map:

```rust
//! Online IP lookup via ipwho.is: location, ISP and connection type.

use crate::custom::prelude::*;

pub async fn run(input: String, out: Output) -> RunResult {
    let ip = parse_ip(&input).ok_or("enter an IP address, e.g. 1.1.1.1")?;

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
    out.field("isp", json["connection"]["isp"].as_str().unwrap_or("?"));
    out.field("asn", json["connection"]["asn"].as_u64().map_or("?".into(), |n| format!("AS{n}")));

    if let (Some(lat), Some(lon)) = (json["latitude"].as_f64(), json["longitude"].as_f64()) {
        out.field("coordinates", format!("{lat:.4}, {lon:.4}"));
        out.pin(lat, lon, ip.to_string());
    }
    Ok(())
}
```

Its two lines for `src/custom/mod.rs` (file `ipwho.rs`):

```rust
mod ipwho;
```
```rust
tool!("ipwho", "online ip lookup (ipwho.is)", "1.1.1.1", ipwho::run),
```

### Common compile errors and their fixes

| Error says | Fix |
|---|---|
| ``the `?` operator can only be used on `Result`s`` on an `Option` | add `.ok_or("message")` before `?` |
| `` expected `String`, found `&str` `` | add `.to_string()` |
| `` expected `&str`, found `String` `` | add `&` in front, or `.as_str()` |
| `cannot find function` / `unresolved import` | you used something not listed above: replace it with a listed function |
| `` `?` couldn't convert the error to `String` `` | add `.map_err(\|e\| e.to_string())` before `?` |
| `temporary value dropped while borrowed` | store the value in a `let` first, then use it |
