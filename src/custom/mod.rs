//! Your own tabs. See ADD-A-TAB.md in the project folder.
//!
//! To add one: put its file in this folder (src/custom/), then add two
//! lines below, marked ① and ②. Nothing else needs changing.

#[macro_use]
mod macros;
pub mod prelude;

use futures::future::BoxFuture;

use prelude::{Output, RunResult};

// ① One line per tab file: `mod <file name without .rs>;`
mod subdomains;
mod dos;
mod redtiger;


/// ② One `tool!(…),` line per tab, inside the brackets:
///    tool!("name", "description", "input example", file::run),
#[rustfmt::skip]
fn list() -> Vec<CustomTool> {
    vec![
        tool!("subdomains", "subdomains from certificate logs (crt.sh)", "example.com", subdomains::run),
        tool!("dos", "flood a URL with GET requests", "https://example.com 200 50", dos::run),
        tool!("redtiger", "redtiger suite, all tools", "press enter to view all possible tools", redtiger::run),
        tool!("rt osint", "osint: dox, usernames, email, ip", "press enter to view all possible tools", redtiger::run_osint),
        tool!("rt utilities", "phishing, hashes, database, darkweb", "press enter to view all possible tools", redtiger::run_util),
        tool!("rt virus", "stealer and malware script builder", "press enter to view all possible tools", redtiger::run_virus),
        tool!("rt discord", "tokens, bots, webhooks, nitro", "press enter to view all possible tools", redtiger::run_discord),
        tool!("rt roblox", "roblox user, id and cookie tools", "press enter to view all possible tools", redtiger::run_roblox),
    ]
}

// ---- nothing to edit below this line -------------------------------

/// A tab described by a name, a description, an input hint and a `run`
/// function; ithildin provides the rest of the tab around it.
pub struct CustomTool {
    pub name: &'static str,
    pub description: &'static str,
    pub placeholder: &'static str,
    pub run: fn(String, Output) -> BoxFuture<'static, RunResult>,
}

static TOOLS: std::sync::LazyLock<Vec<CustomTool>> = std::sync::LazyLock::new(list);

/// All registered custom tabs, in picker order.
pub fn tools() -> &'static [CustomTool] {
    &TOOLS
}
