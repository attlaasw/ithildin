# ithildin

A privacy-oriented OSINT and network toolkit for the terminal. It's a
tabbed TUI driven by mouse and keyboard: press `+` (or Ctrl+T) to open a
tab and pick a tool.

For educational or professional use only.

## Install

Download `ithildin-<version>-x86_64-linux.tar.gz` (or `aarch64` for ARM)
from the releases page. It's a single static binary that runs on any Linux,
with nothing else to install.

```sh
tar xzf ithildin-*-linux.tar.gz
cd ithildin-*-linux
./ithildin
```

To have it on your `PATH`, copy it to `~/.local/bin`:

```sh
install -m 755 ithildin ~/.local/bin/
```

Optional extras: `tor` for the Tor privacy mode, `nmap` for the advanced
port-scan modes, and `nft` (nftables) for system lockdown. ithildin tells you
when a tool needs one of them.

To check a download, compare it with the `.sha256` file next to it:
`sha256sum -c ithildin-*-linux.tar.gz.sha256`.

## Build from source

Install Rust with [rustup](https://rustup.rs) (one command, no root), then:

```sh
cargo run --release
```

The first build downloads the dependencies and takes a few minutes; later
ones take seconds. The binary ends up at `target/release/ithildin`.

Linux is the primary platform. Platform-specific code (ICMP, firewall) sits
behind `cfg` gates so macOS and Windows can follow.

### Make a portable binary

`target/release/ithildin` works on your machine and on distros of a similar
age. For one file that runs on any x86_64 Linux, build it statically:

```sh
rustup target add x86_64-unknown-linux-musl
sudo dnf install musl-gcc        # or: sudo apt install musl-tools
scripts/release.sh
```

This writes `dist/ithildin-<version>-x86_64-linux.tar.gz` and its checksum.

### Publish a release on GitHub

`.github/workflows/release.yml` does this for you: bump `version` in
`Cargo.toml`, then push a tag.

```sh
git tag v0.1.0
git push origin v0.1.0
```

GitHub builds static x86_64 and arm64 binaries, runs the tests, and attaches
the archives to a release named after the tag.

## Change it

The code is meant to be edited:

- The easiest way to add something is a custom tab. See
  [ADD-A-TAB.md](ADD-A-TAB.md): it's written so you can hand it to any AI
  chat with a description of the tab you want.
- Each built-in tool is one file or folder in `src/tools/`. Colours are in
  `src/theme.rs`, and the wordmark is `assets/wordmark.txt`.
- After a change, `cargo run --release` rebuilds and starts it. `cargo test`
  runs the tests, and `cargo clippy` points out likely mistakes.

## Tools

| Tool | What it does | Leaves your machine |
|---|---|---|
| **Map** | World outlines (Natural Earth 1:110m), pins and great-circle routes. Drag to pan, scroll to zoom, `p` to drop a pin, `f` to fit. | nothing |
| **DNS** | A, AAAA, CNAME, MX, NS, TXT, SOA; PTR for an IP. | queries to your system resolver |
| **IP lookup** | Offline geolocation and ASN (DB-IP Lite), reverse DNS, private-range notes. Plots on the map. | name resolution only |
| **Ping** | ICMP echo, loss and latency stats. | ICMP to the target |
| **Traceroute** | ICMP, hop by hop, paced (one probe in flight, 150 ms apart). Hops are geolocated offline and drawn on the map. | ICMP to the target |
| **Whois / RDAP** | Registration data for domains, IPs and AS numbers via rdap.org. | HTTPS to rdap.org and the registry |
| **Port scan** | Built-in TCP connect scan with an OS hint from the reply TTL, or nmap: `-sV` (versions), `-O` (OS detection) or `-A` (OS, versions, scripts, traceroute). Ports: top 100, databases, or top 1000. | TCP/raw packets to the target |
| **HTTP fingerprint** | Redirects, status, title, server/CDN/framework signatures, security headers, cookie flags. | one GET request to the site |
| **Lockdown** | System-wide Tor (Linux, sudo). | same as tor browser lwk |
| **Custom** | Add a tab, some come added already yw | depends on the tool | 

Only scan or probe hosts you own or are authorized to test.

**OS detection needs root.** nmap's `-O` and `-A` send hand-crafted
packets through a raw socket. When you start one, ithildin asks for your
sudo password in a masked prompt. The password goes once to `sudo -v`, is
wiped from memory, and isn't stored. The scan then runs with `sudo -n`, using
sudo's own cached login. If sudo's login is still cached, there's no prompt.

## Add your own tabs

See [ADD-A-TAB.md](ADD-A-TAB.md). A custom tab is one Rust file with one
function in `src/custom/`. The guide is written so you can paste it into a
free AI chat (ChatGPT, Gemini) and get a working tab back without giving the
AI access to your computer. `src/custom/subdomains.rs` is an example: it
finds subdomains in certificate transparency logs (crt.sh).

## Keys

| Key | Action |
|---|---|
| `+` / Ctrl+T | new tab (in tabs with a text field, use Ctrl+T) |
| Ctrl+W | close tab |
| Tab / Shift+Tab, Ctrl+PgUp/PgDn | next / previous tab |
| Alt+1…9 | jump to a tab |
| Enter / Esc | run / stop the current tool |
| ↑ ↓ PgUp PgDn, mouse wheel | scroll results |
| Ctrl+P | privacy settings (or click "privacy" in the status line) |
| Ctrl+Q / Ctrl+C | quit |

Tool-specific keys are listed in the status line.

**Copying:** the app uses the mouse, so the terminal's own selection is off
inside it. Drag over text to select and copy it, double-click to copy a word,
or triple-click to copy a line. In IP lookup, Alt+C copies the coordinates in a
form the map's pin prompt accepts (`p` in a map tab, then paste).

**Map:** hover a pin for its details (a traceroute stop shows its hops,
router, network and latency, and the last one names the destination). Hover a
route to see where it goes. A map opened later still shows what other tabs
have already plotted.

## ICMP without root

Ping and traceroute use unprivileged ICMP ("ping") sockets, which Linux
allows for groups in `net.ipv4.ping_group_range`. Most distributions allow
everyone by default. If yours doesn't, ithildin shows this fix:

```sh
sudo sysctl -w net.ipv4.ping_group_range="0 2147483647"
```

To keep it after a reboot, put
`net.ipv4.ping_group_range = 0 2147483647` in a file under
`/etc/sysctl.d/`.

## Port scans behind a VPN

Some VPNs complete TCP handshakes themselves, so every port looks open. When
an unusually large share of ports answers, ithildin warns that the results
probably describe something in the path rather than the target.

## Privacy and Tor

Two tiers.

1. **App-level proxy** (all platforms, no root). **This is the default.**
   ithildin's own HTTP traffic (RDAP, the HTTP fingerprint, the database
   download) goes through Tor's SOCKS port, with `socks5h` so host names
   are resolved by Tor too. Geolocation is offline and never phones out.
   - Open the settings with Ctrl+P. Choose **tor**, a **custom proxy** (e.g.
     `socks5h://127.0.0.1:1080`), or **direct**. Your choice is saved in
     `~/.config/ithildin/config.json`.
   - A system Tor on 127.0.0.1:9050 is used if it's running. Otherwise
     **start tor for ithildin** (Alt+S) runs a private Tor as your user (no
     root) on a free local port, with its state in
     `~/.local/share/ithildin/tor`. It stops when ithildin quits, and it also
     exits by itself if ithildin is killed.
   - **verify** (Alt+V) asks check.torproject.org which address sites see.
   - **It fails closed.** While Tor or the proxy is down, requests fail with
     an explanation. ithildin never falls back to a direct connection.
   - Tools that can't use a proxy (DNS, ping, traceroute, port scan, and IP
     lookup's name lookups) ask for a second Enter before connecting directly
     while a proxy is on.
   - Some services refuse Tor exits; for example, the `.onl` registry's RDAP
     server answers 403 over Tor.
   - Tor isn't installed? `sudo dnf install tor`, `sudo apt install tor`, or
     `brew install tor`.
2. **System lockdown** (Linux, nftables, sudo): the **lockdown** tab.
   Transparent Tor for the whole machine, modelled on `test.sh`:
   - ithildin asks for your sudo password once, then starts its own binary as
     a small root helper (`sudo -n ithildin __lockdown-helper`). The helper
     saves your firewall ruleset, starts Tor as Tor's system account
     (`toranon`, `debian-tor`, …) with a generated torrc, and, once Tor is
     connected, adds one nftables table in a single atomic transaction:
     - all TCP goes to Tor's TransPort, and DNS to its DNSPort, including DNS
       meant for your router, which would otherwise forward it to your ISP;
     - `.onion` addresses go to Tor, even though they're in 10.0.0.0/8;
     - your local network, DHCP and IPv6 neighbour discovery stay reachable;
     - everything else leaving the machine is **dropped**: UDP, ICMP, IPv6
       beyond the LAN, traffic from VMs and containers, and connections
       that were already open.
   - **Restoring:** stopping removes that table. Nothing else was touched,
     so your previous ruleset comes back exactly (the helper checks it
     against the saved copy). This also happens when ithildin quits, panics
     or gets a signal, and even after `kill -9`, because the helper restores
     as soon as its pipe from ithildin closes.
   - **Fails closed:** the rules only go on after Tor is connected. If Tor
     dies while lockdown is on, the rules stay and traffic is blocked, not
     leaked.
   - Ping and traceroute are off under lockdown. The DNS tab only gets A,
     AAAA and PTR answers (Tor's resolver). Port scans go out through Tor
     exits.
   - **If it ever gets stuck** (internet blocked after ithildin is gone):
     `sudo nft delete table inet ithildin_lockdown`. The lockdown tab also
     offers *clean up a previous lockdown* when it finds leftovers.
   - macOS and Windows: not available in v1. Use tier 1 (Ctrl+P).

Be aware of what Tor does and doesn't give you:

- Transparent Tor is **not** Tor Browser–grade anonymity. Applications can
  still identify you in other ways.
- ICMP and UDP can't travel over Tor, so ping and traceroute are disabled
  under lockdown.
- For a *private traceroute*, use a VPN underneath. Tor can't do it.
- DNS lookups for record types other than A/AAAA/PTR can't go through Tor's
  resolver.

## Data and attribution

- IP geolocation by [DB-IP](https://db-ip.com), licensed under
  [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The DB-IP Lite
  city and ASN databases (≈65 MB download, ≈135 MB on disk) are only
  downloaded when you ask for them in the IP lookup or traceroute tab. They
  are stored in your user data directory (`~/.local/share/ithildin` on
  Linux).
- Country outlines from [Natural Earth](https://www.naturalearthdata.com)
  (public domain), converted by `scripts/natural_earth_to_bin.py`.

## License

ithildin is free software: you can redistribute it and/or modify it under
the terms of the GNU General Public License as published by the Free
Software Foundation, either version 3 of the License, or (at your option)
any later version. See [LICENSE](LICENSE).

It comes with ABSOLUTELY NO WARRANTY. If you share a modified version, the
GPL asks you to share its source under the same license too.

The Rust libraries it uses are under MIT, Apache-2.0 or similar licenses,
all compatible with the GPL.
