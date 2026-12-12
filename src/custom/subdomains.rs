//! Example custom tab: subdomains of a domain, from public certificate
//! transparency logs (crt.sh). Every certificate a public CA issues is
//! logged, so the names on them reveal subdomains.

use crate::custom::prelude::*;

pub async fn run(input: String, out: Output) -> RunResult {
    let domain = input.trim().trim_end_matches('.').to_lowercase();
    if !domain.contains('.') || domain.contains(' ') {
        return Err("enter a domain name, e.g. example.com".into());
    }

    out.heading(format!("certificates naming {domain}"));
    out.progress("asking crt.sh (it can be slow)");
    let url = format!("https://crt.sh/?q=%25.{domain}&output=json");
    let json = http_json(&url).await?;

    let mut names = std::collections::BTreeSet::new();
    for entry in json.as_array().into_iter().flatten() {
        // One certificate can list several names, one per line.
        if let Some(value) = entry["name_value"].as_str() {
            for name in value.lines() {
                let name = name.trim().trim_start_matches("*.").to_lowercase();
                if name == domain || name.ends_with(&format!(".{domain}")) {
                    names.insert(name);
                }
            }
        }
    }

    out.field(
        "certificates",
        json.as_array().map_or(0, |a| a.len()).to_string(),
    );
    out.field("unique names", names.len().to_string());
    out.blank();
    if names.is_empty() {
        out.warn("no names found");
    }
    for name in names {
        out.text(name);
    }
    Ok(())
}
