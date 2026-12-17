//! Rustendo: one binary, one subcommand per service. Every service is configured through
//! environment variables (see README.md), so each can run on its own host or all together.
//!
//! Public build: the account service (account.rs) has its own sign-in page and SQLite storage
//! instead of the Rustendo website.

mod account;
mod dauth;
mod nex_auth;
mod nex_secure;
mod nncs;
mod npln;
mod presence;
mod pokemon_sword;
mod pokemon_sword_modes;
mod ldn_mitm;
mod ryujinx_ldn;
mod ryujinx_pia_bridge;
mod pia4;
mod pia4_host;
mod pia4_reliable;
mod pia4_broadcast;
mod scsi;
mod sni_router;

// Shared with the game server crates; `crate::util` and friends resolve here.
use rustendo_common::{datastore, http, keys, store, util};
use rustendo_acnh as acnh_api; // crates/acnh

const USAGE: &str = "usage: rustendo <sni-router|nncs|dauth|account|scsi|all|nex-auth|nex-secure|acnh-api|npln|ldn-mitm|ryujinx-ldn|acnh-import-designs <folder>|acnh-import-dream <folder>|acnh-extract <romfs> [out]>";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("rustls crypto provider already installed"))?;

    match std::env::args().nth(1).as_deref() {
        Some("sni-router") => sni_router::run().await,
        Some("nncs") => nncs::run().await,
        Some("dauth") => dauth::run().await,
        Some("account") => account::run().await,
        Some("scsi") => scsi::run().await,
        // Not part of `all`: it runs once per title, each with its own keys.
        Some("nex-auth") => nex_auth::run().await,
        Some("nex-secure") => nex_secure::run().await,
        Some("acnh-api") => acnh_api::run().await,
        // Sword local wireless is LDN/Pia and deliberately does not use NEX auth.
        Some("ldn-mitm") => ldn_mitm::run().await,
        // Ryujinx RyuLDN matchmaking is separate from the Switch ldn_mitm protocol.
        Some("ryujinx-ldn") => ryujinx_ldn::run().await,
        // Not part of `all`: it needs its own certificate (NPLN_CERT_FILE/KEY_FILE).
        Some("npln") => npln::run().await,
        Some("acnh-import-designs") => acnh_api::import_designs().await,
        Some("acnh-import-dream") => acnh_api::import_dream().await,
        Some("acnh-extract") => acnh_api::extract_game_data().await,
        Some("all") => {
            tokio::try_join!(
                sni_router::run(),
                nncs::run(),
                dauth::run(),
                account::run(),
                scsi::run()
            )?;
            Ok(())
        }
        _ => {
            eprintln!("{USAGE}");
            std::process::exit(2)
        }
    }
}
