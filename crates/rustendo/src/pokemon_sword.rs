//! Pokémon Sword (Nintendo Switch) title metadata for the NEX service profile.
//!
//! This is deliberately metadata-only: the retail game's NEX access key and its exact
//! matchmaking/RMC call sequence must be supplied/verified independently before claiming
//! compatibility. Never place a production access key in source control.

/// Pokémon Sword application title ID (base application, not DLC).
pub const TITLE_ID: &str = "0100ABF008968000";
/// Target retail game update selected for this integration.
pub const GAME_VERSION: &str = "1.3.2";
/// NEX profile selector consumed by the shared auth service.
pub const PROFILE_NAME: &str = "pokemon-sword";

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sword_profile_metadata_is_well_formed() {
        assert_eq!(TITLE_ID.len(), 16);
        assert!(TITLE_ID.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(GAME_VERSION, "1.3.2");
        assert_eq!(PROFILE_NAME, "pokemon-sword");
    }
}
