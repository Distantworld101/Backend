//! Pokémon Sword 1.3.2 local-wireless profile (LDN/Pia), not a NEX title profile.

/// Pokémon Sword application title ID (base application, not DLC).
pub const TITLE_ID: &str = "0100ABF008968000";
/// Target retail game update.
pub const GAME_VERSION: &str = "1.3.2";
/// Local-wireless transport implemented by ldn_mitm-compatible hosts.
pub const TRANSPORT: &str = "ldn_mitm";
/// Sword/Shield local-wireless Pia protocol version.
pub const PIA_VERSION: u8 = 4;
/// Sword/Shield Pia game key; not a NEX access key.
pub const PIA_GAME_KEY: &str = "p1frXqxmeCZWFv0X";
/// LDN association passphrase; not a NEX access key.
pub const LDN_PASSPHRASE: &str =
    "W3GoSMEn7RIIUQ89rzqBHGhGferRNb7k18ZBq2aNuj8Us9RO9Q9JYyGOZlLy8MYL";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sword_local_wireless_profile_is_well_formed() {
        assert_eq!(TITLE_ID.len(), 16);
        assert!(TITLE_ID.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(GAME_VERSION, "1.3.2");
        assert_eq!(TRANSPORT, "ldn_mitm");
        assert_eq!(PIA_VERSION, 4);
        assert_eq!(PIA_GAME_KEY.len(), 16);
        assert_eq!(LDN_PASSPHRASE.len(), 64);
    }
}
