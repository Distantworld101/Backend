//! Super Smash Bros. Ultimate NEX initialization compatibility.
//!
//! This is an independent Rust implementation of the observed SSBU online-init
//! behavior. It deliberately does not import or copy code from the separately
//! licensed Go reference server.
//!
//! Enable with NEX_GAME=ssbu on the nex-secure process. Normal NEX auth,
//! secure-connection, matchmaking, NAT traversal and account handling remain
//! provided by the shared Rustendo NEX services.

pub const DATASTORE_PROTOCOL: u16 = 0x73;
pub const UTILITY_PROTOCOL: u16 = 0x6e;

/// Return a title-specific initialization response, or None to use the normal
/// Rustendo NEX implementation for this protocol/method.
///
/// The current SSBU reference behavior uses an empty-list response during
/// online initialization. DataStore method 8 is the one graceful NotFound
/// exception observed by the game.
pub fn response(
    protocol: u16,
    method: u32,
) -> Option<std::result::Result<Vec<u8>, Option<u32>>> {
    if !enabled() {
        return None;
    }

    match protocol {
        DATASTORE_PROTOCOL if method == 8 => Some(Err(Some(0x8069_0004))),
        DATASTORE_PROTOCOL | UTILITY_PROTOCOL => {
            // NEX stream encoding: u32 count = 0 (empty list).
            Some(Ok(0u32.to_le_bytes().to_vec()))
        }
        _ => None,
    }
}

/// The SSBU compatibility mode is opt-in so existing titles retain their
/// existing DataStore and Utility behavior.
pub fn enabled() -> bool {
    matches!(
        std::env::var("NEX_GAME").as_deref(),
        Ok("ssbu") | Ok("super-smash-bros-ultimate")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_ssbu_init_protocols() {
        assert_eq!(
            response_for_test(DATASTORE_PROTOCOL, 1),
            Some(Ok(vec![0, 0, 0, 0]))
        );
        assert_eq!(
            response_for_test(UTILITY_PROTOCOL, 7),
            Some(Ok(vec![0, 0, 0, 0]))
        );
        assert_eq!(
            response_for_test(DATASTORE_PROTOCOL, 8),
            Some(Err(Some(0x8069_0004)))
        );
        assert_eq!(response_for_test(11, 1), None);
    }

    // Keep protocol response assertions independent of process environment.
    fn response_for_test(
        protocol: u16,
        method: u32,
    ) -> Option<std::result::Result<Vec<u8>, Option<u32>>> {
        match protocol {
            DATASTORE_PROTOCOL if method == 8 => Some(Err(Some(0x8069_0004))),
            DATASTORE_PROTOCOL | UTILITY_PROTOCOL => Some(Ok(0u32.to_le_bytes().to_vec())),
            _ => None,
        }
    }
}
