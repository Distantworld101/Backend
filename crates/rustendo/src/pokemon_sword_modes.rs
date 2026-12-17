//! Game-mode policy and lobby lifecycle for Pokémon Sword 1.3.2.
//!
//! This module deliberately stops above the wire protocol. The scene IDs and holder IDs below
//! are documented Pia/LDN facts; they are NOT NEX game_mode values. Do not serialize these
//! values into MatchmakeSession until an online Sword capture confirms the NEX mapping.

use std::fmt;

pub const TITLE_ID: &str = "0100ABF008968000";
pub const GAME_VERSION: &str = "1.3.2";
pub const PIA_VERSION: u8 = 4;
pub const LOCAL_COMMUNICATION_ID: u64 = 0x0100_ABF0_0896_8000;

// Documented local-wireless discovery/session values only.
pub const LINK_TRADE_LDN_SCENE: u16 = 60_001;
pub const MAX_RAID_LDN_SCENE: u16 = 60_006;
pub const DYNAMAX_ADVENTURE_LDN_SCENE: u16 = 50_000;
pub const SWSH_SYNC_MESSAGE_ID: u16 = 2_000;
pub const DYNAMAX_ADVENTURE_LOBBY_HOLDER_ID: u16 = 7_000;
pub const DYNAMAX_ADVENTURE_STAGE_HOLDER_ID: u16 = 8_000;

/// Known Sword/Shield sync-framework message ids and protobuf field tags.
pub const SYNC_PING_MESSAGE_ID:u32=97;
pub const BLOCK_MESSAGE_ID:u32=60_000;
pub const SYNC_MESSAGE_IDS:[u32;4]=[97,110,120,130];

#[derive(Clone,Debug,Default)]
pub struct SyncPingRound {
    pub got_ping:bool,
    pub got_reply:bool,
    pub sent_synced:bool,
    pub done:bool,
}

impl SyncPingRound {
    /// Host-side state machine measured for the four sync holders (Sword/Shield Link Trade).
    pub fn feed(&mut self,message_id:u32,body:&[u8])->Vec<(u8,u32,Vec<u8>)> {
        let make=|id:u32,body:&[u8]| {
            let mut out=id.to_le_bytes().to_vec();
            out.extend_from_slice(body);
            out
        };
        let ping=b"\x0a\x00";
        let reply=b"\x12\x00";
        let synced=b"\x1a\x00";
        let mut out=Vec::new();
        let mut newly_done=false;
        if body==ping {
            if !self.got_reply { out.push((0x7c,0,make(message_id,ping))); }
            self.got_ping=true;
            out.push((0x7c,0,make(message_id,reply)));
        } else if body==reply {
            self.got_reply=true;
        } else if body==synced {
            newly_done=!self.done;
            self.done=true;
        } else {
            return out;
        }
        if self.got_reply && self.got_ping && !self.sent_synced {
            out.push((0x7c,0,make(message_id,synced)));
            self.sent_synced=true;
        }
        if message_id==SYNC_PING_MESSAGE_ID && newly_done {
            // The host opens the block holder after SyncPing completes.
            out.push((0x7c,0,make(BLOCK_MESSAGE_ID,ping)));
            out.push((0x80,0,make(BLOCK_MESSAGE_ID,b"\x12\x02\x08\x01")));
        }
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkBattleFormat {
    Single,
    Double,
    Multi,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GameMode {
    LinkTrade,
    LinkBattle(LinkBattleFormat),
    MaxRaidBattle,
    DynamaxAdventure,
}

pub fn parse_game_mode(name:&str)->Option<GameMode> {
    match name {
        "link-trade"=>Some(GameMode::LinkTrade),
        "link-battle"=>Some(GameMode::LinkBattle(LinkBattleFormat::Multi)),
        "max-raid"=>Some(GameMode::MaxRaidBattle),
        "dynamax-adventure"=>Some(GameMode::DynamaxAdventure),
        _=>None,
    }
}

impl GameMode {
    pub fn capacity(self) -> usize {
        match self {
            Self::LinkTrade => 2,
            Self::LinkBattle(LinkBattleFormat::Multi) => 4,
            Self::LinkBattle(LinkBattleFormat::Single | LinkBattleFormat::Double) => 2,
            Self::MaxRaidBattle | Self::DynamaxAdventure => 4,
        }
    }

    pub fn minimum_players(self) -> usize {
        match self {
            Self::LinkTrade => 2,
            Self::LinkBattle(LinkBattleFormat::Multi) => 4,
            Self::LinkBattle(LinkBattleFormat::Single | LinkBattleFormat::Double) => 2,
            // Raid/Adventure sessions can start with fewer humans; the game supplies partners.
            Self::MaxRaidBattle | Self::DynamaxAdventure => 1,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LobbyPhase {
    Recruiting,
    ReadyCheck,
    InProgress,
    Completed,
    Closed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Participant {
    pub player_id: u64,
    pub display_name: String,
    pub ready: bool,
    pub computer_partner: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LobbyError {
    InvalidPlayer,
    DuplicatePlayer,
    LobbyFull,
    NotRecruiting,
    NotParticipant,
    NotHost,
    NotEnoughPlayers,
    PlayersNotReady,
    WrongMode,
    InvalidStage,
    AlreadyFinished,
}

impl fmt::Display for LobbyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for LobbyError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwordLobby {
    pub mode: GameMode,
    pub host_id: u64,
    pub phase: LobbyPhase,
    pub participants: Vec<Participant>,
    pub link_code: Option<String>,
    /// Dynamax Adventure stage: 0 lobby, 1-3 route encounters, 4 legendary encounter.
    pub adventure_stage: u8,
}

impl SwordLobby {
    pub fn create(
        mode: GameMode,
        host_id: u64,
        host_name: impl Into<String>,
        link_code: Option<String>,
    ) -> Result<Self, LobbyError> {
        if host_id == 0 {
            return Err(LobbyError::InvalidPlayer);
        }
        if let Some(code) = &link_code {
            if code.len() != 8 || !code.bytes().all(|b| b.is_ascii_digit()) {
                return Err(LobbyError::InvalidPlayer);
            }
        }
        Ok(Self {
            mode,
            host_id,
            phase: LobbyPhase::Recruiting,
            participants: vec![Participant {
                player_id: host_id,
                display_name: host_name.into(),
                ready: false,
                computer_partner: false,
            }],
            link_code,
            adventure_stage: 0,
        })
    }

    pub fn join(&mut self, player_id: u64, name: impl Into<String>, code: Option<&str>) -> Result<(), LobbyError> {
        if !matches!(self.phase, LobbyPhase::Recruiting | LobbyPhase::ReadyCheck) {
            return Err(LobbyError::NotRecruiting);
        }
        if player_id == 0 {
            return Err(LobbyError::InvalidPlayer);
        }
        if self.participants.iter().any(|p| p.player_id == player_id) {
            return Err(LobbyError::DuplicatePlayer);
        }
        if self.participants.len() >= self.mode.capacity() {
            return Err(LobbyError::LobbyFull);
        }
        if self.link_code.as_deref() != code {
            return Err(LobbyError::InvalidPlayer);
        }
        self.participants.push(Participant {
            player_id,
            display_name: name.into(),
            ready: false,
            computer_partner: false,
        });
        Ok(())
    }

    pub fn set_ready(&mut self, player_id: u64, ready: bool) -> Result<(), LobbyError> {
        if !matches!(self.phase, LobbyPhase::Recruiting | LobbyPhase::ReadyCheck) {
            return Err(LobbyError::NotRecruiting);
        }
        let participant = self.participants.iter_mut()
            .find(|p| p.player_id == player_id && !p.computer_partner)
            .ok_or(LobbyError::NotParticipant)?;
        participant.ready = ready;
        self.phase = LobbyPhase::ReadyCheck;
        Ok(())
    }

    /// Starts a Link Battle only with its full human roster. Raid/Adventure may fill empty seats
    /// with computer partners, matching the game's documented fallback behavior.
    pub fn start(&mut self, requester_id: u64, fill_computer_partners: bool) -> Result<(), LobbyError> {
        if requester_id != self.host_id {
            return Err(LobbyError::NotHost);
        }
        if !matches!(self.phase, LobbyPhase::Recruiting | LobbyPhase::ReadyCheck) {
            return Err(LobbyError::NotRecruiting);
        }
        if self.participants.len() < self.mode.minimum_players() {
            return Err(LobbyError::NotEnoughPlayers);
        }
        if self.participants.iter().any(|p| !p.ready) {
            return Err(LobbyError::PlayersNotReady);
        }
        if matches!(self.mode, GameMode::LinkBattle(_)) && self.participants.len() != self.mode.capacity() {
            return Err(LobbyError::NotEnoughPlayers);
        }
        if fill_computer_partners {
            if !matches!(self.mode, GameMode::MaxRaidBattle | GameMode::DynamaxAdventure) {
                return Err(LobbyError::WrongMode);
            }
            let mut bot_id = u64::MAX;
            while self.participants.len() < self.mode.capacity() {
                let seat = self.participants.len();
                self.participants.push(Participant {
                    player_id: bot_id,
                    display_name: format!("Partner {seat}"),
                    ready: true,
                    computer_partner: true,
                });
                bot_id = bot_id.saturating_sub(1);
            }
        }
        self.phase = LobbyPhase::InProgress;
        Ok(())
    }

    /// Advance a Dynamax Adventure from its lobby through three route encounters and the
    /// legendary encounter. Battle simulation and Pokémon selection remain client/game duties.
    pub fn advance_adventure(&mut self, requester_id: u64) -> Result<u8, LobbyError> {
        if !matches!(self.mode, GameMode::DynamaxAdventure) {
            return Err(LobbyError::WrongMode);
        }
        if requester_id != self.host_id {
            return Err(LobbyError::NotHost);
        }
        if self.phase == LobbyPhase::Completed || self.adventure_stage >= 4 {
            return Err(LobbyError::AlreadyFinished);
        }
        if self.phase != LobbyPhase::InProgress {
            return Err(LobbyError::NotRecruiting);
        }
        self.adventure_stage += 1;
        if self.adventure_stage == 4 {
            self.phase = LobbyPhase::Completed;
        }
        Ok(self.adventure_stage)
    }

    pub fn finish_raid(&mut self, requester_id: u64) -> Result<(), LobbyError> {
        if self.mode != GameMode::MaxRaidBattle {
            return Err(LobbyError::WrongMode);
        }
        if requester_id != self.host_id {
            return Err(LobbyError::NotHost);
        }
        if self.phase != LobbyPhase::InProgress {
            return Err(LobbyError::NotRecruiting);
        }
        self.phase = LobbyPhase::Completed;
        Ok(())
    }

    pub fn close(&mut self, requester_id: u64) -> Result<(), LobbyError> {
        if requester_id != self.host_id {
            return Err(LobbyError::NotHost);
        }
        if self.phase == LobbyPhase::Completed {
            return Err(LobbyError::AlreadyFinished);
        }
        self.phase = LobbyPhase::Closed;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lobby(mode: GameMode) -> SwordLobby {
        SwordLobby::create(mode, 1, "host", None).unwrap()
    }

    #[test]
    fn sync_round_completes_ping_and_opens_block_holder() {
        let mut round=SyncPingRound::default();
        let ping=round.feed(97,b"\x0a\x00");
        assert_eq!(ping.len(),2); // our ping and ping reply
        let reply=round.feed(97,b"\x12\x00");
        assert_eq!(reply.len(),1); // ping synced
        let done=round.feed(97,b"\x1a\x00");
        assert_eq!(done.len(),2); // block result and broadcast imReady
        assert_eq!(done[0].2,[60_000u32.to_le_bytes().as_slice(),b"\x0a\x00"].concat());
        let mut holder=SyncPingRound::default();
        assert_eq!(holder.feed(110,b"\x0a\x00").len(),2);
        assert_eq!(holder.feed(110,b"\x12\x00").len(),1);
    }


    #[test]
    fn link_trade_requires_two_human_trainers() {
        let mut room=lobby(GameMode::LinkTrade);
        assert_eq!(room.mode.capacity(),2);
        assert_eq!(room.mode.minimum_players(),2);
        room.set_ready(1,true).unwrap();
        assert_eq!(room.start(1,false),Err(LobbyError::NotEnoughPlayers));
        room.join(2,"guest",None).unwrap();
        room.set_ready(2,true).unwrap();
        room.start(1,false).unwrap();
        assert_eq!(room.phase,LobbyPhase::InProgress);
        let mut bots=lobby(GameMode::LinkTrade);
        bots.set_ready(1,true).unwrap();
        assert_eq!(bots.start(1,true),Err(LobbyError::NotEnoughPlayers));
    }

    #[test]
    fn link_battle_formats_enforce_roster_sizes() {
        assert_eq!(GameMode::LinkBattle(LinkBattleFormat::Single).capacity(), 2);
        assert_eq!(GameMode::LinkBattle(LinkBattleFormat::Double).capacity(), 2);
        assert_eq!(GameMode::LinkBattle(LinkBattleFormat::Multi).capacity(), 4);
        assert_eq!(GameMode::LinkBattle(LinkBattleFormat::Multi).minimum_players(), 4);
    }

    #[test]
    fn link_code_and_capacity_are_enforced() {
        let mut room = SwordLobby::create(GameMode::LinkBattle(LinkBattleFormat::Single), 1, "host", Some("00123456".into())).unwrap();
        assert_eq!(room.join(2, "guest", Some("12345678")), Err(LobbyError::InvalidPlayer));
        room.join(2, "guest", Some("00123456")).unwrap();
        assert_eq!(room.join(3, "third", Some("00123456")), Err(LobbyError::LobbyFull));
    }

    #[test]
    fn link_battle_requires_every_human_and_no_bot_fill() {
        let mut room = lobby(GameMode::LinkBattle(LinkBattleFormat::Single));
        room.set_ready(1, true).unwrap();
        assert_eq!(room.start(1, false), Err(LobbyError::NotEnoughPlayers));
        // A ready host must not freeze the lobby; a second player can still join.
        room.join(2, "guest", None).unwrap();
        room.set_ready(2, true).unwrap();
        assert_eq!(room.start(1, true), Err(LobbyError::WrongMode));
        room.start(1, false).unwrap();
        assert_eq!(room.phase, LobbyPhase::InProgress);
    }

    #[test]
    fn max_raid_can_fill_missing_trainers_with_support_partners() {
        let mut room = lobby(GameMode::MaxRaidBattle);
        room.set_ready(1, true).unwrap();
        room.start(1, true).unwrap();
        assert_eq!(room.participants.len(), 4);
        assert_eq!(room.participants.iter().filter(|p| p.computer_partner).count(), 3);
        room.finish_raid(1).unwrap();
        assert_eq!(room.phase, LobbyPhase::Completed);
    }

    #[test]
    fn dynamax_adventure_has_four_stages_and_bot_partners() {
        let mut room = lobby(GameMode::DynamaxAdventure);
        room.set_ready(1, true).unwrap();
        room.start(1, true).unwrap();
        assert_eq!(room.participants.len(), 4);
        for expected in 1..=4 {
            assert_eq!(room.advance_adventure(1).unwrap(), expected);
        }
        assert_eq!(room.phase, LobbyPhase::Completed);
        assert_eq!(room.advance_adventure(1), Err(LobbyError::AlreadyFinished));
    }

    #[test]
    fn only_host_can_start_or_close() {
        let mut room = lobby(GameMode::MaxRaidBattle);
        room.set_ready(1, true).unwrap();
        assert_eq!(room.start(9, true), Err(LobbyError::NotHost));
        assert_eq!(room.close(9), Err(LobbyError::NotHost));
    }
}
