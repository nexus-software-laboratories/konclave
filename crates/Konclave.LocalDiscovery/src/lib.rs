#![forbid(unsafe_code)]
#![allow(non_snake_case)]

//! Pure decisions for same-installation session discovery (ADR 0036).
//!
//! The shared local service keeps an in-memory [`Roster`] of discoverable sessions and
//! carries single-use, expiring connection offers between them. Nothing here persists,
//! touches the network, reads a clock, or generates randomness: the service supplies
//! time as [`Timestamp`] and random handle and offer bytes, which keeps every decision
//! deterministic and directly testable. [`DiscoverySettings`] is the installation's
//! recorded discovery choice, shared by the setup command that writes it and the
//! service that reads it.

mod label;
mod policy;
mod roster;
mod settings;

pub use label::{MAX_LABEL_CHARACTERS, SessionLabel, WorkspaceKey};
pub use policy::{
    AutoAcceptPolicy, AutoAcceptScope, DiscoveryError, EffectivePolicy, OfferDecision,
    authorize_discovery, decide_offer,
};
pub use roster::{
    MAX_OFFER_SECRET_BYTES, MAX_OFFERS_PER_SESSION, MAX_PENDING_OFFERS, MAX_ROSTER_SESSIONS,
    OFFER_LIFETIME_MILLISECONDS, OfferError, OfferId, OfferSecret, OfferSummary, Roster,
    RosterEntry, RosterError, RosterHandle, RosterView, SessionState, Timestamp,
};
pub use settings::{
    DiscoverySettings, MAX_SCOPE_VALUES, MAX_SETTINGS_BYTES, SETTINGS_FILE_NAME, harness_name,
    parse_harness,
};
