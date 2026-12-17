use std::collections::BTreeMap;

use KonclaveLocalServiceTransport::{HarnessKind, encode_lowercase_hex};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::label::{SessionLabel, WorkspaceKey};

/// Most sessions the roster holds at once.
pub const MAX_ROSTER_SESSIONS: usize = 128;
/// Most offers pending across the roster.
pub const MAX_PENDING_OFFERS: usize = 64;
/// Most offers pending to one session, and from one session.
pub const MAX_OFFERS_PER_SESSION: usize = 4;
/// How long an offer stays redeemable after it is created.
pub const OFFER_LIFETIME_MILLISECONDS: u64 = 120_000;

/// Largest capability an offer carries; a full pairing capability encodes to at most
/// about 5.4 KiB of text.
pub const MAX_OFFER_SECRET_BYTES: usize = 8 * 1024;

/// Milliseconds on a monotonic clock the service owns.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Timestamp(pub u64);

/// A random, per-registration handle that names a session on the roster.
///
/// It is not a profile or device identifier and has no meaning once the session leaves
/// the roster.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RosterHandle([u8; 16]);

impl RosterHandle {
    /// Wraps service-generated random bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Returns the lowercase hexadecimal form shown to adapters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_lowercase_hex(&self.0)
    }
}

/// A random identifier for one pending offer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OfferId([u8; 16]);

impl OfferId {
    /// Wraps service-generated random bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Returns the lowercase hexadecimal form shown to adapters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_lowercase_hex(&self.0)
    }
}

/// The pairing capability an offer carries from one session to another.
///
/// It is a bearer secret: it is neither `Clone` nor `Debug`, and its bytes are wiped on
/// drop.
pub struct OfferSecret(Zeroizing<Vec<u8>>);

impl OfferSecret {
    /// Takes ownership of capability bytes.
    ///
    /// # Errors
    ///
    /// Returns [`OfferError::InvalidSecret`] when the value is empty or longer than
    /// [`MAX_OFFER_SECRET_BYTES`].
    pub fn new(bytes: Vec<u8>) -> Result<Self, OfferError> {
        let bytes = Zeroizing::new(bytes);
        if bytes.is_empty() || bytes.len() > MAX_OFFER_SECRET_BYTES {
            return Err(OfferError::InvalidSecret);
        }
        Ok(Self(bytes))
    }

    /// Exposes the capability bytes for redemption.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

/// Whether a discoverable session is running a turn or waiting for input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionState {
    /// The session is running a turn.
    Busy,
    /// The session is waiting for input.
    Idle,
}

/// Everything the service knows about one discoverable session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RosterEntry {
    /// The session's roster handle.
    pub handle: RosterHandle,
    /// The harness that registered the session.
    pub harness: HarnessKind,
    /// The session's label.
    pub label: SessionLabel,
    /// The session's last reported state.
    pub state: SessionState,
    /// The session's working directory, used only for auto-accept scope.
    pub workspace: Option<WorkspaceKey>,
    /// When the session registered.
    pub registered_at: Timestamp,
}

/// What one session may see about another: never its workspace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RosterView {
    /// The listed session's roster handle.
    pub handle: RosterHandle,
    /// The listed session's harness.
    pub harness: HarnessKind,
    /// The listed session's label.
    pub label: SessionLabel,
    /// The listed session's state.
    pub state: SessionState,
    /// When the listed session registered.
    pub registered_at: Timestamp,
}

/// A pending offer as its recipient sees it, without the secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfferSummary {
    /// The offer to accept or decline.
    pub id: OfferId,
    /// The offering session.
    pub from: RosterView,
    /// When the offer stops being redeemable.
    pub expires_at: Timestamp,
}

/// Why the roster refused a registration or lookup.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum RosterError {
    /// The label is empty, too long, or has control characters.
    #[error("session label is invalid")]
    InvalidLabel,
    /// The workspace path is empty, too long, or has control characters.
    #[error("session workspace is invalid")]
    InvalidWorkspace,
    /// The harness has no paved lifecycle adapter and cannot be discoverable.
    #[error("harness cannot be discoverable")]
    HarnessNotDiscoverable,
    /// The roster already holds its maximum number of sessions.
    #[error("local session roster is full")]
    Full,
    /// The handle is already registered.
    #[error("roster handle is already registered")]
    DuplicateHandle,
    /// The handle is not registered.
    #[error("session is not on the roster")]
    UnknownSession,
    /// No other session has the requested label.
    #[error("no discoverable session has that label")]
    LabelNotFound,
    /// More than one other session has the requested label.
    #[error("more than one discoverable session has that label")]
    LabelAmbiguous,
}

/// Why an offer could not be created or redeemed.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum OfferError {
    /// The capability is empty or too long.
    #[error("offer capability is invalid")]
    InvalidSecret,
    /// The sender or recipient is not on the roster.
    #[error("session is not on the roster")]
    UnknownSession,
    /// A session tried to offer a connection to itself.
    #[error("a session cannot offer a connection to itself")]
    SelfOffer,
    /// The sender already has an offer pending to this recipient.
    #[error("an offer to that session is already pending")]
    AlreadyPending,
    /// The sender, the recipient, or the roster has too many pending offers.
    #[error("too many offers are pending")]
    TooManyOffers,
    /// The offer id is already in use.
    #[error("offer id is already in use")]
    DuplicateOffer,
    /// No offer with that id is pending to the caller.
    #[error("no such offer is pending")]
    NotFound,
    /// The offer expired before it was redeemed and has been discarded.
    #[error("offer expired")]
    Expired,
}

struct PendingOffer {
    from: RosterHandle,
    to: RosterHandle,
    secret: OfferSecret,
    expires_at: Timestamp,
}

/// The in-memory set of discoverable sessions and the offers pending between them.
#[derive(Default)]
pub struct Roster {
    sessions: BTreeMap<RosterHandle, RosterEntry>,
    offers: BTreeMap<OfferId, PendingOffer>,
}

impl Roster {
    /// Creates an empty roster.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a session.
    ///
    /// # Errors
    ///
    /// Returns [`RosterError::HarnessNotDiscoverable`] for a harness without a paved
    /// adapter, [`RosterError::DuplicateHandle`] when the handle is taken, and
    /// [`RosterError::Full`] at capacity.
    pub fn register(&mut self, entry: RosterEntry) -> Result<(), RosterError> {
        if !harness_is_discoverable(entry.harness) {
            return Err(RosterError::HarnessNotDiscoverable);
        }
        if self.sessions.contains_key(&entry.handle) {
            return Err(RosterError::DuplicateHandle);
        }
        if self.sessions.len() >= MAX_ROSTER_SESSIONS {
            return Err(RosterError::Full);
        }
        self.sessions.insert(entry.handle, entry);
        Ok(())
    }

    /// Records a session's reported state.
    ///
    /// # Errors
    ///
    /// Returns [`RosterError::UnknownSession`] when the handle is not registered.
    pub fn set_state(
        &mut self,
        handle: RosterHandle,
        state: SessionState,
    ) -> Result<(), RosterError> {
        let entry = self
            .sessions
            .get_mut(&handle)
            .ok_or(RosterError::UnknownSession)?;
        entry.state = state;
        Ok(())
    }

    /// Removes a session and every offer to or from it. Removing an absent handle is a
    /// no-op, so disconnect cleanup can always call it.
    pub fn remove(&mut self, handle: RosterHandle) {
        self.sessions.remove(&handle);
        self.offers
            .retain(|_, offer| offer.from != handle && offer.to != handle);
    }

    /// Returns a registered session's full entry.
    #[must_use]
    pub fn entry(&self, handle: RosterHandle) -> Option<&RosterEntry> {
        self.sessions.get(&handle)
    }

    /// Lists every session other than the viewer, in handle order.
    ///
    /// # Errors
    ///
    /// Returns [`RosterError::UnknownSession`] when the viewer is not registered, so a
    /// session that opted out of discovery cannot read the roster either.
    pub fn list(&self, viewer: RosterHandle) -> Result<Vec<RosterView>, RosterError> {
        self.require(viewer)?;
        Ok(self
            .sessions
            .values()
            .filter(|entry| entry.handle != viewer)
            .map(view)
            .collect())
    }

    /// Resolves a label to the one other session that carries it.
    ///
    /// # Errors
    ///
    /// Returns [`RosterError::UnknownSession`] for an unregistered viewer,
    /// [`RosterError::LabelNotFound`] when no other session matches, and
    /// [`RosterError::LabelAmbiguous`] when several do.
    pub fn resolve_label(
        &self,
        viewer: RosterHandle,
        label: &str,
    ) -> Result<RosterHandle, RosterError> {
        self.require(viewer)?;
        let mut matches = self
            .sessions
            .values()
            .filter(|entry| entry.handle != viewer && entry.label.matches(label));
        let first = matches.next().ok_or(RosterError::LabelNotFound)?;
        if matches.next().is_some() {
            return Err(RosterError::LabelAmbiguous);
        }
        Ok(first.handle)
    }

    /// Places a single-use offer from one session to another.
    ///
    /// # Errors
    ///
    /// Returns [`OfferError::UnknownSession`] when either side is not registered,
    /// [`OfferError::SelfOffer`] when they are the same session,
    /// [`OfferError::AlreadyPending`] when the sender already has an unexpired offer to
    /// the recipient, [`OfferError::DuplicateOffer`] for a reused id, and
    /// [`OfferError::TooManyOffers`] when a bound would be exceeded.
    pub fn offer(
        &mut self,
        id: OfferId,
        from: RosterHandle,
        to: RosterHandle,
        secret: OfferSecret,
        now: Timestamp,
    ) -> Result<OfferSummary, OfferError> {
        self.expire(now);
        if from == to {
            return Err(OfferError::SelfOffer);
        }
        let sender = self.sessions.get(&from).ok_or(OfferError::UnknownSession)?;
        if !self.sessions.contains_key(&to) {
            return Err(OfferError::UnknownSession);
        }
        if self.offers.contains_key(&id) {
            return Err(OfferError::DuplicateOffer);
        }
        if self
            .offers
            .values()
            .any(|offer| offer.from == from && offer.to == to)
        {
            return Err(OfferError::AlreadyPending);
        }
        let sent = self
            .offers
            .values()
            .filter(|offer| offer.from == from)
            .count();
        let received = self.offers.values().filter(|offer| offer.to == to).count();
        if self.offers.len() >= MAX_PENDING_OFFERS
            || sent >= MAX_OFFERS_PER_SESSION
            || received >= MAX_OFFERS_PER_SESSION
        {
            return Err(OfferError::TooManyOffers);
        }
        let expires_at = Timestamp(now.0.saturating_add(OFFER_LIFETIME_MILLISECONDS));
        let summary = OfferSummary {
            id,
            from: view(sender),
            expires_at,
        };
        self.offers.insert(
            id,
            PendingOffer {
                from,
                to,
                secret,
                expires_at,
            },
        );
        Ok(summary)
    }

    /// Lists unexpired offers pending to a session.
    pub fn pending_for(&mut self, recipient: RosterHandle, now: Timestamp) -> Vec<OfferSummary> {
        self.expire(now);
        self.offers
            .iter()
            .filter(|(_, offer)| offer.to == recipient)
            .filter_map(|(id, offer)| {
                self.sessions.get(&offer.from).map(|sender| OfferSummary {
                    id: *id,
                    from: view(sender),
                    expires_at: offer.expires_at,
                })
            })
            .collect()
    }

    /// Redeems an offer addressed to the caller, consuming it.
    ///
    /// An offer addressed to another session is reported as [`OfferError::NotFound`],
    /// so a caller cannot probe which offers exist for others.
    ///
    /// # Errors
    ///
    /// Returns [`OfferError::NotFound`] when no such offer is pending to the caller and
    /// [`OfferError::Expired`] when it lapsed; an expired offer is discarded.
    pub fn take(
        &mut self,
        recipient: RosterHandle,
        id: OfferId,
        now: Timestamp,
    ) -> Result<(RosterHandle, OfferSecret), OfferError> {
        match self.offers.get(&id) {
            Some(offer) if offer.to == recipient => {}
            _ => return Err(OfferError::NotFound),
        }
        let offer = self.offers.remove(&id).ok_or(OfferError::NotFound)?;
        if now >= offer.expires_at {
            return Err(OfferError::Expired);
        }
        Ok((offer.from, offer.secret))
    }

    /// Discards an offer addressed to the caller without redeeming it.
    ///
    /// # Errors
    ///
    /// Returns [`OfferError::NotFound`] when no such offer is pending to the caller.
    pub fn decline(&mut self, recipient: RosterHandle, id: OfferId) -> Result<(), OfferError> {
        match self.offers.get(&id) {
            Some(offer) if offer.to == recipient => {
                self.offers.remove(&id);
                Ok(())
            }
            _ => Err(OfferError::NotFound),
        }
    }

    /// Discards every offer that has expired.
    pub fn expire(&mut self, now: Timestamp) {
        self.offers.retain(|_, offer| now < offer.expires_at);
    }

    /// Returns how many offers are pending, expired or not.
    #[must_use]
    pub fn pending_offer_count(&self) -> usize {
        self.offers.len()
    }

    fn require(&self, handle: RosterHandle) -> Result<(), RosterError> {
        if self.sessions.contains_key(&handle) {
            Ok(())
        } else {
            Err(RosterError::UnknownSession)
        }
    }
}

pub(crate) const fn harness_is_discoverable(harness: HarnessKind) -> bool {
    matches!(
        harness,
        HarnessKind::Copilot | HarnessKind::ClaudeCode | HarnessKind::Codex
    )
}

fn view(entry: &RosterEntry) -> RosterView {
    RosterView {
        handle: entry.handle,
        harness: entry.harness,
        label: entry.label.clone(),
        state: entry.state,
        registered_at: entry.registered_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handle(byte: u8) -> RosterHandle {
        RosterHandle::from_bytes([byte; 16])
    }

    fn offer_id(byte: u8) -> OfferId {
        OfferId::from_bytes([byte; 16])
    }

    fn secret() -> OfferSecret {
        OfferSecret::new(b"capability".to_vec()).unwrap()
    }

    fn entry(byte: u8, harness: HarnessKind, label: &str) -> RosterEntry {
        RosterEntry {
            handle: handle(byte),
            harness,
            label: SessionLabel::new(label).unwrap(),
            state: SessionState::Idle,
            workspace: Some(WorkspaceKey::new("/work/private").unwrap()),
            registered_at: Timestamp(byte.into()),
        }
    }

    fn roster(sessions: &[(u8, &str)]) -> Roster {
        let mut roster = Roster::new();
        for (byte, label) in sessions {
            roster
                .register(entry(*byte, HarnessKind::ClaudeCode, label))
                .unwrap();
        }
        roster
    }

    #[test]
    fn only_paved_harnesses_register() {
        let cases = [
            (HarnessKind::Copilot, Ok(())),
            (HarnessKind::ClaudeCode, Ok(())),
            (HarnessKind::Codex, Ok(())),
            (
                HarnessKind::Generic,
                Err(RosterError::HarnessNotDiscoverable),
            ),
            (
                HarnessKind::A2AGateway,
                Err(RosterError::HarnessNotDiscoverable),
            ),
        ];
        for (index, (harness, expected)) in cases.into_iter().enumerate() {
            let mut roster = Roster::new();
            let byte = u8::try_from(index).unwrap();
            assert_eq!(
                roster.register(entry(byte, harness, "a")),
                expected,
                "{harness:?}"
            );
        }
    }

    #[test]
    fn registration_rejects_duplicates_and_overflow() {
        let mut roster = roster(&[(1, "a")]);
        assert_eq!(
            roster.register(entry(1, HarnessKind::Copilot, "b")),
            Err(RosterError::DuplicateHandle)
        );
        let mut full = Roster::new();
        for index in 0..MAX_ROSTER_SESSIONS {
            let mut bytes = [0; 16];
            bytes[..8].copy_from_slice(&(index as u64).to_le_bytes());
            let mut next = entry(0, HarnessKind::Copilot, "s");
            next.handle = RosterHandle::from_bytes(bytes);
            full.register(next).unwrap();
        }
        assert_eq!(
            full.register(entry(255, HarnessKind::Copilot, "s")),
            Err(RosterError::Full)
        );
    }

    #[test]
    fn listing_excludes_the_viewer_and_every_workspace() {
        let roster = roster(&[(1, "a"), (2, "b"), (3, "c")]);
        let listed = roster.list(handle(2)).unwrap();
        assert_eq!(
            listed.iter().map(|view| view.handle).collect::<Vec<_>>(),
            vec![handle(1), handle(3)]
        );
        assert_eq!(roster.list(handle(9)), Err(RosterError::UnknownSession));
        assert!(roster.entry(handle(1)).unwrap().workspace.is_some());
    }

    #[test]
    fn state_updates_require_registration() {
        let mut roster = roster(&[(1, "a"), (2, "b")]);
        roster.set_state(handle(1), SessionState::Busy).unwrap();
        assert_eq!(roster.list(handle(2)).unwrap()[0].state, SessionState::Busy);
        assert_eq!(
            roster.set_state(handle(9), SessionState::Idle),
            Err(RosterError::UnknownSession)
        );
    }

    #[test]
    fn labels_resolve_to_exactly_one_other_session() {
        let roster = roster(&[(1, "api"), (2, "docs"), (3, "Docs"), (4, "web")]);
        assert_eq!(roster.resolve_label(handle(1), "WEB"), Ok(handle(4)));
        assert_eq!(
            roster.resolve_label(handle(1), "docs"),
            Err(RosterError::LabelAmbiguous)
        );
        assert_eq!(
            roster.resolve_label(handle(1), "api"),
            Err(RosterError::LabelNotFound)
        );
        assert_eq!(
            roster.resolve_label(handle(1), "none"),
            Err(RosterError::LabelNotFound)
        );
        assert_eq!(
            roster.resolve_label(handle(9), "web"),
            Err(RosterError::UnknownSession)
        );
    }

    #[test]
    fn offers_are_single_use_and_addressed() {
        let mut roster = roster(&[(1, "a"), (2, "b"), (3, "c")]);
        let summary = roster
            .offer(offer_id(7), handle(1), handle(2), secret(), Timestamp(0))
            .unwrap();
        assert_eq!(summary.from.handle, handle(1));
        assert_eq!(summary.expires_at, Timestamp(OFFER_LIFETIME_MILLISECONDS));
        assert!(roster.pending_for(handle(3), Timestamp(1)).is_empty());
        assert_eq!(roster.pending_for(handle(2), Timestamp(1)).len(), 1);
        assert_eq!(
            roster.take(handle(3), offer_id(7), Timestamp(1)).err(),
            Some(OfferError::NotFound)
        );
        let (from, taken) = roster.take(handle(2), offer_id(7), Timestamp(1)).unwrap();
        assert_eq!(from, handle(1));
        assert_eq!(taken.expose(), b"capability");
        assert_eq!(
            roster.take(handle(2), offer_id(7), Timestamp(1)).err(),
            Some(OfferError::NotFound)
        );
    }

    #[test]
    fn offers_expire_and_are_discarded() {
        let mut roster = roster(&[(1, "a"), (2, "b")]);
        roster
            .offer(offer_id(7), handle(1), handle(2), secret(), Timestamp(10))
            .unwrap();
        let deadline = Timestamp(10 + OFFER_LIFETIME_MILLISECONDS);
        assert_eq!(
            roster.take(handle(2), offer_id(7), deadline).err(),
            Some(OfferError::Expired)
        );
        assert_eq!(roster.pending_offer_count(), 0);

        roster
            .offer(offer_id(8), handle(1), handle(2), secret(), Timestamp(10))
            .unwrap();
        assert!(roster.pending_for(handle(2), deadline).is_empty());
        assert_eq!(roster.pending_offer_count(), 0);
    }

    #[test]
    fn offer_creation_rejections() {
        let mut roster = roster(&[(1, "a"), (2, "b"), (3, "c")]);
        let now = Timestamp(0);
        assert_eq!(
            roster
                .offer(offer_id(1), handle(1), handle(1), secret(), now)
                .err(),
            Some(OfferError::SelfOffer)
        );
        assert_eq!(
            roster
                .offer(offer_id(1), handle(9), handle(1), secret(), now)
                .err(),
            Some(OfferError::UnknownSession)
        );
        assert_eq!(
            roster
                .offer(offer_id(1), handle(1), handle(9), secret(), now)
                .err(),
            Some(OfferError::UnknownSession)
        );
        roster
            .offer(offer_id(1), handle(1), handle(2), secret(), now)
            .unwrap();
        assert_eq!(
            roster
                .offer(offer_id(2), handle(1), handle(2), secret(), now)
                .err(),
            Some(OfferError::AlreadyPending)
        );
        assert_eq!(
            roster
                .offer(offer_id(1), handle(3), handle(2), secret(), now)
                .err(),
            Some(OfferError::DuplicateOffer)
        );
        assert_eq!(
            OfferSecret::new(Vec::new()).err(),
            Some(OfferError::InvalidSecret)
        );
        assert_eq!(
            OfferSecret::new(vec![0; MAX_OFFER_SECRET_BYTES + 1]).err(),
            Some(OfferError::InvalidSecret)
        );
    }

    #[test]
    fn offers_are_bounded_per_recipient_and_sender() {
        let labels: Vec<(u8, String)> = (1..=10).map(|byte| (byte, format!("s{byte}"))).collect();
        let sessions: Vec<(u8, &str)> = labels
            .iter()
            .map(|(byte, label)| (*byte, label.as_str()))
            .collect();
        let mut roster = roster(&sessions);
        let now = Timestamp(0);
        for sender in 2..=5u8 {
            roster
                .offer(offer_id(sender), handle(sender), handle(1), secret(), now)
                .unwrap();
        }
        assert_eq!(
            roster
                .offer(offer_id(6), handle(6), handle(1), secret(), now)
                .err(),
            Some(OfferError::TooManyOffers)
        );
        for recipient in 7..=10u8 {
            roster
                .offer(
                    offer_id(recipient + 20),
                    handle(6),
                    handle(recipient),
                    secret(),
                    now,
                )
                .unwrap();
        }
        assert_eq!(
            roster
                .offer(offer_id(40), handle(6), handle(2), secret(), now)
                .err(),
            Some(OfferError::TooManyOffers)
        );
    }

    #[test]
    fn decline_and_removal_discard_offers() {
        let mut roster = roster(&[(1, "a"), (2, "b"), (3, "c")]);
        let now = Timestamp(0);
        roster
            .offer(offer_id(1), handle(1), handle(2), secret(), now)
            .unwrap();
        roster
            .offer(offer_id(2), handle(3), handle(2), secret(), now)
            .unwrap();
        assert_eq!(
            roster.decline(handle(3), offer_id(1)),
            Err(OfferError::NotFound)
        );
        roster.decline(handle(2), offer_id(1)).unwrap();
        assert_eq!(roster.pending_offer_count(), 1);
        roster.remove(handle(3));
        assert_eq!(roster.pending_offer_count(), 0);
        assert!(roster.entry(handle(3)).is_none());
        roster.remove(handle(3));
    }

    #[test]
    fn handles_render_as_lowercase_hex() {
        assert_eq!(handle(0xab).to_hex(), "ab".repeat(16));
        assert_eq!(offer_id(0x0f).to_hex(), "0f".repeat(16));
    }
}
