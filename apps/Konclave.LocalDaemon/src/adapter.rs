use std::time::Duration;

use KonclaveDomainCore::{AdapterConsumerId, AdapterLeaseId, NotificationId};
use anyhow::Context;
use tokio::sync::watch;

use crate::clock::{SystemUnixClock, UnixClock};
use crate::persistence::{
    ActiveDirectedRequestClaim, ClaimedRemoteEvent, ProfileStore, ProfileStoreError,
};

/// How often the daemon re-checks for eligible work inside a bounded wait.
///
/// The journal has no change notification, so a wait polls. The interval is short
/// enough that delivery latency stays well below a conversational turn and long
/// enough that an idle profile does not spin.
const CLAIM_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// How long an acquired consumer lease stays valid without renewal.
///
/// A lease that outlives a crashed adapter would block the next one, so the window is
/// short enough for a restart to reclaim promptly and long enough that ordinary
/// scheduling delay does not expire a healthy consumer.
pub(crate) const CONSUMER_LEASE_DURATION: Duration = Duration::from_secs(60);

/// One authenticated local client holding the profile's delivery-consumer lease.
#[derive(Debug, Clone)]
pub(crate) struct DeliveryAttachment {
    consumer_id: AdapterConsumerId,
    lease_id: AdapterLeaseId,
}

pub(crate) enum DeliveryWaitOutcome {
    Events(Vec<ClaimedRemoteEvent>),
    AuthorizationLost,
}

impl DeliveryAttachment {
    /// Claims the profile's single delivery consumer for one authenticated client.
    ///
    /// # Errors
    ///
    /// Returns a lease, clock, or random-generation error. Another active consumer
    /// fails closed rather than being displaced.
    pub(crate) fn acquire(
        consumer_id: AdapterConsumerId,
        store: &ProfileStore,
        now_unix_milliseconds: u64,
    ) -> anyhow::Result<Self> {
        let lease_id = generate_lease_id().context("generating a delivery lease identifier")?;
        let expires_at = now_unix_milliseconds
            .checked_add(
                u64::try_from(CONSUMER_LEASE_DURATION.as_millis())
                    .context("delivery lease duration does not fit a millisecond clock")?,
            )
            .context("delivery lease expiry overflows the clock")?;
        store
            .acquire_adapter_consumer(consumer_id, lease_id, now_unix_milliseconds, expires_at)
            .context("acquiring the delivery consumer lease")?;
        Ok(Self {
            consumer_id,
            lease_id,
        })
    }

    /// Rebinds one exact still-live turn to this connection without a new attempt.
    ///
    /// A native-generated lease fences the previous connection, including cleanup.
    /// Returns an error instead of acquiring unrelated or expired work.
    pub(crate) fn resume(
        request: ActiveDirectedRequestClaim,
        store: &ProfileStore,
    ) -> anyhow::Result<Self> {
        let lease_id = generate_lease_id().context("generating a delivery recovery lease")?;
        let expires_at = request
            .now_unix_milliseconds
            .checked_add(
                u64::try_from(CONSUMER_LEASE_DURATION.as_millis())
                    .context("delivery lease duration does not fit a millisecond clock")?,
            )
            .context("delivery lease expiry overflows the clock")?;
        store
            .resume_directed_request_delivery(request, lease_id, expires_at)
            .context("resuming the exact live delivery attempt")?;
        Ok(Self {
            consumer_id: request.consumer_id,
            lease_id,
        })
    }

    /// Returns the lease identifier this attachment owns.
    pub(crate) const fn lease_id(&self) -> AdapterLeaseId {
        self.lease_id
    }

    /// Releases this consumer and all of its unacknowledged claims.
    pub(crate) fn release(&self, store: &ProfileStore) -> Result<(), ProfileStoreError> {
        store.release_adapter_consumer(self.consumer_id, self.lease_id)
    }

    /// Renews the consumer and every still-live claim without claiming new events.
    pub(crate) fn heartbeat(
        &self,
        store: &ProfileStore,
        now_unix_milliseconds: u64,
        directed_request: Option<ActiveDirectedRequestClaim>,
    ) -> Result<(), ProfileStoreError> {
        let expires_at = now_unix_milliseconds
            .saturating_add(u64::try_from(CONSUMER_LEASE_DURATION.as_millis()).unwrap_or(u64::MAX));
        store.heartbeat_adapter_consumer(
            self.consumer_id,
            self.lease_id,
            now_unix_milliseconds,
            expires_at,
            directed_request,
        )
    }

    /// Waits for and claims one bounded delivery batch.
    pub(crate) async fn wait_and_claim<Authorized>(
        &self,
        store: &std::sync::Arc<ProfileStore>,
        shutdown: &mut watch::Receiver<bool>,
        max_events: u16,
        wait_milliseconds: u32,
        authorized: Authorized,
    ) -> Result<DeliveryWaitOutcome, ProfileStoreError>
    where
        Authorized: FnMut() -> bool,
    {
        let attachment = self.clone();
        let claim_store = std::sync::Arc::clone(store);
        let outcome = wait_for_claim_until(
            shutdown,
            wait_milliseconds,
            move || {
                let attachment = attachment.clone();
                let store = std::sync::Arc::clone(&claim_store);
                async move {
                    tokio::task::spawn_blocking(move || {
                        claim_remote_events(&attachment, &store, &SystemUnixClock, max_events)
                    })
                    .await
                    .map_err(|_| ProfileStoreError::Storage)?
                }
            },
            Vec::is_empty,
            Vec::new(),
            authorized,
        )
        .await?;
        match outcome {
            WaitForClaimOutcome::Value(events) => Ok(DeliveryWaitOutcome::Events(events)),
            WaitForClaimOutcome::AuthorizationLost => {
                let attachment = self.clone();
                let store = std::sync::Arc::clone(store);
                tokio::task::spawn_blocking(move || attachment.release(store.as_ref()))
                    .await
                    .map_err(|_| ProfileStoreError::Storage)??;
                Ok(DeliveryWaitOutcome::AuthorizationLost)
            }
        }
    }

    /// Acknowledges one claimed delivery event.
    pub(crate) fn acknowledge(
        &self,
        store: &ProfileStore,
        notification_id: [u8; 16],
        lease_generation: u64,
    ) -> Result<(), ProfileStoreError> {
        finish_claim_result(
            self,
            store,
            &SystemUnixClock,
            notification_id,
            lease_generation,
            true,
        )
    }

    /// Releases one claimed delivery event for exact redelivery.
    pub(crate) fn release_claim(
        &self,
        store: &ProfileStore,
        notification_id: [u8; 16],
        lease_generation: u64,
    ) -> Result<(), ProfileStoreError> {
        finish_claim_result(
            self,
            store,
            &SystemUnixClock,
            notification_id,
            lease_generation,
            false,
        )
    }
}
fn generate_lease_id() -> anyhow::Result<AdapterLeaseId> {
    let mut bytes = [0_u8; AdapterLeaseId::LENGTH];
    KonclaveCryptographicCore::fill_random(&mut bytes)?;
    Ok(AdapterLeaseId::from_bytes(bytes))
}
enum WaitForClaimOutcome<T> {
    Value(T),
    AuthorizationLost,
}

async fn wait_for_claim_until<T, F, Fut, IsEmpty, Authorized>(
    shutdown: &mut watch::Receiver<bool>,
    wait_milliseconds: u32,
    mut claim: F,
    is_empty: IsEmpty,
    empty: T,
    mut authorized: Authorized,
) -> Result<WaitForClaimOutcome<T>, ProfileStoreError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, ProfileStoreError>>,
    IsEmpty: Fn(&T) -> bool,
    Authorized: FnMut() -> bool,
{
    let deadline =
        tokio::time::Instant::now() + Duration::from_millis(u64::from(wait_milliseconds));
    loop {
        if !authorized() {
            return Ok(WaitForClaimOutcome::AuthorizationLost);
        }
        let response = claim().await?;
        if !authorized() {
            return Ok(WaitForClaimOutcome::AuthorizationLost);
        }
        if !is_empty(&response) {
            return Ok(WaitForClaimOutcome::Value(response));
        }
        if tokio::time::Instant::now() >= deadline {
            // An expired wait is not an event, so the empty batch tells the adapter
            // to reissue rather than reporting work that does not exist.
            return Ok(WaitForClaimOutcome::Value(empty));
        }
        let poll = tokio::time::sleep(
            CLAIM_POLL_INTERVAL
                .min(deadline.saturating_duration_since(tokio::time::Instant::now())),
        );
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(WaitForClaimOutcome::Value(empty));
                }
            }
            () = poll => {}
        }
    }
}

fn claim_remote_events(
    attachment: &DeliveryAttachment,
    store: &ProfileStore,
    clock: &dyn UnixClock,
    max_events: u16,
) -> Result<Vec<ClaimedRemoteEvent>, ProfileStoreError> {
    let now = clock.now_unix_milliseconds();
    let expires_at =
        now.saturating_add(u64::try_from(CONSUMER_LEASE_DURATION.as_millis()).unwrap_or(u64::MAX));
    store.claim_remote_events(
        attachment.consumer_id,
        attachment.lease_id,
        now,
        expires_at,
        usize::from(max_events),
    )
}

fn finish_claim_result(
    attachment: &DeliveryAttachment,
    store: &ProfileStore,
    clock: &dyn UnixClock,
    notification_id: [u8; 16],
    lease_generation: u64,
    acknowledge: bool,
) -> Result<(), ProfileStoreError> {
    let notification_id = NotificationId::from_bytes(notification_id);
    let now = clock.now_unix_milliseconds();
    if acknowledge {
        store.acknowledge_remote_event(
            notification_id,
            attachment.consumer_id,
            attachment.lease_id,
            lease_generation,
            now,
        )
    } else {
        store.release_remote_event(
            notification_id,
            attachment.consumer_id,
            attachment.lease_id,
            lease_generation,
            now,
        )
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::{WaitForClaimOutcome, wait_for_claim_until};
    use crate::persistence::ProfileStoreError;
    #[tokio::test]
    async fn authorization_loss_discards_a_concurrently_claimed_batch() {
        let authorized = Arc::new(AtomicBool::new(true));
        let claim_authorization = Arc::clone(&authorized);
        let check_authorization = Arc::clone(&authorized);
        let (_shutdown_sender, mut shutdown) = tokio::sync::watch::channel(false);

        let outcome = wait_for_claim_until(
            &mut shutdown,
            30_000,
            move || {
                claim_authorization.store(false, Ordering::SeqCst);
                std::future::ready(Ok::<_, ProfileStoreError>(vec![1_u8]))
            },
            Vec::is_empty,
            Vec::new(),
            move || check_authorization.load(Ordering::SeqCst),
        )
        .await
        .unwrap();

        assert!(matches!(outcome, WaitForClaimOutcome::AuthorizationLost));
    }

    #[tokio::test]
    async fn authorization_loss_prevents_another_claim_attempt() {
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let claim_attempts = Arc::clone(&attempts);
        let (_shutdown_sender, mut shutdown) = tokio::sync::watch::channel(false);

        let outcome = wait_for_claim_until(
            &mut shutdown,
            30_000,
            move || {
                claim_attempts.fetch_add(1, Ordering::SeqCst);
                std::future::ready(Ok::<_, ProfileStoreError>(Vec::<u8>::new()))
            },
            Vec::is_empty,
            Vec::new(),
            || false,
        )
        .await
        .unwrap();

        assert!(matches!(outcome, WaitForClaimOutcome::AuthorizationLost));
        assert_eq!(attempts.load(Ordering::SeqCst), 0);
    }
}
