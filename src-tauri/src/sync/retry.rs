//! Retry policy, HTTP status classification, and dead-letter rules.

use rand::Rng;

pub const MAX_ATTEMPTS: u32 = 8;
pub const BASE_BACKOFF_SECS: u64 = 1;
pub const MAX_BACKOFF_SECS: u64 = 300; // 5 minutes

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryOutcome {
    RetryAfterSecs(u64),
    RefreshAuthAndRetry,
    DeferLockedFile,
    DeadLetterPermanent,
}

/// Classifies an HTTP status code from Drive into a sync retry decision.
pub fn classify_http_status(
    status: u16,
    attempt: u32,
    retry_after_secs: Option<u64>,
    is_rate_limit_403: bool,
) -> RetryOutcome {
    if status == 401 {
        return RetryOutcome::RefreshAuthAndRetry;
    }
    if status == 400 || status == 404 {
        return RetryOutcome::DeadLetterPermanent;
    }
    let retryable =
        status == 429 || (500..=599).contains(&status) || (status == 403 && is_rate_limit_403);
    if !retryable || attempt >= MAX_ATTEMPTS {
        return RetryOutcome::DeadLetterPermanent;
    }
    let delay = retry_after_secs.unwrap_or_else(|| full_jitter_backoff_secs(attempt));
    RetryOutcome::RetryAfterSecs(delay.min(MAX_BACKOFF_SECS))
}

/// Computes exponential backoff (1s, 2s, 4s... capped at 5 min) with full jitter.
pub fn full_jitter_backoff_secs(attempt: u32) -> u64 {
    let cap = exponential_cap_secs(attempt);
    rand::thread_rng().gen_range(0..=cap)
}

pub fn exponential_cap_secs(attempt: u32) -> u64 {
    let shift = attempt.min(10);
    BASE_BACKOFF_SECS
        .saturating_mul(1u64 << shift)
        .min(MAX_BACKOFF_SECS)
}

#[cfg(test)]
mod tests {
    use super::{classify_http_status, exponential_cap_secs, RetryOutcome, MAX_ATTEMPTS};

    #[test]
    fn permanent_errors_never_retry() {
        assert_eq!(
            classify_http_status(400, 1, None, false),
            RetryOutcome::DeadLetterPermanent
        );
        assert_eq!(
            classify_http_status(404, 1, None, false),
            RetryOutcome::DeadLetterPermanent
        );
    }

    #[test]
    fn unauthorized_triggers_single_refresh() {
        assert_eq!(
            classify_http_status(401, 1, None, false),
            RetryOutcome::RefreshAuthAndRetry
        );
    }

    #[test]
    fn rate_limits_and_server_errors_retry_until_max_attempts() {
        assert_eq!(
            classify_http_status(429, 1, Some(12), false),
            RetryOutcome::RetryAfterSecs(12)
        );
        assert!(matches!(
            classify_http_status(503, 2, None, false),
            RetryOutcome::RetryAfterSecs(_)
        ));
        assert!(matches!(
            classify_http_status(403, 1, None, true),
            RetryOutcome::RetryAfterSecs(_)
        ));
        assert_eq!(
            classify_http_status(503, MAX_ATTEMPTS, None, false),
            RetryOutcome::DeadLetterPermanent
        );
    }

    #[test]
    fn backoff_is_capped_at_five_minutes() {
        assert_eq!(exponential_cap_secs(0), 1);
        assert_eq!(exponential_cap_secs(1), 2);
        assert_eq!(exponential_cap_secs(2), 4);
        assert_eq!(exponential_cap_secs(20), 300);
    }
}
