//! What the hashcover-node tests wait on: a transaction's output held by the account,
//! confirmed and unspent, rather than a balance or an event, which another
//! transaction of the account can make or miss. The account is polled as the host does,
//! which is what starts a dropped connection again.

use std::time::{Duration, Instant};

use bwk::bwk_backoff::Backoff;
use reckless_hashcover::account::MrAccount;

const WAIT: Duration = Duration::from_secs(60);
/// The longest sleep between two looks at the account.
const SNOOZE_CAP_MS: u64 = 100;

/// Whether the account holds an output of `txid` in a block, unspent, within a minute.
pub fn holds_confirmed(account: &mut MrAccount, txid: &str) -> bool {
    let deadline = Instant::now() + WAIT;
    let mut backoff = Backoff::new_ms(SNOOZE_CAP_MS);
    loop {
        account.poll();
        let held = account.coins().iter().any(|coin| {
            coin.height > 0 && !coin.spent && coin.outpoint.split(':').next() == Some(txid)
        });
        if held || Instant::now() >= deadline {
            return held;
        }
        backoff.snooze();
    }
}
