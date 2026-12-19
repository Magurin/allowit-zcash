//! Custody Z of the standalone Allowit Zcash model (spike S2, then task Z11).
//!
//! A Native wallet on the Orchard pool. The owner, as dealer, draws the wallet's spend
//! authorizing key and splits it 2-of-2 with FROST into an agent share and a server share; the
//! owner keeps the whole key. Agent and server spend only together, with re-randomized FROST
//! over each action's `alpha`; the owner spends alone with a plain RedPallas signature. The
//! full viewing key is shared by all three. Transactions are PCZTs (ZIP 374).
//!
//! Modules:
//!
//! - [`frost_pallas`]: the Zcash Foundation's FROST(Pallas, BLAKE2b-512) ciphersuite (`reddsa` 0.5.2)
//!   and the scalar and point conversions between its curve crate and `orchard`'s.
//! - [`keys`]: the owner's key, its split, viewing keys and addresses.
//! - [`scan`]: note scanning and Merkle witnesses from the node.
//! - [`build`]: funding and spend PCZTs through the `pczt` roles.
//! - [`sign`]: FROST rounds 1 and 2 with `alpha`, aggregation, verification.
//! - [`inspect`]: what a signer reads and checks in a PCZT.
//!
//! Custody Z as a wallet profile (Z11):
//!
//! - [`profile`]: the public profile, the profile of either custody, addresses, share files.
//! - [`seal`]: the server's share sealed to the server key.
//! - [`source`], [`scanner`], [`memchain`]: blocks from the node, the persisted incremental
//!   scanner with its nullifier index, and an in-memory chain for tests.
//! - [`payment`]: plan, prepare and check a payment from the shielded wallet.
//! - [`session`]: the two-party signing session over a prepared payment.
//! - [`owner`], [`fund`]: the owner's withdrawal with the whole key, and funding on Regtest.

pub mod build;
pub mod frost_pallas;
pub mod fund;
pub mod inspect;
pub mod keys;
pub mod memchain;
pub mod owner;
pub mod payment;
pub mod profile;
pub mod scan;
pub mod scanner;
pub mod seal;
pub mod session;
pub mod sign;
pub mod source;

/// The stack of [`on_big_stack`]: 256 MB.
pub const BIG_STACK: usize = 256 << 20;

/// Runs `f` on a thread with a 256 MB stack and returns its result. Unoptimized PCZT and
/// Orchard code (prepare, check, sign, extract, scan) overflows the 1 MB stack of a Windows main
/// thread and the 2 MB of a test or a server worker thread; callers wrap those calls in this.
pub fn on_big_stack<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("azc-big-stack".into())
            .stack_size(BIG_STACK)
            .spawn_scoped(scope, f)
            .expect("spawning a thread")
            .join()
    })
    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

/// Runs `f` on a 256 MB stack as [`on_big_stack`] does, but returns a panic inside `f` as an
/// error with the panic's message instead of resuming it. A server calls this under its lock: a
/// panic that unwound through the lock would poison it for every later request.
pub fn try_on_big_stack<T: Send>(f: impl FnOnce() -> T + Send) -> Result<T, String> {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("azc-big-stack".into())
            .stack_size(BIG_STACK)
            .spawn_scoped(scope, f)
            .map_err(|e| format!("spawning a thread: {e}"))?
            .join()
            .map_err(|panic| {
                panic
                    .downcast_ref::<&str>()
                    .map(|s| s.to_string())
                    .or_else(|| panic.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "a panic without a message".into())
            })
    })
}

/// A rail error of the catch-all kind from any displayable error.
pub(crate) fn other(e: impl std::fmt::Display) -> allowit_zcash::Error {
    allowit_zcash::Error::Other(e.to_string())
}

/// The payment binding carried in the memo: ZIP 302 "arbitrary data" (first byte `0xFF`)
/// followed by `"AZC1" ‖ SHA-256(request id)`, the same binding the transparent rail puts in its
/// `OP_RETURN`.
pub fn binding_memo(request_id: &str) -> Vec<u8> {
    let mut m = vec![0xFF];
    m.extend_from_slice(b"AZC1");
    m.extend_from_slice(&allowit_zcash::keys::sha256(request_id.as_bytes()));
    m
}

/// Whether a decrypted 512-byte memo carries the binding of `request_id`.
pub fn memo_binds(memo: &[u8; 512], request_id: &str) -> bool {
    let b = binding_memo(request_id);
    memo[..b.len()] == b[..] && memo[b.len()..].iter().all(|&x| x == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memo_binding_round_trip() {
        let m = binding_memo("r1");
        assert_eq!(m.len(), 37);
        let mut full = [0u8; 512];
        full[..37].copy_from_slice(&m);
        assert!(memo_binds(&full, "r1"));
        assert!(!memo_binds(&full, "r2"));
    }

    #[test]
    fn the_big_stack_holds_what_a_default_thread_does_not() {
        fn depth(n: u32) -> u32 {
            let pad = std::hint::black_box([1u8; 4096]);
            if n == 0 {
                u32::from(pad[0])
            } else {
                depth(n - 1) + u32::from(pad[4095])
            }
        }
        // About 16 MB of frames: far past a default thread's stack.
        assert_eq!(on_big_stack(|| depth(4_000)), 4_001);
        let borrowed = String::from("borrowed");
        assert_eq!(on_big_stack(|| borrowed.len()), 8);
    }

    #[test]
    fn a_panic_on_the_big_stack_becomes_an_error() {
        assert_eq!(try_on_big_stack(|| 7), Ok(7));
        let e = try_on_big_stack(|| -> u32 { panic!("boom {}", 1) }).unwrap_err();
        assert_eq!(e, "boom 1");
        let e = try_on_big_stack(|| -> u32 { panic!("static") }).unwrap_err();
        assert_eq!(e, "static");
        // A lock held across the call is not poisoned by the panic inside it.
        let lock = std::sync::Mutex::new(0u32);
        {
            let mut guard = lock.lock().unwrap();
            assert!(try_on_big_stack(|| -> u32 { panic!("inside") }).is_err());
            *guard += 1;
        }
        assert_eq!(*lock.lock().unwrap(), 1);
    }
}
