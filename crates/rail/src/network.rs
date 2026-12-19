//! Networks that the rail serves.
//!
//! - **Regtest**: Zebra's Regtest with NU5 and NU6 active from height 1 (`localnet/zebrad.toml`).
//!   Transactions are version 5 under the fixed NU6 branch. The model mines the blocks itself, so
//!   they have no real time: its expiry deltas and margins are fixed block counts.
//! - **Testnet**: the public test network. The consensus branch is not a constant there: it is
//!   read from the node (`getblockchaininfo` → `consensus.nextblock`) by [`Network::resolve`] and
//!   accepted only if it is one of [`KNOWN_BRANCHES`]. Version 5 transactions stay valid under
//!   every one of them (ZIP 280; `zcash_primitives` 0.32.1 `TxVersion::V5.valid_in_branch` is
//!   true from NU5 through NU8). Its durations are seconds, turned into blocks at the target
//!   spacing of the branch: 75 s before NU7, 25 s from NU7 (ZIP 218). A node whose best block
//!   is older than [`MAX_TIP_AGE`] is refused as not synced (`node_not_synced`): an unsynced
//!   node can still report a known but past branch, and its tip would misplace every expiry.

use serde::{Deserialize, Serialize};

use crate::{Error, Result, chain::Chain};

/// The NU6 consensus branch id (ZIP 253).
pub const NU6_BRANCH_ID: u32 = 0xc8e7_1055;
/// The NU8 consensus branch id (`zcash_protocol` 0.12.1 `BranchId::Nu8`).
pub const NU8_BRANCH_ID: u32 = 0x42e1_3092;

/// A consensus branch under which the rail signs version 5 transactions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Branch {
    pub id: u32,
    pub name: &'static str,
    /// Target seconds between blocks of this branch (ZIP 208, ZIP 218).
    pub block_seconds: u32,
}

/// The branches the rail accepts from a node, with their ids as `zcash_protocol` 0.12.1
/// `consensus.rs` defines them (checked by a test). Every one admits version 5 transactions.
pub const KNOWN_BRANCHES: &[Branch] = &[
    Branch {
        id: 0xc2d6_d0b4,
        name: "NU5",
        block_seconds: 75,
    },
    Branch {
        id: NU6_BRANCH_ID,
        name: "NU6",
        block_seconds: 75,
    },
    Branch {
        id: 0x4dec_4df0,
        name: "NU6.1",
        block_seconds: 75,
    },
    Branch {
        id: 0x5437_f330,
        name: "NU6.2",
        block_seconds: 75,
    },
    Branch {
        id: 0x37a5_165b,
        name: "NU6.3",
        block_seconds: 75,
    },
    Branch {
        id: 0x7719_0ad9,
        name: "NU7",
        block_seconds: 25,
    },
    Branch {
        id: NU8_BRANCH_ID,
        name: "NU8",
        block_seconds: 25,
    },
];

/// The oldest a public network's best block may be, in seconds, before its node counts as not
/// synced. Regtest's blocks have no real time and are never checked.
pub const MAX_TIP_AGE: u64 = 600;

/// The current Unix time in seconds.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The known branch with this id.
pub fn known_branch(id: u32) -> Option<&'static Branch> {
    KNOWN_BRANCHES.iter().find(|b| b.id == id)
}

/// Durations of a network whose blocks have real times, in seconds. The block counts of the
/// [`Network`] follow from them at the block spacing of the current branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Durations {
    /// Between preparation and expiry of an agent payment.
    pub payment_expiry: u32,
    /// Between preparation and expiry of an owner transaction.
    pub owner_expiry: u32,
    /// After expiry before a lapse is final (reorg margin).
    pub lapse_margin: u32,
    /// Longest time between now and a request's `expires_at`.
    pub request_window: u32,
}

/// Blocks that cover `seconds` at `block_seconds` per block, rounded up.
pub const fn blocks_for(seconds: u32, block_seconds: u32) -> u32 {
    seconds.div_ceil(block_seconds)
}

/// Static facts of one network.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Network {
    /// CAIP-2 id: `bip122:` and the first 32 hex digits of the genesis block hash.
    pub id: &'static str,
    /// Short alias accepted on the command line.
    pub alias: &'static str,
    pub label: &'static str,
    /// Base58Check prefix of a P2PKH address.
    pub p2pkh_prefix: [u8; 2],
    /// Base58Check prefix of a P2SH address.
    pub p2sh_prefix: [u8; 2],
    /// Consensus branch id that transactions commit to: fixed on Regtest; `None` on a public
    /// network until [`Network::resolve`] reads it from the node.
    pub branch_id: Option<u32>,
    /// Blocks between preparation and expiry of an agent payment.
    pub payment_expiry_delta: u32,
    /// Blocks between preparation and expiry of an owner transaction.
    pub owner_expiry_delta: u32,
    /// Blocks after expiry before a lapse is final (reorg margin).
    pub lapse_margin: u32,
    /// Blocks between now and the latest `expires_at` of a request: the host's request window
    /// is this many blocks of `block_seconds`.
    pub request_window: u32,
    /// Confirmations after which a payment is final in the journal.
    pub final_confirmations: u32,
    /// ZIP 317 marginal fee in zatoshi.
    pub marginal_fee: u64,
    /// Target seconds between blocks.
    pub block_seconds: u32,
    pub testnet: bool,
    /// The model mines this network's blocks itself (Regtest): its block counts are fixed, its
    /// faucet holds coinbase outputs, and the node's `generate` works.
    pub mines: bool,
    /// On a network whose blocks have real times: the durations the block counts above are
    /// derived from at the current branch's spacing.
    pub seconds: Option<Durations>,
}

pub const REGTEST: Network = Network {
    id: "bip122:029f11d80ef9765602235e1bc9727e3e",
    alias: "regtest",
    label: "Zcash Regtest",
    p2pkh_prefix: [0x1d, 0x25],
    p2sh_prefix: [0x1c, 0xba],
    branch_id: Some(NU6_BRANCH_ID),
    payment_expiry_delta: 20,
    owner_expiry_delta: 40,
    lapse_margin: 2,
    request_window: 48,
    final_confirmations: 1,
    marginal_fee: 5_000,
    block_seconds: 75,
    testnet: true,
    mines: true,
    seconds: None,
};

/// The durations of the public testnet: those of Regtest's block counts at 75 seconds.
pub const TESTNET_DURATIONS: Durations = Durations {
    payment_expiry: 1_500,
    owner_expiry: 3_000,
    lapse_margin: 150,
    request_window: 3_600,
};

/// The public Zcash testnet. Its block counts are those at the 25-second spacing of NU7 and NU8
/// (the testnet passed NU7 at height 4,465,026 and NU8 at 4,726,000, `zcash_protocol` 0.12.1);
/// [`Network::resolve`] derives them again from the node's branch. The Base58Check prefixes are
/// the testnet's, which Regtest shares (`zcash_address` 0.15.1 `constants`).
pub const TESTNET: Network = Network {
    id: "bip122:05a60a92d99d85997cce3b87616c089f",
    alias: "testnet",
    label: "Zcash Testnet",
    p2pkh_prefix: [0x1d, 0x25],
    p2sh_prefix: [0x1c, 0xba],
    branch_id: None,
    payment_expiry_delta: blocks_for(TESTNET_DURATIONS.payment_expiry, 25),
    owner_expiry_delta: blocks_for(TESTNET_DURATIONS.owner_expiry, 25),
    lapse_margin: blocks_for(TESTNET_DURATIONS.lapse_margin, 25),
    request_window: blocks_for(TESTNET_DURATIONS.request_window, 25),
    final_confirmations: 2,
    marginal_fee: 5_000,
    block_seconds: 25,
    testnet: true,
    mines: false,
    seconds: Some(TESTNET_DURATIONS),
};

pub const NETWORKS: &[Network] = &[REGTEST, TESTNET];

/// Finds a network by CAIP-2 id or alias.
pub fn by_id(id: &str) -> Option<&'static Network> {
    NETWORKS.iter().find(|n| n.id == id || n.alias == id)
}

impl Network {
    /// The consensus branch id transactions commit to. Refused while it is not known: on a
    /// public network, [`Network::resolve`] reads it from the node first.
    pub fn branch(&self) -> Result<u32> {
        self.branch_id.ok_or_else(|| {
            Error::UnknownBranch(format!(
                "the consensus branch of {} is read from the node: resolve the network first",
                self.label
            ))
        })
    }

    /// The network as it stands under `branch`: the branch id set and, on a network with real
    /// block times, the block counts derived from its durations at the branch's spacing.
    pub fn at_branch(&self, branch: &Branch) -> Network {
        let mut n = self.clone();
        n.branch_id = Some(branch.id);
        if let Some(s) = self.seconds {
            let b = branch.block_seconds;
            n.block_seconds = b;
            n.payment_expiry_delta = blocks_for(s.payment_expiry, b);
            n.owner_expiry_delta = blocks_for(s.owner_expiry, b);
            n.lapse_margin = blocks_for(s.lapse_margin, b);
            n.request_window = blocks_for(s.request_window, b);
        }
        n
    }

    /// The network with its branch known. A network with a fixed branch (Regtest) is returned
    /// as it is, without asking the node. Otherwise the node must be synced (its best block at
    /// most [`MAX_TIP_AGE`] old: `node_not_synced` otherwise), and the branch of its next block
    /// is read and accepted only if it is one of [`KNOWN_BRANCHES`].
    pub fn resolve(&self, chain: &dyn Chain) -> Result<Network> {
        self.resolve_at(chain, unix_now())
    }

    /// [`Network::resolve`] at the Unix time `now`.
    pub fn resolve_at(&self, chain: &dyn Chain, now: u64) -> Result<Network> {
        if self.branch_id.is_some() {
            return Ok(self.clone());
        }
        let (height, time) = chain.tip_time()?;
        let age = now.saturating_sub(time);
        if age > MAX_TIP_AGE {
            return Err(Error::NodeNotSynced(format!(
                "the best block of the node on {} is at height {height}, {age} s old (more than \
                 {MAX_TIP_AGE} s): wait until the node has synced",
                self.label
            )));
        }
        let id = chain.next_branch_id()?;
        let branch = known_branch(id).ok_or_else(|| {
            Error::UnknownBranch(format!(
                "the node's next block on {} is under branch {id:#010x}, which this rail does not \
                 know: it signs version 5 transactions under NU5 to NU8 only (is the node synced?)",
                self.label
            ))
        })?;
        Ok(self.at_branch(branch))
    }

    /// The longest time between now and a request's `expires_at`, in seconds.
    pub fn request_window_seconds(&self) -> u64 {
        u64::from(self.request_window) * u64::from(self.block_seconds)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::MemoryChain;
    use zcash_protocol::consensus::{
        BlockHeight, BranchId, NetworkUpgrade, POST_BLOSSOM_POW_TARGET_SPACING,
        POST_NU7_POW_TARGET_SPACING, Parameters, TEST_NETWORK,
    };

    #[test]
    fn lookup_by_id_and_alias() {
        assert_eq!(by_id("regtest").unwrap().id, REGTEST.id);
        assert_eq!(by_id(REGTEST.id).unwrap().alias, "regtest");
        assert_eq!(by_id("testnet").unwrap().id, TESTNET.id);
        assert_eq!(
            by_id("bip122:05a60a92d99d85997cce3b87616c089f")
                .unwrap()
                .alias,
            "testnet"
        );
        assert!(by_id("zcash:mainnet").is_none());
    }

    #[test]
    fn known_branches_are_those_of_zcash_protocol() {
        let theirs = [
            (BranchId::Nu5, "NU5"),
            (BranchId::Nu6, "NU6"),
            (BranchId::Nu6_1, "NU6.1"),
            (BranchId::Nu6_2, "NU6.2"),
            (BranchId::Nu6_3, "NU6.3"),
            (BranchId::Nu7, "NU7"),
            (BranchId::Nu8, "NU8"),
        ];
        assert_eq!(KNOWN_BRANCHES.len(), theirs.len());
        for (b, name) in theirs {
            let ours = known_branch(u32::from(b)).expect("known");
            assert_eq!(ours.name, name);
            let spacing = if matches!(b, BranchId::Nu7 | BranchId::Nu8) {
                POST_NU7_POW_TARGET_SPACING
            } else {
                POST_BLOSSOM_POW_TARGET_SPACING
            };
            assert_eq!(u64::from(ours.block_seconds), spacing.as_secs(), "{name}");
        }
        assert_eq!(u32::from(BranchId::Nu6), NU6_BRANCH_ID);
        assert_eq!(u32::from(BranchId::Nu8), NU8_BRANCH_ID);
        // Canopy and earlier are not served: no version 5 there.
        assert!(known_branch(u32::from(BranchId::Canopy)).is_none());
    }

    #[test]
    fn the_testnet_branch_at_its_activation_heights() {
        let at = |h: u32| {
            u32::from(BranchId::for_height(
                &TEST_NETWORK,
                BlockHeight::from_u32(h),
            ))
        };
        let nu7 = u32::from(TEST_NETWORK.activation_height(NetworkUpgrade::Nu7).unwrap());
        let nu8 = u32::from(TEST_NETWORK.activation_height(NetworkUpgrade::Nu8).unwrap());
        assert_eq!((nu7, nu8), (4_465_026, 4_726_000));
        assert_eq!(known_branch(at(nu7 - 1)).unwrap().block_seconds, 75);
        assert_eq!(known_branch(at(nu7)).unwrap().name, "NU7");
        assert_eq!(known_branch(at(nu8)).unwrap().id, NU8_BRANCH_ID);
    }

    #[test]
    fn testnet_block_counts_follow_from_seconds() {
        let nu8 = known_branch(NU8_BRANCH_ID).unwrap();
        let at = TESTNET.at_branch(nu8);
        // The static entry already holds the counts at 25 s.
        assert_eq!(
            at,
            Network {
                branch_id: Some(NU8_BRANCH_ID),
                ..TESTNET
            }
        );
        assert_eq!(
            (
                at.payment_expiry_delta,
                at.owner_expiry_delta,
                at.lapse_margin,
                at.request_window
            ),
            (60, 120, 6, 144)
        );
        // ZIP 218's default expiry delta after NU7 is 120 blocks: the owner's 50 minutes.
        assert_eq!(
            at.owner_expiry_delta,
            zcash_protocol::consensus::NU7_DEFAULT_TX_EXPIRY_DELTA
        );
        let nu6 = TESTNET.at_branch(known_branch(NU6_BRANCH_ID).unwrap());
        assert_eq!(
            (
                nu6.payment_expiry_delta,
                nu6.owner_expiry_delta,
                nu6.lapse_margin,
                nu6.block_seconds
            ),
            (
                REGTEST.payment_expiry_delta,
                REGTEST.owner_expiry_delta,
                REGTEST.lapse_margin,
                75
            )
        );
        for n in [&REGTEST, &at, &nu6] {
            assert_eq!(n.request_window_seconds(), 3_600);
        }
    }

    #[test]
    fn resolve_reads_the_branch_from_the_node_and_refuses_unknown_ones() {
        let chain = MemoryChain::new(10);
        assert_eq!(TESTNET.branch().unwrap_err().code(), "unknown_branch");
        chain.set_next_branch(NU8_BRANCH_ID);
        let t = TESTNET.resolve(&chain).unwrap();
        assert_eq!(t.branch().unwrap(), NU8_BRANCH_ID);
        assert_eq!(t.payment_expiry_delta, 60);
        chain.set_next_branch(0xe9ff_75a6); // Canopy
        let e = TESTNET.resolve(&chain).unwrap_err();
        assert_eq!(e.code(), "unknown_branch");
        assert!(e.to_string().contains("0xe9ff75a6"), "{e}");
        // Regtest keeps its fixed branch whatever the node says.
        assert_eq!(REGTEST.resolve(&chain).unwrap(), REGTEST);
        assert_eq!(REGTEST.branch().unwrap(), NU6_BRANCH_ID);
    }

    #[test]
    fn resolve_refuses_a_node_whose_tip_is_old() {
        let chain = MemoryChain::new(4_000_000);
        chain.set_next_branch(NU8_BRANCH_ID);
        let now = 1_800_000_000;
        // A tip ten minutes old is accepted; one second more is not, known branch or not.
        chain.set_tip_time(now - MAX_TIP_AGE);
        assert_eq!(
            TESTNET.resolve_at(&chain, now).unwrap().branch().unwrap(),
            NU8_BRANCH_ID
        );
        chain.set_tip_time(now - MAX_TIP_AGE - 1);
        let e = TESTNET.resolve_at(&chain, now).unwrap_err();
        assert_eq!(e.code(), "node_not_synced");
        assert!(e.to_string().contains("height 4000000"), "{e}");
        assert!(e.to_string().contains("601 s old"), "{e}");
        // A syncing node still on NU6 (an old, known branch): refused for its tip, not its branch.
        chain.set_next_branch(NU6_BRANCH_ID);
        chain.set_tip_time(now - 86_400);
        assert_eq!(
            TESTNET.resolve_at(&chain, now).unwrap_err().code(),
            "node_not_synced"
        );
        // A tip time ahead of the clock (miners' clocks drift) is not old.
        chain.set_tip_time(now + 60);
        assert!(TESTNET.resolve_at(&chain, now).is_ok());
        // Regtest's blocks have no real time: never checked.
        chain.set_tip_time(1_296_688_725);
        assert_eq!(REGTEST.resolve_at(&chain, now).unwrap(), REGTEST);
    }
}
