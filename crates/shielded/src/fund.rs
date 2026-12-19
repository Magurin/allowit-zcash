//! Funding a Custody Z wallet on Regtest from a plain transparent key: the two steps of spike
//! S2.
//!
//! The faucet's coins are coinbase outputs, and a wallet's first note should come from one plain
//! coin. Step 1: the rail pays `amount` plus the funding fee from the source key to a fresh
//! transparent key made in memory, and the block is mined. Step 2: a version 5 transaction built
//! through the PCZT roles spends exactly that coin into one Orchard note of `amount` at the
//! wallet's address (1 transparent input, 2 Orchard actions: 15,000 zatoshi at a marginal fee
//! of 5,000).

use allowit_zcash::{
    Error, Result,
    address::TAddress,
    chain::{Chain, TxStatus, mature},
    keys::KeyPair,
    network::Network,
    owner,
};
use serde::{Deserialize, Serialize};

use crate::{
    build::{self, Keys, TransparentCoin},
    other,
    profile::{decode_orchard_ua, network_type},
};

/// The two transactions of a funding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Funding {
    /// Step 1: the source key pays the fresh transparent key. Mined when this returns.
    pub coin_txid: String,
    /// Step 2: the coin shielded to the wallet. Sent, not yet mined, when this returns.
    pub txid: String,
    /// The value of the wallet's new note.
    pub amount: u64,
    /// The fee of step 2.
    pub fee: u64,
}

fn secret_key(key: &KeyPair) -> Result<secp256k1::SecretKey> {
    let bytes: [u8; 32] = hex::decode(key.secret_hex())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| Error::InvalidKey("secret key encoding".into()))?;
    secp256k1::SecretKey::from_secret_bytes(bytes).map_err(|e| Error::InvalidKey(e.to_string()))
}

/// Funds the wallet at the Orchard-only unified address `to` with one note of `amount` zatoshi
/// from the transparent key `from` (the local faucet or the owner's treasury).
///
/// Regtest only: it mines the block of step 1 itself with the node's `generate`. The caller
/// mines step 2.
pub fn fund_from_p2pkh(
    chain: &dyn Chain,
    net: &Network,
    from: &KeyPair,
    keys: &Keys,
    to: &str,
    amount: u64,
) -> Result<Funding> {
    network_type(net)?;
    let address = decode_orchard_ua(net, to)?;
    let params = build::regtest();
    let funder = KeyPair::generate();
    let funder_address = TAddress::P2pkh(funder.public().hash160()).encode(net);
    let key = secret_key(&funder)?;

    let tip = chain.tip_height()?;
    let probe = TransparentCoin {
        txid: [0; 32],
        index: 0,
        value: amount.max(1) + 1_000_000,
        key,
    };
    let fee = build::funding_fee(&params, tip + 1, &probe, address).map_err(other)?;

    let from_address = TAddress::P2pkh(from.public().hash160()).encode(net);
    let utxos = mature(chain.utxos(&from_address)?, tip);
    let pre = owner::pay_from_p2pkh(net, from, &utxos, &funder_address, amount + fee, tip)?;
    let coin_txid = chain.send_raw(&pre.tx.to_hex())?;
    let mut mined = false;
    for _ in 0..30 {
        match chain.tx_status(&coin_txid)? {
            TxStatus::Mined { .. } => {
                mined = true;
                break;
            }
            TxStatus::Mempool => {
                chain.generate(1)?;
            }
            TxStatus::NotFound => {
                return Err(Error::Rpc(format!("the node does not know {coin_txid}")));
            }
        }
    }
    if !mined {
        return Err(Error::Rpc(format!("{coin_txid} was not mined")));
    }

    let coin = TransparentCoin {
        txid: pre.tx.txid(),
        index: 0,
        value: amount + fee,
        key,
    };
    let tip = chain.tip_height()?;
    let (tx, paid) = build::fund(&params, keys, tip + 1, &coin, address).map_err(other)?;
    if paid != fee {
        return Err(Error::Other(format!(
            "the funding fee {paid} differs from the planned {fee}"
        )));
    }
    let bytes = build::tx_bytes(&tx).map_err(other)?;
    let txid = chain.send_raw(&hex::encode(bytes))?;
    Ok(Funding {
        coin_txid,
        txid,
        amount,
        fee,
    })
}
