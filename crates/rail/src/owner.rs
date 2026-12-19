//! The owner's own transactions through the owner branch. They need neither the agent nor the
//! server: the owner signs alone with the wallet key derived from the owner's root key.

use serde::{Deserialize, Serialize};

use crate::{
    Error, Result,
    address::TAddress,
    chain::Utxo,
    fee::{OWNER_SCRIPT_SIG_MAX, P2PKH_SCRIPT_SIG_MAX, zip317_fee},
    keys::{KeyPair, PubKey},
    network::Network,
    script::{owner_script_sig, p2pkh_script_sig},
    tx::{Coin, SEQUENCE_FINAL, Transaction, TxIn, TxOut},
    units::DUST_THRESHOLD,
    wallet::WalletProfile,
};

/// What the owner takes out of the wallet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "amount", rename_all = "snake_case")]
pub enum Take {
    /// Everything: the stop of the wallet on the ledger.
    All,
    /// An exact amount; the rest stays in the wallet.
    Amount(u64),
}

/// A signed owner transaction with its figures.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerTx {
    pub tx: Transaction,
    pub to: String,
    pub amount: u64,
    pub fee: u64,
    pub change: u64,
}

/// Builds and signs a withdrawal or a sweep through the owner branch. Uses every wallet output for
/// a sweep, larger outputs first for a withdrawal.
pub fn withdraw(
    net: &Network,
    profile: &WalletProfile,
    owner_wallet: &KeyPair,
    utxos: &[Utxo],
    to: &str,
    take: Take,
    tip: u32,
) -> Result<OwnerTx> {
    if owner_wallet.public() != profile.owner_wallet_key {
        return Err(Error::InvalidKey(
            "this key is not the owner's key of the wallet".into(),
        ));
    }
    let to_addr = TAddress::decode(to, net)?;
    let to_spk = to_addr.script_pubkey();
    let wallet_spk = profile.script_pubkey();
    let mut coins: Vec<&Utxo> = utxos
        .iter()
        .filter(|u| u.coin.script_pubkey == wallet_spk)
        .collect();
    coins.sort_by(|a, b| {
        b.coin
            .value
            .cmp(&a.coin.value)
            .then(a.outpoint.cmp(&b.outpoint))
    });
    let available: u64 = coins.iter().map(|u| u.coin.value).sum();
    let fee_for = |n: usize, outs: &[&[u8]]| {
        let lens: Vec<u64> = outs.iter().map(|s| s.len() as u64).collect();
        zip317_fee(net.marginal_fee, &vec![OWNER_SCRIPT_SIG_MAX; n], &lens)
    };

    let (chosen, amount, change, fee) = match take {
        Take::All => {
            let fee = fee_for(coins.len(), &[&to_spk]);
            if coins.is_empty() || available < fee + DUST_THRESHOLD {
                return Err(Error::InsufficientFunds {
                    available,
                    needed: fee + DUST_THRESHOLD,
                });
            }
            (coins, available - fee, 0, fee)
        }
        Take::Amount(amount) => {
            if !(DUST_THRESHOLD..=crate::units::MAX_MONEY).contains(&amount) {
                return Err(Error::InvalidAmount(amount.to_string()));
            }
            let mut chosen = Vec::new();
            let mut total = 0;
            for u in coins {
                chosen.push(u);
                total += u.coin.value;
                if total >= amount + fee_for(chosen.len(), &[&to_spk, &wallet_spk]) {
                    break;
                }
            }
            let fee = fee_for(chosen.len(), &[&to_spk, &wallet_spk]);
            if total < amount + fee {
                return Err(Error::InsufficientFunds {
                    available,
                    needed: amount + fee,
                });
            }
            let change = total - amount - fee;
            if change < DUST_THRESHOLD {
                (chosen, amount, 0, fee + change)
            } else {
                (chosen, amount, change, fee)
            }
        }
    };

    let mut outputs = vec![TxOut {
        value: amount,
        script_pubkey: to_spk,
    }];
    if change > 0 {
        outputs.push(TxOut {
            value: change,
            script_pubkey: wallet_spk,
        });
    }
    let mut tx = Transaction {
        branch_id: net.branch()?,
        lock_time: 0,
        expiry_height: tip + net.owner_expiry_delta,
        inputs: chosen
            .iter()
            .map(|u| TxIn {
                prevout: u.outpoint,
                script_sig: Vec::new(),
                sequence: SEQUENCE_FINAL,
            })
            .collect(),
        outputs,
    };
    let coins: Vec<Coin> = chosen.iter().map(|u| u.coin.clone()).collect();
    let redeem = profile.redeem();
    let sigs: Vec<Vec<u8>> = (0..tx.inputs.len())
        .map(|i| {
            Ok(owner_wallet
                .sign(&tx.sighash(&coins, i)?)
                .serialize_der()
                .to_vec())
        })
        .collect::<Result<_>>()?;
    for (inp, sig) in tx.inputs.iter_mut().zip(sigs) {
        inp.script_sig = owner_script_sig(&sig, &redeem);
    }
    Ok(OwnerTx {
        tx,
        to: to.to_string(),
        amount,
        fee,
        change,
    })
}

/// Pays from a plain P2PKH address (the owner's treasury or the local faucet) to `to`. Used to
/// fund a wallet.
pub fn pay_from_p2pkh(
    net: &Network,
    key: &KeyPair,
    utxos: &[Utxo],
    to: &str,
    amount: u64,
    tip: u32,
) -> Result<OwnerTx> {
    if amount > crate::units::MAX_MONEY {
        return Err(Error::InvalidAmount(amount.to_string()));
    }
    let from = TAddress::P2pkh(key.public().hash160());
    let from_spk = from.script_pubkey();
    let to_spk = TAddress::decode(to, net)?.script_pubkey();
    let mut coins: Vec<&Utxo> = utxos
        .iter()
        .filter(|u| u.coin.script_pubkey == from_spk)
        .collect();
    coins.sort_by(|a, b| {
        b.coin
            .value
            .cmp(&a.coin.value)
            .then(a.outpoint.cmp(&b.outpoint))
    });
    let available: u64 = coins.iter().map(|u| u.coin.value).sum();
    let fee_for = |n: usize| {
        zip317_fee(
            net.marginal_fee,
            &vec![P2PKH_SCRIPT_SIG_MAX; n],
            &[to_spk.len() as u64, from_spk.len() as u64],
        )
    };
    let mut chosen = Vec::new();
    let mut total = 0;
    for u in coins {
        chosen.push(u);
        total += u.coin.value;
        if total >= amount + fee_for(chosen.len()) {
            break;
        }
    }
    let fee = fee_for(chosen.len());
    if total < amount + fee || amount < DUST_THRESHOLD {
        return Err(Error::InsufficientFunds {
            available,
            needed: amount + fee,
        });
    }
    let mut change = total - amount - fee;
    let mut fee = fee;
    let mut outputs = vec![TxOut {
        value: amount,
        script_pubkey: to_spk,
    }];
    if change >= DUST_THRESHOLD {
        outputs.push(TxOut {
            value: change,
            script_pubkey: from_spk.clone(),
        });
    } else {
        fee += change;
        change = 0;
    }
    let mut tx = Transaction {
        branch_id: net.branch()?,
        lock_time: 0,
        expiry_height: tip + net.owner_expiry_delta,
        inputs: chosen
            .iter()
            .map(|u| TxIn {
                prevout: u.outpoint,
                script_sig: Vec::new(),
                sequence: SEQUENCE_FINAL,
            })
            .collect(),
        outputs,
    };
    let coins: Vec<Coin> = chosen.iter().map(|u| u.coin.clone()).collect();
    let sigs: Vec<Vec<u8>> = (0..tx.inputs.len())
        .map(|i| Ok(key.sign(&tx.sighash(&coins, i)?).serialize_der().to_vec()))
        .collect::<Result<_>>()?;
    let pk: PubKey = key.public();
    for (inp, sig) in tx.inputs.iter_mut().zip(sigs) {
        inp.script_sig = p2pkh_script_sig(&sig, &pk);
    }
    Ok(OwnerTx {
        tx,
        to: to.to_string(),
        amount,
        fee,
        change,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        chain::{Chain, MemoryChain},
        network::REGTEST,
    };

    #[test]
    fn sweep_and_withdraw() {
        let owner = KeyPair::generate();
        let (profile, ow) = WalletProfile::for_owner(
            &REGTEST,
            &owner,
            KeyPair::generate().public(),
            KeyPair::generate().public(),
            0,
        )
        .unwrap();
        let chain = MemoryChain::new(10);
        chain.credit(&profile.taddress(), 400_000);
        chain.credit(&profile.taddress(), 600_000);
        let to = TAddress::P2pkh(owner.public().hash160()).encode(&REGTEST);
        let utxos = chain.utxos(&profile.address).unwrap();

        let w = withdraw(
            &REGTEST,
            &profile,
            &ow,
            &utxos,
            &to,
            Take::Amount(100_000),
            10,
        )
        .unwrap();
        assert_eq!(w.tx.inputs.len(), 1);
        assert_eq!(w.amount + w.fee + w.change, 600_000);

        let all = withdraw(&REGTEST, &profile, &ow, &utxos, &to, Take::All, 10).unwrap();
        assert_eq!(all.tx.inputs.len(), 2);
        assert_eq!(all.amount + all.fee, 1_000_000);
        chain.send_raw(&all.tx.to_hex()).unwrap();

        // Another key is refused.
        assert!(withdraw(&REGTEST, &profile, &owner, &utxos, &to, Take::All, 10).is_err());
    }
}
