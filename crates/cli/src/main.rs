use allowit_zcash::{
    chain::{Chain, ZebraRpc},
    keys::KeyPair,
    owner::Take,
    payment::{self, PaymentIntent},
    script::{multisig_script_sig, owner_script_sig},
    units,
    wallet::WalletProfile,
};
use allowit_zcash_cli::{
    AgentRequest, AgentShareTo, HostClient, Keystore, PayOutcome, PayTo, SwapRequest, answer,
    call_with, change_config, create_wallet, create_z_wallet, fund, fund_shielded, import_share,
    is_shielded_address, new_request_id, owner_session, p2pkh, pay, swap, sweep, wait_final,
    withdraw,
};
use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use serde_json::{Map, Value, json};

/// azc: the owner's and the agent's tool for the Allowit Zcash model.
#[derive(Parser)]
struct Cli {
    #[arg(
        long,
        env = "AZC_HOST",
        default_value = "http://127.0.0.1:8401",
        global = true
    )]
    host: String,
    #[arg(
        long,
        env = "AZC_RPC",
        default_value = "http://127.0.0.1:18232",
        global = true
    )]
    rpc: String,
    /// The key store. Default: `localnet/data/keys` on Regtest, `localnet/data/testnet/keys` on
    /// the testnet.
    #[arg(long, env = "AZC_KEYS", global = true)]
    keys: Option<String>,
    /// The network of the key commands and the faucet: `regtest`, or `testnet` (no mining: a
    /// funding is sent and confirms in the network's next blocks). The other commands take the
    /// network from the host and the wallet's profile.
    #[arg(long, env = "AZC_NETWORK", default_value = "regtest", global = true)]
    network: String,
    /// Print JSON only.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Local keys (test keys only).
    Keys {
        #[command(subcommand)]
        cmd: KeysCmd,
    },
    /// Mines blocks on Regtest to the faucet.
    Mine { blocks: u32 },
    /// Shows the host, its policies and the node tip.
    Info,
    /// The owner's commands.
    Wallet {
        #[command(subcommand)]
        cmd: WalletCmd,
    },
    /// Lists the held questions of the owner's wallets (signs the owner in).
    Held {
        #[arg(long)]
        owner: String,
        #[arg(long)]
        wallet: Option<String>,
    },
    /// The owner answers a held question.
    Answer {
        request_id: String,
        #[arg(long)]
        owner: String,
        #[arg(long, conflicts_with = "deny")]
        allow: bool,
        #[arg(long)]
        deny: bool,
    },
    /// The agent pays an address through the wallet.
    Pay {
        #[arg(long)]
        agent: String,
        #[arg(long)]
        wallet: String,
        #[arg(long)]
        to: String,
        /// Amount in ZEC.
        #[arg(long)]
        amount: String,
        #[arg(long)]
        request_id: Option<String>,
        /// Extra arguments, key=value.
        #[arg(long = "arg")]
        args: Vec<String>,
        /// Regtest: mine until the payment is final.
        #[arg(long)]
        mine: bool,
    },
    /// The agent buys a 402 resource.
    Call {
        url: String,
        #[arg(long)]
        agent: String,
        #[arg(long)]
        wallet: String,
        /// Highest price the agent accepts, in ZEC.
        #[arg(long)]
        max_price: String,
        #[arg(long)]
        mine: bool,
        /// Pay the seller's shielded address (Custody Z): refused when the seller offers none.
        /// Without a flag, a Custody Z wallet pays it whenever the seller offers one.
        #[arg(long, conflicts_with = "transparent_recipient")]
        shielded_recipient: bool,
        /// Pay the seller's transparent address, with the `OP_RETURN` binding.
        #[arg(long)]
        transparent_recipient: bool,
    },
    /// The agent swaps ZEC through the wallet. The host fetches the quote from its venue; the agent
    /// checks it and the deposit before it signs.
    Swap {
        #[arg(long)]
        agent: String,
        #[arg(long)]
        wallet: String,
        /// ZEC in.
        #[arg(long)]
        amount: String,
        /// The output asset's 1Click id, such as nep141:usdc-sol.
        #[arg(long)]
        asset_out: String,
        /// The least output accepted, in base units of the output asset.
        #[arg(long)]
        min_out: u128,
        /// The recipient on the output chain.
        #[arg(long)]
        recipient: String,
        #[arg(long)]
        request_id: Option<String>,
        /// Regtest: mine until the swap is final.
        #[arg(long)]
        mine: bool,
    },
    /// Shows one request: the whole operation for its agent (`--agent`) or its wallet's owner
    /// (`--owner`, signs in); without either, the host shows the status and the txid only.
    Status {
        request_id: String,
        /// The agent's key name: proves the agent's key to the host.
        #[arg(long, conflicts_with = "owner")]
        agent: Option<String>,
        /// The owner's key name: reads with the owner's session.
        #[arg(long)]
        owner: Option<String>,
    },
    /// Tries to move a wallet's funds with one key alone; the node must refuse both attempts.
    Forge {
        /// A key name or key file (the agent's key, or the host's server key).
        #[arg(long)]
        key: String,
        #[arg(long)]
        wallet: String,
    },
    /// The agent's side of the setup: make its key, read its wallet.
    // `agent help <wallet>` is a command of its own: clap's `help` subcommand is off here
    // (`azc agent --help` still prints the help).
    #[command(disable_help_subcommand = true)]
    Agent {
        #[command(subcommand)]
        cmd: AgentCmd,
    },
    /// Signs a message as `zcash-cli signmessage` does, with a key of the store: prints the
    /// base64 signature and the key's transparent address. Signs the console's sign-in message.
    SignMessage {
        #[arg(long)]
        key: String,
        message: String,
    },
    /// Serves the owner console on this machine; it signs with the owner's local key.
    Console {
        #[arg(long)]
        owner: String,
        #[arg(long, default_value = "127.0.0.1:8403")]
        listen: String,
    },
}

#[derive(Subcommand)]
enum KeysCmd {
    New {
        name: String,
    },
    Show {
        name: String,
    },
    /// Pays ZEC from the faucet key to an address and mines one block. To a Custody Z wallet
    /// (a unified address) it runs the shielding step: the faucet pays a fresh transparent key
    /// (mined), and that coin is shielded into one note of the wallet. On the testnet it pays
    /// from the key the owner funded (`keys new faucet --network testnet`) and mines nothing.
    Fund {
        to: String,
        amount: String,
        /// Default: `localnet/data/faucet.key` on Regtest, the key store's `faucet` key on the
        /// testnet.
        #[arg(long)]
        faucet: Option<String>,
    },
    /// The agent takes its share of a Custody Z wallet into this key store, with the wallet's
    /// profile (the owner's `wallets/<address>.json`).
    ImportShare {
        /// The share file the owner wrote with `wallet create --agent-share-out`.
        share: String,
        /// The wallet's profile.
        #[arg(long)]
        profile: String,
    },
}

#[derive(Subcommand)]
enum AgentCmd {
    /// Makes the agent's key when the key store has none of that name, and prints its public
    /// key for the owner.
    Setup {
        #[arg(long, default_value = "agent")]
        name: String,
        /// The owner's pairing link (`http://127.0.0.1:8403/pair/<code>`): sends the agent's
        /// public key to the owner's policy draft, so the owner types no key.
        #[arg(long)]
        pair: Option<String>,
    },
    /// Reads the wallet's public view: the server key the host reports, the policy, the state
    /// and the commands to pay with; for Custody Z, the share import while the share is missing.
    Help {
        wallet: String,
        /// The agent's key name. Default: the key of the store that is the wallet's agent.
        #[arg(long)]
        agent: Option<String>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum CustodyArg {
    /// A transparent P2SH wallet: agent and server 2-of-2, or the owner alone.
    T,
    /// A shielded Orchard wallet whose spend key is split 2-of-2 with FROST.
    Z,
}

#[derive(Subcommand)]
enum WalletCmd {
    /// Creates a wallet for an agent and activates it with the owner's approval.
    Create {
        #[arg(long)]
        owner: String,
        /// The agent's key name (its public key is used), or a public key in hex.
        #[arg(long)]
        agent: String,
        #[arg(long, default_value = "reports")]
        policy: String,
        #[arg(long = "set")]
        sets: Vec<String>,
        #[arg(long, default_value_t = 0)]
        index: u32,
        #[arg(long, value_enum, default_value = "t")]
        custody: CustodyArg,
        /// Custody Z: write the agent's share to this new file (for an agent whose key is not
        /// in this key store) instead of `<keys>/shares/<address>.share`.
        #[arg(long)]
        agent_share_out: Option<String>,
    },
    Show {
        wallet: String,
        /// The owner's key: signs in for the owner's whole view (parameters, usage, operations,
        /// questions, credits). Without it, the public view.
        #[arg(long)]
        owner: Option<String>,
        /// The agent's key: the public view with a Custody Z wallet's balance, which the host
        /// shows only to the wallet's agent or owner.
        #[arg(long, conflicts_with = "owner")]
        agent: Option<String>,
    },
    /// Lists the owner's wallets (signs the owner in).
    List {
        #[arg(long)]
        owner: String,
    },
    /// Changes parameters (the next version).
    Update {
        wallet: String,
        #[arg(long)]
        owner: String,
        #[arg(long = "set")]
        sets: Vec<String>,
    },
    Pause {
        wallet: String,
        #[arg(long)]
        owner: String,
    },
    Resume {
        wallet: String,
        #[arg(long)]
        owner: String,
    },
    /// Withdraws through the owner branch. Works without the host's consent.
    Withdraw {
        wallet: String,
        #[arg(long)]
        owner: String,
        #[arg(long)]
        to: Option<String>,
        /// Amount in ZEC; omit for everything.
        #[arg(long)]
        amount: Option<String>,
        #[arg(long)]
        mine: bool,
    },
    /// Pauses, sweeps everything to the owner and closes the wallet.
    Close {
        wallet: String,
        #[arg(long)]
        owner: String,
        #[arg(long)]
        to: Option<String>,
        #[arg(long)]
        mine: bool,
    },
}

fn print(json_only: bool, v: &Value, text: impl FnOnce() -> String) {
    if json_only {
        println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
    } else {
        println!("{}", text());
    }
}

fn zec(s: &str) -> Result<u64> {
    Ok(units::parse_zec(s)?)
}

fn agent_pub(keys: &Keystore, s: &str) -> Result<allowit_zcash::keys::PubKey> {
    if s.len() == 66 && s.chars().all(|c| c.is_ascii_hexdigit()) {
        Ok(allowit_zcash::keys::PubKey::from_hex(s)?)
    } else {
        Ok(keys.load(s)?.public())
    }
}

fn outcome_json(o: &PayOutcome) -> Value {
    match o {
        PayOutcome::Sent { txid, op } => {
            json!({ "status": "sent", "txid": txid, "operation": op["summary"] })
        }
        PayOutcome::Held {
            question,
            subject,
            score,
        } => json!({ "status": "held", "question": question, "subject": subject, "score": score }),
        PayOutcome::Denied { code, message } => {
            json!({ "status": "denied", "code": code, "message": message })
        }
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let net = allowit_zcash::network::by_id(&cli.network)
        .with_context(|| format!("unknown network {} (regtest or testnet)", cli.network))?;
    let keys = Keystore::new(cli.keys.clone().unwrap_or_else(|| {
        if net.mines {
            "localnet/data/keys".into()
        } else {
            format!("localnet/data/{}/keys", net.alias)
        }
    }));
    let host = HostClient::new(&cli.host);
    let chain = ZebraRpc::new(cli.rpc.clone());
    let j = cli.json;
    match cli.cmd {
        Cmd::Keys { cmd } => {
            match cmd {
                KeysCmd::New { name } => {
                    let k = keys.create(&name)?;
                    let v = json!({ "name": name, "public_key": k.public().to_hex(), "address": p2pkh(net, &k.public()) });
                    print(j, &v, || {
                        format!("{name}: {} {}", v["public_key"], v["address"])
                    });
                }
                KeysCmd::Show { name } => {
                    let k = keys.load(&name)?;
                    let v = json!({ "name": name, "public_key": k.public().to_hex(), "address": p2pkh(net, &k.public()) });
                    print(j, &v, || {
                        format!("{name}: {} {}", v["public_key"], v["address"])
                    });
                }
                KeysCmd::Fund { to, amount, faucet } if !net.mines => {
                    // A public network: the node must serve it; nothing is mined.
                    chain.check_network(net)?;
                    let f = keys.load(faucet.as_deref().unwrap_or("faucet"))?;
                    let from = p2pkh(net, &f.public());
                    let txid = fund(&chain, net, &f, &to, zec(&amount)?)?;
                    let tip = chain.tip_height()?;
                    let v = json!({ "txid": txid, "from": from, "to": to, "amount": amount, "tip": tip, "mined": false });
                    print(j, &v, || {
                        format!(
                            "sent {amount} ZEC from {from} to {to} in {txid} (tip {tip}); it confirms in the next blocks of {}",
                            net.label
                        )
                    });
                }
                KeysCmd::Fund { to, amount, faucet } => {
                    let f = keys.load(faucet.as_deref().unwrap_or("localnet/data/faucet.key"))?;
                    if is_shielded_address(net, &to) {
                        let funding = fund_shielded(&chain, net, &f, &to, zec(&amount)?)?;
                        let tip = chain.generate(1)?;
                        let v = json!({ "txid": funding.txid, "coin_txid": funding.coin_txid,
                            "to": to, "amount": amount, "fee_zat": funding.fee, "tip": tip });
                        print(j, &v, || {
                            format!(
                                "funded {to} with {amount} ZEC: coin {} shielded in {} (fee {} zat, tip {tip})",
                                funding.coin_txid, funding.txid, funding.fee
                            )
                        });
                    } else {
                        let txid = fund(&chain, net, &f, &to, zec(&amount)?)?;
                        let tip = chain.generate(1)?;
                        let v = json!({ "txid": txid, "to": to, "amount": amount, "tip": tip });
                        print(j, &v, || {
                            format!("funded {to} with {amount} ZEC in {txid} (tip {tip})")
                        });
                    }
                }
                KeysCmd::ImportShare { share, profile } => {
                    let p = import_share(
                        &keys,
                        std::path::Path::new(&share),
                        std::path::Path::new(&profile),
                    )?;
                    let v = json!({ "wallet": p.address, "agent": p.agent.to_hex() });
                    print(j, &v, || {
                        format!("imported the agent's share of {}", p.address)
                    });
                }
            }
        }
        Cmd::Mine { blocks } => {
            if !net.mines {
                bail!(
                    "{} is not mined here: its blocks come every {} s",
                    net.label,
                    net.block_seconds
                );
            }
            let tip = chain.generate(blocks)?;
            print(j, &json!({ "tip": tip }), || format!("tip {tip}"));
        }
        Cmd::Info => {
            let info = host.info()?;
            let tip = chain.tip_height().ok();
            let v = json!({ "host": info, "tip": tip });
            print(j, &v, || {
                let mut s = format!(
                    "server key {}\nnetwork {}\nnode tip {tip:?}\npolicies:",
                    info["server_key"], info["network"]["id"]
                );
                for p in info["policies"].as_array().into_iter().flatten() {
                    s += &format!("\n  {} {} — {}", p["id"], p["hash"], p["title"]);
                }
                s
            });
        }
        Cmd::Wallet { cmd } => wallet_cmd(j, &host, &keys, &chain, cmd)?,
        Cmd::Held { owner, wallet } => {
            let path = match &wallet {
                Some(w) => format!("/held?wallet={w}"),
                None => "/held".into(),
            };
            let v =
                owner_session(&host, &keys, &keys.load(&owner)?, wallet.as_deref())?.get(&path)?;
            print(j, &v, || {
                serde_json::to_string_pretty(&v).unwrap_or_default()
            });
        }
        Cmd::Answer {
            request_id,
            owner,
            allow,
            deny,
        } => {
            if allow == deny {
                bail!("pass --allow or --deny");
            }
            let o = keys.load(&owner)?;
            let v = answer(&host, &keys, &o, &request_id, allow)?;
            print(j, &v, || {
                format!(
                    "answered {request_id}: {}",
                    if allow { "allow" } else { "deny" }
                )
            });
        }
        Cmd::Pay {
            agent,
            wallet,
            to,
            amount,
            request_id,
            args,
            mine,
        } => {
            let a = keys.load(&agent)?;
            let mut map = Map::new();
            allowit_zcash_cli::apply_sets(&mut map, &args)?;
            let id = request_id.unwrap_or_else(new_request_id);
            let o = pay(
                &host,
                &keys,
                &chain,
                &a,
                &AgentRequest {
                    request_id: id.clone(),
                    wallet,
                    to,
                    amount: zec(&amount)?,
                    args: map,
                    ttl_seconds: 600,
                },
            )?;
            let mut v = outcome_json(&o);
            v["request_id"] = json!(id);
            if mine && matches!(o, PayOutcome::Sent { .. }) {
                v["final"] =
                    wait_final(&host.as_agent(&a), &id, Some(&chain), 10)?["summary"].clone();
            }
            print(j, &v, || {
                serde_json::to_string_pretty(&v).unwrap_or_default()
            });
        }
        Cmd::Call {
            url,
            agent,
            wallet,
            max_price,
            mine,
            shielded_recipient,
            transparent_recipient,
        } => {
            let a = keys.load(&agent)?;
            let pay_to = if shielded_recipient {
                PayTo::Shielded
            } else if transparent_recipient {
                PayTo::Transparent
            } else {
                PayTo::Auto
            };
            let r = call_with(
                &host,
                &keys,
                &chain,
                &a,
                &wallet,
                &url,
                zec(&max_price)?,
                mine,
                pay_to,
            )?;
            let mut v = json!({
                "challenge": r.challenge,
                "paid_to": r.pay_to,
                "shielded": r.shielded,
                "payment": outcome_json(&r.outcome),
                "delivery": r.delivery,
                "seller_signature_ok": r.signature_ok,
            });
            // The seller may deliver before the payment is mined; on Regtest, mine until the
            // host settles it, so the wallet is free for the next payment.
            if mine && matches!(r.outcome, PayOutcome::Sent { .. }) {
                v["final"] = wait_final(
                    &host.as_agent(&a),
                    &r.challenge.request_id,
                    Some(&chain),
                    10,
                )?["summary"]
                    .clone();
            }
            print(j, &v, || {
                serde_json::to_string_pretty(&v).unwrap_or_default()
            });
        }
        Cmd::Swap {
            agent,
            wallet,
            amount,
            asset_out,
            min_out,
            recipient,
            request_id,
            mine,
        } => {
            let a = keys.load(&agent)?;
            let id = request_id.unwrap_or_else(new_request_id);
            let o = swap(
                &host,
                &keys,
                &chain,
                &a,
                &SwapRequest {
                    request_id: id.clone(),
                    wallet,
                    amount: zec(&amount)?,
                    asset_out,
                    min_out,
                    recipient,
                    ttl_seconds: 600,
                },
            )?;
            let mut v = outcome_json(&o);
            v["request_id"] = json!(id);
            if mine && matches!(o, PayOutcome::Sent { .. }) {
                v["final"] =
                    wait_final(&host.as_agent(&a), &id, Some(&chain), 15)?["summary"].clone();
            }
            print(j, &v, || {
                serde_json::to_string_pretty(&v).unwrap_or_default()
            });
        }
        Cmd::Status {
            request_id,
            agent,
            owner,
        } => {
            let reader = match (agent, owner) {
                (Some(a), _) => host.as_agent(&keys.load(&a)?),
                (None, Some(o)) => owner_session(&host, &keys, &keys.load(&o)?, None)?,
                (None, None) => host.clone(),
            };
            let v = reader.operation(&request_id)?;
            print(j, &v, || {
                serde_json::to_string_pretty(v.get("summary").unwrap_or(&v)).unwrap_or_default()
            });
        }
        Cmd::Forge { key, wallet } => forge(j, &host, &keys, &chain, &key, &wallet)?,
        Cmd::Agent { cmd } => {
            // The flags an agent's later commands need besides the defaults.
            let mut flags = format!(" --host {}", host.base);
            if let Some(k) = &cli.keys {
                flags += &format!(" --keys {k}");
            }
            if !net.mines {
                flags += &format!(" --network {}", net.alias);
            }
            agent_cmd(j, &host, &keys, &flags, cmd)?
        }
        Cmd::SignMessage { key, message } => {
            let k = keys.load(&key)?;
            // A message pasted from a terminal may carry Windows line ends; the console's
            // message has bare `\n`.
            let message = message.replace("\r\n", "\n");
            let signature = allowit_zcash_cli::signin::sign_message(&k, &message)?;
            let v = json!({ "address": p2pkh(net, &k.public()), "signature": signature });
            print(j, &v, || {
                format!(
                    "{}\n{}",
                    v["signature"].as_str().unwrap_or_default(),
                    v["address"].as_str().unwrap_or_default()
                )
            });
        }
        Cmd::Console { owner, listen } => {
            let o = keys.load(&owner)?;
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(allowit_zcash_cli::console::serve(
                listen,
                host.clone(),
                keys.clone(),
                cli.rpc.clone(),
                o,
            ))?;
        }
    }
    Ok(())
}

fn wallet_cmd(
    j: bool,
    host: &HostClient,
    keys: &Keystore,
    chain: &ZebraRpc,
    cmd: WalletCmd,
) -> Result<()> {
    match cmd {
        WalletCmd::Create {
            owner,
            agent,
            policy,
            sets,
            index,
            custody,
            agent_share_out,
        } => {
            let o = keys.load(&owner)?;
            let a = agent_pub(keys, &agent)?;
            if custody == CustodyArg::T {
                if agent_share_out.is_some() {
                    bail!("--agent-share-out is for Custody Z wallets");
                }
                let (profile, v) = create_wallet(host, keys, &o, a, &policy, &sets, index)?;
                print(j, &v, || {
                    format!(
                        "wallet {} (policy {policy}, version {})",
                        profile.address, v["config"]["version"]
                    )
                });
                return Ok(());
            }
            // The agent's share goes to this key store when the agent's key is here too, else
            // to a file the owner hands over.
            let share_to = match agent_share_out {
                Some(path) => AgentShareTo::File(path.into()),
                None if keys.load(&agent).is_ok() => AgentShareTo::Keystore,
                None => bail!(
                    "the agent's key is not in this key store: pass --agent-share-out <file> for the agent's share"
                ),
            };
            let (profile, v, share) =
                create_z_wallet(host, keys, chain, &o, a, &policy, &sets, index, &share_to)?;
            let mut out = v.clone();
            out["agent_share"] = json!(share.display().to_string());
            print(j, &out, || {
                format!(
                    "Custody Z wallet {} (policy {policy}, version {}, birthday {}); the agent's share is in {}",
                    profile.address,
                    v["config"]["version"],
                    profile.birthday,
                    share.display()
                )
            });
        }
        WalletCmd::Show {
            wallet,
            owner,
            agent,
        } => {
            let v = match (owner, agent) {
                (Some(o), _) => {
                    owner_session(host, keys, &keys.load(&o)?, Some(&wallet))?.wallet(&wallet)?
                }
                (None, Some(a)) => host.as_agent(&keys.load(&a)?).wallet(&wallet)?,
                (None, None) => host.wallet(&wallet)?,
            };
            print(j, &v, || {
                serde_json::to_string_pretty(&v).unwrap_or_default()
            });
        }
        WalletCmd::List { owner } => {
            let v = owner_session(host, keys, &keys.load(&owner)?, None)?.get("/wallets")?;
            print(j, &v, || {
                serde_json::to_string_pretty(&v).unwrap_or_default()
            });
        }
        WalletCmd::Update {
            wallet,
            owner,
            sets,
        } => {
            let o = keys.load(&owner)?;
            let v = change_config(host, keys, &o, &wallet, |a| {
                allowit_zcash_cli::apply_sets(&mut a.params, &sets)
            })?;
            print(j, &v, || {
                format!("{wallet}: version {}", v["config"]["version"])
            });
        }
        WalletCmd::Pause { wallet, owner } => {
            let o = keys.load(&owner)?;
            let v = change_config(host, keys, &o, &wallet, |a| {
                a.paused = true;
                Ok(())
            })?;
            print(j, &v, || {
                format!("{wallet}: paused at version {}", v["config"]["version"])
            });
        }
        WalletCmd::Resume { wallet, owner } => {
            let o = keys.load(&owner)?;
            let v = change_config(host, keys, &o, &wallet, |a| {
                a.paused = false;
                Ok(())
            })?;
            print(j, &v, || {
                format!("{wallet}: resumed at version {}", v["config"]["version"])
            });
        }
        WalletCmd::Withdraw {
            wallet,
            owner,
            to,
            amount,
            mine,
        } => {
            let o = keys.load(&owner)?;
            let net = host.network()?;
            let to = to.unwrap_or_else(|| p2pkh(net, &o.public()));
            let take = match amount {
                Some(a) => Take::Amount(zec(&a)?),
                None => Take::All,
            };
            let tx = withdraw(host, keys, chain, &o, &wallet, &to, take)?;
            if mine {
                chain.generate(1)?;
            }
            let v = json!({ "txid": tx.txid, "to": to, "amount_zat": tx.amount, "fee_zat": tx.fee, "change_zat": tx.change });
            print(j, &v, || {
                format!(
                    "withdrew {} ZEC to {to} in {} (fee {})",
                    units::format_zec(tx.amount),
                    tx.txid,
                    tx.fee
                )
            });
        }
        WalletCmd::Close {
            wallet,
            owner,
            to,
            mine,
        } => {
            let o = keys.load(&owner)?;
            let net = host.network()?;
            let w = host.wallet(&wallet)?;
            if w["config"]["paused"] != json!(true) {
                change_config(host, keys, &o, &wallet, |a| {
                    a.paused = true;
                    Ok(())
                })?;
            }
            let to = to.unwrap_or_else(|| p2pkh(net, &o.public()));
            let mut swept = Value::Null;
            if let Some(tx) = sweep(host, keys, chain, &o, &wallet, &to)? {
                if mine {
                    chain.generate(1)?;
                }
                swept = json!({ "txid": tx.txid, "amount_zat": tx.amount, "fee_zat": tx.fee });
            }
            let v = change_config(host, keys, &o, &wallet, |a| {
                a.paused = true;
                a.closed = true;
                Ok(())
            })?;
            let out = json!({ "sweep": swept, "version": v["config"]["version"], "closed": v["config"]["closed"] });
            print(j, &out, || {
                serde_json::to_string_pretty(&out).unwrap_or_default()
            });
        }
    }
    Ok(())
}

/// A key name of the store: letters, digits, '-' and '_' (never a path).
fn store_key_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        bail!("a key name uses letters, digits, '-' and '_'");
    }
    Ok(())
}

/// The name of the store's key whose public key is `pk`, if any.
fn local_key_named(keys: &Keystore, pk: &allowit_zcash::keys::PubKey) -> Option<String> {
    let mut names: Vec<String> = std::fs::read_dir(&keys.dir)
        .ok()?
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_str()?.strip_suffix(".key")?.to_string();
            store_key_name(&name).ok()?;
            let hex = std::fs::read_to_string(e.path()).ok()?;
            (KeyPair::from_secret_hex(hex.trim()).ok()?.public() == *pk).then_some(name)
        })
        .collect();
    names.sort();
    names.into_iter().next()
}

/// The commands an agent pays with under `policy_id`; `<…>` marks what the agent fills in.
fn pay_commands(policy_id: &str, agent: &str, wallet: &str, flags: &str) -> Vec<String> {
    let base = format!("--agent {agent} --wallet {wallet}{flags}");
    match policy_id {
        "reports" => vec![format!(
            "azc call <seller-url>/reports/<topic> {base} --max-price <ZEC>"
        )],
        "swaps" => vec![format!(
            "azc swap {base} --amount <ZEC> --asset-out <asset id, such as nep141:usdc-sol> --min-out <base units> --recipient <address on the output chain>"
        )],
        _ => vec![format!(
            "azc pay {base} --to <an approved address> --amount <ZEC>"
        )],
    }
}

/// Sends the agent's public key to the owner's pairing link; the policy's title on success.
fn pair_with_owner(url: &str, public_key: &str) -> Result<String> {
    let url = url.trim();
    if !(url.starts_with("http://") || url.starts_with("https://")) || !url.contains("/pair/") {
        anyhow::bail!("a pairing link looks like http://127.0.0.1:8403/pair/<code>");
    }
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(10)))
        .http_status_as_error(false)
        .build()
        .into();
    let mut resp = agent
        .post(url)
        .send_json(json!({ "public_key": public_key }))
        .context("the owner's console did not answer")?;
    let status = resp.status().as_u16();
    let v: Value = resp.body_mut().read_json().unwrap_or(Value::Null);
    if !(200..300).contains(&status) {
        let msg = v["message"]
            .as_str()
            .or_else(|| v["error"].as_str())
            .unwrap_or("no reason given");
        anyhow::bail!("the console refused (HTTP {status}): {msg}");
    }
    Ok(v["policy"].as_str().unwrap_or("policy").to_string())
}

fn agent_cmd(
    j: bool,
    host: &HostClient,
    keys: &Keystore,
    flags: &str,
    cmd: AgentCmd,
) -> Result<()> {
    match cmd {
        AgentCmd::Setup { name, pair } => {
            store_key_name(&name)?;
            let path = keys.dir.join(format!("{name}.key"));
            let created = !path.exists();
            let k = if created {
                keys.create(&name)?
            } else {
                keys.load(&path.display().to_string())?
            };
            if let Some(url) = &pair {
                match pair_with_owner(url, &k.public().to_hex()) {
                    Ok(title) => eprintln!("Connected to the owner's policy: {title}"),
                    Err(e) => eprintln!("Pairing failed: {e:#}"),
                }
            }
            // Shown when the host answers; the key is made without it.
            let server_key = host.announced_server().ok();
            let v = json!({
                "name": name,
                "public_key": k.public().to_hex(),
                "created": created,
                "keys": keys.dir.display().to_string(),
                "host": host.base,
                "server_key": server_key,
                "next": format!("azc agent help <wallet>{flags}"),
            });
            print(j, &v, || {
                let mut s = format!(
                    "{} agent key {name} in {}.\nTell the owner this public key: {}\n",
                    if created {
                        "Made the"
                    } else {
                        "The store already has the"
                    },
                    keys.dir.display(),
                    k.public().to_hex()
                );
                match &server_key {
                    Some(sk) => {
                        s += &format!(
                            "The host at {} reports server key {sk}. The owner's console shows the same key under Agent access; if the two differ, stop.\n",
                            host.base
                        )
                    }
                    None => s += &format!("The host at {} did not answer.\n", host.base),
                }
                s + &format!(
                    "When the owner has created the wallet, run: azc agent help <wallet>{flags}"
                )
            });
        }
        AgentCmd::Help { wallet, agent } => {
            let info = host.info()?;
            let server_key = info["server_key"]
                .as_str()
                .context("no server key in /info")?
                .to_string();
            let w = host.wallet(&wallet)?;
            let profile = &w["profile"];
            let agent_pk = allowit_zcash::keys::PubKey::from_hex(
                profile["agent"]
                    .as_str()
                    .context("no agent in the wallet's profile")?,
            )?;
            let wallet_server = profile["server"].as_str().unwrap_or_default().to_string();
            let custody = profile["custody"].as_str().unwrap_or("t").to_string();
            let name = match agent {
                Some(a) => {
                    store_key_name(&a)?;
                    if keys.load(&a)?.public() != agent_pk {
                        bail!("the key {a} is not the agent of {wallet}");
                    }
                    Some(a)
                }
                None => local_key_named(keys, &agent_pk),
            };
            // The agent's own read shows a Custody Z wallet's balance too.
            let view = match &name {
                Some(n) => host
                    .as_agent(&keys.load(n)?)
                    .wallet(&wallet)
                    .unwrap_or(w.clone()),
                None => w.clone(),
            };
            let policy_id = w["config"]["policy_id"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let commands = pay_commands(
                &policy_id,
                name.as_deref().unwrap_or("<your key name>"),
                &wallet,
                flags,
            );
            let share_missing = custody == "z" && keys.share(&wallet).is_err();
            let import = share_missing.then(|| {
                format!(
                    "azc keys import-share <share file from the owner> --profile <{wallet}.json from the owner's Download public profile>{flags}"
                )
            });
            let v = json!({
                "wallet": wallet,
                "host": host.base,
                "network": info["network"],
                "server_key": server_key,
                "wallet_server_key": wallet_server,
                "server_key_matches": wallet_server == server_key,
                "custody": custody,
                "policy_id": policy_id,
                "state": { "paused": w["config"]["paused"], "closed": w["config"]["closed"],
                    "version": w["config"]["version"] },
                "balance": view["balance"],
                "agent_public_key": agent_pk.to_hex(),
                "agent_key": name,
                "share": { "needed": share_missing, "step": import },
                "commands": commands,
            });
            print(j, &v, || {
                let mut s = format!(
                    "Wallet {wallet} (Custody {}) on {}\nThe host at {} reports server key {server_key}.\nThe owner's console shows the same key under Agent access; if the two differ, stop.\n",
                    custody.to_uppercase(),
                    info["network"]["label"].as_str().unwrap_or_default(),
                    host.base
                );
                if wallet_server != server_key {
                    s += &format!(
                        "STOP: the wallet names server key {wallet_server}, not the key this host reports.\n"
                    );
                }
                s += &format!(
                    "Policy {policy_id}, version {}, {}.\n",
                    w["config"]["version"],
                    if w["config"]["closed"] == json!(true) {
                        "closed"
                    } else if w["config"]["paused"] == json!(true) {
                        "paused"
                    } else {
                        "active"
                    }
                );
                if let Some(b) = view["balance"].as_str() {
                    s += &format!("Balance {b} ZEC.\n");
                }
                match &name {
                    Some(n) => s += &format!("Your key {n} is the wallet's agent.\n"),
                    None => {
                        s += &format!(
                            "This key store ({}) holds no key {}: run with the store of `azc agent setup`.\n",
                            keys.dir.display(),
                            agent_pk.to_hex()
                        )
                    }
                }
                if let Some(step) = &import {
                    s += &format!(
                        "First take your share of this Custody Z wallet from the owner (two files), then run:\n  {step}\n"
                    );
                }
                s += "Pay with:";
                for c in &commands {
                    s += &format!("\n  {c}");
                }
                s
            });
        }
    }
    Ok(())
}

/// Builds a payment out of the wallet and signs it with one key only, in both branches. The node
/// runs the script and must refuse both.
fn forge(
    j: bool,
    host: &HostClient,
    keys: &Keystore,
    chain: &ZebraRpc,
    key: &str,
    wallet: &str,
) -> Result<()> {
    let k: KeyPair = keys.load(key)?;
    let w = host.wallet(wallet)?;
    if w["profile"]["custody"] == "z" {
        bail!(
            "forge tries the script branches of a Custody T wallet; for one share of a Custody Z wallet see spike S2 and the host's tests"
        );
    }
    let profile: WalletProfile = serde_json::from_value(w["profile"].clone())?;
    let net = &profile.network()?.resolve(chain)?;
    let thief = p2pkh(net, &KeyPair::generate().public());
    let tip = chain.tip_height()?;
    let utxos = chain.utxos(wallet)?;
    let amount = utxos
        .iter()
        .map(|u| u.coin.value)
        .sum::<u64>()
        .saturating_sub(100_000);
    if amount == 0 {
        bail!("the wallet holds too little to try");
    }
    let intent = PaymentIntent::transfer(format!("forge-{}", new_request_id()), thief, amount);
    let p = payment::prepare(net, &profile, &intent, &utxos, &[], tip)?;
    let sigs = payment::sign(&profile, &p, &k)?;
    let redeem = profile.redeem();
    let mut results = Vec::new();
    for branch in ["agent_server", "owner"] {
        let mut tx = p.tx.clone();
        for (i, input) in tx.inputs.iter_mut().enumerate() {
            let sig = hex::decode(&sigs[i]).context("signature hex")?;
            input.script_sig = if branch == "owner" {
                owner_script_sig(&sig, &redeem)
            } else {
                multisig_script_sig(&sig, &sig, &redeem)
            };
        }
        let r = chain.send_raw(&tx.to_hex());
        results.push(json!({
            "branch": branch,
            "accepted": r.is_ok(),
            "node": match r { Ok(id) => id, Err(e) => e.to_string() },
        }));
    }
    let v = json!({ "key": k.public().to_hex(), "wallet": wallet, "attempts": results });
    print(j, &v, || {
        serde_json::to_string_pretty(&v).unwrap_or_default()
    });
    if results.iter().any(|r| r["accepted"] == json!(true)) {
        bail!("the node accepted a one-key spend");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_commands_name_the_wallet_and_the_policys_command() {
        let flags = " --host http://127.0.0.1:8401";
        let c = pay_commands("reports", "agent", "t2W", flags);
        assert_eq!(
            c,
            vec![
                "azc call <seller-url>/reports/<topic> --agent agent --wallet t2W --host http://127.0.0.1:8401 --max-price <ZEC>"
            ]
        );
        assert!(pay_commands("swaps", "agent", "t2W", flags)[0].starts_with(
            "azc swap --agent agent --wallet t2W --host http://127.0.0.1:8401 --amount <ZEC>"
        ));
        assert!(
            pay_commands("invoices", "a", "w", "")[0]
                .starts_with("azc pay --agent a --wallet w --to ")
        );
    }

    #[test]
    fn agent_key_names_are_never_paths() {
        assert!(store_key_name("agent").is_ok() && store_key_name("agent_2").is_ok());
        for bad in ["", "../agent", "a/b", "a.key", "C:\\keys\\a"] {
            assert!(store_key_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_agent_commands_parse() {
        use clap::Parser;
        let c = Cli::try_parse_from(["azc", "agent", "setup", "--host", "http://h:1"]).unwrap();
        assert!(
            matches!(c.cmd, Cmd::Agent { cmd: AgentCmd::Setup { ref name, pair: None } } if name == "agent")
        );
        let c = Cli::try_parse_from([
            "azc",
            "agent",
            "setup",
            "--pair",
            "http://127.0.0.1:8403/pair/00ff",
        ])
        .unwrap();
        assert!(matches!(
            c.cmd,
            Cmd::Agent { cmd: AgentCmd::Setup { pair: Some(ref u), .. } } if u.ends_with("/pair/00ff")
        ));
        let c = Cli::try_parse_from(["azc", "--json", "agent", "help", "t2W", "--agent", "a2"])
            .unwrap();
        assert!(c.json);
        assert!(matches!(
            c.cmd,
            Cmd::Agent { cmd: AgentCmd::Help { ref wallet, agent: Some(ref a) } } if wallet == "t2W" && a == "a2"
        ));
    }
}
