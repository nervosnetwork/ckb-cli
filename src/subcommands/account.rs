use std::fs;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use bitcoin::bip32::DerivationPath;

use ckb_sdk::{Address, AddressPayload, NetworkType};
use ckb_signer::{Key, KeyStore, MasterPrivKey};
use ckb_types::{packed::Script, prelude::*, H160, H256};
use clap::{App, Arg, ArgMatches};
use faster_hex::hex_string;
use pkcs8::der::SecretDocument;
use zeroize::Zeroizing;

use super::{CliSubCommand, Output};
use crate::plugin::{PluginManager, ACCOUNT_SOURCE_FS};
use crate::utils::{
    arg::{account_lock_arg, lock_arg},
    arg_parser::{
        AccountId, ArgParser, ExtendedPrivkeyPathParser, FilePathParser, FixedHashParser,
        FromStrParser, HexParser, PrivkeyPathParser, PrivkeyWrapper,
    },
    other::{address_json, h160_from_slice, read_password},
    quantum::{self, QuantumAccount},
};

pub struct AccountSubCommand<'a> {
    plugin_mgr: &'a mut PluginManager,
    key_store: &'a mut KeyStore,
}

impl<'a> AccountSubCommand<'a> {
    pub fn new(
        plugin_mgr: &'a mut PluginManager,
        key_store: &'a mut KeyStore,
    ) -> AccountSubCommand<'a> {
        AccountSubCommand {
            plugin_mgr,
            key_store,
        }
    }

    pub fn subcommand(name: &'static str) -> App<'static> {
        let arg_privkey_path = Arg::with_name("privkey-path")
            .long("privkey-path")
            .takes_value(true);
        let arg_extended_privkey_path = Arg::with_name("extended-privkey-path")
            .long("extended-privkey-path")
            .takes_value(true)
            .about("Extended private key path (include master private key and chain code)");
        let arg_derive_path = Arg::with_name("path")
            .long("path")
            .takes_value(true)
            .validator(|input| FromStrParser::<DerivationPath>::new().validate(input))
            .about("The derivation key path");
        App::new(name)
            .about("Manage accounts")
            .subcommands(vec![
                App::new("list")
                    .arg(
                        Arg::with_name("only-mainnet-address")
                            .long("only-mainnet-address")
                            .about("Only show CKB mainnet address")
                    )
                    .arg(
                        Arg::with_name("only-testnet-address")
                            .long("only-testnet-address")
                            .about("Only show CKB testnet address")
                    )
                    .about("List all accounts")
                    .long_about("List all accounts. There are two kinds of account item indicated by `source` field:

  When `source` is \"Local File System\" means the account is stored in json keystore file, the output fields are:
    * lock_arg: The 20-byte sighash or 32-byte SLH-DSA account identifier.
    * parameter_set: The FIPS 205 parameter set for SLH-DSA accounts.
    * lock_hash: The lock script hash of secp256k1_blake160_sighash_all lock (See [1]).
    * has_ckb_pubkey_derivation_root_path: The CKB public key derivation root path (m/44'/309'/0') is stored so that password is not required to do public key derivation.
    * address: The Mainnet/Testnet addresses of the account.

  When `source` is \"[plugin]: xxx_keysotre_plugin\" means the account is stored in keystore plugin (Ledger plugin like [2]). If the account metadata is imported by `ckb-cli account import-from-plugin` the output fields are just like \"Local File System\". If the account is not imported, the output fields are:
    * account-id: The account id used to import the account metadata from plugin.

[1]: https://github.com/nervosnetwork/ckb-system-scripts/blob/master/c/secp256k1_blake160_sighash_all.c
[2]: https://github.com/obsidiansystems/ckb-plugin-ledger"),
                App::new("new-quantum")
                    .about("Create a password-protected SLH-DSA account")
                    .arg(Arg::with_name("parameter-set").long("parameter-set").takes_value(true)
                        .default_value("SLH-DSA-SHA2-128s")
                        .validator(quantum::validate_parameter_set)
                        .about("FIPS 205 parameter set, e.g. SLH-DSA-SHAKE-256f")),
                App::new("quantum-address")
                    .about("Show addresses for a stored SLH-DSA account")
                    .arg(lock_arg().required(true)
                        .validator(|input| FixedHashParser::<H256>::default().validate(input))
                        .about("32-byte SLH-DSA lock argument")),
                App::new("import-quantum")
                    .about("Import an SLH-DSA PKCS#8 DER key. The original file remains unencrypted.")
                    .arg(arg_privkey_path.clone().required(true)
                        .validator(|input| FilePathParser::new(true).validate(input))),
                App::new("new").about("Create a new account and print related information."),
                App::new("import")
                    .about("Import an unencrypted private key from <privkey-path> and create a new account.")
                    .arg(
                        arg_privkey_path
                            .clone()
                            .required_unless("extended-privkey-path")
                            .validator(|input| PrivkeyPathParser.validate(input))
                            .about("The privkey is assumed to contain an unencrypted private key in hexadecimal format. (only read first line)")
                    )
                    .arg(arg_extended_privkey_path
                         .clone()
                         .required_unless("privkey-path")
                         .validator(|input| ExtendedPrivkeyPathParser.validate(input))
                    ),
                App::new("import-from-plugin")
                    .about("Import an account from keystore plugin")
                    .arg(
                        Arg::with_name("account-id")
                            .long("account-id")
                            .takes_value(true)
                            .required(true)
                            .validator(|input| {
                                let hex = HexParser.parse(input)?;
                                if hex.is_empty() {
                                    Err("empty account id is not allowed".to_string())
                                } else {
                                    Ok(())
                                }
                            })
                            .about("The account id (hex format, can be found in account list)")
                    ),
                App::new("import-keystore")
                    .about("Import key from encrypted keystore json file and create a new account.")
                    .arg(
                        Arg::with_name("path")
                            .long("path")
                            .takes_value(true)
                            .required(true)
                            .validator(|input| FilePathParser::new(true).validate(input))
                            .about("The keystore file path (json format)")
                    ),
                App::new("update")
                    .about("Update password of an account")
                    .arg(account_lock_arg().required(true)),
                App::new("upgrade")
                    .about("Upgrade an account to latest json format")
                    .arg(lock_arg().required(true)),
                App::new("export")
                    .about("Export master private key and chain code as hex plain text (USE WITH YOUR OWN RISK)")
                    .arg(lock_arg().required(true))
                    .arg(
                        arg_extended_privkey_path
                            .clone()
                            .required(true)
                            .about("Output extended private key path (PrivKey + ChainCode)")
                    ),
                App::new("bitcoin-xpub")
                    .about("Show BIP-32 Extended Public Key in Base58Check format (with xpub prefix)")
                    .arg(lock_arg().required(true))
                    .arg(arg_derive_path.clone().required(true)),
                App::new("bip44-addresses")
                    .about("Extended receiving/change Addresses (see: BIP-44)")
                    .arg(
                        Arg::with_name("from-receiving-index")
                            .long("from-receiving-index")
                            .takes_value(true)
                            .default_value("0")
                            .validator(|input| FromStrParser::<u32>::default().validate(input))
                            .about("Start from receiving path index")
                    )
                    .arg(
                        Arg::with_name("receiving-length")
                            .long("receiving-length")
                            .takes_value(true)
                            .default_value("20")
                            .validator(|input| FromStrParser::<u32>::default().validate(input))
                            .about("Receiving addresses length")
                    )
                    .arg(
                        Arg::with_name("from-change-index")
                            .long("from-change-index")
                            .takes_value(true)
                            .default_value("0")
                            .validator(|input| FromStrParser::<u32>::default().validate(input))
                            .about("Start from change path index")
                    )
                    .arg(
                        Arg::with_name("change-length")
                            .long("change-length")
                            .takes_value(true)
                            .default_value("10")
                            .validator(|input| FromStrParser::<u32>::default().validate(input))
                            .about("Change addresses length")
                    )
                    .arg(
                        Arg::with_name("network")
                            .long("network")
                            .takes_value(true)
                            .default_value("mainnet")
                            .possible_values(&["mainnet", "testnet"])
                            .about("The network type")
                    )
                    .arg(lock_arg().required(true)),
                App::new("extended-address")
                    .about("Extended address (see: BIP-44)")
                    .arg(lock_arg().required(true))
                    .arg(arg_derive_path),
                App::new("remove")
                    .about("Print information about how to remove an account")
                    .arg(account_lock_arg().required(true)),
            ])
    }
}

impl CliSubCommand for AccountSubCommand<'_> {
    fn process(&mut self, matches: &ArgMatches, _debug: bool) -> Result<Output, String> {
        match matches.subcommand() {
            (cmd @ ("new-quantum" | "import-quantum"), Some(m)) => {
                eprintln!("Choose a password to protect your quantum account. Keep it safe.");
                let password = Zeroizing::new(read_password(true, None)?);
                let account = if cmd == "new-quantum" {
                    eprintln!(
                        "Generating your quantum key. This may take a while, so please be patient."
                    );
                    QuantumAccount::generate(
                        self.key_store,
                        m.value_of("parameter-set").unwrap(),
                        password.as_bytes(),
                    )?
                } else {
                    let raw = Zeroizing::new(
                        fs::read(m.value_of("privkey-path").unwrap()).map_err(|e| e.to_string())?,
                    );
                    let der =
                        SecretDocument::try_from(raw.as_slice()).map_err(|e| e.to_string())?;
                    QuantumAccount::import(self.key_store, &der, password.as_bytes())?
                };
                Ok(Output::new_output(quantum_account_json(&account)?))
            }
            ("quantum-address", Some(m)) => {
                let arg: H256 = FixedHashParser::<H256>::default().from_matches(m, "lock-arg")?;
                let path = QuantumAccount::path(self.key_store.keys_dir(), &arg)?;
                Ok(Output::new_output(quantum_account_json(
                    &QuantumAccount::read(&path, &arg)?,
                )?))
            }
            ("list", Some(m)) => {
                let mut accounts = self.plugin_mgr.keystore_handler().list_account()?;
                // Sort by file path name
                accounts.sort_by(|a, b| a.1.cmp(&b.1));
                let only_mainnet_address = m.is_present("only-mainnet-address");
                let only_testnet_address = m.is_present("only-testnet-address");
                let partial_fields = only_mainnet_address || only_testnet_address;
                self.key_store
                    .refresh_dir()
                    .map_err(|err| err.to_string())?;
                let mut resp = accounts
                    .into_iter()
                    .enumerate()
                    .map(|(idx, (data, source))| {
                        if data.len() == 20 {
                            let lock_arg = H160::from_slice(data.as_ref()).expect("H160");
                            let address_payload = AddressPayload::from_pubkey_hash(lock_arg.clone());
                            let lock_hash: H256 = Script::from(&address_payload)
                                .calc_script_hash()
                                .unpack();
                            if partial_fields {
                                let key = format!("{:#x}", lock_arg);
                                if only_mainnet_address {
                                    serde_json::json!({
                                        key: Address::new(NetworkType::Mainnet, address_payload, false).to_string()
                                    })
                                } else if only_testnet_address {
                                    serde_json::json!({
                                        key: Address::new(NetworkType::Testnet, address_payload, false).to_string()
                                    })
                                } else {
                                    unreachable!();
                                }
                            } else {
                                let has_ckb_root = self.key_store.get_ckb_root(&lock_arg, false).is_some();
                                serde_json::json!({
                                    "#": idx,
                                    "source": source,
                                    "lock_arg": format!("{:#x}", lock_arg),
                                    "lock_hash": format!("{:#x}", lock_hash),
                                    "has_ckb_pubkey_derivation_root_path": has_ckb_root,
                                    "address": address_json(address_payload.clone(), true),
                                    "address(deprecated)": address_json(address_payload, false),
                                })
                            }
                        } else {
                            serde_json::json!({
                                "#": idx,
                                "source": source,
                                "account-id": format!("0x{}", hex_string(data.as_ref())),
                            })
                        }
                    })
                    .collect::<Vec<_>>();
                for (arg, path) in QuantumAccount::paths(self.key_store.keys_dir())? {
                    let account = match QuantumAccount::read(&path, &arg) {
                        Ok(account) => account,
                        Err(err) => {
                            eprintln!("Skipping invalid quantum account {}: {err}", path.display());
                            continue;
                        }
                    };
                    let mut info = quantum_account_json(&account)?;
                    if partial_fields {
                        let network = if only_mainnet_address {
                            "mainnet"
                        } else {
                            "testnet"
                        };
                        info = serde_json::json!({format!("{arg:#x}"): info["address"][network]});
                    } else {
                        info["#"] = resp.len().into();
                        info["source"] = ACCOUNT_SOURCE_FS.into();
                    }
                    resp.push(info);
                }
                Ok(Output::new_output(resp))
            }
            ("new", _) => {
                eprintln!("Your new account is locked with a password. Please give a password. Do not forget this password.");
                let password = read_password(true, None)?;
                let lock_arg = self
                    .plugin_mgr
                    .keystore_handler()
                    .create_account(password)?;
                let address_payload = AddressPayload::from_pubkey_hash(lock_arg.clone());
                let lock_hash: H256 = Script::from(&address_payload).calc_script_hash().unpack();
                let resp = serde_json::json!({
                    "lock_arg": format!("{:#x}", lock_arg),
                    "lock_hash": format!("{:#x}", lock_hash),
                    "address": address_json(address_payload.clone(), true),
                    "address(deprecated)": address_json(address_payload, false),
                });
                Ok(Output::new_output(resp))
            }
            ("import", Some(m)) => {
                let secp_key: Option<PrivkeyWrapper> =
                    PrivkeyPathParser.from_matches_opt(m, "privkey-path")?;
                let password = Some(read_password(false, None)?);
                let master_privkey = if let Some(secp_key) = secp_key {
                    // Default chain code is [255u8; 32]
                    let mut data = [255u8; 64];
                    data[0..32].copy_from_slice(&secp_key[..]);
                    MasterPrivKey::from_bytes(data).map_err(|err| err.to_string())?
                } else {
                    let master_privkey: MasterPrivKey =
                        ExtendedPrivkeyPathParser.from_matches(m, "extended-privkey-path")?;
                    master_privkey
                };

                let lock_arg = self
                    .plugin_mgr
                    .keystore_handler()
                    .import_key(master_privkey, password)?;
                let address_payload = AddressPayload::from_pubkey_hash(lock_arg.clone());
                let resp = serde_json::json!({
                    "lock_arg": format!("{:#x}", lock_arg),
                    "address": address_json(address_payload.clone(), true),
                    "address(deprecated)": address_json(address_payload, false),
                });
                Ok(Output::new_output(resp))
            }
            ("import-from-plugin", Some(m)) => {
                let account_id: Vec<u8> = HexParser.from_matches(m, "account-id")?;
                let password = if self.plugin_mgr.keystore_require_password() {
                    Some(read_password(false, None)?)
                } else {
                    None
                };
                let lock_arg = self
                    .plugin_mgr
                    .keystore_handler()
                    .import_account(account_id.into(), password)?;
                let address_payload = AddressPayload::from_pubkey_hash(lock_arg.clone());
                let resp = serde_json::json!({
                    "lock_arg": format!("{:#x}", lock_arg),
                    "address": address_json(address_payload.clone(), true),
                    "address(deprecated)": address_json(address_payload, false),
                });
                Ok(Output::new_output(resp))
            }
            ("import-keystore", Some(m)) => {
                let path: PathBuf = FilePathParser::new(true).from_matches(m, "path")?;

                let old_password = Zeroizing::new(read_password(false, Some("Decrypt password"))?);
                let content = fs::read_to_string(path).map_err(|err| err.to_string())?;
                let data: serde_json::Value =
                    serde_json::from_str(&content).map_err(|err| err.to_string())?;
                if data.get("parameter_set").is_some() {
                    let account: QuantumAccount =
                        serde_json::from_value(data).map_err(|e| e.to_string())?;
                    let (der, _) = account.decrypt(old_password.as_bytes())?;
                    let new_password = Zeroizing::new(read_password(true, None)?);
                    let account =
                        QuantumAccount::import(self.key_store, &der, new_password.as_bytes())?;
                    return Ok(Output::new_output(quantum_account_json(&account)?));
                }
                let new_password = Some(read_password(false, None)?);
                let master_privkey = Key::from_json(&data, old_password.as_bytes())
                    .map(|key| key.master_privkey().clone())
                    .map_err(|err| err.to_string())?;

                let lock_arg = self
                    .plugin_mgr
                    .keystore_handler()
                    .import_key(master_privkey, new_password)?;
                let address_payload = AddressPayload::from_pubkey_hash(lock_arg.clone());
                let resp = serde_json::json!({
                    "lock_arg": format!("{:x}", lock_arg),
                    "address": address_json(address_payload.clone(), true),
                    "address(deprecated)": address_json(address_payload, false),
                });
                Ok(Output::new_output(resp))
            }
            ("update", Some(m)) => {
                let lock_arg = AccountId::lock_arg(m.value_of("lock-arg").unwrap())?;
                let old_password = read_password(false, Some("Old password"))?;
                let new_password = read_password(true, Some("New password"))?;
                match lock_arg {
                    AccountId::Sighash(arg) => self.plugin_mgr.keystore_handler().update_password(
                        arg,
                        old_password,
                        new_password,
                    )?,
                    AccountId::Quantum(arg) => QuantumAccount::update(
                        self.key_store,
                        &arg,
                        Zeroizing::new(old_password).as_bytes(),
                        Zeroizing::new(new_password).as_bytes(),
                    )?,
                }
                Ok(Output::new_success())
            }
            ("upgrade", Some(m)) => {
                let lock_arg: H160 =
                    FixedHashParser::<H160>::default().from_matches(m, "lock-arg")?;
                let password = read_password(false, None)?;
                self.key_store
                    .upgrade(&lock_arg, password.as_bytes())
                    .map_err(|err| err.to_string())?;
                Ok(Output::new_success())
            }
            ("export", Some(m)) => {
                let lock_arg: H160 =
                    FixedHashParser::<H160>::default().from_matches(m, "lock-arg")?;
                let key_path = m.value_of("extended-privkey-path").unwrap();
                let password = Some(read_password(false, None)?);

                if Path::new(key_path).exists() {
                    return Err(format!("File exists: {}", key_path));
                }
                let master_privkey = self
                    .plugin_mgr
                    .keystore_handler()
                    .export_key(lock_arg, password)?;
                let bytes = master_privkey.to_bytes();
                let privkey = H256::from_slice(&bytes[0..32]).unwrap();
                let chain_code = H256::from_slice(&bytes[32..64]).unwrap();

                #[cfg(unix)]
                let mut file = {
                    fs::OpenOptions::new()
                        .create_new(true)
                        .read(true)
                        .write(true)
                        .append(false)
                        .mode(0o400)
                        .open(key_path)
                        .map_err(|err| err.to_string())
                }?;

                #[cfg(not(unix))]
                let mut file = fs::File::create(&key_path).map_err(|err| err.to_string())?;

                file.write(format!("{:x}\n", privkey).as_bytes())
                    .map_err(|err| err.to_string())?;
                file.write(format!("{:x}", chain_code).as_bytes())
                    .map_err(|err| err.to_string())?;
                file.flush().map_err(|err| err.to_string())?;
                let resp = serde_json::json!({
                    "message": format!(
                        "Success exported account as extended privkey to: \"{}\", please use this file carefully",
                        key_path
                    )
                });
                Ok(Output::new_error(resp))
            }
            ("bitcoin-xpub", Some(m)) => {
                let lock_arg: H160 =
                    FixedHashParser::<H160>::default().from_matches(m, "lock-arg")?;
                let password = read_password(false, None)?;
                let path: DerivationPath =
                    FromStrParser::<DerivationPath>::new().from_matches(m, "path")?;
                let extended_pubkey = self
                    .key_store
                    .extended_pubkey_with_password(&lock_arg, &path, password.as_bytes())
                    .map_err(|err| err.to_string())?;
                let resp = serde_json::json!({
                    "bitcoin-xpub": extended_pubkey.to_string(),
                });
                Ok(Output::new_output(resp))
            }
            ("bip44-addresses", Some(m)) => {
                let lock_arg: H160 =
                    FixedHashParser::<H160>::default().from_matches(m, "lock-arg")?;
                let from_receiving_index: u32 =
                    FromStrParser::<u32>::default().from_matches(m, "from-receiving-index")?;
                let receiving_length: u32 =
                    FromStrParser::<u32>::default().from_matches(m, "receiving-length")?;
                let from_change_index: u32 =
                    FromStrParser::<u32>::default().from_matches(m, "from-change-index")?;
                let change_length: u32 =
                    FromStrParser::<u32>::default().from_matches(m, "change-length")?;
                let network = match m.value_of("network").expect("network argument") {
                    "mainnet" => NetworkType::Mainnet,
                    "testnet" => NetworkType::Testnet,
                    _ => unreachable!(),
                };

                let key_set = self
                    .plugin_mgr
                    .keystore_handler()
                    .derived_key_set_by_index(
                        lock_arg,
                        from_receiving_index,
                        receiving_length,
                        from_change_index,
                        change_length,
                        None,
                    )?;
                let get_addresses = |set: &[(DerivationPath, H160)]| {
                    set.iter()
                        .map(|(path, hash160)| {
                            let payload = AddressPayload::from_pubkey_hash(hash160.clone());
                            let path = {
                                if !path.to_string().starts_with("m/"){
                                    String::new()+ "m/" + &path.to_string()
                                }else{
                                    path.to_string()
                                }
                            };
                            serde_json::json!({
                                "path": path,
                                "address(deprecated)": Address::new(network, payload.clone(), false).to_string(),
                                "address": Address::new(network, payload, true).to_string(),
                            })
                        })
                        .collect::<Vec<_>>()
                };
                let resp = serde_json::json!({
                    "receiving": get_addresses(&key_set.external),
                    "change": get_addresses(&key_set.change),
                });
                Ok(Output::new_output(resp))
            }
            ("extended-address", Some(m)) => {
                let lock_arg: H160 =
                    FixedHashParser::<H160>::default().from_matches(m, "lock-arg")?;
                let root_key_path = self.plugin_mgr.root_key_path(lock_arg.clone())?;
                let path: DerivationPath = FromStrParser::<DerivationPath>::new()
                    .from_matches_opt(m, "path")?
                    .unwrap_or(root_key_path);

                let password = if self.plugin_mgr.keystore_require_password() {
                    Some(read_password(false, None)?)
                } else {
                    None
                };
                let extended_pubkey = self
                    .plugin_mgr
                    .keystore_handler()
                    .extended_pubkey(lock_arg, &path, password)?;
                let address_payload = AddressPayload::from_pubkey(&extended_pubkey);
                let lock_arg = h160_from_slice(address_payload.args().as_ref(), "address payload")?;
                let resp = serde_json::json!({
                    "lock_arg": format!("{:#x}", lock_arg),
                    "address(deprecated)": address_json(address_payload.clone(), false),
                    "address": address_json(address_payload, true),
                });
                Ok(Output::new_output(resp))
            }
            ("remove", Some(m)) => {
                let filepath = match AccountId::lock_arg(m.value_of("lock-arg").unwrap())? {
                    AccountId::Sighash(arg) => self
                        .key_store
                        .get_filepath(&arg)
                        .map_err(|err| err.to_string())?,
                    AccountId::Quantum(arg) => {
                        QuantumAccount::path(self.key_store.keys_dir(), &arg)?
                    }
                };
                eprintln!("WARNING: please remove it CAREFULLY! Once you remove it you may lost all assets owned by this key and it's sub-keys");
                let resp = serde_json::json!({
                    "filepath": filepath.to_string_lossy()
                });
                Ok(Output::new_output(resp))
            }
            _ => Err(Self::subcommand("account").generate_usage()),
        }
    }
}

fn quantum_account_json(account: &QuantumAccount) -> Result<serde_json::Value, String> {
    let args = account.lock_arg.as_bytes();
    Ok(serde_json::json!({
        "lock_arg": account.lock_arg,
        "parameter_set": account.parameter_set,
        "address": {
            "mainnet": quantum::address(NetworkType::Mainnet, args)?.to_string(),
            "testnet": quantum::address(NetworkType::Testnet, args)?.to_string(),
        }
    }))
}
