use std::{collections::HashMap, str::FromStr};

use bitcoin::bip32::DerivationPath;
use clap::{App, Arg, ArgMatches};
use serde::{Deserialize, Serialize};

use ckb_chain_spec::consensus::TYPE_ID_CODE_HASH;
use ckb_hash::new_blake2b;
use ckb_jsonrpc_types as json_types;
use ckb_sdk::{
    constants::{MultisigScript, DAO_TYPE_HASH, SIGHASH_TYPE_HASH},
    traits::{
        CellCollector, CellQueryOptions, DefaultCellCollector, DefaultHeaderDepResolver,
        DefaultTransactionDependencyProvider, MaturityOption, PrimaryScriptType, Signer,
        ValueRangeOption,
    },
    tx_builder::{
        transfer::CapacityTransferBuilder, unlock_tx, BalanceTxCapacityError, CapacityBalancer,
        CapacityProvider, SinceSource, TxBuilder, TxBuilderError,
    },
    types::ScriptId,
    unlock::{
        MultisigConfig, ScriptUnlocker, SecpMultisigScriptSigner, SecpMultisigUnlocker,
        SecpSighashScriptSigner, SecpSighashUnlocker,
    },
    util::{get_max_mature_number, is_mature},
    Address, AddressPayload, HumanCapacity, Since, SinceType, SECP256K1,
};
use ckb_types::{
    bytes::Bytes,
    core::{Capacity, FeeRate, ScriptHashType, TransactionView},
    packed::{CellOutput, Script, WitnessArgs},
    prelude::*,
    H160, H256,
};
use plugin_protocol::LiveCellInfo;

use super::{CliSubCommand, Output};
use crate::plugin::PluginManager;
use crate::utils::{
    arg,
    arg_parser::{
        AccountId, AddressParser, ArgParser, CapacityParser, FromStrParser, PrivkeyPathParser,
        PrivkeyWrapper,
    },
    genesis_info::GenesisInfo,
    other::{
        check_capacity, get_address, get_arg_value, get_genesis_info, get_network_type,
        get_to_data, h160_from_slice, map_tx_builder_error_2_str, read_password, to_live_cell_info,
    },
    quantum::{self, QuantumAccount},
    rpc::HttpRpcClient,
    signer::KeyStoreHandlerSigner,
};

// Max derived change address to search
const DERIVE_CHANGE_ADDRESS_MAX_LEN: u32 = 10000;

pub struct WalletSubCommand<'a> {
    plugin_mgr: &'a mut PluginManager,
    rpc_client: &'a mut HttpRpcClient,
    genesis_info: Option<GenesisInfo>,
}

impl<'a> WalletSubCommand<'a> {
    pub fn new(
        rpc_client: &'a mut HttpRpcClient,
        plugin_mgr: &'a mut PluginManager,
        genesis_info: Option<GenesisInfo>,
    ) -> WalletSubCommand<'a> {
        WalletSubCommand {
            rpc_client,
            plugin_mgr,
            genesis_info,
        }
    }

    fn genesis_info(&mut self) -> Result<GenesisInfo, String> {
        self.genesis_info = Some(get_genesis_info(&self.genesis_info, self.rpc_client)?);
        Ok(self.genesis_info.clone().unwrap())
    }

    pub fn subcommand() -> App<'static> {
        App::new("wallet")
            .about("Transfer / query balance (with local index) / key utils")
            .subcommands(vec![
                App::new("transfer")
                    .about("Transfer capacity to an address (can have data)")
                    .arg(arg::privkey_path().required_unless("from-account"))
                    .arg(arg::signing_account())
                    .arg(arg::from_locked_address())
                    .arg(arg::to_address().required(true))
                    .arg(arg::to_data())
                    .arg(arg::to_data_path())
                    .arg(arg::capacity().required(true))
                    .arg(arg::fee_rate())
                    .arg(arg::max_tx_fee())
                    .arg(arg::derive_receiving_address_length())
                    .arg(
                        arg::derive_change_address().conflicts_with(arg::privkey_path().get_name()),
                    )
                    .arg(
                        Arg::with_name("skip-check-to-address")
                            .long("skip-check-to-address")
                            .about("Skip check <to-address> (default allow sighash, multisig and quantum-resistant addresses), be cautious to use this flag"))
                    .arg(
                        Arg::with_name("type-id")
                            .long("type-id")
                            .about("Add type id type script to target output cell"),
                    ),
                App::new("get-capacity")
                    .about("Get capacity address or lock arg or pubkey")
                    .arg(arg::address())
                    .arg(arg::pubkey())
                    .arg(arg::account_lock_arg())
                    .arg(arg::derive_receiving_address_length())
                    .arg(arg::derive_change_address_length())
                    .arg(arg::derived()),
                App::new("get-live-cells")
                    .about("Get live cells by address")
                    .arg(arg::address())
                    .arg(arg::live_cells_limit())
                    .arg(arg::from_block_number())
                    .arg(arg::to_block_number())
            ])
    }

    fn transfer_funding(
        &mut self,
        args: TransferArgs,
        network_type: ckb_sdk::NetworkType,
    ) -> Result<TransferFunding, String> {
        let TransferArgs {
            privkey_path,
            from_account,
            from_locked_address,
            password,
            derive_receiving_address_length,
            derive_change_address,
            ..
        } = args;
        let from_account = match from_account
            .as_deref()
            .map(|input| AccountId::parse(input, Some(network_type)))
            .transpose()?
        {
            Some(AccountId::Quantum(arg)) => {
                if from_locked_address.is_some() || derive_change_address.is_some() {
                    return Err("SLH-DSA accounts do not support --from-locked-address or --derive-change-address".into());
                }
                quantum::deployment(network_type)?;
                let key = QuantumAccount::unlock(&self.plugin_mgr.keystore_dir, &arg)?;
                let script = Script::from(key.address(network_type)?.payload());
                let provider =
                    CapacityProvider::new_simple(vec![(script.clone(), key.placeholder_witness())]);
                let mut unlockers: HashMap<_, Box<dyn ScriptUnlocker>> = HashMap::new();
                unlockers.insert(ScriptId::from(&script), Box::new(key));
                return Ok(TransferFunding {
                    change: script,
                    provider,
                    unlockers,
                });
            }
            Some(AccountId::Sighash(arg)) => Some(arg),
            None => None,
        };
        let from_privkey: Option<PrivkeyWrapper> = privkey_path
            .map(|input| PrivkeyPathParser.parse(&input))
            .transpose()?;
        let from_locked_address: Option<Address> = from_locked_address
            .map(|input| {
                AddressParser::new_multisig(MultisigScript::Legacy)
                    .set_network(network_type)
                    .parse(&input)
                    .or(AddressParser::new_multisig(MultisigScript::V2)
                        .set_network(network_type)
                        .parse(&input))
            })
            .transpose()?;
        let receiving_address_length: u32 = derive_receiving_address_length
            .map(|input| FromStrParser::<u32>::default().parse(&input))
            .transpose()?
            .unwrap_or(1000);
        let last_change_address_opt: Option<Address> = derive_change_address
            .map(|input| {
                AddressParser::default()
                    .set_network(network_type)
                    .parse(&input)
            })
            .transpose()?;

        let (from_address_payload, password) = if let Some(from_privkey) = from_privkey.as_ref() {
            let from_pubkey = secp256k1::PublicKey::from_secret_key(&SECP256K1, from_privkey);
            (AddressPayload::from_pubkey(&from_pubkey), None)
        } else {
            let password = if let Some(password) = password {
                Some(password)
            } else if self.plugin_mgr.keystore_require_password() {
                Some(read_password(false, None)?)
            } else {
                None
            };
            (
                AddressPayload::from_pubkey_hash(from_account.ok_or("Missing funding account")?),
                password,
            )
        };
        let from_address = Address::new(network_type, from_address_payload.clone(), false);

        if let Some(from_locked_address) = from_locked_address.as_ref() {
            let args = from_locked_address.payload().args();
            let err_prefix = "Invalid from-locked-address's args";
            if args.len() != 28 {
                return Err(format!("{}: invalid {}", err_prefix, args.len()));
            }
            let mut since_bytes = [0u8; 8];
            since_bytes.copy_from_slice(&args[20..]);
            let since = Since::from_raw_value(u64::from_le_bytes(since_bytes));
            if !since.flags_is_valid() {
                return Err(format!("{}: invalid since flags", err_prefix));
            }
            if !since.is_absolute() {
                return Err(format!("{}: only support absolute since value", err_prefix));
            }
            if since.extract_metric().map(|(ty, _)| ty) != Some(SinceType::EpochNumberWithFraction)
            {
                return Err(format!("{}: only support epoch since value", err_prefix));
            }
        }

        // The lock scripts for search live cells
        let sighash_placeholder_witness = WitnessArgs::new_builder()
            .lock(Some(Bytes::from(vec![0u8; 65])).pack())
            .build();
        let mut lock_scripts = vec![(
            Script::from(&from_address_payload),
            sighash_placeholder_witness.clone(),
            SinceSource::default(),
        )];

        let from_lock_arg =
            h160_from_slice(from_address.payload().args().as_ref(), "from-address")?;
        let mut path_map: HashMap<H160, DerivationPath> = Default::default();
        let (change_address_payload, change_path) =
            if let Some(last_change_address) = last_change_address_opt.as_ref() {
                // Behave like HD wallet
                let change_last = h160_from_slice(
                    last_change_address.payload().args().as_ref(),
                    "change-address",
                )?;
                let key_set = self.plugin_mgr.keystore_handler().derived_key_set(
                    from_lock_arg.clone(),
                    receiving_address_length,
                    change_last.clone(),
                    DERIVE_CHANGE_ADDRESS_MAX_LEN,
                    None,
                )?;
                let mut change_path_opt = None;
                for (path, hash160) in key_set.external.into_iter().chain(key_set.change) {
                    if hash160 == change_last {
                        change_path_opt = Some(path.clone());
                    }
                    path_map.insert(hash160.clone(), path);
                    let payload = AddressPayload::from_pubkey_hash(hash160);
                    lock_scripts.push((
                        Script::from(&payload),
                        sighash_placeholder_witness.clone(),
                        Default::default(),
                    ));
                }
                (
                    last_change_address.payload().clone(),
                    change_path_opt.expect("change path not exists"),
                )
            } else {
                (
                    from_address.payload().clone(),
                    self.plugin_mgr.root_key_path(from_lock_arg.clone())?,
                )
            };

        let get_signer = || -> Result<Box<dyn Signer>, String> {
            if let Some(privkey) = from_privkey.as_ref() {
                Ok(Box::new(privkey.clone()))
            } else {
                let mut signer = KeyStoreHandlerSigner::new(
                    self.plugin_mgr.keystore_handler(),
                    Box::new(DefaultTransactionDependencyProvider::new(
                        self.rpc_client.url(),
                        0,
                    )),
                );
                if let Some(password) = password.as_ref() {
                    signer.set_password(from_lock_arg.clone(), password.clone());
                }
                if let Some(last_change_address) = last_change_address_opt.as_ref() {
                    let change_last =
                        H160::from_slice(last_change_address.payload().args().as_ref())
                            .map_err(|err| format!("invalid H160 from change-address: {}", err))?;
                    signer.cache_key_set(
                        from_lock_arg.clone(),
                        receiving_address_length,
                        change_last,
                        DERIVE_CHANGE_ADDRESS_MAX_LEN,
                    )?;
                }
                signer.set_change_path(from_lock_arg.clone(), change_path.to_string());
                Ok(Box::new(signer))
            }
        };
        let mut unlockers: HashMap<_, Box<dyn ScriptUnlocker>> = HashMap::new();
        let sighash_script_id = ScriptId::new_type(SIGHASH_TYPE_HASH.clone());
        let sighash_unlocker = {
            let signer = get_signer()?;
            SecpSighashUnlocker::new(SecpSighashScriptSigner::new(signer))
        };
        unlockers.insert(sighash_script_id, Box::new(sighash_unlocker));

        if let Some(from_locked_address) = from_locked_address.as_ref() {
            let mut found_lock_arg = false;
            for lock_arg in std::iter::once(&from_lock_arg).chain(path_map.keys()) {
                let sighash_addresses = vec![lock_arg.clone()];
                let require_first_n = 0;
                let threshold = 1;

                let mut matched_multisig_config = None;
                for multisig_script in [MultisigScript::V2, MultisigScript::Legacy] {
                    let config = MultisigConfig::new_with(
                        multisig_script,
                        sighash_addresses.clone(),
                        require_first_n,
                        threshold,
                    )
                    .map_err(|err| err.to_string())?;
                    if config.hash160().as_bytes() == &from_locked_address.payload().args()[0..20]
                        && config
                            .lock_code_hash()
                            .pack()
                            .eq(&from_locked_address.payload().code_hash(Some(network_type)))
                        && config
                            .lock_hash_type()
                            .eq(&from_locked_address.payload().hash_type().into())
                    {
                        matched_multisig_config = Some(config);
                        break;
                    }
                }

                if let Some(matched_multisig_config) = matched_multisig_config {
                    found_lock_arg = true;
                    let lock_script = Script::from(from_locked_address.payload());
                    let placeholder_witness = matched_multisig_config.placeholder_witness();
                    lock_scripts.insert(
                        0,
                        (lock_script, placeholder_witness, SinceSource::LockArgs(20)),
                    );
                    let multisig_script_id =
                        MultisigScript::try_from(matched_multisig_config.lock_code_hash())
                            .unwrap_or_else(|_| {
                                panic!(
                                    "must get multisig script by {}",
                                    matched_multisig_config.lock_code_hash()
                                )
                            })
                            .script_id();
                    let multisig_unlocker = {
                        let signer = get_signer()?;
                        SecpMultisigUnlocker::new(SecpMultisigScriptSigner::new(
                            signer,
                            matched_multisig_config,
                        ))
                    };
                    unlockers.insert(multisig_script_id, Box::new(multisig_unlocker));
                    break;
                };
            }
            if !found_lock_arg {
                return Err(String::from(
                    "from-locked-address is not created from the key or derived keys",
                ));
            }
        }

        Ok(TransferFunding {
            change: Script::from(&change_address_payload),
            provider: CapacityProvider::new(lock_scripts),
            unlockers,
        })
    }

    pub fn transfer(
        &mut self,
        mut args: TransferArgs,
        skip_check: bool,
    ) -> Result<TransactionView, String> {
        let network_type = get_network_type(self.rpc_client)?;
        let to_capacity: u64 = CapacityParser.parse(&args.capacity)?.into();
        let fee_rate: u64 = FromStrParser::<u64>::default().parse(&args.fee_rate)?;
        let force_small_change_as_fee: Option<u64> = args
            .force_small_change_as_fee
            .as_deref()
            .map(|s| CapacityParser.parse(s).map(Into::into))
            .transpose()?;
        let to_address: Address = AddressParser::default()
            .set_network(network_type)
            .parse(&args.to_address)?;
        let to_data = args.to_data.take().unwrap_or_default();
        let is_type_id = args.is_type_id;
        let skip_check_to_address = args.skip_check_to_address;

        let to_address_hash_type = to_address.payload().hash_type();
        let to_address_code_hash: H256 = to_address
            .payload()
            .code_hash(Some(to_address.network()))
            .unpack();
        let to_address_args_len = to_address.payload().args().len();
        let to_quantum = quantum::is_quantum_address(&to_address, network_type);
        if !(skip_check_to_address
            || to_quantum
            || (to_address_hash_type == ScriptHashType::Type
                && to_address_code_hash == SIGHASH_TYPE_HASH
                && to_address_args_len == 20)
            || (to_address_hash_type == MultisigScript::V2.script_id().hash_type
                && to_address_code_hash == MultisigScript::V2.script_id().code_hash
                && (to_address_args_len == 20 || to_address_args_len == 28))
            || (to_address_hash_type == MultisigScript::Legacy.script_id().hash_type
                && to_address_code_hash == MultisigScript::Legacy.script_id().code_hash
                && (to_address_args_len == 20 || to_address_args_len == 28)))
        {
            return Err(format!(
                "Invalid to-address: {}\n[Hint]: Add `--skip-check-to-address` flag to transfer to any address",
                to_address
            ));
        }

        let TransferFunding {
            change,
            provider,
            unlockers,
        } = self.transfer_funding(args, network_type)?;
        let has_quantum_output = to_quantum || quantum::is_quantum_script(&change);
        let genesis_info = self.genesis_info()?;

        let balancer = CapacityBalancer {
            fee_rate: FeeRate::from_u64(fee_rate),
            change_lock_script: Some(change),
            capacity_provider: provider,
            force_small_change_as_fee,
        };
        let tx_dep_provider = DefaultTransactionDependencyProvider::new(self.rpc_client.url(), 10);
        let mut cell_collector = DefaultCellCollector::new(self.rpc_client.url());
        let header_dep_resolver = DefaultHeaderDepResolver::new(self.rpc_client.url());

        // Add outputs
        let placeholder_type_script = if is_type_id {
            Some(
                Script::new_builder()
                    .code_hash(TYPE_ID_CODE_HASH.pack())
                    .hash_type(ScriptHashType::Type)
                    .args(Bytes::from(vec![0u8; 32]).pack())
                    .build(),
            )
        } else {
            None
        };
        let to_output = CellOutput::new_builder()
            .capacity(Capacity::shannons(to_capacity).pack())
            .lock(to_address.payload())
            .type_(placeholder_type_script.pack())
            .build();
        check_capacity(&to_output, to_data.len())?;
        let builder = CapacityTransferBuilder::new(vec![(to_output, to_data)]);
        let mut tx = builder
            .build_balanced(
                &mut cell_collector,
                &genesis_info.cell_dep_resolver,
                &header_dep_resolver,
                &tx_dep_provider,
                &balancer,
                &unlockers,
            )
            .map_err(|err| {
                if balancer.force_small_change_as_fee.is_none() {
                    if let TxBuilderError::BalanceCapacity(BalanceTxCapacityError::CapacityNotEnough(ref msg)) =
                        err
                    {
                        let prefix = "can not create change cell, left capacity=";
                        if msg.contains(prefix) {
                            let left_capacity = HumanCapacity::from_str(&msg[prefix.len()..]);
                            if let Ok(left_capacity) = left_capacity {
                                let suggest_capacity =
                                    HumanCapacity(left_capacity.0.saturating_add(to_capacity));

                                return format!("{}, try to transfer {} or try parameter `--max-tx-fee` to make small left capacity as transaction fee", err, suggest_capacity);
                            }
                        }
                    }
                }
                map_tx_builder_error_2_str(balancer.force_small_change_as_fee.is_none(), err)
            })?;
        if is_type_id {
            let mut blake2b = new_blake2b();
            let first_cell_input = tx.inputs().into_iter().next().expect("inputs empty");
            blake2b.update(first_cell_input.as_slice());
            blake2b.update(&0u64.to_le_bytes());
            let mut ret = [0; 32];
            blake2b.finalize(&mut ret);
            let type_script = Script::new_builder()
                .code_hash(TYPE_ID_CODE_HASH.pack())
                .hash_type(ScriptHashType::Type)
                .args(Bytes::from(ret.to_vec()).pack())
                .build();
            let mut outputs = tx.outputs().into_iter().collect::<Vec<_>>();
            outputs[0] = tx
                .output(0)
                .expect("first output")
                .as_builder()
                .type_(Some(type_script).pack())
                .build();
            tx = tx.as_advanced_builder().set_outputs(outputs).build();
        }
        let (tx, still_locked_groups) =
            unlock_tx(tx, &tx_dep_provider, &unlockers).map_err(|err| err.to_string())?;
        assert!(still_locked_groups.is_empty());

        let outputs_validator =
            if is_type_id || skip_check || skip_check_to_address || has_quantum_output {
                Some(json_types::OutputsValidator::Passthrough)
            } else {
                None
            };

        let tx_hash = self
            .rpc_client
            .send_transaction(tx.data(), outputs_validator)
            .map_err(|err| format!("Send transaction error: {}", err))?;
        assert_eq!(tx.hash(), tx_hash.pack());
        Ok(tx)
    }

    pub fn get_capacity(&mut self, lock_scripts: Vec<Script>) -> Result<(u64, u64, u64), String> {
        let mut cell_collector = DefaultCellCollector::new(self.rpc_client.url());
        let max_mature_number = get_max_mature_number(self.rpc_client.client())?;
        let mut total_all = 0;
        let mut total_immature = 0;
        let mut total_dao = 0;
        for script in lock_scripts {
            let mut query = CellQueryOptions::new_lock(script);
            query.maturity = MaturityOption::Both;
            query.min_total_capacity = u64::MAX;
            let (cells, total_capacity) = cell_collector
                .collect_live_cells(&query, false)
                .map_err(|err| err.to_string())?;
            total_all += total_capacity;
            for cell in &cells {
                let capacity: u64 = cell.output.capacity().unpack();
                if !is_mature(cell, max_mature_number) {
                    total_immature += capacity;
                }
                if cell
                    .output
                    .type_()
                    .to_opt()
                    .map(|script| script.code_hash().as_slice() == DAO_TYPE_HASH.as_bytes())
                    .unwrap_or(false)
                {
                    total_dao += capacity;
                }
            }
        }
        Ok((total_all, total_immature, total_dao))
    }

    pub fn get_live_cells(
        &mut self,
        script: Script,
        script_type: PrimaryScriptType,
        from_number: u64,
        to_number: u64,
        limit: u32,
    ) -> Result<Vec<LiveCell>, String> {
        let mut cell_collector = DefaultCellCollector::new(self.rpc_client.url());

        let mut query = CellQueryOptions::new(script, script_type);
        query.maturity = MaturityOption::Both;
        query.min_total_capacity = u64::MAX;
        query.limit = Some(limit);
        query.block_range = Some(ValueRangeOption::new(from_number, to_number));
        let (cells, _total_capacity) = cell_collector
            .collect_live_cells(&query, false)
            .map_err(|err| err.to_string())?;

        let max_mature_number = get_max_mature_number(self.rpc_client.client())?;
        let live_cells = cells
            .into_iter()
            .map(|cell| {
                let mature = is_mature(&cell, max_mature_number);
                LiveCell {
                    info: to_live_cell_info(&cell),
                    mature,
                }
            })
            .collect::<Vec<_>>();
        Ok(live_cells)
    }
}

impl CliSubCommand for WalletSubCommand<'_> {
    fn process(&mut self, matches: &ArgMatches, debug: bool) -> Result<Output, String> {
        match matches.subcommand() {
            ("transfer", Some(m)) => {
                let to_data = get_to_data(m)?;
                let args = TransferArgs {
                    privkey_path: m.value_of("privkey-path").map(|s| s.to_string()),
                    from_account: m.value_of("from-account").map(|s| s.to_string()),
                    from_locked_address: m.value_of("from-locked-address").map(|s| s.to_string()),
                    password: None,
                    capacity: get_arg_value(m, "capacity")?,
                    fee_rate: get_arg_value(m, "fee-rate")?,
                    force_small_change_as_fee: m.value_of("max-tx-fee").map(|s| s.to_string()),
                    derive_receiving_address_length: Some(get_arg_value(
                        m,
                        "derive-receiving-address-length",
                    )?),
                    derive_change_address: m
                        .value_of("derive-change-address")
                        .map(|s| s.to_string()),
                    to_address: get_arg_value(m, "to-address")?,
                    to_data: Some(to_data),
                    is_type_id: m.is_present("type-id"),
                    skip_check_to_address: m.is_present("skip-check-to-address"),
                };
                let tx = self.transfer(args, false)?;
                if debug {
                    let rpc_tx_view = json_types::TransactionView::from(tx);
                    Ok(Output::new_output(rpc_tx_view))
                } else {
                    let tx_hash: H256 = tx.hash().unpack();
                    Ok(Output::new_output(tx_hash))
                }
            }
            ("get-capacity", Some(m)) => {
                let network_type = get_network_type(self.rpc_client)?;

                let receiving_address_length: u32 = FromStrParser::<u32>::default()
                    .from_matches(m, "derive-receiving-address-length")?;
                let change_address_length: u32 = FromStrParser::<u32>::default()
                    .from_matches(m, "derive-change-address-length")?;
                let address_payload = if let Some(address_str) = m.value_of("address") {
                    AddressParser::default()
                        .set_network(network_type)
                        .parse(address_str)?
                        .payload()
                        .clone()
                } else if let Some(AccountId::Quantum(arg)) = m
                    .value_of("lock-arg")
                    .map(AccountId::lock_arg)
                    .transpose()?
                {
                    quantum::address(network_type, arg.as_bytes())?
                        .payload()
                        .clone()
                } else {
                    get_address(Some(network_type), m)?
                };
                let mut lock_scripts = vec![Script::from(&address_payload)];
                if m.is_present("derived") {
                    if quantum::is_quantum_script(&lock_scripts[0]) {
                        return Err("SLH-DSA accounts do not support --derived".into());
                    }
                    let lock_arg =
                        h160_from_slice(address_payload.args().as_ref(), "address payload")?;

                    let key_set = self
                        .plugin_mgr
                        .keystore_handler()
                        .derived_key_set_by_index(
                            lock_arg,
                            0,
                            receiving_address_length,
                            0,
                            change_address_length,
                            None,
                        )?;
                    for (_, hash160) in key_set.external.iter().chain(key_set.change.iter()) {
                        let payload = AddressPayload::from_pubkey_hash(hash160.clone());
                        lock_scripts.push(Script::from(&payload));
                    }
                }

                let (total, immature, dao) = self.get_capacity(lock_scripts)?;

                let mut resp =
                    serde_json::json!({ "total": format!("{:#}", HumanCapacity::from(total)) });
                if immature > 0 {
                    resp["immature"] =
                        serde_json::json!(format!("{:#}", HumanCapacity::from(immature)));
                }
                if dao > 0 {
                    let free = total - dao;
                    resp["dao"] = serde_json::json!(format!("{:#}", HumanCapacity::from(dao)));
                    resp["free"] = serde_json::json!(format!("{:#}", HumanCapacity::from(free)));
                }
                Ok(Output::new_output(resp))
            }
            ("get-live-cells", Some(m)) => {
                let limit: u32 = FromStrParser::<u32>::default().from_matches(m, "limit")?;
                let from_number_opt: Option<u64> =
                    FromStrParser::<u64>::default().from_matches_opt(m, "from")?;
                let to_number_opt: Option<u64> =
                    FromStrParser::<u64>::default().from_matches_opt(m, "to")?;

                let network_type = get_network_type(self.rpc_client)?;
                let address: Address = AddressParser::default()
                    .set_network(network_type)
                    .from_matches(m, "address")?;
                let lock_script = Script::from(address.payload());
                let live_cells = self.get_live_cells(
                    lock_script,
                    PrimaryScriptType::Lock,
                    from_number_opt.unwrap_or(0),
                    to_number_opt.unwrap_or(u64::MAX),
                    limit,
                )?;

                let resp = serde_json::json!({
                    "live_cells": live_cells.into_iter().map(|live_cell| {
                        let LiveCell{ info, mature } = live_cell;
                        let mut value = serde_json::to_value(&info).unwrap();
                        let mature = serde_json::Value::Bool(mature);
                        let capacity_string = serde_json::Value::String(format!("{:#}", HumanCapacity::from(info.capacity)));
                        let map = value.as_object_mut().unwrap();
                        map.insert("capacity".to_string(), capacity_string);
                        map.insert("mature".to_string(), mature);
                        value
                    }).collect::<Vec<_>>(),
                });

                Ok(Output::new_output(resp))
            }
            _ => Err(Self::subcommand().generate_usage()),
        }
    }
}

struct TransferFunding {
    change: Script,
    provider: CapacityProvider,
    unlockers: HashMap<ScriptId, Box<dyn ScriptUnlocker>>,
}

#[derive(Clone, Debug)]
pub struct TransferArgs {
    pub privkey_path: Option<String>,
    pub from_account: Option<String>,
    pub from_locked_address: Option<String>,
    pub password: Option<String>,
    pub derive_receiving_address_length: Option<String>,
    pub derive_change_address: Option<String>,
    pub capacity: String,
    pub fee_rate: String,
    pub force_small_change_as_fee: Option<String>,
    pub to_address: String,
    pub to_data: Option<Bytes>,
    pub is_type_id: bool,
    pub skip_check_to_address: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LiveCell {
    pub info: LiveCellInfo,
    pub mature: bool,
}
