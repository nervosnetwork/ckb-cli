use std::collections::{HashMap, HashSet};
use std::convert::TryFrom;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use ckb_jsonrpc_types as json_types;
use ckb_jsonrpc_types::JsonBytes;
use ckb_sdk::constants::MultisigScript;
use ckb_sdk::{unlock::MultisigConfig, Address, AddressPayload, HumanCapacity, NetworkType};
use ckb_types::{
    bytes::Bytes,
    core::Capacity,
    h256,
    packed::{self, CellOutput, OutPoint, Script},
    prelude::*,
    H160, H256,
};
use clap::{App, Arg, ArgMatches};
use faster_hex::hex_string;
use serde_derive::{Deserialize, Serialize};

use super::{
    arg_get_multisig_code_hash, arg_multisig_code_hash, CliSubCommand, Output,
    ALLOW_ZERO_LOCK_HELP_MSG,
};
use crate::plugin::{KeyStoreHandler, PluginManager, SignTarget};
use crate::utils::{
    arg,
    arg_parser::{
        AccountId, AddressParser, ArgParser, CapacityParser, FilePathParser, FixedHashParser,
        FromStrParser, HexParser, PrivkeyPathParser,
    },
    genesis_info::GenesisInfo,
    other::{
        check_capacity, get_genesis_info, get_live_cell, get_live_cell_with_cache,
        get_network_type, get_privkey_signer, get_to_data, h160_from_slice, read_password,
    },
    quantum::{self, QuantumAccount},
    rpc::HttpRpcClient,
    tx_helper::{SignerFn, TxHelper},
};

pub struct TxSubCommand<'a> {
    rpc_client: &'a mut HttpRpcClient,
    plugin_mgr: &'a mut PluginManager,
    genesis_info: Option<GenesisInfo>,
}

impl<'a> TxSubCommand<'a> {
    pub fn new(
        rpc_client: &'a mut HttpRpcClient,
        plugin_mgr: &'a mut PluginManager,
        genesis_info: Option<GenesisInfo>,
    ) -> TxSubCommand<'a> {
        TxSubCommand {
            rpc_client,
            plugin_mgr,
            genesis_info,
        }
    }

    pub fn subcommand(name: &'static str) -> App<'static> {
        let arg_tx_file = Arg::with_name("tx-file")
            .long("tx-file")
            .takes_value(true)
            .validator(|input| FilePathParser::new(false).validate(input))
            .required(true)
            .about("Multisig transaction data file (format: json)");
        let arg_sighash_address = Arg::with_name("sighash-address")
            .long("sighash-address")
            .takes_value(true)
            .multiple(true)
            .required(true)
            .validator(|input| AddressParser::new_sighash().validate(input))
            .about("Normal sighash address");
        let arg_require_first_n = Arg::with_name("require-first-n")
            .long("require-first-n")
            .takes_value(true)
            .default_value("0")
            .validator(|input| FromStrParser::<u8>::default().validate(input))
            .about("Require first n signatures of corresponding pubkey");
        let arg_threshold = Arg::with_name("threshold")
            .long("threshold")
            .takes_value(true)
            .default_value("1")
            .validator(|input| FromStrParser::<u8>::default().validate(input))
            .about("Multisig threshold");
        let arg_since_absolute_epoch = Arg::with_name("since-absolute-epoch")
            .long("since-absolute-epoch")
            .takes_value(true)
            .validator(|input| FromStrParser::<u64>::default().validate(input))
            .about("Since absolute epoch number");
        let arg_skip_check = Arg::with_name("skip-check")
            .long("skip-check")
            .about("Send transaction without any check, be cautious to use this flag");
        let arg_allow_zero_lock = Arg::with_name("zero-lock")
            .long("zero-lock")
            .about(ALLOW_ZERO_LOCK_HELP_MSG);

        App::new(name)
            .about("Build and sign sighash, multisig and quantum-resistant transactions")
            .subcommands(vec![
                App::new("init")
                    .about("Init a common (sighash/multisig) transaction")
                    .arg(arg_tx_file.clone()),
                App::new("add-multisig-config")
                    .about("Add multisig config")
                    .arg(arg_sighash_address.clone())
                    .arg(arg_multisig_code_hash().required(true))
                    .arg(arg_require_first_n.clone())
                    .arg(arg_threshold.clone())
                    .arg(arg_tx_file.clone()),
                App::new("clear-field")
                    .about("Remove all field items in transaction")
                    .arg(
                        Arg::with_name("field")
                            .long("field")
                            .takes_value(true)
                            .required(true)
                            .possible_values(&["inputs", "outputs", "signatures"])
                            .about("The transaction field"),
                    )
                    .arg(arg_tx_file.clone()),
                App::new("add-input")
                    .about("Add cell input (with sighash, multisig or quantum-resistant lock)")
                    .arg(
                        Arg::with_name("tx-hash")
                            .long("tx-hash")
                            .takes_value(true)
                            .validator(|input| FixedHashParser::<H256>::default().validate(input))
                            .required(true)
                            .about("Transaction hash"),
                    )
                    .arg(
                        Arg::with_name("index")
                            .long("index")
                            .takes_value(true)
                            .validator(|input| FromStrParser::<u32>::default().validate(input))
                            .required(true)
                            .about("Transaction output index"),
                    )
                    .arg(arg_since_absolute_epoch.clone())
                    .arg(arg_tx_file.clone())
                    .arg(arg_skip_check.clone()),
                App::new("add-output")
                    .about("Add cell output")
                    .arg(
                        Arg::with_name("to-quantum-address")
                            .long("to-quantum-address")
                            .takes_value(true)
                            .conflicts_with_all(&[
                                "to-sighash-address",
                                "to-short-multisig-address",
                                "to-long-multisig-address",
                            ])
                            .about("Recipient using the deployed quantum-resistant lock"),
                    )
                    .arg(
                        Arg::with_name("to-sighash-address")
                            .long("to-sighash-address")
                            .conflicts_with_all(&[
                                "to-short-multisig-address",
                                "to-long-multisig-address",
                            ])
                            .takes_value(true)
                            .validator(|input| AddressParser::new_sighash().validate(input))
                            .about("To normal sighash address"),
                    )
                    .arg(
                        Arg::with_name("to-short-multisig-address")
                            .long("to-short-multisig-address")
                            .conflicts_with("to-long-multisig-address")
                            .takes_value(true)
                            .validator(|input| {
                                AddressParser::new_multisig(MultisigScript::Legacy)
                                    .validate(input)
                                    .or(AddressParser::new_multisig(MultisigScript::V2)
                                        .validate(input))
                            })
                            .about("To short multisig address(encode with legacy multisig script)"),
                    )
                    .arg(
                        Arg::with_name("to-long-multisig-address")
                            .long("to-long-multisig-address")
                            .takes_value(true)
                            .validator(|input| {
                                AddressParser::new_multisig(MultisigScript::Legacy)
                                    .validate(input)
                                    .or(AddressParser::new_multisig(MultisigScript::V2)
                                        .validate(input))
                            })
                            .about("To long multisig address (special case, include since)"),
                    )
                    .arg(arg::capacity().required(true))
                    .arg(arg::to_data())
                    .arg(arg::to_data_path())
                    .arg(arg_tx_file.clone()),
                App::new("add-signature")
                    .about("Add signature")
                    .arg(
                        Arg::with_name("lock-arg")
                            .long("lock-arg")
                            .takes_value(true)
                            .required(true)
                            .validator(|input| match HexParser.parse(input) {
                                Ok(ref data) if matches!(data.len(), 20 | 28 | 32) => Ok(()),
                                Ok(ref data) => Err(format!("invalid data length: {}", data.len())),
                                Err(err) => Err(err),
                            })
                            .about("The lock_arg of input lock script (20, 28 or 32 bytes)"),
                    )
                    .arg(
                        Arg::with_name("signature")
                            .long("signature")
                            .takes_value(true)
                            .required(true)
                            .validator(|input| HexParser.validate(input))
                            .about(
                                "Signature (complete witness lock for quantum-resistant inputs)",
                            ),
                    )
                    .arg(arg_tx_file.clone()),
                App::new("info")
                    .about("Show detail of this multisig transaction (capacity, tx-fee, etc.)")
                    .arg(arg_tx_file.clone()),
                App::new("sign-inputs")
                    .about("Sign matching inputs in this transaction")
                    .arg(arg::privkey_path().required_unless("from-account"))
                    .arg(arg::signing_account())
                    .arg(arg_tx_file.clone())
                    .arg(
                        Arg::with_name("add-signatures")
                            .long("add-signatures")
                            .about("Sign and add signatures"),
                    )
                    .arg(arg_skip_check.clone()),
                App::new("send")
                    .about("Send multisig transaction")
                    .arg(arg_tx_file.clone())
                    .arg(
                        Arg::with_name("max-tx-fee")
                            .long("max-tx-fee")
                            .takes_value(true)
                            .default_value("1.0")
                            .validator(|input| CapacityParser.validate(input))
                            .about("Max transaction fee (unit: CKB)"),
                    )
                    .arg(arg_skip_check)
                    .arg(arg_allow_zero_lock),
                App::new("build-multisig-address")
                    .about(
                        "Build multisig address with multisig config and since(optional) argument",
                    )
                    .arg(arg_sighash_address.clone())
                    .arg(arg_require_first_n.clone())
                    .arg(arg_multisig_code_hash().required(true))
                    .arg(arg_threshold.clone())
                    .arg(arg_since_absolute_epoch.clone()),
            ])
    }

    fn sign_inputs(
        &mut self,
        helper: &TxHelper,
        network: NetworkType,
        m: &ArgMatches,
    ) -> Result<HashMap<Bytes, Bytes>, String> {
        let account = m
            .value_of("from-account")
            .map(|input| AccountId::parse(input, Some(network)))
            .transpose()?;
        let skip_check = m.is_present("skip-check");
        let mut signer = match account {
            Some(AccountId::Quantum(arg)) => {
                quantum::deployment(network)?;
                let key = QuantumAccount::unlock(&self.plugin_mgr.keystore_dir, &arg)?;
                return helper.sign_quantum_inputs(
                    &key,
                    network,
                    |point| get_live_cell(self.rpc_client, point, true),
                    skip_check,
                );
            }
            Some(AccountId::Sighash(arg)) => {
                let password = if self.plugin_mgr.keystore_require_password() {
                    Some(read_password(false, None)?)
                } else {
                    None
                };
                let keystore = self.plugin_mgr.keystore_handler();
                let new_client = HttpRpcClient::new(self.rpc_client.url().to_owned());
                get_keystore_signer(keystore, new_client, arg, password)
            }
            None => get_privkey_signer(PrivkeyPathParser.from_matches(m, "privkey-path")?),
        };
        let mut cache = HashMap::new();
        let get_cell = |point, with_data| {
            get_live_cell_with_cache(&mut cache, self.rpc_client, point, with_data)
                .map(|(output, _)| output)
        };
        helper.sign_inputs(&mut signer, get_cell, skip_check)
    }
}

impl CliSubCommand for TxSubCommand<'_> {
    fn process(&mut self, matches: &ArgMatches, debug: bool) -> Result<Output, String> {
        let network = get_network_type(self.rpc_client)?;

        match matches.subcommand() {
            ("init", Some(m)) => {
                let tx_file_opt: Option<PathBuf> =
                    FilePathParser::new(false).from_matches_opt(m, "tx-file")?;
                let helper = TxHelper::default();
                let repr = ReprTxHelper::new(helper, network);

                if let Some(tx_file) = tx_file_opt {
                    let mut file = fs::File::create(tx_file).map_err(|err| err.to_string())?;
                    let content =
                        serde_json::to_string_pretty(&repr).map_err(|err| err.to_string())?;
                    file.write_all(content.as_bytes())
                        .map_err(|err| err.to_string())?;
                    Ok(Output::new_success())
                } else {
                    Ok(Output::new_output(repr))
                }
            }
            ("clear-field", Some(m)) => {
                let tx_file: PathBuf = FilePathParser::new(true).from_matches(m, "tx-file")?;
                let field = m.value_of("field").unwrap();
                modify_tx_file(&tx_file, network, |helper| {
                    match field {
                        "inputs" => helper.clear_inputs(),
                        "outputs" => helper.clear_outputs(),
                        "signatures" => helper.clear_signatures(),
                        _ => panic!("Invalid clear field: {}", field),
                    }
                    Ok(())
                })?;
                Ok(Output::new_success())
            }
            ("add-input", Some(m)) => {
                let tx_file: PathBuf = FilePathParser::new(true).from_matches(m, "tx-file")?;
                let tx_hash: H256 =
                    FixedHashParser::<H256>::default().from_matches(m, "tx-hash")?;
                let index: u32 = FromStrParser::<u32>::default().from_matches(m, "index")?;
                let since_absolute_epoch_opt: Option<u64> =
                    FromStrParser::<u64>::default().from_matches_opt(m, "since-absolute-epoch")?;

                let skip_check: bool = m.is_present("skip-check");
                let genesis_info = get_genesis_info(&self.genesis_info, self.rpc_client)?;
                let out_point = OutPoint::new_builder()
                    .tx_hash(tx_hash.pack())
                    .index(index)
                    .build();
                let get_live_cell = |out_point, with_data| {
                    get_live_cell(self.rpc_client, out_point, with_data).map(|(output, _)| output)
                };
                modify_tx_file(&tx_file, network, |helper| {
                    helper.add_input(
                        out_point,
                        since_absolute_epoch_opt,
                        get_live_cell,
                        &genesis_info,
                        skip_check,
                    )
                })?;

                Ok(Output::new_success())
            }
            ("add-output", Some(m)) => {
                let tx_file: PathBuf = FilePathParser::new(true).from_matches(m, "tx-file")?;
                let capacity: u64 = CapacityParser.from_matches(m, "capacity")?;

                let to_sighash_address_opt: Option<Address> =
                    AddressParser::new_sighash().from_matches_opt(m, "to-sighash-address")?;
                let to_short_multisig_address_opt: Option<Address> =
                    AddressParser::new_multisig(MultisigScript::Legacy)
                        .from_matches_opt(m, "to-short-multisig-address")
                        .or_else(|_| {
                            AddressParser::new_multisig(MultisigScript::V2)
                                .from_matches_opt(m, "to-short-multisig-address")
                        })?;
                let to_long_multisig_address_opt: Option<Address> = {
                    AddressParser::new_multisig(MultisigScript::Legacy)
                        .from_matches_opt(m, "to-long-multisig-address")
                        .or(AddressParser::new_multisig(MultisigScript::V2)
                            .from_matches_opt(m, "to-long-multisig-address"))?
                };

                let to_data = get_to_data(m)?;
                if let Some(address) = to_long_multisig_address_opt.as_ref() {
                    let payload = address.payload();
                    if payload.args().len() != 28 {
                        return Err(format!(
                            "Invalid address lock_arg length({}) for `to-long-multisig-address`",
                            payload.args().len()
                        ));
                    }
                }
                let to_quantum: Option<Address> = AddressParser::default()
                    .set_network(network)
                    .from_matches_opt(m, "to-quantum-address")?;
                if let Some(address) = &to_quantum {
                    if !quantum::is_quantum_address(address, network) {
                        return Err(format!("Invalid quantum-resistant address for {network}"));
                    }
                }
                let lock_script = to_sighash_address_opt
                    .or(to_quantum)
                    .or(to_short_multisig_address_opt)
                    .or(to_long_multisig_address_opt)
                    .map(|address| Script::from(address.payload()))
                    .ok_or_else(|| "missing target address".to_string())?;
                let output = CellOutput::new_builder()
                    .capacity(Capacity::shannons(capacity).pack())
                    .lock(lock_script)
                    .build();

                check_capacity(&output, to_data.len())?;
                modify_tx_file(&tx_file, network, |helper| {
                    helper.add_output(output, to_data);
                    Ok(())
                })?;

                Ok(Output::new_success())
            }
            ("add-signature", Some(m)) => {
                let tx_file: PathBuf = FilePathParser::new(true).from_matches(m, "tx-file")?;
                let lock_arg: Bytes = HexParser.from_matches(m, "lock-arg")?;
                let signature: Bytes = HexParser.from_matches(m, "signature")?;

                modify_tx_file(&tx_file, network, |helper| {
                    helper.add_signature(lock_arg, signature)
                })?;
                Ok(Output::new_success())
            }
            ("add-multisig-config", Some(m)) => {
                let multisig_lock_code_hash: H256 = arg_get_multisig_code_hash(m)?;
                let multisig_script = MultisigScript::try_from(multisig_lock_code_hash.clone())
                    .map_err(|_err| {
                        format!(
                            "invalid multisig lock code hash: {}",
                            multisig_lock_code_hash
                        )
                    })?;

                let tx_file: PathBuf = FilePathParser::new(false).from_matches(m, "tx-file")?;
                let sighash_addresses: Vec<Address> = AddressParser::new_sighash()
                    .set_network(network)
                    .from_matches_vec(m, "sighash-address")?;
                let require_first_n: u8 =
                    FromStrParser::<u8>::default().from_matches(m, "require-first-n")?;
                let threshold: u8 = FromStrParser::<u8>::default().from_matches(m, "threshold")?;

                let sighash_addresses: Vec<H160> = sighash_addresses
                    .into_iter()
                    .map(|address| {
                        h160_from_slice(address.payload().args().as_ref(), "sighash address")
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let cfg = MultisigConfig::new_with(
                    multisig_script,
                    sighash_addresses,
                    require_first_n,
                    threshold,
                )
                .map_err(|err| err.to_string())?;
                modify_tx_file(&tx_file, network, |helper| {
                    helper.add_multisig_config(cfg);
                    Ok(())
                })?;
                Ok(Output::new_success())
            }
            ("info", Some(m)) => {
                let tx_file: PathBuf = FilePathParser::new(false).from_matches(m, "tx-file")?;

                let mut live_cell_cache: HashMap<(OutPoint, bool), (CellOutput, Bytes)> =
                    Default::default();
                let mut get_live_cell = |out_point: OutPoint, with_data: bool| {
                    get_live_cell_with_cache(
                        &mut live_cell_cache,
                        self.rpc_client,
                        out_point,
                        with_data,
                    )
                };

                let file = fs::File::open(tx_file).map_err(|err| err.to_string())?;
                let repr: ReprTxHelper =
                    serde_json::from_reader(&file).map_err(|err| err.to_string())?;
                let helper = TxHelper::try_from(repr)?;
                let tx = helper.transaction();

                let mut input_total = 0;
                for input in tx.inputs().into_iter() {
                    let (output, data) = get_live_cell(input.previous_output(), true)?;
                    let capacity: u64 = output.capacity().unpack();
                    input_total += capacity;

                    let type_script_empty = output.type_().to_opt().is_none();
                    let prefix = if helper
                        .signatures()
                        .contains_key(&output.lock().args().raw_data())
                    {
                        "input(signed)"
                    } else {
                        "input"
                    };
                    print_cell_info(
                        prefix,
                        network,
                        output.lock(),
                        capacity,
                        data.len(),
                        type_script_empty,
                    );
                }

                let mut output_total = 0;
                for (output, data) in tx.outputs().into_iter().zip(tx.outputs_data()) {
                    let capacity: u64 = output.capacity().unpack();
                    output_total += capacity;
                    let data_len = data.raw_data().len();
                    let type_script_empty = output.type_().is_none();
                    print_cell_info(
                        "output",
                        network,
                        output.lock(),
                        capacity,
                        data_len,
                        type_script_empty,
                    );
                }
                let tx_fee_string = if input_total >= output_total {
                    format!("{:#}", HumanCapacity(input_total - output_total))
                } else {
                    format!("-{:#}", HumanCapacity(output_total - input_total))
                };

                let resp = serde_json::json!({
                    "input_total": format!("{:#}", HumanCapacity(input_total)),
                    "output_total": format!("{:#}", HumanCapacity(output_total)),
                    "tx_fee": tx_fee_string,
                });
                Ok(Output::new_output(resp))
            }
            ("sign-inputs", Some(m)) => {
                let tx_file: PathBuf = FilePathParser::new(true).from_matches(m, "tx-file")?;
                let signatures = modify_tx_file(&tx_file, network, |helper| {
                    let signatures = self.sign_inputs(helper, network, m)?;
                    if m.is_present("add-signatures") {
                        for (lock_arg, signature) in signatures.clone() {
                            helper.add_signature(lock_arg, signature)?;
                        }
                    }
                    Ok(signatures)
                })?;
                let resp = signatures
                    .into_iter()
                    .map(|(lock_arg, signature)| {
                        serde_json::json!({
                            "lock-arg": format!("0x{}", hex_string(&lock_arg)),
                            "signature": format!("0x{}", hex_string(&signature)),
                        })
                    })
                    .collect::<Vec<_>>();
                Ok(Output::new_output(resp))
            }
            ("send", Some(m)) => {
                let tx_file: PathBuf = FilePathParser::new(false).from_matches(m, "tx-file")?;
                let max_tx_fee: u64 = CapacityParser.from_matches(m, "max-tx-fee")?;
                let skip_check: bool = m.is_present("skip-check");
                let allow_zero_lock: bool = m.is_present("zero-lock");

                let mut live_cell_cache: HashMap<(OutPoint, bool), (CellOutput, Bytes)> =
                    Default::default();
                let mut get_live_cell = |out_point: OutPoint, with_data: bool| {
                    get_live_cell_with_cache(
                        &mut live_cell_cache,
                        self.rpc_client,
                        out_point,
                        with_data,
                    )
                    .map(|(output, _)| output)
                };

                let file = fs::File::open(tx_file).map_err(|err| err.to_string())?;
                let repr: ReprTxHelper =
                    serde_json::from_reader(&file).map_err(|err| err.to_string())?;
                let helper = TxHelper::try_from(repr)?;

                if !skip_check {
                    let (input_total, output_total) =
                        helper.check_tx(&mut get_live_cell, allow_zero_lock)?;
                    let tx_fee = input_total - output_total;
                    if tx_fee > max_tx_fee {
                        return Err(format!(
                            "Too much transaction fee: {:#}, max: {:#}",
                            HumanCapacity(tx_fee),
                            HumanCapacity(max_tx_fee),
                        ));
                    }
                }
                let tx = helper.build_tx(&mut get_live_cell, skip_check)?;
                let rpc_tx = json_types::Transaction::from(tx.data());
                if debug {
                    eprintln!(
                        "[send transaction]:\n{}",
                        serde_json::to_string_pretty(&rpc_tx).unwrap()
                    );
                }
                let resp = self
                    .rpc_client
                    .send_transaction(tx.data(), Some(json_types::OutputsValidator::Passthrough))
                    .map_err(|err| format!("Send transaction error: {}", err))?;
                Ok(Output::new_output(resp))
            }
            ("build-multisig-address", Some(m)) => {
                let multisig_lock_code_hash: H256 = arg_get_multisig_code_hash(m)?;
                let multisig_script = MultisigScript::try_from(multisig_lock_code_hash.clone())
                    .map_err(|_err| {
                        format!(
                            "invalid multisig lock code hash: {}",
                            multisig_lock_code_hash
                        )
                    })?;

                let sighash_addresses: Vec<Address> = AddressParser::new_sighash()
                    .set_network(network)
                    .from_matches_vec(m, "sighash-address")?;
                let require_first_n: u8 =
                    FromStrParser::<u8>::default().from_matches(m, "require-first-n")?;
                let threshold: u8 = FromStrParser::<u8>::default().from_matches(m, "threshold")?;
                let since_absolute_epoch_opt: Option<u64> =
                    FromStrParser::<u64>::default().from_matches_opt(m, "since-absolute-epoch")?;

                let sighash_addresses: Vec<H160> = sighash_addresses
                    .into_iter()
                    .map(|address| {
                        h160_from_slice(address.payload().args().as_ref(), "sighash address")
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                let cfg = MultisigConfig::new_with(
                    multisig_script,
                    sighash_addresses,
                    require_first_n,
                    threshold,
                )
                .map_err(|err| err.to_string())?;
                let address_payload =
                    cfg.to_address_payload(multisig_script, since_absolute_epoch_opt);
                let lock_script = Script::from(&address_payload);
                let resp = serde_json::json!({
                    "mainnet": Address::new(NetworkType::Mainnet, address_payload.clone(), true).to_string(),
                    "testnet": Address::new(NetworkType::Testnet, address_payload.clone(), true).to_string(),
                    "lock-arg": format!("0x{}", hex_string(address_payload.args().as_ref())),
                    "lock-hash": format!("{:#x}", lock_script.calc_script_hash())
                });
                Ok(Output::new_output(resp))
            }
            _ => Err(Self::subcommand("tx").generate_usage()),
        }
    }
}

fn print_cell_info(
    prefix: &str,
    network: NetworkType,
    lock: packed::Script,
    capacity: u64,
    data_len: usize,
    type_script_empty: bool,
) {
    let is_quantum = quantum::is_quantum_script(&lock);
    let address_payload = AddressPayload::from(lock);
    let lock_kind = if is_quantum {
        "quantum-resistant"
    } else if [
        MultisigScript::Legacy.script_id().code_hash.pack(),
        MultisigScript::V2.script_id().code_hash.pack(),
    ]
    .contains(&address_payload.code_hash(Some(network)))
    {
        if address_payload.args().len() == 20 {
            "multisig without since"
        } else {
            "multisig with since"
        }
    } else {
        "sighash(secp)"
    };
    let address = Address::new(network, address_payload, true);
    let type_script_status = if type_script_empty { "none" } else { "some" };
    eprintln!(
        "[{}] {} => {}, (data-length: {}, type-script: {}, lock-kind: {})",
        prefix,
        address,
        HumanCapacity(capacity),
        data_len,
        type_script_status,
        lock_kind,
    );
}

fn get_keystore_signer(
    keystore: KeyStoreHandler,
    mut client: HttpRpcClient,
    account: H160,
    password: Option<String>,
) -> SignerFn {
    Box::new(
        move |lock_args: &HashSet<H160>, message: &H256, tx: &json_types::Transaction| {
            if lock_args.contains(&account) {
                if message == &h256!("0x0") {
                    Ok(Some([0u8; 65]))
                } else {
                    let root_key_path = keystore.root_key_path(account.clone())?;
                    let sign_target = if keystore.has_account_in_default(account.clone())? {
                        SignTarget::AnyData(Default::default())
                    } else {
                        let inputs = tx
                            .inputs
                            .iter()
                            .map(|input| {
                                let tx_hash = &input.previous_output.tx_hash;
                                client
                                    .get_transaction(tx_hash.clone())?
                                    .and_then(|tx_with_status| {
                                        tx_with_status.transaction.map(|tx| tx.inner)
                                    })
                                    .map(packed::Transaction::from)
                                    .map(json_types::Transaction::from)
                                    .ok_or_else(|| format!("transaction not exists: {:x}", tx_hash))
                            })
                            .collect::<Result<Vec<_>, String>>()?;
                        SignTarget::Transaction {
                            tx: tx.clone(),
                            inputs,
                            change_path: root_key_path.to_string(),
                        }
                    };
                    let data = keystore.sign(
                        account.clone(),
                        &root_key_path,
                        message.clone(),
                        sign_target,
                        password.clone(),
                        true,
                    )?;
                    if data.len() != 65 {
                        Err(format!(
                            "Invalid signature data length: {}, data: {:?}",
                            data.len(),
                            data
                        ))
                    } else {
                        let mut data_bytes = [0u8; 65];
                        data_bytes.copy_from_slice(&data[..]);
                        Ok(Some(data_bytes))
                    }
                }
            } else {
                Ok(None)
            }
        },
    )
}

fn modify_tx_file<T, F: FnOnce(&mut TxHelper) -> Result<T, String>>(
    path: &Path,
    network: NetworkType,
    func: F,
) -> Result<T, String> {
    let file = fs::File::open(path).map_err(|err| err.to_string())?;
    let repr: ReprTxHelper = serde_json::from_reader(&file).map_err(|err| err.to_string())?;
    let mut helper = TxHelper::try_from(repr)?;

    let result = func(&mut helper)?;

    let repr = ReprTxHelper::new(helper, network);
    let mut file = fs::File::create(path).map_err(|err| err.to_string())?;
    let content = serde_json::to_string_pretty(&repr).map_err(|err| err.to_string())?;
    file.write_all(content.as_bytes())
        .map_err(|err| err.to_string())?;
    Ok(result)
}

#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReprTxHelper {
    pub(crate) transaction: json_types::Transaction,
    pub(crate) multisig_configs: HashMap<H160, ReprMultisigConfig>,
    pub(crate) signatures: HashMap<JsonBytes, Vec<JsonBytes>>,
}

impl ReprTxHelper {
    pub(crate) fn new(tx: TxHelper, network: NetworkType) -> Self {
        ReprTxHelper {
            transaction: tx.transaction().data().into(),
            multisig_configs: tx
                .multisig_configs()
                .iter()
                .map(|(lock_arg, cfg)| {
                    (
                        lock_arg.clone(),
                        ReprMultisigConfig::new((*cfg).clone(), network),
                    )
                })
                .collect(),
            signatures: tx
                .signatures()
                .iter()
                .map(|(lock_arg, signatures)| {
                    (
                        JsonBytes::from_bytes(lock_arg.clone()),
                        signatures
                            .iter()
                            .cloned()
                            .map(JsonBytes::from_bytes)
                            .collect(),
                    )
                })
                .collect(),
        }
    }
}

impl TryFrom<ReprTxHelper> for TxHelper {
    type Error = String;
    fn try_from(repr: ReprTxHelper) -> Result<Self, Self::Error> {
        let transaction = packed::Transaction::from(repr.transaction).into_view();
        let multisig_configs = repr
            .multisig_configs
            .into_values()
            .map(MultisigConfig::try_from)
            .collect::<Result<Vec<_>, String>>()?;
        let signatures: HashMap<Bytes, HashSet<Bytes>> = repr
            .signatures
            .into_iter()
            .map(|(lock_arg, signatures)| {
                (
                    lock_arg.into_bytes(),
                    signatures.into_iter().map(JsonBytes::into_bytes).collect(),
                )
            })
            .collect();

        let mut tx_helper = TxHelper::new(transaction);
        for cfg in multisig_configs {
            tx_helper.add_multisig_config(cfg);
        }
        for (lock_arg, sub_signatures) in signatures {
            for sub_signature in sub_signatures {
                tx_helper.add_signature(lock_arg.clone(), sub_signature)?;
            }
        }
        Ok(tx_helper)
    }
}

#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct ReprMultisigConfig {
    #[serde(default = "compatibility_lock_code_hash")]
    pub lock_code_hash: H256,
    pub sighash_addresses: Vec<String>,
    pub require_first_n: u8,
    pub threshold: u8,
}

// for compatibility
fn compatibility_lock_code_hash() -> H256 {
    MultisigScript::Legacy.script_id().code_hash
}

impl ReprMultisigConfig {
    pub(crate) fn new(cfg: MultisigConfig, network: NetworkType) -> Self {
        let sighash_addresses = cfg
            .sighash_addresses()
            .iter()
            .map(|hash160| {
                let payload = AddressPayload::from_pubkey_hash(hash160.clone());
                Address::new(network, payload, false).to_string()
            })
            .collect();
        ReprMultisigConfig {
            lock_code_hash: cfg.lock_code_hash(),
            sighash_addresses,
            require_first_n: cfg.require_first_n(),
            threshold: cfg.threshold(),
        }
    }
}

impl TryFrom<ReprMultisigConfig> for MultisigConfig {
    type Error = String;
    fn try_from(repr: ReprMultisigConfig) -> Result<Self, Self::Error> {
        let sighash_addresses = repr
            .sighash_addresses
            .into_iter()
            .map(|address_string| {
                Address::from_str(&address_string)
                    .map(|addr| h160_from_slice(addr.payload().args().as_ref(), "address"))?
                    .map_err(|err| format!("invalid address: {address_string} error: {err:?}"))
            })
            .collect::<Result<Vec<_>, String>>()?;
        let multisig_script = MultisigScript::try_from(repr.lock_code_hash.clone())
            .map_err(|_err| format!("invalid lock_code_hash {}", repr.lock_code_hash))?;
        MultisigConfig::new_with(
            multisig_script,
            sighash_addresses,
            repr.require_first_n,
            repr.threshold,
        )
        .map_err(|err| err.to_string())
    }
}
