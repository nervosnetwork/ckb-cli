//! Single-signature mode of c-sphincs-all-in-one-lock.
mod keystore;
pub use keystore::QuantumAccount;

use ckb_hash::{Blake2b, Blake2bBuilder};
use ckb_sdk::{
    traits::TransactionDependencyProvider,
    types::{ScriptGroup, ScriptId},
    unlock::{fill_witness_lock, reset_witness_lock, ScriptUnlocker, UnlockError},
    Address, AddressPayload, NetworkType,
};
use ckb_types::{
    bytes::Bytes,
    core::{ScriptHashType, TransactionView},
    h256,
    packed::{CellDep, CellOutput, OutPoint, Script, WitnessArgs},
    prelude::*,
};
use getrandom::{rand_core::UnwrapErr, SysRng};
use pkcs8::{der::SecretDocument, EncodePrivateKey, PrivateKeyInfoRef};
use slh_dsa::{signature::Signer, *};
use typenum::Unsigned;

const MAINNET: ScriptId = ScriptId::new_type(h256!(
    "0x302d35982f865ebcbedb9a9360e40530ed32adb8e10b42fbbe70d8312ff7cedf"
));
const TESTNET: ScriptId = ScriptId::new(
    h256!("0x147ecbb5c5127d982ee1362d2c2bb4267803da2eb006d150e88af6caaa0a7eaf"),
    ScriptHashType::Data2,
);

pub fn deployment(network: NetworkType) -> Result<(ScriptId, CellDep), String> {
    let (id, tx_hash) = match network {
        NetworkType::Mainnet => (
            MAINNET,
            h256!("0x4598d00df2f3dc8bc40eee38689a539c94f6cc3720b7a2a6746736daa60f500a"),
        ),
        NetworkType::Testnet => (
            TESTNET,
            h256!("0x631d9a6049fb1fc3790e89d9daf35abe535b5e754cd8c3404319319710f0b106"),
        ),
        _ => {
            return Err(format!(
                "No quantum-resistant lock deployment for {network}"
            ))
        }
    };
    Ok((
        id,
        CellDep::new_builder()
            .out_point(OutPoint::new(tx_hash.pack(), 0))
            .build(),
    ))
}

pub fn script_id(code_hash: &ckb_types::H256) -> Option<ScriptId> {
    [MAINNET, TESTNET]
        .into_iter()
        .find(|id| &id.code_hash == code_hash)
}

pub fn is_quantum_script(lock: &Script) -> bool {
    let id = ScriptId::from(lock);
    (id == MAINNET || id == TESTNET) && lock.args().len() == 32
}

pub fn is_quantum_address(address: &Address, network: NetworkType) -> bool {
    deployment(network).is_ok_and(|(id, _)| {
        let payload = address.payload();
        payload.code_hash(Some(network)) == id.code_hash.pack()
            && payload.hash_type() == id.hash_type
            && payload.args().len() == 32
    })
}

struct Parameter {
    name: &'static str,
    oid: pkcs8::ObjectIdentifier,
    args_flag: u8,
    pubkey_len: usize,
    signature_len: usize,
    generate: fn() -> pkcs8::Result<SecretDocument>,
    decode: fn(PrivateKeyInfoRef) -> pkcs8::Result<Box<dyn SigningKeyBytes>>,
}

trait SigningKeyBytes: Send + Sync {
    fn public_key(&self) -> Vec<u8>;
    fn sign_digest(&self, digest: &[u8; 32]) -> Vec<u8>;
}

impl<P: ParameterSet> SigningKeyBytes for SigningKey<P>
where
    SigningKey<P>: Send + Sync,
{
    fn public_key(&self) -> Vec<u8> {
        self.as_ref().to_vec()
    }

    fn sign_digest(&self, digest: &[u8; 32]) -> Vec<u8> {
        self.sign(digest).to_vec()
    }
}

const fn parameter<P: ParameterSet + 'static>(args_flag: u8) -> Parameter
where
    SigningKey<P>: Send + Sync,
{
    Parameter {
        name: P::NAME,
        oid: P::ALGORITHM_OID,
        args_flag,
        pubkey_len: P::VkLen::USIZE,
        signature_len: P::SigLen::USIZE,
        generate: || SigningKey::<P>::new(&mut UnwrapErr(SysRng)).to_pkcs8_der(),
        decode: |info| Ok(Box::new(SigningKey::<P>::try_from(info)?)),
    }
}

const PARAMETERS: &[Parameter] = &[
    parameter::<Sha2_128f>(0x60),
    parameter::<Sha2_128s>(0x62),
    parameter::<Sha2_192f>(0x64),
    parameter::<Sha2_192s>(0x66),
    parameter::<Sha2_256f>(0x68),
    parameter::<Sha2_256s>(0x6a),
    parameter::<Shake128f>(0x6c),
    parameter::<Shake128s>(0x6e),
    parameter::<Shake192f>(0x70),
    parameter::<Shake192s>(0x72),
    parameter::<Shake256f>(0x74),
    parameter::<Shake256s>(0x76),
];

fn parameter_by_name(name: &str) -> Result<&'static Parameter, String> {
    PARAMETERS
        .iter()
        .find(|p| p.name.eq_ignore_ascii_case(name))
        .ok_or_else(|| format!("Unknown SLH-DSA parameter set: {name}"))
}

pub fn validate_parameter_set(name: &str) -> Result<(), String> {
    parameter_by_name(name).map(|_| ())
}

fn prefix(flag: u8) -> [u8; 5] {
    [0x80, 1, 1, 1, flag]
}

fn script_args(flag: u8, public_key: &[u8]) -> Bytes {
    let mut hash = Blake2bBuilder::new(32)
        .personal(b"ckb-sphincs+-sct")
        .build();
    hash.update(&prefix(flag));
    hash.update(public_key);
    let mut args = [0; 32];
    hash.finalize(&mut args);
    Bytes::copy_from_slice(&args)
}

// Detached signatures in a tx file contain the complete WitnessArgs.lock field.
pub fn validate_lock_field(args: &[u8], field: &[u8]) -> bool {
    PARAMETERS.iter().any(|p| {
        field.len() == 5 + p.pubkey_len + p.signature_len
            && field.starts_with(&prefix(p.args_flag | 1))
            && script_args(p.args_flag, &field[5..5 + p.pubkey_len]).as_ref() == args
    })
}

pub fn address(network: NetworkType, args: &[u8]) -> Result<Address, String> {
    let (id, _) = deployment(network)?;
    let payload = AddressPayload::new_full(
        id.hash_type,
        id.code_hash.pack(),
        Bytes::copy_from_slice(args),
    );
    Ok(Address::new(network, payload, true))
}

pub struct QuantumKey {
    parameter: &'static Parameter,
    key: Box<dyn SigningKeyBytes>,
}

impl QuantumKey {
    fn from_der(der: &SecretDocument) -> Result<Self, String> {
        let info = der
            .decode_msg::<PrivateKeyInfoRef>()
            .map_err(|e| e.to_string())?;
        let parameter = PARAMETERS
            .iter()
            .find(|p| p.oid == info.algorithm.oid)
            .ok_or("Expected an SLH-DSA private key")?;
        let key = (parameter.decode)(info).map_err(|e| e.to_string())?;
        Ok(Self { parameter, key })
    }

    pub fn args(&self) -> Bytes {
        script_args(self.parameter.args_flag, &self.key.public_key())
    }

    pub fn address(&self, network: NetworkType) -> Result<Address, String> {
        address(network, &self.args())
    }

    fn placeholder(&self) -> Bytes {
        let len = 5 + self.parameter.pubkey_len + self.parameter.signature_len;
        Bytes::from(vec![0; len])
    }

    pub fn placeholder_witness(&self) -> WitnessArgs {
        WitnessArgs::new_builder()
            .lock(Some(self.placeholder()).pack())
            .build()
    }

    pub fn sign_group(
        &self,
        tx: &TransactionView,
        inputs: &[(CellOutput, Bytes)],
        indices: &[usize],
    ) -> Result<Bytes, UnlockError> {
        let digest = signing_message(tx, inputs, indices)?;
        let mut field = prefix(self.parameter.args_flag | 1).to_vec();
        field.extend(self.key.public_key());
        field.extend(self.key.sign_digest(&digest));
        Ok(field.into())
    }
}

fn group_witness(tx: &TransactionView, first: usize) -> Result<WitnessArgs, UnlockError> {
    let witness = tx
        .witnesses()
        .get(first)
        .map(|w| w.raw_data())
        .unwrap_or_default();
    if witness.is_empty() {
        Ok(WitnessArgs::default())
    } else {
        WitnessArgs::from_slice(&witness).map_err(|_| UnlockError::InvalidWitnessArgs(first))
    }
}

// CKB_TX_MESSAGE_ALL uses u32 lengths and commits to the serialized BytesOpt
// fields (including their Molecule length when present) of the first witness.
fn signing_message(
    tx: &TransactionView,
    inputs: &[(CellOutput, Bytes)],
    indices: &[usize],
) -> Result<[u8; 32], UnlockError> {
    fn framed(hash: &mut Blake2b, data: &[u8]) {
        hash.update(&(data.len() as u32).to_le_bytes());
        hash.update(data);
    }
    let witness = group_witness(tx, indices[0])?;
    let witnesses = tx.witnesses();
    let mut hash = Blake2bBuilder::new(32)
        .personal(b"ckb-sphincs+-msg")
        .build();
    hash.update(tx.hash().as_slice());
    for (cell, data) in inputs {
        hash.update(cell.as_slice());
        framed(&mut hash, data);
    }
    framed(&mut hash, witness.input_type().as_slice());
    framed(&mut hash, witness.output_type().as_slice());
    for &idx in &indices[1..] {
        if let Some(witness) = witnesses.get(idx) {
            framed(&mut hash, &witness.raw_data());
        }
    }
    for witness in witnesses.into_iter().skip(inputs.len()) {
        framed(&mut hash, &witness.raw_data());
    }
    let mut digest = [0; 32];
    hash.finalize(&mut digest);
    Ok(digest)
}

#[async_trait::async_trait]
impl ScriptUnlocker for QuantumKey {
    fn match_args(&self, args: &[u8]) -> bool {
        self.args().as_ref() == args
    }

    async fn fill_placeholder_witness_async(
        &self,
        tx: &TransactionView,
        group: &ScriptGroup,
        _: &dyn TransactionDependencyProvider,
    ) -> Result<TransactionView, UnlockError> {
        fill_witness_lock(tx, group, self.placeholder())
    }

    async fn unlock_async(
        &self,
        tx: &TransactionView,
        group: &ScriptGroup,
        provider: &dyn TransactionDependencyProvider,
    ) -> Result<TransactionView, UnlockError> {
        let mut inputs = Vec::with_capacity(tx.inputs().len());
        for input in tx.inputs() {
            let point = input.previous_output();
            inputs.push((
                provider.get_cell_async(&point).await?,
                provider.get_cell_data_async(&point).await?,
            ));
        }
        let lock = self.sign_group(tx, &inputs, &group.input_indices)?;
        let tx = reset_witness_lock(tx.clone(), group.input_indices[0])
            .map_err(UnlockError::InvalidWitnessArgs)?;
        fill_witness_lock(&tx, group, lock)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::{
        arg_parser::{ArgParser, HexParser},
        tx_helper::{check_lock_script, TxHelper},
    };
    use ckb_sdk::constants::SIGHASH_TYPE_HASH;
    use ckb_types::{
        core::{ScriptHashType, TransactionBuilder},
        packed::{CellInput, Script},
    };
    use slh_dsa::signature::Verifier;

    fn example_der() -> SecretDocument {
        // Public NIST ACVP SLH-DSA-SHA2-128s sample, tcId 253.
        let raw = HexParser.parse("745cf2c70fbf91630ede5c81ed3d5049b3896316189ee376f241f8c2b08b8ebf291b42f838e0e6c6394b10bd037824ff99251a5c33463d22e78f83535b12e903").unwrap();
        let key = SigningKey::<Sha2_128s>::try_from(raw.as_slice()).unwrap();
        key.to_pkcs8_der().unwrap()
    }

    fn example_key() -> QuantumKey {
        QuantumKey::from_der(&example_der()).unwrap()
    }

    #[test]
    fn quantum_addresses_and_deployments() {
        let key = example_key();
        let args = h256!("0xfd2b1a61ff3aaaa393bb177762feca25e56c1f6dd3ef5190a7b9b11a32cfed08");
        assert_eq!(key.args().as_ref(), args.as_bytes());
        for network in [NetworkType::Mainnet, NetworkType::Testnet] {
            let address: Address = key.address(network).unwrap().to_string().parse().unwrap();
            assert!(is_quantum_address(&address, network));
            let (id, dep) = deployment(network).unwrap();
            let script = ckb_types::packed::Script::from(address.payload());
            assert_eq!(ScriptId::from(&script), id);
            assert_eq!(u32::from(dep.out_point().index()), 0);
            assert_eq!(dep.dep_type(), ckb_types::core::DepType::Code.into());
            assert!(check_lock_script(&script, false, false).is_ok());
            let output = CellOutput::new_builder()
                .capacity(7_300_000_000u64)
                .lock(script.clone())
                .build();
            assert!(crate::utils::other::check_capacity(&output, 0).is_ok());
            assert!(crate::utils::other::check_capacity(&output, 1).is_err());
            let wrong_type = script
                .clone()
                .as_builder()
                .hash_type(ScriptHashType::Data)
                .build();
            assert!(check_lock_script(&wrong_type, true, false).is_err());
            let wrong_args = script
                .as_builder()
                .args([0u8; 20].as_slice().pack())
                .build();
            assert!(check_lock_script(&wrong_args, true, false).is_err());
        }
        assert!(!is_quantum_address(
            &key.address(NetworkType::Testnet).unwrap(),
            NetworkType::Mainnet
        ));
        assert!(key.address(NetworkType::Dev).is_err());
    }

    #[test]
    fn quantum_cli_arguments() {
        use crate::subcommands::{AccountSubCommand, TxSubCommand, WalletSubCommand};
        use crate::utils::arg_parser::AccountId;
        let matches = AccountSubCommand::subcommand("account")
            .try_get_matches_from(["account", "new-quantum"])
            .unwrap();
        let new = matches.subcommand_matches("new-quantum").unwrap();
        assert_eq!(new.value_of("parameter-set"), Some("SLH-DSA-SHA2-128s"));
        for (name, valid) in [("SLH-DSA-SHAKE-256f", true), ("unknown", false)] {
            assert_eq!(
                AccountSubCommand::subcommand("account")
                    .try_get_matches_from(["account", "new-quantum", "--parameter-set", name])
                    .is_ok(),
                valid
            );
        }
        let key = example_key();
        let arg = format!("0x{}", faster_hex::hex_string(&key.args()));
        let address = key.address(NetworkType::Mainnet).unwrap().to_string();
        assert_eq!(
            AccountId::lock_arg(&arg),
            AccountId::parse(&address, Some(NetworkType::Mainnet))
        );
        assert!(AccountId::parse(&address, Some(NetworkType::Testnet)).is_err());
        for cmd in ["quantum-address", "update", "remove"] {
            AccountSubCommand::subcommand("account")
                .try_get_matches_from(["account", cmd, "--lock-arg", &arg])
                .unwrap();
        }
        WalletSubCommand::subcommand()
            .try_get_matches_from(["wallet", "get-capacity", "--lock-arg", &arg])
            .unwrap();
        for args in [
            vec![
                "add-output",
                "--to-quantum-address",
                &address,
                "--capacity",
                "73",
            ],
            vec!["sign-inputs", "--from-account", &arg],
        ] {
            TxSubCommand::subcommand("tx")
                .try_get_matches_from(
                    std::iter::once("tx")
                        .chain(args)
                        .chain(["--tx-file", "transaction.json"]),
                )
                .unwrap();
        }
        WalletSubCommand::subcommand()
            .try_get_matches_from([
                "wallet",
                "transfer",
                "--from-account",
                &address,
                "--to-address",
                &address,
                "--capacity",
                "73",
            ])
            .unwrap();
    }

    #[test]
    fn quantum_sign_mixed_transaction() {
        use ckb_signer::{KeyStore, ScryptType};
        let dir = tempfile::tempdir().unwrap();
        let store =
            KeyStore::from_dir(dir.path().into(), ScryptType::Custom { log_n: 4, p: 1 }).unwrap();
        let account = QuantumAccount::import(&store, &example_der(), b"test").unwrap();
        let path = QuantumAccount::path(store.keys_dir(), &account.lock_arg).unwrap();
        let (_, key) = QuantumAccount::read(&path, &account.lock_arg)
            .unwrap()
            .decrypt(b"test")
            .unwrap();
        let script = Script::from(key.address(NetworkType::Mainnet).unwrap().payload());
        let secp = Script::new_builder()
            .code_hash(SIGHASH_TYPE_HASH.pack())
            .hash_type(ScriptHashType::Type)
            .args([0u8; 20].as_slice().pack())
            .build();
        let cells = [
            (secp, &b"foreign data"[..]),
            (script.clone(), &b""[..]),
            (script, &b"group data"[..]),
        ]
        .into_iter()
        .enumerate()
        .map(|(i, (lock, data))| {
            (
                CellOutput::new_builder()
                    .capacity(20_000_000_000u64 + i as u64)
                    .lock(lock)
                    .build(),
                Bytes::from_static(data),
            )
        })
        .collect::<Vec<_>>();
        let first = WitnessArgs::new_builder()
            .input_type(Some(Bytes::from_static(b"in")).pack())
            .output_type(Some(Bytes::new()).pack())
            .build();
        let tx = TransactionBuilder::default()
            .cell_dep(deployment(NetworkType::Mainnet).unwrap().1)
            .inputs((0..3).map(|i| CellInput::new(OutPoint::new(Default::default(), i), 0)))
            .witness(b"foreign witness".as_slice().pack())
            .witness(first.as_bytes().pack())
            .witness(b"group witness".as_slice().pack())
            .witness(b"extra".as_slice().pack())
            .build();

        // Digest of the independently serialized CKB_TX_MESSAGE_ALL stream.
        let expected = h256!("0x494bfa20074612ed91588c380fd5ed96d6c719f41e8c61633dded93a62b74b7b");
        assert_eq!(
            &signing_message(&tx, &cells, &[1, 2]).unwrap(),
            expected.as_bytes()
        );

        let mut helper = TxHelper::new(tx.clone());
        let mut signatures = helper
            .sign_quantum_inputs(
                &key,
                NetworkType::Mainnet,
                |point| Ok(cells[u32::from(point.index()) as usize].clone()),
                false,
            )
            .unwrap();
        let field = signatures.remove(&key.args()).unwrap();
        assert!(signatures.is_empty());
        assert_eq!(field.len(), 5 + 32 + 7856);
        assert_eq!(&field[..5], &[0x80, 1, 1, 1, 0x63]);
        assert_eq!(key.placeholder().len(), field.len());
        let public_key = VerifyingKey::<Sha2_128s>::try_from(&field[5..37]).unwrap();
        let signature = Signature::<Sha2_128s>::try_from(&field[37..]).unwrap();
        public_key.verify(expected.as_bytes(), &signature).unwrap();
        assert!(helper
            .add_signature(key.args(), field.slice(..field.len() - 1))
            .is_err());
        assert!(helper
            .add_signature(Bytes::from(vec![0; 32]), field.clone())
            .is_err());
        helper.add_signature(key.args(), field.clone()).unwrap();
        let repr = crate::subcommands::tx::ReprTxHelper::new(helper, NetworkType::Mainnet);
        let serialized = serde_json::to_vec(&repr).unwrap();
        let repr: crate::subcommands::tx::ReprTxHelper =
            serde_json::from_slice(&serialized).unwrap();
        let helper = TxHelper::try_from(repr).unwrap();
        let signed = helper
            .build_tx(
                |point, _| Ok(cells[u32::from(point.index()) as usize].0.clone()),
                true,
            )
            .unwrap();
        let witness =
            WitnessArgs::from_slice(&signed.witnesses().get(1).unwrap().raw_data()).unwrap();
        assert_eq!(witness.lock().to_opt().unwrap().raw_data(), field);
        assert_eq!(witness.input_type(), first.input_type());
        assert_eq!(witness.output_type(), first.output_type());
        let mut group = ScriptGroup::from_lock_script(&cells[1].0.lock());
        group.input_indices = vec![1, 2];
        let mut provider =
            ckb_sdk::traits::offchain_impls::OffchainTransactionDependencyProvider::default();
        for (i, cell) in cells.iter().enumerate() {
            provider
                .cells
                .insert((Default::default(), i as u32), cell.clone());
        }
        let placeholder_tx = key
            .fill_placeholder_witness(&tx, &group, &provider)
            .unwrap();
        assert_eq!(
            placeholder_tx.witnesses().get(1).unwrap().len(),
            signed.witnesses().get(1).unwrap().len()
        );
        let wallet_tx = key.unlock(&placeholder_tx, &group, &provider).unwrap();
        assert_eq!(wallet_tx.data().as_slice(), signed.data().as_slice());
        assert_eq!(signed.witnesses().get(0), tx.witnesses().get(0));
        assert_eq!(signed.witnesses().get(2), tx.witnesses().get(2));
        assert_eq!(signed.witnesses().get(3), tx.witnesses().get(3));
        assert_eq!(
            &signing_message(&signed, &cells, &[1, 2]).unwrap(),
            expected.as_bytes()
        );
    }
}
