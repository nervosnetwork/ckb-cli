use ckb_sdk::{
    constants::{MultisigScript, GENESIS_BLOCK_HASH_MAINNET, GENESIS_BLOCK_HASH_TESTNET},
    traits::DefaultCellDepResolver,
    NetworkType,
};
use ckb_types::{
    core::{BlockView, HeaderView},
    packed::CellDep,
    prelude::*,
};

#[allow(dead_code)]
#[derive(Clone)]
pub struct GenesisInfo {
    pub cell_dep_resolver: DefaultCellDepResolver,
    pub genesis_header: HeaderView,
}

impl GenesisInfo {
    pub fn from_block(block: &BlockView) -> Result<GenesisInfo, String> {
        let mut cell_dep_resolver =
            DefaultCellDepResolver::from_genesis(block).map_err(|err| err.to_string())?;
        let network = if block.hash() == GENESIS_BLOCK_HASH_MAINNET.pack() {
            Some(NetworkType::Mainnet)
        } else if block.hash() == GENESIS_BLOCK_HASH_TESTNET.pack() {
            Some(NetworkType::Testnet)
        } else {
            None
        };
        if let Some(network) = network {
            let (id, dep) = super::quantum::deployment(network)?;
            cell_dep_resolver.insert(id, dep, "quantum-resistant-lock".into());
        }
        let genesis_header = block.header();
        Ok(GenesisInfo {
            cell_dep_resolver,
            genesis_header,
        })
    }

    pub fn sighash_dep(&self) -> CellDep {
        self.cell_dep_resolver.sighash_dep().unwrap().0.clone()
    }
    pub fn multisig_dep(&self, multisig_script: MultisigScript) -> CellDep {
        self.cell_dep_resolver
            .multisig_dep(multisig_script)
            .unwrap()
            .0
            .clone()
    }
    pub fn dao_dep(&self) -> CellDep {
        self.cell_dep_resolver.dao_dep().unwrap().0.clone()
    }
}
