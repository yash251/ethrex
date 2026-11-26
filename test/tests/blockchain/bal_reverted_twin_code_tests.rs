//! A contract deployed earlier in an Amsterdam block, whose code bytes a reverted frame
//! later in the block also deployed.
//!
//! On the parallel BAL path every transaction gets a fresh database, and the block access
//! list is the only copy it has of code deployed earlier in the block: the store does not
//! hold it yet. A frame that deploys the same bytes inserts that code hash into the by-hash
//! code cache before the earlier contract is first loaded, so loading the contract from the
//! block access list finds the entry already there. When the frame reverts, the code hashes
//! it inserted are evicted, which removed the contract's only copy: its next code read fell
//! through to the store and failed with "Code metadata not found", and the valid block was
//! answered INVALID. The sequential path keeps the earlier deployment's entry in the cache,
//! so the frame inserts nothing and the revert evicts nothing.

use std::{fs::File, io::BufReader, path::PathBuf, sync::Arc};

use bytes::Bytes;
use ethrex_blockchain::{
    Blockchain, BlockchainOptions,
    payload::{BuildPayloadArgs, create_payload},
};
use ethrex_common::{
    Address, H160, H256, U256,
    evm::calculate_create_address,
    types::{
        Block, BlockHeader, EIP1559Transaction, ELASTICITY_MULTIPLIER, Genesis, GenesisAccount,
        Receipt, Transaction, TxKind, block_access_list::BlockAccessList,
    },
};
use ethrex_l2_rpc::signer::{LocalSigner, Signable, Signer};
use ethrex_storage::{EngineType, Store};
use secp256k1::SecretKey;

const SENDER_PRIVATE_KEY: &str = "850643a0224065ecce3882673c21f56bcf6eef86274cc21cadff15930b59fc8c";
const BLOCK_GAS_LIMIT: u64 = 60_000_000;
const TX_GAS_LIMIT: u64 = 2_000_000;
const MAX_FEE_PER_GAS: u64 = 10_000_000_000;

/// The contract that calls the reverting deployer, then reads the earlier contract.
const PARENT: Address = H160([0xc0; 20]);
/// The contract that deploys the same code, calls the earlier contract, and reverts.
const REVERTING_DEPLOYER: Address = H160([0xd0; 20]);

/// Runtime code that is new in the test block: PUSH4 0xdeadbeef, PUSH1 0, MSTORE,
/// PUSH1 32, PUSH1 0, RETURN.
const RUNTIME: [u8; 13] = [
    0x63, 0xde, 0xad, 0xbe, 0xef, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
];

/// Init code returning [`RUNTIME`]: PUSH13 runtime, PUSH1 0, MSTORE, PUSH1 13, PUSH1 19,
/// RETURN (MSTORE right-aligns the 13 bytes at offset 19).
fn init_code() -> Vec<u8> {
    let mut code = vec![0x6c];
    code.extend_from_slice(&RUNTIME);
    code.extend_from_slice(&[0x60, 0x00, 0x52, 0x60, 0x0d, 0x60, 0x13, 0xf3]);
    code
}

/// CALL `target` with no value, no arguments and all remaining gas, and drop the result.
fn call(target: Address) -> Vec<u8> {
    let mut code = vec![0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x73];
    code.extend_from_slice(target.as_bytes());
    code.extend_from_slice(&[0x5a, 0xf1, 0x50]);
    code
}

/// The reverting deployer: copies its calldata (the init code), CREATE2s it with salt 0,
/// calls `earlier` (its first load in the transaction), then reverts.
fn reverting_deployer_code(earlier: Address) -> Vec<u8> {
    let mut code = vec![
        0x36, 0x5f, 0x5f, 0x37, // CALLDATACOPY(0, 0, CALLDATASIZE)
        0x5f, 0x36, 0x5f, 0x5f, 0xf5, 0x50, // CREATE2(0, 0, CALLDATASIZE, salt 0), POP
    ];
    code.extend(call(earlier));
    code.extend_from_slice(&[0x5f, 0x5f, 0xfd]); // REVERT(0, 0)
    code
}

/// The parent: forwards its calldata to the reverting deployer, then stores
/// EXTCODESIZE(`earlier`) in slot 0 and calls `earlier`.
fn parent_code(earlier: Address) -> Vec<u8> {
    let mut code = vec![
        0x36, 0x5f, 0x5f, 0x37, // CALLDATACOPY(0, 0, CALLDATASIZE)
        0x5f, 0x5f, 0x36, 0x5f, 0x5f, 0x73, // CALL(gas, deployer, 0, 0, CALLDATASIZE, 0, 0)
    ];
    code.extend_from_slice(REVERTING_DEPLOYER.as_bytes());
    code.extend_from_slice(&[0x5a, 0xf1, 0x50]);
    code.push(0x73); // PUSH20 earlier
    code.extend_from_slice(earlier.as_bytes());
    code.extend_from_slice(&[0x3b, 0x5f, 0x55]); // EXTCODESIZE, SSTORE(0, size)
    code.extend(call(earlier));
    code.push(0x00); // STOP
    code
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn signer() -> Signer {
    LocalSigner::new(SecretKey::from_slice(&hex::decode(SENDER_PRIVATE_KEY).unwrap()).unwrap())
        .into()
}

/// The earlier contract: the first transaction of the block deploys it from the sender's
/// nonce 0.
fn earlier_contract() -> Address {
    calculate_create_address(signer().address(), 0)
}

async fn setup_store() -> (Store, u64) {
    let file = File::open(workspace_root().join("fixtures/genesis/l1-bal.json"))
        .expect("open l1-bal genesis");
    let mut genesis: Genesis =
        serde_json::from_reader(BufReader::new(file)).expect("parse l1-bal genesis");
    genesis.gas_limit = BLOCK_GAS_LIMIT;
    let earlier = earlier_contract();
    for (address, code) in [
        (PARENT, parent_code(earlier)),
        (REVERTING_DEPLOYER, reverting_deployer_code(earlier)),
    ] {
        genesis.alloc.insert(
            address,
            GenesisAccount {
                code: Bytes::from(code),
                storage: Default::default(),
                balance: U256::zero(),
                nonce: 1,
            },
        );
    }
    let chain_id = genesis.config.chain_id;
    let mut store = Store::new("store.db", EngineType::InMemory).expect("build in-memory store");
    store
        .add_initial_state(genesis)
        .await
        .expect("add genesis state");
    (store, chain_id)
}

fn blockchain(store: Store, bal_parallel_exec_enabled: bool) -> Blockchain {
    Blockchain::new(
        store,
        BlockchainOptions {
            bal_parallel_exec_enabled,
            // The transactions below pay no priority fee; admission policy is not under test.
            min_tip_wei: 0,
            ..Default::default()
        },
    )
}

async fn transaction(chain_id: u64, nonce: u64, to: TxKind, data: Vec<u8>) -> Transaction {
    let mut tx = Transaction::EIP1559Transaction(EIP1559Transaction {
        chain_id,
        nonce,
        max_priority_fee_per_gas: 0,
        max_fee_per_gas: MAX_FEE_PER_GAS,
        gas_limit: TX_GAS_LIMIT,
        to,
        value: U256::zero(),
        data: Bytes::from(data),
        ..Default::default()
    });
    tx.sign_inplace(&signer()).await.unwrap();
    tx
}

/// Builds, on a store of its own, the block: transaction 0 deploys the earlier contract,
/// transaction 1 calls the parent with the same init code as calldata.
async fn build_block() -> (Block, BlockAccessList, Vec<Receipt>) {
    let (store, chain_id) = setup_store().await;
    let builder = blockchain(store.clone(), true);
    for tx in [
        transaction(chain_id, 0, TxKind::Create, init_code()).await,
        transaction(chain_id, 1, TxKind::Call(PARENT), init_code()).await,
    ] {
        builder
            .add_transaction_to_pool(tx)
            .await
            .expect("transaction enters the pool");
    }
    let parent: BlockHeader = store.get_block_header(0).unwrap().unwrap();
    let args = BuildPayloadArgs {
        parent: parent.hash(),
        timestamp: parent.timestamp + 12,
        fee_recipient: H160::zero(),
        random: H256::zero(),
        withdrawals: Some(Vec::new()),
        beacon_root: Some(H256::zero()),
        slot_number: Some(1),
        version: 1,
        elasticity_multiplier: ELASTICITY_MULTIPLIER,
        gas_ceil: BLOCK_GAS_LIMIT,
    };
    let payload = create_payload(&args, &store, Bytes::new()).unwrap();
    let result = builder.build_payload(payload).unwrap();
    let bal = result
        .block_access_list
        .expect("an Amsterdam block carries a block access list");
    (result.payload, bal, result.receipts)
}

/// The block is valid: the parallel BAL path must import it, and the parent must have read
/// the earlier contract's code size after the reverted frame.
#[tokio::test]
async fn parallel_path_keeps_block_access_list_code_through_a_reverted_twin_deployment() {
    let (block, bal, receipts) = build_block().await;
    assert_eq!(
        block.body.transactions.len(),
        2,
        "both transactions included"
    );
    assert!(
        receipts.iter().all(|receipt| receipt.succeeded),
        "both transactions succeed, got {receipts:?}"
    );
    let earlier = earlier_contract();
    assert!(
        bal.accounts()
            .iter()
            .any(|account| account.address == earlier && !account.code_changes.is_empty()),
        "the block access list carries the earlier contract's deployment"
    );

    let (store, _) = setup_store().await;
    let state_root = block.header.state_root;
    blockchain(store.clone(), true)
        .add_block_pipeline_bal(block, Some(Arc::new(bal)))
        .expect("the parallel path must import the block");
    assert_eq!(
        store
            .get_storage_at_root(state_root, PARENT, H256::zero())
            .unwrap(),
        Some(U256::from(RUNTIME.len())),
        "EXTCODESIZE of the earlier contract after the reverted frame"
    );
}

/// The sequential path agrees on the same block.
#[tokio::test]
async fn sequential_path_imports_the_same_block() {
    let (block, bal, _) = build_block().await;
    let (store, _) = setup_store().await;
    blockchain(store, false)
        .add_block_pipeline_bal(block, Some(Arc::new(bal)))
        .expect("the sequential path imports the block");
}
