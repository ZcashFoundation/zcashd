use std::convert::TryFrom;

use proptest::prelude::*;
use zcash_primitives::transaction::{testing::arb_tx, v7::BundleId, TxVersion};
use zcash_protocol::consensus::{BlockHeight, BranchId, NetworkUpgrade, Parameters};

use crate::params::network;
use crate::v7_ffi::{parse_after_header, V7_HEADER};

/// The ZIP 280 NU8 consensus branch id must be known to the Rust side, because every
/// v5, v6, and v7 transaction and every history node carries it once NU8 activates.
#[test]
fn nu8_branch_id_round_trips() {
    assert_eq!(BranchId::try_from(0x42e1_3092u32), Ok(BranchId::Nu8));
    assert_eq!(u32::from(BranchId::Nu8), 0x42e1_3092);

    // NU8 follows NU7, and the network parameters select it from its height on.
    let params = network("regtest", 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 10).unwrap();
    assert_eq!(
        params.activation_height(NetworkUpgrade::Nu8),
        Some(BlockHeight::from(10))
    );
    assert_eq!(
        BranchId::for_height(params.as_ref(), 9.into()),
        BranchId::Nu7
    );
    assert_eq!(
        BranchId::for_height(params.as_ref(), 10.into()),
        BranchId::Nu8
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    /// v7 transactions from Common's strategies (`arb_tx` at NU8 draws its v7 parts from
    /// `arb_v7_fields`) parse through the bridge's `v7::parse` path, write back to the same
    /// bytes, and keep their txid and their `mValuePoolDeltas` entries.
    #[test]
    fn v7_transactions_parse(tx in arb_tx(BranchId::Nu8)) {
        prop_assume!(tx.version() == TxVersion::V7);
        let mut bytes = vec![];
        tx.write(&mut bytes).unwrap();

        let parsed = parse_after_header(V7_HEADER, &bytes[8..]).unwrap();
        prop_assert_eq!(parsed.inner().txid(), tx.txid());
        let mut written = bytes[..8].to_vec();
        parsed.write_after_header(&mut written).unwrap();
        prop_assert_eq!(&written, &bytes);

        let shape = parsed.shape().unwrap();
        let deltas = tx.value_pool_deltas().unwrap();
        let delta = |bundle: BundleId| {
            deltas.iter().find(|d| d.bundle == bundle).map_or(0, |d| d.value.get())
        };
        prop_assert_eq!(shape.transparent_delta, delta(BundleId::TRANSPARENT));
        prop_assert_eq!(shape.coinbase_delta, delta(BundleId::COINBASE));
        prop_assert_eq!(shape.sapling_delta, delta(BundleId::SAPLING));
        prop_assert_eq!(shape.orchard_delta, delta(BundleId::ORCHARD));
        prop_assert_eq!(shape.ironwood_delta, delta(BundleId::IRONWOOD));
        prop_assert_eq!(shape.fee_delta, delta(BundleId::FEE));
        prop_assert_eq!(shape.nsm_delta, delta(BundleId::NSM));
        prop_assert_eq!(shape.is_coinbase, tx.is_coinbase());
        prop_assert_eq!(
            shape.pq_outputs.len(),
            tx.pq_parts().map_or(0, |pq| pq.outputs().len())
        );

        // The bundle accessors carry the Sapling, Orchard and Ironwood entries (nu8-386).
        prop_assert_eq!(parsed.sapling_bundle().unwrap().value_balance_zat(), shape.sapling_delta);
        prop_assert_eq!(parsed.orchard_bundle().unwrap().value_balance_zat(), shape.orchard_delta);
        prop_assert_eq!(parsed.ironwood_bundle().unwrap().value_balance_zat(), shape.ironwood_delta);
    }
}
