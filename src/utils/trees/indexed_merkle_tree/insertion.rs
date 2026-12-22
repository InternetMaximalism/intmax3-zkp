use crate::utils::{
    leafable_hasher::{LeafableHasher as _, PoseidonLeafableHasher},
    trees::error::{IndexedMerkleTreeError, MerkleProofError},
};
use plonky2::{
    field::{extension::Extendable, types::Field},
    hash::hash_types::RichField,
    iop::{
        target::{BoolTarget, Target},
        witness::WitnessWrite,
    },
    plonk::{
        circuit_builder::CircuitBuilder,
        config::{AlgebraicHasher, GenericConfig},
    },
};
use serde::{Deserialize, Serialize};

use crate::{
    ethereum_types::{
        u32limb_trait::U32LimbTargetTrait as _,
        u256::{U256, U256Target},
    },
    utils::{
        leafable::{Leafable, LeafableTarget},
        poseidon_hash_out::{PoseidonHashOut, PoseidonHashOutTarget},
    },
};

use super::{
    IndexedMerkleProof, IndexedMerkleProofTarget, IndexedMerkleTree,
    leaf::{IndexedMerkleLeaf, IndexedMerkleLeafTarget},
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IndexedInsertionProof {
    pub index: u64,
    pub low_leaf_proof: IndexedMerkleProof,
    pub leaf_proof: IndexedMerkleProof,
    pub low_leaf_index: u64,
    pub prev_low_leaf: IndexedMerkleLeaf,
    /// Opening, against the root before the insertion, of the occupied leaf at `index - 1`:
    /// its hash and its Merkle path. See [`IndexedInsertionProof::get_new_root`].
    pub prev_leaf_hash: PoseidonHashOut,
    pub prev_leaf_proof: IndexedMerkleProof,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IndexedInsertionProofTarget {
    pub index: Target,
    pub low_leaf_proof: IndexedMerkleProofTarget,
    pub leaf_proof: IndexedMerkleProofTarget,
    pub low_leaf_index: Target,
    pub prev_low_leaf: IndexedMerkleLeafTarget,
    pub prev_leaf_hash: PoseidonHashOutTarget,
    pub prev_leaf_proof: IndexedMerkleProofTarget,
}

impl IndexedMerkleTree {
    pub fn insert(&mut self, key: U256, value: u64) -> Result<(), IndexedMerkleTreeError> {
        let index = self.0.leaves().len() as u64;
        let low_index = self.low_index(key)?;
        let prev_low_leaf = self.0.get_leaf(low_index);
        let new_low_leaf = IndexedMerkleLeaf {
            next_index: index,
            next_key: key,
            ..prev_low_leaf
        };
        let leaf = IndexedMerkleLeaf {
            next_index: prev_low_leaf.next_index,
            key,
            next_key: prev_low_leaf.next_key,
            value,
        };
        self.0.update(low_index, new_low_leaf)?;
        self.0.push(leaf);
        Ok(())
    }

    pub fn prove_and_insert(
        &mut self,
        key: U256,
        value: u64,
    ) -> Result<IndexedInsertionProof, IndexedMerkleTreeError> {
        let index = self.0.leaves().len() as u64;
        let low_index = self.low_index(key)?;
        let prev_low_leaf = self.0.get_leaf(low_index);
        let new_low_leaf = IndexedMerkleLeaf {
            next_index: index,
            next_key: key,
            ..prev_low_leaf
        };
        let leaf = IndexedMerkleLeaf {
            next_index: prev_low_leaf.next_index,
            key,
            next_key: prev_low_leaf.next_key,
            value,
        };
        let low_leaf_proof = self.0.prove(low_index);
        // The sentinel occupies index 0, so `index >= 1` and `index - 1` is the last leaf.
        let prev_leaf_hash = self.0.get_leaf(index - 1).hash();
        let prev_leaf_proof = self.0.prove(index - 1);
        self.0.update(low_index, new_low_leaf)?;
        self.0.push(leaf);
        let leaf_proof = self.0.prove(index);
        Ok(IndexedInsertionProof {
            index,
            low_leaf_proof,
            leaf_proof,
            low_leaf_index: low_index,
            prev_low_leaf,
            prev_leaf_hash,
            prev_leaf_proof,
        })
    }

    pub fn prove_dummy(&self) -> IndexedInsertionProof {
        let dummy_low_index = 0;
        let prev_low_leaf = self.0.get_leaf(dummy_low_index);
        let dummy_proof = self.0.prove(dummy_low_index);
        IndexedInsertionProof {
            index: 0,
            low_leaf_proof: dummy_proof.clone(),
            leaf_proof: dummy_proof.clone(),
            low_leaf_index: dummy_low_index,
            prev_low_leaf,
            prev_leaf_hash: PoseidonHashOut::default(),
            prev_leaf_proof: dummy_proof,
        }
    }
}

impl IndexedInsertionProof {
    pub fn dummy(height: usize) -> Self {
        Self {
            index: 0,
            low_leaf_proof: IndexedMerkleProof::dummy(height),
            leaf_proof: IndexedMerkleProof::dummy(height),
            low_leaf_index: 0,
            prev_low_leaf: IndexedMerkleLeaf::default(),
            prev_leaf_hash: PoseidonHashOut::default(),
            prev_leaf_proof: IndexedMerkleProof::dummy(height),
        }
    }

    /// The root after inserting `(key, value)` into the tree with root `prev_root`.
    ///
    /// APPEND ORDER: the new leaf must go to the first empty index. Besides "the leaf at `index`
    /// is empty", the proof opens the leaf at `index - 1` and requires it occupied. A tree that
    /// starts as the sentinel alone and only grows through this check keeps its occupied leaves
    /// in a prefix `[0, n)`: an empty leaf at `index` gives `index >= n`, an occupied leaf at
    /// `index - 1` gives `index <= n`, so `index == n` and the prefix becomes `[0, n + 1)`.
    /// Without it a prover could insert at any empty index and reach a root that the
    /// append-only client tree (`IndexedMerkleTree`) can never reproduce, which would leave the
    /// owner of that state unable to build further insertion proofs.
    pub fn get_new_root(
        &self,
        key: U256,
        value: u64,
        prev_root: PoseidonHashOut,
    ) -> Result<PoseidonHashOut, IndexedMerkleTreeError> {
        if self.prev_low_leaf.key >= key {
            return Err(IndexedMerkleTreeError::KeyNotLowerBounded(format!(
                "key: {}, prev_low_leaf.key: {}",
                key, self.prev_low_leaf.key
            )));
        }

        if !(key < self.prev_low_leaf.next_key || self.prev_low_leaf.next_key == U256::default()) {
            return Err(IndexedMerkleTreeError::KeyNotUpperBounded(format!(
                "key: {}, prev_low_leaf.next_key: {}",
                key, self.prev_low_leaf.next_key
            )));
        }

        self.low_leaf_proof
            .verify(&self.prev_low_leaf, self.low_leaf_index, prev_root)?;

        let new_low_leaf = IndexedMerkleLeaf {
            next_index: self.index,
            next_key: key,
            ..self.prev_low_leaf
        };
        let temp_root = self
            .low_leaf_proof
            .get_root(&new_low_leaf, self.low_leaf_index);

        self.leaf_proof.verify(
            &<IndexedMerkleLeaf as Leafable>::empty_leaf(),
            self.index,
            temp_root,
        )?;

        let append_error = |reason: &str| {
            IndexedMerkleTreeError::MerkleProofError(MerkleProofError::VerificationFailed(format!(
                "insertion at index {} is not an append: {reason}",
                self.index
            )))
        };
        let prev_index = self
            .index
            .checked_sub(1)
            .ok_or_else(|| append_error("index 0 holds the sentinel"))?;
        if self.prev_leaf_hash == <IndexedMerkleLeaf as Leafable>::empty_leaf().hash() {
            return Err(append_error("the leaf before it is empty"));
        }
        // `leaf_proof.verify` above bounded `index`, hence `prev_index`, by its own height.
        if self.prev_leaf_proof.0.siblings.len() != self.leaf_proof.0.siblings.len() {
            return Err(append_error("the opening before it has another height"));
        }
        let mut prev_leaf_root = self.prev_leaf_hash;
        for (level, sibling) in self.prev_leaf_proof.0.siblings.iter().enumerate() {
            prev_leaf_root = if (prev_index >> level) & 1 == 1 {
                PoseidonLeafableHasher::two_to_one(*sibling, prev_leaf_root)
            } else {
                PoseidonLeafableHasher::two_to_one(prev_leaf_root, *sibling)
            };
        }
        if prev_leaf_root != prev_root {
            return Err(append_error("the leaf before it is not opened"));
        }

        let leaf = IndexedMerkleLeaf {
            next_index: self.prev_low_leaf.next_index,
            key,
            next_key: self.prev_low_leaf.next_key,
            value,
        };
        Ok(self.leaf_proof.get_root(&leaf, self.index))
    }

    pub fn conditional_get_new_root(
        &self,
        condition: bool,
        key: U256,
        value: u64,
        prev_root: PoseidonHashOut,
    ) -> Result<PoseidonHashOut, IndexedMerkleTreeError> {
        if condition {
            self.get_new_root(key, value, prev_root)
        } else {
            Ok(prev_root)
        }
    }

    pub fn verify(
        &self,
        key: U256,
        value: u64,
        prev_root: PoseidonHashOut, // merkle root before insertion
        new_root: PoseidonHashOut,  // merkle root after insertion
    ) -> Result<(), IndexedMerkleTreeError> {
        let expected_new_root = self.get_new_root(key, value, prev_root)?;
        if new_root != expected_new_root {
            return Err(IndexedMerkleTreeError::NewRootMismatch {
                expected: expected_new_root.to_string(),
                actual: new_root.to_string(),
            });
        }
        Ok(())
    }
}

impl IndexedInsertionProofTarget {
    pub fn new<F: RichField + Extendable<D>, const D: usize>(
        builder: &mut CircuitBuilder<F, D>,
        height: usize,
        is_checked: bool,
    ) -> Self {
        Self {
            index: builder.add_virtual_target(),
            low_leaf_proof: IndexedMerkleProofTarget::new(builder, height),
            leaf_proof: IndexedMerkleProofTarget::new(builder, height),
            low_leaf_index: builder.add_virtual_target(),
            prev_low_leaf: IndexedMerkleLeafTarget::new(builder, is_checked),
            prev_leaf_hash: PoseidonHashOutTarget::new(builder),
            prev_leaf_proof: IndexedMerkleProofTarget::new(builder, height),
        }
    }

    pub fn constant<F: RichField + Extendable<D>, const D: usize>(
        builder: &mut CircuitBuilder<F, D>,
        value: &IndexedInsertionProof,
    ) -> Self {
        Self {
            index: builder.constant(F::from_canonical_u64(value.index)),
            low_leaf_proof: IndexedMerkleProofTarget::constant(builder, &value.low_leaf_proof),
            leaf_proof: IndexedMerkleProofTarget::constant(builder, &value.leaf_proof),
            low_leaf_index: builder.constant(F::from_canonical_u64(value.low_leaf_index)),
            prev_low_leaf: IndexedMerkleLeafTarget::constant(builder, &value.prev_low_leaf),
            prev_leaf_hash: PoseidonHashOutTarget::constant(builder, value.prev_leaf_hash),
            prev_leaf_proof: IndexedMerkleProofTarget::constant(builder, &value.prev_leaf_proof),
        }
    }

    pub fn set_witness<F: Field, W: WitnessWrite<F>>(
        &self,
        witness: &mut W,
        value: &IndexedInsertionProof,
    ) {
        witness.set_target(self.index, F::from_canonical_u64(value.index));
        self.low_leaf_proof
            .set_witness(witness, &value.low_leaf_proof);
        self.leaf_proof.set_witness(witness, &value.leaf_proof);
        witness.set_target(
            self.low_leaf_index,
            F::from_canonical_u64(value.low_leaf_index),
        );
        self.prev_low_leaf
            .set_witness(witness, &value.prev_low_leaf);
        self.prev_leaf_hash
            .set_witness(witness, value.prev_leaf_hash);
        self.prev_leaf_proof
            .set_witness(witness, &value.prev_leaf_proof);
    }

    pub fn verify<
        F: RichField + Extendable<D>,
        C: GenericConfig<D, F = F> + 'static,
        const D: usize,
    >(
        &self,
        builder: &mut CircuitBuilder<F, D>,
        key: U256Target,
        value: Target,
        prev_root: PoseidonHashOutTarget,
        new_root: PoseidonHashOutTarget,
    ) where
        <C as GenericConfig<D>>::Hasher: AlgebraicHasher<F>,
    {
        let expected_new_root = self.get_new_root::<F, C, D>(builder, key, value, prev_root);
        expected_new_root.connect(builder, new_root);
    }

    pub fn get_new_root<
        F: RichField + Extendable<D>,
        C: GenericConfig<D, F = F> + 'static,
        const D: usize,
    >(
        &self,
        builder: &mut CircuitBuilder<F, D>,
        key: U256Target,
        value: Target,
        prev_root: PoseidonHashOutTarget,
    ) -> PoseidonHashOutTarget
    where
        <C as GenericConfig<D>>::Hasher: AlgebraicHasher<F>,
    {
        // assert self.prev_low_leaf.key < key
        let is_key_lower_bounded = self.prev_low_leaf.key.is_lt(builder, &key);
        builder.assert_one(is_key_lower_bounded.target);
        // assert key < self.prev_low_leaf.next_key || self.prev_low_leaf.next_key ==
        // U256::default()
        let is_key_upper_bounded = key.is_lt(builder, &self.prev_low_leaf.next_key);
        let is_next_key_zero = self.prev_low_leaf.next_key.is_zero::<F, D, U256>(builder);
        let is_key_upper_bounded_or_next_key_zero =
            builder.or(is_key_upper_bounded, is_next_key_zero);
        builder.assert_one(is_key_upper_bounded_or_next_key_zero.target);

        self.low_leaf_proof.verify::<F, C, D>(
            builder,
            &self.prev_low_leaf,
            self.low_leaf_index,
            prev_root,
        );
        let new_low_leaf = IndexedMerkleLeafTarget {
            next_index: self.index,
            next_key: key,
            ..self.prev_low_leaf
        };
        let temp_root =
            self.low_leaf_proof
                .get_root::<F, C, D>(builder, &new_low_leaf, self.low_leaf_index);
        let empty_leaf = <IndexedMerkleLeafTarget as LeafableTarget>::empty_leaf(builder);
        self.leaf_proof
            .verify::<F, C, D>(builder, &empty_leaf, self.index, temp_root);

        // APPEND ORDER (see the native `get_new_root`): the leaf at `index - 1` is occupied in
        // `prev_root`. `index == 0` has no satisfying witness: `index - 1` wraps to `p - 1`,
        // which `split_le` cannot decompose into `height` bits. Only the leaf hash is opened,
        // "occupied" being "hashes differently from the empty leaf".
        let one = builder.one();
        let prev_index = builder.sub(self.index, one);
        let prev_index_bits = builder.split_le(prev_index, self.prev_leaf_proof.0.height());
        let mut prev_leaf_root = self.prev_leaf_hash;
        for (bit, sibling) in prev_index_bits.iter().zip(&self.prev_leaf_proof.0.siblings) {
            prev_leaf_root =
                PoseidonHashOutTarget::two_to_one_swapped(builder, prev_leaf_root, *sibling, *bit);
        }
        prev_leaf_root.connect(builder, prev_root);
        let empty_leaf_hash = PoseidonHashOutTarget::constant(
            builder,
            <IndexedMerkleLeaf as Leafable>::empty_leaf().hash(),
        );
        let prev_leaf_is_empty = self.prev_leaf_hash.is_equal(builder, &empty_leaf_hash);
        builder.assert_zero(prev_leaf_is_empty.target);

        let leaf = IndexedMerkleLeafTarget {
            next_index: self.prev_low_leaf.next_index,
            key,
            next_key: self.prev_low_leaf.next_key,
            value,
        };
        self.leaf_proof
            .get_root::<F, C, D>(builder, &leaf, self.index)
    }

    /// Unlike [`Self::get_new_root`] this does NOT constrain append order (`prev_leaf_hash` /
    /// `prev_leaf_proof` stay unconstrained). Use it only for a tree that lives inside one
    /// proof and whose root is discarded, where the index of a leaf has no meaning (the
    /// sig-cluster key distinctness chains). A tree whose root is carried in state must use
    /// [`Self::get_new_root`].
    pub fn conditional_get_new_root<
        F: RichField + Extendable<D>,
        C: GenericConfig<D, F = F> + 'static,
        const D: usize,
    >(
        &self,
        builder: &mut CircuitBuilder<F, D>,
        condition: BoolTarget,
        key: U256Target,
        value: Target,
        prev_root: PoseidonHashOutTarget,
    ) -> PoseidonHashOutTarget
    where
        <C as GenericConfig<D>>::Hasher: AlgebraicHasher<F>,
    {
        let one = builder.one();
        // assert self.prev_low_leaf.key < key
        let is_key_lower_bounded = self.prev_low_leaf.key.is_lt(builder, &key);
        builder.conditional_assert_eq(condition.target, is_key_lower_bounded.target, one);
        // assert key < self.prev_low_leaf.next_key || self.prev_low_leaf.next_key ==
        // U256::default()
        let is_key_upper_bounded = key.is_lt(builder, &self.prev_low_leaf.next_key);
        let is_next_key_zero = self.prev_low_leaf.next_key.is_zero::<F, D, U256>(builder);
        let is_key_upper_bounded_or_next_key_zero =
            builder.or(is_key_upper_bounded, is_next_key_zero);
        builder.conditional_assert_eq(
            condition.target,
            is_key_upper_bounded_or_next_key_zero.target,
            one,
        );
        self.low_leaf_proof.conditional_verify::<F, C, D>(
            builder,
            condition,
            &self.prev_low_leaf,
            self.low_leaf_index,
            prev_root,
        );
        let new_low_leaf = IndexedMerkleLeafTarget {
            next_index: self.index,
            next_key: key,
            ..self.prev_low_leaf
        };
        let temp_root =
            self.low_leaf_proof
                .get_root::<F, C, D>(builder, &new_low_leaf, self.low_leaf_index);
        let empty_leaf = <IndexedMerkleLeafTarget as LeafableTarget>::empty_leaf(builder);
        self.leaf_proof.conditional_verify::<F, C, D>(
            builder,
            condition,
            &empty_leaf,
            self.index,
            temp_root,
        );
        let leaf = IndexedMerkleLeafTarget {
            next_index: self.prev_low_leaf.next_index,
            key,
            next_key: self.prev_low_leaf.next_key,
            value,
        };
        let new_root = self
            .leaf_proof
            .get_root::<F, C, D>(builder, &leaf, self.index);
        PoseidonHashOutTarget::select(builder, condition, new_root, prev_root)
    }
}

#[cfg(test)]
mod tests {
    use plonky2::{
        field::{goldilocks_field::GoldilocksField, types::Field},
        iop::witness::PartialWitness,
        plonk::{
            circuit_builder::CircuitBuilder, circuit_data::CircuitConfig,
            config::PoseidonGoldilocksConfig,
        },
    };
    use rand::Rng;

    use crate::{
        ethereum_types::{
            u32limb_trait::U32LimbTargetTrait,
            u256::{U256, U256Target},
        },
        utils::poseidon_hash_out::PoseidonHashOutTarget,
    };

    use super::{IndexedInsertionProofTarget, IndexedMerkleTree};

    type F = GoldilocksField;
    const D: usize = 2;
    type C = PoseidonGoldilocksConfig;

    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn test_indexed_merkle_tree_insertion() {
        let height = 40;
        let mut tree = IndexedMerkleTree::new(height);
        let rng = &mut rand::thread_rng();
        let mut info = vec![];
        for _ in 0..10 {
            let key = U256::rand(rng);
            let value: u64 = rng.r#gen();
            let prev_root = tree.0.get_root();
            let proof = tree.prove_and_insert(key, value).unwrap();
            let new_root = tree.0.get_root();
            proof.verify(key, value, prev_root, new_root).unwrap();
            info.push((key, value, prev_root, new_root, proof));
        }

        let mut builder = CircuitBuilder::<F, D>::new(CircuitConfig::default());
        for (key, value, prev_root, new_root, proof) in info {
            let key_t = U256Target::constant(&mut builder, key);
            let value_t = builder.constant(F::from_canonical_u64(value));
            let prev_root_t = PoseidonHashOutTarget::constant(&mut builder, prev_root);
            let new_root_t = PoseidonHashOutTarget::constant(&mut builder, new_root);
            let proof_t = IndexedInsertionProofTarget::constant(&mut builder, &proof);
            proof_t.verify::<F, C, D>(&mut builder, key_t, value_t, prev_root_t, new_root_t);
        }
        let circuit = builder.build::<C>();
        let _ = circuit.prove(PartialWitness::new()).unwrap();
    }

    // Reproduction of the close/cancel A5 distinctness usage: chain
    // `conditional_get_new_root` over MAX slots, inserting `active` real keys then padding the
    // rest with `prove_dummy` (condition = false). Mirrors `fill_witness`.
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn test_chained_conditional_insertion_with_dummy_padding() {
        use plonky2::{
            iop::{target::BoolTarget, witness::WitnessWrite as _},
            plonk::circuit_data::CircuitConfig,
        };

        const MAX: usize = 16;
        let active = 16usize;
        let height = 5usize;

        let mut builder =
            CircuitBuilder::<F, D>::new(CircuitConfig::standard_recursion_zk_config());
        let proof_ts: Vec<IndexedInsertionProofTarget> = (0..MAX)
            .map(|_| IndexedInsertionProofTarget::new::<F, D>(&mut builder, height, true))
            .collect();
        let key_ts: Vec<U256Target> = (0..MAX)
            .map(|_| U256Target::new(&mut builder, true))
            .collect();
        let active_ts: Vec<BoolTarget> = (0..MAX)
            .map(|_| builder.add_virtual_bool_target_safe())
            .collect();
        let value_t = builder.one();
        let empty_root = super::IndexedMerkleTree::new(height).get_root();
        let mut root = PoseidonHashOutTarget::constant(&mut builder, empty_root);
        for i in 0..MAX {
            root =
                proof_ts[i].get_new_root::<F, C, D>(&mut builder, key_ts[i].clone(), value_t, root);
        }
        let circuit = builder.build::<C>();

        // Witness: distinct keys for active slots, 0 for padding.
        let keys: Vec<U256> = (0..MAX)
            .map(|i| {
                if i < active {
                    U256::from((i as u32) + 100)
                } else {
                    U256::default()
                }
            })
            .collect();
        let mut pw = PartialWitness::new();
        let mut tree = super::IndexedMerkleTree::new(height);
        for i in 0..MAX {
            key_ts[i].set_witness(&mut pw, keys[i]);
            pw.set_bool_target(active_ts[i], i < active).unwrap();
            let proof = if i < active {
                // value MUST match the circuit-side `value_t = builder.one()`; the leaf hash folds
                // `value`, so any other value desyncs the witnessed root from the recomputed root.
                tree.prove_and_insert(keys[i], 1).unwrap()
            } else {
                tree.prove_dummy()
            };
            proof_ts[i].set_witness(&mut pw, &proof);
        }
        circuit
            .prove(pw)
            .expect("chained conditional insertion with dummy padding must prove");
    }

    /// IN-CIRCUIT A5 soundness lock: a key already in the tree CANNOT be re-inserted, even with a
    /// hand-crafted witness that BYPASSES the native `prove_and_insert` guard. This is the property
    /// the close/cancel distinctness chain relies on — verified here at the gadget level so a
    /// regression in the in-circuit bounds / Merkle-verify is caught independently of the native
    /// guard. Two chained inserts of the SAME key K: step 0 inserts K honestly; step 1 re-inserts K
    /// with a FORGED proof (reuse step 0's stale sentinel proof, asserting K is still absent).
    /// Against the chained `prev_root` that already contains K, the in-circuit low-leaf Merkle
    /// verify cannot hold (Poseidon binding) ⇒ the proof is UNSATISFIABLE.
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn test_duplicate_key_reinsertion_is_unprovable_in_circuit() {
        use plonky2::plonk::circuit_data::CircuitConfig;
        use std::panic::{AssertUnwindSafe, catch_unwind};

        let height = 5usize;
        let k = U256::from(100u32);

        let mut builder =
            CircuitBuilder::<F, D>::new(CircuitConfig::standard_recursion_zk_config());
        let p0 = IndexedInsertionProofTarget::new::<F, D>(&mut builder, height, true);
        let p1 = IndexedInsertionProofTarget::new::<F, D>(&mut builder, height, true);
        let key0 = U256Target::new(&mut builder, true);
        let key1 = U256Target::new(&mut builder, true);
        let value_t = builder.one();
        let empty_root = super::IndexedMerkleTree::new(height).get_root();
        let root0 = PoseidonHashOutTarget::constant(&mut builder, empty_root);
        let root1 = p0.get_new_root::<F, C, D>(&mut builder, key0.clone(), value_t, root0);
        let _root2 = p1.get_new_root::<F, C, D>(&mut builder, key1.clone(), value_t, root1);
        let circuit = builder.build::<C>();

        let mut pw = PartialWitness::new();
        let mut tree = super::IndexedMerkleTree::new(height);
        // Step 0: honest insert of K; capture its (sentinel-low-leaf, empty-tree) proof.
        let proof0 = tree.prove_and_insert(k, 1).unwrap();
        key0.set_witness(&mut pw, k);
        p0.set_witness(&mut pw, &proof0);
        // Step 1: re-insert the SAME key K, FORGING the proof = reuse proof0 (native guard
        // bypassed: we never call prove_and_insert for the duplicate). proof0's sentinel
        // low-leaf (next_key=0) does not match the sentinel in root1 (next_key=K now), so
        // the in-circuit low-leaf verify fails ⇒ unprovable.
        key1.set_witness(&mut pw, k);
        p1.set_witness(&mut pw, &proof0);

        let result = catch_unwind(AssertUnwindSafe(|| circuit.prove(pw)));
        assert!(
            result.is_err() || result.unwrap().is_err(),
            "re-inserting a key already in the tree must be UNPROVABLE in-circuit (A5 soundness): a \
             forged non-membership proof for a present key cannot satisfy the chained low-leaf verify"
        );
    }

    /// A proof that passes every check except append order: the new leaf goes to the empty
    /// index `sparse_index` past the end of `tree`. `open_empty` picks what the prover claims
    /// about the leaf before it: a true opening of the (empty) leaf at `sparse_index - 1`, or
    /// the opening of the real last leaf presented for that index.
    fn sparse_insertion_proof(
        tree: &IndexedMerkleTree,
        key: U256,
        sparse_index: u64,
        open_empty: bool,
    ) -> super::IndexedInsertionProof {
        use crate::utils::leafable::Leafable as _;
        let low_index = tree.low_index(key).unwrap();
        let prev_low_leaf = tree.0.get_leaf(low_index);
        let low_leaf_proof = tree.0.prove(low_index);
        let opened_index = if open_empty {
            sparse_index - 1
        } else {
            tree.0.len() as u64 - 1
        };
        let prev_leaf_hash = tree.0.get_leaf(opened_index).hash();
        let prev_leaf_proof = tree.0.prove(opened_index);
        let mut after_low_leaf = tree.0.clone();
        after_low_leaf
            .update(
                low_index,
                super::IndexedMerkleLeaf {
                    next_index: sparse_index,
                    next_key: key,
                    ..prev_low_leaf.clone()
                },
            )
            .unwrap();
        super::IndexedInsertionProof {
            index: sparse_index,
            low_leaf_proof,
            leaf_proof: after_low_leaf.prove(sparse_index),
            low_leaf_index: low_index,
            prev_low_leaf,
            prev_leaf_hash,
            prev_leaf_proof,
        }
    }

    /// Immunefi #108458: the native verifier accepts an insertion only at the first empty
    /// index, from the first insertion (the leaf before it is the sentinel) onwards.
    #[test]
    fn test_sparse_index_insertion_is_rejected_natively() {
        let height = 8;
        let mut tree = IndexedMerkleTree::new(height);
        for round in 0..3u32 {
            let key = U256::from(1000 - round);
            let prev_root = tree.get_root();
            let len = tree.len() as u64;
            for sparse_index in [len + 1, len + 2, 200] {
                for open_empty in [true, false] {
                    let sparse = sparse_insertion_proof(&tree, key, sparse_index, open_empty);
                    assert!(
                        sparse.get_new_root(key, 0, prev_root).is_err(),
                        "insertion at {sparse_index} into a tree of {len} leaves must be refused"
                    );
                }
            }
            // The same construction at the append index is the honest proof.
            let at_end = sparse_insertion_proof(&tree, key, len, false);
            let appended_root = at_end.get_new_root(key, 0, prev_root).unwrap();
            let honest = tree.prove_and_insert(key, 0).unwrap();
            assert_eq!(honest.index, len);
            honest.verify(key, 0, prev_root, tree.get_root()).unwrap();
            assert_eq!(appended_root, tree.get_root());
        }
        // Index 0 always holds the sentinel.
        let mut at_zero = sparse_insertion_proof(&tree, U256::from(5u32), tree.len() as u64, false);
        at_zero.index = 0;
        assert!(
            at_zero
                .get_new_root(U256::from(5u32), 0, tree.get_root())
                .is_err()
        );
    }

    /// Immunefi #108458, in circuit: `get_new_root` has no satisfying witness for a sparse
    /// index, and proves the append.
    #[cfg_attr(debug_assertions, ignore = "run with --release")]
    #[test]
    fn test_sparse_index_insertion_is_unprovable_in_circuit() {
        use plonky2::plonk::circuit_data::CircuitConfig;
        use std::panic::{AssertUnwindSafe, catch_unwind};

        let height = 8usize;
        let mut builder = CircuitBuilder::<F, D>::new(CircuitConfig::standard_recursion_config());
        let proof_t = IndexedInsertionProofTarget::new::<F, D>(&mut builder, height, true);
        let key_t = U256Target::new(&mut builder, true);
        let prev_root_t = PoseidonHashOutTarget::new(&mut builder);
        let value_t = builder.zero();
        let new_root_t = proof_t.get_new_root::<F, C, D>(&mut builder, key_t, value_t, prev_root_t);
        builder.register_public_inputs(&new_root_t.to_vec());
        let circuit = builder.build::<C>();

        let mut tree = IndexedMerkleTree::new(height);
        // First insertion (only the sentinel before it) and a later one.
        for round in 0..2u32 {
            let key = U256::from(1000 - round);
            let prev_root = tree.get_root();
            let len = tree.len() as u64;
            let prove = |proof: &super::IndexedInsertionProof| {
                let mut pw = PartialWitness::new();
                proof_t.set_witness(&mut pw, proof);
                key_t.set_witness(&mut pw, key);
                prev_root_t.set_witness(&mut pw, prev_root);
                catch_unwind(AssertUnwindSafe(|| circuit.prove(pw)))
            };
            for open_empty in [true, false] {
                let sparse = sparse_insertion_proof(&tree, key, len + 1, open_empty);
                let result = prove(&sparse);
                assert!(
                    result.is_err() || result.unwrap().is_err(),
                    "insertion at {} into a tree of {len} leaves must be unprovable \
                     (open_empty = {open_empty})",
                    len + 1
                );
            }
            let honest = tree.prove_and_insert(key, 0).unwrap();
            let proof = prove(&honest).unwrap().expect("the append must prove");
            assert_eq!(
                proof.public_inputs,
                tree.get_root()
                    .to_u64_vec()
                    .into_iter()
                    .map(F::from_canonical_u64)
                    .collect::<Vec<_>>()
            );
            circuit.verify(proof).unwrap();
        }
    }
}
