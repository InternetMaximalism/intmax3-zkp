use alloc::vec::Vec;
use core::cell::RefCell;

use itertools::Itertools;
use p3_commit::{BatchOpening, BatchOpeningRef, Mmcs};
use p3_field::PackedValue;
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::stack::HorizontalPair;
use p3_matrix::{Dimensions, Matrix};
use p3_symmetric::{CryptographicHasher, PseudoCompressionFunction};
use p3_util::zip_eq::zip_eq;
use rand::Rng;
use rand::distr::{Distribution, StandardUniform};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::{MerkleCap, MerkleTree, MerkleTreeError, MerkleTreeMmcs};

/// A vector commitment scheme backed by a `MerkleTree`.
///
/// This is similar to `MerkleTreeMmcs`, but each leaf is "salted" with random elements. This is
/// done to turn the Merkle tree into a hiding commitment. See e.g. Section 3 of
/// [Interactive Oracle Proofs](https://eprint.iacr.org/2016/116).
///
/// `SALT_ELEMS` should be set such that the product of `SALT_ELEMS` with the size of the value
/// (`P::Value`) is at least the target security parameter.
///
/// `R` should be an appropriately seeded cryptographically secure pseudorandom number generator
/// (CSPRNG). Something like `ThreadRng` may work, although it relies on the operating system to
/// provide sufficient entropy.
///
/// Generics:
/// - `P`: a leaf value
/// - `PW`: an element of a digest
/// - `H`: the leaf hasher
/// - `C`: the digest compression function
/// - `R`: a random number generator for blinding leaves
#[derive(Clone, Debug)]
pub struct MerkleTreeHidingMmcs<
    P,
    PW,
    H,
    C,
    R,
    const N: usize,
    const DIGEST_ELEMS: usize,
    const SALT_ELEMS: usize,
> {
    inner: MerkleTreeMmcs<P, PW, H, C, N, DIGEST_ELEMS>,
    rng: RefCell<R>,
}

impl<P, PW, H, C, R, const N: usize, const DIGEST_ELEMS: usize, const SALT_ELEMS: usize>
    MerkleTreeHidingMmcs<P, PW, H, C, R, N, DIGEST_ELEMS, SALT_ELEMS>
{
    /// Create a new `MerkleTreeHidingMmcs` with the given hash and compression functions.
    ///
    /// # Arguments
    /// * `hash` - The hash function used to hash individual matrix rows (leaf level).
    /// * `compress` - The compression function used to hash internal tree nodes.
    /// * `cap_height` - The height of the Merkle cap. A cap_height of 0 uses only the root,
    ///   while a cap_height of h uses all hashes from the h-th level below the root (2^h
    ///   in the case of a binary tree)
    /// * `rng` - A random number generator for generating salts.
    pub const fn new(hash: H, compress: C, cap_height: usize, rng: R) -> Self {
        let inner = MerkleTreeMmcs::new(hash, compress, cap_height);
        Self {
            inner,
            rng: RefCell::new(rng),
        }
    }

    pub const fn cap_height(&self) -> usize {
        self.inner.cap_height()
    }
}

impl<P, PW, H, C, R, const N: usize, const DIGEST_ELEMS: usize, const SALT_ELEMS: usize>
    Mmcs<P::Value> for MerkleTreeHidingMmcs<P, PW, H, C, R, N, DIGEST_ELEMS, SALT_ELEMS>
where
    P: PackedValue,
    P::Value: Serialize + DeserializeOwned,
    PW: PackedValue,
    H: CryptographicHasher<P::Value, [PW::Value; DIGEST_ELEMS]>
        + CryptographicHasher<P, [PW; DIGEST_ELEMS]>
        + Sync,
    C: PseudoCompressionFunction<[PW::Value; DIGEST_ELEMS], N>
        + PseudoCompressionFunction<[PW; DIGEST_ELEMS], N>
        + Sync,
    R: Rng + Clone,
    PW::Value: Eq + Clone,
    [PW::Value; DIGEST_ELEMS]: Serialize + for<'de> Deserialize<'de>,
    StandardUniform: Distribution<P::Value>,
{
    type ProverData<M> = MerkleTree<
        P::Value,
        PW::Value,
        HorizontalPair<M, RowMajorMatrix<P::Value>>,
        N,
        DIGEST_ELEMS,
    >;
    type Commitment = MerkleCap<P::Value, [PW::Value; DIGEST_ELEMS]>;
    /// The first item is salts; the second is the usual Merkle proof (sibling digests).
    type Proof = (Vec<Vec<P::Value>>, Vec<[PW::Value; DIGEST_ELEMS]>);
    type Error = MerkleTreeError;

    fn commit<M: Matrix<P::Value>>(
        &self,
        inputs: Vec<M>,
    ) -> (Self::Commitment, Self::ProverData<M>) {
        let salted_inputs = inputs
            .into_iter()
            .map(|mat| {
                let salts =
                    RowMajorMatrix::rand(&mut *self.rng.borrow_mut(), mat.height(), SALT_ELEMS);
                HorizontalPair::new(mat, salts)
            })
            .collect();
        self.inner.commit(salted_inputs)
    }

    fn open_batch<M: Matrix<P::Value>>(
        &self,
        index: usize,
        prover_data: &Self::ProverData<M>,
    ) -> BatchOpening<P::Value, Self> {
        let (salted_openings, siblings) = self.inner.open_batch(index, prover_data).unpack();
        let (openings, salts) = salted_openings
            .into_iter()
            .map(|row| {
                let (a, b) = row.split_at(row.len() - SALT_ELEMS);
                (a.to_vec(), b.to_vec())
            })
            .unzip();
        BatchOpening::new(openings, (salts, siblings))
    }

    fn get_matrices<'a, M: Matrix<P::Value>>(
        &self,
        prover_data: &'a Self::ProverData<M>,
    ) -> Vec<&'a M> {
        prover_data.leaves.iter().map(|mat| &mat.left).collect()
    }

    fn verify_batch(
        &self,
        commit: &Self::Commitment,
        dimensions: &[Dimensions],
        index: usize,
        batch_opening: BatchOpeningRef<'_, P::Value, Self>,
    ) -> Result<(), Self::Error> {
        let (opened_values, (salts, siblings)) = batch_opening.unpack();

        let rows_and_salts = zip_eq(opened_values, salts, MerkleTreeError::WrongBatchSize)?;
        // Salt columns have a fixed width in the committed matrix. Checking
        // only the vector count permits alternate variable-length encodings.
        if salts.iter().any(|salt| salt.len() != SALT_ELEMS) {
            return Err(MerkleTreeError::WrongWidth);
        }
        // VENDOR EDIT (Immunefi #105020): review C07 fixed the salt length only, which still
        // left `opened || salt` re-sliceable: with eight quotient chunks in one leaf, any split
        // of the stream into eight `row || 4-element salt` segments hashed to the same root.
        // Each row must have exactly the declared width; the inner tree then sees the committed
        // matrix `row || salt` and enforces `width + SALT_ELEMS` itself.
        if dimensions.len() != opened_values.len() {
            return Err(MerkleTreeError::WrongBatchSize);
        }
        if opened_values
            .iter()
            .zip(dimensions)
            .any(|(row, dims)| row.len() != dims.width)
        {
            return Err(MerkleTreeError::WrongWidth);
        }
        let salted_dimensions = dimensions
            .iter()
            .map(|dims| Dimensions {
                width: dims.width + SALT_ELEMS,
                height: dims.height,
            })
            .collect_vec();
        let opened_salted_values = rows_and_salts
            .map(|(opened, salt)| opened.iter().chain(salt.iter()).copied().collect_vec())
            .collect_vec();

        self.inner.verify_batch(
            commit,
            &salted_dimensions,
            index,
            BatchOpeningRef::new(&opened_salted_values, siblings),
        )
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use itertools::Itertools;
    use p3_baby_bear::{BabyBear, Poseidon2BabyBear};
    use p3_commit::Mmcs;
    use p3_field::{Field, PrimeCharacteristicRing};
    use p3_matrix::Matrix;
    use p3_matrix::dense::RowMajorMatrix;
    use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
    use rand::SeedableRng;
    use rand::rngs::SmallRng;

    use super::MerkleTreeHidingMmcs;
    use crate::MerkleTreeError;

    type F = BabyBear;
    const SALT_ELEMS: usize = 4;

    type Perm = Poseidon2BabyBear<16>;
    type MyHash = PaddingFreeSponge<Perm, 16, 8, 8>;
    type MyCompress = TruncatedPermutation<Perm, 2, 8, 16>;
    type MyMmcs = MerkleTreeHidingMmcs<
        <F as Field>::Packing,
        <F as Field>::Packing,
        MyHash,
        MyCompress,
        SmallRng,
        2,
        8,
        SALT_ELEMS,
    >;

    /// Review C07 (2026-10-16): each opened salt must have exactly `SALT_ELEMS` elements. A
    /// salt with one extra zero hashed to the same leaf under the padding-free sponge, so the
    /// opening had a second accepted encoding.
    #[test]
    fn salt_of_the_wrong_length_is_refused() {
        let mut rng = SmallRng::seed_from_u64(11);
        let perm = Perm::new_from_rng_128(&mut rng);
        let hash = MyHash::new(perm.clone());
        let compress = MyCompress::new(perm);
        let mmcs = MyMmcs::new(hash, compress, 0, rng.clone());

        let mat = RowMajorMatrix::<F>::rand(&mut rng, 8, 3);
        let dims = vec![mat.dimensions()];
        let (commit, prover_data) = mmcs.commit(vec![mat]);
        let opening = mmcs.open_batch(2, &prover_data);
        mmcs.verify_batch(&commit, &dims, 2, (&opening).into())
            .expect("the honest opening verifies");

        let mut longer = opening.clone();
        longer.opening_proof.0[0].push(F::ZERO);
        assert!(
            matches!(
                mmcs.verify_batch(&commit, &dims, 2, (&longer).into()),
                Err(MerkleTreeError::WrongWidth)
            ),
            "a salt of SALT_ELEMS + 1 elements must be refused"
        );
    }

    /// Immunefi #105020: two matrices of one height share a leaf, hashed as the flat stream
    /// `row_0 || salt_0 || row_1 || salt_1`. Moving the cut between them keeps the stream, and
    /// with it the root, unchanged; before the declared widths were enforced such a re-sliced
    /// opening verified, so a prover chose the matrix boundaries after the fact.
    #[test]
    fn resliced_rows_of_one_leaf_are_refused() {
        let mut rng = SmallRng::seed_from_u64(13);
        let perm = Perm::new_from_rng_128(&mut rng);
        let hash = MyHash::new(perm.clone());
        let compress = MyCompress::new(perm);
        let mmcs = MyMmcs::new(hash, compress, 0, rng.clone());

        let mats = vec![
            RowMajorMatrix::<F>::rand(&mut rng, 8, 8),
            RowMajorMatrix::<F>::rand(&mut rng, 8, 8),
        ];
        let dims = mats.iter().map(|m| m.dimensions()).collect_vec();
        let (commit, prover_data) = mmcs.commit(mats);
        let opening = mmcs.open_batch(5, &prover_data);
        mmcs.verify_batch(&commit, &dims, 5, (&opening).into())
            .expect("the honest opening verifies");

        // Widths 7 and 9, same stream: row_0 gives its last element to salt_0, whose last
        // element becomes the first of row_1.
        let mut resliced = opening.clone();
        let row0_last = resliced.opened_values[0].pop().unwrap();
        let salt0_last = resliced.opening_proof.0[0].pop().unwrap();
        resliced.opening_proof.0[0].insert(0, row0_last);
        resliced.opened_values[1].insert(0, salt0_last);
        assert!(
            matches!(
                mmcs.verify_batch(&commit, &dims, 5, (&resliced).into()),
                Err(MerkleTreeError::WrongWidth)
            ),
            "an opening whose rows do not have the declared widths must be refused"
        );
        // The caller cannot be talked into the other widths either: they describe a different
        // commitment only if the verifier itself declares them.
        let mut wrong_dims = dims.clone();
        wrong_dims[0].width = 7;
        wrong_dims[1].width = 9;
        assert!(
            matches!(
                mmcs.verify_batch(&commit, &wrong_dims, 5, (&opening).into()),
                Err(MerkleTreeError::WrongWidth)
            ),
            "declared widths that differ from the opened rows must be refused"
        );
    }

    #[test]
    #[should_panic]
    fn mismatched_heights() {
        let mut rng = SmallRng::seed_from_u64(1);
        let perm = Perm::new_from_rng_128(&mut rng);
        let hash = MyHash::new(perm.clone());
        let compress = MyCompress::new(perm);
        let mmcs = MyMmcs::new(hash, compress, 0, rng);

        // attempt to commit to a mat with 8 rows and a mat with 7 rows. this should panic.
        let large_mat = RowMajorMatrix::new([1, 2, 3, 4, 5, 6, 7, 8].map(F::from_u8).to_vec(), 1);
        let small_mat = RowMajorMatrix::new([1, 2, 3, 4, 5, 6, 7].map(F::from_u8).to_vec(), 1);
        let _ = mmcs.commit(vec![large_mat, small_mat]);
    }

    #[test]
    fn different_widths() -> Result<(), MerkleTreeError> {
        let mut rng = SmallRng::seed_from_u64(1);
        // 10 mats with 32 rows where the ith mat has i + 1 cols
        let mats = (0..10)
            .map(|i| RowMajorMatrix::<F>::rand(&mut rng, 32, i + 1))
            .collect_vec();
        let perm = Perm::new_from_rng_128(&mut rng);
        let hash = MyHash::new(perm.clone());
        let compress = MyCompress::new(perm);
        let mmcs = MyMmcs::new(hash, compress, 0, rng);

        let dims = mats.iter().map(|m| m.dimensions()).collect_vec();

        let (commit, prover_data) = mmcs.commit(mats);
        let batch_proof = mmcs.open_batch(17, &prover_data);
        mmcs.verify_batch(&commit, &dims, 17, (&batch_proof).into())
    }
}
