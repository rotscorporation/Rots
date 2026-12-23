//! Protocolo FRI (Fast Reed-Solomon Interactive Oracle Proof of Proximity) con Merkle BLAKE3-512.
//!
//! Demuestra en Zero-Knowledge post-cuántico que un vector comprometido corresponde a un
//! polinomio de grado bajo sin usar curvas elípticas ni trusted setup.

use rots_crypto_hash::{hash512_with_domain, Direction, Hash512, MerkleProof, MerkleTree512, ProofStep};

use crate::error::ZkError;
use crate::stark::goldilocks::{ntt, GoldilocksField};

pub const DOMAIN_FRI_LEAF: &[u8] = b"ROTS-FRI-LEAF-V1";
pub const DOMAIN_FRI_TRANSCRIPT: &[u8] = b"ROTS-FRI-TRANSCRIPT-V1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FriQueryStep {
    pub index: usize,
    pub val_pos: GoldilocksField,
    pub val_neg: GoldilocksField,
    pub proof_pos: Vec<Hash512>,
    pub proof_neg: Vec<Hash512>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FriQuery {
    pub steps: Vec<FriQueryStep>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FriProof {
    pub domain_size: usize,
    pub layer_roots: Vec<Hash512>,
    pub final_poly: Vec<GoldilocksField>,
    pub queries: Vec<FriQuery>,
}

pub(crate) fn hash_field_leaf(val: GoldilocksField) -> Hash512 {
    hash512_with_domain(DOMAIN_FRI_LEAF, &val.to_le_bytes())
}

pub(crate) fn build_merkle_tree_from_evals(evals: &[GoldilocksField]) -> Result<MerkleTree512, ZkError> {
    let leaves: Vec<Hash512> = evals.iter().copied().map(hash_field_leaf).collect();
    MerkleTree512::from_leaves(&leaves)
        .map_err(|e| ZkError::InvalidRangeProof(format!("Error Merkle FRI: {e}")))
}

pub(crate) fn verify_fri_merkle_leaf(
    root: &Hash512,
    total_leaves: usize,
    leaf_index: usize,
    val: GoldilocksField,
    siblings: &[Hash512],
) -> bool {
    let mut steps = Vec::with_capacity(siblings.len());
    let mut idx = leaf_index;
    for &sib in siblings {
        let direction = if idx.is_multiple_of(2) {
            Direction::Right
        } else {
            Direction::Left
        };
        steps.push(ProofStep {
            direction,
            sibling_hash: sib,
        });
        idx /= 2;
    }
    let mp = MerkleProof::new(leaf_index, total_leaves, steps);
    mp.verify(root, &hash_field_leaf(val))
}

pub(crate) fn merkle_proof_for_index(tree: &MerkleTree512, index: usize) -> Vec<Hash512> {
    match tree.generate_proof(index) {
        Ok(p) => p.steps.into_iter().map(|s| s.sibling_hash).collect(),
        Err(_) => Vec::new(),
    }
}

pub(crate) fn derive_alpha(transcript_state: &mut Hash512, root: &Hash512) -> GoldilocksField {
    let mut buf = [0u8; 128];
    buf[0..64].copy_from_slice(transcript_state.as_bytes());
    buf[64..128].copy_from_slice(root.as_bytes());
    *transcript_state = hash512_with_domain(DOMAIN_FRI_TRANSCRIPT, &buf);
    let limb = u64::from_le_bytes(transcript_state.as_bytes()[0..8].try_into().unwrap());
    GoldilocksField::new(limb)
}

fn init_fri_transcript(domain_size: usize, initial_transcript: Option<Hash512>) -> Hash512 {
    if let Some(seed) = initial_transcript {
        let mut buf = [0u8; 72];
        buf[0..64].copy_from_slice(seed.as_bytes());
        buf[64..72].copy_from_slice(&(domain_size as u64).to_le_bytes());
        hash512_with_domain(DOMAIN_FRI_TRANSCRIPT, &buf)
    } else {
        hash512_with_domain(DOMAIN_FRI_TRANSCRIPT, &(domain_size as u64).to_le_bytes())
    }
}

fn derive_query_indices(
    transcript_state: &mut Hash512,
    domain_size: usize,
    num_queries: usize,
) -> Vec<usize> {
    let mut indices = Vec::with_capacity(num_queries);
    for q in 0..num_queries {
        let mut buf = [0u8; 72];
        buf[0..64].copy_from_slice(transcript_state.as_bytes());
        buf[64..72].copy_from_slice(&(q as u64).to_le_bytes());
        *transcript_state = hash512_with_domain(DOMAIN_FRI_TRANSCRIPT, &buf);
        let raw = u64::from_le_bytes(transcript_state.as_bytes()[0..8].try_into().unwrap());
        indices.push((raw as usize) % (domain_size / 2));
    }
    indices
}

/// Genera una prueba FRI sobre las evaluaciones iniciales `evals` en el dominio de tamaño `evals.len()`.
/// Garantiza tasa Reed-Solomon $\rho \le 1/4$ en la capa final (`final_domain == final_degree_bound * 4`).
pub fn fri_prove(
    initial_evals: Vec<GoldilocksField>,
    final_degree_bound: usize,
    num_queries: usize,
) -> Result<FriProof, ZkError> {
    fri_prove_with_transcript(initial_evals, final_degree_bound, num_queries, None)
}

/// Genera una prueba FRI vinculando opcionalmente un estado de transcript inicial (`initial_transcript`).
/// Garantiza tasa Reed-Solomon $\rho \le 1/4$ en la capa final (`final_domain == final_degree_bound * 4`).
pub fn fri_prove_with_transcript(
    initial_evals: Vec<GoldilocksField>,
    final_degree_bound: usize,
    num_queries: usize,
    initial_transcript: Option<Hash512>,
) -> Result<FriProof, ZkError> {
    let domain_size = initial_evals.len();
    if !domain_size.is_power_of_two()
        || !final_degree_bound.is_power_of_two()
        || final_degree_bound == 0
        || domain_size < final_degree_bound * 4
    {
        return Err(ZkError::InvalidRangeProof("Tamaño de dominio FRI inválido".into()));
    }

    let mut transcript = init_fri_transcript(domain_size, initial_transcript);
    let mut layer_evals: Vec<Vec<GoldilocksField>> = Vec::new();
    let mut layer_trees: Vec<MerkleTree512> = Vec::new();
    let mut layer_roots: Vec<Hash512> = Vec::new();

    let mut current = initial_evals;
    let mut cur_domain = domain_size;

    // Plegar manteniendo redundancia 4x en la capa final (cur_domain == final_degree_bound * 4)
    while cur_domain > final_degree_bound * 4 {
        let leaves: Vec<Hash512> = current.iter().map(|&v| hash_field_leaf(v)).collect();
        let tree = MerkleTree512::from_leaves(&leaves)
            .map_err(|e| ZkError::InvalidRangeProof(format!("Error Merkle FRI: {e}")))?;
        let root = tree.root();
        let alpha = derive_alpha(&mut transcript, &root);

        let half = cur_domain / 2;
        let omega = GoldilocksField::primitive_root_of_unity(cur_domain);
        let two_inv = GoldilocksField::new(2).inv();
        let mut next = Vec::with_capacity(half);

        let mut x = GoldilocksField::ONE;
        for i in 0..half {
            let f_pos = current[i];
            let f_neg = current[i + half];
            let even = (f_pos + f_neg) * two_inv;
            let odd = (f_pos - f_neg) * two_inv * x.inv();
            next.push(even + alpha * odd);
            x = x * omega;
        }

        layer_evals.push(current);
        layer_trees.push(tree);
        layer_roots.push(root);
        current = next;
        cur_domain = half;
    }

    // Interpolar en la capa final (cur_domain = 4 * final_degree_bound) y exigir grado < final_degree_bound
    let mut coeffs = current;
    ntt(&mut coeffs, true);
    if coeffs[final_degree_bound..]
        .iter()
        .any(|&c| c != GoldilocksField::ZERO)
    {
        return Err(ZkError::InvalidRangeProof(
            "Polinomio final FRI excede el grado máximo permitido".into(),
        ));
    }
    let final_poly = coeffs[..final_degree_bound].to_vec();

    for coeff in &final_poly {
        let mut buf = [0u8; 72];
        buf[0..64].copy_from_slice(transcript.as_bytes());
        buf[64..72].copy_from_slice(&coeff.to_le_bytes());
        transcript = hash512_with_domain(DOMAIN_FRI_TRANSCRIPT, &buf);
    }

    let query_indices = derive_query_indices(&mut transcript, domain_size, num_queries);
    let mut queries = Vec::with_capacity(num_queries);

    for mut idx in query_indices {
        let mut steps = Vec::with_capacity(layer_evals.len());
        for (l, evals) in layer_evals.iter().enumerate() {
            let half = evals.len() / 2;
            idx %= half;
            let val_pos = evals[idx];
            let val_neg = evals[idx + half];
            let proof_pos = merkle_proof_for_index(&layer_trees[l], idx);
            let proof_neg = merkle_proof_for_index(&layer_trees[l], idx + half);
            steps.push(FriQueryStep {
                index: idx,
                val_pos,
                val_neg,
                proof_pos,
                proof_neg,
            });
        }
        queries.push(FriQuery { steps });
    }

    Ok(FriProof {
        domain_size,
        layer_roots,
        final_poly,
        queries,
    })
}

/// Verifica una prueba FRI asegurando proximidad al código Reed-Solomon sin curvas elípticas.
pub fn fri_verify(
    proof: &FriProof,
    expected_root0: Option<&Hash512>,
    final_degree_bound: usize,
    num_queries: usize,
) -> Result<(), ZkError> {
    fri_verify_with_transcript(proof, expected_root0, final_degree_bound, num_queries, None)
}

/// Verifica una prueba FRI vinculando opcionalmente un estado de transcript inicial (`initial_transcript`).
pub fn fri_verify_with_transcript(
    proof: &FriProof,
    expected_root0: Option<&Hash512>,
    final_degree_bound: usize,
    num_queries: usize,
    initial_transcript: Option<Hash512>,
) -> Result<(), ZkError> {
    if !proof.domain_size.is_power_of_two()
        || !final_degree_bound.is_power_of_two()
        || final_degree_bound == 0
        || proof.domain_size < final_degree_bound * 4
    {
        return Err(ZkError::InvalidRangeProof("Parámetros de dominio FRI inválidos".into()));
    }
    let final_domain = final_degree_bound * 4;
    let expected_layers = (proof.domain_size / final_domain).trailing_zeros() as usize;
    if proof.layer_roots.len() != expected_layers || proof.queries.len() != num_queries {
        return Err(ZkError::InvalidRangeProof("Estructura de prueba FRI inválida".into()));
    }
    if let Some(r0) = expected_root0 {
        if proof.layer_roots.first() != Some(r0) {
            return Err(ZkError::InvalidRangeProof("Raíz inicial FRI no coincide".into()));
        }
    }
    if proof.final_poly.len() != final_degree_bound {
        return Err(ZkError::InvalidRangeProof("Longitud de polinomio final FRI no canónica".into()));
    }

    let mut transcript = init_fri_transcript(proof.domain_size, initial_transcript);
    let mut alphas = Vec::with_capacity(proof.layer_roots.len());
    for root in &proof.layer_roots {
        alphas.push(derive_alpha(&mut transcript, root));
    }

    for coeff in &proof.final_poly {
        let mut buf = [0u8; 72];
        buf[0..64].copy_from_slice(transcript.as_bytes());
        buf[64..72].copy_from_slice(&coeff.to_le_bytes());
        transcript = hash512_with_domain(DOMAIN_FRI_TRANSCRIPT, &buf);
    }

    let expected_indices = derive_query_indices(&mut transcript, proof.domain_size, num_queries);
    // Evaluar final_poly (grado < final_degree_bound) sobre el dominio final de tamaño 4 * final_degree_bound
    let mut final_evals = vec![GoldilocksField::ZERO; final_domain];
    final_evals[..proof.final_poly.len()].copy_from_slice(&proof.final_poly);
    ntt(&mut final_evals, false);

    let two_inv = GoldilocksField::new(2).inv();

    for (q_idx, query) in proof.queries.iter().enumerate() {
        if query.steps.len() != proof.layer_roots.len() {
            return Err(ZkError::InvalidRangeProof("Pasos de consulta FRI incompletos".into()));
        }
        let mut idx = expected_indices[q_idx];
        let mut cur_domain = proof.domain_size;

        for (l, step) in query.steps.iter().enumerate() {
            let half = cur_domain / 2;
            idx %= half;
            if step.index != idx {
                return Err(ZkError::InvalidRangeProof("Índice de consulta FRI manipulado".into()));
            }

            // Verificar pertenencia Merkle BLAKE3-512 de ambos puntos en la capa l
            if !verify_fri_merkle_leaf(
                &proof.layer_roots[l],
                cur_domain,
                idx,
                step.val_pos,
                &step.proof_pos,
            ) || !verify_fri_merkle_leaf(
                &proof.layer_roots[l],
                cur_domain,
                idx + half,
                step.val_neg,
                &step.proof_neg,
            ) {
                return Err(ZkError::InvalidRangeProof(
                    "Verificación Merkle BLAKE3-512 fallida en consulta FRI".into(),
                ));
            }

            // Verificar plegado consistente hacia la siguiente capa
            let omega = GoldilocksField::primitive_root_of_unity(cur_domain);
            let x = omega.pow(idx as u64);
            let even = (step.val_pos + step.val_neg) * two_inv;
            let odd = (step.val_pos - step.val_neg) * two_inv * x.inv();
            let folded = even + alphas[l] * odd;

            if l + 1 < proof.layer_roots.len() {
                let next_half = half / 2;
                let next_step = &query.steps[l + 1];
                let expected_next = if (idx % half) < next_half {
                    next_step.val_pos
                } else {
                    next_step.val_neg
                };
                if folded != expected_next {
                    return Err(ZkError::InvalidRangeProof("Consistencia de plegado FRI fallida".into()));
                }
            } else {
                let expected_final = final_evals[idx % final_evals.len()];
                if folded != expected_final {
                    return Err(ZkError::InvalidRangeProof("Evaluación final FRI no coincide".into()));
                }
            }

            cur_domain = half;
        }
    }

    Ok(())
}

impl FriProof {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&(self.domain_size as u32).to_le_bytes());
        buf.extend_from_slice(&(self.layer_roots.len() as u32).to_le_bytes());
        for r in &self.layer_roots {
            buf.extend_from_slice(r.as_bytes());
        }
        buf.extend_from_slice(&(self.final_poly.len() as u32).to_le_bytes());
        for c in &self.final_poly {
            buf.extend_from_slice(&c.to_le_bytes());
        }
        buf.extend_from_slice(&(self.queries.len() as u32).to_le_bytes());
        for q in &self.queries {
            buf.extend_from_slice(&(q.steps.len() as u32).to_le_bytes());
            for s in &q.steps {
                buf.extend_from_slice(&(s.index as u32).to_le_bytes());
                buf.extend_from_slice(&s.val_pos.to_le_bytes());
                buf.extend_from_slice(&s.val_neg.to_le_bytes());
                buf.extend_from_slice(&(s.proof_pos.len() as u32).to_le_bytes());
                for h in &s.proof_pos {
                    buf.extend_from_slice(h.as_bytes());
                }
                buf.extend_from_slice(&(s.proof_neg.len() as u32).to_le_bytes());
                for h in &s.proof_neg {
                    buf.extend_from_slice(h.as_bytes());
                }
            }
        }
        buf
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ZkError> {
        const MAX_FRI_LAYERS: usize = 32;
        const MAX_FRI_FINAL: usize = 4096;
        const MAX_FRI_QUERIES: usize = 256;
        const MAX_MERKLE_DEPTH: usize = 32;

        if bytes.len() < 8 {
            return Err(ZkError::Serialization("FriProof truncado".into()));
        }
        let mut offset = 0usize;
        let domain_size = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        if !domain_size.is_power_of_two() || domain_size < 4 {
            return Err(ZkError::Serialization("domain_size inválido en FriProof".into()));
        }
        let roots_len = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        let roots_bytes = roots_len
            .checked_mul(64)
            .and_then(|v| v.checked_add(offset))
            .and_then(|v| v.checked_add(4))
            .ok_or_else(|| ZkError::Serialization("Desbordamiento en raíces FriProof".into()))?;
        if roots_len > MAX_FRI_LAYERS || bytes.len() < roots_bytes {
            return Err(ZkError::Serialization("Raíces FriProof inválidas o truncadas".into()));
        }
        let mut layer_roots = Vec::with_capacity(roots_len);
        for _ in 0..roots_len {
            let h = Hash512::try_from_slice(&bytes[offset..offset + 64])
                .map_err(|e| ZkError::Serialization(e.to_string()))?;
            offset += 64;
            layer_roots.push(h);
        }

        let final_len = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        let final_bytes = final_len
            .checked_mul(8)
            .and_then(|v| v.checked_add(offset))
            .and_then(|v| v.checked_add(4))
            .ok_or_else(|| ZkError::Serialization("Desbordamiento en polinomio final FriProof".into()))?;
        if final_len > MAX_FRI_FINAL || bytes.len() < final_bytes {
            return Err(ZkError::Serialization("Polinomio final FriProof inválido o truncado".into()));
        }
        let mut final_poly = Vec::with_capacity(final_len);
        for _ in 0..final_len {
            let limb: [u8; 8] = bytes[offset..offset + 8].try_into().unwrap();
            final_poly.push(GoldilocksField::try_from_le_bytes(&limb)?);
            offset += 8;
        }

        let q_len = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        if q_len > MAX_FRI_QUERIES {
            return Err(ZkError::Serialization("Demasiadas consultas en FriProof".into()));
        }
        let mut queries = Vec::with_capacity(q_len);
        for _ in 0..q_len {
            if bytes.len() < offset + 4 {
                return Err(ZkError::Serialization("Query FriProof truncada".into()));
            }
            let steps_len = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
            offset += 4;
            if steps_len > MAX_FRI_LAYERS {
                return Err(ZkError::Serialization("Demasiados pasos en query FriProof".into()));
            }
            let mut steps = Vec::with_capacity(steps_len);
            for _ in 0..steps_len {
                if bytes.len() < offset + 24 {
                    return Err(ZkError::Serialization("Step FriProof truncado".into()));
                }
                let index = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
                offset += 4;
                let val_pos = GoldilocksField::try_from_le_bytes(&bytes[offset..offset + 8].try_into().unwrap())?;
                offset += 8;
                let val_neg = GoldilocksField::try_from_le_bytes(&bytes[offset..offset + 8].try_into().unwrap())?;
                offset += 8;

                let p_pos_len = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
                offset += 4;
                let p_pos_end = p_pos_len
                    .checked_mul(64)
                    .and_then(|v| v.checked_add(offset))
                    .and_then(|v| v.checked_add(4))
                    .ok_or_else(|| ZkError::Serialization("Desbordamiento en proof_pos".into()))?;
                if p_pos_len > MAX_MERKLE_DEPTH || bytes.len() < p_pos_end {
                    return Err(ZkError::Serialization("proof_pos inválido o truncado".into()));
                }
                let mut proof_pos = Vec::with_capacity(p_pos_len);
                for _ in 0..p_pos_len {
                    proof_pos.push(
                        Hash512::try_from_slice(&bytes[offset..offset + 64])
                            .map_err(|e| ZkError::Serialization(e.to_string()))?,
                    );
                    offset += 64;
                }

                let p_neg_len = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
                offset += 4;
                let p_neg_end = p_neg_len
                    .checked_mul(64)
                    .and_then(|v| v.checked_add(offset))
                    .ok_or_else(|| ZkError::Serialization("Desbordamiento en proof_neg".into()))?;
                if p_neg_len > MAX_MERKLE_DEPTH || bytes.len() < p_neg_end {
                    return Err(ZkError::Serialization("proof_neg inválido o truncado".into()));
                }
                let mut proof_neg = Vec::with_capacity(p_neg_len);
                for _ in 0..p_neg_len {
                    proof_neg.push(
                        Hash512::try_from_slice(&bytes[offset..offset + 64])
                            .map_err(|e| ZkError::Serialization(e.to_string()))?,
                    );
                    offset += 64;
                }

                steps.push(FriQueryStep {
                    index,
                    val_pos,
                    val_neg,
                    proof_pos,
                    proof_neg,
                });
            }
            queries.push(FriQuery { steps });
        }

        if offset != bytes.len() {
            return Err(ZkError::Serialization("Bytes residuales en FriProof".into()));
        }

        Ok(Self {
            domain_size,
            layer_roots,
            final_poly,
            queries,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aud15_b04_fri_verify_rejects_non_canonical_final_poly_len() {
        let domain_size = 64;
        let final_degree_bound = 4;
        let num_queries = 4;

        // Polinomio de grado 2 (< final_degree_bound) evaluado en dominio de tamaño 64
        let mut coeffs = vec![GoldilocksField::ZERO; domain_size];
        coeffs[0] = GoldilocksField::new(7);
        coeffs[1] = GoldilocksField::new(3);
        coeffs[2] = GoldilocksField::new(5);
        ntt(&mut coeffs, false);

        let proof = fri_prove(coeffs, final_degree_bound, num_queries).expect("fri_prove válido");
        assert_eq!(proof.final_poly.len(), final_degree_bound);
        assert!(fri_verify(&proof, None, final_degree_bound, num_queries).is_ok());

        // Recortar un cero final / reducir longitud debe ser rechazado
        let mut truncated = proof.clone();
        truncated.final_poly.pop();
        let err = fri_verify(&truncated, None, final_degree_bound, num_queries)
            .expect_err("Debe rechazar final_poly no canónico");
        assert!(
            matches!(err, ZkError::InvalidRangeProof(ref msg) if msg.contains("no canónica")),
            "Error inesperado: {err:?}"
        );
    }
}
