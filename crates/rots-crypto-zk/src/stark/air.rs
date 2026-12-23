//! Motor genérico de pruebas AIR con polinomio cociente $Q(X) = C(X) / Z_H(X)$ sobre Goldilocks + FRI.

use rots_crypto_hash::{hash512_with_domain, Hash512};

use crate::error::ZkError;
use crate::stark::fri::{
    build_merkle_tree_from_evals, derive_alpha, fri_prove_with_transcript,
    fri_verify_with_transcript, merkle_proof_for_index, verify_fri_merkle_leaf, FriProof,
};
use crate::stark::goldilocks::{
    evaluate_polynomial_domain, interpolate_domain, ntt, GoldilocksField, GOLDILOCKS_GENERATOR,
};

pub const DOMAIN_AIR_QUOTIENT: &[u8] = b"ROTS-AIR-QUOTIENT-V1";
pub const DOMAIN_AIR_FRI_TRANSCRIPT: &[u8] = b"ROTS-AIR-FRI-TRANSCRIPT-V1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AirQueryOpening {
    pub t_pos: GoldilocksField,
    pub t_neg: GoldilocksField,
    pub t_proof_pos: Vec<Hash512>,
    pub t_proof_neg: Vec<Hash512>,
    pub q_pos: GoldilocksField,
    pub q_neg: GoldilocksField,
    pub q_proof_pos: Vec<Hash512>,
    pub q_proof_neg: Vec<Hash512>,
}

/// Prueba STARK completa con compromiso independiente de traza $T(X)$, cociente $Q(X) = C(X)/Z_H(X)$
/// y prueba de bajo grado FRI sobre su combinación lineal aleatoria.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AirQuotientProof {
    pub trace_len: usize,
    pub trace_root: Hash512,
    pub quotient_root: Hash512,
    pub openings: Vec<AirQueryOpening>,
    pub fri_proof: FriProof,
}

/// Evalúa un polinomio en coeficientes sobre el coset $g \cdot D$.
pub fn evaluate_coset(
    coeffs: &[GoldilocksField],
    domain_size: usize,
    shift: GoldilocksField,
) -> Vec<GoldilocksField> {
    let mut scaled = Vec::with_capacity(coeffs.len());
    let mut g_pow = GoldilocksField::ONE;
    for &c in coeffs {
        scaled.push(c * g_pow);
        g_pow = g_pow * shift;
    }
    evaluate_polynomial_domain(&scaled, domain_size)
}

/// Interpola coeficientes desde evaluaciones sobre el coset $g \cdot D$.
pub fn interpolate_coset(evals: &[GoldilocksField], shift: GoldilocksField) -> Vec<GoldilocksField> {
    let mut coeffs = evals.to_vec();
    ntt(&mut coeffs, true);
    let shift_inv = shift.inv();
    let mut g_inv_pow = GoldilocksField::ONE;
    for c in coeffs.iter_mut() {
        *c = *c * g_inv_pow;
        g_inv_pow = g_inv_pow * shift_inv;
    }
    coeffs
}

/// Evalúa el polinomio selector de Lagrange $L_k(x) = \frac{\omega^k}{N} \cdot \frac{x^N - 1}{x - \omega^k}$
/// en un punto $x \notin H$ (o devuelve `1`/`0` si $x \in H$).
pub fn eval_lagrange_basis(
    x: GoldilocksField,
    trace_len: usize,
    k: usize,
) -> GoldilocksField {
    let omega_h = GoldilocksField::primitive_root_of_unity(trace_len);
    let omega_k = omega_h.pow(k as u64);
    let z_h = x.pow(trace_len as u64) - GoldilocksField::ONE;
    if z_h == GoldilocksField::ZERO {
        if x == omega_k {
            GoldilocksField::ONE
        } else {
            GoldilocksField::ZERO
        }
    } else {
        let n_inv = GoldilocksField::new(trace_len as u64).inv();
        omega_k * n_inv * z_h * (x - omega_k).inv()
    }
}

fn derive_air_beta(trace_root: &Hash512, quotient_root: &Hash512) -> GoldilocksField {
    let mut t = hash512_with_domain(DOMAIN_AIR_QUOTIENT, trace_root.as_bytes());
    derive_alpha(&mut t, quotient_root)
}

fn derive_air_fri_transcript(
    domain_size: usize,
    trace_root: &Hash512,
    quotient_root: &Hash512,
    beta: GoldilocksField,
) -> Hash512 {
    let mut buf = [0u8; 144];
    buf[0..8].copy_from_slice(&(domain_size as u64).to_le_bytes());
    buf[8..72].copy_from_slice(trace_root.as_bytes());
    buf[72..136].copy_from_slice(quotient_root.as_bytes());
    buf[136..144].copy_from_slice(&beta.to_le_bytes());
    hash512_with_domain(DOMAIN_AIR_FRI_TRANSCRIPT, &buf)
}

/// Genera una prueba AIR completa con polinomio cociente $Q(X) = C(X) / Z_H(X)$.
pub fn prove_air_quotient<F>(
    trace_evals: &[GoldilocksField],
    final_degree: usize,
    num_queries: usize,
    constraint_fn: F,
) -> Result<AirQuotientProof, ZkError>
where
    F: Fn(GoldilocksField, GoldilocksField) -> GoldilocksField,
{
    let trace_len = trace_evals.len();
    if !trace_len.is_power_of_two() || trace_len < 16 {
        return Err(ZkError::InvalidRangeProof("Longitud de traza AIR inválida".into()));
    }
    let domain_size = trace_len * 4;
    let shift = GoldilocksField::new(GOLDILOCKS_GENERATOR);

    let t_coeffs = interpolate_domain(trace_evals);
    let t_coset = evaluate_coset(&t_coeffs, domain_size, shift);

    let omega_d = GoldilocksField::primitive_root_of_unity(domain_size);
    let mut q_coset = Vec::with_capacity(domain_size);
    let mut x = shift;
    for &t_val in &t_coset {
        let c_val = constraint_fn(x, t_val);
        let z_h = x.pow(trace_len as u64) - GoldilocksField::ONE;
        q_coset.push(c_val * z_h.inv());
        x = x * omega_d;
    }

    let q_coeffs = interpolate_coset(&q_coset, shift);
    let q_deg_bound = trace_len;
    let t_evals_d = evaluate_polynomial_domain(&t_coeffs, domain_size);
    let q_evals_d = evaluate_polynomial_domain(&q_coeffs[..q_deg_bound], domain_size);

    let trace_tree = build_merkle_tree_from_evals(&t_evals_d)?;
    let quotient_tree = build_merkle_tree_from_evals(&q_evals_d)?;
    let trace_root = trace_tree.root();
    let quotient_root = quotient_tree.root();

    let beta = derive_air_beta(&trace_root, &quotient_root);
    let mut combined_d = Vec::with_capacity(domain_size);
    for i in 0..domain_size {
        combined_d.push(t_evals_d[i] + beta * q_evals_d[i]);
    }

    let initial_transcript = derive_air_fri_transcript(domain_size, &trace_root, &quotient_root, beta);
    let fri_proof = fri_prove_with_transcript(combined_d, final_degree, num_queries, Some(initial_transcript))?;

    let half = domain_size / 2;
    let mut openings = Vec::with_capacity(fri_proof.queries.len());
    for q in &fri_proof.queries {
        let idx = q.steps[0].index;
        openings.push(AirQueryOpening {
            t_pos: t_evals_d[idx],
            t_neg: t_evals_d[idx + half],
            t_proof_pos: merkle_proof_for_index(&trace_tree, idx),
            t_proof_neg: merkle_proof_for_index(&trace_tree, idx + half),
            q_pos: q_evals_d[idx],
            q_neg: q_evals_d[idx + half],
            q_proof_pos: merkle_proof_for_index(&quotient_tree, idx),
            q_proof_neg: merkle_proof_for_index(&quotient_tree, idx + half),
        });
    }

    Ok(AirQuotientProof {
        trace_len,
        trace_root,
        quotient_root,
        openings,
        fri_proof,
    })
}

/// Verifica la prueba FRI de bajo grado Y la identidad del polinomio cociente $C(x) = Q(x) \cdot Z_H(x)$
/// en cada punto de consulta.
pub fn verify_air_quotient<F>(
    proof: &AirQuotientProof,
    final_degree: usize,
    num_queries: usize,
    constraint_fn: F,
) -> Result<(), ZkError>
where
    F: Fn(GoldilocksField, GoldilocksField) -> GoldilocksField,
{
    if !proof.trace_len.is_power_of_two() || proof.trace_len < 16 {
        return Err(ZkError::InvalidRangeProof("Longitud de traza AIR inválida".into()));
    }
    let expected_domain = proof.trace_len * 4;
    if proof.fri_proof.domain_size != expected_domain {
        return Err(ZkError::InvalidRangeProof("Dominio FRI no coincide con traza AIR".into()));
    }
    if proof.openings.len() != num_queries || proof.fri_proof.queries.len() != num_queries {
        return Err(ZkError::InvalidRangeProof("Cantidad de aperturas AIR inválida".into()));
    }

    let beta = derive_air_beta(&proof.trace_root, &proof.quotient_root);
    let initial_transcript =
        derive_air_fri_transcript(expected_domain, &proof.trace_root, &proof.quotient_root, beta);
    fri_verify_with_transcript(
        &proof.fri_proof,
        None,
        final_degree,
        num_queries,
        Some(initial_transcript),
    )?;
    let omega_d = GoldilocksField::primitive_root_of_unity(expected_domain);
    let half = expected_domain / 2;

    for (q_idx, opening) in proof.openings.iter().enumerate() {
        let step0 = proof.fri_proof.queries[q_idx]
            .steps
            .first()
            .ok_or_else(|| ZkError::InvalidRangeProof("Consulta FRI sin pasos".into()))?;
        let idx = step0.index;

        if !verify_fri_merkle_leaf(&proof.trace_root, expected_domain, idx, opening.t_pos, &opening.t_proof_pos)
            || !verify_fri_merkle_leaf(
                &proof.trace_root,
                expected_domain,
                idx + half,
                opening.t_neg,
                &opening.t_proof_neg,
            )
            || !verify_fri_merkle_leaf(
                &proof.quotient_root,
                expected_domain,
                idx,
                opening.q_pos,
                &opening.q_proof_pos,
            )
            || !verify_fri_merkle_leaf(
                &proof.quotient_root,
                expected_domain,
                idx + half,
                opening.q_neg,
                &opening.q_proof_neg,
            )
        {
            return Err(ZkError::InvalidRangeProof(
                "Verificación Merkle de traza/cociente AIR fallida".into(),
            ));
        }

        if opening.t_pos + beta * opening.q_pos != step0.val_pos
            || opening.t_neg + beta * opening.q_neg != step0.val_neg
        {
            return Err(ZkError::InvalidRangeProof(
                "Combinación lineal T(x)+beta*Q(x) inconsistente con FRI".into(),
            ));
        }

        let x_pos = omega_d.pow(idx as u64);
        let x_neg = omega_d.pow((idx + half) as u64);
        let z_pos = x_pos.pow(proof.trace_len as u64) - GoldilocksField::ONE;
        let z_neg = x_neg.pow(proof.trace_len as u64) - GoldilocksField::ONE;

        let c_pos = constraint_fn(x_pos, opening.t_pos);
        let c_neg = constraint_fn(x_neg, opening.t_neg);
        if c_pos != opening.q_pos * z_pos || c_neg != opening.q_neg * z_neg {
            return Err(ZkError::InvalidRangeProof(
                "Identidad del polinomio cociente AIR C(x) = Q(x)*Z_H(x) fallida".into(),
            ));
        }
    }

    Ok(())
}

impl AirQuotientProof {
    pub fn to_bytes(&self) -> Vec<u8> {
        let fri_bytes = self.fri_proof.to_bytes();
        let mut buf = Vec::with_capacity(4 + 64 + 64 + 4 + fri_bytes.len() + 256);
        buf.extend_from_slice(&(self.trace_len as u32).to_le_bytes());
        buf.extend_from_slice(self.trace_root.as_bytes());
        buf.extend_from_slice(self.quotient_root.as_bytes());
        buf.extend_from_slice(&(self.openings.len() as u32).to_le_bytes());
        for o in &self.openings {
            buf.extend_from_slice(&o.t_pos.to_le_bytes());
            buf.extend_from_slice(&o.t_neg.to_le_bytes());
            write_hash_vec(&mut buf, &o.t_proof_pos);
            write_hash_vec(&mut buf, &o.t_proof_neg);
            buf.extend_from_slice(&o.q_pos.to_le_bytes());
            buf.extend_from_slice(&o.q_neg.to_le_bytes());
            write_hash_vec(&mut buf, &o.q_proof_pos);
            write_hash_vec(&mut buf, &o.q_proof_neg);
        }
        buf.extend_from_slice(&(fri_bytes.len() as u32).to_le_bytes());
        buf.extend_from_slice(&fri_bytes);
        buf
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ZkError> {
        if bytes.len() < 140 {
            return Err(ZkError::Serialization("AirQuotientProof truncado".into()));
        }
        let mut offset = 0usize;
        let trace_len = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        let trace_root = Hash512::try_from_slice(&bytes[offset..offset + 64])
            .map_err(|e| ZkError::Serialization(e.to_string()))?;
        offset += 64;
        let quotient_root = Hash512::try_from_slice(&bytes[offset..offset + 64])
            .map_err(|e| ZkError::Serialization(e.to_string()))?;
        offset += 64;
        let op_len = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        if op_len > 256 {
            return Err(ZkError::Serialization("Demasiadas aperturas en AirQuotientProof".into()));
        }
        let mut openings = Vec::with_capacity(op_len);
        for _ in 0..op_len {
            if bytes.len() < offset + 16 {
                return Err(ZkError::Serialization("AirQueryOpening truncado".into()));
            }
            let t_pos = GoldilocksField::try_from_le_bytes(&bytes[offset..offset + 8].try_into().unwrap())?;
            offset += 8;
            let t_neg = GoldilocksField::try_from_le_bytes(&bytes[offset..offset + 8].try_into().unwrap())?;
            offset += 8;
            let t_proof_pos = read_hash_vec(bytes, &mut offset)?;
            let t_proof_neg = read_hash_vec(bytes, &mut offset)?;
            if bytes.len() < offset + 16 {
                return Err(ZkError::Serialization("AirQueryOpening Q truncado".into()));
            }
            let q_pos = GoldilocksField::try_from_le_bytes(&bytes[offset..offset + 8].try_into().unwrap())?;
            offset += 8;
            let q_neg = GoldilocksField::try_from_le_bytes(&bytes[offset..offset + 8].try_into().unwrap())?;
            offset += 8;
            let q_proof_pos = read_hash_vec(bytes, &mut offset)?;
            let q_proof_neg = read_hash_vec(bytes, &mut offset)?;
            openings.push(AirQueryOpening {
                t_pos,
                t_neg,
                t_proof_pos,
                t_proof_neg,
                q_pos,
                q_neg,
                q_proof_pos,
                q_proof_neg,
            });
        }
        if bytes.len() < offset + 4 {
            return Err(ZkError::Serialization("Longitud FRI faltante en AirQuotientProof".into()));
        }
        let fri_len = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        let fri_end = offset
            .checked_add(fri_len)
            .ok_or_else(|| ZkError::Serialization("Desbordamiento en FriProof".into()))?;
        if bytes.len() != fri_end {
            return Err(ZkError::Serialization("FriProof truncado o con bytes residuales en AirQuotientProof".into()));
        }
        let fri_proof = FriProof::from_bytes(&bytes[offset..fri_end])?;
        Ok(Self {
            trace_len,
            trace_root,
            quotient_root,
            openings,
            fri_proof,
        })
    }
}

fn write_hash_vec(buf: &mut Vec<u8>, v: &[Hash512]) {
    buf.extend_from_slice(&(v.len() as u32).to_le_bytes());
    for h in v {
        buf.extend_from_slice(h.as_bytes());
    }
}

fn read_hash_vec(bytes: &[u8], offset: &mut usize) -> Result<Vec<Hash512>, ZkError> {
    if bytes.len() < *offset + 4 {
        return Err(ZkError::Serialization("Vector de hashes truncado".into()));
    }
    let len = u32::from_le_bytes(bytes[*offset..*offset + 4].try_into().unwrap()) as usize;
    *offset += 4;
    let end = len
        .checked_mul(64)
        .and_then(|v| v.checked_add(*offset))
        .ok_or_else(|| ZkError::Serialization("Desbordamiento en vector de hashes".into()))?;
    if len > 64 || bytes.len() < end {
        return Err(ZkError::Serialization("Contenido de hashes inválido o truncado".into()));
    }
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        let h = Hash512::try_from_slice(&bytes[*offset..*offset + 64])
            .map_err(|e| ZkError::Serialization(e.to_string()))?;
        *offset += 64;
        out.push(h);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stark::fri::{FriProof, FriQuery};

    #[test]
    fn test_aud10_b04_verify_air_quotient_rejects_empty_steps_without_panic() {
        let proof = AirQuotientProof {
            trace_len: 16,
            trace_root: Hash512::ZERO,
            quotient_root: Hash512::ZERO,
            openings: vec![AirQueryOpening {
                t_pos: GoldilocksField::ZERO,
                t_neg: GoldilocksField::ZERO,
                t_proof_pos: Vec::new(),
                t_proof_neg: Vec::new(),
                q_pos: GoldilocksField::ZERO,
                q_neg: GoldilocksField::ZERO,
                q_proof_pos: Vec::new(),
                q_proof_neg: Vec::new(),
            }],
            fri_proof: FriProof {
                domain_size: 64,
                layer_roots: Vec::new(),
                queries: vec![FriQuery { steps: Vec::new() }],
                final_poly: vec![GoldilocksField::ZERO],
            },
        };

        let res = verify_air_quotient(&proof, 0, 1, |_x, _t| GoldilocksField::ZERO);
        assert!(
            res.is_err(),
            "AUD10-B04: verify_air_quotient debe devolver Err sin pánico ante query FRI con steps vacío"
        );
    }

    #[test]
    fn test_aud14_m07_air_quotient_binds_fri_transcript() {
        let trace_evals = vec![GoldilocksField::new(7); 32];
        let final_degree = 8;
        let num_queries = 4;
        let constraint = |_x: GoldilocksField, t: GoldilocksField| t - GoldilocksField::new(7);

        let proof = prove_air_quotient(&trace_evals, final_degree, num_queries, constraint)
            .expect("prueba AIR válida debe generarse");
        verify_air_quotient(&proof, final_degree, num_queries, constraint)
            .expect("prueba AIR válida debe verificarse");

        // Alterar trace_root debe fallar en la verificación de transcript/FRI
        let mut tampered_trace = proof.clone();
        let mut tr_bytes = *tampered_trace.trace_root.as_bytes();
        tr_bytes[0] ^= 0x01;
        tampered_trace.trace_root = Hash512::from_bytes(tr_bytes);
        assert!(
            verify_air_quotient(&tampered_trace, final_degree, num_queries, constraint).is_err(),
            "AUD14-M07: trace_root alterado debe ser rechazado"
        );

        // Alterar quotient_root debe fallar en la verificación de transcript/FRI
        let mut tampered_quotient = proof.clone();
        let mut qr_bytes = *tampered_quotient.quotient_root.as_bytes();
        qr_bytes[0] ^= 0x01;
        tampered_quotient.quotient_root = Hash512::from_bytes(qr_bytes);
        assert!(
            verify_air_quotient(&tampered_quotient, final_degree, num_queries, constraint).is_err(),
            "AUD14-M07: quotient_root alterado debe ser rechazado"
        );

        // Sustituir fri_proof por uno generado sin transcript vinculado debe ser rechazado
        let beta = derive_air_beta(&proof.trace_root, &proof.quotient_root);
        let domain_size = proof.trace_len * 4;
        let t_coeffs = interpolate_domain(&trace_evals);
        let t_evals_d = evaluate_polynomial_domain(&t_coeffs, domain_size);
        let combined_d: Vec<GoldilocksField> = t_evals_d
            .iter()
            .map(|&t| t + beta * GoldilocksField::ZERO)
            .collect();
        let unbound_fri = crate::stark::fri::fri_prove(combined_d, final_degree, num_queries)
            .expect("fri_prove sin transcript debe generar prueba");
        let mut unbound_air = proof.clone();
        unbound_air.fri_proof = unbound_fri;
        assert!(
            verify_air_quotient(&unbound_air, final_degree, num_queries, constraint).is_err(),
            "AUD14-M07: FriProof con transcript desvinculado debe ser rechazado por verify_air_quotient"
        );
    }

    #[test]
    fn test_aud14_m07_fri_prove_rejects_degree_exceeding_bound() {
        let domain_size = 64;
        let final_degree_bound = 16;
        // Polinomio de grado == final_degree_bound (coeficiente 16 no nulo)
        let mut coeffs = vec![GoldilocksField::ZERO; domain_size];
        coeffs[final_degree_bound] = GoldilocksField::ONE;
        let evals = evaluate_polynomial_domain(&coeffs, domain_size);

        let res = crate::stark::fri::fri_prove(evals, final_degree_bound, 4);
        assert!(
            res.is_err(),
            "AUD14-M07: fri_prove debe rechazar polinomios con grado >= final_degree_bound"
        );
    }
}
