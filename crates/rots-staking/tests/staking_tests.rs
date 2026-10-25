use rots_consensus_types::{ValidatorInfo, ValidatorSet, ViewNumber, Vote};
use rots_crypto_hash::{hash512, Hash512};
use rots_staking::{
    EpochNumber, EpochSchedule, EquivocationProof, StakeStatus, StakingError, StakingPool,
    StakeWeightedElection, ValidatorCandidate, MINIMUM_VALIDATOR_STAKE,
};
use rots_types::{Amount, BlockHeight};

fn create_test_validator(id_byte: u8) -> ValidatorInfo {
    let pk = vec![id_byte; 2592];
    let validator_id = hash512(&pk);
    ValidatorInfo {
        validator_id,
        public_key: pk,
        weight: 1,
    }
}

#[test]
fn test_staking_registration_and_threshold() {
    let v1 = create_test_validator(1);
    let v2 = create_test_validator(2);
    let v3 = create_test_validator(3);
    let v4 = create_test_validator(4);

    let val_set = ValidatorSet::new(vec![v1, v2, v3, v4]).unwrap();
    let mut pool = StakingPool::new(val_set, EpochSchedule::default());

    let v5 = create_test_validator(5);

    // Intento con stake insuficiente (< 10.000 Rots)
    let low_stake = Amount::from_atomic(100);
    let res = pool.register_candidate(v5.validator_id, v5.public_key.clone(), low_stake, 10);
    assert!(matches!(res, Err(StakingError::InsufficientStake { .. })));

    // Intento con stake suficiente (>= 10.000 Rots)
    let ok_stake = MINIMUM_VALIDATOR_STAKE;
    let res_ok = pool.register_candidate(v5.validator_id, v5.public_key, ok_stake, 10);
    assert!(res_ok.is_ok());

    // Total de stake activo incluye los 4 fundadores + el nuevo
    assert_eq!(
        pool.total_bonded_stake(),
        MINIMUM_VALIDATOR_STAKE.checked_mul(5).unwrap()
    );
}

#[test]
fn test_add_stake_overflow_returns_err() {
    let v1 = create_test_validator(1);
    let v2 = create_test_validator(2);
    let v3 = create_test_validator(3);
    let v4 = create_test_validator(4);

    let val_set = ValidatorSet::new(vec![v1.clone(), v2.clone(), v3, v4]).unwrap();
    let mut pool = StakingPool::new(val_set, EpochSchedule::default());

    // 1. Agregar stake válido
    let add_amount = Amount::from_tokens(1000).unwrap();
    let new_stake = pool.add_stake(&v1.validator_id, add_amount).unwrap();
    assert_eq!(
        new_stake,
        MINIMUM_VALIDATOR_STAKE.checked_add(add_amount).unwrap()
    );

    // 2. Intentar agregar un monto que cause overflow (u128::MAX)
    let overflow_amount = Amount::from_allianz(u128::MAX);
    let overflow_res = pool.add_stake(&v1.validator_id, overflow_amount);
    assert!(
        matches!(overflow_res, Err(StakingError::ArithmeticOverflow)),
        "add_stake debe devolver StakingError::ArithmeticOverflow ante un desbordamiento"
    );
}

#[test]
fn test_unbonding_cycle_and_cooling_period() {
    let v1 = create_test_validator(1);
    let v2 = create_test_validator(2);
    let v3 = create_test_validator(3);
    let v4 = create_test_validator(4);

    let val_set = ValidatorSet::new(vec![v1.clone(), v2.clone(), v3, v4]).unwrap();
    let mut pool = StakingPool::new(val_set, EpochSchedule::default());

    // Iniciar retiro de v1 en bloque 100
    pool.start_unbonding(&v1.validator_id, 100).unwrap();

    // Intentar retirar antes de maduración (bloque 500 < 100 + 3600 = 3700)
    let withdraw_fail = pool.withdraw_unbonded(&v1.validator_id, 500);
    assert!(matches!(withdraw_fail, Err(StakingError::UnbondingNotMatured { .. })));

    // Intentar retirar un candidato activo que no está en unbonding debe fallar con NotUnbonding (ALTO-2)
    let withdraw_active = pool.withdraw_unbonded(&v2.validator_id, 4000);
    assert!(
        matches!(withdraw_active, Err(StakingError::NotUnbonding(id)) if id == v2.validator_id),
        "Candidato activo no debe fallar con CandidateNotFound sino con NotUnbonding"
    );

    // Retirar después de maduración (bloque 4000 >= 3700)
    let withdraw_ok = pool.withdraw_unbonded(&v1.validator_id, 4000);
    assert_eq!(withdraw_ok.unwrap(), MINIMUM_VALIDATOR_STAKE);

    // Intentar retirar nuevamente una vez ya retirado (estado Unbonded) debe fallar con NotUnbonding (ALTO-2)
    let withdraw_again = pool.withdraw_unbonded(&v1.validator_id, 4001);
    assert!(
        matches!(withdraw_again, Err(StakingError::NotUnbonding(id)) if id == v1.validator_id),
        "Candidato ya retirado no debe fallar con CandidateNotFound sino con NotUnbonding"
    );

    // Intentar retirar un ID inexistente debe devolver CandidateNotFound
    let fake_id = rots_crypto_hash::Hash512::from_bytes([0u8; 64]);
    let withdraw_unknown = pool.withdraw_unbonded(&fake_id, 4000);
    assert!(
        matches!(withdraw_unknown, Err(StakingError::CandidateNotFound(id)) if id == fake_id),
        "ID desconocido debe devolver CandidateNotFound"
    );

    // Confirmación y remoción controlada del candidato (ALTO-2)
    assert!(pool.remove_candidate(&v1.validator_id).is_ok());
    assert!(matches!(pool.remove_candidate(&v2.validator_id), Err(StakingError::NotUnbonding(_))));
}

#[test]
fn test_slashing_equivocation_double_signing() {
    let kp1 = rots_crypto_pqc::MlDsa87KeyPair::generate().unwrap();
    let v1 = ValidatorInfo {
        validator_id: hash512(kp1.public_key().as_bytes()),
        public_key: kp1.public_key().as_bytes().to_vec(),
        weight: 1,
    };
    let v2 = create_test_validator(2);
    let v3 = create_test_validator(3);
    let v4 = create_test_validator(4);

    let val_set = ValidatorSet::new(vec![v1.clone(), v2.clone(), v3, v4]).unwrap();
    let mut pool = StakingPool::new(val_set.clone(), EpochSchedule::default());

    let view = ViewNumber::new(10);
    let height = BlockHeight::new(100);
    let block_a = hash512(b"block_A");
    let block_b = hash512(b"block_B");

    let digest1 = Vote::compute_digest(&block_a, view, height);
    let sig1 = kp1.sign(digest1.as_bytes()).unwrap();

    let digest2 = Vote::compute_digest(&block_b, view, height);
    let sig2 = kp1.sign(digest2.as_bytes()).unwrap();

    let vote1 = Vote {
        block_hash: block_a,
        view,
        height,
        voter: v1.validator_id,
        signature: sig1.as_bytes().to_vec(),
    };

    let vote2 = Vote {
        block_hash: block_b,
        view,
        height,
        voter: v1.validator_id,
        signature: sig2.as_bytes().to_vec(),
    };

    // 1. Verificar que una prueba con firmas forjadas/inválidas sea rechazada
    let forged_vote2 = Vote {
        signature: vec![0u8; sig2.as_bytes().len()],
        ..vote2.clone()
    };
    let forged_proof_res = EquivocationProof::new(vote1.clone(), forged_vote2, &val_set);
    assert!(
        matches!(forged_proof_res, Err(StakingError::InvalidEquivocationProof(_))),
        "Una prueba de equivocación con firma falsa debe ser rechazada"
    );

    // 2. Verificar que una prueba legítima sea aceptada
    let proof = EquivocationProof::new(vote1, vote2, &val_set).expect("Prueba de equivocación válida");
    let slashed_amount = pool.slash_equivocation(&proof).expect("Slashing ejecutado");

    assert_eq!(slashed_amount, MINIMUM_VALIDATOR_STAKE);

    let candidate = pool.all_candidates().into_iter().find(|c| c.validator_id == v1.validator_id).unwrap();
    assert_eq!(candidate.status, StakeStatus::Slashed);
    assert_eq!(candidate.bonded_amount, Amount::ZERO);

    // Verificar que los fondos quedan retenidos para reciclaje de emisión
    assert_eq!(pool.total_slashed(), MINIMUM_VALIDATOR_STAKE);
    let extracted = pool.take_slashed_for_recycling();
    assert_eq!(extracted, MINIMUM_VALIDATOR_STAKE);
    assert_eq!(pool.total_slashed(), Amount::ZERO);
}

#[test]
fn test_epoch_transition_with_stake_weighted_election() {
    let v1 = create_test_validator(1);
    let v2 = create_test_validator(2);
    let v3 = create_test_validator(3);
    let v4 = create_test_validator(4);

    let val_set = ValidatorSet::new(vec![v1, v2, v3, v4]).unwrap();
    let schedule = EpochSchedule::new(100); // Época cada 100 bloques
    let mut pool = StakingPool::new(val_set, schedule);

    // Agregar candidato con el doble de stake
    let v5 = create_test_validator(5);
    let double_stake = MINIMUM_VALIDATOR_STAKE.checked_mul(2).unwrap();
    pool.register_candidate(v5.validator_id, v5.public_key, double_stake, 10).unwrap();

    let block_hashes = vec![hash512(b"block_1"), hash512(b"block_2")];

    // En bloque 50 NO hay transición de época
    let no_trans = pool.try_epoch_transition(BlockHeight::new(50), &block_hashes, 4).unwrap();
    assert!(no_trans.is_none());

    // En bloque 100 SÍ hay transición de época
    let trans = pool.try_epoch_transition(BlockHeight::new(100), &block_hashes, 4).unwrap();
    assert!(trans.is_some());
    assert_eq!(pool.current_epoch(), EpochNumber::new(1));
    assert_eq!(pool.active_committee().validators().len(), 4);
}

#[test]
fn test_sybil_resistance_whale_vs_fragmented_attacker() {
    let whale_pk = vec![99u8; 2592];
    let whale_id = hash512(&whale_pk);
    // Ballena con 10.000.000 ROTS (1000x el stake mínimo)
    let whale_stake = MINIMUM_VALIDATOR_STAKE.checked_mul(1000).unwrap();
    let whale = ValidatorCandidate::new(whale_id, whale_pk, whale_stake, 0);

    // Atacante con 100 identidades de 10.000 ROTS cada una (stake acumulado = 1.000.000 ROTS, 10x menos que la ballena)
    let mut attacker_candidates = Vec::with_capacity(100);
    for i in 0..100u8 {
        let mut pk = vec![0u8; 2592];
        pk[0] = 0xA1;
        pk[1] = i;
        let id = hash512(&pk);
        attacker_candidates.push(ValidatorCandidate::new(id, pk, MINIMUM_VALIDATOR_STAKE, 0));
    }

    // Candidatos neutrales mínimos
    let mut neutral_candidates = Vec::new();
    for i in 0..5u8 {
        let mut pk = vec![0u8; 2592];
        pk[0] = 0xEE;
        pk[1] = i;
        let id = hash512(&pk);
        neutral_candidates.push(ValidatorCandidate::new(id, pk, MINIMUM_VALIDATOR_STAKE, 0));
    }

    let mut all_candidates = Vec::new();
    all_candidates.push(whale.clone());
    all_candidates.extend(attacker_candidates.clone());
    all_candidates.extend(neutral_candidates);

    let committee_size = 4;
    let mut whale_elected_count = 0;
    let rounds = 100;

    for round in 0..rounds {
        let mut seed_bytes = [0u8; 64];
        seed_bytes[0..4].copy_from_slice(&(round as u32).to_le_bytes());
        let seed = Hash512::from_bytes(seed_bytes);

        let committee = StakeWeightedElection::elect_committee(&all_candidates, &seed, committee_size).unwrap();
        if committee.contains(&whale_id) {
            whale_elected_count += 1;
        }
    }

    // Con la corrección ponderada A-Res anti-Sybil, la ballena (10M ROTS) es electa en la gran mayoría de las rondas (>= 85%)
    assert!(
        whale_elected_count >= 85,
        "La ballena honesta (10M ROTS) debe ser electa en la gran mayoría de las épocas (>=85%), obtuvo: {}/{}",
        whale_elected_count, rounds
    );
}

#[test]
fn test_stake_weighted_score_proportionality() {
    let seed = hash512(b"test_seed_epoch");
    let val_id = hash512(b"test_val_id");

    let stake_1x = MINIMUM_VALIDATOR_STAKE;
    let stake_10x = MINIMUM_VALIDATOR_STAKE.checked_mul(10).unwrap();
    let stake_100x = MINIMUM_VALIDATOR_STAKE.checked_mul(100).unwrap();

    let score_1x = StakeWeightedElection::compute_stake_weighted_score(&seed, &val_id, stake_1x);
    let score_10x = StakeWeightedElection::compute_stake_weighted_score(&seed, &val_id, stake_10x);
    let score_100x = StakeWeightedElection::compute_stake_weighted_score(&seed, &val_id, stake_100x);

    assert!(score_10x > score_1x);
    assert!(score_100x > score_10x);

    // Comprobar que el puntaje escala proporcionalmente con el stake para el mismo hash/semilla
    let ratio_10_to_1 = (score_10x.low / score_1x.low) as u64;
    assert_eq!(ratio_10_to_1, 10);

    let ratio_100_to_1 = (score_100x.low / score_1x.low) as u64;
    assert_eq!(ratio_100_to_1, 100);
}
