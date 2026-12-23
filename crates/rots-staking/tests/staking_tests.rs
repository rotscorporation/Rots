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
    let v5_init = create_test_validator(15);

    let val_set = ValidatorSet::new(vec![v1.clone(), v2.clone(), v3, v4, v5_init]).unwrap();
    let mut pool = StakingPool::new(val_set, EpochSchedule::default());

    // Iniciar retiro de v1 en bloque 100 (quedan 4 activos >= mínimo BFT)
    pool.start_unbonding(&v1.validator_id, 100).unwrap();

    // Intentar retirar un 2do validador cuando quedarían 3 (< 4) debe ser rechazado (AUD4-A10)
    assert!(matches!(
        pool.start_unbonding(&v2.validator_id, 101),
        Err(StakingError::InsufficientActiveValidators { active: 3, minimum_required: 4 })
    ));

    // Intentar retirar antes de maduración (bloque 500 < 100 + 3600 = 3700)
    let withdraw_fail = pool.withdraw_unbonded(&v1.validator_id, 500);
    assert!(matches!(withdraw_fail, Err(StakingError::UnbondingNotMatured { .. })));

    // Intentar retirar un candidato activo que no está en unbonding debe fallar con NotUnbonding (ALTO-2)
    let withdraw_active = pool.withdraw_unbonded(&v2.validator_id, 4000);
    assert!(
        matches!(withdraw_active, Err(StakingError::NotUnbonding(id)) if id == v2.validator_id),
        "Candidato activo no debe fallar con CandidateNotFound sino con NotUnbonding"
    );

    // Retirar después de maduración (bloque 4000 >= 3700):
    // v1 es validador fundacional de génesis sin UTXO de respaldo -> devuelve 0 (cierra C-STK-02).
    let withdraw_ok = pool.withdraw_unbonded(&v1.validator_id, 4000);
    assert_eq!(withdraw_ok.unwrap(), Amount::ZERO);

    // Un candidato registrado con depósito UTXO real sí retira su monto completo al madurar.
    let v5 = create_test_validator(5);
    pool.register_candidate(v5.validator_id, v5.public_key.clone(), MINIMUM_VALIDATOR_STAKE, 10)
        .unwrap();
    pool.start_unbonding(&v5.validator_id, 100).unwrap();
    assert_eq!(
        pool.withdraw_unbonded(&v5.validator_id, 4000).unwrap(),
        MINIMUM_VALIDATOR_STAKE
    );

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

    // 2. Verificar que una prueba legítima sea aceptada (C-STK-02: solo stake respaldado por UTXO es reciclable)
    let extra_backed = Amount::from_tokens(500).unwrap();
    pool.add_stake(&v1.validator_id, extra_backed).unwrap();
    let expected_total_slashed = MINIMUM_VALIDATOR_STAKE.checked_add(extra_backed).unwrap();

    let proof = EquivocationProof::new(vote1, vote2, &val_set).expect("Prueba de equivocación válida");
    let slashed_amount = pool.slash_equivocation(&proof).expect("Slashing ejecutado");

    assert_eq!(slashed_amount, expected_total_slashed);

    let candidate = pool.all_candidates().into_iter().find(|c| c.validator_id == v1.validator_id).unwrap();
    assert_eq!(candidate.status, StakeStatus::Slashed);
    assert_eq!(candidate.bonded_amount, Amount::ZERO);

    // Verificar que solo los fondos reales respaldados (extra_backed) pasan al pool reciclable,
    // nunca el stake fundacional génesis sin respaldo UTXO (cierra C-STK-02).
    assert_eq!(pool.total_slashed(), expected_total_slashed);
    let extracted = pool.take_slashed_for_recycling();
    assert_eq!(extracted, extra_backed);
    assert_eq!(pool.take_slashed_for_recycling(), Amount::ZERO);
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

#[test]
fn test_on_chain_stake_deposit_and_reserve_address() {
    use rots_staking::staking_reserve_address;

    let reserve = staking_reserve_address();
    assert!(!reserve.is_zero());
    assert_eq!(reserve, staking_reserve_address());

    let v1 = create_test_validator(1);
    let v2 = create_test_validator(2);
    let v3 = create_test_validator(3);
    let v4 = create_test_validator(4);

    let val_set = ValidatorSet::new(vec![v1, v2, v3, v4]).unwrap();
    let mut pool = StakingPool::new(val_set, EpochSchedule::default());

    let new_pk = vec![77u8; 2592];
    let new_id = hash512(&new_pk);

    // Intento con monto menor al mínimo
    let err = pool.process_stake_deposit(new_pk.clone(), Amount::from_atomic(100), 5);
    assert!(err.is_err());

    // Depósito válido de registro
    let ok = pool.process_stake_deposit(new_pk.clone(), MINIMUM_VALIDATOR_STAKE, 5);
    assert!(ok.is_ok());

    let cand = pool.get_candidate(&new_id).expect("Debe existir");
    assert_eq!(cand.bonded_amount, MINIMUM_VALIDATOR_STAKE);
    assert_eq!(cand.status, StakeStatus::Active);

    // Incremento de stake posterior
    let extra = Amount::from_atomic(5_000 * Amount::ATOMIC_UNITS_PER_TOKEN);
    let ok2 = pool.process_stake_deposit(new_pk, extra, 6);
    assert!(ok2.is_ok());

    let cand2 = pool.get_candidate(&new_id).unwrap();
    assert_eq!(
        cand2.bonded_amount,
        MINIMUM_VALIDATOR_STAKE.checked_add(extra).unwrap()
    );
}

#[test]
fn test_staking_rejects_forged_equivocation_proof_and_mismatched_validator_id() {
    use rots_consensus_types::{ViewNumber, Vote};
    use rots_crypto_pqc::MlDsa87KeyPair;
    use rots_staking::EquivocationProof;

    let kp0 = MlDsa87KeyPair::generate().unwrap();
    let v0_id = hash512(kp0.public_key().as_bytes());
    let v0 = ValidatorInfo {
        validator_id: v0_id,
        public_key: kp0.public_key().as_bytes().to_vec(),
        weight: 1,
    };
    let kp1 = MlDsa87KeyPair::generate().unwrap();
    let v1 = ValidatorInfo {
        validator_id: hash512(kp1.public_key().as_bytes()),
        public_key: kp1.public_key().as_bytes().to_vec(),
        weight: 1,
    };
    let val_set = ValidatorSet::new(vec![v0, v1]).unwrap();
    let mut pool = StakingPool::new(val_set, EpochSchedule::default());

    // 1. register_candidate debe rechazar public_key vacía o inconsistente con validator_id
    assert!(pool
        .register_candidate(hash512(b"fake_id"), vec![1, 2, 3], MINIMUM_VALIDATOR_STAKE, 1)
        .is_err());
    assert!(pool
        .register_candidate(hash512(&[]), vec![], MINIMUM_VALIDATOR_STAKE, 1)
        .is_err());

    // 2. Un EquivocationProof fabricado directamente sin firmas válidas debe ser rechazado por slash_equivocation
    let h1 = hash512(b"block_a");
    let h2 = hash512(b"block_b");
    let forged_proof = EquivocationProof {
        validator_id: v0_id,
        shard_id: rots_consensus_types::ShardId::BEACON,
        vote1: Vote {
            block_hash: h1,
            view: ViewNumber::new(1),
            height: BlockHeight::new(1),
            voter: v0_id,
            signature: vec![0u8; 64],
        },
        vote2: Vote {
            block_hash: h2,
            view: ViewNumber::new(1),
            height: BlockHeight::new(1),
            voter: v0_id,
            signature: vec![0u8; 64],
        },
    };
    assert!(pool.slash_equivocation(&forged_proof).is_err());
    assert_eq!(pool.total_slashed(), Amount::ZERO);
    assert_eq!(pool.get_candidate(&v0_id).unwrap().status, StakeStatus::Active);

    // 3. Prueba legítima sí aplica slashing, y re-aplicarla debe fallar (sin doble confiscación)
    let d1 = Vote::compute_digest(&h1, ViewNumber::new(1), BlockHeight::new(1));
    let d2 = Vote::compute_digest(&h2, ViewNumber::new(1), BlockHeight::new(1));
    let valid_proof = EquivocationProof {
        validator_id: v0_id,
        shard_id: rots_consensus_types::ShardId::BEACON,
        vote1: Vote {
            block_hash: h1,
            view: ViewNumber::new(1),
            height: BlockHeight::new(1),
            voter: v0_id,
            signature: kp0.sign(d1.as_bytes()).unwrap().as_bytes().to_vec(),
        },
        vote2: Vote {
            block_hash: h2,
            view: ViewNumber::new(1),
            height: BlockHeight::new(1),
            voter: v0_id,
            signature: kp0.sign(d2.as_bytes()).unwrap().as_bytes().to_vec(),
        },
    };
    let slashed = pool.slash_equivocation(&valid_proof).unwrap();
    assert_eq!(slashed, MINIMUM_VALIDATOR_STAKE);
    assert!(pool.slash_equivocation(&valid_proof).is_err());
    // Un candidato slasheado NO puede ser eliminado (ban permanente)
    assert!(matches!(
        pool.remove_candidate(&v0_id),
        Err(StakingError::CandidateSlashed(id)) if id == v0_id
    ));
}

#[test]
fn test_slashing_immediate_eviction_and_delegation_rewards_lifecycle() {
    use rots_crypto_pqc::MlDsa87KeyPair;

    let kp1 = MlDsa87KeyPair::generate().unwrap();
    let v1 = ValidatorInfo {
        validator_id: hash512(kp1.public_key().as_bytes()),
        public_key: kp1.public_key().as_bytes().to_vec(),
        weight: 1,
    };
    let v2 = create_test_validator(2);
    let v3 = create_test_validator(3);
    let v4 = create_test_validator(4);

    let val_set = ValidatorSet::new(vec![v1.clone(), v2.clone(), v3, v4]).unwrap();
    let mut pool = StakingPool::new(val_set.clone(), EpochSchedule::new(50));

    // Configurar comisión del 10% (1000 bps) en v2 y llevar su auto-stake a 10.000 ROTS
    pool.set_commission_rate(&v2.validator_id, 1000).unwrap();
    assert!(pool.set_commission_rate(&v2.validator_id, 10_001).is_err());
    if MINIMUM_VALIDATOR_STAKE < Amount::from_tokens(10_000).unwrap() {
        let extra = Amount::from_atomic(
            Amount::from_tokens(10_000).unwrap().as_atomic() - MINIMUM_VALIDATOR_STAKE.as_atomic(),
        );
        pool.add_stake(&v2.validator_id, extra).unwrap();
    }

    // Dos delegadores delegan a v2 (10.000 ROTS y 30.000 ROTS -> total delegado 40.000 ROTS, auto-stake 10.000 ROTS)
    let del_a = hash512(b"delegator_a");
    let del_b = hash512(b"delegator_b");
    let d_a = Amount::from_tokens(10_000).unwrap();
    let d_b = Amount::from_tokens(30_000).unwrap();
    pool.delegate(del_a, &v2.validator_id, d_a).unwrap();
    pool.delegate(del_b, &v2.validator_id, d_b).unwrap();

    // Distribuir 100 ROTS de recompensa a v2:
    // auto-stake = 10k / 50k = 20% = 20 ROTS
    // delegadores bruto = 80 ROTS; comisión 10% = 8 ROTS; neto delegadores = 72 ROTS
    // del_a (1/4) = 18 ROTS, del_b (3/4) = 54 ROTS; validador = 28 ROTS
    let reward = Amount::from_tokens(100).unwrap();
    let (val_rew, del_rew) = pool.distribute_block_reward(&v2.validator_id, reward).unwrap();
    assert_eq!(val_rew, Amount::from_tokens(28).unwrap());
    assert_eq!(del_rew, Amount::from_tokens(72).unwrap());
    assert_eq!(
        pool.claim_validator_rewards(&v2.validator_id).unwrap(),
        Amount::from_tokens(28).unwrap()
    );
    assert_eq!(
        pool.claim_delegator_rewards(&del_a, &v2.validator_id).unwrap(),
        Amount::from_tokens(18).unwrap()
    );
    assert_eq!(
        pool.claim_delegator_rewards(&del_b, &v2.validator_id).unwrap(),
        Amount::from_tokens(54).unwrap()
    );

    // Delegar a v1 y luego slashear a v1 por equivocación -> expulsa inmediatamente de active_committee y confisca delegación
    let d_v1 = Amount::from_tokens(5_000).unwrap();
    pool.delegate(del_a, &v1.validator_id, d_v1).unwrap();
    let h1 = hash512(b"fork_1");
    let h2 = hash512(b"fork_2");
    let d1 = Vote::compute_digest(&h1, ViewNumber::new(3), BlockHeight::new(10));
    let d2 = Vote::compute_digest(&h2, ViewNumber::new(3), BlockHeight::new(10));
    let proof = EquivocationProof::new(
        Vote {
            block_hash: h1,
            view: ViewNumber::new(3),
            height: BlockHeight::new(10),
            voter: v1.validator_id,
            signature: kp1.sign(d1.as_bytes()).unwrap().as_bytes().to_vec(),
        },
        Vote {
            block_hash: h2,
            view: ViewNumber::new(3),
            height: BlockHeight::new(10),
            voter: v1.validator_id,
            signature: kp1.sign(d2.as_bytes()).unwrap().as_bytes().to_vec(),
        },
        &val_set,
    )
    .unwrap();
    let slashed = pool.slash_equivocation(&proof).unwrap();
    assert_eq!(slashed, MINIMUM_VALIDATOR_STAKE.checked_add(d_v1).unwrap());
    assert!(
        !pool.active_committee().contains(&v1.validator_id),
        "El validador slasheado debe ser expulsado inmediatamente del comité activo"
    );

    // Faro de aleatoriedad rechaza entrada vacía
    assert!(matches!(
        pool.try_epoch_transition(BlockHeight::new(50), &[], 4),
        Err(StakingError::InvalidBeaconEntropy(_))
    ));
}


#[test]
fn test_aud4_c02_unbonded_reregistration_preserves_delegations_without_inflation() {
    let v1 = create_test_validator(101);
    let v2 = create_test_validator(102);
    let v3 = create_test_validator(103);
    let v4 = create_test_validator(104);
    let v5 = create_test_validator(105);

    let val_set = ValidatorSet::new(vec![v1.clone(), v2, v3, v4, v5]).unwrap();
    let mut pool = StakingPool::new(val_set, EpochSchedule::default());

    let delegator1 = hash512(b"delegator_alpha");
    let delegator2 = hash512(b"delegator_beta");
    let del1_amt = Amount::from_allianz(100_000_000_000_000_000_000); // 100 ROTS
    pool.delegate(delegator1, &v1.validator_id, del1_amt).unwrap();

    // v1 hace unbonding completo y pasa a Unbonded
    pool.start_unbonding(&v1.validator_id, 100).unwrap();
    pool.withdraw_unbonded(&v1.validator_id, 4000).unwrap();

    // No se puede eliminar candidato Unbonded mientras tenga delegaciones activas
    assert!(pool.remove_candidate(&v1.validator_id).is_err());

    // Al re-registrarse v1, debe preservar `delegated_amount == del1_amt`
    pool.process_stake_deposit(v1.public_key.clone(), MINIMUM_VALIDATOR_STAKE, 4001)
        .unwrap();
    assert_eq!(
        pool.get_candidate(&v1.validator_id).unwrap().delegated_amount,
        del1_amt
    );

    // Nuevo delegador añade 1 ROTS y se distribuye recompensa: suma exacta sin inflación
    pool.delegate(delegator2, &v1.validator_id, Amount::from_allianz(1_000_000_000_000_000_000))
        .unwrap();
    let reward = Amount::from_allianz(10_000_000_000_000_000_000); // 10 ROTS
    let (v_rew, d_rew) = pool.distribute_block_reward(&v1.validator_id, reward).unwrap();
    assert_eq!(v_rew.checked_add(d_rew).unwrap(), reward);

    // Delegador 1 puede retirar su delegación intacta sin ArithmeticOverflow
    pool.undelegate(delegator1, &v1.validator_id, del1_amt, 4002)
        .unwrap();
}

#[test]
fn test_aud9_m13_undelegate_and_slash_atomicity() {
    let v1 = create_test_validator(201);
    let v2 = create_test_validator(202);
    let v3 = create_test_validator(203);
    let v4 = create_test_validator(204);
    let val_set = ValidatorSet::new(vec![v1.clone(), v2, v3, v4]).unwrap();
    let mut pool = StakingPool::new(val_set, EpochSchedule::default());

    let delegator = hash512(b"delegator_aud9_m13");
    let unit = Amount::from_allianz(1_000_000_000_000_000_000); // 1 ROTS
    let total_del = Amount::from_allianz(20_000_000_000_000_000_000); // 20 ROTS
    pool.delegate(delegator, &v1.validator_id, total_del).unwrap();

    // Llenar las 8 entradas máximas de unbonding en bloques distintos
    for b in 1..=8u64 {
        pool.undelegate(delegator, &v1.validator_id, unit, b).unwrap();
    }
    let get_del_amt = |p: &StakingPool| {
        p.all_delegations()
            .into_iter()
            .find(|d| d.delegator == delegator && d.validator_id == v1.validator_id)
            .unwrap()
            .amount
    };
    let before_delegated = pool.get_candidate(&v1.validator_id).unwrap().delegated_amount;
    let before_entry = get_del_amt(&pool);

    // 9na entrada en bloque distinto debe fallar SIN mutar ni `delegated_amount` ni la delegación
    assert!(pool.undelegate(delegator, &v1.validator_id, unit, 9).is_err());
    assert_eq!(
        pool.get_candidate(&v1.validator_id).unwrap().delegated_amount,
        before_delegated
    );
    assert_eq!(get_del_amt(&pool), before_entry);

    // Misma altura (consolidación sobre entrada existente) sí debe funcionar de forma atómica
    pool.undelegate(delegator, &v1.validator_id, unit, 8).unwrap();
    assert_eq!(
        get_del_amt(&pool),
        before_entry.checked_sub(unit).unwrap()
    );
}

#[test]
fn test_aud10_b03_distribute_block_reward_atomicity_without_delegators() {
    let v1 = create_test_validator(211);
    let v2 = create_test_validator(212);
    let v3 = create_test_validator(213);
    let v4 = create_test_validator(214);
    let val_set = ValidatorSet::new(vec![v1.clone(), v2, v3, v4]).unwrap();
    let base_pool = StakingPool::new(val_set.clone(), EpochSchedule::default());

    let mut pool = StakingPool::from_full_state(
        base_pool.all_candidates(),
        base_pool.all_delegations(),
        base_pool.all_unbonding_delegations(),
        EpochSchedule::default(),
        EpochNumber::new(0),
        val_set,
        Amount::ZERO,
        Amount::from_allianz(u128::MAX),
    );

    let before_pending = pool.get_candidate(&v1.validator_id).unwrap().pending_rewards;
    let before_total = pool.total_rewards_distributed();

    let err = pool
        .distribute_block_reward(&v1.validator_id, Amount::from_allianz(1))
        .expect_err("Debe fallar con ArithmeticOverflow al desbordar total_rewards_distributed");
    assert_eq!(err, StakingError::ArithmeticOverflow);
    assert_eq!(
        pool.get_candidate(&v1.validator_id).unwrap().pending_rewards,
        before_pending
    );
    assert_eq!(pool.total_rewards_distributed(), before_total);
}
