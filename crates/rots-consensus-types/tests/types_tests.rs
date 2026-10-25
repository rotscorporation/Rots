use rots_crypto_hash::{hash512, Hash512, MerkleTree512};
use rots_crypto_pqc::MlDsa87KeyPair;
use rots_consensus_types::{
    Block, BlockHeader, QuorumCertificate, ValidatorInfo, ValidatorSet, ViewNumber, Vote,
};
use rots_tx::CoinbaseBuilder;
use rots_types::{Amount, BlockHeight};

#[test]
fn test_validator_set_quorum_threshold() {
    let kp1 = MlDsa87KeyPair::generate().unwrap();
    let kp2 = MlDsa87KeyPair::generate().unwrap();
    let kp3 = MlDsa87KeyPair::generate().unwrap();
    let kp4 = MlDsa87KeyPair::generate().unwrap();

    let val1 = ValidatorInfo {
        validator_id: hash512(kp1.public_key().as_bytes()),
        public_key: kp1.public_key().as_bytes().to_vec(),
        weight: 10,
    };
    let val2 = ValidatorInfo {
        validator_id: hash512(kp2.public_key().as_bytes()),
        public_key: kp2.public_key().as_bytes().to_vec(),
        weight: 10,
    };
    let val3 = ValidatorInfo {
        validator_id: hash512(kp3.public_key().as_bytes()),
        public_key: kp3.public_key().as_bytes().to_vec(),
        weight: 10,
    };
    let val4 = ValidatorInfo {
        validator_id: hash512(kp4.public_key().as_bytes()),
        public_key: kp4.public_key().as_bytes().to_vec(),
        weight: 10,
    };

    let set = ValidatorSet::new(vec![val1, val2, val3, val4]).unwrap();

    assert_eq!(set.total_weight(), 40);
    // (40 * 2) / 3 + 1 = 26 + 1 = 27
    assert_eq!(set.quorum_threshold(), 27);

    // 2 validadores (peso 20) no alcanzan quórum
    assert!(!set.has_quorum(20));
    // 3 validadores (peso 30) sí alcanzan quórum supermayoritario (> 2/3)
    assert!(set.has_quorum(30));
}

#[test]
fn test_vote_and_qc_verification() {
    let kp1 = MlDsa87KeyPair::generate().unwrap();
    let kp2 = MlDsa87KeyPair::generate().unwrap();
    let kp3 = MlDsa87KeyPair::generate().unwrap();

    let v1 = ValidatorInfo {
        validator_id: hash512(kp1.public_key().as_bytes()),
        public_key: kp1.public_key().as_bytes().to_vec(),
        weight: 1,
    };
    let v2 = ValidatorInfo {
        validator_id: hash512(kp2.public_key().as_bytes()),
        public_key: kp2.public_key().as_bytes().to_vec(),
        weight: 1,
    };
    let v3 = ValidatorInfo {
        validator_id: hash512(kp3.public_key().as_bytes()),
        public_key: kp3.public_key().as_bytes().to_vec(),
        weight: 1,
    };

    let val_set = ValidatorSet::new(vec![v1.clone(), v2.clone(), v3.clone()]).unwrap();
    // Total weight = 3. Quorum: (3*2)/3 + 1 = 3.
    assert_eq!(val_set.quorum_threshold(), 3);

    let block_hash = hash512(b"bloque_de_prueba");
    let view = ViewNumber::new(1);
    let height = BlockHeight::new(1);

    let digest = Vote::compute_digest(&block_hash, view, height);

    let sig1 = kp1.sign(digest.as_bytes()).unwrap();
    let sig2 = kp2.sign(digest.as_bytes()).unwrap();
    let sig3 = kp3.sign(digest.as_bytes()).unwrap();

    let vote1 = Vote {
        block_hash,
        view,
        height,
        voter: v1.validator_id,
        signature: sig1.as_bytes().to_vec(),
    };
    assert!(vote1.verify(&val_set).is_ok());

    // QC con 3 firmas válidas
    let qc = QuorumCertificate {
        block_hash,
        view,
        height,
        signatures: vec![
            (v1.validator_id, sig1.as_bytes().to_vec()),
            (v2.validator_id, sig2.as_bytes().to_vec()),
            (v3.validator_id, sig3.as_bytes().to_vec()),
        ],
    };
    assert!(qc.verify(&val_set).is_ok());

    // QC con solo 2 firmas (peso 2 < 3) debe fallar
    let incomplete_qc = QuorumCertificate {
        block_hash,
        view,
        height,
        signatures: vec![
            (v1.validator_id, sig1.as_bytes().to_vec()),
            (v2.validator_id, sig2.as_bytes().to_vec()),
        ],
    };
    assert!(incomplete_qc.verify(&val_set).is_err());
}

#[test]
fn test_block_creation_with_merkle_validation() {
    let coinbase = CoinbaseBuilder::build(
        BlockHeight::new(1),
        Amount::from_tokens(50).unwrap(),
        hash512(b"proposer"),
        b"extra",
    )
    .unwrap();

    let tx_ids = vec![coinbase.tx_id()];
    let merkle_tree = MerkleTree512::from_leaves(&tx_ids).unwrap();

    let header = BlockHeader {
        parent_hash: Hash512::ZERO,
        height: BlockHeight::new(1),
        view: ViewNumber::new(1),
        tx_merkle_root: merkle_tree.root(),
        state_root: Hash512::ZERO,
        timestamp: 1000,
        proposer: hash512(b"proposer"),
        justify_qc: QuorumCertificate::genesis(),
    };

    let block = Block::new(header, vec![coinbase]).unwrap();
    assert_eq!(block.transactions.len(), 1);
    assert!(!block.block_hash().is_zero());
}

#[test]
fn test_validator_set_full_public_key_binding_and_uniqueness() {
    use rots_consensus_types::ConsensusTypeError;

    let kp1 = MlDsa87KeyPair::generate().unwrap();
    let kp2 = MlDsa87KeyPair::generate().unwrap();

    let val1 = ValidatorInfo::from_public_key(kp1.public_key().as_bytes().to_vec(), 10);
    let val2 = ValidatorInfo::from_public_key(kp2.public_key().as_bytes().to_vec(), 10);

    // 1. Creación exitosa y consultas por clave pública completa
    let set = ValidatorSet::new(vec![val1.clone(), val2.clone()]).unwrap();
    assert!(set.contains_pubkey(kp1.public_key().as_bytes()));
    assert!(set.contains_pubkey(kp2.public_key().as_bytes()));
    assert!(set.verify_validator_identity(&val1.validator_id, kp1.public_key().as_bytes()));
    assert!(!set.verify_validator_identity(&val1.validator_id, kp2.public_key().as_bytes()));

    // 2. Rechazo de clave pública vacía
    let empty_pk_val = ValidatorInfo {
        validator_id: Hash512::ZERO,
        public_key: Vec::new(),
        weight: 10,
    };
    assert!(matches!(
        ValidatorSet::new(vec![empty_pk_val]),
        Err(ConsensusTypeError::InvalidValidatorPublicKey(_))
    ));

    // 3. Rechazo de discrepancia entre validator_id y hash(public_key)
    let tampered_val = ValidatorInfo {
        validator_id: hash512(b"forged_or_random_id"),
        public_key: kp1.public_key().as_bytes().to_vec(),
        weight: 10,
    };
    assert!(matches!(
        ValidatorSet::new(vec![tampered_val]),
        Err(ConsensusTypeError::InvalidValidatorKeyBinding { .. })
    ));

    // 4. Rechazo de claves públicas duplicadas
    let duplicate_pk_val = ValidatorInfo {
        validator_id: val1.validator_id,
        public_key: kp1.public_key().as_bytes().to_vec(),
        weight: 5,
    };
    assert!(matches!(
        ValidatorSet::new(vec![val1.clone(), duplicate_pk_val]),
        Err(ConsensusTypeError::DuplicateValidatorId(_))
    ));
}
