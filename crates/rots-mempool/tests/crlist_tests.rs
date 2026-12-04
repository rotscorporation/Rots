use rots_crypto_hash::hash512;
use rots_crypto_pqc::MlDsa87KeyPair;
use rots_mempool::{
    InclusionList, InclusionListGenerator, InclusionListValidator, Mempool, MempoolConfig,
    MempoolError,
};
use rots_tx::{OutPoint, Transaction, TxInput, TxOutput};
use rots_types::{Amount, BlockHeight};
use rots_utxo::{UtxoEntry, UtxoSet};

fn create_valid_tx(seed: &[u8]) -> Transaction {
    let kp = MlDsa87KeyPair::generate().unwrap();
    let outpoint = OutPoint::new(hash512(seed), 0);
    let mut tx = Transaction::new(
        1,
        vec![TxInput::new(outpoint, vec![], kp.public_key().as_bytes().to_vec())],
        vec![TxOutput::new(Amount::from_tokens(1).unwrap(), hash512(b"dest"))],
        BlockHeight::new(0),
    )
    .unwrap();
    let sig = kp.sign(tx.sighash(0).unwrap().as_bytes()).unwrap();
    tx.inputs[0].signature = sig.as_bytes().to_vec();
    tx
}

#[test]
fn test_crlist_generation_from_aged_transactions() {
    let mut utxo_set = UtxoSet::new();
    let mut mempool = Mempool::new(MempoolConfig::default());
    let kp = MlDsa87KeyPair::generate().unwrap();

    let addr = hash512(kp.public_key().as_bytes());
    let op = OutPoint::new(hash512(b"aged_tx_base"), 0);
    utxo_set.insert(
        op,
        UtxoEntry::new_regular(TxOutput::new(Amount::from_tokens(10).unwrap(), addr), BlockHeight::new(0)),
    );

    let mut tx = Transaction::new(
        1,
        vec![TxInput::new(op, vec![], kp.public_key().as_bytes().to_vec())],
        vec![TxOutput::new(Amount::from_tokens(9).unwrap(), hash512(b"d"))],
        BlockHeight::new(0),
    )
    .unwrap();
    let sig = kp.sign(tx.sighash(0).unwrap().as_bytes()).unwrap();
    tx.inputs[0].signature = sig.as_bytes().to_vec();

    // Insertamos a tiempo t=100
    mempool.insert(tx.clone(), &utxo_set, BlockHeight::new(1), 100).unwrap();

    // A tiempo t=102 (edad = 2s < 5s), no califica
    let crlist_young = InclusionListGenerator::generate_crlist(&mempool, 102, 5, 10);
    assert_eq!(crlist_young.len(), 0);

    // A tiempo t=110 (edad = 10s >= 5s), califica en la lista de inclusión
    let crlist_mature = InclusionListGenerator::generate_crlist(&mempool, 110, 5, 10);
    assert_eq!(crlist_mature.len(), 1);
    assert_eq!(crlist_mature.required_transactions[0].tx_id(), tx.tx_id());
}

#[test]
fn test_crlist_anti_censorship_rejection() {
    let tx1 = create_valid_tx(b"tx_1");
    let tx2_censored = create_valid_tx(b"tx_censored");

    let crlist = InclusionList::new(vec![tx2_censored.clone()]);

    // El líder propone un bloque que incluye tx1, pero intenta censurar tx2_censored
    // Capacidad del bloque: 2 MB (sobra espacio)
    let block = vec![tx1.clone()];
    let max_weight = 2_000_000;

    let res = InclusionListValidator::validate_block_against_crlist(&block, &crlist, max_weight);

    // DEBE SER RECHAZADO: El líder intentó omitir tx2 teniendo espacio disponible
    assert!(
        matches!(res, Err(MempoolError::InclusionListViolation { .. })),
        "El intento de censura debe invalidar el bloque"
    );

    // Si el líder es honesto e incluye tx2, el bloque es aprobado
    let honest_block = vec![tx1, tx2_censored];
    let res_ok = InclusionListValidator::validate_block_against_crlist(&honest_block, &crlist, max_weight);
    assert_eq!(res_ok, Ok(()));
}

#[test]
fn test_crlist_capacity_saturation_excused() {
    let tx_required = create_valid_tx(b"tx_req");
    let crlist = InclusionList::new(vec![tx_required.clone()]);

    let tx_filler = create_valid_tx(b"tx_filler");
    let filler_size = tx_filler.size_bytes();

    // Configuramos el límite del bloque para que quepa exactamente tx_filler pero NO tx_required
    let block = vec![tx_filler];
    let tight_max_weight = filler_size + 10; // no caben ambas

    // La omisión es legal porque el bloque está saturado a su capacidad máxima
    let res = InclusionListValidator::validate_block_against_crlist(&block, &crlist, tight_max_weight);
    assert_eq!(res, Ok(()), "La omisión por saturación de bloque es legítima");
}

#[test]
fn test_signed_inclusion_list_and_utxo_aware_validation() {
    use rots_mempool::SignedInclusionList;

    let val_kp = MlDsa87KeyPair::generate().unwrap();
    let val_pk = val_kp.public_key().as_bytes().to_vec();
    let val_id = hash512(&val_pk);

    let tx_stale = create_valid_tx(b"tx_stale_utxo");
    let crlist = InclusionList::new(vec![tx_stale.clone()]);

    // Firmar, serializar y verificar SignedInclusionList
    let signed = SignedInclusionList::sign(val_id, 42, crlist.clone(), &val_kp).unwrap();
    assert!(signed.verify(&val_pk).is_ok());

    let raw = signed.to_bytes();
    let decoded = SignedInclusionList::from_bytes(&raw).unwrap();
    assert_eq!(decoded, signed);
    assert!(decoded.verify(&val_pk).is_ok());

    // Alterar la vista o la firma debe invalidar la verificación
    let mut tampered = decoded.clone();
    tampered.view += 1;
    assert!(tampered.verify(&val_pk).is_err());

    // Con UtxoSet vacío (el UTXO de tx_stale ya no existe), validate_block_against_crlist_with_utxo
    // excusa la omisión sin falsos positivos de censura
    let empty_utxo = UtxoSet::new();
    let empty_block: Vec<Transaction> = Vec::new();
    assert!(InclusionListValidator::validate_block_against_crlist_with_utxo(
        &empty_block,
        &crlist,
        2_000_000,
        &empty_utxo,
        BlockHeight::new(5),
    )
    .is_ok());
}
