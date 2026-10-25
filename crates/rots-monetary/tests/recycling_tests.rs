use rots_monetary::{BlockRewardCalculator, RecycledSupplyPool};
use rots_types::{Amount, BlockHeight};

#[test]
fn test_recycled_pool_genesis_zero_release() {
    let mut pool = RecycledSupplyPool::new();
    let slashed_tokens = Amount::from_tokens(1000).unwrap();
    pool.deposit_slashed(slashed_tokens).unwrap();

    // En bloque Génesis (h = 0) no se puede liberar subsidio
    let release_0 = pool
        .release_for_block(BlockHeight::GENESIS, BlockHeight::new(10_000))
        .unwrap();
    assert_eq!(release_0, Amount::ZERO);
    assert_eq!(pool.unreleased_amount(), slashed_tokens);
    assert_eq!(pool.total_reissued(), Amount::ZERO);
}

#[test]
fn test_recycled_pool_smooth_drip_and_conservation() {
    let mut pool = RecycledSupplyPool::new();
    let initial_slashed = Amount::from_tokens(10_000).unwrap();
    pool.deposit_slashed(initial_slashed).unwrap();

    let total_blocks = BlockHeight::new(100);
    let mut total_accumulated_released = Amount::ZERO;

    // Simulamos la liberación a lo largo de 100 bloques
    for h in 1..=100 {
        let portion = pool
            .release_for_block(BlockHeight::new(h), total_blocks)
            .unwrap();
        assert!(portion > Amount::ZERO, "Cada bloque debe recibir su cuota de reciclaje");
        total_accumulated_released = total_accumulated_released.checked_add(portion).unwrap();
    }

    // Al finalizar los 100 bloques, se debió redistribuir la totalidad (o hasta el último satoshi de residuo)
    assert_eq!(pool.unreleased_amount(), Amount::ZERO);
    assert_eq!(pool.total_reissued(), initial_slashed);
    assert_eq!(total_accumulated_released, initial_slashed);
}

#[test]
fn test_block_reward_with_recycling_integration() {
    let total_blocks = BlockHeight::new(1000);
    let h1 = BlockHeight::new(1);

    let base_reward = BlockRewardCalculator::block_reward(h1, total_blocks).unwrap();
    let recycled_portion = Amount::from_tokens(5).unwrap();

    let combined = BlockRewardCalculator::block_reward_with_recycling(h1, total_blocks, recycled_portion)
        .unwrap();

    assert_eq!(
        combined,
        base_reward.checked_add(recycled_portion).unwrap(),
        "El subsidio total con reciclaje debe ser la suma exacta del subsidio base más la cuota reciclada"
    );

    // En bloque Génesis siempre debe ser CERO
    let genesis_combined = BlockRewardCalculator::block_reward_with_recycling(
        BlockHeight::GENESIS,
        total_blocks,
        recycled_portion,
    )
    .unwrap();
    assert_eq!(genesis_combined, Amount::ZERO);
}
