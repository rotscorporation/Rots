// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "../WrappedRots.sol";
import "../RotsVault.sol";

interface Vm {
    function prank(address msgSender) external;
    function warp(uint256 newTimestamp) external;
    function expectRevert(bytes calldata revertData) external;
    function expectRevert() external;
    function addr(uint256 privateKey) external pure returns (address);
    function sign(uint256 privateKey, bytes32 digest) external pure returns (uint8 v, bytes32 r, bytes32 s);
}

contract RotsBridgeTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    WrappedRots private wrots;
    RotsVault private vault;

    uint256 private constant PK1 = 0xA11CE;
    uint256 private constant PK2 = 0xB0B;
    uint256 private constant PK3 = 0xCA101;

    address private relayer1;
    address private relayer2;
    address private relayer3;
    address private user = address(0x1234567890123456789012345678901234567890);

    function setUp() public {
        relayer1 = vm.addr(PK1);
        relayer2 = vm.addr(PK2);
        relayer3 = vm.addr(PK3);

        address[] memory relayers = new address[](3);
        relayers[0] = relayer1;
        relayers[1] = relayer2;
        relayers[2] = relayer3;

        wrots = new WrappedRots(relayers, 2);
        vault = new RotsVault(address(wrots), relayers, 2);

        bytes32 actionId = keccak256(abi.encode("setAuthorizedMultisigVault", address(vault)));
        wrots.scheduleAdminAction(actionId);
        vm.warp(block.timestamp + wrots.ADMIN_TIMELOCK());
        wrots.setAuthorizedMultisigVault(address(vault));
    }

    function testVaultQuorumMintAndReplayProtection() public {
        bytes32 depositId = keccak256("rots-l1-tx-001");
        uint256 amount = 1_000 * 10**18;

        vm.prank(relayer1);
        bytes32 proposalKey = vault.proposeMint(user, amount, depositId);
        assert(proposalKey == vault.computeProposalKey(depositId, user, amount));
        assert(wrots.balanceOf(user) == 0);

        // Un mismo relayer no puede aprobar dos veces en la misma ronda
        vm.prank(relayer1);
        vm.expectRevert(bytes("RotsVault: Ya aprobado por este relayer"));
        vault.approveMint(proposalKey);

        // Segunda aprobación alcanza el umbral 2-de-3 y ejecuta mint en WrappedRots
        vm.prank(relayer2);
        vault.approveMint(proposalKey);
        assert(wrots.balanceOf(user) == amount);
        assert(wrots.totalSupply() == amount);

        // No se puede volver a aprobar ni re-ejecutar el mismo depositId
        vm.prank(relayer3);
        vm.expectRevert(bytes("RotsVault: Ya ejecutado"));
        vault.approveMintFor(depositId, user, amount);
    }

    function testVaultExpirationAndNewRoundResetsApprovals() public {
        bytes32 depositId = keccak256("rots-l1-tx-expire");
        uint256 amount = 500 * 10**18;

        vm.prank(relayer1);
        bytes32 proposalKey = vault.proposeMint(user, amount, depositId);

        // Avanzar el tiempo más allá de PROPOSAL_TTL (48h)
        vm.warp(block.timestamp + 48 hours + 1);

        // approveMint debe marcar expirada y revertir
        vm.prank(relayer2);
        vm.expectRevert(bytes("RotsVault: Propuesta expirada"));
        vault.approveMint(proposalKey);

        // Al reactivar con proposeMint se abre ronda 2; relayer1 debe volver a aprobar o aprobar relayer3
        vm.prank(relayer2);
        bytes32 reactivatedKey = vault.proposeMint(user, amount, depositId);
        assert(reactivatedKey == proposalKey);
        assert(wrots.balanceOf(user) == 0);

        vm.prank(relayer3);
        vault.approveMint(proposalKey);
        assert(wrots.balanceOf(user) == amount);
    }

    function testDirectMintUnauthorizedReverts() public {
        bytes32 depositId = keccak256("rots-l1-tx-unauth");
        vm.prank(user);
        vm.expectRevert(bytes("WrappedRots: No autorizado"));
        wrots.mint(user, 100 * 10**18, depositId);
    }

    function testMaxSupplyEnforced() public {
        bytes32 depositId = keccak256("rots-l1-tx-overcap");
        uint256 overCap = wrots.MAX_SUPPLY() + 1;

        vm.prank(relayer1);
        bytes32 proposalKey = vault.proposeMint(user, overCap, depositId);

        vm.prank(relayer2);
        vm.expectRevert(bytes("RotsVault: Fallo al llamar mint en WrappedRots"));
        vault.approveMint(proposalKey);
    }

    function testMintWithSignaturesSortedThreshold() public {
        bytes32 depositId = keccak256("rots-l1-sig-001");
        uint256 amount = 250 * 10**18;
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = keccak256(abi.encode(block.chainid, address(wrots), user, amount, depositId, deadline));
        bytes32 ethDigest = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest));

        // Ordenar firmantes ascendentemente por dirección como exige WrappedRots
        uint256 firstPk = relayer1 < relayer2 ? PK1 : PK2;
        uint256 secondPk = relayer1 < relayer2 ? PK2 : PK1;

        bytes[] memory sigs = new bytes[](2);
        sigs[0] = _sign(firstPk, ethDigest);
        sigs[1] = _sign(secondPk, ethDigest);

        wrots.mintWithSignatures(user, amount, depositId, deadline, sigs);
        assert(wrots.balanceOf(user) == amount);
    }

    function testMintWithSignaturesExpiredReverts() public {
        bytes32 depositId = keccak256("rots-l1-sig-expired");
        uint256 amount = 100 * 10**18;
        uint256 expiredDeadline = block.timestamp - 1;
        bytes32 digest = keccak256(abi.encode(block.chainid, address(wrots), user, amount, depositId, expiredDeadline));
        bytes32 ethDigest = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest));

        uint256 firstPk = relayer1 < relayer2 ? PK1 : PK2;
        uint256 secondPk = relayer1 < relayer2 ? PK2 : PK1;

        bytes[] memory sigs = new bytes[](2);
        sigs[0] = _sign(firstPk, ethDigest);
        sigs[1] = _sign(secondPk, ethDigest);

        vm.expectRevert(bytes("WrappedRots: Firmas expiradas"));
        wrots.mintWithSignatures(user, amount, depositId, expiredDeadline, sigs);
    }

    function testRevokeVaultToZeroAndRejectEoa() public {
        // Rechazar EOA en setAuthorizedMultisigVault
        bytes32 eoaAction = keccak256(abi.encode("setAuthorizedMultisigVault", user));
        wrots.scheduleAdminAction(eoaAction);
        vm.warp(block.timestamp + wrots.ADMIN_TIMELOCK());
        vm.expectRevert();
        wrots.setAuthorizedMultisigVault(user);

        // Revocar vault a address(0) con timelock 48h
        bytes32 revokeAction = keccak256(abi.encode("setAuthorizedMultisigVault", address(0)));
        wrots.scheduleAdminAction(revokeAction);
        vm.warp(block.timestamp + wrots.ADMIN_TIMELOCK());
        wrots.setAuthorizedMultisigVault(address(0));
        assert(wrots.authorizedMultisigVault() == address(0));

        // Relayer individual no puede llamar mint directamente
        vm.prank(relayer1);
        vm.expectRevert(bytes("WrappedRots: Requiere llamada obligatoria desde authorizedMultisigVault verificado"));
        wrots.mint(user, 10 * 10**18, keccak256("direct-relayer-mint"));
    }

    function testUnwrapValidationDailyLimitAndReset() public {
        uint256 dailyLimit = wrots.maxDailyConversionLimit();
        bytes32 depositId = keccak256("rots-l1-unwrap-setup");
        uint256 mintAmt = dailyLimit + 1_000 * 10**18;
        vm.prank(relayer1);
        bytes32 pKey = vault.proposeMint(user, mintAmt, depositId);
        vm.prank(relayer2);
        vault.approveMint(pKey);

        string memory validRotsAddr = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        // Dirección inválida (< 128 hex chars) debe revertir
        vm.prank(user);
        vm.expectRevert();
        wrots.unwrap(100 * 10**18, "abcd");

        // Unwrap válido hasta el límite diario exacto
        vm.prank(user);
        wrots.unwrap(dailyLimit, validRotsAddr);
        assert(wrots.balanceOf(user) == 1_000 * 10**18);

        // Superar límite diario en la misma ventana debe revertir
        vm.prank(user);
        vm.expectRevert();
        wrots.unwrap(1, validRotsAddr);

        // AUD7-B13: En la frontera de 24h (1 segundo antes + 2 segundos después) el leaky bucket impide ráfaga 2x
        vm.warp(block.timestamp + 1 hours);
        vm.prank(user);
        vm.expectRevert();
        wrots.unwrap(dailyLimit / 2, validRotsAddr);

        // Tras 24 horas completas desde el último movimiento el cupo se restablece
        vm.warp(block.timestamp + 1 days + 1);
        vm.prank(user);
        wrots.unwrap(100 * 10**18, validRotsAddr);
        assert(wrots.balanceOf(user) == 900 * 10**18);
    }

    function testTimelockGracePeriodCancelAndTwoStepOwnership() public {
        address newOwner = address(0x9999999999999999999999999999999999999999);
        bytes32 actionId = keccak256(abi.encode("setAuthorizedMultisigVault", address(0)));
        wrots.scheduleAdminAction(actionId);

        // Ejecutar antes de 48h debe revertir
        vm.expectRevert();
        wrots.setAuthorizedMultisigVault(address(0));

        // Cancelar acción impide ejecutarla tras 48h
        wrots.cancelAdminAction(actionId);
        vm.warp(block.timestamp + wrots.ADMIN_TIMELOCK());
        vm.expectRevert();
        wrots.setAuthorizedMultisigVault(address(0));

        // Expiración tras grace period (7 días)
        wrots.scheduleAdminAction(actionId);
        vm.warp(block.timestamp + wrots.ADMIN_TIMELOCK() + wrots.ADMIN_GRACE_PERIOD() + 1);
        vm.expectRevert();
        wrots.setAuthorizedMultisigVault(address(0));

        // Transferencia de propiedad en 2 pasos (protegida por timelock 48h)
        bytes32 ownAction = keccak256(abi.encode("transferOwnership", newOwner));
        wrots.scheduleAdminAction(ownAction);
        vm.warp(block.timestamp + wrots.ADMIN_TIMELOCK());
        wrots.transferOwnership(newOwner);
        vm.prank(user);
        vm.expectRevert();
        wrots.acceptOwnership();

        vm.prank(newOwner);
        wrots.acceptOwnership();
        assert(wrots.owner() == newOwner);
    }

    function testPauseBlocksTransfersAndMint() public {
        wrots.setPaused(true);
        vm.prank(user);
        vm.expectRevert();
        wrots.transfer(relayer1, 1);

        vm.prank(address(vault));
        vm.expectRevert();
        wrots.mint(user, 1, keccak256("paused-mint"));
    }

    function testVaultActiveApprovalsAfterRelayerRemovalAndCompetingProposals() public {
        bytes32 depositId = keccak256("rots-l1-competing");
        uint256 amt1 = 100 * 10**18;
        uint256 amt2 = 200 * 10**18;

        vm.prank(relayer1);
        bytes32 key1 = vault.proposeMint(user, amt1, depositId);

        // Remover relayer1 con timelock 48h -> su aprobación previa ya no cuenta
        bytes32 remAction = keccak256(abi.encode("removeRelayer", relayer1));
        vault.scheduleAdminAction(remAction);
        vm.warp(block.timestamp + vault.ADMIN_TIMELOCK());
        vault.removeRelayer(relayer1);

        // Propuesta competidora con mismo depositId pero distinto monto genera proposalKey distinta
        vm.prank(relayer2);
        bytes32 key2 = vault.proposeMint(user, amt2, depositId);
        assert(key1 != key2);

        // Aprobación de relayer3 sobre key2 ejecuta amt2 y bloquea key1
        vm.prank(relayer3);
        vault.approveMint(key2);
        assert(wrots.balanceOf(user) == amt2);

        vm.prank(relayer2);
        vm.expectRevert(bytes("RotsVault: Ya ejecutado"));
        vault.approveMint(key1);
    }

    function testMintWithSignaturesRejectsUnsortedDuplicateAndReplay() public {
        bytes32 depositId = keccak256("rots-l1-sig-neg");
        uint256 amount = 50 * 10**18;
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = keccak256(abi.encode(block.chainid, address(wrots), user, amount, depositId, deadline));
        bytes32 ethDigest = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest));

        uint256 firstPk = relayer1 < relayer2 ? PK1 : PK2;
        uint256 secondPk = relayer1 < relayer2 ? PK2 : PK1;

        // Firmas duplicadas deben revertir
        bytes[] memory dupSigs = new bytes[](2);
        dupSigs[0] = _sign(firstPk, ethDigest);
        dupSigs[1] = _sign(firstPk, ethDigest);
        vm.expectRevert();
        wrots.mintWithSignatures(user, amount, depositId, deadline, dupSigs);

        // Firmas desordenadas deben revertir
        bytes[] memory revSigs = new bytes[](2);
        revSigs[0] = _sign(secondPk, ethDigest);
        revSigs[1] = _sign(firstPk, ethDigest);
        vm.expectRevert();
        wrots.mintWithSignatures(user, amount, depositId, deadline, revSigs);

        // Válido una vez, replay debe revertir
        bytes[] memory okSigs = new bytes[](2);
        okSigs[0] = _sign(firstPk, ethDigest);
        okSigs[1] = _sign(secondPk, ethDigest);
        wrots.mintWithSignatures(user, amount, depositId, deadline, okSigs);
        vm.expectRevert();
        wrots.mintWithSignatures(user, amount, depositId, deadline, okSigs);
    }

    /// AUD5-B11 / AUD5-B12: Cobertura de Conversion Pool, rotación de relayers/threshold y ownership 2-pasos de RotsVault
    function testConversionPoolRelayerRotationAndVaultOwnership() public {
        // 1. Conversion Pool: mintear al propietario, depositar, retirar con timelock de 48h y ajustar límite diario
        bytes32 poolDepId = keccak256("pool-seed-deposit");
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = keccak256(abi.encode(block.chainid, address(wrots), address(this), uint256(1_000 ether), poolDepId, deadline));
        bytes32 ethDigest = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest));
        uint256 firstPk = relayer1 < relayer2 ? PK1 : PK2;
        uint256 secondPk = relayer1 < relayer2 ? PK2 : PK1;
        bytes[] memory seedSigs = new bytes[](2);
        seedSigs[0] = _sign(firstPk, ethDigest);
        seedSigs[1] = _sign(secondPk, ethDigest);
        wrots.mintWithSignatures(address(this), 1_000 ether, poolDepId, deadline, seedSigs);

        wrots.depositToConversionPool(1_000 ether);
        require(wrots.conversionPoolReserve() == 1_000 ether, "pool deposit mismatch");

        bytes32 wdOp = keccak256(abi.encode("withdrawFromConversionPool", user, uint256(400 ether)));
        vm.expectRevert();
        wrots.withdrawFromConversionPool(user, 400 ether);
        wrots.scheduleAdminAction(wdOp);
        vm.warp(block.timestamp + 48 hours);
        wrots.withdrawFromConversionPool(user, 400 ether);
        require(wrots.conversionPoolReserve() == 600 ether, "pool withdraw mismatch");
        require(wrots.balanceOf(user) == 400 ether, "user withdraw balance mismatch");

        bytes32 limOp = keccak256(abi.encode("setMaxDailyConversionLimit", uint256(2_000_000 ether)));
        wrots.scheduleAdminAction(limOp);
        vm.warp(block.timestamp + 48 hours);
        wrots.setMaxDailyConversionLimit(2_000_000 ether);
        require(wrots.maxDailyConversionLimit() == 2_000_000 ether, "daily limit mismatch");

        // 2. addRelayer + setThreshold + removeRelayer (AUD5-B11: actualiza bridgeRelayer si se remueve el principal)
        address relayer4 = address(0x4444);
        bytes32 addOp = keccak256(abi.encode("addRelayer", relayer4));
        wrots.scheduleAdminAction(addOp);
        vm.warp(block.timestamp + 48 hours);
        wrots.addRelayer(relayer4);
        require(wrots.isRelayer(relayer4), "relayer4 not added");

        bytes32 thOp = keccak256(abi.encode("setThreshold", uint256(3)));
        wrots.scheduleAdminAction(thOp);
        vm.warp(block.timestamp + 48 hours);
        wrots.setThreshold(3);
        require(wrots.threshold() == 3, "threshold mismatch");

        address primaryRelayer = wrots.bridgeRelayer();
        bytes32 remOp = keccak256(abi.encode("removeRelayer", primaryRelayer));
        wrots.scheduleAdminAction(remOp);
        vm.warp(block.timestamp + 48 hours);
        wrots.removeRelayer(primaryRelayer);
        require(!wrots.isRelayer(primaryRelayer), "primary relayer still active");
        require(wrots.bridgeRelayer() != primaryRelayer, "bridgeRelayer not rotated");

        // 3. Transferencia de ownership en 2 pasos de RotsVault (con timelock de 48h)
        address newOwner = address(0x9999);
        bytes32 vaultOwnOp = keccak256(abi.encode("transferOwnership", newOwner));
        vault.scheduleAdminAction(vaultOwnOp);
        vm.warp(block.timestamp + 48 hours);
        vault.transferOwnership(newOwner);
        require(vault.pendingOwner() == newOwner, "pendingOwner mismatch");
        vm.prank(newOwner);
        vault.acceptOwnership();
        require(vault.owner() == newOwner, "newOwner mismatch");
    }

    /// AUD8-A01: El leaky bucket de unwrap() debe actualizar currentDayTimestamp al pasar desde 0
    /// para impedir ráfagas 2x en la frontera del día, y setMaxDailyConversionLimit debe acotar <= MAX_SUPPLY.
    function testUnwrapLeakyBucketBlocksBoundaryBurstFromZero() public {
        uint256 maxDaily = wrots.maxDailyConversionLimit(); // 5_000_000 ether
        uint256 totalMint = maxDaily * 2;
        bytes32 depId = keccak256("aud8-a01-burst-mint");
        uint256 deadline = block.timestamp + 2 hours;
        bytes32 digest = keccak256(abi.encode(block.chainid, address(wrots), user, totalMint, depId, deadline));
        bytes32 ethDigest = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest));
        uint256 firstPk = relayer1 < relayer2 ? PK1 : PK2;
        uint256 secondPk = relayer1 < relayer2 ? PK2 : PK1;
        bytes[] memory sigs = new bytes[](2);
        sigs[0] = _sign(firstPk, ethDigest);
        sigs[1] = _sign(secondPk, ethDigest);
        wrots.mintWithSignatures(user, totalMint, depId, deadline, sigs);

        string memory validRotsAddr = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        // 1. Esperar 23h 59m 59s con currentDayConvertedAmount == 0 y ejecutar unwrap por el 100% del límite diario
        uint256 t0 = wrots.currentDayTimestamp();
        vm.warp(t0 + 1 days - 1);
        vm.prank(user);
        wrots.unwrap(maxDaily, validRotsAddr);
        require(wrots.currentDayTimestamp() == t0 + 1 days - 1, "timestamp not anchored on unwrap from zero");

        // 2. 1 segundo después (t0 + 1 days): un segundo unwrap por el límite diario DEBE revertir (sin ráfaga 2x)
        vm.warp(t0 + 1 days);
        vm.prank(user);
        vm.expectRevert("WrappedRots: Excede el cupo diario de conversion del pool");
        wrots.unwrap(maxDaily, validRotsAddr);

        // 3. setMaxDailyConversionLimit > MAX_SUPPLY debe revertir
        uint256 tooHigh = wrots.MAX_SUPPLY() + 1;
        bytes32 limOp = keccak256(abi.encode("setMaxDailyConversionLimit", tooHigh));
        wrots.scheduleAdminAction(limOp);
        vm.warp(block.timestamp + 48 hours);
        vm.expectRevert("WrappedRots: Limite diario fuera de rango");
        wrots.setMaxDailyConversionLimit(tooHigh);
    }

    function testAudB04RejectDirectTransferToTokenContract() public {
        uint256 amt = 500 ether;
        bytes32 depId = keccak256("aud-b04-direct-transfer");
        vm.prank(relayer1);
        vault.proposeMint(user, amt, depId);
        vm.prank(relayer2);
        vault.approveMintFor(depId, user, amt);

        vm.prank(user);
        vm.expectRevert("WrappedRots: Use depositToConversionPool para enviar al contrato");
        wrots.transfer(address(wrots), 100 ether);
    }

    function testAudB05ExecuteMintAfterThresholdReduction() public {
        // Subir umbral a 3 relayers
        bytes32 opUp = keccak256(abi.encode("setThreshold", uint256(3)));
        vault.scheduleAdminAction(opUp);
        vm.warp(block.timestamp + 48 hours);
        vault.setThreshold(3);

        // Programar bajada de umbral a 2 con timelock de 48h
        bytes32 opDown = keccak256(abi.encode("setThreshold", uint256(2)));
        vault.scheduleAdminAction(opDown);
        vm.warp(block.timestamp + 47 hours);

        // Crear propuesta con 2 aprobaciones (debajo de threshold=3) dentro del TTL
        bytes32 depId = keccak256("aud-b05-threshold-drop-active");
        vm.prank(relayer1);
        bytes32 key = vault.proposeMint(user, 250 ether, depId);
        vm.prank(relayer2);
        vault.approveMintFor(depId, user, 250 ether);
        assert(wrots.balanceOf(user) == 0);

        // Completar timelock y reducir umbral a 2
        vm.warp(block.timestamp + 1 hours);
        vault.setThreshold(2);

        // executeMint permite desbloquear la propuesta sin esperar 48h de expiración
        vm.prank(relayer1);
        vault.executeMint(key);
        assert(wrots.balanceOf(user) == 250 ether);
    }

    function testAud9M11RejectMintToContractAddress() public {
        bytes32 depositId = keccak256("aud9-m11-self-mint");
        uint256 amount = 100 ether;
        uint256 deadline = block.timestamp + 1 hours;

        bytes32 digest = keccak256(
            abi.encode(block.chainid, address(wrots), address(wrots), amount, depositId, deadline)
        );
        bytes32 ethDigest = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest));

        bytes[] memory sigs = new bytes[](2);
        if (relayer1 < relayer2) {
            sigs[0] = _sign(PK1, ethDigest);
            sigs[1] = _sign(PK2, ethDigest);
        } else {
            sigs[0] = _sign(PK2, ethDigest);
            sigs[1] = _sign(PK1, ethDigest);
        }

        vm.expectRevert(bytes("WrappedRots: No se permite mintear al propio contrato"));
        wrots.mintWithSignatures(address(wrots), amount, depositId, deadline, sigs);
    }

    function testAud9B10RejectZeroRotsAddressUnwrap() public {
        bytes32 depositId = keccak256("aud9-b10-fund");
        uint256 amount = 50 ether;
        uint256 deadline = block.timestamp + 1 hours;

        bytes32 digest = keccak256(abi.encode(block.chainid, address(wrots), user, amount, depositId, deadline));
        bytes32 ethDigest = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest));

        bytes[] memory sigs = new bytes[](2);
        if (relayer1 < relayer2) {
            sigs[0] = _sign(PK1, ethDigest);
            sigs[1] = _sign(PK2, ethDigest);
        } else {
            sigs[0] = _sign(PK2, ethDigest);
            sigs[1] = _sign(PK1, ethDigest);
        }
        wrots.mintWithSignatures(user, amount, depositId, deadline, sigs);

        string memory zeroAddr = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
        vm.prank(user);
        vm.expectRevert(bytes("WrappedRots: Direccion Rots no puede ser nula"));
        wrots.unwrap(10 ether, zeroAddr);
    }

    function testAud10M09RejectWithdrawToContractAddress() public {
        bytes32 depositId = keccak256("aud10-m09-pool-seed");
        uint256 amount = 500 ether;
        uint256 deadline = block.timestamp + 1 hours;

        bytes32 digest = keccak256(abi.encode(block.chainid, address(wrots), address(this), amount, depositId, deadline));
        bytes32 ethDigest = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest));

        bytes[] memory sigs = new bytes[](2);
        if (relayer1 < relayer2) {
            sigs[0] = _sign(PK1, ethDigest);
            sigs[1] = _sign(PK2, ethDigest);
        } else {
            sigs[0] = _sign(PK2, ethDigest);
            sigs[1] = _sign(PK1, ethDigest);
        }
        wrots.mintWithSignatures(address(this), amount, depositId, deadline, sigs);
        wrots.depositToConversionPool(amount);

        bytes32 wdOp = keccak256(abi.encode("withdrawFromConversionPool", address(wrots), uint256(100 ether)));
        wrots.scheduleAdminAction(wdOp);
        vm.warp(block.timestamp + wrots.ADMIN_TIMELOCK());

        vm.expectRevert(bytes("WrappedRots: No se puede retirar hacia el propio contrato"));
        wrots.withdrawFromConversionPool(address(wrots), 100 ether);
    }

    function testAud10B05LeakyBucketNoZeroDecayReset() public {
        // Configurar un limite diario < 1 days para que elapsed cortos produzcan decayed == 0
        uint256 smallLimit = 1000;
        bytes32 limOp = keccak256(abi.encode("setMaxDailyConversionLimit", smallLimit));
        wrots.scheduleAdminAction(limOp);
        vm.warp(block.timestamp + wrots.ADMIN_TIMELOCK());
        wrots.setMaxDailyConversionLimit(smallLimit);

        // Fondear usuario
        bytes32 depositId = keccak256("aud10-b05-fund");
        uint256 deadline = block.timestamp + 1 hours;
        bytes32 digest = keccak256(abi.encode(block.chainid, address(wrots), user, uint256(1000), depositId, deadline));
        bytes32 ethDigest = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest));
        bytes[] memory sigs = new bytes[](2);
        if (relayer1 < relayer2) {
            sigs[0] = _sign(PK1, ethDigest);
            sigs[1] = _sign(PK2, ethDigest);
        } else {
            sigs[0] = _sign(PK2, ethDigest);
            sigs[1] = _sign(PK1, ethDigest);
        }
        wrots.mintWithSignatures(user, 1000, depositId, deadline, sigs);

        string memory validRotsAddr = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        // Primer unwrap desde 0 ancla currentDayTimestamp = t0
        uint256 t0 = block.timestamp;
        vm.prank(user);
        wrots.unwrap(10, validRotsAddr);
        require(wrots.currentDayTimestamp() == t0, "t0 anchor mismatch");
        require(wrots.currentDayConvertedAmount() == 10, "initial converted mismatch");

        // Avanzar 10s: decayed = (1000 * 10) / 86400 == 0 -> NO debe reiniciar currentDayTimestamp
        vm.warp(t0 + 10);
        vm.prank(user);
        wrots.unwrap(10, validRotsAddr);
        require(wrots.currentDayTimestamp() == t0, "zero decay must not reset timestamp");
        require(wrots.currentDayConvertedAmount() == 20, "converted amount mismatch");

        // Avanzar a t0 + 90s: decayed = (1000 * 90) / 86400 == 1 > 0 -> SI descuenta y actualiza timestamp
        vm.warp(t0 + 90);
        vm.prank(user);
        wrots.unwrap(10, validRotsAddr);
        require(wrots.currentDayTimestamp() == t0 + 90, "nonzero decay must update timestamp");
        require(wrots.currentDayConvertedAmount() == 29, "decayed converted amount mismatch");
    }

    /// AUD17-B07: setBridgeRelayer exige que newRelayer haya sido agregado previamente via addRelayer.
    function testAud17B07SetBridgeRelayerRequiresExistingRelayer() public {
        address outsider = address(0xBEEF);

        bytes32 setOutsiderOp = keccak256(abi.encode("setBridgeRelayer", outsider));
        wrots.scheduleAdminAction(setOutsiderOp);
        vm.warp(block.timestamp + wrots.ADMIN_TIMELOCK());
        vm.expectRevert(bytes("WrappedRots: Relayer debe agregarse previamente via addRelayer"));
        wrots.setBridgeRelayer(outsider);
        assert(!wrots.isRelayer(outsider));

        // Tras agregarlo via addRelayer (con timelock 48h), setBridgeRelayer debe funcionar
        bytes32 addOp = keccak256(abi.encode("addRelayer", outsider));
        wrots.scheduleAdminAction(addOp);
        vm.warp(block.timestamp + wrots.ADMIN_TIMELOCK());
        wrots.addRelayer(outsider);
        assert(wrots.isRelayer(outsider));

        // setOutsiderOp sigue agendada y dentro de la ventana de gracia (48h < 7d)
        wrots.setBridgeRelayer(outsider);
        assert(wrots.bridgeRelayer() == outsider);
    }

    function _sign(uint256 pk, bytes32 ethDigest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, ethDigest);
        return abi.encodePacked(r, s, v);
    }
}
