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
        bytes32 digest = keccak256(abi.encodePacked(block.chainid, address(wrots), user, amount, depositId));
        bytes32 ethDigest = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest));

        // Ordenar firmantes ascendentemente por dirección como exige WrappedRots
        uint256 firstPk = relayer1 < relayer2 ? PK1 : PK2;
        uint256 secondPk = relayer1 < relayer2 ? PK2 : PK1;

        bytes[] memory sigs = new bytes[](2);
        sigs[0] = _sign(firstPk, ethDigest);
        sigs[1] = _sign(secondPk, ethDigest);

        wrots.mintWithSignatures(user, amount, depositId, sigs);
        assert(wrots.balanceOf(user) == amount);
    }

    function _sign(uint256 pk, bytes32 ethDigest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, ethDigest);
        return abi.encodePacked(r, s, v);
    }
}
