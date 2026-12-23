// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title RotsVault — Vault multisig N-de-M para operaciones de minteo en WrappedRots
/// @notice Actúa como authorizedMultisigVault para WrappedRots, previniendo bypass de quórum (VULN-03).
/// @dev Los relayers proponen depósitos; se ejecutan solo cuando se acumulan `threshold` aprobaciones de relayers registrados.
contract RotsVault {
    // ============================================================
    // EVENTOS
    // ============================================================
    event RelayerAdded(address indexed relayer);
    event RelayerRemoved(address indexed relayer);
    event ThresholdUpdated(uint256 oldThreshold, uint256 newThreshold);
    event MintProposed(bytes32 indexed proposalKey, bytes32 indexed depositId, address indexed to, uint256 amount, address proposer);
    event MintApproved(bytes32 indexed proposalKey, bytes32 indexed depositId, address indexed approver, uint256 approvalCount);
    event MintExecuted(bytes32 indexed proposalKey, bytes32 indexed depositId, address indexed to, uint256 amount);
    event AdminActionScheduled(bytes32 indexed actionId, uint256 executableAt);
    event AdminActionCanceled(bytes32 indexed actionId);
    event AdminActionExecuted(bytes32 indexed actionId);
    event WrappedRotsUpdated(address indexed oldWrappedRots, address indexed newWrappedRots);
    event OwnershipTransferStarted(address indexed previousOwner, address indexed newOwner);
    event OwnershipTransferCanceled(address indexed previousPendingOwner);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

    // ============================================================
    // ESTRUCTURAS
    // ============================================================
    struct MintProposal {
        address to;
        uint256 amount;
        bytes32 depositId;
        uint256 proposedAt;
        uint256 approvalCount;
        uint256 round;
        bool executed;
        mapping(uint256 => mapping(address => bool)) hasApprovedInRound;
    }

    // ============================================================
    // ESTADO
    // ============================================================
    address public owner;
    address public pendingOwner;
    mapping(address => bool) public isRelayer;
    address[] public relayerList;
    uint256 public threshold;
    /// @notice Propuestas indexadas por `proposalKey = keccak256(abi.encode(depositId, to, amount))`
    /// para impedir que un relayer malicioso bloquee un `depositId` con `(to, amount)` falsos.
    /// @dev Visibilidad `internal` (AUD9-B11): consultar siempre via `getProposalInfo(key)` que recalcula
    /// las aprobaciones activas con `_countActiveApprovals(p)` incluso tras `removeRelayer()`.
    mapping(bytes32 => MintProposal) internal proposals;
    /// @notice Garantiza ejecución única por `depositId` independientemente de propuestas competidoras.
    mapping(bytes32 => bool) public executedDeposits;
    bytes32[] public proposalIds;
    address public wrappedRots;
    uint256 public constant PROPOSAL_TTL = 48 hours;
    uint256 public constant ADMIN_TIMELOCK = 48 hours;
    /// @notice Acciones administrativas agendadas: `actionId => executableTimestamp` (0 si no existe).
    mapping(bytes32 => uint256) public pendingAdminActions;

    // ============================================================
    // MODIFICADORES
    // ============================================================
    modifier onlyOwner() {
        require(msg.sender == owner, "RotsVault: Solo el owner puede ejecutar esta accion");
        _;
    }

    modifier onlyRelayer() {
        require(isRelayer[msg.sender], "RotsVault: Solo relayers autorizados");
        _;
    }

    // ============================================================
    // CONSTRUCTOR
    // ============================================================
    constructor(
        address _wrappedRots,
        address[] memory _initialRelayers,
        uint256 _threshold
    ) {
        require(_wrappedRots != address(0), "RotsVault: Direccion WrappedRots invalida");
        require(_wrappedRots.code.length > 0, "RotsVault: WrappedRots debe ser un contrato desplegado");
        require(_initialRelayers.length >= _threshold, "RotsVault: Threshold mayor que numero de relayers");
        require(_threshold > 0, "RotsVault: Threshold debe ser mayor a cero");

        owner = msg.sender;
        wrappedRots = _wrappedRots;
        threshold = _threshold;

        for (uint256 i = 0; i < _initialRelayers.length; i++) {
            address r = _initialRelayers[i];
            require(r != address(0), "RotsVault: Relayer no puede ser address(0)");
            require(!isRelayer[r], "RotsVault: Relayer duplicado");
            isRelayer[r] = true;
            relayerList.push(r);
            emit RelayerAdded(r);
        }
    }

    // ============================================================
    // ADMINISTRACIÓN (PROTEGIDA POR TIMELOCK DE 48 HORAS)
    // ============================================================
    function scheduleAdminAction(bytes32 actionId) external onlyOwner {
        require(actionId != bytes32(0), "RotsVault: actionId invalido");
        require(pendingAdminActions[actionId] == 0, "RotsVault: Accion ya agendada");
        uint256 executableAt = block.timestamp + ADMIN_TIMELOCK;
        pendingAdminActions[actionId] = executableAt;
        emit AdminActionScheduled(actionId, executableAt);
    }

    function cancelAdminAction(bytes32 actionId) external onlyOwner {
        require(pendingAdminActions[actionId] != 0, "RotsVault: Accion no agendada");
        delete pendingAdminActions[actionId];
        emit AdminActionCanceled(actionId);
    }

    uint256 public constant ADMIN_GRACE_PERIOD = 7 days;

    function _consumeTimelock(bytes32 actionId) internal {
        uint256 executableAt = pendingAdminActions[actionId];
        require(executableAt != 0, "RotsVault: Accion no agendada en timelock");
        require(block.timestamp >= executableAt, "RotsVault: Timelock de 48h aun activo");
        require(block.timestamp <= executableAt + ADMIN_GRACE_PERIOD, "RotsVault: Ventana de ejecucion timelock expirada");
        delete pendingAdminActions[actionId];
        emit AdminActionExecuted(actionId);
    }

    function addRelayer(address relayer) external onlyOwner {
        require(relayer != address(0), "RotsVault: Address invalido");
        require(!isRelayer[relayer], "RotsVault: Ya es relayer");
        _consumeTimelock(keccak256(abi.encode("addRelayer", relayer)));
        isRelayer[relayer] = true;
        relayerList.push(relayer);
        emit RelayerAdded(relayer);
    }

    function removeRelayer(address relayer) external onlyOwner {
        require(isRelayer[relayer], "RotsVault: No es relayer");
        require(relayerList.length > threshold, "RotsVault: No se puede reducir por debajo del threshold");
        _consumeTimelock(keccak256(abi.encode("removeRelayer", relayer)));
        isRelayer[relayer] = false;
        for (uint256 i = 0; i < relayerList.length; i++) {
            if (relayerList[i] == relayer) {
                relayerList[i] = relayerList[relayerList.length - 1];
                relayerList.pop();
                break;
            }
        }
        emit RelayerRemoved(relayer);
    }

    function setThreshold(uint256 newThreshold) external onlyOwner {
        require(newThreshold > 0, "RotsVault: Threshold debe ser mayor a cero");
        require(newThreshold <= relayerList.length, "RotsVault: Threshold mayor que numero de relayers");
        _consumeTimelock(keccak256(abi.encode("setThreshold", newThreshold)));
        emit ThresholdUpdated(threshold, newThreshold);
        threshold = newThreshold;
    }

    function setWrappedRots(address _wrappedRots) external onlyOwner {
        require(_wrappedRots != address(0), "RotsVault: Direccion invalida");
        require(_wrappedRots.code.length > 0, "RotsVault: WrappedRots debe ser un contrato desplegado");
        _consumeTimelock(keccak256(abi.encode("setWrappedRots", _wrappedRots)));
        emit WrappedRotsUpdated(wrappedRots, _wrappedRots);
        wrappedRots = _wrappedRots;
    }

    function transferOwnership(address newOwner) external onlyOwner {
        require(newOwner != address(0), "RotsVault: Nuevo owner invalido");
        require(newOwner != owner, "RotsVault: El nuevo owner ya es el owner actual");
        _consumeTimelock(keccak256(abi.encode("transferOwnership", newOwner)));
        pendingOwner = newOwner;
        emit OwnershipTransferStarted(owner, newOwner);
    }

    function cancelOwnershipTransfer() external onlyOwner {
        require(pendingOwner != address(0), "RotsVault: No hay transferencia de propiedad pendiente");
        address prev = pendingOwner;
        pendingOwner = address(0);
        emit OwnershipTransferCanceled(prev);
    }

    function acceptOwnership() external {
        require(msg.sender == pendingOwner, "RotsVault: Solo pendingOwner puede aceptar la propiedad");
        emit OwnershipTransferred(owner, pendingOwner);
        owner = pendingOwner;
        pendingOwner = address(0);
    }

    // ============================================================
    // PROPUESTA Y APROBACIÓN DE MINT (INMUNE A FRONT-RUNNING POR 1 RELAYER)
    // ============================================================
    function computeProposalKey(
        bytes32 depositId,
        address to,
        uint256 amount
    ) public pure returns (bytes32) {
        return keccak256(abi.encode(depositId, to, amount));
    }

    function proposeMint(
        address to,
        uint256 amount,
        bytes32 depositId
    ) external onlyRelayer returns (bytes32 proposalKey) {
        require(to != address(0), "RotsVault: Destinatario invalido");
        require(amount > 0, "RotsVault: Monto debe ser mayor a cero");
        require(!executedDeposits[depositId], "RotsVault: Deposito ya ejecutado");

        proposalKey = computeProposalKey(depositId, to, amount);
        MintProposal storage p = proposals[proposalKey];
        require(!p.executed, "RotsVault: Propuesta ya ejecutada");

        if (p.proposedAt == 0) {
            p.to = to;
            p.amount = amount;
            p.depositId = depositId;
            p.proposedAt = block.timestamp;
            p.round = 1;
            p.approvalCount = 1;
            p.hasApprovedInRound[1][msg.sender] = true;
            proposalIds.push(proposalKey);
            emit MintProposed(proposalKey, depositId, to, amount, msg.sender);
            emit MintApproved(proposalKey, depositId, msg.sender, 1);
        } else if (block.timestamp > p.proposedAt + PROPOSAL_TTL) {
            uint256 newRound = p.round + 1;
            p.round = newRound;
            p.proposedAt = block.timestamp;
            p.approvalCount = 1;
            p.hasApprovedInRound[newRound][msg.sender] = true;
            emit MintProposed(proposalKey, depositId, to, amount, msg.sender);
            emit MintApproved(proposalKey, depositId, msg.sender, 1);
        } else {
            _approveMint(proposalKey);
            return proposalKey;
        }

        if (threshold == 1) {
            _executeMint(proposalKey);
        }
    }

    function approveMint(bytes32 proposalKey) external onlyRelayer {
        _approveMint(proposalKey);
    }

    function approveMintFor(
        bytes32 depositId,
        address to,
        uint256 amount
    ) external onlyRelayer {
        _approveMint(computeProposalKey(depositId, to, amount));
    }

    /**
     * @notice Ejecuta una propuesta que ya alcanzó el quórum activo (por ejemplo, tras reducir `threshold`).
     */
    function executeMint(bytes32 proposalKey) external onlyRelayer {
        MintProposal storage p = proposals[proposalKey];
        require(p.proposedAt != 0, "RotsVault: Propuesta no existe");
        require(block.timestamp <= p.proposedAt + PROPOSAL_TTL, "RotsVault: Propuesta expirada");
        _executeMint(proposalKey);
    }

    function _approveMint(bytes32 proposalKey) internal {
        MintProposal storage p = proposals[proposalKey];
        require(p.proposedAt != 0, "RotsVault: Propuesta no existe");
        require(!p.executed && !executedDeposits[p.depositId], "RotsVault: Ya ejecutado");
        require(!p.hasApprovedInRound[p.round][msg.sender], "RotsVault: Ya aprobado por este relayer");

        require(block.timestamp <= p.proposedAt + PROPOSAL_TTL, "RotsVault: Propuesta expirada");

        p.hasApprovedInRound[p.round][msg.sender] = true;
        uint256 activeApprovals = _countActiveApprovals(p);
        p.approvalCount = activeApprovals;
        emit MintApproved(proposalKey, p.depositId, msg.sender, activeApprovals);

        if (activeApprovals >= threshold) {
            _executeMint(proposalKey);
        }
    }

    function _countActiveApprovals(MintProposal storage p) internal view returns (uint256 count) {
        uint256 len = relayerList.length;
        uint256 round = p.round;
        for (uint256 i = 0; i < len; i++) {
            address r = relayerList[i];
            if (isRelayer[r] && p.hasApprovedInRound[round][r]) {
                count += 1;
            }
        }
    }

    function _executeMint(bytes32 proposalKey) internal {
        MintProposal storage p = proposals[proposalKey];
        require(!p.executed && !executedDeposits[p.depositId], "RotsVault: Ya ejecutado");
        require(_countActiveApprovals(p) >= threshold, "RotsVault: Threshold no alcanzado");
        // EVM-03: Validar que el destino posea bytecode desplegado para evitar éxito silencioso de call sobre cuentas EOA
        require(wrappedRots.code.length > 0, "RotsVault: WrappedRots no es un contrato desplegado");

        p.executed = true;
        executedDeposits[p.depositId] = true;

        (bool success, ) = wrappedRots.call(
            abi.encodeWithSignature("mint(address,uint256,bytes32)", p.to, p.amount, p.depositId)
        );
        require(success, "RotsVault: Fallo al llamar mint en WrappedRots");

        emit MintExecuted(proposalKey, p.depositId, p.to, p.amount);
    }

    // ============================================================
    // CONSULTAS
    // ============================================================
    function getProposalCount() external view returns (uint256) {
        return proposalIds.length;
    }

    function getRelayerCount() external view returns (uint256) {
        return relayerList.length;
    }

    function hasApproved(bytes32 proposalKey, address relayer) external view returns (bool) {
        MintProposal storage p = proposals[proposalKey];
        if (p.round == 0) {
            return false;
        }
        return p.hasApprovedInRound[p.round][relayer];
    }

    function getProposalInfo(bytes32 proposalKey) external view returns (
        address to,
        uint256 amount,
        uint256 proposedAt,
        uint256 approvalCount,
        bool executed,
        bool expired
    ) {
        MintProposal storage p = proposals[proposalKey];
        bool isExpired = p.proposedAt != 0 && !p.executed && block.timestamp > p.proposedAt + PROPOSAL_TTL;
        return (p.to, p.amount, p.proposedAt, _countActiveApprovals(p), p.executed, isExpired);
    }
}
