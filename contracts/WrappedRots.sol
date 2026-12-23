// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @dev Interfaz estándar ERC20 según EIP-20.
 */
interface IERC20 {
    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    function totalSupply() external view returns (uint256);
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 value) external returns (bool);
    function allowance(address owner, address spender) external view returns (uint256);
    function approve(address spender, uint256 value) external returns (bool);
    function transferFrom(address from, address to, uint256 value) external returns (bool);
}

/**
 * @dev Interfaz para metadatos ERC20.
 */
interface IERC20Metadata is IERC20 {
    function name() external view returns (string memory);
    function symbol() external view returns (string memory);
    function decimals() external view returns (uint8);
}

/**
 * @title WrappedRots (wROTS)
 * @notice Representación sintética y líquida 1:1 de Rots para intercambios descentralizados (Uniswap, SushiSwap, PancakeSwap).
 * 
 * Cada 1 wROTS (10^18 wei) equivale exactamente a 1 ROTS (10^18 allianz, unidades atómicas nativas en L1, CONVERSION_FACTOR = 1) custodiado en la bóveda
 * soberana de la red principal de Rots mediante el comité de consenso BFT.
 * 
 * Incorpora autorización multi-firma (N-de-M / Threshold Signatures) para minteo, eliminando cualquier
 * punto único de fallo (Single Point of Failure) en el puente entre L1 y EVM.
 */
contract WrappedRots is IERC20, IERC20Metadata {
    string private constant _name = "Wrapped Rots";
    string private constant _symbol = "wROTS";
    uint8 private constant _decimals = 18;

    /// @notice Suministro máximo absoluto de wROTS (100 millones de tokens con 18 decimales).
    /// Previene ataques de minteo infinito (Infinite Mint) en caso de compromiso de claves del puente.
    uint256 public constant MAX_SUPPLY = 100_000_000 * 10**18;

    /// @notice Factor de conversión de precisión entre unidades EVM (18 decimales) y L1 Rots (18 decimales nativos en Allianz): 10^0 = 1.
    /// Garantiza la equivalencia 1:1 exacta sin pérdida de fracciones ni desbalances por truncamiento.
    uint256 public constant CONVERSION_FACTOR = 1;

    uint256 private _totalSupply;
    mapping(address => uint256) private _balances;
    mapping(address => mapping(address => uint256)) private _allowances;

    /// @notice Reserva total depositada en el pool de conversión y respaldo de liquidez.
    uint256 public conversionPoolReserve;

    /// @notice Límite máximo diario de conversión/unwrap para mitigar ataques de drenaje rápido.
    uint256 public maxDailyConversionLimit;

    /// @notice Cantidad acumulada convertida en la ventana diaria actual.
    uint256 public currentDayConvertedAmount;

    /// @notice Timestamp del inicio de la ventana de 24 horas actual.
    uint256 public currentDayTimestamp;

    /// @notice Contrato multisig formalmente autorizado (e.g. Gnosis Safe) para minteo directo.
    address public authorizedMultisigVault;

    /// @notice Dirección principal o multisig del puente (para compatibilidad de consulta).
    address public bridgeRelayer;

    /// @notice Lista de miembros autorizados del comité de relayers del puente.
    address[] public relayers;

    /// @notice Mapeo de verificación rápida de miembros del comité multisig.
    mapping(address => bool) public isRelayer;

    /// @notice Umbral mínimo de firmas requerido para autorizar un minteo (N-de-M).
    uint256 public threshold;

    /// @notice Registro de transacciones de depósito ya ejecutadas para evitar ataques de repetición (Replay Attacks).
    mapping(bytes32 => bool) public executedDeposits;

    /// @notice Propietario actual del contrato para administración y gobernanza.
    address public owner;

    /// @notice Propietario propuesto en proceso de transferencia de propiedad en dos etapas.
    address public pendingOwner;

    /// @notice Interruptor de pausa para emergencias de seguridad.
    bool public paused;

    /// @notice Contador determinista de eventos de desempaquetado (unwrap).
    uint256 public unwrapNonce;

    /// @notice Retardo obligatorio de gobernanza (48h) para operaciones administrativas críticas.
    uint256 public constant ADMIN_TIMELOCK = 48 hours;

    /// @notice Acciones administrativas agendadas: `actionId => executableTimestamp` (0 si no existe).
    mapping(bytes32 => uint256) public pendingAdminActions;

    // Eventos
    event AdminActionScheduled(bytes32 indexed actionId, uint256 executableAt);
    event AdminActionCanceled(bytes32 indexed actionId);
    event AdminActionExecuted(bytes32 indexed actionId);
    event BridgeRelayerUpdated(address indexed oldRelayer, address indexed newRelayer);
    event RelayerAdded(address indexed relayer);
    event RelayerRemoved(address indexed relayer);
    event ThresholdUpdated(uint256 oldThreshold, uint256 newThreshold);
    event DepositExecuted(bytes32 indexed depositId, address indexed recipient, uint256 amount);
    event OwnershipTransferStarted(address indexed previousOwner, address indexed newOwner);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
    event OwnershipTransferCanceled(address indexed owner, address indexed canceledPendingOwner);
    event PausedStateChanged(bool isPaused);
    event Minted(address indexed recipient, uint256 amount);
    event UnwrapInitiated(
        address indexed sender,
        string rotsAddress,
        uint256 amount,
        uint256 l1Amount,
        uint256 indexed nonce
    );
    event ConversionPoolDeposit(address indexed depositor, uint256 amount, uint256 newReserve);
    event ConversionPoolWithdraw(address indexed recipient, uint256 amount, uint256 newReserve);
    event ConversionPoolLimitUpdated(uint256 oldLimit, uint256 newLimit);
    event AuthorizedMultisigVaultUpdated(address indexed oldVault, address indexed newVault);

    modifier onlyOwner() {
        require(msg.sender == owner, "WrappedRots: Solo el propietario puede ejecutar esta accion");
        _;
    }

    modifier onlyBridgeRelayer() {
        require(
            isRelayer[msg.sender] || (authorizedMultisigVault != address(0) && msg.sender == authorizedMultisigVault),
            "WrappedRots: No autorizado"
        );
        _;
    }

    modifier whenNotPaused() {
        require(!paused, "WrappedRots: Contrato pausado temporalmente");
        _;
    }

    /**
     * @notice Inicializa el contrato configurando el comité multi-firma y el umbral N-de-M.
     * @param _initialRelayers Lista inicial de direcciones del comité de relayers (EOAs o contratos multisig).
     * @param _threshold Número mínimo de firmas requeridas para autorizar operaciones del puente.
     */
    constructor(address[] memory _initialRelayers, uint256 _threshold) {
        require(_initialRelayers.length > 0, "WrappedRots: Se requiere al menos un relayer");
        require(_threshold > 0 && _threshold <= _initialRelayers.length, "WrappedRots: Umbral invalido");

        owner = msg.sender;
        threshold = _threshold;
        bridgeRelayer = _initialRelayers[0];

        for (uint256 i = 0; i < _initialRelayers.length; i++) {
            address r = _initialRelayers[i];
            require(r != address(0), "WrappedRots: Relayer no puede ser direccion cero");
            require(!isRelayer[r], "WrappedRots: Relayer duplicado");
            isRelayer[r] = true;
            relayers.push(r);
            emit RelayerAdded(r);
        }

        paused = false;
        unwrapNonce = 0;
        conversionPoolReserve = 0;
        maxDailyConversionLimit = 5_000_000 * 10**18; // 5M wROTS de cuota diaria de salida por defecto
        currentDayConvertedAmount = 0;
        currentDayTimestamp = block.timestamp;

        emit OwnershipTransferred(address(0), msg.sender);
        emit BridgeRelayerUpdated(address(0), bridgeRelayer);
        emit ThresholdUpdated(0, _threshold);
        emit ConversionPoolLimitUpdated(0, maxDailyConversionLimit);
    }

    function name() public pure override returns (string memory) {
        return _name;
    }

    function symbol() public pure override returns (string memory) {
        return _symbol;
    }

    function decimals() public pure override returns (uint8) {
        return _decimals;
    }

    function totalSupply() public view override returns (uint256) {
        return _totalSupply;
    }

    function balanceOf(address account) public view override returns (uint256) {
        return _balances[account];
    }

    function transfer(address to, uint256 value) public override whenNotPaused returns (bool) {
        _transfer(msg.sender, to, value);
        return true;
    }

    function allowance(address account, address spender) public view override returns (uint256) {
        return _allowances[account][spender];
    }

    function approve(address spender, uint256 value) public override whenNotPaused returns (bool) {
        _approve(msg.sender, spender, value);
        return true;
    }

    function transferFrom(address from, address to, uint256 value) public override whenNotPaused returns (bool) {
        uint256 currentAllowance = _allowances[from][msg.sender];
        require(currentAllowance >= value, "WrappedRots: Limite de gasto insuficiente");
        unchecked {
            _approve(from, msg.sender, currentAllowance - value);
        }
        _transfer(from, to, value);
        return true;
    }

    /**
     * @notice Mintea nuevos tokens wROTS validando las firmas criptográficas del comité multisig N-de-M.
     * @dev Protegido estrictamente contra Infinite Mint y Replay Attacks mediante `depositId` y orden de firmantes.
     * @param to Dirección de destino en Ethereum/EVM.
     * @param amount Cantidad en wei de wROTS (1 ROTS = 10^18 wei).
     * @param depositId Identificador único del depósito emitido en la cadena soberana ROTS.
     * @param signatures Arreglo de firmas ECDSA (65 bytes c/u) ordenadas ascendentemente por dirección del firmante.
     */
    function mintWithSignatures(
        address to,
        uint256 amount,
        bytes32 depositId,
        uint256 deadline,
        bytes[] calldata signatures
    ) external whenNotPaused {
        require(block.timestamp <= deadline, "WrappedRots: Firmas expiradas");
        require(to != address(0), "WrappedRots: No se permite mintear a direccion cero");
        require(to != address(this), "WrappedRots: No se permite mintear al propio contrato");
        require(amount > 0, "WrappedRots: La cantidad a mintear debe ser mayor a cero");
        require(_totalSupply + amount <= MAX_SUPPLY, "WrappedRots: Excede el suministro maximo de 100M wROTS");
        require(!executedDeposits[depositId], "WrappedRots: Deposito ya procesado");
        require(signatures.length >= threshold, "WrappedRots: Firmas insuficientes para alcanzar umbral");

        bytes32 digest = keccak256(abi.encode(block.chainid, address(this), to, amount, depositId, deadline));
        bytes32 ethSignedDigest = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", digest));

        address lastSigner = address(0);
        uint256 validSignatures = 0;

        for (uint256 i = 0; i < signatures.length; i++) {
            address signer = recoverSigner(ethSignedDigest, signatures[i]);
            require(isRelayer[signer], "WrappedRots: Firmante no autorizado en comite");
            require(signer > lastSigner, "WrappedRots: Firmas duplicadas o fuera de orden");
            lastSigner = signer;
            validSignatures++;
            if (validSignatures == threshold) {
                break;
            }
        }

        executedDeposits[depositId] = true;
        _totalSupply += amount;
        unchecked {
            _balances[to] += amount;
        }

        emit Transfer(address(0), to, amount);
        emit Minted(to, amount);
        emit DepositExecuted(depositId, to, amount);
    }

    /**
     * @notice Mintea nuevos tokens directamente cuando es invocado por un contrato multi-firma autorizado (e.g. Gnosis Safe).
     * @dev Exige que msg.sender sea estrictamente el contrato authorizedMultisigVault verificado para evitar bypass de umbral.
     * @param to Dirección de destino en Ethereum/EVM.
     * @param amount Cantidad en wei de wROTS (1 ROTS = 10^18 wei).
     * @param depositId Identificador único del depósito en L1 Rots.
     */
    function mint(
        address to,
        uint256 amount,
        bytes32 depositId
    ) external onlyBridgeRelayer whenNotPaused {
        require(
            authorizedMultisigVault != address(0) && msg.sender == authorizedMultisigVault,
            "WrappedRots: Requiere llamada obligatoria desde authorizedMultisigVault verificado"
        );
        require(to != address(0), "WrappedRots: No se permite mintear a direccion cero");
        require(to != address(this), "WrappedRots: No se permite mintear al propio contrato");
        require(amount > 0, "WrappedRots: La cantidad a mintear debe ser mayor a cero");
        require(_totalSupply + amount <= MAX_SUPPLY, "WrappedRots: Excede el suministro maximo de 100M wROTS");
        require(!executedDeposits[depositId], "WrappedRots: Deposito ya procesado");

        executedDeposits[depositId] = true;
        _totalSupply += amount;
        unchecked {
            _balances[to] += amount;
        }

        emit Transfer(address(0), to, amount);
        emit Minted(to, amount);
        emit DepositExecuted(depositId, to, amount);
    }

    /**
     * @notice Quema tokens wROTS en el Pool de Conversión e inicia la liberación de ROTS nativos en L1 con paridad 1:1.
     * @dev Respeta la paridad 10^18 wei = 10^18 allianz y aplica el límite diario de seguridad del pool.
     * @param amount Cantidad a quemar en unidades wROTS (18 decimales).
     * @param rotsAddress Dirección Hash512 pública en Rots (128 caracteres hexadecimales).
     */
    function unwrap(uint256 amount, string calldata rotsAddress) external whenNotPaused {
        require(amount >= CONVERSION_FACTOR, "WrappedRots: Importe minimo no alcanzado");
        require(amount > 0, "WrappedRots: La cantidad debe ser mayor a cero");
        bytes calldata addrBytes = bytes(rotsAddress);
        require(addrBytes.length == 128, "WrappedRots: Direccion Rots Hash512 debe tener 128 caracteres hex");
        bool nonZero = false;
        for (uint256 i = 0; i < 128; i++) {
            bytes1 b = addrBytes[i];
            require(
                (b >= 0x30 && b <= 0x39) || // 0-9
                (b >= 0x61 && b <= 0x66) || // a-f
                (b >= 0x41 && b <= 0x46),   // A-F
                "WrappedRots: Caracter hexadecimal invalido en direccion Rots"
            );
            if (b != 0x30) {
                nonZero = true;
            }
        }
        require(nonZero, "WrappedRots: Direccion Rots no puede ser nula");
        require(_balances[msg.sender] >= amount, "WrappedRots: Saldo insuficiente para desempaquetar");

        // Control de límite diario de salida del Pool de Conversión con amortiguación lineal continua
        // (leaky bucket en 24h) para impedir ráfagas de 2x en la frontera del día (AUD7-B13 / AUD8-A01).
        uint256 elapsed = block.timestamp > currentDayTimestamp
            ? block.timestamp - currentDayTimestamp
            : 0;
        if (elapsed >= 1 days || currentDayConvertedAmount == 0) {
            currentDayConvertedAmount = 0;
            currentDayTimestamp = block.timestamp;
        } else if (elapsed > 0) {
            uint256 decayed = (maxDailyConversionLimit * elapsed) / 1 days;
            if (decayed > 0) {
                currentDayConvertedAmount = decayed >= currentDayConvertedAmount
                    ? 0
                    : currentDayConvertedAmount - decayed;
                currentDayTimestamp = block.timestamp;
            }
        }
        require(
            currentDayConvertedAmount + amount <= maxDailyConversionLimit,
            "WrappedRots: Excede el cupo diario de conversion del pool"
        );
        currentDayConvertedAmount += amount;

        unchecked {
            _balances[msg.sender] -= amount;
            _totalSupply -= amount;
        }

        emit Transfer(msg.sender, address(0), amount);
        
        uint256 currentNonce = ++unwrapNonce;
        uint256 l1Amount = amount; // Paridad exacta 1:1 (10^18 wei = 10^18 allianz)
        emit UnwrapInitiated(msg.sender, rotsAddress, amount, l1Amount, currentNonce);
    }

    /**
     * @notice Agenda una acción administrativa crítica sujeta al timelock de 48 horas.
     */
    function scheduleAdminAction(bytes32 actionId) external onlyOwner {
        require(actionId != bytes32(0), "WrappedRots: actionId invalido");
        require(pendingAdminActions[actionId] == 0, "WrappedRots: Accion ya agendada");
        uint256 executableAt = block.timestamp + ADMIN_TIMELOCK;
        pendingAdminActions[actionId] = executableAt;
        emit AdminActionScheduled(actionId, executableAt);
    }

    /**
     * @notice Cancela una acción administrativa agendada antes de su ejecución.
     */
    function cancelAdminAction(bytes32 actionId) external onlyOwner {
        require(pendingAdminActions[actionId] != 0, "WrappedRots: Accion no agendada");
        delete pendingAdminActions[actionId];
        emit AdminActionCanceled(actionId);
    }

    uint256 public constant ADMIN_GRACE_PERIOD = 7 days;

    function _consumeTimelock(bytes32 actionId) internal {
        uint256 executableAt = pendingAdminActions[actionId];
        require(executableAt != 0, "WrappedRots: Accion no agendada en timelock");
        require(block.timestamp >= executableAt, "WrappedRots: Timelock de 48h aun activo");
        require(block.timestamp <= executableAt + ADMIN_GRACE_PERIOD, "WrappedRots: Ventana de ejecucion timelock expirada");
        delete pendingAdminActions[actionId];
        emit AdminActionExecuted(actionId);
    }

    /**
     * @notice Añade un nuevo relayer al comité multisig (sujeto a timelock de 48h).
     */
    function addRelayer(address newRelayer) external onlyOwner {
        require(newRelayer != address(0), "WrappedRots: Relayer no puede ser direccion cero");
        require(!isRelayer[newRelayer], "WrappedRots: El relayer ya se encuentra registrado");
        _consumeTimelock(keccak256(abi.encode("addRelayer", newRelayer)));
        isRelayer[newRelayer] = true;
        relayers.push(newRelayer);
        emit RelayerAdded(newRelayer);
    }

    /**
     * @notice Remueve un relayer del comité multisig asegurando no violar el umbral mínimo (timelock 48h).
     */
    function removeRelayer(address relayer) external onlyOwner {
        require(isRelayer[relayer], "WrappedRots: El relayer no esta registrado");
        require(relayers.length - 1 >= threshold, "WrappedRots: No se puede reducir comite por debajo del umbral");
        _consumeTimelock(keccak256(abi.encode("removeRelayer", relayer)));

        isRelayer[relayer] = false;
        uint256 len = relayers.length;
        for (uint256 i = 0; i < len; i++) {
            if (relayers[i] == relayer) {
                relayers[i] = relayers[len - 1];
                relayers.pop();
                break;
            }
        }
        if (bridgeRelayer == relayer) {
            address oldRelayer = bridgeRelayer;
            bridgeRelayer = relayers.length > 0 ? relayers[0] : address(0);
            emit BridgeRelayerUpdated(oldRelayer, bridgeRelayer);
        }
        emit RelayerRemoved(relayer);
    }

    /**
     * @notice Actualiza el umbral de firmas requeridas (N-de-M, timelock 48h).
     */
    function setThreshold(uint256 newThreshold) external onlyOwner {
        require(newThreshold > 0, "WrappedRots: El umbral debe ser mayor a cero");
        require(newThreshold <= relayers.length, "WrappedRots: El umbral supera el tamano del comite");
        _consumeTimelock(keccak256(abi.encode("setThreshold", newThreshold)));
        emit ThresholdUpdated(threshold, newThreshold);
        threshold = newThreshold;
    }

    /**
     * @notice Retorna la lista completa de direcciones del comité de relayers.
     */
    function getRelayers() external view returns (address[] memory) {
        return relayers;
    }

    /**
     * @notice Actualiza la dirección del relayer principal del puente (timelock 48h).
     */
    function setBridgeRelayer(address newRelayer) external onlyOwner {
        require(newRelayer != address(0), "WrappedRots: Relayer invalido");
        require(isRelayer[newRelayer], "WrappedRots: Relayer debe agregarse previamente via addRelayer");
        _consumeTimelock(keccak256(abi.encode("setBridgeRelayer", newRelayer)));
        emit BridgeRelayerUpdated(bridgeRelayer, newRelayer);
        bridgeRelayer = newRelayer;
    }

    /**
     * @notice Pausa o reanuda las transferencias en situaciones excepcionales.
     */
    function setPaused(bool _paused) external onlyOwner {
        paused = _paused;
        emit PausedStateChanged(_paused);
    }

    /**
     * @notice Inicia la transferencia de propiedad en dos etapas hacia una nueva dirección (Etapa 1).
     * @param newOwner Dirección propuesta para el nuevo propietario.
     */
    function transferOwnership(address newOwner) external onlyOwner {
        require(newOwner != address(0), "WrappedRots: El nuevo propietario no puede ser la direccion cero");
        require(newOwner != owner, "WrappedRots: El nuevo propietario ya es el propietario actual");
        _consumeTimelock(keccak256(abi.encode("transferOwnership", newOwner)));
        pendingOwner = newOwner;
        emit OwnershipTransferStarted(owner, newOwner);
    }

    /**
     * @notice Acepta y consolida la transferencia de propiedad (Etapa 2).
     * @dev Solo la dirección propuesta (pendingOwner) puede invocar esta función.
     */
    function acceptOwnership() external {
        require(msg.sender == pendingOwner, "WrappedRots: Solo el propietario propuesto puede reclamar la propiedad");
        address previousOwner = owner;
        owner = msg.sender;
        pendingOwner = address(0);
        emit OwnershipTransferred(previousOwner, msg.sender);
    }

    /**
     * @notice Cancela un proceso de transferencia de propiedad pendiente.
     */
    function cancelOwnershipTransfer() external onlyOwner {
        require(pendingOwner != address(0), "WrappedRots: No hay transferencia de propiedad pendiente");
        address canceled = pendingOwner;
        pendingOwner = address(0);
        emit OwnershipTransferCanceled(owner, canceled);
    }

    /**
     * @notice Configura la dirección del contrato multi-firma verificado (e.g. Gnosis Safe / RotsVault),
     *         o permite revocarlo a `address(0)` ante emergencia (con timelock de 48h, MED-10).
     * @dev Exige bytecode desplegado (`code.length > 0`) cuando `newVault != address(0)`.
     */
    function setAuthorizedMultisigVault(address newVault) external onlyOwner {
        require(
            newVault == address(0) || newVault.code.length > 0,
            "WrappedRots: La boveda debe ser un contrato desplegado o address(0) para revocar"
        );
        _consumeTimelock(keccak256(abi.encode("setAuthorizedMultisigVault", newVault)));
        emit AuthorizedMultisigVaultUpdated(authorizedMultisigVault, newVault);
        authorizedMultisigVault = newVault;
    }

    /**
     * @notice Actualiza el límite diario de conversiones permitidas por el pool.
     */
    function setMaxDailyConversionLimit(uint256 newLimit) external onlyOwner {
        require(newLimit > 0 && newLimit <= MAX_SUPPLY, "WrappedRots: Limite diario fuera de rango");
        _consumeTimelock(keccak256(abi.encode("setMaxDailyConversionLimit", newLimit)));
        emit ConversionPoolLimitUpdated(maxDailyConversionLimit, newLimit);
        maxDailyConversionLimit = newLimit;
    }

    /**
     * @notice Permite depositar wROTS directamente en la reserva del pool de conversión.
     */
    function depositToConversionPool(uint256 amount) external whenNotPaused {
        require(amount > 0, "WrappedRots: Monto debe ser mayor a cero");
        require(_balances[msg.sender] >= amount, "WrappedRots: Saldo insuficiente");

        unchecked {
            _balances[msg.sender] -= amount;
            _balances[address(this)] += amount;
            conversionPoolReserve += amount;
        }

        emit Transfer(msg.sender, address(this), amount);
        emit ConversionPoolDeposit(msg.sender, amount, conversionPoolReserve);
    }

    /**
     * @notice Retira tokens wROTS depositados en el pool de conversión hacia una dirección autorizada.
     * @dev Sujeto obligatoriamente a timelock de 48h para impedir drenaje instantáneo.
     * @param to Dirección de destino para los tokens retirados.
     * @param amount Cantidad de tokens a retirar.
     */
    function withdrawFromConversionPool(address to, uint256 amount) external onlyOwner {
        require(to != address(0), "WrappedRots: Destinatario invalido");
        require(to != address(this), "WrappedRots: No se puede retirar hacia el propio contrato");
        require(amount > 0, "WrappedRots: Monto debe ser mayor a cero");
        require(conversionPoolReserve >= amount, "WrappedRots: Fondos insuficientes en conversion pool");
        require(_balances[address(this)] >= amount, "WrappedRots: Saldo insuficiente en contrato");
        _consumeTimelock(keccak256(abi.encode("withdrawFromConversionPool", to, amount)));

        unchecked {
            conversionPoolReserve -= amount;
            _balances[address(this)] -= amount;
            _balances[to] += amount;
        }

        emit Transfer(address(this), to, amount);
        emit ConversionPoolWithdraw(to, amount, conversionPoolReserve);
    }

    /**
     * @notice Consulta el saldo de reserva disponible en el pool de conversión.
     */
    function getConversionPoolReserve() external view returns (uint256) {
        return conversionPoolReserve;
    }

    function _transfer(address from, address to, uint256 value) internal {
        require(from != address(0), "WrappedRots: Transferencia desde direccion cero");
        require(to != address(0), "WrappedRots: Transferencia a direccion cero");
        require(to != address(this), "WrappedRots: Use depositToConversionPool para enviar al contrato");
        require(_balances[from] >= value, "WrappedRots: Saldo insuficiente");

        // SECURITY: El bloque unchecked depende estrictamente del require de saldo superior
        unchecked {
            _balances[from] -= value;
            _balances[to] += value;
        }
        emit Transfer(from, to, value);
    }

    function _approve(address account, address spender, uint256 value) internal {
        require(account != address(0), "WrappedRots: Aprobacion desde direccion cero");
        require(spender != address(0), "WrappedRots: Aprobacion a direccion cero");

        _allowances[account][spender] = value;
        emit Approval(account, spender, value);
    }

    function splitSignature(bytes memory sig) internal pure returns (bytes32 r, bytes32 s, uint8 v) {
        require(sig.length == 65, "WrappedRots: Longitud de firma invalida");
        assembly {
            r := mload(add(sig, 32))
            s := mload(add(sig, 64))
            v := byte(0, mload(add(sig, 96)))
        }
        if (v < 27) {
            v += 27;
        }
        require(v == 27 || v == 28, "WrappedRots: Componente v invalido");
    }

    function recoverSigner(bytes32 ethSignedDigest, bytes memory sig) internal pure returns (address) {
        (bytes32 r, bytes32 s, uint8 v) = splitSignature(sig);
        require(uint256(s) <= 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D57617F1A0DB248876204195E639387, "WrappedRots: Firma s maleable");

        address signer = ecrecover(ethSignedDigest, v, r, s);
        require(signer != address(0), "WrappedRots: Firma invalida");
        return signer;
    }
}
