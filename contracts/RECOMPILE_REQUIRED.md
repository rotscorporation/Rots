# ⚠️ AVISO DE RECOMPILACIÓN REQUERIDA Y REGISTRO DE REMEDIACIONES (EVM-02 / VULN-SC)

Los archivos binarios históricos `.bin` en la raíz del repositorio (`contracts_WrappedRots_sol_*.bin`) 
fueron generados antes de las auditorías de seguridad y **deben ser descartados inmediatamente**. 
El código fuente en `contracts/` ha sido completamente actualizado y fortificado con lógica de producción.

---

## Vulnerabilidades Remediadas

### 1. VULN-SC-01: Validación de Consistencia de Propuestas Activas (`RotsVault.sol`)
- **Problema:** En `proposeMint(to, amount, depositId)`, cuando una propuesta ya existía y se encontraba activa (rama `else`), se invocaba directamente `_approveMint(depositId)` sin contrastar que los argumentos provistos coincidieran con los registrados en la propuesta original.
- **Remediación:** Se incorporaron validaciones estrictas antes de aprobar:
  ```solidity
  require(p.to == to, "RotsVault: Destinatario no coincide con la propuesta activa");
  require(p.amount == amount, "RotsVault: Monto no coincide con la propuesta activa");
  ```
  Esto garantiza que ningún relayer pueda emitir una aprobación con parámetros divergentes a espaldas del resto del comité.

### 2. VULN-SC-02: Preservación de la Invariante ERC20 y Función de Retiro del Pool (`WrappedRots.sol`)
- **Problema:** `depositToConversionPool(amount)` deducía el saldo del emisor sin acreditarlo a `address(this)`, rompiendo la invariante contable fundamental de ERC20 `_totalSupply == \sum balances`. Además, no existía mecanismo para retirar fondos depositados en el pool.
- **Remediación:**
  - Se acredita el balance del contrato en el depósito:
    ```solidity
    _balances[address(this)] += amount;
    ```
  - Se implementó la función de retiro administrativa `withdrawFromConversionPool(address to, uint256 amount)` restringida a `onlyOwner`, con validación estricta de reservas (`conversionPoolReserve >= amount` y `_balances[address(this)] >= amount`), deducción contable y emisión de eventos `Transfer(address(this), to, amount)` y `ConversionPoolWithdraw(to, amount, conversionPoolReserve)`.

### 3. VULN-SC-03: Mitigación de Bypass de Quórum y Autorización Multisig (`WrappedRots.sol`)
- **Problema:** El modificador `onlyBridgeRelayer` no reconocía directamente a `authorizedMultisigVault`. En la función de minteo directo (posteriormente consolidada y restringida a `mint(address,uint256,bytes32)`), existía una condición `threshold == 1` que permitía a cualquier relayer individual generar minteos sin depósito legítimo en L1 ni paso por el multisig vault.
- **Remediación:**
  - Modificador `onlyBridgeRelayer` actualizado:
    ```solidity
    require(
        isRelayer[msg.sender] || (authorizedMultisigVault != address(0) && msg.sender == authorizedMultisigVault),
        "WrappedRots: No autorizado"
    );
    ```
  - `setAuthorizedMultisigVault(address newVault)` valida que `newVault.code.length > 0` (impidiendo suplantación por una EOA) y exige timelock de 48h (`ADMIN_TIMELOCK`). El modificador `onlyBridgeRelayer` autoriza directamente a `authorizedMultisigVault`.
  - Se erradicó totalmente el bypass de `threshold == 1`, exigiendo obligatoriamente que `msg.sender == authorizedMultisigVault` y consolidando el minteo directo en `mint(address,uint256,bytes32)`.

### 4. VULN-SC-04: Prevención de Maleabilidad Cruzada de Firmas (`WrappedRots.sol`)
- **Problema:** En `recoverSigner`, ante el fallo de recuperación con prefijo Ethereum (`ethSignedDigest`), se recurría a recuperar sobre el hash crudo `plainDigest`. Esto habilitaba riesgos de maleabilidad y colisión de firmas entre distintos contextos.
- **Remediación:** Se suprimió la aceptación de `plainDigest`. Ahora la verificación se realiza estrictamente contra `ethSignedDigest` bajo el estándar EIP-191 (`\x19Ethereum Signed Message:\n32`), validando además la no maleabilidad del componente $s$ (`s <= secp256k1n / 2`).

### 5. HALLAZGO-SC-01: Desacoplamiento Contable de `conversionPoolReserve` (`WrappedRots.sol`)
- **Problema:** Los métodos de minteo (`mintWithSignatures` y `mint(to, amount, depositId)`) incrementaban artificialmente `conversionPoolReserve += amount`, aun cuando los tokens eran asignados al destinatario `to` y no a `address(this)`. Asimismo, `unwrap` decrementaba `conversionPoolReserve` al quemar tokens de los usuarios. Esta discrepancia provocaba una divergencia crítica entre `conversionPoolReserve` y `_balances[address(this)]`, imposibilitando la correspondencia 1:1 y arriesgando el bloqueo o insolvencia en retiros mediante `withdrawFromConversionPool`.
- **Remediación:**
  - Se eliminó `conversionPoolReserve += amount;` de las variantes de minteo (`mintWithSignatures` y `mint(address,uint256,bytes32)`).
  - Se eliminó la deducción de `conversionPoolReserve` en la función `unwrap`, restringiendo su efecto únicamente a la quema contable (`_balances[msg.sender] -= amount;` y `_totalSupply -= amount;`).
  - Como resultado, `conversionPoolReserve` refleja de forma unívoca y fidedigna los wROTS efectivamente depositados en `address(this)` a través de `depositToConversionPool`, manteniendo estricta paridad con `_balances[address(this)]` y garantizando que `withdrawFromConversionPool` opere con total seguridad y sin descalces.

### 6. HALLAZGO-SC-02: Erradicación del Bypass Residual de Umbral en Sobrecarga `mint` (`WrappedRots.sol`)
- **Problema:** En la sobrecarga `mint(address to, uint256 amount, bytes32 depositId)`, persistía la condición residual `threshold == 1 || (authorizedMultisigVault != address(0) && msg.sender == authorizedMultisigVault)`. Si el umbral del contrato se configuraba en 1, cualquier relayer individual podía eludir la autorización formal de `authorizedMultisigVault` e invocar minteos directos sin pasar por el mecanismo de consenso multi-firma de `RotsVault`.
- **Remediación:**
  - Se eliminó el bypass `threshold == 1` en `mint(address,uint256,bytes32)`:
    ```solidity
    require(
        authorizedMultisigVault != address(0) && msg.sender == authorizedMultisigVault,
        "WrappedRots: Requiere llamada obligatoria desde authorizedMultisigVault verificado"
    );
    ```
  - De este modo, todo minteo directo sin firmas ECDSA colectivas (`mintWithSignatures`) debe ser originado forzosa y exclusivamente por el contrato `authorizedMultisigVault` verificado, independientemente del valor asignado a `threshold`.

### 7. HALLAZGO-SC-03: Implementación del Patrón Seguro de Transferencia de Propiedad en Dos Pasos (`RotsVault.sol`)
- **Problema:** En `RotsVault.sol`, la transferencia de titularidad (`transferOwnership`) se ejecutaba de forma inmediata en una sola transacción sin confirmación previa del destinatario. Si el propietario actual suministraba una dirección errónea, bloqueada o mal escrita, el control de administración del multisig vault quedaba irrecuperable.
- **Remediación:**
  - Se implementó el patrón *Two-Step Ownership Transfer*:
    - Variable de estado agregada: `address public pendingOwner;`.
    - Eventos agregados:
      ```solidity
      event OwnershipTransferStarted(address indexed previousOwner, address indexed newOwner);
      event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
      ```
    - Modificación de `transferOwnership(address newOwner)` (sujeto a timelock de 48h vía `_consumeTimelock`):
      ```solidity
      function transferOwnership(address newOwner) external onlyOwner {
          require(newOwner != address(0), "RotsVault: Nuevo owner invalido");
          require(newOwner != owner, "RotsVault: El nuevo owner ya es el owner actual");
          _consumeTimelock(keccak256(abi.encode("transferOwnership", newOwner)));
          pendingOwner = newOwner;
          emit OwnershipTransferStarted(owner, newOwner);
      }
      ```
    - Implementación de `acceptOwnership()`:
      ```solidity
      function acceptOwnership() external {
          require(msg.sender == pendingOwner, "RotsVault: Solo pendingOwner puede aceptar la propiedad");
          emit OwnershipTransferred(owner, pendingOwner);
          owner = pendingOwner;
          pendingOwner = address(0);
      }
      ```
  - Esta remediación alinea la gobernanza de `RotsVault` con `WrappedRots`, erradicando el riesgo de pérdida irreversible de control por errores operativos al transferir la titularidad.

---

## Procedimiento Exacto de Compilación y Configuración en Producción

### Paso 1: Compilación de Contratos
Compilar usando el compilador oficial de Solidity (`solc >= 0.8.20`) con optimizador activo (e.g. 200 runs):
```bash
solc --optimize --bin --abi contracts/WrappedRots.sol -o build/
solc --optimize --bin --abi contracts/RotsVault.sol -o build/
```

### Paso 2: Orden Estricto de Despliegue y Vinculación
1. **Desplegar `WrappedRots.sol`:**
   - Proporcionar la lista inicial de direcciones de relayers `_initialRelayers` y el umbral `_threshold`.
   - La cuenta desplegadora se convierte en el `owner`.

2. **Desplegar `RotsVault.sol`:**
   - Parámetros del constructor:
     - `_wrappedRots`: Dirección del contrato `WrappedRots` desplegado en el paso anterior.
     - `_initialRelayers`: Lista de direcciones de relayers autorizados.
     - `_threshold`: Umbral de firmas requeridas ($N$-de-$M$).

3. **Vincular el Vault en `WrappedRots` (con Timelock obligatorio de 48 horas):**
   - Desde la cuenta `owner` de `WrappedRots`, agendar primero la acción administrativa en el timelock:
     ```solidity
     bytes32 actionId = keccak256(abi.encode("setAuthorizedMultisigVault", rotsVaultAddress));
     wrappedRots.scheduleAdminAction(actionId);
     ```
   - Esperar obligatoriamente `ADMIN_TIMELOCK` (48 horas) y luego ejecutar:
     ```solidity
     wrappedRots.setAuthorizedMultisigVault(rotsVaultAddress);
     ```
   - Esto autoriza formalmente al contrato `RotsVault` verificado (`code.length > 0`) para invocar `mint(address,uint256,bytes32)`.

4. **Sincronización del Comité de Relayers (sujeto a Timelock de 48 horas):**
   - Para cualquier relayer adicional posterior al constructor, agendar en ambos contratos con `scheduleAdminAction(keccak256(abi.encode("addRelayer", relayerAddress)))`, esperar 48 horas (`ADMIN_TIMELOCK`) y luego ejecutar:
     ```solidity
     wrappedRots.addRelayer(relayerAddress);
     rotsVault.addRelayer(relayerAddress);
     ```

5. **Ajuste y Validación del Umbral (sujeto a Timelock de 48 horas):**
   - Para modificar el umbral $N$ después del despliegue inicial, agendar en ambos contratos con `scheduleAdminAction(keccak256(abi.encode("setThreshold", N)))`, esperar 48 horas (`ADMIN_TIMELOCK`) y luego ejecutar:
     ```solidity
     wrappedRots.setThreshold(N);
     rotsVault.setThreshold(N);
     ```

6. **Descarte de Artefactos Antiguos:**
   - Eliminar o archivar permanentemente cualquier archivo binario `.bin` anterior para evitar confusiones de despliegue en entornos de staging o mainnet.
