// SPDX-License-Identifier: UNLICENSED

pragma solidity ^0.8.9;

import "@openzeppelin/contracts/security/Pausable.sol";
import "@openzeppelin/contracts/security/ReentrancyGuard.sol";
import "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/token/ERC20/extensions/draft-ERC20Permit.sol";
import "@arbitrum/nitro-contracts/src/precompiles/ArbSys.sol";
import "src/signature.sol";

// USDC custody bridge on Arbitrum L2. Withdrawals are authorized by validator multisig; deposits flow in directly.
// The hot validator set authorizes high-frequency operations (withdrawals, routine governance);
// the cold validator set authorizes high-security operations (parameter changes, permission revocation,
// emergency unlock). Splitting the keys limits the blast radius of a hot-key compromise.

struct ValidatorSet {
  uint64 epoch;
  address[] validators;
  uint64[] powers;
}

struct ValidatorSetChangeRequest {
  uint64 epoch;
  address[] hotAddresses;
  address[] coldAddresses;
  uint64[] powers;
}

struct PendingValidatorSetChange {
  uint64 epoch;
  uint64 totalValidatorPower;
  uint64 changeTime;
  uint64 changeBlockNumber;
  uint64 nValidators;
  bytes32 hotValidatorSetHash;
  bytes32 coldValidatorSetHash;
}

struct Withdrawal {
  address user;
  address destination;
  uint64 usd;
  uint64 nonce;
  uint64 createdTime;
  uint64 createdBlockNumber;
  bytes32 message;
}

struct WithdrawalCreate {
  address user;
  address destination;
  uint64 usd;
  uint64 nonce;
  Signature[] signatures;
}

struct DepositWithApproval {
  address user;
  uint64 usd;
}

struct DepositWithPermit {
  address user;
  uint64 usd;
  uint64 deadline;
  Signature signature;
}

contract Bridge is Pausable, ReentrancyGuard {
  using SafeERC20 for ERC20Permit;
  ERC20Permit public usdcToken;

  bytes32 public hotValidatorSetHash;
  bytes32 public coldValidatorSetHash;
  PendingValidatorSetChange public pendingValidatorSetChange;

  // Replay-protection set for one-shot governance messages. Withdrawals have their own double-spend
  // tracking and do not flow through here.
  mapping(bytes32 => bool) public usedMessages;
  // Emergency-pause system. `lockers` is the set of addresses allowed to vote a pause;
  // `lockersVotingLock` is the live tally. Once the tally reaches `lockerThreshold` the contract
  // auto-pauses. Hot validators are seeded as lockers at deploy time.
  mapping(address => bool) public lockers;
  address[] private lockersVotingLock;
  uint64 public lockerThreshold;

  // Addresses permitted to call batchedFinalizeWithdrawals / finalizeValidatorSetChange.
  mapping(address => bool) public finalizers;
  uint64 public epoch;
  uint64 public totalValidatorPower;
  uint64 public disputePeriodSeconds;
  // Need higher resolution than seconds for Arbitrum.
  uint64 public blockDurationMillis;

  // Expose this for convenience because we only store the hash.
  // The uniqueness of the validators is enforced on the L1 side.
  // However, no functionality breaks even if addresses are repeated.
  uint64 public nValidators;

  // Withdrawal state machine: `createdWithdrawals` holds pending requests awaiting finalize;
  // `finalizedWithdrawals` marks transfers already paid out (prevents double-spend);
  // `withdrawalsRejected` is a cold-signed veto that rejects a message regardless of state.
  mapping(bytes32 => Withdrawal) public createdWithdrawals;
  mapping(bytes32 => bool) public finalizedWithdrawals;
  mapping(bytes32 => bool) public withdrawalsRejected;

  bytes32 immutable domainSeparator;

  uint64 public constant MIN_DEPOSIT_AMOUNT = 5_000_000;

  event CreatedWithdrawal(
    address indexed user,
    address destination,
    uint64 usd,
    uint64 nonce,
    bytes32 message,
    uint64 createdTime
  );

  event FinalizedWithdrawal(
    address indexed user,
    address destination,
    uint64 usd,
    uint64 nonce,
    bytes32 message
  );

  event RequestedValidatorSetChange(
    uint64 epoch,
    bytes32 hotValidatorSetHash,
    bytes32 coldValidatorSetHash,
    uint64 changeTime
  );

  event FinalizedValidatorSetChange(
    uint64 epoch,
    bytes32 hotValidatorSetHash,
    bytes32 coldValidatorSetHash
  );

  // FailedWithdrawal.errorCode: 0=duplicate request, 1=already finalized, 2=never requested,
  // 3=dispute period not elapsed (time clock), 4=dispute period not elapsed (block clock),
  // 5=invalidated by cold-signed veto.
  event FailedWithdrawal(bytes32 message, uint32 errorCode);
  event ChangedLocker(address indexed locker, bool isLocker);
  // FailedPermitDeposit.errorCode: 0=permit call failed, 1=transferFrom failed.
  // FailedApprovalDeposit.errorCode: 1=transferFrom failed (no permit step, so no code 0).
  event FailedPermitDeposit(address user, uint64 usd, uint32 errorCode);
  event FailedApprovalDeposit(address user, uint64 usd, uint32 errorCode);
  event ChangedFinalizer(address indexed finalizer, bool isFinalizer);
  event ChangedDisputePeriodSeconds(uint64 newDisputePeriodSeconds);
  event ChangedBlockDurationMillis(uint64 newBlockDurationMillis);
  event ChangedLockerThreshold(uint64 newLockerThreshold);
  event RejectedWithdrawal(Withdrawal withdrawal);
  // Pause/unpause semantic events. Pausable already emits Paused/Unpaused; these carry business
  // fields and disambiguate the path. EmergencyLocked fires when the locker vote tally crosses
  // threshold. EmergencyUnlocked fires on the unpause+validator-rotation path (epoch is the new
  // epoch). OnlyUnlocked fires on the unpause-without-rotation path (epoch is the current epoch).
  event EmergencyLocked(uint64 length, uint64 epoch);
  event EmergencyUnlocked(uint64 epoch, uint64 nonce);
  event OnlyUnlocked(uint64 epoch, uint64 nonce);

  // We could have the deployer initialize separately so that all function args in this file can be calldata.
  // However, calldata does not seem cheaper than memory on Arbitrum, so not a big deal for now.
  constructor(
    address[] memory hotAddresses,
    address[] memory coldAddresses,
    uint64[] memory powers,
    address usdcAddress,
    uint64 _disputePeriodSeconds,
    uint64 _blockDurationMillis,
    uint64 _lockerThreshold
  ) {
    domainSeparator = makeDomainSeparator();
    totalValidatorPower = checkNewValidatorPowers(powers);

    require(
      hotAddresses.length == coldAddresses.length,
      "Hot and cold validator sets length mismatch"
    );
    nValidators = uint64(hotAddresses.length);

    ValidatorSet memory hotValidatorSet;
    hotValidatorSet = ValidatorSet({ epoch: 0, validators: hotAddresses, powers: powers });
    bytes32 newHotValidatorSetHash = makeValidatorSetHash(hotValidatorSet);
    hotValidatorSetHash = newHotValidatorSetHash;

    ValidatorSet memory coldValidatorSet;
    coldValidatorSet = ValidatorSet({ epoch: 0, validators: coldAddresses, powers: powers });
    bytes32 newColdValidatorSetHash = makeValidatorSetHash(coldValidatorSet);
    coldValidatorSetHash = newColdValidatorSetHash;

    usdcToken = ERC20Permit(usdcAddress);
    disputePeriodSeconds = _disputePeriodSeconds;
    blockDurationMillis = _blockDurationMillis;
    lockerThreshold = _lockerThreshold;
    addLockersAndFinalizers(hotAddresses);

    emit RequestedValidatorSetChange(
      0,
      hotValidatorSetHash,
      coldValidatorSetHash,
      uint64(block.timestamp)
    );

    pendingValidatorSetChange = PendingValidatorSetChange({
      epoch: 0,
      totalValidatorPower: totalValidatorPower,
      changeTime: 0,
      changeBlockNumber: getCurBlockNumber(),
      hotValidatorSetHash: hotValidatorSetHash,
      coldValidatorSetHash: coldValidatorSetHash,
      nValidators: nValidators
    });

    emit FinalizedValidatorSetChange(0, hotValidatorSetHash, coldValidatorSetHash);
  }

  function addLockersAndFinalizers(address[] memory addresses) private {
    uint64 end = uint64(addresses.length);
    for (uint64 idx; idx < end; idx++) {
      address _address = addresses[idx];
      lockers[_address] = true;
      finalizers[_address] = true;
    }
  }

  // A utility function to make a checkpoint of the validator set supplied.
  // The checkpoint is the hash of all the validators, the powers and the epoch.
  function makeValidatorSetHash(ValidatorSet memory validatorSet) private pure returns (bytes32) {
    require(
      validatorSet.validators.length == validatorSet.powers.length,
      "Malformed validator set"
    );

    bytes32 checkpoint = keccak256(
      abi.encode(validatorSet.validators, validatorSet.powers, validatorSet.epoch)
    );
    return checkpoint;
  }

  // Called from a batch loop, so failures emit an event and return instead of reverting,
  // preventing a single bad request from dragging down the rest of the batch.
  function createWithdrawal(
    address user,
    address destination,
    uint64 usd,
    uint64 nonce,
    ValidatorSet calldata hotValidatorSet,
    Signature[] memory signatures
  ) internal {
    // NOTE: this is a temporary workaround because EIP-191 signatures do not match between rust client and solidity.
    // For now we do not care about the overhead with EIP-712 because Arbitrum gas is cheap.
    bytes32 data = keccak256(abi.encode("createWithdrawal", user, destination, usd, nonce));
    bytes32 message = makeMessage(data);
    if (!isValidWithdrawal(message)) {
      emit FailedWithdrawal(message, 5);
      return;
    }
    Withdrawal memory withdrawal = Withdrawal({
      user: user,
      destination: destination,
      usd: usd,
      nonce: nonce,
      createdTime: uint64(block.timestamp),
      createdBlockNumber: getCurBlockNumber(),
      message: message
    });
    if (createdWithdrawals[message].createdTime != 0) {
      emit FailedWithdrawal(message, 0);
      return;
    }
    checkValidatorSignatures(message, hotValidatorSet, signatures, hotValidatorSetHash);
    createdWithdrawals[message] = withdrawal;
    emit CreatedWithdrawal(
      withdrawal.user,
      withdrawal.destination,
      withdrawal.usd,
      withdrawal.nonce,
      withdrawal.message,
      withdrawal.createdTime
    );
  }

  // An external function anyone can call to withdraw usdc from the bridge by providing valid signatures
  // from the active L1 validators.
  function batchedCreateWithdrawals(
    WithdrawalCreate[] memory withdrawalCreates,
    ValidatorSet calldata hotValidatorSet
  ) external nonReentrant whenNotPaused {
    uint64 end = uint64(withdrawalCreates.length);
    for (uint64 idx; idx < end; idx++) {
      WithdrawalCreate memory withdrawalCreate = withdrawalCreates[idx];
      createWithdrawal(
        withdrawalCreate.user,
        withdrawalCreate.destination,
        withdrawalCreate.usd,
        withdrawalCreate.nonce,
        hotValidatorSet,
        withdrawalCreate.signatures
      );
    }
  }

  function finalizeWithdrawal(bytes32 message) internal {
    if (!isValidWithdrawal(message)) {
      emit FailedWithdrawal(message, 5);
      return;
    }

    if (finalizedWithdrawals[message]) {
      emit FailedWithdrawal(message, 1);
      return;
    }

    Withdrawal memory withdrawal = createdWithdrawals[message];
    if (withdrawal.createdTime == 0) {
      emit FailedWithdrawal(message, 2);
      return;
    }

    uint32 errorCode = getDisputePeriodErrorCode(
      withdrawal.createdTime,
      withdrawal.createdBlockNumber
    );

    if (errorCode != 0) {
      emit FailedWithdrawal(message, errorCode);
      return;
    }

    finalizedWithdrawals[message] = true;
    usdcToken.safeTransfer(withdrawal.destination, withdrawal.usd);
    emit FinalizedWithdrawal(
      withdrawal.user,
      withdrawal.destination,
      withdrawal.usd,
      withdrawal.nonce,
      withdrawal.message
    );
  }

  function batchedFinalizeWithdrawals(
    bytes32[] calldata messages
  ) external nonReentrant whenNotPaused {
    checkFinalizer(msg.sender);
    uint64 end = uint64(messages.length);
    for (uint64 idx; idx < end; idx++) {
      finalizeWithdrawal(messages[idx]);
    }
  }

  function isValidWithdrawal(bytes32 message) private view returns (bool) {
    return !withdrawalsRejected[message];
  }

  // On Arbitrum, `block.number` is the L1 block height; we use ArbSys to read the L2 block height.
  function getCurBlockNumber() private view returns (uint64) {
    return uint64(ArbSys(address(100)).arbBlockNumber());
  }

  // Checks both clocks: the sequencer can shift `block.timestamp` slightly on Arbitrum, but the
  // block number cannot be faked. The dispute period is only considered elapsed when BOTH pass.
  // Returns 0 when the withdrawal/update is safe to finalize.
  function getDisputePeriodErrorCode(
    uint64 time,
    uint64 blockNumber
  ) private view returns (uint32) {
    bool enoughTimePassed = block.timestamp > time + disputePeriodSeconds;
    if (!enoughTimePassed) {
      return 3;
    }

    uint64 curBlockNumber = getCurBlockNumber();

    bool enoughBlocksPassed = (curBlockNumber - blockNumber) * blockDurationMillis >
      1000 * disputePeriodSeconds;
    if (!enoughBlocksPassed) {
      return 4;
    }

    return 0;
  }

  // Utility function that verifies the signatures supplied and checks that the validators have reached quorum.
  // Critical invariant: `signatures` MUST be ordered to match `activeValidatorSet.validators`.
  // The loop only advances `signatureIdx` forward, so out-of-order signatures will fail to reach
  // quorum even if every signature is individually valid.
  // Quorum rule: `3 * cumulativePower > 2 * totalValidatorPower` (i.e. strictly more than 2/3).
  function checkValidatorSignatures(
    bytes32 message,
    ValidatorSet memory activeValidatorSet, // Active set of all L1 validators
    Signature[] memory signatures,
    bytes32 validatorSetHash
  ) private view {
    require(
      makeValidatorSetHash(activeValidatorSet) == validatorSetHash,
      "Supplied active validators and powers do not match the active checkpoint"
    );

    uint64 nSignatures = uint64(signatures.length);
    require(nSignatures > 0, "Signers empty");
    uint64 cumulativePower;
    uint64 signatureIdx;
    uint64 end = uint64(activeValidatorSet.validators.length);

    for (uint64 activeValidatorSetIdx; activeValidatorSetIdx < end; activeValidatorSetIdx++) {
      address signer = recoverSigner(message, signatures[signatureIdx], domainSeparator);
      if (signer == activeValidatorSet.validators[activeValidatorSetIdx]) {
        uint64 power = activeValidatorSet.powers[activeValidatorSetIdx];
        cumulativePower += power;

        if (3 * cumulativePower > 2 * totalValidatorPower) {
          break;
        }

        signatureIdx += 1;
        if (signatureIdx >= nSignatures) {
          break;
        }
      }
    }

    require(
      3 * cumulativePower > 2 * totalValidatorPower,
      "Submitted validator set signatures do not have enough power"
    );
  }

  function checkMessageNotUsed(bytes32 message) private {
    require(!usedMessages[message], "message already used");
    usedMessages[message] = true;
  }

  // This function updates the validator set by checking that the active validators have signed
  // off on the new validator set
  function changeValidatorSet(
    ValidatorSetChangeRequest memory newValidatorSet,
    ValidatorSet memory activeHotValidatorSet,
    Signature[] memory signatures
  ) external whenNotPaused {
    require(
      makeValidatorSetHash(activeHotValidatorSet) == hotValidatorSetHash,
      "Supplied active validators and powers do not match checkpoint"
    );

    bytes32 data = keccak256(
      abi.encode(
        "changeValidatorSet",
        newValidatorSet.epoch,
        newValidatorSet.hotAddresses,
        newValidatorSet.coldAddresses,
        newValidatorSet.powers
      )
    );
    bytes32 message = makeMessage(data);
    checkMessageNotUsed(message);

    changeValidatorSetInner(newValidatorSet, activeHotValidatorSet, signatures, message, false);
  }

  function changeValidatorSetInner(
    ValidatorSetChangeRequest memory newValidatorSet,
    ValidatorSet memory activeValidatorSet,
    Signature[] memory signatures,
    bytes32 message,
    bool useColdValidatorSet
  ) private {
    require(
      newValidatorSet.hotAddresses.length == newValidatorSet.coldAddresses.length,
      "New hot and cold validator sets length mismatch"
    );

    require(
      newValidatorSet.hotAddresses.length == newValidatorSet.powers.length,
      "New validator set and powers length mismatch"
    );

    require(
      newValidatorSet.epoch > activeValidatorSet.epoch,
      "New validator set epoch must be greater than the active epoch"
    );

    uint64 newTotalValidatorPower = checkNewValidatorPowers(newValidatorSet.powers);

    bytes32 validatorSetHash;
    if (useColdValidatorSet) {
      validatorSetHash = coldValidatorSetHash;
    } else {
      validatorSetHash = hotValidatorSetHash;
    }

    checkValidatorSignatures(message, activeValidatorSet, signatures, validatorSetHash);

    ValidatorSet memory newHotValidatorSet;
    newHotValidatorSet = ValidatorSet({
      epoch: newValidatorSet.epoch,
      validators: newValidatorSet.hotAddresses,
      powers: newValidatorSet.powers
    });
    bytes32 newHotValidatorSetHash = makeValidatorSetHash(newHotValidatorSet);

    ValidatorSet memory newColdValidatorSet;
    newColdValidatorSet = ValidatorSet({
      epoch: newValidatorSet.epoch,
      validators: newValidatorSet.coldAddresses,
      powers: newValidatorSet.powers
    });
    bytes32 newColdValidatorSetHash = makeValidatorSetHash(newColdValidatorSet);

    uint64 changeTime = uint64(block.timestamp);
    pendingValidatorSetChange = PendingValidatorSetChange({
      epoch: newValidatorSet.epoch,
      totalValidatorPower: newTotalValidatorPower,
      changeTime: changeTime,
      changeBlockNumber: getCurBlockNumber(),
      hotValidatorSetHash: newHotValidatorSetHash,
      coldValidatorSetHash: newColdValidatorSetHash,
      nValidators: uint64(newHotValidatorSet.validators.length)
    });

    emit RequestedValidatorSetChange(
      newValidatorSet.epoch,
      newHotValidatorSetHash,
      newColdValidatorSetHash,
      changeTime
    );
  }

  function finalizeValidatorSetChange() external nonReentrant whenNotPaused {
    checkFinalizer(msg.sender);

    require(
      pendingValidatorSetChange.changeTime != 0,
      "Pending validator set update already finalized"
    );

    uint32 errorCode = getDisputePeriodErrorCode(
      pendingValidatorSetChange.changeTime,
      pendingValidatorSetChange.changeBlockNumber
    );
    require(errorCode == 0, "Still in dispute period");

    finalizeValidatorSetChangeInner();
  }

  function finalizeValidatorSetChangeInner() private {
    hotValidatorSetHash = pendingValidatorSetChange.hotValidatorSetHash;
    coldValidatorSetHash = pendingValidatorSetChange.coldValidatorSetHash;
    epoch = pendingValidatorSetChange.epoch;
    totalValidatorPower = pendingValidatorSetChange.totalValidatorPower;
    nValidators = pendingValidatorSetChange.nValidators;
    pendingValidatorSetChange.changeTime = 0;

    emit FinalizedValidatorSetChange(
      epoch,
      pendingValidatorSetChange.hotValidatorSetHash,
      pendingValidatorSetChange.coldValidatorSetHash
    );
  }

  // EIP-712 envelope: mixes in `address(this)` to prevent cross-contract replay;
  // `domainSeparator` carries the chainId to prevent cross-chain replay.
  function makeMessage(bytes32 data) private view returns (bytes32) {
    Agent memory agent = Agent("a", keccak256(abi.encode(address(this), data)));
    return hash(agent);
  }

  // Asymmetric authorization: granting locker uses hot signatures (routine), revoking locker
  // requires cold signatures (high security). This prevents a compromised hot key from evicting
  // honest lockers and thereby disarming the emergency-pause mechanism.
  function changeLocker(
    address locker,
    bool _isLocker,
    uint64 nonce,
    ValidatorSet calldata activeValidatorSet,
    Signature[] memory signatures
  ) external {
    bytes32 data = keccak256(abi.encode("changeLocker", locker, _isLocker, nonce));
    bytes32 message = makeMessage(data);

    bytes32 validatorSetHash;
    if (_isLocker) {
      validatorSetHash = hotValidatorSetHash;
    } else {
      validatorSetHash = coldValidatorSetHash;
    }

    checkMessageNotUsed(message);
    checkValidatorSignatures(message, activeValidatorSet, signatures, validatorSetHash);
    if (lockers[locker] && !_isLocker && !paused()) {
      removeLockerVote(locker);
    }
    lockers[locker] = _isLocker;
    emit ChangedLocker(locker, _isLocker);
  }

  // Same asymmetric pattern as changeLocker: grant via hot, revoke via cold.
  function changeFinalizer(
    address finalizer,
    bool _isFinalizer,
    uint64 nonce,
    ValidatorSet calldata activeValidatorSet,
    Signature[] memory signatures
  ) external {
    bytes32 data = keccak256(abi.encode("changeFinalizer", finalizer, _isFinalizer, nonce));
    bytes32 message = makeMessage(data);

    bytes32 validatorSetHash;
    if (_isFinalizer) {
      validatorSetHash = hotValidatorSetHash;
    } else {
      validatorSetHash = coldValidatorSetHash;
    }

    checkMessageNotUsed(message);
    checkValidatorSignatures(message, activeValidatorSet, signatures, validatorSetHash);
    finalizers[finalizer] = _isFinalizer;
    emit ChangedFinalizer(finalizer, _isFinalizer);
  }

  function checkFinalizer(address finalizer) private view {
    require(finalizers[finalizer], "Sender is not a finalizer");
  }

  // Two checks: total power > 0 (otherwise quorum can never be reached); and < uint64.max / 3
  // so that `3 * cumulativePower` in checkValidatorSignatures cannot overflow uint64.
  function checkNewValidatorPowers(uint64[] memory powers) private pure returns (uint64) {
    uint64 cumulativePower;
    for (uint64 i; i < powers.length; i++) {
      cumulativePower += powers[i];
    }

    require(cumulativePower > 0, "Submitted validator powers must be greater than zero");
    require(
      cumulativePower < type(uint64).max / 3,
      "Validator power too large for quorum math"
    );
    return cumulativePower;
  }

  function changeDisputePeriodSeconds(
    uint64 newDisputePeriodSeconds,
    uint64 nonce,
    ValidatorSet memory activeColdValidatorSet,
    Signature[] memory signatures
  ) external {
    bytes32 data = keccak256(
      abi.encode("changeDisputePeriodSeconds", newDisputePeriodSeconds, nonce)
    );
    bytes32 message = makeMessage(data);
    checkMessageNotUsed(message);
    checkValidatorSignatures(message, activeColdValidatorSet, signatures, coldValidatorSetHash);

    disputePeriodSeconds = newDisputePeriodSeconds;
    emit ChangedDisputePeriodSeconds(newDisputePeriodSeconds);
  }

  function rejectWithdrawals(
    bytes32[] memory messages,
    uint64 nonce,
    ValidatorSet memory activeColdValidatorSet,
    Signature[] memory signatures
  ) external {
    bytes32 data = keccak256(abi.encode("rejectWithdrawals", messages, nonce));
    bytes32 message = makeMessage(data);

    checkMessageNotUsed(message);
    checkValidatorSignatures(message, activeColdValidatorSet, signatures, coldValidatorSetHash);

    uint64 end = uint64(messages.length);
    for (uint64 idx; idx < end; idx++) {
      withdrawalsRejected[messages[idx]] = true;
      emit RejectedWithdrawal(createdWithdrawals[messages[idx]]);
    }
  }

  function changeBlockDurationMillis(
    uint64 newBlockDurationMillis,
    uint64 nonce,
    ValidatorSet memory activeColdValidatorSet,
    Signature[] memory signatures
  ) external {
    bytes32 data = keccak256(
      abi.encode("changeBlockDurationMillis", newBlockDurationMillis, nonce)
    );
    bytes32 message = makeMessage(data);

    checkMessageNotUsed(message);
    checkValidatorSignatures(message, activeColdValidatorSet, signatures, coldValidatorSetHash);

    blockDurationMillis = newBlockDurationMillis;
    emit ChangedBlockDurationMillis(newBlockDurationMillis);
  }

  function changeLockerThreshold(
    uint64 newLockerThreshold,
    uint64 nonce,
    ValidatorSet memory activeColdValidatorSet,
    Signature[] memory signatures
  ) external {
    bytes32 data = keccak256(abi.encode("changeLockerThreshold", newLockerThreshold, nonce));
    bytes32 message = makeMessage(data);

    checkMessageNotUsed(message);
    checkValidatorSignatures(message, activeColdValidatorSet, signatures, coldValidatorSetHash);

    lockerThreshold = newLockerThreshold;
    // If the new threshold is already met by existing votes, pause immediately to avoid a window
    // where the tally is above threshold but the contract is not paused.
    if (uint64(lockersVotingLock.length) >= lockerThreshold && !paused()) {
      _pause();
      emit EmergencyLocked(uint64(lockersVotingLock.length), epoch);
    }
    emit ChangedLockerThreshold(newLockerThreshold);
  }

  function getLockersVotingLock() external view returns (address[] memory) {
    return lockersVotingLock;
  }

  function isVotingLock(address locker) public view returns (bool) {
    uint64 length = uint64(lockersVotingLock.length);
    for (uint64 i = 0; i < length; i++) {
      if (lockersVotingLock[i] == locker) {
        return true;
      }
    }
    return false;
  }

  // Any locker may vote; the contract auto-pauses once the tally reaches lockerThreshold.
  // Intentionally not gated on `whenNotPaused`: the duplicate-vote require still prevents a single
  // locker from inflating the tally while the contract is already paused.
  function voteEmergencyLock() external {
    require(lockers[msg.sender], "Sender is not authorized to lock smart contract");
    require(!isVotingLock(msg.sender), "Locker already voted for emergency lock");
    lockersVotingLock.push(msg.sender);
    if (uint64(lockersVotingLock.length) >= lockerThreshold && !paused()) {
      _pause();
      emit EmergencyLocked(uint64(lockersVotingLock.length), epoch);
    }
  }

  function unvoteEmergencyLock() external whenNotPaused {
    require(lockers[msg.sender], "Sender is not authorized to lock smart contract");
    require(isVotingLock(msg.sender), "Locker is not currently voting for emergency lock");
    removeLockerVote(msg.sender);
  }

  function removeLockerVote(address locker) private whenNotPaused {
    require(lockers[locker], "Address is not authorized to lock smart contract");
    uint64 length = uint64(lockersVotingLock.length);
    for (uint64 i = 0; i < length; i++) {
      if (lockersVotingLock[i] == locker) {
        lockersVotingLock[i] = lockersVotingLock[length - 1];
        lockersVotingLock.pop();
        break;
      }
    }
  }

  // Unpause + atomically rotate the validator set, skipping the usual dispute period
  // (changeValidatorSetInner followed by immediate finalize). Used when the hot key is
  // suspected compromised and rotation must complete before traffic resumes.
  function emergencyUnlock(
    ValidatorSetChangeRequest memory newValidatorSet,
    ValidatorSet calldata activeColdValidatorSet,
    Signature[] calldata signatures,
    uint64 nonce
  ) external whenPaused {
    bytes32 data = keccak256(
      abi.encode(
        "unlock",
        newValidatorSet.epoch,
        newValidatorSet.hotAddresses,
        newValidatorSet.coldAddresses,
        newValidatorSet.powers,
        nonce
      )
    );
    bytes32 message = makeMessage(data);

    checkMessageNotUsed(message);
    changeValidatorSetInner(newValidatorSet, activeColdValidatorSet, signatures, message, true);
    finalizeValidatorSetChangeInner();
    delete lockersVotingLock;
    _unpause();
    emit EmergencyUnlocked(newValidatorSet.epoch, nonce);
  }

  // Unpause only; the validator set is untouched. Used for false-alarm emergency locks or when
  // the underlying risk has already been resolved off-chain.
  // Clearing lockersVotingLock is required: stale votes would otherwise let the very next vote
  // re-trigger the threshold immediately.
  function onlyUnlock(
    ValidatorSet calldata activeColdValidatorSet,
    Signature[] calldata signatures,
    uint64 nonce
  ) external whenPaused {
    bytes32 data = keccak256(abi.encode("onlyUnlock", nonce));
    bytes32 message = makeMessage(data);

    checkMessageNotUsed(message);
    checkValidatorSignatures(message, activeColdValidatorSet, signatures, coldValidatorSetHash);
    delete lockersVotingLock;
    _unpause();
    emit OnlyUnlocked(epoch, nonce);
  }

  // try/catch demotes per-deposit failures to events so the rest of the batch still lands.
  // In particular, `permit` can legitimately fail when someone front-runs with the same signature
  // (the permit nonce is already consumed); this is expected, not an error.
  function depositWithPermit(
    address user,
    uint64 usd,
    uint64 deadline,
    Signature memory signature
  ) private {
    address spender = address(this);
    try
      usdcToken.permit(
        user,
        spender,
        usd,
        deadline,
        signature.v,
        bytes32(signature.r),
        bytes32(signature.s)
      )
    {} catch {
      emit FailedPermitDeposit(user, usd, 0);
      return;
    }

    try usdcToken.transferFrom(user, spender, usd) returns (bool success) {
      if (!success) {
        emit FailedPermitDeposit(user, usd, 1);
      }
    } catch {
      emit FailedPermitDeposit(user, usd, 1);
    }
  }

  function batchedDepositWithPermit(
    DepositWithPermit[] memory deposits
  ) external nonReentrant whenNotPaused {
    uint64 end = uint64(deposits.length);
    for (uint64 idx; idx < end; idx++) {
      depositWithPermit(
        deposits[idx].user,
        deposits[idx].usd,
        deposits[idx].deadline,
        deposits[idx].signature
      );
    }
  }

  function depositWithApproval(address user, uint64 usd) private {
    require(usd >= MIN_DEPOSIT_AMOUNT, "Deposit below minimum");
    address spender = address(this);
    try usdcToken.transferFrom(user, spender, usd) returns (bool success) {
      if (!success) {
        emit FailedApprovalDeposit(user, usd, 1);
      }
    } catch {
      emit FailedApprovalDeposit(user, usd, 1);
    }
  }

  function batchedDepositWithApproval(
    DepositWithApproval[] memory deposits
  ) external nonReentrant whenNotPaused {
    uint64 end = uint64(deposits.length);
    for (uint64 idx; idx < end; idx++) {
      depositWithApproval(deposits[idx].user, deposits[idx].usd);
    }
  }
}