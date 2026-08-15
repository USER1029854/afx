# AFX Bridge — Adversarial Security Audit

**Target:** `Bridge` at `0xCb3B9A3E5668AFE84DC7A864B36b845dCE062e67` — Arbitrum One (42161)
**Source audited:** `sources/arbitrum-live-bridge/src/{bridge.sol,signature.sol}` (880 + 49 lines)
**Chain state:** verified live at block 494,881,851 · custody balance **85,075.83 USDC**
**Brief:** find paths where a *low-capital or unprivileged* attacker extracts protocol-scale
value or seizes control. Gate = disproportionality × reachability × scope.

## Verdict

**Zero qualifying findings.**

Every value-moving and authority-granting path in this contract is gated behind a validator
signature quorum, a `finalizer` role, or a `locker` role. The two permissionless entry points
(`batchedDepositWithPermit`, `batchedDepositWithApproval`) can only move tokens *into* custody and
credit them to the payer. No reachable state lets an unprivileged caller receive more than they
gave, avoid a loss, dilute a participant, or acquire a role.

Three material weaknesses were confirmed and are documented in
[Coverage](#material-but-outside-the-gate) — all three require validator key control or sequencer
control, so none clears the reachability gate. They are reported as observations, deliberately not
promoted to findings.

Source verification: the repo's `bridge.sol` and `signature.sol` are **byte-identical** to the
Arbiscan-verified standard-JSON input (`solc v0.8.30`, optimizer 20000 runs), and the deployed ABI
contains no function absent from that source. The bundled OpenZeppelin tree (v4.9.x) was diffed
against the OZ code embedded in the Hyperliquid reference flat file: version drift only, no
semantic tampering in `Pausable`, `ReentrancyGuard`, or `SafeERC20`.

---

## 1. System model

A single-asset custody bridge. USDC sits in the contract on Arbitrum; account balances live on
AFX's off-chain L1. The contract is the settlement boundary between the two.

**Accounting identity.** `USDC.balanceOf(bridge)` must be ≥ the sum of L1-credited balances not yet
paid out. There are no shares, no pricing curve, no collateral, no interest, and **no oracle** —
one custody unit backs one credited unit, 1:1. This is why the entire exploit surface reduces to
"who can authorize a transfer out."

**Value in.** Three paths, all crediting the payer:
- `batchedDepositWithApproval` — pulls a pre-existing allowance, `usd ≥ MIN_DEPOSIT_AMOUNT` (5 USDC)
- `batchedDepositWithPermit` — consumes the user's EIP-2612 signature, then pulls (no minimum)
- a plain `USDC.transfer(bridge, …)` — no contract involvement

Neither deposit function emits a success event, so L1 crediting is driven by USDC `Transfer` logs
(or by calldata replay), not by bridge events.

**Value out.** Exactly one line — `bridge.sol:335`:
```solidity
usdcToken.safeTransfer(withdrawal.destination, withdrawal.usd);
```
reached only via a two-phase state machine:
1. `batchedCreateWithdrawals` — permissionless caller, but `checkValidatorSignatures` must clear a
   **hot** quorum over `keccak256(abi.encode("createWithdrawal", user, destination, usd, nonce))`.
2. `batchedFinalizeWithdrawals` — caller must be a `finalizer`, and both dispute clocks must have
   elapsed.

**Authority model.** Four tiers, no owner, no proxy, no upgrade path:

| Tier | Grants | How obtained |
|---|---|---|
| Hot quorum | create withdrawals, rotate validators (+dispute period), **grant** locker/finalizer | >2/3 hot power |
| Cold quorum | dispute period, block duration, locker threshold, reject withdrawals, **revoke** locker/finalizer, `emergencyUnlock`, `onlyUnlock` | >2/3 cold power |
| Finalizer | `batchedFinalizeWithdrawals`, `finalizeValidatorSetChange` | hot-granted; seeded = hot set |
| Locker | `voteEmergencyLock` (auto-pause at threshold) | hot-granted; seeded = hot set |

Quorum is `3 · cumulativePower > 2 · totalValidatorPower`. Live powers are
`{1428, 1429, 1429, 1428, 1428, 1429, 1429}` summing to 10000, so the bar is ≥ 6667 — **exactly 5
of 7 signers** for every possible combination (4 largest = 5716 < 6667).

## 2. Invariants derived

| # | Invariant | Status |
|---|---|---|
| I1 | No USDC leaves custody without a hot quorum over that exact `(user, destination, usd, nonce)` | **Holds** |
| I2 | Each authorized withdrawal pays out at most once | **Holds** — `finalizedWithdrawals` set before transfer (CEI), duplicate messages short-circuit |
| I3 | A withdrawal pays exactly the signed `destination` and `usd` | **Holds** — both read from the struct bound to the signed message |
| I4 | Payout is impossible before both dispute clocks elapse | **Weakened** — see O2; block clock is 11.9× short |
| I5 | Deposits credit the payer and only the payer | **Holds** — no destination override on any deposit path |
| I6 | No role (validator / finalizer / locker) is obtainable without a matching quorum signature | **Holds** |
| I7 | Cold authority is not reachable from hot authority | **Holds in code** — hot cannot rotate cold without the dispute period, cannot revoke, cannot unpause |
| I8 | `totalValidatorPower` always equals the power sum committed in the live set hashes | **Holds** — written together in the constructor and `finalizeValidatorSetChangeInner` |
| I9 | Quorum arithmetic cannot overflow | **Holds** — `checkNewValidatorPowers` bounds the sum below `uint64.max / 3` |
| I10 | A governance message authorizes at most one execution | **Holds** — `usedMessages`; withdrawals use their own dedup |
| I11 | A hot-key compromise can be halted by honest participants before payout | **Broken** — see O1 |
| I12 | The signed message cannot be replayed across contracts or chains | **Holds** — `address(this)` in `connectionId`, `chainId` in the domain separator |

## 3. Triage

All custody is in one contract and all of it exits through `bridge.sol:335`. Depth was concentrated
on `checkValidatorSignatures` (the sole gate on I1), the withdrawal state machine, and the two
functions this fork adds over its upstream. `RefundGuard` on Ethereum mainnet was reviewed and
dismissed in full: 24 lines, one `onlyOwner` transfer, zero contractual link to the bridge. The
predecessor bridge holds 0 USDC.

**Method note — differential audit.** This contract is a fork of Hyperliquid's `Bridge2`, whose
source is in the repo. Normalizing the rename set (`requestWithdrawal`→`createWithdrawal`,
`updateValidatorSet`→`changeValidatorSet`, `modifyLocker`→`changeLocker`,
`invalidateWithdrawals`→`rejectWithdrawals`, …) and diffing reduces 880 lines to a 7-item
divergence list, which is where an introduced bug would have to live:

| # | Divergence | Security direction |
|---|---|---|
| 1 | `+ batchedDepositWithApproval` / `depositWithApproval` | new permissionless surface — analyzed below |
| 2 | `+ onlyUnlock` (cold-signed unpause without rotation) | new, cold-gated |
| 3 | `+ MIN_DEPOSIT_AMOUNT` (approval path only) | neutral |
| 4 | `+ checkMessageNotUsed` in `changeValidatorSet` | hardening |
| 5 | `+ cumulativePower < uint64.max / 3` bound | **hardening** — closes a quorum-overflow hole present upstream |
| 6 | `− Deposit` event (was unused upstream) | neutral |
| 7 | `− block.chainid == 1337` test branch | neutral |

Everything else — including `checkValidatorSignatures`, `finalizeWithdrawal`,
`getDisputePeriodErrorCode`, and `emergencyUnlock` — is character-for-character upstream.

## 4. Adversarial results on the new surface

**`batchedDepositWithApproval` (`bridge.sol:873`)** takes `user` from the caller and pulls that
user's standing allowance. Any address can force any approver to deposit. Traced to conclusion:
funds land in custody and are credited to `user` — there is no destination parameter and no
attacker-side credit. Draining a victim's infinite approval is **griefing with zero attacker
revenue**; it fails the disproportionality gate outright and is not reported.

**`onlyUnlock` (`bridge.sol:798`)** requires a cold quorum and `whenPaused`. It clears
`lockersVotingLock` before `_unpause()`, so no stale vote survives into the unpaused state — the
one ordering that would matter here is correct.

**`checkValidatorSignatures` (`bridge.sol:392`)** was re-derived from scratch rather than assumed
safe. `signatureIdx` advances only on a match and the validator array is fixed by a preimage-bound
hash, so with distinct validators each signature can be credited at most once — no double-count.
`recoverSigner` rejects `address(0)`, so malformed `v`/`s` revert instead of matching an unset slot.
Missing low-`s` enforcement makes signatures malleable, but withdrawal and message identity derive
from `(user, destination, usd, nonce)` and never from the signature bytes, so malleability yields no
second withdrawal and no replay. Reaching 6667/10000 requires five genuine validator signatures.

**Boundary and hostile-token sweep.** `usd = 0` and 1-wei withdrawals still need a full quorum.
An empty/underfunded bridge makes `safeTransfer` revert and the batch fail — a liveness cost to
finalizers, not extraction. `signatures.length = 0` reverts; a zero-power or empty validator set is
rejected by `checkNewValidatorPowers`. Hostile-token behavior (reentrancy on transfer,
fee-on-transfer, returns-false, rebasing, multi-entrypoint) is **unreachable**: `usdcToken` is
written once in the constructor, has no setter, and is verified genuine Circle USDC. Flash loans buy
nothing — there is no price, share, or collateral term anywhere in the contract to distort.

---

## Coverage — candidates considered and dismissed

- **Quorum bypass via duplicate/reordered signatures** — forward-only `signatureIdx` + distinct
  validators bound by hash; no double-count. Mitigated here.
- **Signature malleability (no low-`s` check in `recoverSigner`)** — message identity is independent
  of signature bytes; yields no second withdrawal. Mitigated by design.
- **Quorum arithmetic overflow in `3 * cumulativePower`** — closed by the fork's added
  `< uint64.max / 3` bound (this hole *is* live upstream). Mitigated here.
- **Forced deposit of arbitrary users via `batchedDepositWithApproval`** — real and permissionless,
  but credit follows the payer; attacker revenue is zero. Profit not disproportionate.
- **Cross-function message collision (`usedMessages` vs withdrawals)** — distinct string prefixes and
  arities under `abi.encode`; no collision. Unreachable.
- **Cross-contract / cross-chain signature replay** — `address(this)` in `connectionId`, `chainId` in
  the domain separator. Mitigated here.
- **Reentrancy through `safeTransfer` / `permit`** — token is fixed to genuine USDC, which has no
  callbacks; payout follows CEI regardless. Unreachable.
- **Hostile-token semantics (fee-on-transfer, false-return, rebasing)** — `usdcToken` immutable in
  practice, no setter. Unreachable.
- **Double payout via repeated message in a finalize batch** — `finalizedWithdrawals` short-circuits
  the second pass. Mitigated here.
- **Stale `lockersVotingLock` re-triggering a pause** — both unpause paths `delete` the array.
  Mitigated here.
- **Escaping a pause with hot keys** — `changeValidatorSet` is `whenNotPaused`; unlock is cold-only.
  Mitigated here.
- **Bricking withdrawals via `blockDurationMillis = 0`** — permanent DoS, but cold-quorum-only.
  Not attacker-reachable.
- **Pre-emptive `rejectWithdrawals` on future messages** — permanent censorship, cold-quorum-only.
  Not attacker-reachable.
- **`require` in `depositWithApproval` reverting a whole batch** — inconsistent with the emit-and-continue
  style elsewhere; caller-controlled input, no value effect. Theoretical-only.
- **Sub-minimum deposit spam via the permit path** — attacker can only spam their own signed permits;
  cost without gain. Profit not disproportionate.
- **Flash-loan / MEV / spot-price manipulation** — no pricing, shares, or oracle exist in this
  contract. Out of scope and structurally inapplicable.
- **`RefundGuard` (Ethereum mainnet, same deployer)** — single `onlyOwner` transfer, 24 lines,
  no link to bridge state. No unprivileged surface.
- **Deployed-code divergence from published source** — refuted: repo source is byte-identical to the
  Arbiscan standard-JSON, ABI matches, OZ tree unmodified.

### Material but outside the gate

Real defects, each requiring key or sequencer control, so **not** reported as findings:

- **O1 — the emergency pause cannot survive the compromise it defends against.** The constructor's
  `addLockersAndFinalizers(hotAddresses)` (`bridge.sol:199`) makes the 7 hot validators the *only*
  lockers and the *only* finalizers. Withdrawal quorum is 5 of 7; `lockerThreshold` is 3. An actor
  holding the 5 keys needed to sign a withdrawal leaves 2 honest lockers — **one short of the 3
  needed to pause**. The same 5 keys also satisfy the finalizer check, so the attacker self-finalizes.
  Every layer the source comments describe as blast-radius containment collapses at the identical
  threshold. This is the mechanism by which the 2026-07-22 $24.15M withdrawal proceeded from
  creation to payout in 230 seconds, unopposed. Safe configuration requires
  `lockerThreshold ≤ nValidators − minQuorumSigners` (here ≤ 2), or lockers drawn from a set
  disjoint from the hot keys.
- **O2 — `blockDurationMillis` is 11.9× the real Arbitrum block time, gutting the second dispute
  clock.** `getDisputePeriodErrorCode` (`bridge.sol:378`) requires
  `(blocksElapsed) * blockDurationMillis > 1000 * disputePeriodSeconds`. Live values 3000 and 200
  make that 67 blocks. Measured over 1,000,000 recent L2 blocks, Arbitrum One produces a block every
  **251.4 ms**, so 67 blocks is **16.8 seconds** — not the 200 seconds the code comment intends the
  block clock to independently guarantee. The comment states the block clock exists precisely because
  "the sequencer can shift `block.timestamp`"; at this setting it backstops only ~8% of the window.
  Exploitation needs sequencer-level timestamp control, so it fails reachability.
- **O3 — no rotation after proven key compromise.** Five keys cryptographically proven to have signed
  the fraudulent withdrawal remain live hot validators, lockers, and finalizers, with `epoch` still 0
  and no pause, rejection, or rotation ever recorded. This is operational, not a code defect, but it
  means O1 is currently armed against the remaining custody balance.

## Assumptions & limitations

- **L1 crediting is unverifiable.** AFX's non-EVM L1 is out of reach, so how deposits are credited is
  inferred from the code: neither deposit path emits a success event, implying USDC `Transfer`-log
  indexing. If crediting instead replays bridge calldata, `FailedApprovalDeposit` /
  `FailedPermitDeposit` carry no batch index or nonce, which could make failed entries ambiguous to
  an indexer within a single batch. Confirming or refuting that needs the indexer source; it does not
  change any conclusion above, all of which rest on on-chain state.
- **USDC assumed genuine** (independently verified in `data/usdc-verification.json`: Circle
  `FiatTokenProxy` + `FiatTokenV2_2`). Every hostile-token dismissal depends on this. Were `usdcToken`
  a hostile contract, the reentrancy and false-return dismissals would need to be re-run — but it is
  constructor-fixed with no setter, so this is not attacker-influenceable.
- **Arbitrum timestamp semantics** taken as: sequencer-influenced within L1-anchored bounds, not
  unprivileged-controllable. O2's severity would rise materially if an unprivileged party could
  advance `block.timestamp` by >200s.
- **Off-chain validator key custody** was not in scope; O1/O3 are stated as configuration facts, not
  as an assessment of how the keys were compromised.
- **Fully traced:** all 880 lines of `bridge.sol`, all 49 of `signature.sol`, all 18 external/public
  entry points, every storage write, and the used subset of the OZ tree.

## Calibration

Severity would be assigned strictly on the disproportionality scale; nothing reached the threshold,
so nothing carries one. Confidence in the **zero-finding verdict is high** for the on-chain contract
and rests on three independent checks that agree: an exhaustive per-entry-point authority sweep, a
storage-write sweep showing every write gated, and a differential diff against upstream reducing the
novel surface to two functions, both analyzed to a conclusion. Confidence is **not** extended to the
off-chain L1 or the validator key operations, which were not auditable from this repository — and O1
means the system's practical security currently rests entirely on those unaudited components.
