# AFX Bridge — On-Chain Dependency Map

Defensive security research: a complete dependency and authority graph for the
contract handed off from discovery as **"AFX Bridge"**, prepared as audit
input. This is a mapping exercise, not an exploitability assessment — it
answers *what exists and who controls it*, not *what's exploitable*.

**Target as supplied:** `0xCb3B9A3E5668AFE84DC7A864B36b845dCE062e67`
**Actual target (see [chain correction](#chain-correction) below):** the same
address on **Arbitrum One (chain 42161)**, not the Ethereum mainnet explorer
link originally supplied.

Read the full formatted report first: **[`report.html`](./report.html)**
(open in a browser). Everything below is the supporting source code and data
it was built from.

## Headline finding

Of the bridge's 7 active hot-validator keys, **5 are cryptographically
proven** (signature recovery, not inference — see
[`data/hack-forensics.json`](./data/hack-forensics.json)) to have signed a
**$24,150,000 fraudulent withdrawal on 2026-07-22**. As of the block this
report was built from (Arbitrum block 494,871,222 · 2026-08-15 17:39:30
UTC), those same 5 keys remain live: still hot validators, still lockers
(can force-pause), still finalizers. No pause, rejection, or validator-set
rotation has ever been recorded against this contract.

A second finding not present in any public writeup of the incident: the same
deployer key published this contract **five times**. One predecessor ran
live for two hours and used the **same seven addresses for both the hot and
cold validator roles** — collapsing the split-key design the contract's own
source comments describe as the point of the whole architecture. The
production bridge fixed that (a genuinely distinct cold set) but **carried
the same hot keys forward unchanged** — the keys that eventually signed the
hack had been in continuous use for 72 days across both deployments. Full
detail in the report, §5–§7.

## Chain correction

The discovery step linked `etherscan.io` (Ethereum mainnet) for this
address. On mainnet it resolves to an unrelated 4-function utility contract,
`RefundGuard` — not a bridge. DeFiLlama's tracked TVL for "AFX Bridge"
($85,041.44) matches a live balance read of the *same address on Arbitrum
One* ($85,075.83) instead, and the Arbitrum deployment's verified source is
a line-for-line match for the hot/cold validator-set bridge the discovery
brief described. That's the contract this report maps. The mainnet contract
is still fully documented (same deployer key, zero contractual link) — see
`sources/ethereum-mainnet-refundguard/`.

## Directory layout

```
report.html                          Full formatted report (open in a browser)
METHODOLOGY.md                       How every figure here was produced — API calls, formulas, tools

sources/                             Verified Solidity source, exactly as compiled on-chain
  arbitrum-live-bridge/              Bridge.sol + Signature.sol + bundled OpenZeppelin — THE target
  arbitrum-predecessor-bridge/       Pointer note — identical source, different constructor args
  ethereum-mainnet-refundguard/      RefundGuard.sol — same deployer, different chain, unrelated code
  hyperliquid-bridge2-reference/     Hyperliquid's Bridge2.sol — the contract this was forked from
  usdc-arbitrum/                     Circle's FiatTokenProxy + FiatTokenV2_2 implementation (verified genuine)

data/                                Curated, human-readable JSON derived from the evidence below
  deployments.json                   All 5 Bridge-pattern deployments by the same deployer
  constructor-decoded-live-bridge.json      Deploy-time validator sets/params, live bridge
  constructor-decoded-predecessor.json      Same, predecessor bridge (hot == cold — see note inside)
  live-state.json                    Every contract state variable, decoded, as of block 494,871,222
  validator-sets.json                The 14 validator addresses, roles, power, and hack-signer status
  hack-forensics.json                Full signature-recovery proof: digest, recovered signers, quorum math
  usdc-verification.json             USDC genuineness check (proxy + implementation)
  withdrawal-summary.json            Lifetime withdrawal stats + top 50 by size

evidence/                            Raw API responses everything above was computed from — for reproducibility
  (see METHODOLOGY.md for what each file is and the exact call that produced it)
```

## Key addresses

| Role | Address | Chain |
|---|---|---|
| **Target — live bridge** | `0xCb3B9A3E5668AFE84DC7A864B36b845dCE062e67` | Arbitrum One |
| Deployer (all 5 deployments + mainnet RefundGuard) | `0xa3eCa683bCB9d38102033cA4609eb8f2C960847E` | both |
| USDC (genuine, verified) | `0xaf88d065e77c8cC2239327C5EDb3A432268e5831` | Arbitrum One |
| Predecessor bridge (hot==cold flaw, 2hr lifespan) | `0xf8e8b2c8E878858E3380CC90d499594CE32E2A91` | Arbitrum One |
| Hyperliquid Bridge2 (fork origin) | `0x2Df1c51E09aECF9cacB7bc98cB1742757f163dF7` | Arbitrum One |
| Mainnet RefundGuard (same address, unrelated code) | `0xCb3B9A3E5668AFE84DC7A864B36b845dCE062e67` | Ethereum mainnet |

Full 14-address hot/cold validator roster with per-key hack-signer status:
[`data/validator-sets.json`](./data/validator-sets.json).

## What this map could not reach

Eleven specific gaps — AFX's non-EVM L1, TxFlow Bridge's unconfirmed
contract address, a handful of unidentified operational addresses, and
more — are enumerated with what each might be hiding in **§11 of
[`report.html`](./report.html)**. Treat that list as part of the
deliverable, not an afterthought: it marks exactly where this map's own
blind spots are.

---

*Prepared 2026-08-15. Chain state as of Arbitrum block 494,871,222. Not an
exploitability assessment — a dependency and authority map for the audit
that follows.*
