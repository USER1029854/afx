# Methodology

How every figure in this report was produced, so any claim here can be
independently reproduced or challenged.

## Tools

- **Etherscan V2 multichain API** (`api.etherscan.io/v2/api`, `chainid=1` for
  Ethereum mainnet, `chainid=42161` for Arbitrum One) — contract source
  (`module=contract&action=getsourcecode`), contract creation
  (`action=getcontractcreation`), raw RPC passthrough
  (`module=proxy&action=eth_call` / `eth_getCode` / `eth_getStorageAt` /
  `eth_getTransactionByHash` / `eth_getBlockByNumber`), transaction lists
  (`module=account&action=txlist` / `tokentx`), and event logs
  (`module=logs&action=getLogs`).
- **DeFiLlama public API** (`api.llama.fi/protocols`) — cross-checked the
  supplied TVL figure and located the correct chain for the target.
- **Python**, run locally against downloaded calldata/logs — `eth_abi` for
  ABI encoding/decoding, `eth_utils.keccak` for hashing and address
  checksumming, `eth_keys` for ECDSA signature recovery. No third-party
  block-explorer "decoded input" feature was trusted for anything load-bearing
  — calldata was decoded from raw hex against the contract's actual ABI.

## Chain and address resolution

The discovery brief's explorer link (`etherscan.io`) pointed to Ethereum
mainnet. A `getsourcecode` call against that address on `chainid=1`
returned a real, verified, but unrelated contract (`RefundGuard`). Querying
`api.llama.fi/protocols` and filtering for `afx` in the name/slug surfaced
DeFiLlama's actual "AFX Bridge" entry, which specifies `"chain": "Arbitrum"`
and a `tvl` figure matching a live `balanceOf()` read of the *same address*
on `chainid=42161`. `getsourcecode` on that chain returned a contract
literally named `Bridge`, matching the discovery brief's architecture
description. That's the basis for treating Arbitrum as the correct chain.

## Proxy check

Two independent checks, both negative, on every contract examined:
Etherscan's own `Proxy` field in `getsourcecode`, and a direct
`eth_getStorageAt` read of the three EIP-1967 slots (implementation
`0x360894a1...`, admin `0xb5312768...`, beacon `0xa3f0ad74...`). USDC's
proxy (`FiatTokenProxy`) is the one exception — real, but using Circle's own
non-EIP-1967 storage slot, which is why its EIP-1967 read is zero despite
`Proxy=1` in Etherscan's metadata.

## Reconstructing the validator sets

The contract stores only `keccak256(abi.encode(validators, powers, epoch))`
on-chain (`hotValidatorSetHash` / `coldValidatorSetHash`) — never an
enumerable address list, and no event carries the addresses either. The
actual validator identities were recovered from the **constructor
arguments** of the creation transaction (`getcontractcreation` →
`ConstructorArguments` hex → `eth_abi.decode` against the known constructor
signature `(address[],address[],uint64[],address,uint64,uint64,uint64)`).
To confirm the live set is still exactly that constructor-time set (rather
than assuming an unchanged `epoch` means an unchanged set), the hash was
independently recomputed —
`keccak256(eth_abi.encode(['address[]','uint64[]','uint64'], [validators, powers, 0]))`
— and checked byte-for-byte against the live `hotValidatorSetHash()` /
`coldValidatorSetHash()` reads. Both matched exactly.

## Governance/event history

All event topic0 hashes were computed locally (`keccak(text="EventName(types)")`,
listed in `evidence/computed_event_topic0_hashes.json`) rather than trusted
from any UI, then queried directly via `module=logs&action=getLogs` with
`fromBlock=0&toBlock=latest`, once per event, against both the live bridge
and the one predecessor bridge that saw real activity. Function selectors
(`evidence/computed_function_selectors.json`) were computed the same way and
cross-checked against the 4-byte prefix of real transaction `input` fields.

## Signature forensics (the hack)

1. Found the `FinalizedWithdrawal` event matching the reported $24.15M
   figure by pulling every such event for the contract's lifetime and
   sorting by amount.
2. Found the matching `CreatedWithdrawal` event (same user, same amount) to
   get the create-transaction hash.
3. Fetched that transaction's raw `input` via `eth_getTransactionByHash` and
   decoded it with `eth_abi.decode` against
   `batchedCreateWithdrawals((address,address,uint64,uint64,(uint256,uint256,uint8)[])[],(uint64,address[],uint64[]))`
   — confirmed by checking the decoded selector against a locally computed
   one first.
4. Took the `message` value directly from the `CreatedWithdrawal` event (the
   contract's own pre-image, not recomputed from scratch) and wrapped it in
   the contract's exact EIP-712-style envelope: computed `domainSeparator`
   from the fixed dummy verifying contract (`0x0100...0001`) and Arbitrum's
   chain ID (42161), then `digest = keccak256(0x19 0x01 || domainSeparator || message)`.
5. Ran each of the 5 decoded `(r, s, v)` signatures through
   `eth_keys.keys.Signature(vrs=(v-27, r, s)).recover_public_key_from_msg_hash(digest)`
   and compared the recovered address against the known validator list.

All five recovered cleanly to known hot-validator addresses; none required
guessing or fell back to an ambiguous recovery.

## What was deliberately not fully pulled

- **USDC deposit-side inflows**: sampled one page (1,000 records) of
  `tokentx` Transfer-events into the bridge, not the complete history behind
  2,465+ withdrawals. Flagged explicitly as partial in the evidence
  filename and in the report's gaps section. The balance figure used
  everywhere else in this report is a direct live `balanceOf()` read, which
  does not depend on this sample.
- **OpenZeppelin library files**: bundled source was taken as Etherscan
  verified it (i.e., guaranteed to compile to the deployed bytecode), but no
  separate line-by-line diff against the official upstream OpenZeppelin
  v4.9.0 release was run.
- **TxFlow Bridge's contract address**: DeFiLlama's adapter source for it
  could not be retrieved (GitHub API access in this environment is scoped
  to a single designated repository; `raw.githubusercontent.com` paths
  guessed against the `DefiLlama-Adapters` repo 404'd), its own docs site
  did not expose an address, and web search did not surface one. The
  lineage claim relating it to this architecture rests on matching
  terminology in its own public description, not a code diff.
- **The 8,057-entry full DeFiLlama protocol dump** used to locate the "AFX
  Bridge" and "TxFlow Bridge" entries is not included here in full (~8.5MB,
  almost entirely irrelevant); `evidence/defillama_afx_and_txflow_protocol_entries.json`
  contains only the filtered, relevant rows.

See `report.html` §11 for the complete gaps list with what each might be
hiding.
