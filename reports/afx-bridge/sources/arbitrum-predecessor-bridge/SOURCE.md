# Predecessor bridge — source

Contract `0xf8e8b2c8E878858E3380CC90d499594CE32E2A91` (Arbitrum One) is **byte-identical source**
to `../arbitrum-live-bridge/` — same `Bridge.sol` / `Signature.sol`, same compiler
(`v0.8.30+commit.73712a01`), same OpenZeppelin bundle.

The only difference is the **constructor arguments**: this deployment's hot and cold
validator sets are identical to each other (see `../../data/deployments.json` and
`../../data/constructor-decoded-predecessor.json`), whereas the live bridge uses a
distinct cold set. No source is duplicated here to avoid drift between two copies of
the same file; diff the constructor calldata instead.
