# BellVault

**Post-Quantum (`ML-DSA-65`) Smart Treasury with Guardrailed AI Agent Spending & Muxed Sub-Accounts on Stellar Protocol 30 ("Bell")**

- **Live Dashboard (GitHub Pages):** https://eddiezhan.github.io/bellvault/
- **Live Stellar Testnet Contract:** [`CCBVUK5UANPG43MPMI3YMKQIMFTEYAWF4MXBSN2MX6VPFZCR3S7GONYU`](https://stellar.expert/explorer/testnet/contract/CCBVUK5UANPG43MPMI3YMKQIMFTEYAWF4MXBSN2MX6VPFZCR3S7GONYU)
- **Stellar Lab Inspector:** https://lab.stellar.org/r/testnet/contract/CCBVUK5UANPG43MPMI3YMKQIMFTEYAWF4MXBSN2MX6VPFZCR3S7GONYU
- **Network & Protocol:** Stellar Testnet · **Protocol 30 ("Bell")** · Soroban SDK `30.0.0` · Stellar CLI `30.0.1` · `@stellar/stellar-sdk` `17.4.0`

---

## What It Does & Who It Is For

Autonomous AI agents need to pay for APIs, compute, and services on-chain, yet giving an agent an unrestricted Ed25519 key is dangerous—and long-lived treasury keys face future quantum risks.

**BellVault** combines two flagship **Protocol 30 ("Bell")** upgrades with practical treasury risk controls in a single 18 KB Soroban contract:

1. **Owner Rail — Native Post-Quantum Root Authority (`CAP-87` / NIST FIPS 204 `ML-DSA-65`):**
   - High-privilege actions (`pq_set_allowlist`, `pq_update_policy`, `pq_set_frozen`, `pq_withdraw`, `pq_rotate_key`) are verified on-chain via `env.crypto().ml_dsa_65_verify` (1,952-byte public key, 3,309-byte signature) with domain separation context `BELLVAULT-P30-V1`.
   - Every owner action signs a deterministic 113-byte replay-protected envelope binding `action || network_id || sha256(contract_xdr) || nonce || deadline || args_hash`.
2. **One Contract, Unlimited Isolated Budget Pools (`CAP-84` / Protocol 30 `MuxedAddress`):**
   - `deposit(from, destination: MuxedAddress, amount)` accepts native `W...` muxed contract addresses carrying a `u64` sub-account ID, routing deposits on a single contract into isolated pools (e.g., `#101 Research Agent Pool`, `#202 Ops Settlement Pool`).
3. **Agent Rail — Hard On-Chain Spending Guardrails:**
   - `agent_pay(merchant, amount, sub_id, memo_hash)` enforces five hard checks before transferring Native XLM SAC tokens:
     1. Vault is not frozen (`pq_set_frozen` kill-switch)
     2. Merchant is explicitly approved on the allowlist
     3. Amount is positive and `<= per_tx_limit`
     4. Rolling 24-hour spent + amount `<= daily_limit` (auto-resets every 86,400 seconds)
     5. Target muxed sub-account has sufficient isolated balance

**Who it is for:** AI agent operators, DAO/protocol treasurers, and developers who want human-set on-chain spending limits with quantum-resistant root recovery and zero per-user contract deployment overhead.

---

## Live Stellar Testnet Proofs (Protocol 30)

All transactions below were executed on live Stellar Testnet against contract **`CCBVUK5UANPG43MPMI3YMKQIMFTEYAWF4MXBSN2MX6VPFZCR3S7GONYU`** (confirmed `init_protocol = 30`):

| Step | Action | Testnet Transaction Hash |
| --- | --- | --- |
| 0a | Upload optimized `bellvault.wasm` (18 KB) | [`fcb3af83...50563c3`](https://stellar.expert/explorer/testnet/tx/fcb3af83921c700cbef9ea855fd9dfa5d7bf512e86e2ad50a700f5ab250563c3) |
| 0b | Deploy contract (`CCBVUK5U...S7GONYU`) | [`048a2eb0...df3fac85`](https://stellar.expert/explorer/testnet/tx/048a2eb08424eaae9884540843abc373bd839d9a85cffc1768930a36df3fac85) |
| 1 | `init` (1952B `ML-DSA-65` root + 5 XLM/tx + 12 XLM/24h caps) | [`81d2fd3e...7beb542`](https://stellar.expert/explorer/testnet/tx/81d2fd3e7a5d0ba1854b0becaea9f9f90cbb3bf2c910db5402cddbe8f7beb542) |
| 2 | `deposit` 25 XLM via Muxed `W...` (`sub_id = 101`) | [`277c8210...3695295`](https://stellar.expert/explorer/testnet/tx/277c8210868f4b35113a68cfa78ed64677572ffa562e0a319b8de7f8e3695295) |
| 3 | `deposit` 10 XLM via Muxed `W...` (`sub_id = 202`) | [`79320041...e950504`](https://stellar.expert/explorer/testnet/tx/793200415992418ddbd17a169cef28200e327f4b6ff9d0c75b3dd6d08e950504) |
| 4 | `pq_set_allowlist` (Native CAP-87 `ML-DSA-65` verify, nonce 0) | [`28ce2cf5...f9ea5ef`](https://stellar.expert/explorer/testnet/tx/28ce2cf55dba48e9d9eee0ef96b4559761648a2c458994f7e8777bfb5f9ea5ef) |
| 5 | `agent_pay` 4 XLM to allowlisted merchant from `#101` | [`d6cbc667...c6c48ac`](https://stellar.expert/explorer/testnet/tx/d6cbc6673e6652dab4a6949ecf2f6789975d97d9c6144401320fce123c6c48ac) |
| 6 | `pq_set_frozen(true)` (ML-DSA-65 Emergency Kill-Switch, nonce 1) | [`81ba91b1...25f7add`](https://stellar.expert/explorer/testnet/tx/81ba91b16c75d31e8c12a2a106b01d789d9346610623fc1323dae9d4025f7add) |
| 7 | `pq_withdraw` 5 XLM recovery while frozen (ML-DSA-65, nonce 2) | [`e2059621...e3c75b0`](https://stellar.expert/explorer/testnet/tx/e2059621e76c229b74a169022af2967fad5106958618f1aabaf4aa45ae3c75b0) |

- **Muxed Sub-Account `#101` (`Research Agent`):** `WCBVUK5UANPG43MPMI3YMKQIMFTEYAWF4MXBSN2MX6VPFZCR3S7GOAAAAAAAAAAAMW6NW`
- **Muxed Sub-Account `#202` (`Ops Settlement`):** `WCBVUK5UANPG43MPMI3YMKQIMFTEYAWF4MXBSN2MX6VPFZCR3S7GOAAAAAAAAAAAZK4Z6`

**Verified On-Chain Rejections (Live Testnet Simulation):**
- Agent spend `6 XLM > 5 XLM` cap → rejected (`VaultError #5: ExceedsPerTxLimit`)
- Agent spend to unapproved address → rejected (`VaultError #4: MerchantNotAllowed`)
- 1-bit flipped `ML-DSA-65` signature → rejected by Protocol 30 host (`Error(Crypto, InvalidInput)`)
- Agent spend after ML-DSA-65 freeze → rejected (`VaultError #3: VaultFrozen`)

---

## How to Run

### Prerequisites
- Node.js `>= 22.12` (verified on Node `24.22.3` and `22.23.3`)
- Optional (for compiling/testing the Soroban Rust contract): Rust + `wasm32v1-none` target + Stellar CLI `30.0.1`
- No secrets or API keys are required.

### 1. Install & Run JS Tests + Live Testnet Verification (30 seconds)
```bash
git clone https://github.com/eddiezhan/bellvault.git
cd bellvault
npm install
npm test
npm run verify:live
```
`npm run verify:live` queries `https://soroban-testnet.stellar.org` directly in read-only mode against the deployed contract and prints live on-chain protocol version (`30`), ML-DSA-65 key length (`1952 bytes`), caps, nonce, freeze status, and both muxed sub-account balances.

### 2. Launch the Local Dashboard (One Command)
```bash
npm run web
```
Open `http://127.0.0.1:4173` (or visit the hosted page at https://eddiezhan.github.io/bellvault/).

### 3. Build & Test the Soroban Rust Contract
```bash
cargo test
stellar contract build
```

### 4. Deploy Your Own Fresh Instance & Run the Full Live Testnet Flow
```bash
stellar keys generate bellvault-demo --network testnet --fund
CONTRACT_ID=$(stellar contract deploy \
  --wasm target/wasm32v1-none/release/bellvault.wasm \
  --source bellvault-demo \
  --network testnet)
BELLVAULT_CONTRACT_ID=$CONTRACT_ID npm run demo:testnet
```

---

## Honest Scope & Limitations

- **Testnet deployment only:** Deployed and verified on Stellar Testnet (Protocol 30) using Native XLM SAC; not audited for mainnet production funds.
- **Dashboard interaction mode:** The hosted web dashboard reads live Testnet RPC health, displays verified deployment evidence, and simulates the exact on-chain 5-guardrail policy rules in the browser. Live transaction signing and on-chain submission are performed via `npm run demo:testnet` in Node.js (to avoid holding unencrypted ML-DSA-65 private keys in browser storage).
- **Transaction fee payer:** Per CAP-87, Stellar network transaction envelopes still use standard Ed25519 source/fee-payer accounts; post-quantum `ML-DSA-65` authorization secures the BellVault smart contract's root administrative state transitions.

## License

MIT
