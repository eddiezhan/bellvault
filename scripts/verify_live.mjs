/**
 * 评委只读验证脚本：无需任何密钥或资金，直接向 Stellar Testnet Soroban RPC 查询已部署的
 * BellVault 合约最新链上状态，核验 Protocol 30 配置、子账户余额、白名单与审计记录。
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  Address,
  Contract,
  Keypair,
  Networks,
  TransactionBuilder,
  nativeToScVal,
  rpc as SorobanRpc,
  scValToNative,
} from "@stellar/stellar-sdk";
import { formatXlm } from "../src/pq.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const live = JSON.parse(fs.readFileSync(path.join(ROOT, "web", "live-deployment.json"), "utf8"));

const server = new SorobanRpc.Server(live.rpcUrl);
const contract = new Contract(live.contractId);

async function readOnly(sourceAccount, method, ...args) {
  const tx = new TransactionBuilder(sourceAccount, {
    fee: "100",
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(30)
    .build();
  const sim = await server.simulateTransaction(tx);
  if (SorobanRpc.Api.isSimulationError(sim)) {
    throw new Error(`Read error on ${method}: ${sim.error}`);
  }
  return scValToNative(sim.result.retval);
}

async function main() {
  // 使用公开的 Testnet 观测账户（无需签名，仅用于 simulateTransaction）
  const observer = await server.getAccount(live.accounts.ownerSponsor);
  const cfg = await readOnly(observer, "get_config");
  const sub101 = await readOnly(observer, "get_subaccount", nativeToScVal(101n, { type: "u64" }));
  const sub202 = await readOnly(observer, "get_subaccount", nativeToScVal(202n, { type: "u64" }));
  const allowed = await readOnly(
    observer,
    "is_allowed",
    new Address(live.accounts.allowlistedMerchant).toScVal(),
  );

  console.log("=== BellVault Live Stellar Testnet Verification ===");
  console.log("Contract ID      :", live.contractId);
  console.log("Protocol Version :", cfg.init_protocol);
  console.log("ML-DSA-65 PK Len :", cfg.owner_pq_pk.length, "bytes");
  console.log("Per-Tx Cap       :", formatXlm(cfg.per_tx_limit));
  console.log("24h Daily Cap    :", formatXlm(cfg.daily_limit));
  console.log("24h Window Spent :", formatXlm(cfg.window_spent));
  console.log("PQ Nonce         :", cfg.pq_nonce.toString());
  console.log("Frozen (KillSw.) :", cfg.frozen);
  console.log("Audit Records    :", cfg.audit_count.toString());
  console.log("Merchant Allowed :", allowed);
  console.log("Sub #101 Balance :", formatXlm(sub101.balance), `(deposited ${formatXlm(sub101.total_deposited)}, spent ${formatXlm(sub101.total_spent)})`);
  console.log("Sub #202 Balance :", formatXlm(sub202.balance), `(deposited ${formatXlm(sub202.total_deposited)}, spent ${formatXlm(sub202.total_spent)})`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
