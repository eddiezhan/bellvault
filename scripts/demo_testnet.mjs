/**
 * BellVault — Stellar Testnet (Protocol 30 "Bell") 端到端真链交互与安全拦截验证脚本。
 *
 * 完整流程：
 * 1. 通过 Friendbot 免费领取 Testnet XLM（管理员/存款人、Agent、白名单商户、非白名单地址）
 * 2. 现场生成 NIST FIPS 204 ML-DSA-65 后量子主控密钥（1952B 公钥 / 4032B 私钥）
 * 3. 调用合约 init 绑定原生 XLM SAC、ML-DSA-65 主公钥与支出护栏（单笔 5 XLM / 24h 12 XLM）
 * 4. 使用 Protocol 30 原生 Muxed 合约地址（W...，sub_id 101 与 202）存入真实 Testnet XLM
 * 5. 使用真实 ML-DSA-65 后量子签名在链上触发原生 `verify_sig_ml_dsa_65` 添加白名单商户
 * 6. Agent 合规向白名单商户付款 4 XLM（真实链上转账成功）
 * 7. 三大链上安全拦截实测：超单笔限额（6 XLM）、非白名单商户、篡改 1 比特的伪造 ML-DSA 签名
 * 8. 使用真实 ML-DSA-65 后量子签名触发紧急熔断 `pq_set_frozen(true)`，验证熔断后 Agent 被拦截
 * 9. 使用真实 ML-DSA-65 后量子签名在熔断状态下安全回收资金，并输出全部真链证据到 web/live-deployment.json
 */
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import {
  Address,
  Asset,
  Contract,
  Keypair,
  Networks,
  TransactionBuilder,
  nativeToScVal,
  rpc as SorobanRpc,
  scValToNative,
} from "@stellar/stellar-sdk";
import {
  ACTION,
  buildEnvelope,
  buildMuxedContractScVal,
  encodeMuxedContractAddress,
  formatXlm,
  generatePqKeypair,
  hashAllowlistArgs,
  hashFrozenArgs,
  hashWithdrawArgs,
  signPqMessage,
} from "../src/pq.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const RPC_URL = process.env.STELLAR_RPC_URL || "https://soroban-testnet.stellar.org";
const FRIENDBOT_URL = "https://friendbot.stellar.org";
const EXPLORER = "https://stellar.expert/explorer/testnet";

const CONTRACT_ID = process.env.BELLVAULT_CONTRACT_ID;
if (!CONTRACT_ID) {
  console.error("Missing BELLVAULT_CONTRACT_ID environment variable.");
  process.exit(1);
}

const server = new SorobanRpc.Server(RPC_URL);
const contract = new Contract(CONTRACT_ID);
const NATIVE_SAC_ID = Asset.native().contractId(Networks.TESTNET);

async function fundAccount(publicKey) {
  const res = await fetch(`${FRIENDBOT_URL}?addr=${encodeURIComponent(publicKey)}`);
  if (!res.ok) {
    const body = await res.text();
    if (!body.includes("createAccountAlreadyExist")) {
      throw new Error(`Friendbot failed for ${publicKey}: ${res.status} ${body}`);
    }
  }
}

async function simulateRead(sourceKeypair, method, ...args) {
  const account = await server.getAccount(sourceKeypair.publicKey());
  const tx = new TransactionBuilder(account, {
    fee: "100000",
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(60)
    .build();
  const sim = await server.simulateTransaction(tx);
  if (SorobanRpc.Api.isSimulationError(sim)) {
    throw new Error(`Simulation error on ${method}: ${sim.error}`);
  }
  return sim.result ? scValToNative(sim.result.retval) : null;
}

async function invokeTx(signerKeypair, method, ...args) {
  const account = await server.getAccount(signerKeypair.publicKey());
  const tx = new TransactionBuilder(account, {
    fee: "100000",
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(90)
    .build();

  const prepared = await server.prepareTransaction(tx);
  prepared.sign(signerKeypair);
  const sent = await server.sendTransaction(prepared);
  if (sent.status === "ERROR") {
    throw new Error(`sendTransaction ERROR on ${method}: ${JSON.stringify(sent.errorResult)}`);
  }

  for (let i = 0; i < 40; i++) {
    const poll = await server.getTransaction(sent.hash);
    if (poll.status === "SUCCESS") {
      return {
        hash: sent.hash,
        ledger: poll.ledger,
        returnValue: poll.returnValue ? scValToNative(poll.returnValue) : null,
      };
    }
    if (poll.status === "FAILED") {
      throw new Error(`Transaction FAILED on ${method} (${sent.hash})`);
    }
    await new Promise((r) => setTimeout(r, 1500));
  }
  throw new Error(`Timeout waiting for tx ${sent.hash} on ${method}`);
}

async function expectSimulationReject(sourceKeypair, method, ...args) {
  const account = await server.getAccount(sourceKeypair.publicKey());
  const tx = new TransactionBuilder(account, {
    fee: "100000",
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(60)
    .build();
  const sim = await server.simulateTransaction(tx);
  if (!SorobanRpc.Api.isSimulationError(sim)) {
    throw new Error(`Expected ${method} to be rejected, but simulation succeeded!`);
  }
  return sim.error;
}

async function main() {
  console.log("=== BellVault Live Stellar Testnet (Protocol 30) Demo ===");
  console.log("Contract ID:", CONTRACT_ID);
  console.log("Native XLM SAC:", NATIVE_SAC_ID);

  // 1. 生成并免费领取测试网账户
  const ownerSponsor = Keypair.random();
  const agent = Keypair.random();
  const merchant = Keypair.random();
  const attacker = Keypair.random();

  console.log("\n[1/9] Funding 4 fresh Testnet accounts via Friendbot...");
  await Promise.all([
    fundAccount(ownerSponsor.publicKey()),
    fundAccount(agent.publicKey()),
    fundAccount(merchant.publicKey()),
    fundAccount(attacker.publicKey()),
  ]);

  // 2. 生成 NIST FIPS 204 ML-DSA-65 后量子主控密钥
  const pq = generatePqKeypair();
  console.log(`[2/9] Generated FIPS 204 ML-DSA-65 keypair (pk=${pq.publicKey.length}B, fp=${pq.fingerprint})`);

  const perTxLimit = 50_000_000n; // 5 XLM
  const dailyLimit = 120_000_000n; // 12 XLM
  const txLog = [];

  // 3. 初始化金库合约
  console.log("[3/9] Initializing BellVault on Protocol 30 Testnet...");
  const initRes = await invokeTx(
    ownerSponsor,
    "init",
    nativeToScVal(Buffer.from(pq.publicKey), { type: "bytes" }),
    new Address(NATIVE_SAC_ID).toScVal(),
    new Address(agent.publicKey()).toScVal(),
    nativeToScVal(perTxLimit, { type: "i128" }),
    nativeToScVal(dailyLimit, { type: "i128" }),
  );
  txLog.push({
    step: "1. Initialize Vault (ML-DSA-65 Root + Guardrails)",
    method: "init",
    hash: initRes.hash,
    ledger: initRes.ledger,
    explorer: `${EXPLORER}/tx/${initRes.hash}`,
    detail: `Bound 1952B ML-DSA-65 root key, Native XLM SAC, per-tx cap ${formatXlm(perTxLimit)}, daily cap ${formatXlm(dailyLimit)}`,
  });

  const cfg0 = await simulateRead(ownerSponsor, "get_config");
  console.log(`    -> Confirmed on-chain protocol_version=${cfg0.init_protocol}, pq_nonce=${cfg0.pq_nonce}`);

  // 4. Protocol 30 原生 Muxed Contract Address 双子账户入金
  const mux101 = encodeMuxedContractAddress(CONTRACT_ID, 101n);
  const mux202 = encodeMuxedContractAddress(CONTRACT_ID, 202n);
  console.log(`[4/9] Depositing XLM via Protocol 30 Muxed Contract Addresses:`);
  console.log(`    -> Sub-account #101 (Research Agent): ${mux101}`);
  console.log(`    -> Sub-account #202 (Ops Settlement): ${mux202}`);

  const dep1 = await invokeTx(
    ownerSponsor,
    "deposit",
    new Address(ownerSponsor.publicKey()).toScVal(),
    buildMuxedContractScVal(CONTRACT_ID, 101n),
    nativeToScVal(250_000_000n, { type: "i128" }), // 25 XLM
  );
  txLog.push({
    step: "2. Protocol 30 Muxed Deposit -> Sub-account #101 (25 XLM)",
    method: "deposit",
    hash: dep1.hash,
    ledger: dep1.ledger,
    explorer: `${EXPLORER}/tx/${dep1.hash}`,
    detail: `Deposited 25 XLM to Muxed Contract Address ${mux101}`,
  });

  const dep2 = await invokeTx(
    ownerSponsor,
    "deposit",
    new Address(ownerSponsor.publicKey()).toScVal(),
    buildMuxedContractScVal(CONTRACT_ID, 202n),
    nativeToScVal(100_000_000n, { type: "i128" }), // 10 XLM
  );
  txLog.push({
    step: "3. Protocol 30 Muxed Deposit -> Sub-account #202 (10 XLM)",
    method: "deposit",
    hash: dep2.hash,
    ledger: dep2.ledger,
    explorer: `${EXPLORER}/tx/${dep2.hash}`,
    detail: `Deposited 10 XLM to Muxed Contract Address ${mux202}`,
  });

  // 5. 后量子 ML-DSA-65 签名将商户加入白名单（先校验本地信封与链上 preview 100% 字节一致）
  const latestLedger = await server.getLatestLedger();
  const deadline = BigInt(Math.floor(Date.now() / 1000) + 1800);
  const allowArgsHash = hashAllowlistArgs(merchant.publicKey(), true);
  const allowMsg = buildEnvelope({
    action: ACTION.SET_ALLOWLIST,
    networkPassphrase: Networks.TESTNET,
    contractId: CONTRACT_ID,
    nonce: 0n,
    deadline,
    argsHash: allowArgsHash,
  });
  const onChainPreview = await simulateRead(
    ownerSponsor,
    "preview_allowlist_msg",
    new Address(merchant.publicKey()).toScVal(),
    nativeToScVal(true, { type: "bool" }),
    nativeToScVal(0n, { type: "u64" }),
    nativeToScVal(deadline, { type: "u64" }),
  );
  if (Buffer.compare(Buffer.from(allowMsg), Buffer.from(onChainPreview)) !== 0) {
    throw new Error("Local PQ envelope bytes mismatch on-chain preview!");
  }
  const allowSig = signPqMessage(allowMsg, pq.secretKey);
  console.log(`[5/9] Authorizing merchant via on-chain Protocol 30 ML-DSA-65 verify (3309B sig)...`);
  const allowRes = await invokeTx(
    ownerSponsor,
    "pq_set_allowlist",
    new Address(merchant.publicKey()).toScVal(),
    nativeToScVal(true, { type: "bool" }),
    nativeToScVal(0n, { type: "u64" }),
    nativeToScVal(deadline, { type: "u64" }),
    nativeToScVal(Buffer.from(allowSig), { type: "bytes" }),
  );
  txLog.push({
    step: "4. ML-DSA-65 Post-Quantum Allowlist Approval (Native CAP-87)",
    method: "pq_set_allowlist",
    hash: allowRes.hash,
    ledger: allowRes.ledger,
    explorer: `${EXPLORER}/tx/${allowRes.hash}`,
    detail: `Verified 3309B FIPS 204 signature on-chain; approved merchant ${merchant.publicKey()}`,
  });

  // 6. Agent 合规付款 4 XLM
  const memoHash = crypto.createHash("sha256").update("invoice:api-compute-batch-001").digest();
  console.log("[6/9] Executing compliant AI Agent payment (4 XLM from sub-account #101)...");
  const payRes = await invokeTx(
    agent,
    "agent_pay",
    new Address(merchant.publicKey()).toScVal(),
    nativeToScVal(40_000_000n, { type: "i128" }),
    nativeToScVal(101n, { type: "u64" }),
    nativeToScVal(memoHash, { type: "bytes" }),
  );
  txLog.push({
    step: "5. Compliant AI Agent Spend (4 XLM from Sub #101)",
    method: "agent_pay",
    hash: payRes.hash,
    ledger: payRes.ledger,
    explorer: `${EXPLORER}/tx/${payRes.hash}`,
    detail: `Agent paid 4 XLM to allowlisted merchant; within 5 XLM per-tx & 12 XLM daily limits`,
  });

  // 7. 三大链上安全拦截实测
  console.log("[7/9] Proving 3 on-chain guardrail & post-quantum rejections...");
  const errOverTx = await expectSimulationReject(
    agent,
    "agent_pay",
    new Address(merchant.publicKey()).toScVal(),
    nativeToScVal(60_000_000n, { type: "i128" }),
    nativeToScVal(101n, { type: "u64" }),
    nativeToScVal(memoHash, { type: "bytes" }),
  );
  const errUnallowed = await expectSimulationReject(
    agent,
    "agent_pay",
    new Address(attacker.publicKey()).toScVal(),
    nativeToScVal(10_000_000n, { type: "i128" }),
    nativeToScVal(101n, { type: "u64" }),
    nativeToScVal(memoHash, { type: "bytes" }),
  );
  const freezeMsg = buildEnvelope({
    action: ACTION.SET_FROZEN,
    networkPassphrase: Networks.TESTNET,
    contractId: CONTRACT_ID,
    nonce: 1n,
    deadline,
    argsHash: hashFrozenArgs(true),
  });
  const validFreezeSig = signPqMessage(freezeMsg, pq.secretKey);
  const tamperedSig = new Uint8Array(validFreezeSig);
  tamperedSig[42] ^= 0x01;
  const errTamperedPq = await expectSimulationReject(
    ownerSponsor,
    "pq_set_frozen",
    nativeToScVal(true, { type: "bool" }),
    nativeToScVal(1n, { type: "u64" }),
    nativeToScVal(deadline, { type: "u64" }),
    nativeToScVal(Buffer.from(tamperedSig), { type: "bytes" }),
  );

  // 8. 真实 ML-DSA-65 一键熔断 + 熔断后拦截实测
  console.log("[8/9] Triggering ML-DSA-65 Emergency Kill-Switch on-chain...");
  const freezeRes = await invokeTx(
    ownerSponsor,
    "pq_set_frozen",
    nativeToScVal(true, { type: "bool" }),
    nativeToScVal(1n, { type: "u64" }),
    nativeToScVal(deadline, { type: "u64" }),
    nativeToScVal(Buffer.from(validFreezeSig), { type: "bytes" }),
  );
  txLog.push({
    step: "6. ML-DSA-65 Emergency Kill-Switch Freeze",
    method: "pq_set_frozen",
    hash: freezeRes.hash,
    ledger: freezeRes.ledger,
    explorer: `${EXPLORER}/tx/${freezeRes.hash}`,
    detail: `Owner froze vault via Protocol 30 ML-DSA-65 (nonce 1 -> 2)`,
  });

  const errFrozen = await expectSimulationReject(
    agent,
    "agent_pay",
    new Address(merchant.publicKey()).toScVal(),
    nativeToScVal(10_000_000n, { type: "i128" }),
    nativeToScVal(101n, { type: "u64" }),
    nativeToScVal(memoHash, { type: "bytes" }),
  );

  // 9. 熔断状态下后量子安全撤回 5 XLM（从 #101 撤回给 ownerSponsor）
  console.log("[9/9] Executing ML-DSA-65 Owner Recovery Withdrawal while frozen (5 XLM)...");
  const withdrawMsg = buildEnvelope({
    action: ACTION.WITHDRAW,
    networkPassphrase: Networks.TESTNET,
    contractId: CONTRACT_ID,
    nonce: 2n,
    deadline,
    argsHash: hashWithdrawArgs(ownerSponsor.publicKey(), 50_000_000n, 101n),
  });
  const withdrawSig = signPqMessage(withdrawMsg, pq.secretKey);
  const withdrawRes = await invokeTx(
    ownerSponsor,
    "pq_withdraw",
    new Address(ownerSponsor.publicKey()).toScVal(),
    nativeToScVal(50_000_000n, { type: "i128" }),
    nativeToScVal(101n, { type: "u64" }),
    nativeToScVal(2n, { type: "u64" }),
    nativeToScVal(deadline, { type: "u64" }),
    nativeToScVal(Buffer.from(withdrawSig), { type: "bytes" }),
  );
  txLog.push({
    step: "7. ML-DSA-65 Owner Recovery Withdrawal While Frozen (5 XLM)",
    method: "pq_withdraw",
    hash: withdrawRes.hash,
    ledger: withdrawRes.ledger,
    explorer: `${EXPLORER}/tx/${withdrawRes.hash}`,
    detail: `Recovered 5 XLM from sub-account #101 even while agent rail is frozen`,
  });

  // 回读最终链上状态
  const finalCfg = await simulateRead(ownerSponsor, "get_config");
  const sub101 = await simulateRead(ownerSponsor, "get_subaccount", nativeToScVal(101n, { type: "u64" }));
  const sub202 = await simulateRead(ownerSponsor, "get_subaccount", nativeToScVal(202n, { type: "u64" }));

  const deploymentSummary = {
    network: "Stellar Testnet",
    rpcUrl: RPC_URL,
    protocolVersion: Number(finalCfg.init_protocol),
    deployedAt: new Date().toISOString(),
    contractId: CONTRACT_ID,
    contractExplorer: `${EXPLORER}/contract/${CONTRACT_ID}`,
    tokenSacId: NATIVE_SAC_ID,
    pqScheme: "NIST FIPS 204 ML-DSA-65 (CAP-87)",
    pqContext: "BELLVAULT-P30-V1",
    pqPublicKeyBytes: pq.publicKey.length,
    pqSignatureBytes: 3309,
    pqPublicKeyFingerprint: pq.fingerprint,
    accounts: {
      ownerSponsor: ownerSponsor.publicKey(),
      agent: agent.publicKey(),
      allowlistedMerchant: merchant.publicKey(),
      unapprovedAddress: attacker.publicKey(),
    },
    muxedSubaccounts: [
      {
        subId: 101,
        label: "Research Agent Pool",
        muxedAddress: mux101,
        balanceStroops: sub101.balance.toString(),
        depositedStroops: sub101.total_deposited.toString(),
        spentStroops: sub101.total_spent.toString(),
      },
      {
        subId: 202,
        label: "Ops Settlement Pool",
        muxedAddress: mux202,
        balanceStroops: sub202.balance.toString(),
        depositedStroops: sub202.total_deposited.toString(),
        spentStroops: sub202.total_spent.toString(),
      },
    ],
    finalState: {
      perTxLimitStroops: finalCfg.per_tx_limit.toString(),
      dailyLimitStroops: finalCfg.daily_limit.toString(),
      windowSpentStroops: finalCfg.window_spent.toString(),
      pqNonce: Number(finalCfg.pq_nonce),
      frozen: Boolean(finalCfg.frozen),
      auditCount: Number(finalCfg.audit_count),
      latestLedger: latestLedger.sequence,
    },
    transactions: txLog,
    guardrailRejections: [
      { case: "Exceeds per-tx limit (6 XLM > 5 XLM cap)", result: "REJECTED", rawError: String(errOverTx).slice(0, 180) },
      { case: "Unapproved merchant transfer", result: "REJECTED", rawError: String(errUnallowed).slice(0, 180) },
      { case: "1-bit tampered ML-DSA-65 signature (CAP-87)", result: "REJECTED", rawError: String(errTamperedPq).slice(0, 180) },
      { case: "Agent spend after ML-DSA-65 freeze", result: "REJECTED", rawError: String(errFrozen).slice(0, 180) },
    ],
  };

  fs.mkdirSync(path.join(ROOT, "web"), { recursive: true });
  fs.writeFileSync(
    path.join(ROOT, "web", "live-deployment.json"),
    JSON.stringify(deploymentSummary, null, 2) + "\n",
  );
  console.log("\n=== SUCCESS: ALL 7 ON-CHAIN TXS & 4 GUARDRAIL REJECTIONS VERIFIED ===");
  console.log("Saved evidence to web/live-deployment.json");
  for (const t of txLog) {
    console.log(`  - ${t.step}: ${t.hash}`);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
