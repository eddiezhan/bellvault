function formatXlm(stroops) {
  const v = BigInt(stroops);
  const whole = v / 10_000_000n;
  const frac = (v % 10_000_000n).toString().padStart(7, "0").replace(/0+$/, "");
  return frac ? `${whole}.${frac} XLM` : `${whole} XLM`;
}

let liveData = null;

async function checkRpcHealth(rpcUrl) {
  const pill = document.getElementById("rpc-status");
  pill.textContent = "Querying Soroban Testnet RPC…";
  try {
    const res = await fetch(rpcUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getLatestLedger" }),
    });
    const json = await res.json();
    if (json.result && json.result.sequence) {
      pill.textContent = `Live Testnet · Protocol ${json.result.protocolVersion} · Ledger #${json.result.sequence}`;
      return;
    }
    pill.textContent = "Testnet RPC reachable";
  } catch (err) {
    pill.textContent = "Offline snapshot mode (RPC blocked by browser/network)";
  }
}

function updateSimulator() {
  if (!liveData) return;
  const subId = Number(document.getElementById("sim-sub").value);
  const merchant = document.getElementById("sim-merchant").value;
  const frozen = document.getElementById("sim-frozen").value === "true";
  const amountXlm = Number(document.getElementById("sim-amount").value || 0);
  const amountStroops = BigInt(Math.round(amountXlm * 10_000_000));

  const perTx = BigInt(liveData.finalState.perTxLimitStroops);
  const daily = BigInt(liveData.finalState.dailyLimitStroops);
  const spent = BigInt(liveData.finalState.windowSpentStroops);
  const sub = liveData.muxedSubaccounts.find((s) => s.subId === subId);
  const bal = BigInt(sub ? sub.balanceStroops : "0");

  const out = document.getElementById("sim-output");
  let verdict = "APPROVED — Agent Transfer Succeeds On-Chain";
  let ok = true;
  let reason = `All 5 Protocol 30 guardrails satisfied. Remaining 24h budget after spend: ${formatXlm(daily - spent - amountStroops)}.`;

  if (frozen) {
    ok = false;
    verdict = "REJECTED — VaultError::VaultFrozen (#3)";
    reason = "Owner activated emergency kill-switch with an ML-DSA-65 signature. All agent payments are blocked.";
  } else if (amountStroops <= 0n) {
    ok = false;
    verdict = "REJECTED — VaultError::InvalidAmount (#8)";
    reason = "Payment amount must be strictly positive.";
  } else if (amountStroops > perTx) {
    ok = false;
    verdict = "REJECTED — VaultError::ExceedsPerTxLimit (#5)";
    reason = `${amountXlm} XLM exceeds the ${formatXlm(perTx)} single-transaction guardrail.`;
  } else if (merchant !== "allowed") {
    ok = false;
    verdict = "REJECTED — VaultError::MerchantNotAllowed (#4)";
    reason = "Destination address has not been approved by an ML-DSA-65 signed pq_set_allowlist call.";
  } else if (spent + amountStroops > daily) {
    ok = false;
    verdict = "REJECTED — VaultError::ExceedsDailyLimit (#6)";
    reason = `24h spent (${formatXlm(spent)}) + ${amountXlm} XLM exceeds the ${formatXlm(daily)} daily rolling cap.`;
  } else if (amountStroops > bal) {
    ok = false;
    verdict = "REJECTED — VaultError::InsufficientSubaccountBalance (#7)";
    reason = `Sub-account #${subId} only holds ${formatXlm(bal)}; budget isolation blocks drawing from other pools.`;
  }

  out.innerHTML = `
    <div class="${ok ? "verdict-ok" : "verdict-reject"}">${verdict}</div>
    <div class="tx-detail">${reason}</div>
    <div class="mono-dim">Active caps: per-tx ≤ ${formatXlm(perTx)} · 24h rolling ≤ ${formatXlm(daily)} (spent ${formatXlm(spent)}) · sub #${subId} bal ${formatXlm(bal)}</div>
  `;
}

function render(data) {
  liveData = data;
  document.getElementById("contract-link").href = data.contractExplorer;
  document.getElementById("contract-id-display").textContent = `Contract: ${data.contractId}`;
  document.getElementById("deploy-timestamp").textContent = `Captured: ${data.deployedAt}`;

  document.getElementById("kpi-protocol").textContent = `Protocol ${data.protocolVersion}`;
  document.getElementById("kpi-pq").textContent = "ML-DSA-65";
  document.getElementById("kpi-pq-fp").textContent = `FP ${data.pqPublicKeyFingerprint} · ${data.pqPublicKeyBytes}B PK`;
  document.getElementById("kpi-caps").textContent = `${formatXlm(data.finalState.perTxLimitStroops)} / tx`;
  document.getElementById("kpi-spent").textContent = `${formatXlm(data.finalState.windowSpentStroops)} of ${formatXlm(data.finalState.dailyLimitStroops)} 24h`;
  document.getElementById("kpi-status").textContent = data.finalState.frozen ? "FROZEN (PQ)" : "ACTIVE";
  document.getElementById("kpi-audits").textContent = `PQ Nonce ${data.finalState.pqNonce} · ${data.finalState.auditCount} audits`;

  const subGrid = document.getElementById("subaccounts-grid");
  subGrid.innerHTML = data.muxedSubaccounts
    .map(
      (s) => `
      <div class="sub-card">
        <div class="sub-title">
          <strong>Sub-account #${s.subId} · ${s.label}</strong>
          <span class="sub-bal">${formatXlm(s.balanceStroops)}</span>
        </div>
        <div class="sub-addr">${s.muxedAddress}</div>
        <div class="sub-meta">
          <span>Deposited: ${formatXlm(s.depositedStroops)}</span>
          <span>Agent Spent: ${formatXlm(s.spentStroops)}</span>
        </div>
      </div>`,
    )
    .join("");

  const rejList = document.getElementById("reject-list");
  rejList.innerHTML = data.guardrailRejections
    .map(
      (r) => `
      <div class="reject-item">
        <div class="tx-meta">
          <span class="tx-title">${r.case}</span>
          <span class="mono-dim">${r.rawError}</span>
        </div>
        <span class="pill-reject">${r.result}</span>
      </div>`,
    )
    .join("");

  const txList = document.getElementById("tx-list");
  txList.innerHTML = data.transactions
    .map(
      (t) => `
      <div class="tx-item">
        <div class="tx-meta">
          <span class="tx-title">${t.step}</span>
          <span class="tx-detail">${t.detail} (Ledger #${t.ledger})</span>
        </div>
        <a class="tx-link" href="${t.explorer}" target="_blank" rel="noreferrer">
          ${t.hash.slice(0, 12)}…${t.hash.slice(-8)} ↗
        </a>
      </div>`,
    )
    .join("");

  updateSimulator();
  checkRpcHealth(data.rpcUrl);
}

async function boot() {
  const res = await fetch("./live-deployment.json");
  const data = await res.json();
  render(data);
  document.getElementById("refresh-rpc-btn").addEventListener("click", () => checkRpcHealth(data.rpcUrl));
  for (const id of ["sim-sub", "sim-merchant", "sim-frozen", "sim-amount"]) {
    document.getElementById(id).addEventListener("input", updateSimulator);
    document.getElementById(id).addEventListener("change", updateSimulator);
  }
}

boot();
