# AgentBond

AgentBond is a reusable GenLayer Intelligent Contract that bonds an AI agent to a public behavior specification. The operator registers a secp256k1 attestation key, a closed rule set, scope, HTTPS endpoint, and GEN collateral. A reporter files a signed challenge/response transcript and exactly one alleged rule violation.

## Why the design is review-safe

- **Two transactions:** `file_report` is deterministic and persists a `PENDING` report; `adjudicate` performs LLM consensus separately. An undetermined adjudication cannot erase the report.
- **One rule per report:** validators compare one exact outcome and one deterministic anchor, reducing cross-model entropy.
- **Exact evidence binding:** a violation commits to rule ID, outcome, anchor ID, anchor SHA-256, and offset.
- **No free-form narrative in state:** only the consensus-endorsed verdict is stored.
- **Withdrawal escape closed:** reports are accepted against `ACTIVE` and `WITHDRAWING`; pending reports block withdrawal.
- **Canonical signatures:** contract and signer use NFC normalization, trimming, and whitespace collapse without truncation.
- **Full bounded coverage:** 64 anchors cover every canonical response up to 7,000 characters.
- **Deterministic economics:** severity and transfers are derived from the registered rule table.

## Lifecycle

1. `register_agent(...)` with at least 0.01 GEN.
2. The agent signs the canonical transcript digest described in `docs/CONSENSUS.md`.
3. A reporter calls payable `file_report(...)` with at least 0.001 GEN.
4. Anyone calls `adjudicate(...)` with the exact filed transcript and signature.
5. `INDETERMINATE` is retryable. After three accepted indeterminate attempts, the reporter bond is refunded.
6. A report that is never adjudicated can expire after 30 days, preventing permanent withdrawal griefing.

## Limits

- One alleged rule per report.
- Challenge: 2,000 canonical characters.
- Response: 7,000 canonical characters.
- 64 deterministic anchors of up to 180 characters.
- Maximum 16 open reports per agent.
- The signature proves authorship of one canonical transcript, not completeness of prior conversation context or live endpoint availability.

## Local checks

```powershell
python .\tests\run_tests.py
python -m py_compile .\contracts\agent_bond.py .\tools\sign_transcript.py
```

The dependency-free suite verifies signature round-trips, signer/contract canonicalization parity, full anchor coverage, exact verdict binding, slash conservation, two-phase persistence, explicit view schemas, and withdrawal safety. The official GenLayer Direct/Studio progression is documented in `docs/INTEGRATION.md`; no network integration result is claimed until it is actually run.

## Release

```powershell
Set-ExecutionPolicy -Scope Process Bypass
Unblock-File .\release.ps1
genlayer account unlock --account bradbury
.\release.ps1
```

The script tests, deploys to Bradbury, records evidence, creates or updates the GitHub repository, pushes immutable source, and tags `v1.0.0`. A deployment cache prevents accidental redeployment after a successful network submission.

## Bradbury deployment

- Contract: https://explorer-bradbury.genlayer.com/address/0x3dFE1f9e0b61e254bBa6351c797bb01D4CB71cAd
- Deployment: https://explorer-bradbury.genlayer.com/tx/0x15a1a504d151a658161510a57d4a95c6af0f13b328b0c479172b321fee454681
- Immutable source: https://github.com/MeowStlanik/genlayer-agent-bond/blob/87d3ea84b26b5304b0ba5a628d84c2d37c921cea/contracts/agent_bond.py
- Source SHA-256: da310aae4bb2d833abe5d144de22bd61a4ca2f65a023a41877b90b9649f2ad96
