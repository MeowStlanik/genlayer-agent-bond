# Security

- **Prompt injection:** challenge and response are explicitly delimited as untrusted evidence. A violation needs a deterministic anchor.
- **Replay:** both the exact transcript key and the per-agent nonce are one-use.
- **Withdrawal race:** reports remain allowed while an agent is withdrawing; pending reports block withdrawal.
- **Griefing:** reporter bonds deter spam, pending reports are capped, adjudication is permissionless, and stale reports expire after 30 days.
- **SSRF metadata:** registered endpoints must use a public HTTPS hostname; localhost, userinfo and numeric IP literals are rejected. The contract does not fetch the endpoint in v1.
- **Canonicalization:** signed material is NFC-normalized and whitespace-collapsed. It is rejected if too long; it is never silently truncated.
- **Transfers:** EOA transfers use the documented GenLayer external-message pattern and execute on finalization.
- **Scope:** AgentBond adjudicates a fixed signed response, not hidden tool actions, omitted context, identity, availability, or all behavior of the agent.
