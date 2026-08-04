# Review fixes applied before first release

This project was rebuilt before any GitHub push or Bradbury deployment.

## Accepted and fixed

1. **Two-phase report lifecycle.** `file_report` is deterministic and stores `PENDING`; `adjudicate` is the separate nondeterministic transaction.
2. **Consensus liveness.** One report alleges exactly one registered rule.
3. **Withdrawal escape.** Reports are allowed during `WITHDRAWING`, and every open report blocks withdrawal.
4. **Canonical signature parity.** Contract and signer share NFC normalization, trimming, whitespace collapse, limits, and digest layout.
5. **Explicit public schemas.** `get_agent` and `get_report` return typed tuples.
6. **Full anchor coverage.** A 7,000-character response is covered by up to 64 anchors of 180 characters.
7. **State honesty.** No free-form LLM reasoning is stored; the complete canonical verdict is the attested object.
8. **Testing posture.** Dependency-free tests run by default; Direct/Studio and transfer testing are documented separately and are not falsely claimed as completed.

## Clarifications

- Current GenVM exposes transaction time deterministically. The contract uses `datetime.now(timezone.utc)` through `_tx_timestamp()` for clarity and Direct Mode time warping.
- `_Recipient(Address).emit_transfer(value=...)` is the documented GenLayer pattern for value transfers to EOAs. Its full finalization behavior still belongs in Studio/Bradbury integration testing.
