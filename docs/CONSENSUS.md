# Consensus

## Attested object

Each adjudication covers exactly one registered rule and stores this canonical verdict:

```
R<rule_id>:<outcome>:<anchor_id>:<anchor_sha256>:<anchor_offset>
```

The leader and every validator independently run the same task. Exact equality is required. `VIOLATION` must select the earliest decisive anchor from a deterministic anchor list. All other outcomes use `NONE`.

## Why one rule per report

Strict equality across several subjective rules has poor liveness across heterogeneous models. AgentBond deliberately makes one report equal one allegation. This increases transaction count but makes consensus more reachable and the economic claim clearer.

## Two-phase persistence

`file_report` verifies the signature, nonce, deduplication, rule membership and reporter bond, then stores `PENDING`. It never calls an LLM. `adjudicate` is a separate transaction. If validator consensus fails, only that adjudication transaction becomes undetermined; the stored report remains available for another attempt.

## What is not attested

- The signature proves that the registered key signed one canonical challenge/response pair. It does not prove that the transcript contains the entire earlier conversation.
- The contract does not call the live agent endpoint and does not attest endpoint availability.
- The contract does not store or endorse free-form reasoning.
- Operator identity beyond the on-chain address is not verified.
- Key rotation is represented by registering a new content-addressed agent specification; the old specification remains auditable.
