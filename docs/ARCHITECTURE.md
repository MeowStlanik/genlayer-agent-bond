# Architecture

AgentBond separates three trust domains:

1. **Cryptographic layer:** secp256k1 signature, canonical text hashes, nonce and transcript replay protection.
2. **Consensus layer:** one-rule semantic adjudication over fixed transaction evidence and deterministic anchors.
3. **Economic layer:** deterministic severity table, slash percentage, reporter reward, burn, false-report penalty and delayed withdrawal.

No nondeterministic operation occurs in `file_report`; no storage object is captured inside the nondeterministic closure.
