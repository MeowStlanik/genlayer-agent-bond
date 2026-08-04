# Integration testing

The default suite is dependency-free and checks canonicalization, signatures, anchor coverage, exact verdict binding, economic conservation, two-phase architecture, view schemas, and withdrawal safety.

The official GenLayer progression should be run before describing AgentBond as production-ready:

1. Install Python 3.12+, `genlayer-test`, and `genvm-linter`.
2. Run Direct Mode with `direct_vm.check_pickling = True`.
3. Mock leader and validator LLM outputs and verify `direct_vm.run_validator()` rejects a different outcome or anchor.
4. Run Studio/localnet with five validators.
5. Exercise the full payable flow with two accounts: registration, signed report filing, adjudication, triggered transfer messages, and balance checks.
6. Verify conservation: `bond_before == bond_after + slash`, and `slash == reporter_reward + burn`.
7. Start withdrawal, file a report afterward, warp past seven days, and verify withdrawal remains blocked until the report closes.
8. Test duplicate nonce/transcript, malformed rule output, Unicode canonicalization, tail anchors, retries, and report expiry.

The release script runs only checks available locally. It never claims Studio or transfer integration tests passed unless the user runs and records them separately.
