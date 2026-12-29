# Testing and fuzzing

Use this reference to find untested risk, design regression tests, or introduce property and fuzz testing. Match the technique to the failure mode and runtime.

## Technique selection

| Risk or artifact | Prefer | Avoid or limit |
|---|---|---|
| Deterministic business behavior | Example-based unit and integration tests | Fuzzing without a stable oracle |
| Input invariants, parsers, serializers, state machines | Property-based tests such as [Hypothesis](https://github.com/HypothesisWorks/hypothesis) for Python | Copying implementation details into assertions |
| Native parsers/protocols with coverage instrumentation | [AFL++](https://github.com/AFLplusplus/AFLplusplus) or compiler-native libFuzzer | Starting with unrestricted system/network fuzzing |
| Long-running open-source fuzz programs | [OSS-Fuzz](https://github.com/google/oss-fuzz) patterns or integration | Assuming project enrollment guarantees coverage |
| OpenAPI/GraphQL contracts | [Schemathesis](https://github.com/schemathesis/schemathesis) | State-changing methods without a disposable target |
| Stateful REST workflows | [RESTler](https://github.com/microsoft/restler-fuzzer) | Shared or production data |

Use sanitizers such as AddressSanitizer/MemorySanitizer/UBSan when the language/toolchain supports them and the build permits it. Sanitizer reports still require reproduction and triage.

## Process

1. Map entry points and trust boundaries. Prioritize code that parses untrusted data, handles protocols/files/archives, authenticates, authorizes, mutates state, or executes actions.
2. Inspect existing tests for assertions, isolation, flakiness, missing error paths, and whether they exercise production defaults. Coverage is a locator, not the objective.
3. Add deterministic tests for confirmed invariants and regression cases. When using generated tests, independently verify the oracle; do not encode current buggy behavior as expected output.
4. Use property-based tests for invariants that should hold across many values: parse/serialize, normalization, idempotency, validation consistency, authorization separation, and state transitions.
5. Introduce a fuzz target only with a stable entry function, isolated test harness, deterministic resource limits, crash reproduction, and a reachable failure signal. Seed from valid minimal inputs and the smallest useful corpus.
6. Run with bounded time, memory, and concurrency in an environment without credentials or access to unrelated systems. Instrument coverage when available.
7. Minimize, deduplicate, and reproduce crashes. Classify assertion failures, resource exhaustion, timeouts, sanitizer errors, and nondeterministic failures separately.
8. Report target and harness, build/instrumentation, seed corpus, limits, coverage if available, unique findings, and exact reproduction commands. Time alone is not assurance.

For APIs, clearly separate read-only smoke checks from generated mutation tests. Cleanup must tolerate partial failure because an aborted sequence may leave inconsistent state.

Test only what the user asked to change or assess. Broadly generating tests for an unreviewed codebase can lock in bugs or expose credentials in fixtures.
