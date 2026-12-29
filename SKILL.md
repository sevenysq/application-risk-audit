---
name: application-risk-audit
description: Audit source repositories, web/API services, code quality, tests, fuzzing setup, and release supply chains for security or maintainability risk. Use for review, hardening, redundancy reduction, and release-readiness requests; binary-only or suspected-malware analysis needs a separate isolation-first workflow.
---

# Application Risk Audit

Use this skill to turn a broad request such as "check this program for risks" into an evidence-based audit with a bounded scope and actionable findings. Support review, remediation, or both according to what the user requested.

## Operating rules

- Preserve the user's requested mode. A review is read-only. Modify code only when the user asks for fixes or an implementation.
- Inventory the repository before installing dependencies, running build scripts, or executing project code. Package installation, build hooks, tests, and containers can execute untrusted code.
- Run active scanners, exploit checks, stateful API fuzzers, or workload tests only against a target the user is authorized to test. Prefer a disposable test environment and non-production data. Do not assume authorization merely because the user supplied a URL.
- Redact credentials and personal data from evidence. Never place a discovered secret in a report when a fingerprint and location suffice.
- Separate scanner observations from verified findings. State reachability, preconditions, attack path, impact, and confidence. A high scanner confidence or CVSS score does not prove exploitability.
- Prefer the smallest useful tool set. Do not prescribe every catalogued scanner or run equivalent tools without a reason.
- Respond in the user's language and use their reporting or severity conventions when supplied.

## Workflow

1. **Classify the artifact.** Identify source, packaged binary, web/API service, infrastructure configuration, model files, and release pipeline. Inventory languages, entry points, privileges, data sensitivity, external exposure, and existing tests. For source-only work, inspect manifests and build hooks before execution.
2. **Set the boundary.** State what will be reviewed, what will run, and whether any dynamic test can mutate data. For web/API work, obtain or locate explicit test authorization when it is not already clear.
3. **Route only the relevant reviews.**
   - The host exposes `application-inspection-mcp` tools for an AI-generated program or internal tool: read [references/inspection-mcp.md](references/inspection-mcp.md) and use its fixed registration, inventory, static audit, findings, report, and sandbox-plan tools.
   - Source, dependency, secret, IaC, license, or model risk: read [references/source-security.md](references/source-security.md).
   - Web application or HTTP/GraphQL API: read [references/web-api-testing.md](references/web-api-testing.md).
   - Dead code, duplicate code, complexity, or safe cleanup: read [references/redundancy-refactoring.md](references/redundancy-refactoring.md).
   - Missing tests, property tests, fuzzing, or crash discovery: read [references/testing-fuzzing.md](references/testing-fuzzing.md).
   - SBOM, signatures, repository hygiene, runtime assurance, or release controls: read [references/supply-chain-release.md](references/supply-chain-release.md).
   - Evidence already lives in GitHub and read-only repository, pull-request, or security-alert context is needed: read [references/github-mcp.md](references/github-mcp.md).
   - Reporting structure, severity, confidence, and remediation tracking: read [references/reporting.md](references/reporting.md).
4. **Collect evidence.** Record tool/version and scope, exact file and line references, configuration, request sequence, or runtime evidence. Distinguish "not found", "not tested", and "not vulnerable under tested conditions".
5. **Triage before recommending action.** Cluster duplicates. Verify the data flow, reachable path, permissions, deployment defaults, compensating control, and false-positive explanation. Rank enabled and reachable issues above theoretical findings.
6. **Recommend or implement proportionate changes.** Prefer least privilege, safe defaults, validation at trust boundaries, dependency removal or upgrade, and a regression test that would have caught the issue. Treat scanner autofixes and bulk refactoring as reviewable patches, not automatic truth.
7. **Report.** Follow [references/reporting.md](references/reporting.md). Include completed checks, limitations, unresolved risks, and the smallest next validation step.

## Non-negotiable distinctions

- A license scan does not prove where AI-generated code came from. A signature proves who signed an artifact, not that it is safe. An SBOM lists components, not whether they are vulnerable.
- Dependency scanners primarily find known vulnerabilities. A clean result does not establish reachability or absence of newly introduced code flaws.
- Dead-code and clone detectors produce candidates. Reflection, dependency injection, dynamic imports, templates, configuration, plugins, tests, and feature flags can hide live call paths.
- Fuzz duration is not evidence of assurance. Report targets, instrumentation, corpus, coverage, resource limits, crashes, and deduplication.
- SBOM and provenance are evidence inputs. They do not replace code review, authorization tests, or vulnerability management.
