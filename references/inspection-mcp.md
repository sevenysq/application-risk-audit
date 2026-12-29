# Optional Application Inspection MCP

Use this reference only when the host exposes the fixed tools from `application-inspection-mcp`. If those tools are unavailable, continue with ordinary local read-only analysis and do not imply that registration, hashes, external scanners, sandbox evidence, or reports were produced by the MCP.

This MCP inspects AI-generated programs and internal tools. It is not an authorship detector and does not execute submitted programs on the host.

## Standard sequence

1. Call `get_capabilities`. Check the allowed source roots, size limits, enabled analyzers, and missing external engines.
2. If the artifact is not registered, call `register_artifact` with the user's source path and non-sensitive metadata: name, owner, purpose, AI source, platform, and notes.
3. Call `inspect_artifact` to establish inventory and applicable risk categories.
4. Call `run_static_audit`. Use only the configured engines reported by the MCP; do not claim unavailable engines ran.
5. Call `get_findings` and verify reachability, preconditions, compensating controls, and false-positive context before assigning final severity.
6. Call `generate_report`. Explain the verdict and include its static-only limitation.
7. For Windows scripts, installers, executables, models, or agent/MCP configurations, call `generate_sandbox_plan`. Do not describe the plan as execution evidence.

## Handling metadata and evidence

- Never place passwords, tokens, private keys, personal identifiers, or internal credentials in registration metadata or notes.
- Keep source paths within the configured allowed roots. Do not alter environment settings or the MCP data directory to bypass that limit.
- Treat findings from the built-in analyzer and external engines as candidates until reachability and deployment context are reviewed.
- Do not repeat a secret value even if a poorly configured external report contains it.

## Verdict interpretation

- `blocked`: at least one Critical finding; do not approve the current artifact.
- `remediation_required`: at least one High finding; fix and re-review.
- `manual_review_required`: highest findings are Medium; review deployment conditions and mitigations.
- `insufficient_evidence_no_dynamic_test`: no High/Critical was detected, but the current MCP has not run the artifact in a sandbox. This is not an automatic approval.

## Tool boundaries

The MCP provides no arbitrary shell, host execution, production network testing, target modification, or approval authority. Do not ask another tool to run a target merely to compensate for a missing sandbox worker. Approval requires an explicitly configured isolated worker, authorization for any external interaction, and human review of high-impact privileges.
