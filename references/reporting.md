# Audit reporting

Make the report decision-ready. Use the user's requested language and format. If none is specified, use the user's language and keep technical identifiers unchanged.

## Report structure

1. **Outcome and scope.** State the reviewed artifacts, revision/digests, environment assumptions, whether changes were made, and the most important decision.
2. **Priority findings.** Put confirmed externally reachable or high-impact enabled issues first.
3. **Additional observations.** Include defense gaps, maintainability risks, candidate false positives, and policy concerns without inflating them into vulnerabilities.
4. **Completed checks.** List tools/rules/tests and target scope. Do not imply a tool ran successfully if it was unavailable.
5. **Limitations.** State what was not tested, unavailable services, dynamic tests not run, excluded paths, and untested deployment assumptions.
6. **Next actions.** Give the smallest ordered actions that reduce the largest residual risk.

For a brief review, a short narrative is enough. Use the finding format below when there are multiple material findings.

## Finding format

For each material finding include:

- **ID and title**
- **Class:** vulnerability, configuration weakness, secret exposure, maintainability, test gap, or supply-chain risk
- **Severity:** Critical, High, Medium, Low, or Informational, with the basis and assumptions
- **Confidence:** High, Medium, or Low, with why
- **Affected evidence:** file and line, dependency/artifact identity, normalized request, or test output
- **Preconditions and reachability:** required role, configuration, network position, data, and whether a compensating control exists
- **Impact:** what the attacker/maintainer can cause and who is affected
- **Verification:** what was observed or reproduced; distinguish inferred from confirmed
- **Recommendation:** the invariant to restore and the narrowest effective fix
- **Verification after fix:** exact test/check expected to pass

Never put raw credentials in evidence. Use a short non-secret fingerprint and location. Redact personal and production data.

## Severity discipline

Do not copy vendor severity blindly. Consider exploitability, privileges, exposure, affected data/actions, scope, and deployment. An unreachable dependency match usually should not outrank a reachable authentication bypass. State when severity depends on an assumption.

Avoid percentage scores unless the user provides a defined rubric. Prefer concrete decision categories and explain uncertainty. "No findings under the tested scope" is acceptable; "the application is safe" is not.

For a read-only audit, do not imply remediation was implemented. For an implementation task, report changed files, tests run, observed behavior, residual risk, and anything intentionally left unchanged.
