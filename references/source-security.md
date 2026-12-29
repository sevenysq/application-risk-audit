# Source and configuration security

Use this reference for repositories or source bundles whose code is available. Inspect without executing first, then choose tools based on language and artifact type.

## Tool routing

| Need | Primary options | Use when | Important limit |
|---|---|---|---|
| Cross-language SAST and custom rules | [Semgrep OSS](https://github.com/semgrep/semgrep) | Multi-language review, trust-boundary rules, fast CI checks | Community rules and taint support vary by language; validate data flow |
| Deep semantic/data-flow analysis | [CodeQL](https://github.com/github/codeql) | Supported compiled/interpreted languages need interprocedural analysis | Query and CLI commercial-use terms must be checked; not every language has equal support |
| Dependency, image, secret, and configuration scan | [Trivy](https://github.com/aquasecurity/trivy) | One broad initial inventory | Broad coverage does not prove exploitability |
| Lockfile vulnerability scan | [OSV-Scanner](https://github.com/google/osv-scanner) | Cross-ecosystem dependency vulnerabilities from OSV data | Mainly known vulnerabilities and ecosystem coverage |
| Installed-image/package vulnerability scan | [Grype](https://github.com/anchore/grype) | Container or filesystem package matches | Match accuracy depends on metadata and distro data |
| Current-tree or history secret scan | [Gitleaks](https://github.com/gitleaks/gitleaks) | Fast local and CI detection | Regex/entropy matches need validation; removing HEAD does not clean history |
| Broader verified-secret scan | [TruffleHog](https://github.com/trufflesecurity/trufflehog) | Need verification and several data sources | AGPL obligations apply; avoid sending sensitive targets to external verifiers outside the authorized scope |
| IaC and CI configuration review | [Checkov](https://github.com/bridgecrewio/checkov) and [KICS](https://github.com/Checkmarx/kics) | Terraform, Kubernetes, containers, pipelines | Policy findings require deployment-context triage |
| Dockerfile review | [Hadolint](https://github.com/hadolint/hadolint) | Container build files | Linting does not replace image/runtime scanning |
| Custom policy gates | [Conftest](https://github.com/open-policy-agent/conftest) | Encode organization-specific deny rules | Policy correctness is the user's responsibility |
| License and origin inventory | [ScanCode Toolkit](https://github.com/aboutcode-org/scancode-toolkit) | Detect dependencies, licenses, copyright, and copied files | Cannot determine AI intent or prove authoring provenance |
| Model-file inspection | [ModelScan](https://github.com/protectai/modelscan) | The application loads supported model artifacts | Not a general application scanner and supports limited formats |

Use Semgrep or CodeQL as the initial SAST choice, not both by default. Add the other when it supplies a language feature or rule the first lacks. Use Trivy for a broad baseline, then OSV-Scanner or Grype when lockfile or image-specific precision matters.

## Review sequence

1. Inspect repository structure, package manifests, lockfiles, scripts, CI workflows, container definitions, binary assets, generated/vendor trees, and local model files.
2. Before installing or building, inspect lifecycle hooks, custom package indexes, downloaded toolchains, container build steps, and scripts invoked by CI. Treat unknown repositories as untrusted input.
3. Scan current files and Git history for secrets. Validate only through metadata or the issuing service's authorized revocation flow; do not print the value.
4. Run source analysis with rules scoped to the detected languages. Add taint/data-flow checks for request parameters, deserialization, templates, shell/process invocation, file paths, SQL, redirects, URLs, and authentication decisions.
5. Scan dependency manifests and lockfiles. For each material match, determine direct versus transitive dependency, reachable application path, fixed version, and available mitigation before assigning urgency.
6. Review infrastructure and delivery configuration for public exposure, broad IAM roles, open storage, privileged containers, unsafe defaults, unpinned actions/images, and secret handling.
7. Review license obligations when distributing the application or when copied/generated code provenance is uncertain.
8. Inspect model archives separately when the application loads them as data. Do not deserialize untrusted models merely to inspect them.

## High-value manual review paths

Prioritize code that crosses a trust boundary or performs a sensitive action:

- authentication, session, token, and authorization decisions, including object ownership;
- subprocess/shell execution and command argument construction;
- recursive file operations, archive extraction, arbitrary path reads/writes, and symlink handling;
- SQL/query construction, template evaluation, dynamic code loading, and unsafe deserialization;
- server-side URL fetching, callbacks, redirects, webhooks, and SSRF defenses;
- upload handling, parsers, image/video/document processing, and network protocols;
- cryptography, random generation, signature verification, secret storage, and certificate validation;
- auto-update, plugin loading, install hooks, telemetry, and telemetry credentials;
- business workflows performing money, permission, deletion, publication, or bulk-data actions.

AI-generated code often looks locally correct while omitting system invariants. Check component boundaries, error paths, production defaults, retries, concurrency, idempotency, tenant isolation, and assumptions copied from examples.

## Triage and remediation

For every candidate, record whether attacker input reaches the sink, what privilege is required, which deployment setting enables it, what data or action is affected, and what control currently blocks it. Downgrade inventory-only matches that are unreachable with no realistic route.

Prefer a small patch that restores one invariant and includes a regression test. Do not treat broad autofixes, dependency major upgrades, or generated security patches as safe without inspecting the diff and running relevant tests.
