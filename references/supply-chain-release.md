# Supply chain and release assurance

Use this reference for dependencies, SBOM generation, artifact verification, repository posture, model artifacts, or post-deployment risk. These controls provide evidence; none proves that application behavior is safe.

## Control routing

| Question | Tool or framework | What it establishes | What it does not establish |
|---|---|---|---|
| What components are present? | [Syft](https://github.com/anchore/syft) | Package inventory and SBOM | Whether components are vulnerable or used |
| Are there known vulnerable/misconfigured components? | [Trivy](https://github.com/aquasecurity/trivy), [Grype](https://github.com/anchore/grype), [OSV-Scanner](https://github.com/google/osv-scanner) | Matches against vulnerability data | Reachability or new/unlisted flaws |
| Is the repository practicing safer development? | [OpenSSF Scorecard](https://github.com/ossf/scorecard) | Visible branch, review, dependency, build, and publication signals | Product security or complete organizational behavior |
| Who signed or attested to an artifact? | [Cosign](https://github.com/sigstore/cosign) | Signature verification against an identity and policy | Code quality or absence of malicious behavior |
| How was the artifact produced? | [SLSA](https://github.com/slsa-framework/slsa) and [in-toto](https://github.com/in-toto/in-toto) | Build provenance and step attestations | Secure design or absence of compromised build inputs |
| Are dangerous model files present? | [ModelScan](https://github.com/protectai/modelscan) | Checks for supported unsafe serialization/loading patterns | Runtime behavior of a model or unsupported formats |
| What unusual actions occur after deployment? | [Falco](https://github.com/falcosecurity/falco), [Tetragon](https://github.com/cilium/tetragon) | Runtime events and policy alerts | Intent; detection requires tuned policies and response |
| What happened on a suspect host? | [osquery](https://github.com/osquery/osquery), [Velociraptor](https://github.com/Velocidex/velociraptor) | Host state and forensic telemetry | Automatic attribution or guaranteed evidence completeness |

## Review sequence

1. Identify package sources, registries, lockfiles, CI workers, build containers, signing identities, release artifacts, update channels, and runtime deployment targets.
2. Inspect scripts and hooks before installing. Pin CI actions and build images to immutable digests when the project's policy allows it; explain why moving tags increase supply-chain exposure.
3. Generate an SBOM from the actual distributable artifact, not only the source tree. Record generator, version, artifact digest, and scope.
4. Match the SBOM or artifact against vulnerability data. Route reachable, exploitable dependencies ahead of inventory-only matches. Track ownership and update mechanism for accepted risk.
5. Evaluate repository posture with Scorecard when the project itself must be assessed. Treat low scores as investigation prompts about project controls, not direct vulnerabilities in your deployment.
6. For releases, define what is signed, which workload identity is trusted, what claims are required, and how verification fails closed. A valid signature from an irrelevant identity is not useful.
7. Use provenance/attestations to compare the expected source, builder, parameters, and artifact digest. Verify policy, not merely presence of an attestation.
8. For models or plugins, inventory origin, digest, supported formats, loading mechanism, permissions, and update path. Inspect or scan in isolation before deserialization or activation.
9. When operating the service, adopt runtime policies for unexpected subprocesses, sensitive-file access, network destinations, privilege changes, and container/driver changes. Alert volume must be part of the design.

## Release checklist

- the distributable has a reproducible digest and an SBOM tied to that digest;
- dependencies are pinned according to ecosystem and project risk;
- CI uses least privilege, avoids exposing secrets to untrusted pull requests, and limits token audiences/scopes;
- release and update artifacts are signed and verified against an explicit trusted identity;
- provenance connects reviewed source/configuration to the distributed artifact;
- high-impact dependency and configuration findings have an owner, deadline, or documented mitigation;
- runtime detection covers the organization's most consequential actions without depending on a single external service.

Do not fork or mirror every upstream project merely to consume it. Pin the actual used release or source digest, retain SBOM/license evidence, and define an update process. Forks add maintenance and patching obligations and can obscure trusted upstream provenance.
