# Redundancy and safe refactoring

Use this reference when the user asks to reduce dead code, duplication, unused dependencies, excessive complexity, or overlapping implementation. The goal is lower maintenance and attack-surface risk without changing behavior.

## Tool routing

| Ecosystem or need | Options | Notes |
|---|---|---|
| Multi-language duplicate blocks | [jscpd](https://github.com/kucherenko/jscpd) | Broad clone detection; report token thresholds and generated/vendor exclusions |
| Java/C/C++/C#/Go and others | [PMD CPD](https://github.com/pmd/pmd) | Mature copy-paste detector; language coverage differs by release |
| TypeScript/JavaScript unused files, exports, dependencies | [Knip](https://github.com/webpro-nl/knip) | Strong project integration; dynamic entry points need configuration |
| Python dead code | [Vulture](https://github.com/jendrikseipp/vulture) | Finds unused symbols with confidence estimates; runtime loading creates false positives |
| Go unused code and quality | [golangci-lint](https://github.com/golangci/golangci-lint) | Aggregates linters; start with repository-supported checks |
| PHP type, flow, and unreachable code | [PHPStan](https://github.com/phpstan/phpstan) or [Psalm](https://github.com/vimeo/psalm) | Configure framework/dynamic loading; avoid stacking both without a reason |
| C# analyzers | [Roslyn Analyzers](https://github.com/dotnet/roslyn-analyzers) | Use the repository's SDK/analyzer configuration |
| Java-style automated refactoring | [OpenRewrite](https://github.com/openrewrite/rewrite) | Recipes are structured transformations, not proof that a symbol is unused |

Use language-native compiler/linter dead-code analysis first. Add jscpd or PMD CPD for duplicated blocks. Do not infer semantic duplication solely from textual similarity.

## Safe sequence

1. Establish a baseline: build, tests, type checks, lint, runtime entry points, generated/vendor paths, public exports, and deployment/plugin mechanisms.
2. Detect candidates with thresholds suited to the repository. Exclude generated code, vendored dependencies, migrations, protocol definitions, fixtures, and intentionally mirrored modules unless they are in scope.
3. Classify each candidate:
   - provably unreachable from all supported entry points and public contracts;
   - probably unused but reachable through reflection, injection, configuration, scripts, tests, plugins, or external consumers;
   - duplicated by text but different because domain rules or lifecycle differ;
   - semantically equivalent and ready for one canonical implementation;
   - intentionally retained for compatibility, migration, feature flags, or rollback.
4. Start with removals that narrow the public surface and preserve compatibility. Do not delete public symbols, feature flags, migrations, fallbacks, or protocol support merely because current tests do not call them.
5. Refactor duplicated behavior in small batches. Place the shared abstraction at the correct ownership boundary; avoid creating a global utility that joins unrelated domain rules.
6. Run the same baseline after each batch. Add focused characterization tests before semantic duplication is consolidated. Compare public API, serialized output, errors, logs, and runtime behavior where relevant.
7. Re-run detectors and report remaining intentional exceptions with rationale.

## Risk interpretation

Dead-code reports are evidence of low observed references, not execution proof. Dynamic language features and framework conventions are common false-positive sources. Duplicate detection measures similarity, not maintainability: a little copied validation can be safer than a shared abstraction spanning different trust boundaries.

High complexity is contextual. Prioritize functions that combine branching with parsing, authorization, money/data mutation, concurrency, or error recovery. Report the decision outcome and verification, not only line-count reductions.
