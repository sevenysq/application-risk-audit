# Web and API testing

Use this reference only for an application or API the user is authorized to test. Passive/local analysis can precede authorization; active requests, authenticated workflows, and state-changing fuzzing cannot.

## Tool routing

| Tool | Best use | Mutation risk and limit |
|---|---|---|
| [OWASP ZAP](https://github.com/zaproxy/zaproxy) | Passive discovery, authenticated crawling, active web checks, API testing | Active scan and authenticated crawl can trigger writes, logout, destructive actions, or costly jobs. Scope and rate-limit first. |
| [Schemathesis](https://github.com/schemathesis/schemathesis) | OpenAPI/GraphQL property-based requests and boundary-value testing | Generated methods can create, update, or delete resources. Use a test schema, test account, and safe-operation filter where available. |
| [RESTler](https://github.com/microsoft/restler-fuzzer) | Stateful REST operation sequences from an API specification | Intentionally builds state and may be destructive. Never point it at production data. |

Choose one initial API approach: Schemathesis for coverage of individual contracts and edge cases; RESTler when operation ordering and resource state are central. ZAP and an API fuzzer complement each other because scanner payload coverage and stateful workflows differ.

## Before active testing

1. Confirm target base URLs, environments, permitted methods, time window, request budget, rate limits, and excluded endpoints.
2. Use disposable accounts, sandbox data, and isolated storage. Inventory delete, payment, email, notification, publication, import, and administrative operations and exclude them unless explicitly in scope.
3. Capture authentication mechanics and roles. Never embed real production credentials in a report or command history.
4. For authenticated scanning, establish logout handling, CSRF/session behavior, MFA barriers, and whether tests can revoke shared sessions.
5. Start with passive observation or safe read-only requests. Increase activity only after reviewing the generated request set.

## Test priority

Test the contract and authorization model before payload catalogs:

- object-level authorization: one user's identifier supplied by another user;
- function-level authorization: privileged methods and alternate routes;
- tenant isolation through identifiers, headers, nested objects, bulk endpoints, and search/export paths;
- authentication state transitions, token audience/issuer/expiry, session fixation, logout, and recovery flows;
- mass assignment, hidden fields, server-controlled values, null/empty handling, type confusion, and validation consistency;
- pagination, sorting/filtering, bulk operations, idempotency keys, retries, race conditions, and duplicate actions;
- file upload, URL fetch/webhooks, redirects, archive/parser inputs, and output injection;
- schema drift between documented and deployed behavior;
- error handling, verbose traces, rate limits, and abuse controls.

ZAP finds common web weaknesses, but object-level authorization and multi-step business logic usually need explicit differential tests with two or more identities.

## Execution and evidence

For a stateful API fuzzer, first parse the specification and review generated methods and dependencies. Use the narrowest target, short bounded runs, stable test data, and a fresh environment or reset mechanism.

Record the request method, normalized path, role, relevant headers without secrets, request-body shape, response status/shape, resource owner, and whether state changed. Redact tokens, cookies, personal data, and sensitive response bodies.

Reconfirm a candidate against a reset environment. Show the victim/attacker identities, required sequence, observable impact, and why normal authorization or validation failed. A differing response alone is a lead, not a confirmed vulnerability.
