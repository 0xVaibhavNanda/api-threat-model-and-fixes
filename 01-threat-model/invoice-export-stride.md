# Threat Model: Invoice Retrieval API (`GET /api/v1/invoices/:id`)

*Self-authored teaching example on synthetic data. Not a client engagement.*

## Assets
Invoice records (customer name, amount), bearer tokens, tenant boundary (`orgId`).

## Data flow and trust boundaries
Client (untrusted) -> **boundary 1** -> API gateway / auth middleware -> **boundary 2** -> invoice service -> database. Security logs flow to the SIEM.

## STRIDE
| Threat | Abuse case | Control |
|---|---|---|
| Spoofing | Stolen/guessed bearer token | Short-lived tokens, fail-closed auth, `AUTHN_FAILED` logging |
| Tampering | Attacker edits `:id` in the URL | Never trust route params; scope every query to the caller's `orgId` |
| Repudiation | Cross-tenant access with no trail | Structured `AUTHZ_DENIED` events with `requestId`, `actorId`, `resourceId` |
| Information disclosure | **BOLA/IDOR**: user B reads org A invoices; 403 vs 404 reveals which IDs exist | Scoped ORM query; return 404 for denied and missing alike |
| Denial of service | ID enumeration at high rate | Rate limiting per actor; alert on repeated `AUTHZ_DENIED` |
| Elevation of privilege | Authenticated user acts across tenants | Object-level authorization at the data layer, not just at the gateway |

## Risk
| Issue | Likelihood | Impact | Severity | Owner | Fix |
|---|---|---|---|---|---|
| Missing object-level authorization | High | High (cross-tenant data exposure) | **High** | Backend team | Scoped query + regression test (see `02-code-remediation`, `03-security-tests`) |

## Reproduce
```
curl -H "Authorization: Bearer token-user-b1" http://localhost:3000/api/v1/invoices/1042
```
Vulnerable route returns org A's invoice. Patched route returns 404.
