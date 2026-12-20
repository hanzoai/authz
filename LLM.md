# authz

**Org:** hanzoai  ·  **Ecosystem:** hanzo  ·  **Path:** `/Users/a/work/hanzo/hanzoai/authz`
**Origin:** https://github.com/hanzoai/authz.git

## Discovery

This file (`LLM.md`) is the canonical agent-facing readme, and the one that is committed; `CLAUDE.md`, `AGENTS.md` and `GEMINI.md` are local symlinks to it.

## Where to look first

- `README.md` — human-facing overview (if present)
- `package.json` / `Cargo.toml` / `pyproject.toml` / `go.mod` — language & deps
- `.github/workflows/` — CI surface
- `docs/` — extended docs (if present)

## Sibling repos

See the org-level `LLM.md` at `/Users/a/work/hanzo/hanzoai/LLM.md` for the full inventory of sibling repos and inter-repo dependencies.

## Tokens — ML-DSA-65 as registered JOSE, verified here once

An IAM token is a JWS with header `alg: ML-DSA-65` and a `kid`, signed over the compact
signing input with the empty context (draft-ietf-cose-dilithium); its key is an AKP JWK
`{kty, alg: ML-DSA-65, use: sig, kid, pub}`. `authz.Verify` and `edge.Verifier` read it, and
every service that checks an IAM token goes through them. Stage 1 (tag v1.10.53) also reads
RS256/ES256 for a caller that names `WithLegacyClassicalCrypto()`, and the retired
`MLDSA65`/`MLDSA` spelling verify-only; stage 2 (v1.10.54) reads ML-DSA-65 and nothing else.

`edge.Keys` is the JWKS cache: an unknown kid refetches the set at most once per 10 s
(single flight; a caller already holding a set does not wait), and a held set older than
max(4 TTLs, 1 h) is not served, so a key IAM removed stops verifying when the publisher
stays down.

A token is about 5.5 KB, over the 4096 bytes a browser keeps per cookie. `edge.Cookies` stores it
in pieces (`name`, `name.1`, ...) and `edge.Cookie` / `edge.CookieNamed` join them, under a
`__Host-` name (Secure, Path=/, no Domain) or a `__Secure-` name (Secure, a Domain allowed, for a
session that spans the subdomains of one site). An unprefixed name is read whole, because a sibling
host can set one, so `edge.Cookies` returns nil for a token that needs two pieces under one, and for a
cookie whose attributes its prefix forbids (a browser drops those without a word); the writer
refuses the sign-in. Every writer of a session cookie that holds an IAM token uses a prefixed name. A name matches byte for byte: only an ASCII space or tab around a pair is trimmed, so a name with a Unicode space before it, which a sibling origin can set and a browser sends, is another cookie and is never read as the session or as a piece of it. A `__Secure-` cookie with a Domain is one any sibling can also write over; a sibling that plants a piece of its own breaks sign-in until the user clears it, which no reader can prevent.

## Runner — a program that holds an org's admin role

IAM signs `hanzo_runner` (`Claims.Runner`, `{for, kind, id}`) into the token of an
organization's CI runner, whose `orgs` name that org with the role `admin`. Where the marker
is present `Machine()` is true: `OrgAdmin` and `Sudo` are false and `Principal().Admin` is
false, in every reader. The org still opens (`Tenancy`, `EffectiveOrg`) for a tenant, so a
resource server that reads the signed membership set for the runner's own org reads it
unchanged.

## SuperAdmin — one rule

`Claims.Sudo` is SuperAdmin: a person (`!Machine()`) whose own org, `Home()` —
the first entry of `orgs`, which IAM opens with the org its user row lives in —
is `AdminOrg` AND whose role there admits write (admin/owner; IAM mints `admin`
for a row with `IsAdmin`, `member` for any other). IAM decides the same rule on
the row (`schema.User.SuperAdmin`: owner is `admin` AND `IsAdmin`), so a token
reads the way the row it was minted from reads, and a demoted SuperAdmin
(`IsAdmin` false, still a row of the admin org) holds no authority anywhere.

A membership of `admin` held from a brand org confers nothing: not `Sudo`, not
an `EffectiveOrg` switch into it, not `OrgAdmin`, not a `Grants` path, not
`Principal.MemberOf`/`AdminOf`. Every other membership is unchanged. The `owner`
claim is the minting application's org and never decides authority;
`Claims.Principal` projects a person onto `Home()`.

## Directories — every customer's home, no one's tenant

Each brand keeps its customers' accounts in one org of its own: `DirectoryOf`
maps `hanzo`→`hanzo-id`, `lux`→`lux-id`, `zoo`→`zoo-id`, `pars`→`pars-id`. A
directory holds identities and nothing else. It is held (no customer founds
one) and the platform's (`IsPlatformOrg`), and it opens to nobody: a membership
of it is not an `EffectiveOrg` switch, not `OrgAdmin`, not a `Grants` path, and
`Principal.MemberOf`/`AdminOf`/`OwnerOf` refuse it to everyone but a SuperAdmin,
so living there reaches none of the other customers in it. A customer's own row
stays readable (the self-read clause names the row, not the org).

`Home()` stays the identity: for a customer it is the directory, and
`<Home>/<username>` is who they are. What a request acts in when it selects
nothing is `Default()`: the home, or for a directory home the first org the
membership set opens — the personal org, which IAM lists right after the home.
An account whose set opens nothing has no default, and every org gate fails
closed. `EffectiveOrg` and `LedgerOrg` fall back to `Default()`. `Tenancy()` is
the opened part of the set, in order (its first entry is `Default()`): what a
surface offers as a choice of org, and what IAM's `groups` claim carries.

An org the platform runs (`IsPlatformOrg`: the reserved orgs, the brands, the
platform's own names, the directories) opens to the people who run it — its
owners and admins — to its own machines, and to a SuperAdmin: `opens` refuses a plain member's
membership there, `Default()` skips it, and `Principal.MemberOf` refuses a plain
person (its own machines and the application serving it are unchanged). A
customer who landed in a brand org is not one tenant with its staff, so they act
in no org of the platform's; with no org of their own they act in none.

`IsHeldOrg` is still the founding rule: the platform's names, the orgs funded by
name (`adnexus`, `bootnode`, `osage`) and the directories. The funded orgs are
customers' orgs, so `IsPlatformOrg` leaves them out: a surface that treats the
platform's own orgs specially (KMS listing) asks that, not `IsHeldOrg`.

## Org roles

`owner > admin > member`, each scoped to one org. `Principal.AdminOf` is owner
or admin (and an org admin of the home org); `Principal.OwnerOf` is the owner
role alone, or a SuperAdmin. Only `OwnerOf` deletes an org or grants, removes,
demotes or transfers the owner role; an admin runs members and admins. The admin
org is owned by the SuperAdmins alone, and a machine owns nothing.

`testdata/claims.json` states the predicates as data; hanzoai/datastore embeds
it, so the two readers cannot drift without a suite going red.
