# System Design Interview — Object-Level Authorization (PBAC) for a Cloud Dev Platform

**Format:** 60 minutes, senior/staff-level backend or platform-security round.
**Source material:** distilled from the *Object Level Authorization (AuthZ)* design (Drata/GRC context, owner: Prasad Guuduru) and re-targeted at a Replit-shaped product — a multi-tenant cloud IDE where tenants run untrusted code, share objects publicly, and let an AI agent act on their behalf.
**Why re-target it:** the GRC design assumes a small, enumerable object space, one tenant context at a time, and trusted server-side callers. A dev platform violates all three. The interesting parts of this question are exactly where those assumptions break.

---

## Table of contents

- [Part 1 — The question](#part-1--the-question)
- [Part 2 — Interviewer's rubric](#part-2--interviewers-rubric)
- [Part 3 — Model answer](#part-3--model-answer)
  - [3.1 Clarifying questions](#31-clarifying-questions-first-5-minutes)
  - [3.2 Requirements and SLOs](#32-requirements-and-slos)
  - [3.3 Back-of-envelope](#33-back-of-envelope)
  - [3.4 Why PBAC, and why not pure RBAC / pure ReBAC](#34-why-pbac-and-why-not-pure-rbac--pure-rebac)
  - [3.5 The tenancy model](#35-the-tenancy-model)
  - [3.6 The grant algebra](#36-the-grant-algebra)
  - [3.7 Two-sided evaluation: the core correction](#37-two-sided-evaluation-the-core-correction)
  - [3.8 Sessions, grant sets, and tokens](#38-sessions-grant-sets-and-tokens)
  - [3.9 Enforcement architecture (PEP/PDP/PIP/PAP)](#39-enforcement-architecture-peppdppippap)
  - [3.10 Data model](#310-data-model)
- [Part 4 — Deep dives](#part-4--deep-dives)
  - [D1 — List and search authorization](#d1--list-and-search-authorization-the-hardest-part)
  - [D2 — Grant explosion](#d2--grant-explosion)
  - [D3 — Untrusted code: capability tokens](#d3--untrusted-code-capability-tokens)
  - [D4 — AI agents and delegated authority](#d4--ai-agents-and-delegated-authority)
  - [D5 — Cache coherence and revocation](#d5--cache-coherence-and-revocation)
  - [D6 — Public objects, forks, and share links](#d6--public-objects-forks-and-share-links)
  - [D7 — Conflict resolution and deny semantics](#d7--conflict-resolution-and-deny-semantics)
- [Part 5 — Failure modes and degradation](#part-5--failure-modes-and-degradation)
- [Part 6 — Rollout: how you ship this without an outage](#part-6--rollout-how-you-ship-this-without-an-outage)
- [Part 7 — Testing, observability, audit](#part-7--testing-observability-audit)
- [Part 8 — Trade-offs, cut lines, and what breaks at 10x](#part-8--trade-offs-cut-lines-and-what-breaks-at-10x)
- [Part 9 — Follow-up questions with model answers](#part-9--follow-up-questions-with-model-answers)
- [Part 10 — Signals and red flags](#part-10--signals-and-red-flags)
- [Appendix A — Grant grammar](#appendix-a--grant-grammar-ebnf)
- [Appendix B — Schema DDL](#appendix-b--schema-ddl)
- [Appendix C — What carried over from the GRC design, and what broke](#appendix-c--what-carried-over-from-the-grc-design-and-what-broke)

---

## Part 1 — The question

> **Prompt (read to the candidate):**
>
> You've joined the platform team at a cloud development platform — think Replit. Users create projects ("repls") that run in sandboxed containers, deploy them to public URLs, attach databases and secrets, invite collaborators, publish templates publicly, and let an AI agent write and run code on their behalf. Individual users have personal accounts; companies buy Teams and Enterprise plans with shared org-owned projects.
>
> Today, authorization is role-based: a user is an `OWNER`, `EDITOR`, or `VIEWER` on an account, and every service does its own ad-hoc `if (user.role === 'OWNER')` check. Enterprise customers are now asking for things the model cannot express:
>
> - "Contractors can edit these four repls and nothing else."
> - "Our security team can manage who has access to production deployments, but must not be able to read source code."
> - "Finance can see billing and compute spend but nothing in the workspace."
> - "This repl is owned by Alice; she decides who else can touch it, without filing a ticket with IT."
>
> **Design an object-level, permission-based authorization system (PBAC/ABAC) for this platform and describe how you would roll it out to a live product with tens of millions of users and zero tolerance for a permissions outage.**
>
> Cover: the permission model, where decisions are made and enforced, how permissions are stored and cached, how you authorize *list* and *search* endpoints, how the sandboxed container and the AI agent obtain authority, how revocation works, and your migration plan.

**Time budget suggested to the candidate:** 10 min requirements and model, 20 min architecture, 20 min deep dives (interviewer picks), 10 min rollout and failure modes.

---

## Part 2 — Interviewer's rubric

| Area | What "meets bar" looks like | What "exceeds bar" looks like |
| --- | --- | --- |
| **Problem framing** | Separates *authentication*, *tenancy isolation*, and *authorization*; states default-deny | Notices that tenancy isolation must be a **separate, non-overridable** layer, not just another grant |
| **Permission model** | Proposes a structured grant (resource type + selector + verb) instead of role strings | Defines a total-ordered conflict resolution, and knows why `write` must not imply `read` in storage while operations still bundle them |
| **Object-level grants** | Per-object ACLs on top of role-derived grants | Recognizes a subject-side-only grant list cannot express public objects or 200M-object ownership; designs **two-sided** evaluation |
| **Enforcement point** | Centralized library/SDK at a service facade, not scattered in controllers | Discusses PEP placement per surface (edge API, workspace container, blob store, DB proxy, deployment CDN) and why the container cannot be a PEP for its own repl |
| **Hot path performance** | Cache the decision inputs; sub-ms in-process check | Amortizes: session hydrate once, capability token for the workspace socket, no PDP call per keystroke |
| **List/search** | Knows post-filtering is wrong for pagination | Designs index-time denormalization of principal sets with a bounded fan-out and a read-your-writes overlay |
| **Revocation** | Cache invalidation on role/ownership change | States an explicit revocation SLA, separates *soft* (eventual) from *hard* (immediate, fail-closed) revocation, and kills live sockets/containers/signed URLs |
| **Untrusted code** | Doesn't put the user's session token in the container | Short-lived, audience-bound, per-repl capability tokens brokered outside the sandbox, renewed over a supervisor channel |
| **Agent delegation** | Agent acts as the user with reduced scope | Explicit `actor` chain, server-side re-derivation of the downscope, verbs the agent can never hold |
| **Rollout** | Feature flag + gradual rollout | Shadow-mode divergence harness with a quantitative exit criterion, per-endpoint enforcement flags, kill switch, reconciliation job |
| **Failure** | Fail closed | Differentiates degradation per verb; read may degrade, `manage` never does |

**Automatic concerns:** proposes putting all grants in a JWT and calling revocation "solved by short expiry" without discussing the window; post-filters a paginated list; makes tenancy just another wildcard grant; no default-deny statement; treats `manage` as implying `write`.

---

## Part 3 — Model answer

### 3.1 Clarifying questions (first 5 minutes)

A strong candidate spends real time here, because three answers change the architecture:

1. **Is the object space enumerable per user?** *(Answer: no.)* A power user owns thousands of repls; an org owns hundreds of thousands. This kills any design that materializes one grant row per (user, object).
2. **Are there anonymous readers?** *(Answer: yes — public repls, published templates, and deployed apps are internet-facing.)* This kills any design where authority lives only in the subject's grant list.
3. **Who calls the authorization API?** *(Answer: our own services, *and also* code we don't trust — user code in the sandbox, and an AI agent.)* This forces capability-style, short-lived, downscoped credentials rather than one ambient session token.
4. **What's the consistency requirement on revocation?** *(Answer: offboarding and abuse-quarantine must be effectively immediate; adding a collaborator can be eventually consistent within seconds.)*
5. **Do customers author their own policy?** *(Answer: eventually — custom roles and per-object sharing are the product ask.)* So the model must be data, not code.
6. **What's out of scope?** Authentication/SSO/SCIM provisioning, network policy, secrets encryption at rest, and the sandbox escape surface itself. I'll assume an authenticated principal arrives with a verified identity.

### 3.2 Requirements and SLOs

**Functional**

- Grants are expressible at the **object** level, at the **collection** level, and by **rule** (e.g. "everything I own").
- Verbs are **orthogonal**: `read`, `write`, `execute`, `manage`. Holding one never implies another.
  - `execute` is separate from `write` because running code **spends money** and can exfiltrate secrets; a reviewer may edit without being allowed to burn the org's compute budget.
  - `manage` (grant/revoke access to an object) is separate from `read` because "IT can hand out access to the policy set without reading the policies" is a real enterprise requirement — and its mirror, "the owner of this repl can invite collaborators", is the self-serve product feature.
- Delegation: an object owner can grant a subset of their own authority; never a superset.
- Every decision is auditable: subject, actor chain, object, verb, decision, and *the rule that decided it*.

**Non-functional**

| SLO | Target | Note |
| --- | --- | --- |
| Decision latency (in-process, warm) | p50 < 50µs, p99 < 500µs | It is a data-structure lookup, not an RPC |
| Session hydration (cold, per request) | p99 < 3 ms | One Redis GET; MySQL fallback p99 < 40 ms |
| Added latency to an API request | p99 < 2 ms | Budget for the whole authz stage |
| Soft revocation (collaborator removed) | p99 < 1 s, hard bound 5 s | Pub/sub invalidate + TTL floor |
| Hard revocation (offboard, abuse, compromised token) | < 1 s to new requests, < 30 s to live sockets and running containers | Includes killing capability-token renewal |
| Availability of the decision path | 99.99%+, strictly higher than any service that depends on it | It is on every request; it must not be a new SPOF |
| Correctness | Zero *false allow* tolerance; false denies are pageable but survivable | Asymmetric — design accordingly |

**Default deny.** Absence of a matching allow is a deny. There is no "allow by default in dev" mode; that flag will reach production.

### 3.3 Back-of-envelope

Assume, and state that these are assumptions:

- 40M registered accounts, ~3M DAU, ~250k peak concurrent workspace sessions.
- ~200M repls; ~1% public.
- Peak authenticated API traffic: ~150k rps. Each request makes ~1.7 authorization decisions (route guard + object check) → **~250k decisions/sec**.
- IDE traffic (file writes, LSP, terminal keystrokes) is one to two orders of magnitude larger. **This traffic must never reach the PDP**, which is the single most important performance decision in the design (see [D3](#d3--untrusted-code-capability-tokens)).

Sizing:

- Grant set per (subject, scope): p50 ~12 grants, p99 ~200, hard cap 2,000 (over cap → compress to rules, alert).
- Serialized grant set: p50 ~600 B, p99 ~8 KB.
- Active sessions: ~6M × ~500 B session record = **~3 GB**; grant sets ~4M distinct × ~1 KB = **~4 GB**. Both fit comfortably in a modest Redis cluster with room for 3–4x headroom.
- Decision throughput: 250k/s spread over ~2,000 service processes = 125 decisions/sec/process against an in-memory structure. Free.
- Redis load: only session hydration and grant-set fetches, both cached in-process for 5 s → effective Redis QPS ≈ 150k rps ÷ (5 s reuse) ≈ **~30k rps**, trivially served.

The whole point of the numbers: **the decision is cheap; the inputs are the expensive part; therefore cache the inputs, not the decisions.** Caching decisions (subject × object × verb) has an unbounded key space and a nasty invalidation story. Caching inputs (subject's grant set, object's ACL) has a small key space and an obvious invalidation trigger.

### 3.4 Why PBAC, and why not pure RBAC / pure ReBAC

| Model | What it says | Why it isn't enough alone |
| --- | --- | --- |
| **RBAC** | "Alice is an Editor" | Editor of *what*? Cannot express per-object grants without a role per object, which is role explosion. |
| **Pure ABAC/policy engine (OPA-style)** | "Allow if `subject.dept == resource.dept`" | Excellent for conditions, terrible for *enumeration* — cannot answer "list everything Alice can read" without evaluating policy against every object. Query-side authorization dies. |
| **Pure ReBAC (Zanzibar/SpiceDB/OpenFGA)** | "Alice is `editor` of `repl:123`; `repl:123` is in `folder:x`" | The right model for the *object graph* (owners, collaborators, folder inheritance, forks). But every check is a graph traversal against an external service, and role-derived org-wide authority ("all auditors read all repls in this org") becomes a wide fan-out. Also a hard operational dependency and a nontrivial consistency model. |

**The answer is a hybrid, and being explicit about which half does what is the main design insight:**

- **Subject-side (PBAC grant set):** role-derived, scope-wide authority. Small, enumerable, cached with the session. Answers "what classes of object can this principal touch in this scope?"
- **Object-side (ReBAC-ish ACL):** ownership, collaborator lists, share links, public flags, folder inheritance. Lives with the object, scales with the object count, not the user count. Answers "who, specifically, has been given authority on this object?"

A decision consults both. This is not fence-sitting; it falls directly out of the cardinality analysis: you cannot put 200M objects in a token, and you cannot put 40M principals in an object.

**Build vs. buy:** if starting greenfield, run the object-side on OpenFGA/SpiceDB rather than hand-rolling a relationship store — you get consistency tokens and a tested check API. In an existing codebase with an existing ACL table, wrap the table behind the same interface and keep the option open. Say this out loud in the interview; "I'd build all of it" is a weaker answer than knowing the boundary where a Zanzibar-style store earns its operational cost.

### 3.5 The tenancy model

```mermaid
flowchart TD
    ORG["Organization<br/><i>contracting entity, billing, SSO domain</i>"]
    T1["Tenant Account<br/><i>prod / sandbox / region — hard isolation boundary</i>"]
    T2["Tenant Account"]
    W1["Workspace (OU)<br/><i>team, department; nestable</i>"]
    W2["Workspace (OU)"]
    C1["Child Workspace"]
    C2["Child Workspace"]
    P["Personal Scope<br/><i>every user has exactly one</i>"]
    R["Objects: repls, deployments,<br/>secrets, databases, templates"]

    ORG --> T1
    ORG --> T2
    T1 --> W1
    T1 --> W2
    W1 --> C1
    W1 --> C2
    C1 --> R
    P --> R
```

Rules:

1. **Tenant account is a hard isolation boundary.** No grant, no role, not even org admin, crosses it implicitly. Cross-tenant access requires an explicit, audited federation object. Tenancy is enforced *before* and *independently of* the grant evaluation — it is a filter on the data path (every query carries `tenant_id`), not a permission you can be granted around. This is the single most important structural rule; the most damaging authz bugs in multi-tenant systems are tenancy leaks, not permission bugs.
2. **Workspaces (organizational units) nest.** Parent sees down; child sees only what the parent explicitly shares down; siblings are isolated. Ancestry is materialized (closure table or `path` column) so "visible workspace set" is one indexed read, not a recursive walk per request.
3. **Personal scope** is a first-class scope with exactly one member, so personal repls and org repls go through *identical* code. No `if (isPersonal)` branch anywhere — that branch is where the bugs live.

**The place where the source design breaks, and the fix.** The GRC design says: *one session token = one organizational unit; if you need two, hold two tokens.* That is a clean model and correct for a compliance console where a user works in one business unit at a time. It does not survive a dev platform's UX: the Replit dashboard shows your personal repls and every team's repls in a single list, and the answer "log in twice" is not shippable.

The fix keeps the property that actually mattered (no ambiguity on writes) while dropping the one that didn't (one scope per token):

- A session carries a **set of scopes** with a **separate grant bucket per scope**. Grants never merge across scopes.
- **Read/aggregate endpoints** may fan out across the session's scopes; results are labeled with their scope.
- **Every mutating request must name exactly one scope** (`X-Scope: t_acme` header, or an unambiguous scope derived from the object). If the scope is missing or ambiguous, the request is rejected with `409 SCOPE_REQUIRED` — never guessed.
- Audit records the resolved scope on every write.

This preserves clean attribution and prevents confused-deputy across scopes, without forcing N logins. Call the trade-off honestly: a multi-scope token has a larger blast radius if stolen, mitigated by binding the token to a device/DPoP key and by the fact that hard revocation is per-subject, not per-token.

### 3.6 The grant algebra

A grant is a string — human-readable, greppable, diffable in a PR, printable in an audit log:

```
<domain>/<collection>/<selector>:<verb>
```

| Part | Meaning | Examples |
| --- | --- | --- |
| `domain` | Product area / bounded context | `workspace`, `deploy`, `data`, `org`, `billing`, `hub`, `agent` |
| `collection` | Object type owned by a capability in that domain | `repl`, `deployment`, `domain`, `secret`, `database`, `member`, `template` |
| `selector` | Which objects | `123`, `*`, `1,2,3`, `~9`, `@`, `#owner`, `#collaborator`, `[env=prod]` |
| `verb` | `read` \| `write` \| `execute` \| `manage` | |

**Selectors:**

| Selector | Syntax | Meaning | Cardinality |
| --- | --- | --- | --- |
| Specific | `r_123` | Exactly this object | O(1) |
| Set | `r_1,r_5,r_9` | These objects (cap: 100 per grant) | O(n) |
| Wildcard | `*` | All objects of this collection **in this scope** | O(1) |
| Exclusion | `~r_9,r_10` | **Deny** on these objects (see [D7](#d7--conflict-resolution-and-deny-semantics)) | O(n) |
| Collection | `@` | Operations on the collection itself — create, bulk import, list-all | O(1) |
| Rule | `#owner`, `#collaborator`, `#assignee` | Objects whose ACL relates the subject this way — evaluated against object state, not enumerated | O(1) to store |
| Attribute | `[env=prod]`, `[tag=pci]` | Objects carrying this attribute; v2, requires the attribute be immutable-ish and indexed | O(1) to store |

**Examples that map to the interview prompt's customer asks:**

```
# "Contractors can edit these four repls and nothing else."
workspace/repl/r_11,r_12,r_13,r_14:read
workspace/repl/r_11,r_12,r_13,r_14:write

# "Security manages access to production deployments but cannot read source."
deploy/deployment/[env=prod]:manage
deploy/deployment/[env=prod]:read          # metadata only; source lives in workspace/*
# ...and NOT workspace/repl/*:read — the point of orthogonal verbs

# "Finance sees billing, nothing else."
billing/subscription/*:read
billing/usage/*:read

# "Alice owns this repl and decides who else touches it."
workspace/repl/#owner:read
workspace/repl/#owner:write
workspace/repl/#owner:execute
workspace/repl/#owner:manage

# Everyone in the workspace can create repls, but only leads can create prod deployments.
workspace/repl/@:write
deploy/deployment/@:write                  # granted to TEAM_LEAD only

# Quarantine an abusive project without touching anyone's roles.
workspace/repl/~r_666:read                 # deny wins over any allow
```

**Why the `#owner` rule selector is load-bearing.** Without it, "Alice can manage the 4,000 repls she owns" is 16,000 grant rows that must be written on every create and deleted on every transfer. With it, it is four grants that never change, evaluated at decision time against the object's `owner_id`. This is the mechanism that makes the grant set O(roles), not O(objects) — and it is the direct fix for the "grant payload size explosion" risk in the source design.

**Grants are additive within a verb, and evaluation never merges verbs.** `manage` does not confer `read`. To avoid nonsense states in the UI (a file you may write but not read), *operations* declare grant **sets**: `openEditor` requires `{repl:read, repl:write}`; role templates always bundle sensibly. Storage stays orthogonal; UX stays sane.

### 3.7 Two-sided evaluation: the core correction

The single most important structural change from the source design. A subject-side grant list alone cannot express:

- **Public objects.** 2M public repls readable by anyone, including anonymous users with no session at all. You cannot enumerate them in every user's grant list.
- **Per-object collaborator lists.** Alice invites Bob to `r_123`. Under subject-side-only, that write must find and mutate Bob's grant set — and every one of Bob's live sessions. Under object-side, it's one row on the object; Bob's next check sees it.

So the decision is a pipeline over four inputs, with a **total order** and deny precedence:

```
┌────────────────────────────────────────────────────────────────────────────┐
│  DECISION PIPELINE — can(principal, object, verb)?                         │
├────────────────────────────────────────────────────────────────────────────┤
│                                                                            │
│  0. TENANCY GATE          object.tenant_id ∈ principal.tenant?             │
│                           NO  → DENY (tenancy_violation) — unappealable,   │
│                                  logged as a security event, not a 403     │
│                                                                            │
│  1. PLATFORM DENY         account suspended? object quarantined? legal     │
│                           hold? export-control block? billing hard-stop    │
│                           (blocks `execute`, never `read`)?                 │
│                           YES → DENY (platform_deny)                        │
│                                                                            │
│  2. EXPLICIT DENY         subject-side exclusion (`~id`) or object-side    │
│                           block entry matches?                             │
│                           YES → DENY (explicit_deny)                        │
│                                                                            │
│  3. SCOPE GATE            object.scope ∈ principal.scopes,                 │
│                           or object.scope is a descendant of a scope       │
│                           where the principal holds the verb?              │
│                           NO  → fall through to step 4 (public path only)  │
│                                                                            │
│  4. ALLOW (any of):                                                        │
│       a. SUBJECT GRANT    grant set for this scope matches                 │
│                           domain/collection/selector:verb                  │
│       b. OBJECT ACL       owner / collaborator / group / share-link        │
│                           entry grants this verb                           │
│       c. PUBLIC           object.visibility = public AND verb = read       │
│       d. DELEGATION       an active on-behalf-of grant covers it           │
│                           (agent runs — see D4)                            │
│                           ANY → ALLOW                                       │
│                                                                            │
│  5. DEFAULT               DENY (no_matching_grant)                          │
│                                                                            │
│  Every terminal step emits a decision record with the deciding rule id.    │
└────────────────────────────────────────────────────────────────────────────┘
```

Two properties worth defending out loud:

1. **Deny precedes allow, unconditionally.** The source design contains a contradiction — it says *"Allows override denies"* and also *"exclusions override inclusions."* Both cannot hold. Deny must win, or offboarding, abuse quarantine, legal hold, and billing hard-stops become inexpressible, and a single over-broad wildcard grant defeats every safety control you have. Specificity does **not** rescue an allow from a deny. (If a product need arises for "deny except for this one person", model it as *narrowing the deny's selector*, never as an overriding allow — one direction of precedence, always.)
2. **The tenancy gate is not a grant.** It is not overridable by super-admin in the normal path. Support access to a customer tenant goes through an explicit, time-boxed, customer-visible break-glass grant that creates a federation record — not through a boolean on the principal. "Super admin bypasses everything" is how a support tool becomes the incident.

### 3.8 Sessions, grant sets, and tokens

**Opaque session tokens over JWTs.** Same conclusion as the source design, same reasoning, and it's the right call here for an additional reason: on this platform, tokens end up near untrusted code, so instant revocation is not a nice-to-have.

| JWT | Opaque session |
| --- | --- |
| Claims frozen until expiry | Grants updated in place; next request sees them |
| Revocation needs a blocklist (which is... a session store) | Delete the record |
| Size grows with grant count | Fixed-size ID |
| Verification is local and free | One cache read (amortized to ~0 by an in-process TTL cache) |

The honest counterpoint to raise before the interviewer does: a JWT with a 60-second TTL plus a refresh token gets you most of the way with no store on the hot path. It's a reasonable design. It loses on the 60-second revocation window — unacceptable when the credential can be scraped out of a container by user code — and it loses on grant-size, since a token in an HTTP header has a hard practical ceiling around 8 KB and enterprise grant sets exceed it.

**The important structural change: separate the session from the grant set.**

The source design updates grants by looping over the user's sessions and rewriting each one. That is O(sessions) write amplification per permission change, and it races: a session created mid-loop gets stale grants. Instead, store them separately and have the session point at the grant set:

```
KEY   sess:{sha256(token)}                        TTL 30d, sliding
VALUE {
        "sub":       "u_alice",
        "scopes":    ["u_alice", "t_acme"],
        "default":   "t_acme",
        "auth_time": 1755400000,
        "amr":       ["pwd", "otp"],
        "device":    "dev_9fj2",          // token bound to device key (DPoP)
        "gs_ver":    { "u_alice": 41, "t_acme": 118 }
      }

KEY   gs:{sub}:{scope}                            TTL 24h
VALUE { "ver": 118,
        "grants": [
          "workspace/repl/*:read",
          "workspace/repl/#owner:write",
          "workspace/repl/#owner:manage",
          "workspace/repl/#owner:execute",
          "workspace/repl/@:write",
          "deploy/deployment/[env=staging]:write",
          "data/secret/~s_root:read"
        ] }

KEY   gsver:{sub}:{scope}                          no TTL, monotonic counter
VALUE 118

KEY   kill:{sub}                                   TTL 30d
VALUE epoch_seconds        // hard revocation tombstone; any session older → 401
```

Consequences:

- One permission change = **one** write (`gs:` + bump `gsver:`), regardless of how many sessions or devices the user has. No loop, no race.
- A session's `gs_ver` older than `gsver:` means "refetch", so a stale session self-heals rather than serving stale authority.
- Hard revocation is a single `kill:{sub}` write that invalidates every session everywhere, checked on hydrate.
- Durable backing in MySQL (`sessions`, `user_permissions`) exactly as in the source design: Redis miss → MySQL → rehydrate. MySQL miss → 401.

**Grant-set derivation** is a pure function, recomputed rather than incrementally patched (incremental patching of a permission set drifts, and drift in this system is a security incident):

```sql
SELECT grant_str
FROM   user_permissions
WHERE  user_id  = :sub
  AND  scope_id = :scope
  AND  revoked_at IS NULL
  AND  (expires_at IS NULL OR expires_at > NOW())
UNION
SELECT rpt.grant_str
FROM   user_roles ur
JOIN   role_permission_templates rpt ON rpt.role_id = ur.role_id
WHERE  ur.user_id  = :sub
  AND  ur.scope_id = :scope
  AND  ur.revoked_at IS NULL;
```

A nightly reconciliation job recomputes every active grant set and alerts on any diff against the cache. Drift means a bug in the invalidation path, and you want to find it before an auditor does.

### 3.9 Enforcement architecture (PEP/PDP/PIP/PAP)

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant E as Edge / API GW
    participant S as Service (PEP)
    participant SDK as AuthZ SDK (PDP, in-process)
    participant R as Redis
    participant DB as MySQL
    participant O as Object ACL store

    C->>E: request + opaque session token (+ X-Scope)
    E->>E: terminate TLS, rate limit, strip client-supplied authz headers
    E->>S: forward with token
    S->>SDK: hydrate(token)
    SDK->>SDK: in-process cache hit? (5s TTL, keyed by token hash + gs_ver)
    alt miss
        SDK->>R: GET sess:{h(token)}, gs:{sub}:{scope}, kill:{sub}
        alt Redis miss
            SDK->>DB: load session + recompute grant set
            SDK->>R: rehydrate
        end
    end
    SDK-->>S: AuthContext (AsyncLocalStorage)
    S->>SDK: require(["workspace/repl/r_123:write"])
    SDK->>O: object ACL + attrs for r_123 (batched, request-cached)
    SDK-->>S: ALLOW (rule: acl:collaborator) / DENY
    S->>S: business logic
    S-->>C: 200 / 403 + deny reason code
```

**Where the PEP lives:** at the **facade/service-operation boundary**, not in controllers and not at the ORM. Same conclusion as the source design, and the reasoning is sound: an operation is the unit that has a nameable authorization contract. `submitApproval(id)` — or here, `publishDeployment(id)` — declares the grants it needs; the reads it performs internally are *part of what the operation means* and are covered by the entry-point check. Enforcing at the ORM instead produces thousands of unnameable checks and a system nobody can reason about; enforcing at the controller misses every internal caller.

Two rules that keep this from rotting:

1. **Internal (unchecked) methods are explicitly named** — `policiesFacade.internal.get(id)` in the source design — so an unauthorized read is *visible in the diff*, not implied by a missing decorator. Add a CI lint that flags new `internal.*` call sites for review.
2. **Repositories are unreachable from outside the facade.** Enforce with module boundaries/lint, not convention. Every authorization system dies the same death: someone adds a new endpoint that queries the table directly.

**Per-surface enforcement points** — the part specific to this product:

| Surface | PEP | Authority carried |
| --- | --- | --- |
| Public REST/GraphQL API | Service facade + SDK | Session token → grant set |
| IDE websocket (file ops, LSP, terminal) | Workspace broker at connection setup | Capability token, checked **once** at connect, not per message |
| Sandbox container | **Not a PEP.** The container is untrusted. | Capability token minted outside, scoped to one repl |
| Blob/object storage (file contents, artifacts) | Signed URLs, short TTL, per-object | Never a bearer token that lists a bucket |
| Deployment ingress (the user's public app) | No authz — anonymous by design | Isolation is network + tenancy, not PBAC |
| DB proxy (per-repl database) | Proxy issues per-repl credentials | Credential scoped to one logical DB |
| Admin/support console | Separate PEP, break-glass flow, always dual-logged | Time-boxed federation grant |

**SDK ergonomics** (carried over from the source design, which gets this right): a static SDK over `AsyncLocalStorage`, so context is ambient and no code passes `ctx` through fifteen call frames.

```ts
// Simple case: grants derivable from arguments.
@RequiresGrants((replId: string) => [`workspace/repl/${replId}:write`])
async renameRepl(replId: string, name: string): Promise<Repl> { /* ... */ }

// Complex case: grants depend on data you must fetch first.
async transferRepl(replId: string, targetScopeId: string): Promise<void> {
  AuthzSDK.require([`workspace/repl/${replId}:manage`]);        // 1. from args

  const repl = await this.repls.internal.get(replId);           // 2. fetch

  AuthzSDK.require([                                            // 3. from data
    `workspace/repl/@:write`,          // may create in target
    `billing/subscription/${targetScopeId}:write`,   // target scope pays for it
  ], { scope: targetScopeId });

  await this.repls.transfer(replId, targetScopeId);             // 4. proceed
}

// Conditional elevation.
@RequiresGrants((id: string) => [`deploy/deployment/${id}:write`])
async updateDeployment(id: string, dto: UpdateDeploymentDto): Promise<void> {
  const d = await this.deployments.internal.get(id);
  if (dto.customDomain && dto.customDomain !== d.customDomain) {
    AuthzSDK.require([`deploy/domain/@:manage`]);  // DNS changes need more
  }
  // ...
}

// Spending money requires two grants — one for the action, one for the budget.
@RequiresGrants((replId: string) => [
  `workspace/repl/${replId}:execute`,
  `billing/credit/@:execute`,
])
async startWorkspace(replId: string): Promise<WorkspaceHandle> { /* ... */ }
```

Testing stays trivial because context is injectable:

```ts
await AuthzSDK.run({ sub: 'u_bob', scopes: ['t_acme'],
                     grants: { t_acme: ['workspace/repl/r_1:read'] } }, async () => {
  await expect(facade.renameRepl('r_1', 'x')).rejects.toThrow(ForbiddenException);
});
```

### 3.10 Data model

```mermaid
erDiagram
    organizations ||--o{ tenant_accounts : contains
    tenant_accounts ||--o{ scopes : contains
    scopes ||--o{ scopes : parent_of
    scopes ||--o{ user_roles : scoped_to
    scopes ||--o{ user_permissions : scoped_to
    scopes ||--o{ sessions : authenticated_to
    scopes ||--o{ objects : owns
    roles ||--o{ role_permission_templates : defines
    roles ||--o{ user_roles : assigned_via
    objects ||--o{ object_acl : has
    objects ||--o{ object_attributes : has
    sessions ||--o{ delegations : parent_of

    organizations {
        uuid id PK
        string name
    }
    tenant_accounts {
        uuid id PK
        uuid org_id FK
        string environment
    }
    scopes {
        uuid id PK
        uuid tenant_id FK
        uuid parent_id FK "nullable, self-ref"
        string kind "personal | workspace"
        string path "materialized ancestry"
    }
    roles {
        uuid id PK
        uuid tenant_id FK "null for system roles"
        string name
        boolean is_system
    }
    role_permission_templates {
        uuid id PK
        uuid role_id FK
        string grant_str "workspace/repl/*:read"
    }
    user_roles {
        uuid id PK
        uuid user_id FK
        uuid role_id FK
        uuid scope_id FK
        timestamp revoked_at "nullable"
    }
    user_permissions {
        uuid id PK
        uuid user_id FK
        uuid scope_id FK
        uuid role_id FK "nullable for ad-hoc"
        string grant_str
        string source_type "ownership | invite | scim"
        timestamp expires_at "nullable"
        timestamp revoked_at "nullable"
    }
    objects {
        string id PK
        uuid tenant_id FK
        uuid scope_id FK
        string collection "repl | deployment | secret"
        string owner_id
        string visibility "private | link | public"
        timestamp quarantined_at "nullable"
    }
    object_acl {
        uuid id PK
        string object_id FK
        string principal "u_x | g_y | link_z | public"
        string verb
        string origin "owner | invite | inherited"
        timestamp expires_at "nullable"
    }
    object_attributes {
        string object_id FK
        string attr_key
        string attr_value
    }
    sessions {
        string id PK "opaque token hash"
        uuid user_id FK
        uuid tenant_id FK
        json scope_versions "per-scope grant-set version"
        timestamp expires_at
    }
    delegations {
        uuid id PK
        string session_id FK
        string actor "agent:run_8812"
        json grants "server-derived downscope"
        int budget_cents
        timestamp expires_at
    }
```

Notes on the shape:

- `object_acl.principal` is polymorphic — `u_alice`, `g_eng-team`, `link_9fj2`, or the literal `public` — which is what lets one table serve users, groups, share links, and public access without four code paths.
- `object_acl.origin` records *why* the entry exists (`owner`, `invite`, `inherited:folder_7`, `fork_of:r_9`), which is what makes the access-review UI ("why can Bob see this?") possible. Auditors ask this question; design for it now.
- `user_permissions` intentionally holds both role-derived and ad-hoc grants — as in the source design — so grant-set derivation is one query, and so an ad-hoc grant and a role grant are indistinguishable at decision time.
- `objects` is a thin index over per-capability tables (repls, deployments, secrets), carrying only the fields the PDP needs. Capabilities own their own storage; the PDP never reaches into it.

---

## Part 4 — Deep dives

### D1 — List and search authorization (the hardest part)

Point checks are easy. Lists are where authorization systems actually fail, and it's the deep dive worth spending the most time on.

**The trap: post-filtering.** Fetch a page of 50 rows, drop the ones the user can't see, return 31. This is wrong three ways: pagination breaks (page sizes vary, cursors skip rows, "next page" can loop), the count is wrong, and it leaks existence through timing and count deltas. **Never post-filter a paginated list.** State this plainly.

**The fix: push authorization into the query as a filter.** Four cases, in order of how often they hit:

**Case A — wildcard in scope (~90% of traffic).** The subject holds `workspace/repl/*:read` in scope `t_acme`. The filter is just the tenancy/scope filter you were already applying: `WHERE tenant_id = ? AND scope_id IN (?)`. No extra work at all. This is why wildcard grants are worth optimizing for: most real users are ordinary members of one workspace.

**Case B — bounded ID set (< ~500 ids).** Expand the selector and push it down: `AND id IN (...)` or an OpenSearch `terms` filter. Cheap, exact.

**Case C — rule grants (`#owner`, `#collaborator`) and object-side ACLs.** The set is unbounded and lives on the object. Two mechanisms, used together:

1. **Rule → predicate.** `#owner` compiles to `AND owner_id = :sub`. Free, exact, and indexed. Any rule selector that maps to an indexed column on the object should be compiled, not enumerated.
2. **Index-time principal denormalization** for anything graph-shaped. Every searchable object carries a materialized array of principals who can read it:

   ```jsonc
   {
     "id": "r_123",
     "tenant_id": "t_acme",
     "scope_id": "w_eng",
     "title": "billing-service",
     "visible_to": ["u_alice", "g_eng-team", "role:w_eng/ADMIN", "public"]
   }
   ```

   Query filter becomes `visible_to IN (u_bob, g_eng-team, g_oncall, role:w_eng/MEMBER, public)` — the caller's principal set, which is small (p99 < 50 entries) and already in the session. This is the standard Zanzibar/Slack-style reverse index, and it's what makes "search 200M repls" tractable.

   Costs, stated honestly: (a) an ACL change triggers reindexing of affected objects — bounded per object, but a group membership change fans out to every object the group can see, so groups need a *group-id* entry (as above) rather than expanding members at index time; that keeps fan-out at O(1) for membership changes and only folder/ACL changes fan out; (b) the index is eventually consistent, typically 100 ms–2 s.

3. **Read-your-writes overlay.** For the consistency gap: after a mutation, write a short-lived (`30 s`) per-subject overlay of recently-changed object ids into Redis, and merge it into the result at query time (union for grants, subtract for revokes). Alternatively adopt a Zanzibar-style consistency token (`zookie`) that the client echoes so the query can require an index at least as fresh as the write. Overlay is simpler; the token is more correct. **Revocations must never rely on the eventual path** — a removed collaborator seeing one more page of results is a real incident, so revocation writes the subtract-overlay synchronously and reindexes async.

**Case D — deny/exclusion selectors.** Compile to `AND id NOT IN (...)`, always applied *after* the allow filters, matching the pipeline's deny precedence. Keep exclusion lists bounded (cap 100); a customer needing thousands of exclusions actually needs a differently shaped grant, and the API should tell them so.

**Counts, cursors, and existence.** Return `has_more` rather than exact totals on authorized lists (an exact count over a filtered set is expensive and leaks). Use keyset pagination on `(sort_key, id)` so the authorized filter composes with the cursor. And return `404` rather than `403` when the subject lacks `read` — a `403` confirms the object exists, which is an enumeration oracle on a platform with guessable ids. Use `403` only when the subject can read but not perform the verb.

### D2 — Grant explosion

The source design flags "grant payload size explosion" as a medium risk. On this platform it is the *default* outcome unless designed against — a user with 4,000 repls and a naive "one grant per owned object" materializer produces a 16,000-entry grant set, an 800 KB session value, and a Redis hot key.

Defenses, in order of leverage:

1. **Rule selectors** (`#owner`, `#collaborator`) — the primary fix. Ownership never enters the grant set at all.
2. **Object-side ACL for anything per-object.** A collaborator invite writes one row on the object, not a row in each invitee's grant set.
3. **Group principals.** Grant to `g_eng-team`, not to 200 users. Membership changes then cost O(1).
4. **Compaction on write.** `r_1:read, r_2:read, ..., r_500:read` where those are every repl in the scope → collapse to `*:read`. Run at materialization time, verify the compaction is *equivalent or narrower*, never wider.
5. **Hard caps with alerts.** Cap the grant set at 2,000 entries. Exceeding it is a modeling bug in the customer's configuration; page the account team and surface a warning in the admin UI rather than silently truncating. Silent truncation of a permission set is a security failure mode.
6. **Interning + compression.** Grant strings share prefixes heavily; intern `domain/collection` pairs and store selectors as a compact structure. Worth ~5–10x on p99 sets. Do this only after 1–5, because it trades legibility for bytes.

### D3 — Untrusted code: capability tokens

**This is the part a GRC design never has to solve, and the part most candidates miss.** The repl container runs code written by the user, or by an AI, or pasted off the internet. Anything readable inside that container is compromised by assumption.

Rules:

1. **Never inject the user's session token into the container.** `cat /proc/self/environ` is not an exploit. A session token in there is a full-account credential handed to arbitrary code.
2. **Mint a capability token per workspace session,** outside the sandbox, with exactly the authority the running program needs:

   ```jsonc
   {
     "typ": "cap",
     "sub": "u_alice",           // for audit; NOT for authority
     "aud": "workspace-api",     // audience-bound: useless against any other service
     "cnf": { "x5t#S256": "..." },  // bound to the container's SPIFFE identity (mTLS)
     "scope_id": "t_acme",
     "grants": [
       "workspace/repl/r_123:read",
       "workspace/repl/r_123:write",
       "data/secret/s_db_url,s_api_key:read",   // only the secrets this repl declares
       "data/database/db_r123:write"
     ],
     "exp": 1755400600            // 10 minutes
   }
   ```

3. **Renew outside the container's reach.** The supervisor process (outside the sandbox namespace) fetches renewals and passes them over a unix socket the workload reads on demand — so a stolen token expires in ≤10 minutes and cannot be self-renewed. Revocation is then "stop renewing", which is a control plane action with no distributed invalidation problem.
4. **The container is not a PEP.** It is a *subject*. Every privileged action it takes goes to a service that checks the capability token. In-container permission checks are advisory UX at best.
5. **Blob access via short-TTL signed URLs, per object.** Never a bucket-scoped credential; a bucket credential in a sandbox is a cross-tenant data breach one `ls` away.
6. **Secrets are grants too.** `data/secret/*:read` is the highest-value grant on the platform. Deployment-time secrets should be injected by the platform at process start rather than made fetchable, and access logged per fetch.

**Why this also solves the performance problem.** The IDE writes a file on every keystroke-ish event. Doing a PDP evaluation per websocket message would put millions of QPS on the decision path. Instead the authority is established **once** at connection setup, encoded in the capability token, and re-verified only at renewal. Authorization amortizes to roughly one decision per ten minutes per session instead of one per keystroke. Say this explicitly — it converts an impossible number into a trivial one, and it's the same trick as a database connection handshake.

### D4 — AI agents and delegated authority

The agent writes code, runs it, installs packages, edits files, opens deployments — as the user. This is a textbook confused-deputy setup, worsened by the agent's inputs (files, web content, package READMEs) being attacker-controllable.

The model:

- The agent run is a **delegation**, not an identity swap. The principal is `sub=u_alice, act=agent:run_8812`. Both appear in every audit record; you can always answer "did a human or the agent do this?"
- **The downscope is server-derived.** The agent requests a scope; the server computes `min(requested, user's actual grants, agent policy ceiling)` and stores it in the `delegations` table. The agent's own claims about its scope are never trusted — this is the whole ballgame for confused-deputy prevention.
- **Ceiling verbs the agent can never hold**, regardless of what the user holds:
  - `manage` on anything (an agent must not be able to grant access — a prompt injection that can grant access is a permanent compromise),
  - `billing/*:write`,
  - `org/member/*:write`,
  - `data/secret/*:read` (the agent gets *references* to secrets that the runtime resolves, never plaintext),
  - `deploy/deployment/[env=prod]:write` without an explicit, per-run human confirmation.
- **Budgeted and time-boxed.** Each run carries a compute/credit budget and a TTL; exhaustion revokes the delegation. This bounds the damage from a runaway loop as well as from an attack.
- **Human-in-the-loop for irreversible verbs.** Publishing to prod, deleting objects, rotating credentials, sending external requests to new hosts — confirm per run, not per session, and make the confirmation name the specific object.
- **Audit is the deliverable.** For each run: the delegation record, the decision log, the diff. Enterprise buyers will ask "what did the AI do in our repo last Tuesday" and the answer must be a query, not an investigation.

### D5 — Cache coherence and revocation

**Three tiers, each with an explicit staleness bound:**

| Tier | Contents | Staleness | Invalidation |
| --- | --- | --- | --- |
| In-process (per service instance) | Session record, grant set, object ACLs for the current request | ≤ 5 s | TTL + pub/sub broadcast |
| Redis | `sess:`, `gs:`, `gsver:`, `kill:` | ≈ 0 | Written on change |
| MySQL | source of truth | 0 | — |

**Soft revocation** (collaborator removed, role changed): write MySQL → recompute `gs:` → bump `gsver:` → publish invalidation on a fanout channel. In-process caches drop the key on receipt; the 5 s TTL is the backstop if the message is lost. p99 < 1 s, hard bound 5 s.

**Hard revocation** (offboarding, compromised token, abuse) needs more than cache invalidation, because authority has already been *handed out*:

1. Write `kill:{sub} = now` — every session hydrate with `auth_time < kill` returns 401.
2. Delete the user's sessions from Redis and mark them revoked in MySQL.
3. Publish a `principal.revoked` event; websocket gateways close that subject's connections by index.
4. The capability-token broker stops renewing; workspace supervisors terminate containers for that subject within one renewal interval (≤10 min, or immediately on the event — belt and suspenders).
5. Signed blob URLs already issued cannot be recalled; keep their TTL ≤ 5 minutes so the exposure window is bounded by design. Rotate the signing key for a confirmed credential compromise.
6. Revoke per-repl DB credentials at the proxy.
7. Write a subtract-overlay so search results stop including the revoked objects *before* the reindex lands.

State the SLA and the residual window plainly: **new requests deny in < 1 s; in-flight sessions and containers terminate in < 30 s; already-issued signed URLs expire in ≤ 5 min.** An interviewer wants to hear that you know authority you already handed out cannot be un-handed, only expired — so its TTL is a design parameter.

**The "new enemy" problem.** Alice removes Bob from a repl, then adds a secret to it. If the reindex or the cache invalidation is reordered relative to the write, Bob can read the secret. This is why revocations propagate synchronously on the read path (overlay + `gsver` bump before the mutation returns) while grants may be eventual. Order matters, and it's asymmetric.

### D6 — Public objects, forks, and share links

- **Public read** is an object-side property (`visibility = public`), evaluated at step 4c. Anonymous requests get a principal set of exactly `["public"]` — the same code path, no `if (!user)` special case. Public objects still carry a tenant id, and public *read* never implies public *execute*.
- **Share links** are principals (`link_9fj2`) in `object_acl` with a TTL, an optional password, a verb (usually `read`), and a revocation flag. Treat the link token as a bearer credential: hash at rest, log usage, expire it, allow one-click revoke. A link is authority; it deserves the same lifecycle rigor as a token.
- **Forking** copies content but **never copies the ACL.** The fork's ACL is created fresh with the forker as owner. This sounds obvious and is a classic breach: inheriting the source ACL leaks the original collaborator list, and inheriting *grants* would let a fork carry authority into another scope. The fork records `origin: fork_of:r_9` for lineage, which is provenance, not permission.
- **Publish to the hub** is a distinct verb-object pair (`hub/template/@:write`) and a distinct review path, because "make this visible to the internet" is a different risk decision than "let my teammate edit it" — and because publishing a repl that contains secrets is the failure mode you must design against. Publishing scans for secret material and requires the publisher to hold `read` on everything being published.

### D7 — Conflict resolution and deny semantics

State the algorithm as a total order, because "most permissive wins" plus "exclusions win" is ambiguous and ambiguity here is exploitable:

```
1. tenancy violation        → DENY   (non-overridable)
2. platform deny            → DENY   (suspension, quarantine, legal hold, billing stop)
3. explicit deny            → DENY   (subject `~` exclusion, object block entry)
4. any allow                → ALLOW  (subject grant | object ACL | public | delegation)
5. otherwise                → DENY
```

Corollaries worth saying out loud:

- **Specificity does not beat deny.** `workspace/repl/r_9:write` does not defeat `workspace/repl/~r_9:write`. If you want an exception, narrow the deny.
- **Additivity within allows.** `repl/*:read` + `repl/r_9:write` = read all, write `r_9`. Allows union; they never subtract.
- **Verbs never imply one another.** Operations compose them.
- **Every deny has a reason code** (`tenancy_violation`, `platform_deny`, `explicit_deny`, `no_matching_grant`, `scope_required`) surfaced in the API response and the decision log. Undebuggable permission systems get worked around, and the workarounds are always over-broad grants.
- **Determinism:** the same inputs must always produce the same decision, and the deciding rule id is recorded. If a decision depends on evaluation order within a tier, the model is wrong.

---

## Part 5 — Failure modes and degradation

| Failure | Behavior | Rationale |
| --- | --- | --- |
| Redis unavailable | Fall back to MySQL with a circuit breaker + per-instance request cap. If MySQL is also degraded: serve `read` from the last-known in-process grant set for ≤60 s; **fail closed for `write`, `execute`, `manage`** | Asymmetric risk. A stale read is a bad day; a stale write authorization is a breach |
| MySQL primary down | Serve from replicas (read-only). Permission *changes* fail loudly; existing sessions continue | Revocation must not silently no-op — if a revoke cannot be durably recorded, it must error |
| Object ACL store down | Deny object-side allows; subject-side grants still function | Degrades to "org members can work, per-object sharing is paused" |
| Search index stale/behind | Serve with the overlay; if lag > 30 s, disable the `visible_to` fast path and fall back to the exact (slower) authorized query, shedding load if needed | Never widen results because the index is behind |
| Bad policy/role-template deploy | Policy bundles are versioned, signed, canaried to 1% for 10 min with a decision-divergence alarm, with instant rollback | The blast radius of a bad grant template is every user with that role |
| Grant set exceeds cap | Refuse to write the grant, alert, keep the previous set | Silent truncation of permissions is the worst possible outcome |
| Pub/sub invalidation storm (mass offboarding) | Coalesce by subject, jittered TTLs, single-flight recompute per key | Prevents a thundering herd on the grant materializer |
| Clock skew | Capability tokens carry ±60 s leeway; hard-revocation tombstones use server time only | Skew must never extend authority |
| PDP library bug | Kill switch reverts a specific endpoint to legacy checks; the switch itself is a static config, not a PDP-gated feature flag | Never make your escape hatch depend on the thing that's broken |

**Never fail open.** Not for reads, not "just in dev", not for a single endpoint under launch pressure. The one place I'd accept degradation is serving a *last-known-good* grant set for reads for a bounded window, and that is a deliberate, logged, time-boxed decision — not an exception path that silently allows.

---

## Part 6 — Rollout: how you ship this without an outage

The design is the easy half. This is the half that gets you hired.

**Phase 0 — Instrument (2–3 weeks).** Add a decision-logging shim at every existing authorization check. Log `(subject, object type, object id, verb, legacy decision, endpoint)`. You now have a corpus of real production decisions — the ground truth every later phase is graded against. You also discover the checks nobody knew existed.

**Phase 1 — Model and backfill (4–6 weeks).** Ship the grant grammar, the PDP library, the grant store, and a materializer that maps every existing role to grant templates. Backfill `user_permissions` from existing roles and ownership. Nothing enforces yet. Run the reconciliation job from day one so drift bugs surface while they're harmless.

**Phase 2 — Shadow mode (4+ weeks, the critical phase).** Compute the PBAC decision alongside the legacy decision on every request. Enforce the legacy answer; log both. Build a divergence dashboard sliced by endpoint, role, and tenant:

- `PBAC deny / legacy allow` → **a would-be outage.** Must reach ~zero before enforcing; every instance is a missing grant in the mapping.
- `PBAC allow / legacy deny` → **a would-be vulnerability, or a legacy bug.** Each one triaged individually. Some will be legacy bugs you're fixing; do not assume that.

Exit criteria, quantitative and stated in advance: 14 consecutive days with zero unexplained `PBAC deny / legacy allow` across the top 50 endpoints by volume, all remaining divergences individually classified, and ≥99% of production decision volume covered by shadow evaluation. Replay the Phase-0 corpus against each new PDP build in CI as a regression suite.

**Phase 3 — Enforce, gradually (6–8 weeks).** Per-endpoint enforcement flags, ordered by blast radius: read endpoints first, then non-destructive writes, then destructive/`manage`/billing. Cohort order: internal staff → free tier → small teams → enterprise. Each step bakes 48 hours. Watch 403 rate, support ticket volume, and the divergence dashboard. Any anomaly flips one endpoint's flag back, not the whole system.

**Phase 4 — Delete the legacy path (4 weeks).** This phase is non-optional and is where most migrations stall. Two authorization systems is worse than either alone: reviewers can't tell which one governs, and the dead one accumulates drift until someone re-enables it. Add a CI check that fails on any new repository access outside a facade, and on any new role-string comparison.

**Phase 5 — Expose the product surface.** Custom roles, per-object sharing UI, access-review reports ("who can read this repl and why" — the `origin` column pays off), audit log export, SCIM-driven group grants. This is the phase the customers in the prompt actually asked for; everything before it was infrastructure.

**On the "dual-mode" risk in the source design.** It lists dual-mode (RBAC + PBAC) versus PBAC-only with on-demand backfill. Dual-mode is right for the *migration*, and dangerous as a *destination*. Set the deletion date in Phase 0, before anyone is tired.

---

## Part 7 — Testing, observability, audit

**Testing**

- **Unit tests on the algebra**: selector matching, precedence, scope gating. Property-based tests are worth the setup here — for example, *adding a grant never removes an allow*, *a deny is never overridden*, and *compaction never widens a grant set*. These invariants are checkable with generated inputs and catch the subtle bugs a table of examples won't.
- **Golden decision corpus**: the Phase-0 production log, replayed on every PDP change. Any diff must be explained in the PR.
- **Per-endpoint authorization tests** as a CI requirement: every mutating endpoint has at least one test asserting a 403 for a principal lacking the grant. A new endpoint without one fails the build. This is the single highest-leverage process control in the whole system.
- **Red-team suite**: IDOR sweeps across tenants, fork-ACL leakage, share-link replay after revoke, capability-token reuse against the wrong audience, agent privilege escalation via prompt injection, enumeration via 403-vs-404 timing.
- **Load test the cold path** — a mass cache eviction is the realistic outage, and it's the one nobody tests.

**Observability**

- Decision logs: `ts, trace_id, sub, act, scope, tenant, object, verb, decision, rule_id, latency_us, path (cache|redis|db)`. Sampled at 100% for denies and `manage`, ~1% for allows (volume), 100% for anything touching secrets or billing.
- Dashboards: decision latency by path; deny rate by reason code by endpoint (a spike in `no_matching_grant` after a deploy is a broken grant template); cache hit ratio; grant-set size distribution (p99 creeping up predicts the explosion in D2); revocation propagation lag; index staleness.
- Alerts: any `tenancy_violation` at all (should be identically zero — a nonzero rate is an incident, not a metric); deny-rate step change; reconciliation drift; grant-set cap breach; policy canary divergence.

**Audit**

- Every permission *change* is an event: who granted what to whom, on what object, when, why (ticket/justification for elevated verbs), and when it expires.
- Immutable, append-only, exportable — SOC 2 and ISO 27001 auditors will ask for it, and enterprise deals stall without it.
- Access reviews: "who can access object X and why" and "what can principal Y access", both answerable as queries. The `origin` field makes the first one possible; `getAllowedIds`-style expansion makes the second.
- Break-glass access is dual-logged, time-boxed, and notified to the customer — ideally requiring a second approver.

---

## Part 8 — Trade-offs, cut lines, and what breaks at 10x

**Trade-offs I'd defend**

| Choice | Cost accepted | Why it's worth it |
| --- | --- | --- |
| Opaque sessions over JWTs | A store on the hot path | Instant revocation; unbounded grant size. Both are requirements, not preferences |
| Two-sided evaluation | Two input sources per decision | The only model that handles both 200M objects and anonymous readers |
| Orthogonal verbs | More grants to write; UX must bundle them | Enterprise asks ("manage without read") are inexpressible otherwise |
| Facade-level enforcement | Internal reads are unchecked within an operation | Checks stay nameable and reviewable; ORM-level checks are unreviewable |
| Grants as strings | Parsing cost; needs a strict grammar | Greppable, diffable, auditable, printable in a UI. Legibility is a security property |
| Deny always wins | Cannot express "deny except X" directly | Removes an entire class of exploitable ambiguity |

**What I'd cut from v1**

- Attribute selectors (`[env=prod]`) — ship after the core is stable, since they require indexed, stable attributes.
- Nested workspace hierarchies — the source design makes this call too, and it's right: flat scopes first, hierarchy when a customer actually needs it. Hierarchy is easy to add and impossible to remove.
- Customer-authored custom roles — system role templates first.
- Time-bounded grants and approval workflows — valuable, not load-bearing.

**What breaks at 10x**

- **Redis as one cluster** → shard by subject; grant sets are perfectly partitionable by `sub`.
- **The materializer** becomes the bottleneck during mass changes (SCIM syncing a 50k-person org) → move to an event-driven, partitioned worker with per-subject coalescing.
- **The search reverse-index fan-out** on group changes → the group-principal indirection above keeps this O(1); if folder inheritance deepens, cap depth or materialize closure sets.
- **The decision log** becomes the largest data stream in the company → sample allows aggressively, keep denies at 100%, tier to cold storage after 30 days with a 1-year retention floor for compliance.
- **Policy authoring by customers** turns the PDP into a multi-tenant policy engine with untrusted input → resource limits and static validation per tenant bundle before it ever ships.

---

## Part 9 — Follow-up questions with model answers

**Q1. A team admin removes a contractor who has an open IDE session and a running container. Walk me through the next 30 seconds.**
Write the revocation to MySQL; recompute and bump `gs:`/`gsver:`; write `kill:{sub}` if this is a full offboard; publish `principal.revoked`. New API requests deny within ~1 s (pub/sub) and ≤5 s worst case (TTL). The websocket gateway closes that subject's connections off the event. The capability broker stops renewing, so the container loses authority at the next renewal (≤10 min) and the supervisor terminates it immediately on the event. Signed blob URLs already issued remain valid until expiry — which is why they're ≤5 min. Per-repl DB credentials are revoked at the proxy. A subtract-overlay lands synchronously so search stops returning those objects before the reindex. **The residual exposure is: ≤5 min of pre-signed blob URLs.** Naming the residual window rather than claiming "instant everywhere" is the answer being tested here.

**Q2. Why not just use OpenFGA or SpiceDB for all of it?**
For the object side, seriously consider it — the relationship graph (owner, collaborator, folder inheritance, group membership) is exactly Zanzibar's problem, and you get consistency tokens and a battle-tested check API. What it handles less naturally is the role-derived, scope-wide authority half: "every auditor reads every repl in this tenant" is one grant string in the PBAC model and a wide fan-out in a relationship graph. So: relationship store for object-side ACLs behind the same PDP interface, grant strings for subject-side scope authority, one decision pipeline over both. Also weigh the operational cost — a new stateful system on the critical path of every request needs its own 99.99% story.

**Q3. How do you paginate a list of 10M repls where the user's access comes from rules and ACLs?**
Never post-filter. Compile the authorization into the query: wildcard grants become the scope filter (the common case, no extra cost); `#owner` becomes `owner_id = :sub`; ACL-derived access uses a materialized `visible_to` principal array in the search index filtered against the caller's principal set; exclusions become `NOT IN` applied last. Paginate with a keyset cursor on `(sort_key, id)` so the filter composes with the cursor. Return `has_more` instead of an exact count. Cover index staleness with a short-lived read-your-writes overlay, and apply revocations to the overlay synchronously.

**Q4. A customer's grant set hits 50,000 entries. What went wrong and what do you do?**
Something materialized per-object grants — most likely ownership or a bulk share expanded into individual rows. Immediate: the cap refuses the write and alerts, so the session doesn't blow up. Fix: convert to a rule selector (`#owner`) or move the per-object grants to the object-side ACL; convert per-user grants to a group principal; compact contiguous sets to wildcards where provably equivalent-or-narrower. Then add the guardrail that would have caught it — an alert on grant-set p99 growth, and a materializer rule that refuses to emit more than N specific-id grants for one collection.

**Q5. How do you stop code in repl A from reaching repl B?**
Its capability token only names repl A, is audience-bound to the workspace API, and is bound to the container's workload identity, so replay elsewhere fails. The workspace API re-checks the token against the object on every call — the container is a subject, never a PEP. Storage access is per-object signed URLs, never bucket credentials. The DB proxy issues a credential for repl A's database only. Network egress policy is a separate layer and still applies. Defense in depth: even a full container compromise yields authority over exactly repl A for ≤10 minutes.

**Q6. Alice shares a repl with Bob. Bob refreshes and doesn't see it. What's happening and how do you fix it?**
The object-side ACL write landed, but Bob's read path went through a stale index or a cached grant set. Fixes: bump the object's index version and reindex async; for the gap, Bob's dashboard query merges a per-subject "recently granted" overlay (30 s TTL) written synchronously by the share operation; and Bob's in-process cache drops on the pub/sub invalidation. Grants may be eventual (a few seconds late is a UX wrinkle); **revocations must not be** — those propagate synchronously before the mutation returns.

**Q7. How do you test that this is correct?**
Property-based tests on the algebra's invariants; a golden corpus of real production decisions replayed on every PDP change; a CI rule requiring a 403 test per mutating endpoint; a red-team suite for IDOR, fork-ACL leakage, share-link replay, capability-token misuse, and agent escalation; shadow-mode divergence in production before enforcement. And a load test of the *cold* path, because the realistic outage is a mass cache eviction, not a slow decision.

**Q8. A customer wants "only repls tagged `pci` can be edited by the compliance team."**
That's the attribute selector: `workspace/repl/[tag=pci]:write`. Requirements before shipping it: the attribute must be indexed (so list queries can push the filter down), and changing it must itself require a permission (`workspace/repl/{id}:manage`) — otherwise anyone with `write` can retag an object into or out of a permission set, which is privilege escalation via metadata. Tag changes are audited. This is why attributes are v2, not v1.

**Q9. What's the blast radius of a bad policy push, and how do you bound it?**
Worst case a role template gains a wildcard and thousands of users get authority they shouldn't — with no error, no 403 spike, and nothing to alert on, since over-permissioning is silent. Bounds: role templates are versioned, signed, code-reviewed with a mandatory security reviewer, canaried to 1% for 10 minutes with a decision-divergence alarm comparing allow-rate against the previous version, and instantly rollbackable. Plus a nightly job that diffs effective permissions per role against the last approved snapshot and alerts on widening. **Alert on grants that widen, not just on denies** — the dangerous direction of a permissions bug is the one that doesn't page you.

**Q10. Where does authentication end and authorization begin?**
Authentication establishes `sub` and `auth_time` and the assurance level (`amr`). Authorization consumes those. They connect at exactly two points: step-up (`manage` on billing or secrets may require a recent MFA — a grant check that reads `auth_time`/`amr`), and hard revocation (`kill:{sub}` is written by identity lifecycle, read by the PDP). Keeping the interface that thin is what lets you swap SSO providers without touching the permission model.

**Q11. Why 404 instead of 403 for objects a user cannot read?**
A 403 confirms the object exists. With sequential or guessable ids that's an enumeration oracle, letting an attacker map a tenant's object space and often infer names from timing or error shape. Return 404 when the subject lacks `read`; return 403 only when they can read but not perform the verb. Be consistent, including in timing — an early-return 404 that's 10 ms faster than a real one leaks the same bit.

**Q12. The PDP adds 2 ms p99 to every request. Product wants it gone. What do you cut?**
Nothing in the decision — it's already microseconds. The 2 ms is input fetching, so attack that: raise the in-process cache TTL (trading revocation latency, so keep the pub/sub path and quantify the new bound), batch object-ACL fetches per request (one round trip, not N), colocate Redis with the services, and push more decisions to connection-establishment time (the capability-token trick from D3) so per-operation cost disappears entirely. If it's still 2 ms, the honest answer is that 2 ms is the correct price and the conversation should be about which endpoints are latency-critical enough to warrant a warm-cache path.

---

## Part 10 — Signals and red flags

**Strong signals**

- States default-deny and the read/write asymmetry unprompted.
- Separates tenancy isolation from permissions, and makes tenancy non-overridable.
- Recognizes that subject-side grants alone cannot express public objects or 200M-object ownership — arrives at two-sided evaluation from cardinality, not from having memorized Zanzibar.
- Knows post-filtering breaks pagination and can design the push-down.
- Refuses to put a long-lived credential in the sandbox; reaches for short-lived, audience-bound capabilities.
- Gives a revocation SLA *and* names the residual exposure window instead of claiming instant.
- Has a real migration plan with a quantitative shadow-mode exit criterion and a deletion phase for the legacy path.
- Notices the deny-precedence ambiguity in a spec handed to them.

**Red flags**

- All grants in a JWT, revocation "solved" by short expiry, with no discussion of the window.
- Post-filters a paginated list.
- `manage` implies `write` implies `read` "because it's simpler" without acknowledging what that makes inexpressible.
- Enforcement scattered across controllers, or pushed into the ORM, with no facade boundary.
- "Super admin bypasses everything" as a design feature.
- Caches *decisions* keyed by (subject, object, verb) without confronting the key-space explosion or invalidation.
- Big-bang cutover, or a dual-mode design with no deletion date.
- Never says "default deny."
- Treats the AI agent as the user with no downscoping, no ceiling verbs, and no actor chain in the audit log.

---

## Appendix A — Grant grammar (EBNF)

```ebnf
grant       = domain "/" collection "/" selector ":" verb ;

domain      = ident ;
collection  = ident ;
verb        = "read" | "write" | "execute" | "manage" ;

selector    = wildcard | collection_op | rule | attribute | exclusion | id_set ;
wildcard    = "*" ;
collection_op = "@" ;
rule        = "#" ident ;                        (* #owner, #collaborator, #assignee *)
attribute   = "[" ident "=" value "]" ;          (* v2 *)
exclusion   = "~" id_set ;                       (* compiles to a DENY rule *)
id_set      = id { "," id } ;                    (* max 100 ids per grant *)

ident       = alpha { alpha | digit | "-" | "_" } ;
id          = alnum { alnum | "-" | "_" } ;
value       = alnum { alnum | "-" | "_" | "." } ;
```

Constraints enforced by the parser (reject, never coerce):

- Unknown `domain`/`collection` → reject at write time against the registry. A typo'd grant that silently never matches is a support ticket you cannot debug.
- `@` is only valid with `write` (create) or `manage` (bulk administration).
- `~` is only valid with a non-empty `id_set` and produces a deny rule, never an allow.
- Grants are canonicalized (ids sorted, whitespace stripped) before storage so comparison and dedup are exact.

## Appendix B — Schema DDL

```sql
CREATE TABLE scopes (
  id          BINARY(16) PRIMARY KEY,
  tenant_id   BINARY(16)   NOT NULL,
  parent_id   BINARY(16)   NULL,
  kind        ENUM('personal','workspace') NOT NULL,
  path        VARCHAR(512) NOT NULL,          -- materialized ancestry, '/t1/w2/w7'
  name        VARCHAR(255) NOT NULL,
  created_at  TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
  KEY ix_tenant (tenant_id),
  KEY ix_path   (path(191))
);

CREATE TABLE user_permissions (
  id          BIGINT UNSIGNED PRIMARY KEY AUTO_INCREMENT,
  user_id     BINARY(16)   NOT NULL,
  scope_id    BINARY(16)   NOT NULL,
  grant_str   VARCHAR(255) NOT NULL,
  role_id     BINARY(16)   NULL,              -- NULL => ad-hoc grant
  source_type VARCHAR(32)  NULL,              -- 'ownership' | 'invite' | 'scim' | ...
  source_id   VARCHAR(64)  NULL,
  granted_by  BINARY(16)   NULL,
  justification VARCHAR(512) NULL,            -- required for elevated verbs
  expires_at  TIMESTAMP    NULL,
  revoked_at  TIMESTAMP    NULL,
  created_at  TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
  KEY ix_lookup (user_id, scope_id, revoked_at),
  KEY ix_expiry (expires_at)
);

CREATE TABLE object_acl (
  id          BIGINT UNSIGNED PRIMARY KEY AUTO_INCREMENT,
  object_id   VARCHAR(64)  NOT NULL,          -- 'r_123'
  collection  VARCHAR(32)  NOT NULL,
  principal   VARCHAR(64)  NOT NULL,          -- 'u_x' | 'g_y' | 'link_z' | 'public'
  verb        ENUM('read','write','execute','manage') NOT NULL,
  origin      VARCHAR(64)  NOT NULL,          -- 'owner' | 'invite' | 'inherited:f_7'
  granted_by  BINARY(16)   NULL,
  expires_at  TIMESTAMP    NULL,
  created_at  TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_entry (object_id, principal, verb),
  KEY ix_principal (principal, collection),   -- "what can this principal reach"
  KEY ix_object (object_id)                   -- "who can reach this object"
);

CREATE TABLE delegations (                    -- agent / on-behalf-of runs
  id          BINARY(16) PRIMARY KEY,
  session_id  VARCHAR(64)  NOT NULL,
  subject     BINARY(16)   NOT NULL,
  actor       VARCHAR(64)  NOT NULL,          -- 'agent:run_8812'
  scope_id    BINARY(16)   NOT NULL,
  grants      JSON         NOT NULL,          -- server-derived downscope
  budget_cents INT         NOT NULL,
  spent_cents  INT         NOT NULL DEFAULT 0,
  expires_at  TIMESTAMP    NOT NULL,
  revoked_at  TIMESTAMP    NULL,
  KEY ix_session (session_id, revoked_at)
);
```

## Appendix C — What carried over from the GRC design, and what broke

| Source decision | Verdict for a dev platform | Reasoning |
| --- | --- | --- |
| Grant format `domain/collection/match:permission` | **Carried over**, extended with rule (`#owner`) and attribute (`[k=v]`) selectors | The string format is legible, greppable, auditable. Enumerated selectors alone cannot survive 200M objects |
| Opaque session tokens over JWTs | **Carried over** | Instant revocation matters even more when credentials sit near untrusted code |
| Redis fast path, MySQL durable backing | **Carried over** | Right shape. Add the in-process tier and an explicit staleness bound per tier |
| Grants stored *inside* each session record, updated by looping over sessions | **Changed** — grant sets are separate, versioned, and referenced by sessions | O(1) writes per permission change instead of O(sessions); removes a race |
| One session = one organizational unit | **Changed** — multi-scope session, per-scope grant buckets, mandatory explicit scope on writes | A cross-workspace dashboard is table stakes here; "log in twice" isn't shippable. The property worth keeping (no ambiguity on writes) is preserved |
| Verbs: `read` / `write` / `manage`, explicitly non-hierarchical | **Carried over**, plus `execute` | Running code spends money and touches secrets; it deserves its own verb. Non-hierarchy is right and should be paired with operation-level grant *sets* so the UX stays sane |
| Enforcement at facade operations | **Carried over** | The strongest call in the source design. Internal reads covered by the entry-point check, explicitly named `internal.*` methods |
| `AsyncLocalStorage` context, static SDK, `AuthzSDK.run()` in tests | **Carried over** | Removes ctx-passing boilerplate and makes tests trivial |
| Decorator for simple cases, inline SDK for fetched-data cases | **Carried over** | The 4-step pattern (check args → fetch → check data → proceed) generalizes cleanly |
| "Allows override denies" *and* "exclusions override inclusions" | **Fixed** — deny always wins, in a single total order | The two statements contradict. Deny precedence is required for offboarding, quarantine, legal hold, and billing stops |
| Subject-side grant list as the only authority source | **Fixed** — two-sided evaluation (subject grants + object ACL) | Cannot otherwise express public objects, anonymous readers, or per-object collaborator lists at this cardinality |
| Super admin as a bypass flag | **Fixed** — break-glass with time-boxed, audited, customer-visible federation grants | A permanent bypass flag is a standing breach waiting for a phished support account |
| Grant payload explosion listed as a "medium" risk | **Raised to a primary design constraint** | On this platform it's the default outcome; rule selectors and object-side ACLs are the structural answer, not compression |
| List endpoints: "Option B — fetch all, then filter to accessible ids" | **Fixed** — push authorization into the query | Post-filtering breaks pagination and counts, and does not scale past a page |
| Tenancy as an implicit constraint on grants | **Elevated** to a separate, non-overridable pipeline stage | Tenancy leaks are the highest-severity failure in a multi-tenant system and must not be expressible as a permission |
| No OU hierarchy in initial rollout | **Carried over** | Correct instinct. Flat scopes first; hierarchy is easy to add and impossible to remove |
| Dual-mode (RBAC + PBAC) during migration | **Carried over as a phase, not a destination** | Ship it with a deletion date set before the migration starts |
