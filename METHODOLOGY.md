# Methodology

`TLP:CLEAR` · ICD-203 · `github.com/yankywilson`

---

## 1. Independent-verification framing

Acronis TRU published this campaign (*"Mustang Panda targets India's government and energy sectors with ZOHOMURK and MINIRECON"*) on **~30 June 2026**. The analysis in this repository was performed **independently, ~2–5 July 2026**, and the analyst **was not aware of the Acronis report at the time of analysis**.

Consequently:

- **`CORROBORATED`** — a finding reached here **independently** that also appears in Acronis's reporting. This is independent verification of their published result, not a citation of it. The overlap strengthens confidence; it does not mean the finding was copied.
- **`NOVEL`** — a finding **not present** in Acronis's reporting (or any public source located during a later deep-research pass). First-party to this analysis.
- **`PUBLISHED`** — background context taken from prior public reporting and used as scaffolding (e.g., the Toneshell lineage, Hive0154 infrastructure).
- **`EXCLUDED`** — a lead investigated and ruled out (see [`CORRECTIONS_LOG.md`](CORRECTIONS_LOG.md)).

Attribution is capped at **MODERATE** wherever it rests on Acronis as the single primary vendor. The one place this analysis exceeds single-vendor confidence is the **two-build / one-operator** finding, which is carried by first-party author-marker linkage (below), independent of Acronis.

---

## 2. Evidence tiers (estimative discipline)

Every claim in the technical docs carries a tier so a reader can weigh it:

| Tier | Meaning |
|---|---|
| **VERIFIED** | Reproduced by the analyst across ≥2 independent methods (e.g., static strings **and** on-wire decrypt). |
| **CORROBORATED** | Supported by a second source or method, including independent overlap with Acronis. |
| **PUBLISHED** | From prior public reporting; not independently reproduced here. |
| **NEEDS-FLARE** | Memory- or sandbox-derived lead not yet reproduced on FLARE-VM. Treated as a lead, not a conclusion. |

Division of labour: all binary-analysis tooling (Ghidra, FLOSS, DIE, CAPA) was run by the analyst on an isolated **FLARE-VM**; samples were never executed in the drafting environment. Passive/static first; dynamic evidence came from analyst-generated sandbox artifacts (Triage, Joe Sandbox) and packet captures.

---

## 3. Attribution logic

- **Actor** — Mustang Panda, **MODERATE** (single primary vendor + technique/lineage corroboration). Carried by: signed-binary DLL sideloading, Toneshell-derived MINIRECON, India/Taiwan lure themes, the `RunOnece` build typo, and cloud-dead-drop tradecraft.
- **Two builds → one operator** — the two `ctxmui.dll` builds use **different Zoho accounts** (distinct client_id / secret / refresh_token / folder namespaces). Account infrastructure differing is **neutral** on operator identity. The same-operator link is carried by shared **author/toolchain markers**: internal name `Project5.dll`, the PDB keyboard-mash string, the `RunOnece` typo, and an identical fake-UA set. Assessed **same operator, compartmentalized C2 accounts.**
- **Cross-actor** — the Zoho WorkDrive dead-drop technique has a documented precedent in **APT37 / RESTLEAF** tooling. This is **technique convergence, not an operator bridge** — recorded as context, not attribution.

---

## 4. Credential handling & GitHub secret-scanning (read before you fork)

Two operator Zoho OAuth accounts were recovered. Handling in this repo:

- **Published** (as attribution anchors, low risk): the two `client_id` values and the WorkDrive folder IDs. A client_id is an application identifier, not an authenticator.
- **Withheld** (never committed): both `client_secret` and both `refresh_token` values. They live only in a private, `.gitignore`-excluded file for a coordinated takedown with **Zoho Trust & Safety** and **CERT-In**.

**Why the secrets stay out of git — in detail:**

- **GitHub push protection** inspects commit *contents at push time*. Provider secret patterns (including Zoho OAuth `client_secret` / refresh-token shapes registered under the GitHub secret-scanning partner program) can cause the **push itself to be blocked** until the secret is removed or explicitly bypassed. A bypass is logged.
- **Secret scanning** runs on public repos continuously and raises an **alert** on any historical commit containing a recognized pattern — meaning a secret pushed *once* and later deleted is still exposed in history and still flagged. Rewriting history (`filter-repo`) is then required, which is disruptive and often incomplete on forks/caches.
- **Partner notification** — for supported providers, a validated match triggers **automatic notification to the provider**, which may revoke or quarantine the credential. Even for a **dead** (`inactive_client`) token this is undesirable: it tips the operator, pollutes the takedown you actually want to run through Zoho on your terms, and can invalidate chain-of-custody for victim-log requests.
- **Validity is not the issue** — scanners flag on *pattern*, not on whether the token still works. Dead creds get flagged exactly like live ones.
- **Blast radius** — once in a public commit, a secret must be treated as compromised and rotated by the owner. Here the "owner" is the adversary, so publishing the secrets would (a) hand other researchers/actors the operator's tokens and (b) risk premature, uncoordinated interaction with the C2 account.

**Practice:** keep secrets in `private/` (git-ignored), defang anything quoted in prose, and route the full set only to Zoho + CERT-In through the takedown package. Client_ids and folder IDs are safe to publish and are the useful pivots anyway.
