# Strategic Intelligence

`TLP:CLEAR` · ICD-203 · Audience: leadership, CISO, strategic TI

---

## Bottom line up front

A China-nexus espionage actor (**Mustang Panda**) ran a **targeted intelligence-collection operation against the Indian government and hydropower sector** in June 2026, using **cloud services the victims already trust** (Zoho WorkDrive) as the command channel. The operation is **espionage, not disruption** — the tooling is built for stealthy remote access, reconnaissance, and data theft, not sabotage. Assessed **MODERATE** confidence on actor (single primary vendor; corroborated by lineage and tradecraft).

---

## Who

**Mustang Panda** — also tracked as **Earth Preta, TA416, RedDelta, Bronze President, Twill Typhoon, Stately Taurus.** A long-running China-aligned espionage group active since at least 2012, historically targeting governments, NGOs, think tanks, and critical infrastructure across Asia, Europe, and the Americas, with sustained interest in **India** and **Taiwan-related** matters. `PUBLISHED`

## Why (assessed intent)

- **Geopolitical collection.** Lure themes tie to **India–Taiwan cooperation (a defense/MOU nexus)** and **India's hydropower planning**. Both are consistent with Chinese strategic interest in India's critical infrastructure and its external defense relationships. `CORROBORATED`
- **Continuity of a pattern.** This fits a multi-year China-nexus focus on Indian infrastructure (e.g., the 2021 RedEcho grid-targeting with ShadowPad; a 2026 LOTUSLITE banking-sector campaign) and the group's repeated abuse of trusted cloud services for exfiltration. `PUBLISHED`

## What makes it strategically notable

- **Trusted-cloud C2.** ZOHOMURK turns **Zoho WorkDrive** — a platform widely used inside Indian government and enterprise — into the adversary's own infrastructure. There is no attacker-owned domain or IP to block; the traffic blends into normal SaaS usage. This defeats domain/IP reputation and most egress filtering. `NOVEL` (this implant) / technique-convergence with APT37 RESTLEAF `PUBLISHED`
- **No patch to apply.** The defense is **detecting the delivery** (signed-binary sideloading) and **the cloud abuse** (OAuth token usage from non-browser processes) — an operational, behavioural problem, not a vulnerability to remediate.
- **Compartmentalized operator.** The operator ran **two separate Zoho C2 accounts** for two implant builds — resilience tradecraft so one takedown does not burn the other. `NOVEL`

## So what (risk to an organization)

Any government body, energy/utility operator, or enterprise that uses Zoho products — especially those tied to cross-border dealings likely to interest Beijing — should treat **geopolitical-themed archives** and **OAuth/cloud-API calls from non-browser processes** as high-priority signals. A compromise here is a **long-dwell espionage foothold** on hosts used by senior administrative staff, not a smash-and-grab.

## Confidence & caveats

- Actor attribution: **MODERATE** — heavily dependent on a single primary vendor (Acronis TRU) for the campaign itself; independently verified at the sample/technique level here.
- The **live-then-dead** timeline (C2 active during the published 12–22 June window; both OAuth clients `inactive_client` by our 2–5 July detonations) is first-party. Public confirmation of a Zoho takedown was **not** found — treat the deactivation as observed, not publicly corroborated. `NOVEL`
