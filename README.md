# ZOHOMURK / MINIRECON — Mustang Panda Toolkit Analysis

**Defensive CTI teardown of a June-2026 Mustang Panda (Earth Preta / TA416 / RedDelta / Bronze President / Twill Typhoon / Stately Taurus) operation against India's government and hydropower sectors.**

Reverse engineering · tiered intelligence (strategic / operational / tactical) · SOC defender guidance with Sigma, YARA, hunting, and IOCs.

`TLP:CLEAR` · ICD-203 estimative language · `github.com/yankywilson`

---

## TL;DR

A single Mustang Panda operator ran **two parallel campaigns** against India, delivered by spear-phishing ZIPs with hidden sideload DLLs:

- **SHARDLOADER** — a DLL-sideloading loader (via signed *Solid PDF Creator* and *Citrix pcl2bmp.exe*) that decrypts and launches one of two implants.
- **MINIRECON** — a Toneshell-derived implant beaconing over **WebSocket-over-HTTPS** (Campaign I).
- **ZOHOMURK** — a novel implant that abuses **Zoho WorkDrive** as a dead-drop C2 via **hardcoded OAuth credentials** (Campaign II).

This analysis independently reverse-engineered **two distinct ZOHOMURK `ctxmui.dll` builds**, recovered **both operator Zoho C2 accounts**, and **decrypted the live C2 exchange** to prove the accounts were **dead at detonation** (`inactive_client`).

> **Provenance / novelty framing.** Acronis TRU published this campaign on ~30 June 2026. This analysis was conducted **independently, ~4 days later, without knowledge of that report at the time.** Findings that overlap with Acronis were reached independently and are tagged **`CORROBORATED`** (independent verification); findings absent from Acronis's reporting are tagged **`NOVEL`**. See [`docs/METHODOLOGY.md`](docs/METHODOLOGY.md).

---

## Start here (by role)

| You are… | Read this |
|---|---|
| **Reverse engineer** | [`docs/reverse-engineering/`](docs/reverse-engineering/) — SHARDLOADER + both ZOHOMURK builds + MINIRECON + dynamic analysis |
| **Threat intel / analyst** | [`docs/intelligence/`](docs/intelligence/) — strategic → operational → tactical |
| **SOC / detection engineer** | [`docs/defenders/soc-defender-guide.md`](docs/defenders/soc-defender-guide.md) + [`detections/`](detections/) |
| **Incident responder** | [`docs/defenders/soc-defender-guide.md`](docs/defenders/soc-defender-guide.md) (IR playbook section) |
| **CISO / leadership** | [`docs/intelligence/strategic.md`](docs/intelligence/strategic.md) |
| **Anyone touching IOCs** | [`iocs/iocs.md`](iocs/iocs.md) + **read** [`docs/NON_DISCRIMINATING_SELECTORS.md`](docs/NON_DISCRIMINATING_SELECTORS.md) first |

---

## Repository layout

```
zohomurk-mustang-panda-analysis/
├── README.md
├── docs/
│   ├── METHODOLOGY.md               # independent-verification framing, ICD-203, evidence tiers
│   ├── intelligence/
│   │   ├── strategic.md             # who / why / geopolitical
│   │   ├── operational.md           # two campaigns, two-account structure, timeline
│   │   └── tactical.md              # ATT&CK, execution chain, TTP detail
│   ├── reverse-engineering/
│   │   ├── shardloader-zohomurk.md  # loader + both ctxmui builds
│   │   ├── minirecon.md             # Campaign I WebSocket implant + cluster
│   │   └── dynamic-analysis.md      # sandbox, PCAP, memory, TLS decrypt, inactive_client
│   ├── defenders/
│   │   └── soc-defender-guide.md    # how to use this: hunting, IR, best practice
│   ├── CORRECTIONS_LOG.md           # every claim walked back on further evidence
│   └── NON_DISCRIMINATING_SELECTORS.md  # commodity selectors that must NOT be pivoted
├── detections/
│   ├── yara/zohomurk_shardloader.yar
│   └── sigma/zohomurk_sigma_pack.yml
├── iocs/
│   ├── iocs.md
│   └── iocs.csv
└── tools/
    └── tls_session_decrypt.py       # TLS 1.2 keylog session decryptor
```

---

## Key facts

| | |
|---|---|
| **Actor** | Mustang Panda (Earth Preta / TA416 / RedDelta / Bronze President / Twill Typhoon / Stately Taurus) — China-nexus |
| **Attribution confidence** | **MODERATE** (single primary vendor; author-marker linkage carries the two-build/one-operator finding) |
| **Targets** | Indian government + hydropower; Taiwan-cooperation nexus |
| **Toolkit** | SHARDLOADER (loader) · MINIRECON (WebSocket implant) · ZOHOMURK (Zoho WorkDrive dead-drop implant) |
| **Beaconing window (published)** | 12–22 June 2026 (Acronis) |
| **C2 status at analysis** | **Dead** — OAuth clients `inactive_client` at both detonations (2 & 5 July 2026) |
| **Primary anchors** | RC4 key `urt!@#…`, imphash `5c356187…`, both Zoho client_ids, JA3 `2800f914…` |

---

## One operating rule

**Never pivot on shared SaaS infrastructure.** Every network contact in this toolkit is a legitimate Zoho host. Pivoting `wd-zs-lc2-19-h2.zoho.com` or the Zoho IP ranges returns hundreds of unrelated tenants and manufactures false attribution. Promote a related sample **only** on an operator-unique selector (client_id, folder ID, `RunOnece`+`ctxmui`, RC4 key, imphash). See [`docs/NON_DISCRIMINATING_SELECTORS.md`](docs/NON_DISCRIMINATING_SELECTORS.md).

---

*Credentials: client_ids are published as attribution anchors; all `client_secret` / `refresh_token` values are held in a private, git-ignored takedown package for Zoho Trust & Safety + CERT-In and are never committed. See the credentials section of [`docs/METHODOLOGY.md`](docs/METHODOLOGY.md).*
