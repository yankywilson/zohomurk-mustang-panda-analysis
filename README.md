# ZOHOMURK / MINIRECON — Mustang Panda Toolkit Analysis

**Defensive CTI teardown of a June-2026 Mustang Panda (Earth Preta / TA416 / RedDelta / Bronze President / Twill Typhoon / Stately Taurus, MITRE G0129) operation against India's government and hydropower sectors.**

Reverse engineering · tiered intelligence (strategic / operational / tactical) · SOC defender guidance with Sigma, YARA, hunting, and IOCs.

`TLP:CLEAR` · ICD-203 estimative language · `github.com/yankywilson`

---

## TL;DR

A single Mustang Panda operator ran **two parallel campaigns** against India, delivered by spear-phishing ZIPs with hidden sideload DLLs behind **signed** launcher binaries:

- **SHARDLOADER** — a DLL-sideloading loader (via signed *Solid PDF Creator* and *Citrix pcl2bmp.exe*) that decrypts and launches one of two implants.
- **MINIRECON** — a Toneshell-derived implant beaconing over **WebSocket-over-HTTPS** (Campaign I).
- **ZOHOMURK** — a novel implant that abuses **Zoho WorkDrive** as a dead-drop C2 via **hardcoded OAuth credentials** (Campaign II).

This analysis independently reverse-engineered **two distinct ZOHOMURK `ctxmui.dll` builds**, recovered **both operator Zoho C2 accounts**, and **decrypted the live C2 exchange** to prove the accounts were **dead at detonation** (`inactive_client`).

> **Provenance / novelty framing.** Acronis TRU published this campaign ~30 June 2026. This analysis was performed **independently, ~4 days later, without knowledge of that report at the time.** Overlapping findings are **`CORROBORATED`** (independent verification); findings absent from Acronis are **`NOVEL`**. Full basis: [`docs/METHODOLOGY.md`](docs/METHODOLOGY.md).

---

## The operation at a glance

| | **Campaign I** | **Campaign II** |
|---|---|---|
| Implant | **MINIRECON** (Toneshell-derived) | **ZOHOMURK** (`ctxmui.dll`) |
| C2 model | WebSocket-over-HTTPS | **Zoho WorkDrive dead-drop (OAuth)** |
| Signed sideload host | *Solid PDF Creator* | *Citrix* `pcl2bmp.exe` |
| Lure | *Hydropower Cooperation Project Proposal.zip* | *MOU USI-INDSR, TAIWAN.zip* |
| Persistence Run value | `MediumNetMonIt` | `ZohoUsingUpdataAnyssAll_RunOnece` |
| Operator infrastructure | domains + cert cluster | **none** — abuses Zoho only |

---

## Key technical findings

- **Two ZOHOMURK builds, one operator.** Builds `f2bed071…` and `5f22ec5c…` differ in exports, imphash, named event, and Zoho account — but share author markers (`Project5.dll`, PDB keyboard-mash, `RunOnece`, identical fake-UA set). Assessed **same operator, compartmentalized C2.** `NOVEL`
- **Both Zoho C2 accounts recovered** statically, corroborated in memory and on-wire. Client_ids published as anchors; secrets withheld. `NOVEL`
- **C2 decrypted to `inactive_client`.** A TLS 1.2 keylog decrypt (tool included) proved both OAuth clients were **deactivated** at detonation — the channel was dead, not live. `NOVEL` / `VERIFIED`
- **8-function Zoho WorkDrive C2 map** — OAuth refresh → bearer inject → inbox poll → `cmd.dat` task → headless `cmd.exe` → `cmd.out_*` result upload. `NOVEL`
- **SHARDLOADER RC4 key** `urt!@#ghsiet63540(mk)?78Xdesr*%rt$36` — the single strongest anchor; no external hit found. `NOVEL`
- **MINIRECON cert cluster** — self-signed `41b59aca…` + shared registrant token `37bfbc24…` over three operator domains; AS132335 overlap with prior Hive0154 reporting. `NOVEL` / `PUBLISHED`
- **No-ALPN WinHTTP JA3** `2800f914…` and an **OAuth-refresh-storm** self-throttle — two durable behavioural hunt tells. `NOVEL`

---

## Attribution

**Mustang Panda (G0129), China-nexus — MODERATE.** Single primary vendor for the campaign, independently verified at sample/technique level. The **two-build / one-operator** link is carried by first-party author markers, independent of Acronis. The Zoho WorkDrive dead-drop technique has an APT37 / RESTLEAF precedent — recorded as **technique convergence, not an operator bridge.** See [`docs/intelligence/strategic.md`](docs/intelligence/strategic.md).

---

## Timeline

| Date (2026) | Event |
|---|---|
| Jun 4 | Build `5f22ec5c…` first seen |
| Jun 12–22 | Active beaconing (Acronis) |
| ~Jun 30 | Acronis TRU publishes; CERT-In coordination |
| ~late Jun | Both OAuth clients deactivated (assessed) |
| Jul 2 / Jul 5 | Detonations — C2 already `inactive_client` (decrypted) |

The live→dead transition occurred **before** our earliest capture; our artifacts show the dead state.

---

## Detection at a glance

Highest-fidelity signals (full content in [`detections/`](detections/) and [`docs/defenders/soc-defender-guide.md`](docs/defenders/soc-defender-guide.md)):

- Run value `ZohoUsingUpdataAnyssAll_RunOnece` / relocated `rundll32.exe` under `\ZohoUsing\`
- Zoho OAuth token grant + WorkDrive calls **from a non-browser process** (fake Zoho UAs)
- YARA: SHARDLOADER RC4 + both `ctxmui` builds + author markers · Sigma: 5 behavioural rules

---

## Start here (by role)

| You are… | Read this |
|---|---|
| **Reverse engineer** | [`docs/reverse-engineering/`](docs/reverse-engineering/) — RE section index |
| **Threat intel / analyst** | [`docs/intelligence/`](docs/intelligence/) — strategic → operational → tactical |
| **SOC / detection engineer** | [`docs/defenders/soc-defender-guide.md`](docs/defenders/soc-defender-guide.md) + [`detections/`](detections/) |
| **Incident responder** | [`docs/defenders/soc-defender-guide.md`](docs/defenders/soc-defender-guide.md) (IR playbook) |
| **CISO / leadership** | [`docs/intelligence/strategic.md`](docs/intelligence/strategic.md) |
| **Anyone touching IOCs** | [`iocs/iocs.md`](iocs/iocs.md) + **read** [`docs/NON_DISCRIMINATING_SELECTORS.md`](docs/NON_DISCRIMINATING_SELECTORS.md) first |

---

## Repository layout

```
zohomurk-mustang-panda-analysis/
├── README.md
├── docs/
│   ├── METHODOLOGY.md               # independent-verification framing, ICD-203, secret handling
│   ├── intelligence/                # strategic · operational · tactical
│   ├── reverse-engineering/         # README index + shardloader-zohomurk · minirecon · dynamic-analysis
│   ├── defenders/soc-defender-guide.md
│   ├── CORRECTIONS_LOG.md           # every claim walked back on further evidence
│   └── NON_DISCRIMINATING_SELECTORS.md
├── detections/  (yara/ · sigma/)
├── iocs/  (iocs.md · iocs.csv)
└── tools/tls_session_decrypt.py     # TLS 1.2 keylog session decryptor
```

---

## Key facts

| | |
|---|---|
| **Actor** | Mustang Panda / Earth Preta / TA416 / RedDelta / Bronze President / Twill Typhoon / Stately Taurus (G0129) |
| **Confidence** | MODERATE (single primary vendor; author-marker linkage carries the one-operator finding) |
| **Targets** | Indian government + hydropower; Taiwan-cooperation nexus |
| **C2 status at analysis** | Dead — OAuth clients `inactive_client` at both detonations |
| **Primary anchors** | RC4 key `urt!@#…`, imphash `5c356187…`, both Zoho client_ids, JA3 `2800f914…` |

---

## One operating rule

**Never pivot on shared SaaS infrastructure.** Every ZOHOMURK network contact is a legitimate Zoho host. Pivoting `wd-zs-lc2-19-h2.zoho.com` or Zoho IP ranges returns hundreds of unrelated tenants and manufactures false attribution. Promote a related sample **only** on an operator-unique selector (client_id, folder ID, `RunOnece`+`ctxmui`, RC4 key, imphash). See [`docs/NON_DISCRIMINATING_SELECTORS.md`](docs/NON_DISCRIMINATING_SELECTORS.md).

---

*Credentials: client_ids are published as attribution anchors; all `client_secret` / `refresh_token` values are held in a private, git-ignored takedown package for Zoho Trust & Safety + CERT-In and are never committed. See [`docs/METHODOLOGY.md`](docs/METHODOLOGY.md).*
