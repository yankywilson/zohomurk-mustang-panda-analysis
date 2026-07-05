# Operational Intelligence

`TLP:CLEAR` · ICD-203 · Audience: TI teams, threat hunters, IR leads

---

## Campaign structure — two parallel lines, one operator

| | **Campaign I** | **Campaign II** |
|---|---|---|
| Implant | **MINIRECON** (Toneshell-derived) | **ZOHOMURK** (`ctxmui.dll`) |
| C2 model | WebSocket-over-HTTPS | **Zoho WorkDrive dead-drop (OAuth)** |
| Loader | SHARDLOADER v1.0 | SHARDLOADER v1.1 |
| Signed sideload host | *Solid PDF Creator* (`SolidPDFCreator.dll`) | *Citrix* `pcl2bmp.exe` (`ctxmui.dll`) |
| Lure | *Hydropower Cooperation Project Proposal.zip* | *MOU USI-INDSR, TAIWAN.zip* |
| Persistence Run value | `MediumNetMonIt` → `MediumInstStart.exe` | `ZohoUsingUpdataAnyssAll_RunOnece` |
| Published C2 | `couldinstallup[.]com` | abused Zoho only |

Both begin as **spear-phishing ZIPs** with the malicious DLL marked **hidden**, sideloaded through a **signed** launcher. `CORROBORATED`

---

## The two-account finding `NOVEL`

Two ZOHOMURK `ctxmui.dll` builds were reverse-engineered. They are **distinct builds on the same design**, wired to **two different Zoho C2 accounts**:

| | Build `f2bed071…` | Build `5f22ec5c…` |
|---|---|---|
| Export | `CTXMUI_ParseArgvA` | `CTXMUI_FormatMessageW` / `…InitCommonControlsLanguage` / `…LoadResourceLibraryW` |
| Named event | `Local\MS_Edge_Update_Task_Service_Sync` | `ZohoUsingUpdataAnyssAll_event` |
| imphash | `40113fcd…` (expand — open) | `5c3561878ba749648363ffd4499398b2` |
| client_id | `1000.C7Z2WGQR…` | `1000.1MJOH90…` |
| WorkDrive folders | `ug567d…` namespace | `erv00a72c94…` + root `R008` |

**Cred-diff result:** client_id, client_secret, refresh_token, and folder namespace **all differ**. → **two separate Zoho accounts.** Account difference is neutral on operator identity; **shared author markers** (`Project5.dll`, PDB keyboard-mash, `RunOnece`, identical fake-UA set) tie both to **one operator running compartmentalized C2.** Assessed **MODERATE–HIGH** on same-operator via first-party markers.

---

## Infrastructure posture

- **ZOHOMURK: zero operator-owned infrastructure.** Every network contact is a legitimate Zoho host (`accounts.zoho.com`, `workdrive.zoho.com`, `www.zohoapis.com`, and Zoho backend nodes such as `wd-accounts.zoho.com`, `wd-zs-lc2-19-h2.zoho.com`). The "infrastructure" **is** the abused OAuth account. `VERIFIED`
- **MINIRECON (Campaign I):** operator-controlled infrastructure — a **cert-confirmed WebSocket cluster** (self-signed cert `41b59aca…`, `CN=localhost`) and three domains (`kuhkhjvmjh[.]com`, `couldinstallup[.]com`, `fdcvgbb[.]com`) sharing a **Namecheap/WithheldForPrivacy registrant token `37bfbc24…`**, with **Leapswitch AS132335** (`188.208.141.0/24`) overlap tying to the prior Hive0154 reporting. `NOVEL` (cert/registrant clustering) / `PUBLISHED` (AS overlap).

See [`NON_DISCRIMINATING_SELECTORS.md`](../NON_DISCRIMINATING_SELECTORS.md) — the Zoho backend hosts are **shared SaaS** and must never be pivoted for attribution.

---

## Timeline

| Date (2026) | Event | Source |
|---|---|---|
| **Jun 4** | Build `5f22ec5c…` first seen (VT) | `NOVEL` |
| **Jun 12–22** | Active beaconing observed | Acronis `PUBLISHED` |
| **~Jun 30** | Acronis TRU publishes; CERT-In coordination noted | `PUBLISHED` |
| **~late Jun** | Both OAuth clients deactivated (assessed post-notification) | inferred |
| **Jul 2** | Triage detonations — C2 already `inactive_client` (decrypted) | `VERIFIED` |
| **Jul 5** | Joe Sandbox detonation — `inactive_client` + rate-limit | `VERIFIED` |

The live→dead transition occurred **before** our earliest capture; our artifacts show the **dead** state only. See [`../reverse-engineering/dynamic-analysis.md`](../reverse-engineering/dynamic-analysis.md).

---

## Open operational leads

- Expand build-1 imphash (`40113fcd…`) for MalwareBazaar pivot.
- `readata.dat` AES key/IV (build 1) — durable anchor surviving C2 rotation; **NEEDS-FLARE**.
- Execution parent `390148f5…` + 6 bundled files (build 2) — pull + triage for the SHARDLOADER loader / RC4 test.
- Zoho takedown corroboration — no public confirmation located.
