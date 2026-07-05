# SOC & Defender Guide

`TLP:CLEAR` · Audience: SOC analysts, detection engineers, incident responders. How to operationalize this analysis.

Detection content lives in [`../../detections/`](../../detections/); indicators in [`../../iocs/iocs.md`](../../iocs/iocs.md). **Read [`../NON_DISCRIMINATING_SELECTORS.md`](../NON_DISCRIMINATING_SELECTORS.md) before pivoting any IOC.**

---

## 1. How to use this — detection strategy

There is **no patch**. Defense is behavioural: catch the **delivery** (signed-binary sideloading) and the **cloud abuse** (OAuth/WorkDrive from non-browser processes). Deploy in three staged layers, highest-fidelity first.

| Stage | Signal | Fidelity |
|---|---|---|
| 1 | `RunOnece` Run value; relocated `rundll32.exe` under `\ZohoUsing\`; `ctxmui.dll` in `%LOCALAPPDATA%` | **High** — deploy as alerts |
| 2 | Non-browser process → `accounts.zoho.com/oauth/v2/token`, then `workdrive.zoho.com` with `Zoho-oauthtoken`; fake Zoho UAs | **High-Med** — alert with process context |
| 3 | JA3 `2800f914…` (no-ALPN) to Zoho; OAuth-refresh storm (≥N token requests/min) | **Med** — hunt / correlate |

---

## 2. Hunting queries (pseudo — adapt to your EDR/SIEM)

**H1 — Zoho OAuth from a non-browser process** *(highest value)*
```
process.name NOT IN (msedge.exe, chrome.exe, firefox.exe, iexplore.exe, brave.exe)
AND dns.query IN ("accounts.zoho.com","workdrive.zoho.com","www.zohoapis.com")
```
Legit Zoho desktop clients exist — triage on the UA-vs-process mismatch and the parentage (sideloaded/relocated host).

**H2 — Run-value persistence tell**
```
registry.path : "*\\CurrentVersion\\Run\\*"
AND registry.value : ("*RunOnece*" OR "ZohoUsing*")
```

**H3 — Relocated system binary**
```
process.name = "rundll32.exe"
AND process.path NOT IN ("C:\\Windows\\System32\\rundll32.exe","C:\\Windows\\SysWOW64\\rundll32.exe")
AND process.path : "*\\ZohoUsing\\*"
```

**H4 — Sideload pairs**
```
image_load where signed_host IN ("pcl2bmp.exe","Project Proposal.exe","*SolidPDFCreator*")
AND loaded_dll IN ("ctxmui.dll","SolidPDFCreator.dll")
AND dll.hidden = true
```

**H5 — OAuth-refresh storm** (behavioural)
```
count(http.host="accounts.zoho.com" AND uri="/oauth/v2/token") by process, 1m  >=  20
```

**H6 — no-ALPN JA3 to Zoho**
```
tls.ja3 = "2800f914a7a4ba98aa9df62d316a460c" AND tls.sni : "*zoho.com"
```

---

## 3. Incident Response playbook

**Triage → Contain → Eradicate → Recover → Report.**

1. **Confirm** — verify the DLL side-load pair and the Run value; hash the DLL against [`../../iocs/iocs.md`](../../iocs/iocs.md). Check for `%LOCALAPPDATA%\ctxmui.dll` and `\ZohoUsing\rundll32.exe`. Verify identity before calling anything malicious (a relocated **legit** `rundll32.exe` is expected — location, not the binary, is the tell).
2. **Scope** — hunt H1–H4 fleet-wide; enumerate hosts with the Run value / relocated binary. Prioritize hosts of senior administrative staff (targeting pattern).
3. **Contain** — isolate host; block the process's outbound to `*.zoho.com` at proxy **for that host/process** (do not blanket-block Zoho org-wide — legitimate business use). Preserve memory + disk for the tasking artifacts.
4. **Eradicate** — remove Run value, `%LOCALAPPDATA%\ctxmui.dll`, `\ZohoUsing\` staging, scheduled task `SolidPDFPcl2Bmp`; kill the sideloaded host process.
5. **Recover** — rebuild if senior/privileged host; rotate credentials that were reachable from the host.
6. **Report** — the C2 is a Zoho account. File with **Zoho Trust & Safety** (client_id + folder IDs) and **CERT-In**. Request WorkDrive **access logs** for victim scoping. C2 creds observed `inactive_client` in our runs — still report for victim notification and log preservation.

---

## 4. Cybersecurity best practices (control mapping)

- **Application control / WDAC** — block execution of unsigned DLLs from user-writable paths; alert on system-binary names running outside `System32`/`SysWOW64`.
- **Attack-surface reduction** — block child-process creation and DLL loads by Office/archive handlers; mark-of-the-web enforcement on downloaded ZIPs.
- **Egress + CASB** — inventory which processes legitimately use Zoho; alert on **OAuth token grants and WorkDrive API calls from non-browser processes**; monitor OAuth token usage and anomalous cloud-API access.
- **Email** — quarantine password-mismatched / double-extension archives; geopolitical-lure awareness for gov/energy staff.
- **Identity** — treat cloud-app OAuth grants as privileged events; log and review non-browser token issuance.
- **Hunt cadence** — run H1/H5 weekly; JA3 (H6) is brittle (rotates with build) — treat as corroboration, not a standalone block.

---

## 5. Detection caveats

- Zoho is a **legitimate, widely-used** platform. Every signal here must be **process-scoped** — blanket Zoho blocking breaks business and is not advised.
- JA3 and imphash rotate across builds — durable-but-not-permanent; pair with behaviour.
- Do **not** pivot shared Zoho backend hosts/IPs. See [`../NON_DISCRIMINATING_SELECTORS.md`](../NON_DISCRIMINATING_SELECTORS.md).
