# Tactical Intelligence

`TLP:CLEAR` · ICD-203 · Audience: detection engineers, hunters, IR

---

## Execution chain (Campaign II — ZOHOMURK)

```
spear-phish ZIP  ─►  signed pcl2bmp.exe (Citrix)  ─► DLL sideload ─►  ctxmui.dll (ZOHOMURK)
   (hidden DLL)          [clean host binary]                              │
                                                                          ├─ self-install → %LOCALAPPDATA%\ctxmui.dll  (+ \ZohoUsing\rundll32.exe)
                                                                          ├─ persistence  → HKCU Run "ZohoUsingUpdataAnyssAll_RunOnece"
                                                                          ├─ proxy exec   → ZohoUsing\rundll32.exe ctxmui.dll,<export>   (T1218.011)
                                                                          └─ C2 loop      → OAuth refresh → WorkDrive dead-drop
```

C2 loop: POST hardcoded `grant_type=refresh_token` to `accounts.zoho.com/oauth/v2/token` → inject returned token as `Authorization: Zoho-oauthtoken %s` → poll a WorkDrive **inbox** folder for `cmd.dat`, run via headless `cmd.exe`, write results (`cmd.out_*`) to an **outbox** folder. `VERIFIED`

## Execution chain (Campaign I — MINIRECON)

```
spear-phish ZIP ─► signed Solid PDF Creator ─► sideload SolidPDFCreator.dll (SHARDLOADER v1.0)
     └─ .rdata fragmented shellcode → rolling-XOR + byte-reorder decrypt → RWX alloc
        → EnumSystemLocalesA callback abuse → MINIRECON (Toneshell variant)
           └─ WebSocket-over-HTTPS beacon (cert validation disabled; proxy fallback)
```

## MITRE ATT&CK

| Tactic | Technique | Where |
|---|---|---|
| Initial Access | **T1566.001** Spearphishing Attachment | ZIP lures |
| Execution | **T1204.002** User Execution: Malicious File | double-extension `.exe` |
| Execution / Defense Evasion | **T1218.011** Rundll32 | relocated `ZohoUsing\rundll32.exe` (build 2) |
| Defense Evasion | **T1574.002** DLL Side-Loading | signed host + hidden DLL |
| Defense Evasion | **T1055** Process Injection / callback exec | `EnumSystemLocalesA` (MINIRECON stage) |
| Defense Evasion | **T1027 / T1140** Obfuscated/Encoded → decode | `.rdata` shellcode; RC4; encoded task blobs |
| Defense Evasion | **T1497** Sandbox/VM evasion | TLS callback pre-DllMain; temp-file timing (MINIRECON) |
| Persistence | **T1547.001** Run Key | `ZohoUsingUpdataAnyssAll_RunOnece` / `MediumNetMonIt` |
| Persistence | **T1053.005** Scheduled Task | `SolidPDFPcl2Bmp` (~15 min) |
| C2 | **T1102 / T1071.001** Web Service / Web Protocols | Zoho WorkDrive dead-drop; WebSocket-over-HTTPS |
| C2 | **T1573** Encrypted Channel | TLS; RC4 (loader) |
| Collection / Exfil | **T1005 / T1567.002** Local data / exfil to cloud | WorkDrive outbox |
| Execution | **T1059.003** Windows Command Shell | headless `cmd.exe` via `ComSpec /C`, `cmd.dat` |

## Distinctive TTP tells (build the hunts on these)

- **OAuth token requests from a non-browser process** to `accounts.zoho.com/oauth/v2/token`, followed by `workdrive.zoho.com` calls carrying `Authorization: Zoho-oauthtoken`.
- **Seven fake Zoho User-Agents** (e.g., `Zoho Client/1.0`, `Zoho-C-Uploader/2.0`, `Zoho-C-Downloader/1.1`, `Zoho API C-Client/1.0`) on non-browser processes — a UA-vs-process mismatch is the on-wire giveaway. `NOVEL` (full set)
- **`RunOnece`** misspelling in a Run value name. `CORROBORATED`
- **Relocated `rundll32.exe`** under `%LOCALAPPDATA%\ZohoUsing\`. `NOVEL`
- **No-ALPN WinHTTP JA3** `2800f914a7a4ba98aa9df62d316a460c` to Zoho hosts. `NOVEL`
- **OAuth-refresh storm** — hundreds of token requests/minute (no client-side rate limit) → provider `429`/`Access Denied`. `NOVEL`

Full detection content: [`../defenders/soc-defender-guide.md`](../defenders/soc-defender-guide.md) · [`../../detections/`](../../detections/) · IOCs: [`../../iocs/iocs.md`](../../iocs/iocs.md).
