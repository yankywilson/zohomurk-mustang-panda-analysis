# Reverse Engineering — SHARDLOADER + ZOHOMURK

`TLP:CLEAR` · Static RE on FLARE-VM (Ghidra / FLOSS / DIE / CAPA); samples never executed in-repo.

---

## Part 1 — SHARDLOADER (the loader)

A moderately-sophisticated DLL-sideloading loader delivered inside the phishing ZIP as a **hidden** DLL beside a **signed** host binary (Solid PDF Creator in Campaign I, Citrix `pcl2bmp.exe` in Campaign II). It stages and launches one of the two implants.

| Property | Value | Tag |
|---|---|---|
| Sample (v1.1 SolidPDFCreator variant) | `a43084f5af861f44c75c5273c779cb26d506cab6b51c33746626da504148a4ec` | `VERIFIED` |
| Export | `GetSPApp` | `VERIFIED` |
| **RC4 key (inline, `.rdata`)** | `urt!@#ghsiet63540(mk)?78Xdesr*%rt$36` | **`NOVEL`** |
| Run-once guard | byte pattern `80 3D ?? ?? ?? ?? 00 75 0C C6 05 …` | `NOVEL` |
| TLS callback (pre-DllMain) | `0x100030C0` — env/timing check (T1497.001 vs .003 open) | `NEEDS-FLARE` |
| Config dwords @ `0x1EAD4` | `0xB849CFC8 0x5D173484 0x21C843C2 0xC12E4CB2 0xF05784C7` | `NEEDS-FLARE` |
| Build fingerprint | `RunOnece` typo (shared across implants) | `CORROBORATED` |

**v1.0 (Campaign I) staging:** copies host + malicious DLL to `C:\ProgramData\IDM\logs`, reconstructs fragmented shellcode from `.rdata`, decrypts via **rolling-XOR + byte-reorder**, allocates RWX, and invokes it through **`EnumSystemLocalesA` callback abuse** to launch MINIRECON. Persistence Run value `MediumNetMonIt` → `MediumInstStart.exe`. `CORROBORATED`

**Open:** do the five config dwords feed a *separate* key-derivation step, or are they fragment offsets / API-hash seeds distinct from the inline RC4 key? Trace data-flow from `0x1EAD4` into the RC4 routine vs other callsites. `NEEDS-FLARE`

---

## Part 2 — ZOHOMURK (`ctxmui.dll`) — the implant

A cloud-mediated RAT masquerading as Citrix `ctxmui.dll` via **Perfect DLL Hijacking**, using **Zoho WorkDrive as a dead-drop C2**. Two distinct builds analyzed.

### 2.1 The 8-function C2 API map `NOVEL`

| Fn | Role | Endpoint / artifact |
|---|---|---|
| A | OAuth refresh → bearer | `accounts.zoho.com/oauth/v2/token`, hardcoded `grant_type=refresh_token` bundle |
| B | Poll inbox (list) | `workdrive.zoho.com/api/v1/files/<folder>/files` |
| C | Create victim folder | `www.zohoapis.com` (`parent_id` = dead-drop root) |
| D | Download task | `/api/v1/download/<id>` → `cmd.dat` |
| E | Upload result | `/api/v1/upload` (multipart) → `cmd.out_*` |
| F | File ops | `GetFileSizeEx`, `readata.dat` staging |
| G | Shell | headless `cmd.exe` via `ComSpec /C`, pipes |
| H | Housekeeping | delete task/result, sleep/heartbeat |

Returned access token injected as `Authorization: Zoho-oauthtoken %s` on all other calls. **Burning the refresh token at Zoho kills the channel — single point of failure.** `VERIFIED`

**Seven fake User-Agents** (content types are correct JSON:API / multipart / `x-www-form-urlencoded`, so traffic looks plausible): `Zoho Client/1.0`, `Zoho-C-Uploader/2.0`, `Zoho-C-Downloader/1.1`, `Zoho API C-Client/1.0`, and three variants. The **UA-vs-process mismatch** (Zoho UAs on non-browser processes) is the on-wire tell. `NOVEL`

### 2.2 The two builds

| | Build `f2bed071…` | Build `5f22ec5c…` |
|---|---|---|
| Export(s) | `CTXMUI_ParseArgvA` | `CTXMUI_FormatMessageW` / `CTXMUI_InitCommonControlsLanguage` / `CTXMUI_LoadResourceLibraryW` |
| imphash | `40113fcd…fe1b3e` *(expand — open)* | `5c3561878ba749648363ffd4499398b2` |
| rich-header hash | — | `b67881b164917664b33885d24c5470fc` |
| Named event | `Local\MS_Edge_Update_Task_Service_Sync` | `ZohoUsingUpdataAnyssAll_event` |
| Run value | (Edge-themed) | `ZohoUsingUpdataAnyssAll_RunOnece` |
| Shell OK marker | `%s[cmd ok]` | *(absent — real build difference)* |
| Debug artifact | `VCRUNTIME140D` (debug CRT — opsec slip) | — |
| Data-at-rest | `readata.dat` AES-encrypted (key UNDETERMINED) | AES chain not observed (open) |
| First seen | — | **2026-06-04** |
| Type / size | Win32 DLL | Win32 DLL, ~312 KB |

Both share: the 8-function C2 map, the fake-UA set, the `.fptable` dispatch table, and the author markers below → **same author/toolchain.** `VERIFIED`

### 2.3 Persistence & execution (build `5f22ec5c…`)

- Self-install to `%LOCALAPPDATA%\ctxmui.dll`; drops the **legitimate** Windows `rundll32.exe` into `%LOCALAPPDATA%\ZohoUsing\` (clean binary — location anomaly only) and proxies the implant through it. **T1218.011.** `VERIFIED`
- HKCU Run value `ZohoUsingUpdataAnyssAll_RunOnece`; sync event `ZohoUsingUpdataAnyssAll_event`; mutex namespace `Local\ZohoUsing`. `VERIFIED`
- Tasking I/O: input `cmd.dat`, output `cmd.out_*`, failure marker `[-]`. `VERIFIED`

### 2.4 Command dispatch — `.fptable` `NOVEL`

Zero-entropy `.fptable` section = **32 pointer slots (0x80 bytes)**, blank on disk, taking **20+ writes from `.text`**, called indirectly. This is the **opcode→handler dispatch table**, populated at runtime. Mapping opcodes to handlers is the remaining RE target. `NEEDS-FLARE`

### 2.5 Author / builder markers `NOVEL`

Grep-able for siblings across both builds:

- Internal name **`Project5.dll`**
- PDB **`C:\wqheriuwheriuhwieuhriqwheriuhqwieurhiquwehruehruheuuueeeeee2.pdb`**
- Victim-ID seed strings **`iuwhediqwieqw`**, **`wieqw`**, **`qwuieyoquihwidgqiuwhediqwieqw`**
- Encoded victim ID observed on-wire, e.g. `3f35582c213a5844435d` (folder-registration name)
- Broken-English Run value (**`Updata`**, **`Anyss`**, **`RunOnece`**) — non-native tell

### 2.6 Clustering hashes (build `5f22ec5c…`)

`imphash 5c3561878ba749648363ffd4499398b2` · `rich b67881b164917664b33885d24c5470fc` — both durable, both survive C2 rotation. Use in VT/MB retrohunt. `NOVEL`

---

## Cross-references

Delivery & dynamic proof: [`dynamic-analysis.md`](dynamic-analysis.md). Campaign I implant: [`minirecon.md`](minirecon.md). Detection content: [`../../detections/`](../../detections/).
