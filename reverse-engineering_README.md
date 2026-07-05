# Reverse Engineering — Section Index

`TLP:CLEAR` · Static RE on FLARE-VM (Ghidra / FLOSS / DIE / CAPA) + analyst-generated dynamic artifacts. Samples never executed in the drafting environment.

This section is the technical teardown of the toolkit. Three documents:

| Doc | Covers |
|---|---|
| **[shardloader-zohomurk.md](shardloader-zohomurk.md)** | The SHARDLOADER loader (RC4 key, `GetSPApp`, staging) and the ZOHOMURK `ctxmui.dll` implant — the 8-function Zoho C2 map, both builds, persistence, `.fptable` dispatch, author markers |
| **[minirecon.md](minirecon.md)** | Campaign I MINIRECON — Toneshell lineage, WinHTTP WebSocket C2, LCG-XOR crypto, the cert-confirmed cluster |
| **[dynamic-analysis.md](dynamic-analysis.md)** | Sandbox / PCAP / memory analysis, the TLS 1.2 keylog decrypt, and the `inactive_client` C2 proof |

---

## Component overview

```
ZIP lure ─► signed host (Solid PDF / pcl2bmp.exe) ─► SHARDLOADER (sideloaded DLL)
                                                          │  RC4 + GetSPApp, run-once guard, TLS callback
                                                          ├─► MINIRECON   (Campaign I — WebSocket-over-HTTPS, LCG-XOR)
                                                          └─► ZOHOMURK     (Campaign II — Zoho WorkDrive dead-drop, OAuth)
```

## Headline RE findings

| Finding | Where | Tag |
|---|---|---|
| SHARDLOADER inline **RC4 key** `urt!@#ghsiet63540(mk)?78Xdesr*%rt$36` | shardloader-zohomurk | `NOVEL` |
| **8-function Zoho WorkDrive C2 map** (OAuth → inbox → `cmd.dat` → shell → `cmd.out_*`) | shardloader-zohomurk | `NOVEL` |
| **Two `ctxmui` builds** — distinct exports / imphash / event / account, shared author markers | shardloader-zohomurk | `NOVEL` |
| imphash `5c3561878ba749648363ffd4499398b2` · rich `b67881b164917664b33885d24c5470fc` | shardloader-zohomurk | `NOVEL` |
| `.fptable` runtime **command-dispatch table** (32 slots, blank on disk) | shardloader-zohomurk | `NOVEL` |
| Author markers `Project5.dll` · PDB `wqheriuwheriuh…eeeeee2` · seed strings | shardloader-zohomurk | `NOVEL` |
| **T1218.011** relocated `%LOCALAPPDATA%\ZohoUsing\rundll32.exe` proxy execution | shardloader-zohomurk / dynamic | `NOVEL` |
| MINIRECON **Toneshell lineage** (PEB-walk, `13131313` mult, LCG session key) | minirecon | `CORROBORATED` |
| MINIRECON **LCG-XOR** constants `0xBD828` / `0x4373A`, ~45 s beacon | minirecon | `NOVEL` |
| MINIRECON cluster cert `41b59aca…` + registrant token `37bfbc24…` | minirecon | `NOVEL` |
| **TLS decrypt → `inactive_client`** (dead C2 proven, not inferred) | dynamic-analysis | `NOVEL` / `VERIFIED` |
| No-ALPN WinHTTP **JA3** `2800f914…` | dynamic-analysis | `NOVEL` |

## Open RE leads (tagged `NEEDS-FLARE` — not concluded)

- **Loader-layer code bridge:** pull Campaign I's SHARDLOADER v1.0 (archive `cd939779…`) and execution parent `390148f5…` + 6 bundled files; test for the RC4 key + `GetSPApp`. The MINIRECON↔ZOHOMURK bridge lives at the **loader** layer, not implant-to-implant — still untested.
- **`readata.dat` AES key/IV** (build `f2bed071…`) — durable anchor surviving C2 rotation.
- **SHARDLOADER config dwords** at `0x1EAD4` — separate key-derivation or fragment offsets?
- **`.fptable` opcode→handler map** — enumerate the command set.
- **Build-1 imphash** `40113fcd…` — expand for MalwareBazaar pivot.
- **`pkt_1_*.dat`** 21-byte encoded blob — decoder pending.

## Method & estimative discipline

Every claim carries an evidence tier (VERIFIED / CORROBORATED / PUBLISHED / NEEDS-FLARE). Reversed claims are recorded in [`../CORRECTIONS_LOG.md`](../CORRECTIONS_LOG.md) — including the code-bridge layer error and the false-beacon precedent. Full method: [`../METHODOLOGY.md`](../METHODOLOGY.md).
