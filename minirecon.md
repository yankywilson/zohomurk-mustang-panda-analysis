# Reverse Engineering — MINIRECON (Campaign I)

`TLP:CLEAR` · Static RE (Ghidra / FLOSS) + infrastructure clustering.

---

## Summary

**MINIRECON** is a **Toneshell-derived** implant (Toneshell previously documented by IBM X-Force) delivered by SHARDLOADER v1.0 and beaconing over **WebSocket-over-HTTPS**. It retains core Toneshell artefacts while adding a WinHTTP WebSocket C2 stack. Implant sample analyzed: `PartitionManager.dll`. `CORROBORATED`

## Lineage markers (Toneshell)

- PEB-walking for API resolution
- Characteristic `13131313` hashing multiplier
- **LCG-based session-key** mechanism
`PUBLISHED` (family) / `VERIFIED` (present in this sample)

## C2 stack

- Bespoke **C++ WinHTTP WebSocket** implant; upgrades to WebSocket mode, **disables certificate validation** (accepts self-signed), includes **proxy-fallback** logic.
- **LCG-seeded XOR keystream** crypto — multiplier `0xBD828`, increment `0x4373A`. `NOVEL` (constants)
- **~45-second** beacon interval. `NOVEL`
- **Temp-file timing** sandbox evasion (T1497.003). `NOVEL`
- Command handlers referenced at object offsets `+0x140` / `+0x148`; LCG keystream generator `FUN_18001bfb0`. `NOVEL`
- Capabilities: dual reverse shells, file transfer, remote command execution, live operator recon.

**Architectural contrast with ZOHOMURK:** MINIRECON uses **LCG-XOR** and named WinHTTP imports; ZOHOMURK/SHARDLOADER uses **static-ASCII-key RC4** and a structured loader. The implants are **designed to differ**; any code bridge lives at the **loader** (SHARDLOADER) layer, not implant-to-implant. See [`../CORRECTIONS_LOG.md`](../CORRECTIONS_LOG.md) (§ code-bridge layer). `VERIFIED`

## Campaign I cluster (operator-controlled infrastructure) `NOVEL`

| Anchor | Value |
|---|---|
| Shared self-signed cert | `41b59aca9856aa59521d3b2de43c01e655b419a5` (`CN=localhost`, serial `0x3e8`, minted 2025-04-29) |
| Operator domains | `kuhkhjvmjh[.]com`, `couldinstallup[.]com`, `fdcvgbb[.]com` |
| Shared registrant token | Namecheap / WithheldForPrivacy `37bfbc24cafea5d2` |
| AS / netblock | Leapswitch **AS132335**, `188.208.141.0/24` (Hive0154 overlap) `PUBLISHED` |
| Malicious droppers | `microsoftedgeupdate.zip` (39/67), `mail.zip` (41/68) → `fdcvgbb[.]com` |

`couldinstallup[.]com` is the Campaign I C2 (Acronis-published; independently observed). The cert + registrant-token clustering is first-party. The AS132335 overlap with Hive0154 is prior public reporting used as scaffolding.

## Open leads

- Pull Campaign I's **SHARDLOADER v1.0 loader** (archive `cd9397797216fd4c…69b0`) and test for the **RC4 key + `GetSPApp`** — the loader-layer code-bridge test (still untested). `NEEDS-FLARE`
- Map the WebSocket command set at `+0x140`/`+0x148`.

## Caution (logged in corrections)

Do **not** characterize PCAP traffic as C2 beaconing before fingerprinting the TLS Client Hello — legitimate Microsoft Edge traffic (X25519MLKEM768 + ECH) was previously misread as a "live beacon." Verify SNI/JA3 first. See [`../CORRECTIONS_LOG.md`](../CORRECTIONS_LOG.md).
