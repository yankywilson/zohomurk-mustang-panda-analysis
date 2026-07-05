# Indicators of Compromise

`TLP:CLEAR` · **Read [`../docs/NON_DISCRIMINATING_SELECTORS.md`](../docs/NON_DISCRIMINATING_SELECTORS.md) before pivoting.** Zoho hosts/IPs are shared SaaS and are listed for **context only**, not for blocking or pivoting. Machine-readable copy: [`iocs.csv`](iocs.csv).

Tags: **NOVEL** (first-party, not in Acronis) · **CORROBORATED** (independently verified; also in Acronis) · **PUBLISHED** (prior public reporting).

---

## Samples (SHA-256)

| Hash | Component | Tag |
|---|---|---|
| `5f22ec5c14dfd47c92850a5fb3bd8e3754d538b8021b6238238e4020336cfb5c` | ZOHOMURK `ctxmui.dll` build 2 | NOVEL |
| `f2bed071676feb831ed460489643fd57f6c6c1e0d024a1ea447820276fb13828` | ZOHOMURK `ctxmui.dll` build 1 | CORROBORATED |
| `a43084f5af861f44c75c5273c779cb26d506cab6b51c33746626da504148a4ec` | SHARDLOADER (SolidPDFCreator variant) | CORROBORATED |
| `f53fd0626404a129dcddb8ee7589387dd7bda7999814e0df46c670af6b3da5f5` | Lure archive `MOU USI-INDSR, TAIWAN.zip` | CORROBORATED |
| `cd9397797216fd4c08df324937509124e57258328c8e4c6d795c6a2cd25b69b0` | Campaign I archive companion | CORROBORATED |

> `fcf4efa8…` is the **legitimate** Solid PDF Creator host EXE (first seen 2015) — **not** an IOC. Logged to prevent the recurring false-bridge error.

## Clustering hashes (build 2)

| Type | Value | Tag |
|---|---|---|
| imphash | `5c3561878ba749648363ffd4499398b2` | NOVEL |
| rich-header | `b67881b164917664b33885d24c5470fc` | NOVEL |
| TLS JA3 (no-ALPN WinHTTP) | `2800f914a7a4ba98aa9df62d316a460c` | NOVEL |

## Host-based

| Indicator | Tag |
|---|---|
| Run value `ZohoUsingUpdataAnyssAll_RunOnece` | NOVEL |
| Run value `MediumNetMonIt` → `MediumInstStart.exe` (Campaign I) | CORROBORATED |
| Event `ZohoUsingUpdataAnyssAll_event` ; mutex ns `Local\ZohoUsing` | NOVEL |
| Event `Local\MS_Edge_Update_Task_Service_Sync` (build 1) | CORROBORATED |
| Path `%LOCALAPPDATA%\ctxmui.dll` ; `%LOCALAPPDATA%\ZohoUsing\rundll32.exe` | NOVEL |
| Scheduled task `SolidPDFPcl2Bmp` | CORROBORATED |
| Staging `C:\ProgramData\IDM\logs` (Campaign I) | CORROBORATED |
| Tasking files `cmd.dat` / `cmd.out_*` ; `readata.dat` | NOVEL / CORROBORATED |

## Author / builder markers

| Indicator | Tag |
|---|---|
| Internal name `Project5.dll` | NOVEL |
| PDB `wqheriuwheriuhwieuhriqwheriuhqwieurhiquwehruehruheuuueeeeee2.pdb` | NOVEL |
| Seeds `iuwhediqwieqw`, `wieqw`, `qwuieyoquihwidgqiuwhediqwieqw` | NOVEL |
| Build typo `RunOnece` | CORROBORATED |
| RC4 key `urt!@#ghsiet63540(mk)?78Xdesr*%rt$36` | NOVEL |

## C2 — operator Zoho accounts (client_ids only; secrets withheld)

| Indicator | Tag |
|---|---|
| client_id `1000.1MJOH90JTFJ1QAFD1K1HDHASXLQ79I` (build 2) | NOVEL |
| client_id `1000.C7Z2WGQRQRN5AY715QXKFKOM0JPUQJ` (build 1) | NOVEL |
| WorkDrive folder `erv00a72c94676e5843f2b824aab6c0c1f51d` ; root `R008` | NOVEL |
| WorkDrive resources `7zb8j50958e58cf0d4f85a8067faacc7fb5de` , `7zb8j502f55c9791344a0be506bd7481f83a5` | NOVEL |
| WorkDrive folders `ug567df6…` , `ug567dbb…` (build 1) | NOVEL |
| Status at analysis | both `inactive_client` (dead) — NOVEL |

## Campaign I infrastructure (operator-controlled)

| Indicator | Tag |
|---|---|
| Self-signed cert `41b59aca9856aa59521d3b2de43c01e655b419a5` (`CN=localhost`) | NOVEL |
| Domains `kuhkhjvmjh[.]com`, `couldinstallup[.]com`, `fdcvgbb[.]com` | CORROBORATED |
| Registrant token `37bfbc24cafea5d2` | NOVEL |
| AS132335 `188.208.141.0/24` (Hive0154 overlap) | PUBLISHED |
| Droppers `microsoftedgeupdate.zip`, `mail.zip` → `fdcvgbb[.]com` | NOVEL |

## Context only — DO NOT block/pivot (shared Zoho SaaS)

`accounts.zoho.com` · `workdrive.zoho.com` · `www.zohoapis.com` · Zoho backend hosts & IP ranges. See non-discriminating-selectors doc.
