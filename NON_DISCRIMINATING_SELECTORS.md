# Non-Discriminating Selectors

`TLP:CLEAR` · Indicators that look useful but **must NOT be pivoted for attribution**. Acting on these manufactures false links. Read before using [`../iocs/iocs.md`](../iocs/iocs.md).

---

## The rule

An indicator is **discriminating** only if it is unique to *this operator*. Shared infrastructure, shared platforms, and commodity artifacts are **non-discriminating** — they cluster unrelated actors together. Promote a related sample only on an **operator-unique** selector (below).

---

## Do NOT pivot

| Selector | Why it's noise |
|---|---|
| `wd-zs-lc2-19-h2.zoho.com` and other Zoho backend hosts | **Legitimate shared SaaS** (0/91 detections, live since 2004). 139 communicating / 729 referrer / 95 sibling files = thousands of unrelated tenants + every other Zoho-abusing family. A pivot here returned **92 malicious-but-unrelated** files with **0** overlap to campaign anchors. |
| Zoho IP ranges (`136.143.x`, `204.141.x`, `8.39–8.40.x`, `216.52.72.x`) + Cloudflare fronting (`104.16.x`) | Zoho hosting/CDN infrastructure, not operator-owned. |
| `accounts.zoho.com` / `workdrive.zoho.com` / `www.zohoapis.com` | The abused platform itself. Blocking org-wide breaks business. |
| Generic `Zoho-oauthtoken` header alone | Present in legitimate Zoho traffic. |
| `RunOnece` **alone** | A strong lineage tell, but weak by itself — must be paired with `ctxmui` / `Project5.dll` / a campaign hash. |
| Signed host binaries `pcl2bmp.exe`, `SolidPDFCreator.exe`, legit `rundll32.exe` | Clean binaries. Malicious only by **location/pairing**, never by hash. |

## DO pivot (operator-unique)

| Selector | Tag |
|---|---|
| RC4 key `urt!@#ghsiet63540(mk)?78Xdesr*%rt$36` | `NOVEL` |
| Zoho client_ids `1000.C7Z2WGQR…` / `1000.1MJOH90…` | `NOVEL` |
| WorkDrive folder IDs `erv00a72c94…`, `R008`, `ug567d…`, `7zb8j50…` | `NOVEL` |
| imphash `5c3561878ba749648363ffd4499398b2` / rich `b67881b164917664b33885d24c5470fc` | `NOVEL` |
| Internal name `Project5.dll` + PDB `wqheriuwheriuh…eeeeee2` | `NOVEL` |
| `RunOnece` **+** `ctxmui` **+** a campaign hash | `CORROBORATED` |
| MINIRECON self-signed cert `41b59aca…` + registrant token `37bfbc24…` | `NOVEL` |

## Precedent that trapped past analysis

The `fcf4efa8…` "hard bridge" (a legit Solid PDF Creator host mistaken for a dropper) and the Edge X25519MLKEM768 "false beacon" are both logged in [`CORRECTIONS_LOG.md`](CORRECTIONS_LOG.md). Same root cause: acting on a non-discriminating selector before verifying identity.
