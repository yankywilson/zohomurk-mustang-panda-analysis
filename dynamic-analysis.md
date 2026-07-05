# Dynamic Analysis — Sandbox, PCAP, Memory, TLS Decrypt

`TLP:CLEAR` · Analyst-generated artifacts (Recorded Future Triage, Joe Sandbox) interpreted passively. Build `5f22ec5c…`.

---

## Detonations analyzed

| Source | Date (2026) | Profile | Notes |
|---|---|---|---|
| Triage `260702-ll9p3adx3m` behavioral1 | Jul 2 | **Windows 10**, TLS 1.2 (keylog present → decryptable) | data-rich (OS telemetry) |
| Triage `260702-ll9p3adx3m` behavioral2 | Jul 2 | **Windows 11**, TLS 1.3 | sparse |
| Joe Sandbox | Jul 5 | Win — full PCAP + memory dumps + proxied HTTP | 38k packets |

---

## Network behaviour `VERIFIED`

Victim → three Zoho hosts only. DNS resolves the hardcoded SNIs through Zoho's CNAME chain to backend IPs:

| Host (SNI) | Resolved IP | Role |
|---|---|---|
| `accounts.zoho.com` | `204.141.42.100` (`wd-accounts.zoho.com`) | OAuth |
| `workdrive.zoho.com` | `136.143.189.177` (`wd-zs-lc2-19-h2.zoho.com`) | dead-drop |
| `www.zohoapis.com` | `204.141.43.172` | folder ops |

**JA3 `2800f914a7a4ba98aa9df62d316a460c`** — the **only no-ALPN client** in the capture (all OS/browser traffic sends ALPN), appearing on nothing but the three Zoho SNIs → a WinHTTP stack, **not a browser**. False-beacon test cleared. `NOVEL`

**Behavioural tell:** ~898 OAuth refresh connections in 250 s (no client-side rate limiting) → provider `429`/`Access Denied`. An **OAuth-refresh storm** is a durable hunt signal. `NOVEL`

---

## C2 liveness — decrypted ground truth `VERIFIED`

The Win10 Triage profile embedded a **TLS 1.2 session keylog** (18 `CLIENT_RANDOM` secrets). Decrypting the Zoho session (see [`../../tools/tls_session_decrypt.py`](../../tools/tls_session_decrypt.py)) yields the plaintext exchange:

| Endpoint | Decrypted response | Meaning |
|---|---|---|
| OAuth | `{"error":"inactive_client"}` | operator OAuth app **deactivated** |
| OAuth (under retry storm) | `{…too many requests… Access Denied … failure}` | rate-limited |
| WorkDrive | `401 {"errors":[{"id":"R008","title":"Unauthorized access"}]}` | no valid bearer |
| zohoapis | `401 R008 Unauthorized access` | folder-create denied |

The OAuth **request** decrypts to the full hardcoded bundle (`grant_type=refresh_token&refresh_token=…&client_id=1000.1MJOH90…&client_secret=…`), matching the static creds. → **The C2 chain was dead at detonation because the OAuth client is `inactive_client`.** Same posture at both Jul 2 and Jul 5. `VERIFIED`

> This decrypted `inactive_client` state is **first-party** — no public reporting was located confirming a Zoho takedown of these apps. Treat as observed, not publicly corroborated. `NOVEL`

---

## Memory corroboration `CORROBORATED` (raw dumps) / `NEEDS-FLARE` (leads)

- OAuth request body assembled verbatim in `rundll32` memory (creds match static + on-wire).
- Response HTTP status distribution in memory: `400` (1004) / `401` (554) / `429` (545) ≫ `200` (~15); Zoho `error_description` bodies present. No usable access-token value recovered.
- Dead-drop folder ID `erv00a72c94676e5843f2b824aab6c0c1f51d` recovered in memory **and** on-wire.
- Runtime event `ZohoUsingUpdataAnyssAll_event`; mutex ns `Local\ZohoUsing`; tasking `cmd.dat` / `cmd.out_*`.
- Additional WorkDrive resource IDs `7zb8j50958…`, `7zb8j502f5…` (the latter on `/download/` ⇒ an operator **tasking file** existed).

---

## Sandbox drops (identity-checked)

| Drop | Identity | Note |
|---|---|---|
| `%LOCALAPPDATA%\ZohoUsing\rundll32.exe` | **legitimate** MS `rundll32.exe` | flagged for location anomaly only (T1218.011) — not a second payload |
| `pkt_1_*.dat` (×7, identical) | 21-byte encoded blob | not single-byte/index XOR; keyed encoding — **decoder pending** |

---

## Cross-reference discipline (VT relations)

VT relationship pivots on the sample were used, but the Zoho **backend domain** pivot (`wd-zs-lc2-19-h2.zoho.com`) returned **92 unrelated malicious files** with **zero** overlap to campaign anchors — shared-SaaS noise, excluded. See [`../NON_DISCRIMINATING_SELECTORS.md`](../NON_DISCRIMINATING_SELECTORS.md).
