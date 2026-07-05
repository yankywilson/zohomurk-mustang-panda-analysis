# Corrections Log

`TLP:CLEAR` · Every claim that was revised or reversed as evidence accumulated. Published deliberately — an intelligence product is only as trustworthy as its willingness to show its own error-correction.

---

## C-1 — C2 liveness (revised twice → final) `VERIFIED`

- **First claim:** "C2 is live (high confidence)" — inferred from completed TLS handshakes and multi-KB responses.
- **Correction 1:** raw memory showed no access-token value and dominant `400/401/429`; downgraded to **"failed / rate-limited; validity indeterminate."**
- **Final (decrypted):** TLS 1.2 keylog decrypt returned `{"error":"inactive_client"}` at the OAuth endpoint. → **Dead. The OAuth client is deactivated.** Response *size* had been a false proxy for success; the bodies were 146-byte errors.
- **Lesson:** never infer C2 success from byte volume or handshake completion; read the decrypted body or the memory status lines.

## C-2 — "Live on 2 July" (cadence inference) `VERIFIED`

- **Claim:** the calm ~7-connection Zoho pattern on 2 July (vs the 898-storm on 5 July) *suggested* the token still worked then.
- **Correction:** decrypting the 2 July Win10 session returned the same `inactive_client`. The low connection count was environmental (sandbox window), not success. **No live window exists in our artifacts.**
- **Lesson:** connection cadence is not a liveness proxy; decrypt before concluding.

## C-3 — `fcf4efa8…` "hard bridge" `EXCLUDED`

- **Claim:** a shared hash tied ZOHOMURK's dropper to the MINIRECON cluster domain → cross-campaign sample bridge.
- **Correction:** VT identity showed `fcf4efa8…` is the **legitimate Solid PDF Creator host EXE** (first seen 2015), riding along in the bundle — not the malicious dropper.
- **Lesson:** verify file identity (type / first-seen / detection) before treating a shared hash as a bridge.

## C-4 — Code-bridge tested at the wrong layer `VERIFIED`

- **Claim (implied):** no code bridge between MINIRECON and ZOHOMURK because their **implants** share no code.
- **Correction:** the shared toolchain marker (RC4 + `GetSPApp`) lives in the **SHARDLOADER loader**, not the implants — which are *designed* to differ (WebSocket vs Zoho). The loader-to-loader test was never run. Bridge status: **OPEN, not excluded.**
- **Lesson:** compare like layers; a null at the implant layer does not exclude a loader-layer bridge.

## C-5 — "Live beacon" that was Edge (false-beacon) `EXCLUDED`

- **Claim:** PCAP traffic to a cluster IP looked like a live beacon.
- **Correction:** TLS Client Hello fingerprinting showed Microsoft Edge (X25519MLKEM768 + ECH) — benign browser traffic. Restated after SNI/JA3 extraction.
- **Lesson:** fingerprint the TLS Client Hello before characterizing any flow as C2.

## C-6 — 92 Zoho-backend files "noise" (sharpened) `CORROBORATED`

- **Claim:** the files related to `wd-zs-lc2-19-h2.zoho.com` are "tenant traffic" (implied benign).
- **Correction:** they are **malicious** per VT — but **not this campaign**. Zero overlap with campaign anchors. They are other actors' Zoho-abusing malware. Reframed as **shared-SaaS noise**, not benign. See [`NON_DISCRIMINATING_SELECTORS.md`](NON_DISCRIMINATING_SELECTORS.md).
- **Lesson:** "malicious" ≠ "ours"; shared-platform convergence is not an operator link.

## C-7 — Attribution swings held to MODERATE `CORROBORATED`

- Interim attribution moved between "unlikely" (commodity domain neighbors) and "very likely" before settling. Held at **MODERATE** for single-vendor dependence; the certificate/registrant test restored the MINIRECON cluster linkage.
- **Lesson:** don't let a single neighbor or a single vendor swing the estimate; anchor to first-party tests.
