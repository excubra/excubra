# Webhook fixtures (contract v1)

One complete webhook body per event type, generated from the code by
`make fixtures`. Build your receiver against these before the first real event.

Every delivery carries three headers:

- `X-EX0-Event-Id` — the `event_id` of the body, stable across retries; deduplicate on it
- `X-EX0-Timestamp` — unix seconds of *this attempt*; reject if more than 5 minutes off
- `X-EX0-Signature` — `sha256=<hex>` of HMAC-SHA256(secret, timestamp + "." + body)

The body bytes are exactly the file contents (including the trailing newline).
Signatures below use the test secret `ex0-test-secret` and the timestamp `1757000000`.
Retries resend byte-identical bodies with a fresh timestamp and signature.
Answer `2xx` at once and process asynchronously; anything else is retried with
backoff for 24 hours.

| File | Type | Severity | Signature |
| --- | --- | --- | --- |
| `box.silent.json` | `box.silent` | critical | `sha256=4df8f1ca21a5886e44941e06c5485adb44ea9d713da49134c0590b3827871ed2` |
| `box.back.json` | `box.back` | info | `sha256=0a6e9801d9d840a6089543ec3cdee3d1b043f4416505690a376949c9af007f7e` |
| `host.down.json` | `host.down` | warning | `sha256=96f8951f2d8dec7adb320704010491054b0511c85f30d2443e725b838d73090c` |
| `host.up.json` | `host.up` | info | `sha256=41692482697535cbf14f782519b67dd169688849d48ecd8e18d298facfbf4311` |
| `device.new.json` | `device.new` | info | `sha256=6b98ed29540563f7ca6cf316748f0dddfefa69149e4b77e8a7835f10fb46e5bc` |
| `device.gone.json` | `device.gone` | info | `sha256=78189eabf55469fad1d4bb1eec005b940aa8d24149fcc09d5c4ba499effd2b2f` |
| `maintenance.started.json` | `maintenance.started` | info | `sha256=ead0329882b5f6ad0b7824eac0ec3a46c2c67c31826eda1c5586b8e806ded367` |
| `maintenance.ended.json` | `maintenance.ended` | info | `sha256=b94ffb71733ce852b3edbcae2338d71fc6a8d31a8691ce3197231280030d7eca` |
| `test.ping.json` | `test.ping` | info | `sha256=58027c906c88357fccc0e48aa90eea893ab41bb9932ddc5766b85e0391971ada` |

Verification in Go (copy it):

```go
mac := hmac.New(sha256.New, []byte(secret))
mac.Write([]byte(timestampHeader + "."))
mac.Write(body)
want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
ok := hmac.Equal([]byte(want), []byte(signatureHeader))
```
