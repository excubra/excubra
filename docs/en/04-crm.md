# 4. Connecting a CRM

EX0 keeps no tickets. It reports changes of state, and the CRM makes of them what it wants. The contract
is versioned (v1) and only grows: [ADR-0003](../adr/0003-event-and-heartbeat-schema.md),
[ADR-0012](../adr/0012-webhook-delivery.md).

## Webhook: EX0 reports

*Webhooks → Ziel anlegen*, a name and an address. The secret for the signature appears once.
„Test-Ereignis senden“ sends a `test.ping`. The list says whether events arrive; when nothing does for
five minutes, it is a problem on the overview.

| Event | Meaning |
| --- | --- |
| `box.silent`, `box.back` | a box stopped reporting, reports again |
| `host.down`, `host.up` | a watched device failed, is back |
| `device.new`, `device.gone` | a new device in the network, one not seen for a day |
| `security.alert` | decoy touched, port scan, false gateway, malicious domain |
| `maintenance.started`, `maintenance.ended` | maintenance window |
| `test.ping` | test from the console |

What the receiver has to do:

1. **Check the signature**, over the unchanged bytes of the body:
   `X-EX0-Signature` is `sha256=` and HMAC-SHA256(secret, `X-EX0-Timestamp` + `.` + body) in hex. Compare in
   constant time.
2. **Check the time**: refuse when `X-EX0-Timestamp` is off by more than five minutes.
3. **Drop duplicates**: `X-EX0-Event-Id` stays the same on a retry.
4. **Answer 2xx at once** and work afterwards. Anything else EX0 repeats for up to 24 hours. The order is
   not guaranteed; `occurred_at` counts.

Examples with valid signatures, and checking code in Go: [`fixtures/events`](../../fixtures/events/README.md).

## Status API: the CRM asks

*API-Tokens → Token erstellen*, for all customers or for some; on the server,
`excubra server token new --name crm --tenants ten_muster` does it. The token goes into every request:
`Authorization: Bearer …`. The API runs on the same address as the console, so in the VPN. For a CRM in the
server's private network there is `EXCUBRA_LAN_LISTEN`, with the API only and on a private address only
([ADR-0022](../adr/0022-api-listener-on-our-own-network.md)).

| Request | Answer |
| --- | --- |
| `GET /v1/tenants` | customers |
| `GET /v1/tenants/{id}/sites`, `/hosts`, `/devices` | sites with boxes, watched devices with their state, all devices |
| `GET /v1/tenants/{id}/events?since=…` | events, without `since` of the last 24 hours, 500 per answer at most |
| `GET /v1/hosts/{id}` | one watched device |
| `PUT` / `DELETE /v1/hosts/{id}/maintenance`, `/v1/sites/{id}/maintenance` | set and end maintenance |
| `POST /v1/webhooks/{target_id}/test` | test event |

So a token does not only read: it can set maintenance and with it hold back reports. It belongs in the
password manager and can be revoked in the console.

## An application of your own reports itself

An application in the network can send its own faults and failed logins to EX0 (`POST /v1/source/events`).
The same way it says which software it runs on and which updates it lacks. The source is made under *API-Tokens → Quelle anlegen*:
[ADR-0023](../adr/0023-an-application-reports-itself.md).
