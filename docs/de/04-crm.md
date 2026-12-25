# 4. CRM anbinden

EX0 führt keine Tickets. Es meldet Zustandswechsel, und das CRM macht daraus, was es will. Der
Vertrag ist versioniert (v1) und wächst nur: [ADR-0003](../adr/0003-event-and-heartbeat-schema.md),
[ADR-0012](../adr/0012-webhook-delivery.md).

## Webhook: EX0 meldet

**Webhooks → Ziel anlegen**, Name und Adresse. Das Geheimnis für die Signatur erscheint einmal.
„Test-Ereignis senden“ schickt ein `test.ping`. Ob Ereignisse ankommen, steht dort in der Liste; kommt
fünf Minuten lang nichts an, ist es eine Störung auf der Übersicht.

| Ereignis | Bedeutung |
| --- | --- |
| `box.silent`, `box.back` | eine Box meldet sich nicht mehr, meldet sich wieder |
| `host.down`, `host.up` | ein beobachtetes Gerät ist ausgefallen, ist wieder da |
| `device.new`, `device.gone` | neues Gerät im Netz, seit einem Tag nicht mehr gesehen |
| `security.alert` | Köder berührt, Portscan, falsches Gateway, Schad-Domain |
| `maintenance.started`, `maintenance.ended` | Wartungsfenster |
| `test.ping` | Test aus der Konsole |

Was der Empfänger tun muss:

1. **Signatur prüfen**, über die unveränderten Bytes des Körpers:
   `X-EX0-Signature` ist `sha256=` und HMAC-SHA256(Geheimnis, `X-EX0-Timestamp` + `.` + Körper) in
   Hex. Mit einem Vergleich in konstanter Zeit.
2. **Zeit prüfen**: Weicht `X-EX0-Timestamp` mehr als fünf Minuten ab, ablehnen.
3. **Doppelte verwerfen**: `X-EX0-Event-Id` bleibt bei Wiederholungen gleich.
4. **Sofort mit 2xx antworten** und danach arbeiten. Alles andere wiederholt EX0 bis zu 24 Stunden
   lang. Die Reihenfolge ist nicht garantiert; es zählt `occurred_at`.

Beispiele mit gültigen Signaturen und Prüfcode in Go:
[`fixtures/events`](../../fixtures/events/README.md).

## Status-API: das CRM fragt

**API-Tokens → Token erstellen**, für alle Kunden oder nur bestimmte; auf dem Server geht es mit
`excubra server token new --name crm --tenants ten_muster`. Der Token steht danach in jeder Anfrage:
`Authorization: Bearer …`. Die API läuft auf derselben Adresse wie die Konsole, also im VPN. Für ein
CRM im privaten Netz des Servers gibt es `EXCUBRA_LAN_LISTEN`, nur mit API und nur auf einer privaten
Adresse ([ADR-0022](../adr/0022-api-listener-on-our-own-network.md)).

| Anfrage | Antwort |
| --- | --- |
| `GET /v1/tenants` | Kunden |
| `GET /v1/tenants/{id}/sites`, `/hosts`, `/devices` | Standorte mit Boxen, beobachtete Geräte mit Zustand, alle Geräte |
| `GET /v1/tenants/{id}/events?since=…` | Ereignisse, ohne `since` die letzten 24 Stunden, höchstens 500 je Antwort |
| `GET /v1/hosts/{id}` | ein beobachtetes Gerät |
| `PUT` / `DELETE /v1/hosts/{id}/maintenance`, `/v1/sites/{id}/maintenance` | Wartung setzen und beenden |
| `POST /v1/webhooks/{target_id}/test` | Test-Ereignis |

Ein Token liest also nicht nur: Er kann Wartung setzen und damit Meldungen zurückhalten. Er gehört in
den Passwortspeicher und lässt sich in der Konsole widerrufen.

## Eine eigene Anwendung meldet sich selbst

Eine Anwendung im Netz kann ihre eigenen Störungen und Anmeldefehler an EX0 schicken
(`POST /v1/source/events`). Auf demselben Weg sagt sie, auf welcher Software sie läuft und welche
Updates ihr fehlen. Die Quelle wird unter **API-Tokens → Quelle anlegen** eingerichtet:
[ADR-0023](../adr/0023-an-application-reports-itself.md).
