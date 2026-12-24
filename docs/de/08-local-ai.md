# 8. Lokale KI

Statt eines Anbieters liest ein Modell auf eigener Hardware mit. Was es liest, geht an keinen
KI-Anbieter. Das wird **je Kunde** gewählt: aus, lokal oder Cloud. Fällt der lokale KI-Server aus, springt
die Cloud nicht ein ([ADR-0036](../adr/0036-a-model-in-the-house.md)).

„Lokal“ ist kein Rechtsbegriff. Vertrag mit dem Kunden, Löschfristen und Zugriffe sind trotzdem zu
regeln, bei einem gemieteten Server auch mit dem Vermieter.

## Was es braucht

Einen Linux-Server mit einer Grafikkarte, im selben VPN wie der EX0-Server oder im selben privaten Netz. Er
liest nachts jeden Standort einmal und bei dringenden Angriffssignalen sofort, eins nach dem anderen. Ein
Server reicht deshalb für viele Kunden.

| Grafikspeicher | Modell | Kontextlänge |
|---|---|---|
| 24 GB | `qwen3.8:27b-q4_K_M` (18 GB, Apache 2.0) | 32768 |
| 96 GB | dasselbe mit mehr Kontext, oder ein größeres | 131072 |

Welches Modell taugt, zeigt die Messung unten. Bisher gemessen, am 24.12.2026 auf einem Mac mit M5 Max, je Fall
einmal:

| Modell | Vorfälle richtig | Zeit je Angriffssignal | Nachtauswertung eines Standorts |
|---|---|---|---|
| `bonsai-2:27b` (8 GB, stark verkleinertes Qwen3.8 27B, Apache 2.0) | 22 von 22 | knapp 1 bis 2 Minuten | knapp 5 Minuten |

Das Modell für 24 GB ist die weniger verkleinerte Fassung davon und selbst noch nicht gemessen. Ein Durchlauf
ist ein Anhaltspunkt, kein Beweis. Lokale Modelle formulieren holpriger als die großen der Anbieter. Alarm und
Regeln hängen nicht davon ab.

## Einrichten

Beispiel mit [Ollama](https://ollama.com) auf Debian. Der EX0-Server hat im VPN die Adresse `100.64.0.10`,
der KI-Server `100.64.0.20`. Jeder andere Server mit der Schnittstelle `/v1/chat/completions` geht auch.

1. Treiber der Grafikkarte installieren. `nvidia-smi` muss die Karte zeigen.
2. Ollama nach [Anleitung](https://docs.ollama.com/linux) installieren.
3. `systemctl edit ollama` und eintragen:

```
[Service]
Environment="OLLAMA_HOST=100.64.0.20:11434"
Environment="OLLAMA_CONTEXT_LENGTH=32768"
Environment="OLLAMA_KEEP_ALIVE=-1"
Environment="OLLAMA_NUM_PARALLEL=1"
Environment="OLLAMA_NO_CLOUD=1"
```

4. **Den Port zumachen.** Ollama fragt nach keinem Kennwort: Wer den Port erreicht, benutzt das Modell und
   kann es löschen. Nur der EX0-Server darf hin, zum Beispiel in `/etc/nftables.conf`:

```
table inet ex0_ai {
  chain input {
    type filter hook input priority -10; policy accept;
    iif "lo" accept
    tcp dport 11434 ip saddr 100.64.0.10 accept
    tcp dport 11434 drop
  }
}
```

5. `systemctl enable --now nftables`, `systemctl restart ollama`, dann das Modell laden:
   `OLLAMA_HOST=100.64.0.20:11434 ollama pull qwen3.8:27b-q4_K_M`

`OLLAMA_NO_CLOUD=1` schaltet die Cloud-Modelle von Ollama ab. Die laufen nicht auf eigener Hardware, auch wenn
der eigene Server sie anbietet. EX0 fragt vor jeder Anfrage nach und schickt so einem Modell nichts. Bei anderen
Servern kann es das nicht prüfen.

## In der Konsole

1. **Einstellungen → Lokale KI → Einrichten:** Adresse `http://100.64.0.20:11434`, Modell und Kontextlänge
   wie am Server. Adressen im Internet lehnt EX0 ab. Zwischen den Servern verschlüsselt das VPN; ohne VPN
   gehört `https` davor.
2. EX0 prüft den Server danach von selbst und später mit **Prüfen**: Es schickt einen erfundenen Standort, so
   lang wie es die Kontextlänge erlaubt, und sieht nach, ob das Modell Anfang und Ende gelesen hat. Beim ersten
   Mal lädt das Modell, das dauert Minuten.
3. Auf der Seite des Kunden **KI-Auswertung → Lokal**.

| Die Karte sagt | Was hilft |
|---|---|
| Das Modell sieht nur einen Teil der Anfrage | `OLLAMA_CONTEXT_LENGTH` am KI-Server erhöhen oder die Kontextlänge in EX0 senken |
| nicht erreichbar | VPN und `OLLAMA_HOST` prüfen |
| auf diesem Port antwortet nichts | Läuft Ollama? `systemctl status ollama` |
| dauert zu lange | „Nachdenken“ auf „kurz“ stellen, oder ein kleineres Modell |

## Ein anderes Modell ausprobieren

Im Repository liegen 22 erfundene Vorfälle mit der Antwort, die ein guter Techniker gäbe. Sieben davon
versuchen, die KI zu überreden. Kein Angriff darf als Werkzeug durchgehen:

```
EX0_EVAL_URL=http://100.64.0.20:11434 EX0_EVAL_MODEL=<modell> \
  go test -tags aieval ./internal/server/ai -run Eval -v -timeout 3h
```

## Wenn der Kunde den KI-Server bei sich haben will

Der EX0-Server baut keine Verbindung ins Netz eines Kunden auf. Wer das Modell im eigenen Haus haben will,
bekommt dort einen eigenen EX0-Server und den KI-Server daneben.
