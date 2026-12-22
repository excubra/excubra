# Die Marke

E, X und Null als ein Wort. Das E steht auf drei Balken, das X auf zwei
Strichen, und die Null ist ein grünes Feld, in dem ihr Schrägstrich offen bleibt.

- **Die Null ist das Versprechen.** Null offene Ports beim Kunden, null
  Kundenzugangsdaten in der Mitte, null unsignierte Updates. Sie ist der einzige
  farbige Teil und steht allein als App-Symbol.
- **Sie liest sich nie als Buchstabe.** `ex0` und `exo` sind zu leicht zu
  verwechseln. Der Schrägstrich ist das Zeichen, das es dagegen gibt. Er ist
  Luft, kein Strich, und zeigt auf jedem Grund die Farbe des Grundes.
- **Alles ist gleich hoch.** E, X und Null beginnen und enden auf derselben
  Linie. Die Ecken der Null sind eng gerundet, damit sie auch so aussieht.

| Datei | Wofür |
| --- | --- |
| `mark.svg` | die Null in Grün `#22C55E`: Favicon, App-Symbol, Seitensymbol |
| `mark-mono.svg` | dieselbe Null in `currentColor`: einfarbig, erbt die Textfarbe |
| `wordmark.svg` | EX0 für helle Flächen, auch auf Papier |
| `wordmark-dark.svg` | EX0 für dunkle Flächen |

Im Code steht die Marke in `web/src/components/logo.tsx`. `mark.svg` und
`wordmark.svg` unter `internal/server/console/static/` sind dieselbe Zeichnung als
Datei, für das Favicon und die Anmeldeseite, die ohne die App auskommen.
`favicon-32.png` und `apple-touch-icon.png` daneben sind daraus gerechnet, für
Browser ohne SVG-Favicon und den Startbildschirm. Wer die Zeichnung ändert, zählt
das `?v=` in `web/index.html` und `templates/layout.html` hoch.

Grün ist der Akzent der Konsole und heißt „läuft". Rot ist für „dringend"
reserviert und kommt in der Marke nicht vor.
