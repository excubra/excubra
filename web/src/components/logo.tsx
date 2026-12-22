// Die EX0-Marke: Das E steht auf drei Balken, das X auf zwei Strichen, und die
// Null ist ein grünes Feld, in dem ihr Schrägstrich offen bleibt.
//
//   * Die Null ist das Versprechen (README: „The zero is the promise") und der
//     einzige farbige Teil. Allein ist sie das App-Symbol.
//   * Der Schrägstrich unterscheidet `ex0` von `exo`; er ist Luft, kein Strich,
//     und zeigt deshalb auf jedem Grund die Farbe des Grundes.
//   * E, X und Null sind genau gleich hoch, alle Kanten liegen auf 0 und 100. Die
//     Ecken der Null sind eng gerundet, damit sie auch so aussieht.
//
// Gezeichnet auf 100 Einheiten Höhe, ohne Schrift. Dieselben Zahlen stehen in
// docs/brand und in internal/server/console/static (Favicon, Anmeldeseite).

const E = "M0 0h56v17h-56zM0 41.5h56v17h-56zM0 83h56v17h-56z"
const X = "M65 0h19.52L141 100h-19.52zM121.48 0h19.52L84.52 100h-19.52z"
const ZERO = "M162 0h48a12 12 0 0 1 12 12v76a12 12 0 0 1 -12 12h-48a12 12 0 0 1 -12 -12v-76a12 12 0 0 1 12 -12zM190.61 24L164.61 76h16.77L207.39 24z"
const MARK = "M12 0h48a12 12 0 0 1 12 12v76a12 12 0 0 1 -12 12h-48a12 12 0 0 1 -12 -12v-76a12 12 0 0 1 12 -12zM40 23L13 77h19.01L59 23z"

/** Die Null allein: App-Symbol und Zeichen der eingeklappten Leiste. */
export function Mark({ className = "size-6" }: { className?: string }) {
  return (
    <svg viewBox="-14 0 100 100" className={className} role="img" aria-label="EX0">
      <path className="fill-brand" fillRule="evenodd" d={MARK} />
    </svg>
  )
}

/** Der Schriftzug. E und X nehmen die Textfarbe, die Null bleibt grün, auch auf
 *  Papier. Die Höhe kommt von außen, die Breite folgt. */
export function Wordmark({ className = "h-[18px]" }: { className?: string }) {
  return (
    <svg viewBox="0 0 222 100" className={"ex0-logo block w-auto shrink-0 " + className} role="img" aria-label="EX0">
      <path fill="currentColor" d={E} />
      <path fill="currentColor" d={X} />
      <path className="fill-brand" fillRule="evenodd" d={ZERO} />
    </svg>
  )
}
