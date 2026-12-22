import type { ReactNode } from "react"

// A page that also goes to paper. The margins are part of the sheet: what a page
// asks for with @page is dropped when the print dialog says "no margins", and by
// browsers that do not know it. The room above and below is the head and the foot
// of a table, which a browser repeats on every page; on the screen it is not there.
export function PrintSheet({ children }: { children: ReactNode }) {
  return (
    <table role="presentation" className="ex0-sheet">
      <thead><tr><td /></tr></thead>
      <tfoot><tr><td /></tr></tfoot>
      <tbody><tr><td>{children}</td></tr></tbody>
    </table>
  )
}
