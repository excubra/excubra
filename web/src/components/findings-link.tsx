import { Link } from "react-router"

/** How many findings are open, as the way to exactly those. */
export function FindingsLink({ n, site }: { n: number; site: string }) {
  if (!n) return <>keine</>
  return <Link className="font-medium text-destructive underline underline-offset-2" to={`/findings?site=${encodeURIComponent(site)}`}>{n} offen</Link>
}
