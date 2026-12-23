import { Link } from "react-router"

/** How many findings are open, as the way to exactly those: `only` is the rest of the filter. */
export function FindingsLink({ n, site, only, say = "offen" }: { n: number; site: string; only: string; say?: string }) {
  if (!n) return <>keine</>
  return <Link className="font-medium text-destructive underline underline-offset-2" to={`/findings?site=${encodeURIComponent(site)}&${only}`}>{n} {say}</Link>
}
