import { Link } from "react-router"

/** How many findings are open, as the way to exactly those. */
export function FindingsLink({ n, site, say = "offen" }: { n: number; site: string; say?: string }) {
  if (!n) return <>keine</>
  return <Link className="font-medium text-destructive underline underline-offset-2" to={`/findings?site=${encodeURIComponent(site)}`}>{n} {say}</Link>
}
