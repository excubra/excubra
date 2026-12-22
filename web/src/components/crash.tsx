import { Component, type ReactNode } from "react"
import { CircleAlert, RefreshCw } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Empty, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty"

/** Keeps a page that breaks from taking the console with it: the menu stays, and so does
 *  the way out. The message is for whoever is asked about it. */
export class Crash extends Component<{ children: ReactNode }, { error?: Error }> {
  state: { error?: Error } = {}
  static getDerivedStateFromError(error: Error) { return { error } }
  render() {
    if (!this.state.error) return this.props.children
    return (
      <Empty className="border"><EmptyHeader><EmptyMedia variant="icon"><CircleAlert /></EmptyMedia><EmptyTitle>Diese Seite lässt sich gerade nicht anzeigen</EmptyTitle></EmptyHeader>
        <Button size="sm" onClick={() => location.reload()}><RefreshCw />Neu laden</Button>
        <code className="max-w-full text-xs wrap-anywhere text-muted-foreground">{this.state.error.message}</code></Empty>
    )
  }
}
