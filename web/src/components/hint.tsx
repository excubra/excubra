import { useRef, useState, type PointerEvent, type ReactNode } from "react"
import { Info } from "lucide-react"
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover"
import { cn } from "@/lib/utils"

// The page shows data, state and controls; the sentence that explains one of them stands
// behind this mark. It opens under the mouse, with the keyboard and with a tap.
export function Hint({ children, label = "Erklärung", className }: { children: ReactNode; label?: string; className?: string }) {
  const [open, setOpen] = useState(false)
  const timer = useRef(0)
  const over = (on: boolean) => (e: PointerEvent) => {
    if (e.pointerType !== "mouse") return
    window.clearTimeout(timer.current)
    timer.current = window.setTimeout(() => setOpen(on), 120)
  }
  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        {/* a click on what the mouse has already opened leaves it open */}
        <button type="button" aria-label={label} onPointerEnter={over(true)} onPointerLeave={over(false)} onClick={(e) => { if (open) e.preventDefault() }}
          className={cn("relative inline-flex size-4 shrink-0 items-center justify-center rounded-full text-muted-foreground transition-colors outline-none after:absolute after:-inset-2.5 hover:text-foreground focus-visible:ring-3 focus-visible:ring-ring/50 aria-expanded:text-foreground", className)}>
          <Info className="size-4" />
        </button>
      </PopoverTrigger>
      <PopoverContent align="start" collisionPadding={12} onOpenAutoFocus={(e) => e.preventDefault()} onPointerEnter={over(true)} onPointerLeave={over(false)}
        className="w-80 max-w-[calc(100vw-24px)] text-sm font-normal tracking-normal text-pretty normal-case">{children}</PopoverContent>
    </Popover>
  )
}
