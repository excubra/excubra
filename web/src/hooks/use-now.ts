import { useEffect, useState } from "react"

// useNow is a clock that ticks: what an age is counted from, without asking the
// wall clock in the middle of a render.
export function useNow(everyMs = 30_000): number {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const i = setInterval(() => setNow(Date.now()), everyMs)
    return () => clearInterval(i)
  }, [everyMs])
  return now
}
