import { useEffect, useState } from 'react'
import { Alert, AlertDescription } from './ui/alert'

// GlobalHold says when scav-server hold --all has paused every machine. It
// reads the hold on mount and every 30 s.
export function GlobalHold({ read }: { read: () => Promise<{ hold: boolean }> }) {
  const [state, setState] = useState<'on' | 'off' | 'error' | null>(null)
  useEffect(() => {
    let live = true
    const load = () =>
      read().then(
        (r) => live && setState(r.hold ? 'on' : 'off'),
        () => live && setState('error'),
      )
    load()
    const t = setInterval(load, 30_000)
    return () => {
      live = false
      clearInterval(t)
    }
  }, [read])

  if (state === 'on') {
    return (
      <Alert variant="destructive">
        <AlertDescription>Lending is paused on every machine. An admin ran scav-server hold --all.</AlertDescription>
      </Alert>
    )
  }
  if (state === 'error') {
    return (
      <Alert variant="destructive">
        <AlertDescription>Could not read the global hold.</AlertDescription>
      </Alert>
    )
  }
  return null
}
