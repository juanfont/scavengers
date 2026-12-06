import { format } from 'date-fns'
import type { Machine } from '../lib/types'
import { Badge } from './ui/badge'

// LendingState shows whether a machine lends and, if not, why, with the
// admin's note, the holds its agent reported and its last report.
export function LendingState({ machine }: { machine: Machine }) {
  const reason = machine.lending ? 'lending' : machine.lending_reason || 'unknown'
  const holds = machine.holds ?? []
  return (
    <div className="space-y-1">
      <Badge variant={machine.lending ? 'default' : 'outline'}>{reason}</Badge>
      {machine.admin_hold && machine.admin_note && (
        <div className="text-xs text-muted-foreground">{machine.admin_note}</div>
      )}
      {holds.length > 0 && <div className="text-xs text-muted-foreground">holds {holds.join(', ')}</div>}
      {machine.last_report && (
        <div className="text-xs text-muted-foreground">
          last report {format(new Date(machine.last_report), 'HH:mm:ss')}
        </div>
      )}
    </div>
  )
}
