import { useState, useEffect, useCallback } from 'react'
import { useAdmin } from '../contexts/AdminContext'
import { useBreadcrumb } from '../contexts/BreadcrumbContext'
import { getApiClient } from '../lib/api'
import type { Machine } from '../lib/types'
import { AddMachine } from '../components/AddMachine'
import { MachineActions } from '../components/MachineActions'
import { LendingState } from '../components/LendingState'
import { JoinToken } from '../components/JoinToken'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '../components/ui/table'
import { Badge } from '../components/ui/badge'
import { Alert, AlertDescription } from '../components/ui/alert'
import { Loader2 } from 'lucide-react'

// stateLabel is what the list shows for a machine: its newest install's state,
// or retired once the machine itself is.
function stateLabel(m: Machine): string {
  if (m.retired_at) return 'retired'
  return m.state || 'not joined'
}

function StateBadge({ machine }: { machine: Machine }) {
  const label = stateLabel(machine)
  const variant = label === 'active' ? 'default' : label === 'pending' ? 'secondary' : 'outline'
  return <Badge variant={variant}>{label}</Badge>
}

export default function Machines() {
  const { setItems } = useBreadcrumb()
  const { isAdminMode } = useAdmin()
  const [machines, setMachines] = useState<Machine[] | null>(null)
  const [teams, setTeams] = useState<string[]>([])
  const [error, setError] = useState<string | null>(null)
  // issued is a new join token for an existing machine, shown once.
  const [issued, setIssued] = useState<{ id: string; token: string } | null>(null)

  const api = getApiClient()

  useEffect(() => {
    setItems([{ label: 'Machines' }])
    return () => setItems([])
  }, [setItems])

  const load = useCallback(async () => {
    try {
      setMachines(await api.getMachines())
      setError(null)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not list machines')
    }
  }, [api])

  useEffect(() => {
    api.getTeams().then(setTeams, () => setTeams([]))
  }, [api])

  // Admin mode changes which machines the server lists.
  useEffect(() => {
    load()
  }, [load, isAdminMode])

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold">Machines</h1>

      <div className="rounded-lg border bg-card p-6">
        <AddMachine create={(c, t) => api.createMachine(c, t)} teams={teams} onAdded={load} />
      </div>

      {issued && (
        <div className="rounded-lg border bg-card p-6 space-y-2">
          <p className="text-sm">
            New join token for <span className="font-mono">{issued.id}</span>. An install that joins with it replaces
            the machine's current one.
          </p>
          <JoinToken token={issued.token} onDone={() => setIssued(null)} />
        </div>
      )}

      {error && (
        <Alert variant="destructive">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}

      {machines === null && !error ? (
        <Loader2 className="h-5 w-5 animate-spin text-muted-foreground" />
      ) : (
        <div className="rounded-lg border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Machine</TableHead>
                <TableHead>Class</TableHead>
                <TableHead>Team</TableHead>
                {isAdminMode && <TableHead>Owner</TableHead>}
                <TableHead>State</TableHead>
                <TableHead>Lending</TableHead>
                <TableHead>Node</TableHead>
                <TableHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {machines?.length === 0 && (
                <TableRow>
                  <TableCell colSpan={isAdminMode ? 8 : 7} className="text-muted-foreground">
                    No machines yet.
                  </TableCell>
                </TableRow>
              )}
              {machines?.map((m) => (
                <TableRow key={m.id}>
                  <TableCell className="font-mono">{m.id}</TableCell>
                  <TableCell>{m.class}</TableCell>
                  <TableCell>{m.team || <span className="text-muted-foreground">none, lends nothing</span>}</TableCell>
                  {isAdminMode && <TableCell>{m.owner_email}</TableCell>}
                  <TableCell>
                    <StateBadge machine={m} />
                  </TableCell>
                  <TableCell>
                    <LendingState machine={m} />
                  </TableCell>
                  <TableCell className="font-mono">{m.node_name}</TableCell>
                  <TableCell className="text-right">
                    <MachineActions
                      machine={m}
                      admin={isAdminMode}
                      approve={(id) => api.approveMachine(id)}
                      retire={(id) => api.retireMachine(id)}
                      hold={(id, note) => api.holdMachine(id, note)}
                      release={(id) => api.releaseMachine(id)}
                      newToken={(id) => api.newJoinToken(id)}
                      onToken={(id, token) => setIssued({ id, token })}
                      onChanged={load}
                    />
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </div>
  )
}
