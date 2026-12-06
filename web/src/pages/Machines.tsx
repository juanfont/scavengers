import { useState, useEffect, useCallback } from 'react'
import { useAdmin } from '../contexts/AdminContext'
import { useBreadcrumb } from '../contexts/BreadcrumbContext'
import { getApiClient } from '../lib/api'
import type { Machine } from '../lib/types'
import { AddMachine } from '../components/AddMachine'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '../components/ui/table'
import { Button } from '../components/ui/button'
import { Badge } from '../components/ui/badge'
import { Alert, AlertDescription } from '../components/ui/alert'
import { toast } from 'sonner'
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
  const [error, setError] = useState<string | null>(null)
  const [approving, setApproving] = useState<string | null>(null)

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

  // Admin mode changes which machines the server lists.
  useEffect(() => {
    load()
  }, [load, isAdminMode])

  const approve = async (m: Machine) => {
    setApproving(m.id)
    try {
      await api.approveMachine(m.id)
      toast.success(`Approved ${m.node_name}`)
      await load()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Could not approve')
    } finally {
      setApproving(null)
    }
  }

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold">Machines</h1>

      <div className="rounded-lg border bg-card p-6">
        <AddMachine create={(c) => api.createMachine(c)} onAdded={load} />
      </div>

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
                {isAdminMode && <TableHead>Owner</TableHead>}
                <TableHead>State</TableHead>
                <TableHead>Node</TableHead>
                {isAdminMode && <TableHead />}
              </TableRow>
            </TableHeader>
            <TableBody>
              {machines?.length === 0 && (
                <TableRow>
                  <TableCell colSpan={isAdminMode ? 6 : 4} className="text-muted-foreground">
                    No machines yet.
                  </TableCell>
                </TableRow>
              )}
              {machines?.map((m) => (
                <TableRow key={m.id}>
                  <TableCell className="font-mono">{m.id}</TableCell>
                  <TableCell>{m.class}</TableCell>
                  {isAdminMode && <TableCell>{m.owner_email}</TableCell>}
                  <TableCell>
                    <StateBadge machine={m} />
                  </TableCell>
                  <TableCell className="font-mono">{m.node_name}</TableCell>
                  {isAdminMode && (
                    <TableCell className="text-right">
                      {stateLabel(m) === 'pending' && (
                        <Button size="sm" onClick={() => approve(m)} disabled={approving === m.id}>
                          {approving === m.id && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}
                          Approve
                        </Button>
                      )}
                    </TableCell>
                  )}
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </div>
  )
}
