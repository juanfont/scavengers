import { useState, type FormEvent } from 'react'
import type { CreateMachineResponse } from '../lib/types'
import { Button } from './ui/button'
import { Input } from './ui/input'
import { Label } from './ui/label'
import { Alert, AlertDescription } from './ui/alert'
import { Loader2, Plus } from 'lucide-react'
import { JoinToken } from './JoinToken'

interface AddMachineProps {
  create: (machineClass: string) => Promise<CreateMachineResponse>
  onAdded: () => void
}

// AddMachine adds a machine and shows its join token once. The token lives only
// in this component's state and is dropped on Done.
export function AddMachine({ create, onAdded }: AddMachineProps) {
  const [machineClass, setMachineClass] = useState('')
  const [token, setToken] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      const resp = await create(machineClass.trim())
      setToken(resp.token)
      setMachineClass('')
      onAdded()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not add the machine')
    } finally {
      setBusy(false)
    }
  }

  if (token) {
    return <JoinToken token={token} onDone={() => setToken(null)} />
  }

  return (
    <form onSubmit={submit} className="space-y-2 max-w-xl">
      <Label htmlFor="machine-class">Class</Label>
      <div className="flex gap-2">
        <Input
          id="machine-class"
          value={machineClass}
          onChange={(e) => setMachineClass(e.target.value)}
          placeholder="rtx4090-24g"
        />
        <Button type="submit" disabled={busy || !machineClass.trim()}>
          {busy ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Plus className="mr-2 h-4 w-4" />}
          Add machine
        </Button>
      </div>
      {error && (
        <Alert variant="destructive">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
    </form>
  )
}
