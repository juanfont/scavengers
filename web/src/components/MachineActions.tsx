import { useState } from 'react'
import type { Machine } from '../lib/types'
import { Button } from './ui/button'
import { Input } from './ui/input'
import { Label } from './ui/label'
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from './ui/alert-dialog'
import { toast } from 'sonner'
import { Loader2 } from 'lucide-react'

interface MachineActionsProps {
  machine: Machine
  // admin is true for an admin in admin mode.
  admin: boolean
  approve: (id: string) => Promise<unknown>
  retire: (id: string) => Promise<unknown>
  hold: (id: string, note: string) => Promise<unknown>
  release: (id: string) => Promise<unknown>
  update: (id: string) => Promise<unknown>
  newToken: (id: string) => Promise<string>
  // onToken gets a new join token, to show once.
  onToken: (id: string, token: string) => void
  onChanged: () => void
}

// MachineActions are the buttons on one machine's row. The owner and admins
// get a new join token; admins also approve, hold, release, update and
// retire.
export function MachineActions({
  machine,
  admin,
  approve,
  retire,
  hold,
  release,
  update,
  newToken,
  onToken,
  onChanged,
}: MachineActionsProps) {
  const [busy, setBusy] = useState<string | null>(null)
  const [note, setNote] = useState('')
  if (machine.retired_at) return null

  const act = async (what: string, fn: () => Promise<void>) => {
    setBusy(what)
    try {
      await fn()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : `Could not ${what}`)
    } finally {
      setBusy(null)
    }
  }
  const spin = (what: string) => busy === what && <Loader2 className="mr-2 h-4 w-4 animate-spin" />

  return (
    <div className="flex justify-end gap-2">
      <Button
        size="sm"
        variant="outline"
        disabled={busy !== null}
        onClick={() => act('get a token', async () => onToken(machine.id, await newToken(machine.id)))}
      >
        {spin('get a token')}
        New join token
      </Button>
      {admin && machine.state === 'pending' && (
        <Button
          size="sm"
          disabled={busy !== null}
          onClick={() =>
            act('approve', async () => {
              await approve(machine.id)
              toast.success(`Approved ${machine.node_name}`)
              onChanged()
            })
          }
        >
          {spin('approve')}
          Approve
        </Button>
      )}
      {admin && !machine.admin_hold && (
        <AlertDialog onOpenChange={(open) => open && setNote('')}>
          <AlertDialogTrigger asChild>
            <Button size="sm" variant="outline" disabled={busy !== null}>
              {spin('hold')}
              Hold
            </Button>
          </AlertDialogTrigger>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>Hold machine {machine.id}?</AlertDialogTitle>
              <AlertDialogDescription>
                It lends nothing until released. Its agent takes it back from borrowed work within seconds. The
                owner sees the note.
              </AlertDialogDescription>
            </AlertDialogHeader>
            <div className="space-y-2">
              <Label htmlFor={`hold-note-${machine.id}`}>Note</Label>
              <Input id={`hold-note-${machine.id}`} value={note} onChange={(e) => setNote(e.target.value)} />
            </div>
            <AlertDialogFooter>
              <AlertDialogCancel>Cancel</AlertDialogCancel>
              <AlertDialogAction
                onClick={() =>
                  act('hold', async () => {
                    await hold(machine.id, note)
                    toast.success(`Held ${machine.id}`)
                    onChanged()
                  })
                }
              >
                Hold machine
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      )}
      {admin && machine.admin_hold && (
        <AlertDialog>
          <AlertDialogTrigger asChild>
            <Button size="sm" variant="outline" disabled={busy !== null}>
              {spin('release')}
              Release
            </Button>
          </AlertDialogTrigger>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>Release machine {machine.id}?</AlertDialogTitle>
              <AlertDialogDescription>
                It lends again once nothing else holds it.
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>Cancel</AlertDialogCancel>
              <AlertDialogAction
                onClick={() =>
                  act('release', async () => {
                    await release(machine.id)
                    toast.success(`Released ${machine.id}`)
                    onChanged()
                  })
                }
              >
                Release machine
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      )}
      {admin && machine.state === 'active' && (
        <AlertDialog>
          <AlertDialogTrigger asChild>
            <Button size="sm" variant="outline" disabled={busy !== null}>
              {spin('update')}
              Update
            </Button>
          </AlertDialogTrigger>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>Update machine {machine.id}?</AlertDialogTitle>
              <AlertDialogDescription>
                Its agent fetches the scav this server carries on its next report, checks the signature and starts
                again on it. Nothing starts on the machine while it restarts.
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>Cancel</AlertDialogCancel>
              <AlertDialogAction
                onClick={() =>
                  act('update', async () => {
                    await update(machine.id)
                    toast.success(`Updating ${machine.id}`)
                    onChanged()
                  })
                }
              >
                Update machine
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      )}
      {admin && (
        <AlertDialog>
          <AlertDialogTrigger asChild>
            <Button size="sm" variant="destructive" disabled={busy !== null}>
              {spin('retire')}
              Retire
            </Button>
          </AlertDialogTrigger>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>Retire machine {machine.id}?</AlertDialogTitle>
              <AlertDialogDescription>
                Its nodes leave the cluster, its tailnet nodes are expired and its join tokens stop working. A
                retired machine cannot join again. Add it anew instead.
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>Cancel</AlertDialogCancel>
              <AlertDialogAction
                onClick={() =>
                  act('retire', async () => {
                    await retire(machine.id)
                    toast.success(`Retired ${machine.id}`)
                    onChanged()
                  })
                }
              >
                Retire machine
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      )}
    </div>
  )
}
