import { useState } from 'react'
import type { Machine } from '../lib/types'
import { Button } from './ui/button'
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
  newToken: (id: string) => Promise<string>
  // onToken gets a new join token, to show once.
  onToken: (id: string, token: string) => void
  onChanged: () => void
}

// MachineActions are the buttons on one machine's row. The owner and admins
// get a new join token; admins also approve and retire.
export function MachineActions({ machine, admin, approve, retire, newToken, onToken, onChanged }: MachineActionsProps) {
  const [busy, setBusy] = useState<string | null>(null)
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
