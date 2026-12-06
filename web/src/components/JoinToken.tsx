import { useState } from 'react'
import { Button } from './ui/button'
import { Label } from './ui/label'
import { Alert, AlertDescription } from './ui/alert'
import { Copy } from 'lucide-react'

interface JoinTokenProps {
  token: string
  onDone: () => void
}

// JoinToken shows a join token once. The caller drops it on Done.
export function JoinToken({ token, onDone }: JoinTokenProps) {
  const [error, setError] = useState<string | null>(null)
  const [copied, setCopied] = useState(false)

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(token)
      setCopied(true)
    } catch {
      setError('Could not copy. Select the token and copy it by hand.')
    }
  }

  return (
    <div className="space-y-2 max-w-xl">
      <Label htmlFor="join-token">Join token</Label>
      <div className="flex gap-2">
        <code id="join-token" className="flex-1 select-all break-all rounded bg-muted px-3 py-2 font-mono text-sm">
          {token}
        </code>
        <Button type="button" variant="outline" onClick={copy}>
          <Copy className="mr-2 h-4 w-4" />
          {copied ? 'Copied' : 'Copy'}
        </Button>
      </div>
      <p className="text-sm text-muted-foreground">Shown once. Valid for 15 minutes.</p>
      <p className="text-sm text-muted-foreground">
        On the machine, run <code className="rounded bg-muted px-1">scav join</code> with this token, then start{' '}
        <code className="rounded bg-muted px-1">scav agent</code> within 10 minutes.
      </p>
      {error && (
        <Alert variant="destructive">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      <Button type="button" onClick={onDone}>
        Done
      </Button>
    </div>
  )
}
