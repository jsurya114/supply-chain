// CopyCommand.jsx: a terminal command with a copy button.
import { Check, Copy } from 'lucide-react'
import { useEffect, useState } from 'react'
import IconButton from '../ui/IconButton'

const MESSAGE_TIME_MS = 2500

export default function CopyCommand({ command }) {
  const [status, setStatus] = useState('') // '', 'copied' or 'failed'

  // Clear the "Copied" message after a moment.
  useEffect(() => {
    if (!status) return undefined
    const timer = setTimeout(() => setStatus(''), MESSAGE_TIME_MS)
    return () => clearTimeout(timer)
  }, [status])

  async function copy() {
    try {
      await navigator.clipboard.writeText(command)
      setStatus('copied')
    } catch {
      setStatus('failed') // the browser said no, for example on a plain http address
    }
  }

  return (
    <div>
      <div className="command">
        <code className="command-text">{command}</code>
        <IconButton icon={status === 'copied' ? Check : Copy} label={`Copy command: ${command}`} onClick={copy} />
      </div>
      {/* Always on the page, so screen readers announce the text when it appears. */}
      <p className="command-status" role="status">
        {status === 'copied' && 'Copied.'}
        {status === 'failed' && "Couldn't copy. Select the command and copy it yourself."}
      </p>
    </div>
  )
}
