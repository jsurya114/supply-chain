// PasswordInput.jsx: an Input for passwords with an eye button to show or hide what was typed.
// It is the normal Input underneath; we only switch its type between "password" and "text".
import { Eye, EyeOff } from 'lucide-react'
import { useState } from 'react'
import IconButton from './IconButton'
import Input from './Input'

export default function PasswordInput(props) {
  const [isVisible, setIsVisible] = useState(false)

  return (
    <Input
      {...props}
      type={isVisible ? 'text' : 'password'}
      trailing={
        <IconButton
          icon={isVisible ? EyeOff : Eye}
          label={isVisible ? 'Hide password' : 'Show password'}
          aria-pressed={isVisible}
          className="ui-icon-button--bare"
          onClick={() => setIsVisible((wasVisible) => !wasVisible)}
        />
      }
    />
  )
}
