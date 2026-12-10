// DropZone.jsx: the big area where you drop (or browse for) package.json / package-lock.json.
//
// It is a <label> around a real file input, so clicking anywhere opens the file picker and
// the keyboard works too (Tab to it, press Enter or Space). The input itself is hidden
// visually but still there for keyboards and screen readers.
// After a file is chosen the zone turns into a small card showing the file, with a remove button.
import { FileJson, Upload, X } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import { formatFileSize } from '../../utils/format'
import IconButton from '../ui/IconButton'

export default function DropZone({ file, error, onFileChosen, onFileRemoved }) {
  const [isDragging, setIsDragging] = useState(false) // true while a file is being dragged over the zone
  const inputRef = useRef(null)
  const removeRef = useRef(null)
  const userSwapped = useRef(false) // true when the user just chose or removed a file here

  // Choosing a file replaces the drop zone with the file card (and removing does the reverse),
  // so the thing the keyboard was on disappears. Move focus to its replacement.
  useEffect(() => {
    if (!userSwapped.current) return
    userSwapped.current = false
    const target = file ? removeRef.current : inputRef.current
    target?.focus()
  }, [file])

  function choose(chosenFile) {
    userSwapped.current = true
    onFileChosen(chosenFile)
  }

  function remove() {
    userSwapped.current = true
    onFileRemoved()
  }

  function handleDrop(event) {
    event.preventDefault() // stop the browser from opening the file itself
    setIsDragging(false)
    const droppedFile = event.dataTransfer.files[0]
    if (droppedFile) choose(droppedFile)
  }

  if (file) {
    return (
      <div className="dropzone-file">
        <FileJson size={28} className="dropzone-file-icon" aria-hidden="true" />
        <div className="dropzone-file-text">
          <span className="mono dropzone-file-name">{file.name}</span>
          <span className="muted small">{formatFileSize(file.size)}</span>
        </div>
        <IconButton ref={removeRef} icon={X} label={`Remove ${file.name}`} onClick={remove} />
      </div>
    )
  }

  return (
    <div>
      <label
        className={`dropzone ${isDragging ? 'dropzone--dragging' : ''} ${error ? 'dropzone--error' : ''}`}
        onDragOver={(event) => { event.preventDefault(); setIsDragging(true) }}
        onDragLeave={() => setIsDragging(false)}
        onDrop={handleDrop}
      >
        <input
          ref={inputRef}
          type="file"
          className="visually-hidden"
          accept=".json,application/json"
          aria-describedby={error ? 'dropzone-error' : undefined}
          onChange={(event) => {
            if (event.target.files[0]) choose(event.target.files[0])
          }}
        />
        <Upload size={32} className="dropzone-icon" aria-hidden="true" />
        <span className="dropzone-title">Drop your lockfile here</span>
        <span className="muted">
          <code>package-lock.json</code> or <code>package.json</code>, or <span className="dropzone-browse">browse your files</span>
        </span>
      </label>
      {error && (
        <p id="dropzone-error" className="ui-field-error dropzone-error" role="alert">
          {error}
        </p>
      )}
    </div>
  )
}
