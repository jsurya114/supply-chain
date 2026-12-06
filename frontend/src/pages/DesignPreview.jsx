// DesignPreview.jsx: a review page (open /design) that shows every reusable component in
// every state next to the palette and fonts. It is for checking the design; it is not part of
// the product and will be removed after the redesign is approved.
import { Copy, Download, Search, ShieldCheck } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import Navbar from '../components/Navbar'
import Badge from '../components/ui/Badge'
import Button from '../components/ui/Button'
import Card from '../components/ui/Card'
import Gauge from '../components/ui/Gauge'
import IconButton from '../components/ui/IconButton'
import Input from '../components/ui/Input'
import Logo from '../components/ui/Logo'
import { PRODUCT_NAME } from '../utils/brand'

// Names of the colour variables in theme.css. We show the swatch AND read its value
// back from the page, so this file never repeats a colour code.
const PALETTE = [
  { group: 'Surfaces', names: ['--color-bg', '--color-card', '--color-border'] },
  { group: 'Text', names: ['--color-text', '--color-muted'] },
  { group: 'Accent', names: ['--color-accent', '--color-accent-hover', '--color-on-accent'] },
  { group: 'Severity (risk only)', names: ['--color-low', '--color-medium', '--color-high', '--color-critical'] },
]

function Swatch({ name }) {
  // Read the colour code back from the page and write it straight into the element.
  const valueRef = useRef(null)
  useEffect(() => {
    valueRef.current.textContent = getComputedStyle(document.documentElement).getPropertyValue(name).trim()
  }, [name])

  return (
    <div className="design-swatch">
      <span className="design-swatch-color" style={{ background: `var(${name})` }} aria-hidden="true" />
      <span className="mono small">{name}</span>
      <span ref={valueRef} className="mono small muted" />
    </div>
  )
}

export default function DesignPreview() {
  const [name, setName] = useState('')

  return (
    <>
      <Navbar />
      <main className="ui-container design-page">
        <header className="design-intro">
          <h1>Design preview</h1>
          <p className="muted">Every reusable component of {PRODUCT_NAME}, built only from the variables in theme.css.</p>
        </header>

        <Card title="Colours">
          <div className="design-palette">
            {PALETTE.map((group) => (
              <div key={group.group}>
                <p className="design-label">{group.group}</p>
                {group.names.map((name) => (
                  <Swatch key={name} name={name} />
                ))}
              </div>
            ))}
          </div>
        </Card>

        <Card title="Typography">
          <p className="design-label">Page title (Inter)</p>
          <h1>Know what's inside your code.</h1>
          <p className="design-label">Body text and a muted label</p>
          <p>Every package is checked against public vulnerability databases.</p>
          <p className="muted small">Scanned 6 Dec 2026 · 60 dependencies</p>
          <p className="design-label">Package names, versions and CVE ids (JetBrains Mono)</p>
          <p>
            <code>lodash@4.17.15</code> · <code>CVE-2021-23337</code> · <code>npm install lodash@4.17.21</code>
          </p>
          <p className="design-label">A bold number, as on a card</p>
          <p className="design-big-number">42</p>
        </Card>

        <Card title="Buttons" icon={ShieldCheck}>
          <div className="design-row">
            <Button>Scan project</Button>
            <Button icon={Search}>With an icon</Button>
            <Button variant="secondary">Secondary</Button>
            <Button variant="ghost">Ghost</Button>
            <Button isLoading>Scanning</Button>
            <Button disabled>Disabled</Button>
            <Button variant="secondary" to="/design">As a link</Button>
            <IconButton icon={Copy} label="Copy command" />
            <IconButton icon={Download} label="Download report" />
          </div>
        </Card>

        <Card title="Badges">
          <div className="design-row">
            <Badge level="Critical" />
            <Badge level="High" />
            <Badge level="Medium" />
            <Badge level="Low" />
            <Badge level="Unknown" />
            <Badge tone="neutral">Transitive</Badge>
            <Badge tone="accent">Direct</Badge>
          </div>
        </Card>

        <Card title="Inputs">
          <div className="design-inputs">
            <Input id="demo-name" label="Name" placeholder="Asha" value={name} onChange={(event) => setName(event.target.value)} />
            <Input id="demo-url" label="GitHub link" hint="A public repository, like https://github.com/owner/repo" placeholder="https://github.com/…" />
            <Input id="demo-error" label="Email" defaultValue="asha@" error="Please enter a valid email address." />
            <Input id="demo-disabled" label="Disabled" defaultValue="Can't edit this" disabled />
          </div>
        </Card>

        <Card title="Risk gauge">
          <div className="design-gauges">
            {[12, 45, 68, 92].map((score) => (
              <Gauge key={score} score={score} />
            ))}
          </div>
        </Card>

        <Card title="Logo">
          <div className="design-row">
            <Logo />
            <Logo size={48} />
            <Logo showName={false} />
          </div>
        </Card>
      </main>
    </>
  )
}
