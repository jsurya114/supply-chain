// Radar.jsx: a flat radar that sweeps round while a scan runs. Purely decorative.
// Drawn with plain SVG: three rings, a crosshair, one translucent wedge that rotates
// (the sweep), and a few dots ("blips") that fade in and out like things being found.
// No gradients: the wedge is one flat colour with some transparency.

// Where the blips sit, and how late each one starts its fade (so they appear one after another).
const BLIPS = [
  { x: 150, y: 70, delay: '0.4s' },
  { x: 72, y: 96, delay: '1.4s' },
  { x: 128, y: 150, delay: '2.2s' },
  { x: 86, y: 152, delay: '0.9s' },
]

export default function Radar() {
  return (
    <svg className="radar" viewBox="0 0 220 220" aria-hidden="true" focusable="false">
      <circle cx="110" cy="110" r="100" className="radar-ring" />
      <circle cx="110" cy="110" r="66" className="radar-ring" />
      <circle cx="110" cy="110" r="33" className="radar-ring" />
      <line x1="110" y1="10" x2="110" y2="210" className="radar-ring" />
      <line x1="10" y1="110" x2="210" y2="110" className="radar-ring" />

      {BLIPS.map((blip) => (
        <circle key={`${blip.x}-${blip.y}`} cx={blip.x} cy={blip.y} r="4" className="radar-blip" style={{ animationDelay: blip.delay }} />
      ))}

      {/* the rotating sweep: a wedge of about 55 degrees. It turns clockwise, so the bright line
          sits on the FRONT edge of the wedge (the right-hand one), like a real radar. */}
      <g className="radar-sweep">
        <path d="M110 110 L110 10 A100 100 0 0 1 192 52 Z" className="radar-wedge" />
        <line x1="110" y1="110" x2="192" y2="52" className="radar-edge" />
      </g>
    </svg>
  )
}
