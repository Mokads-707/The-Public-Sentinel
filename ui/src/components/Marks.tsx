import { CircleDashed, CircleHalf, Info, Question, SealCheck } from '@phosphor-icons/react'
import type { Icon } from '@phosphor-icons/react'
import type { Severity, VerificationStatus } from '../lib/types'
import { slug, statusClass } from '../lib/format'

/* Each status has its own Phosphor glyph, so it reads in grayscale and for color-vision deficiency. */
const STATUS_ICON: Record<VerificationStatus, { icon: Icon; weight: 'fill' | 'regular' | 'bold' }> = {
  Confirmed: { icon: SealCheck, weight: 'fill' },
  Detected: { icon: CircleHalf, weight: 'fill' },
  'Needs Manual Verification': { icon: Question, weight: 'regular' },
  Potential: { icon: CircleDashed, weight: 'bold' },
  Informational: { icon: Info, weight: 'regular' },
}

export function StatusMark({ status, label = false }: { status: VerificationStatus; label?: boolean }) {
  const { icon: I, weight } = STATUS_ICON[status]
  return (
    <span className="status" title={label ? undefined : status}>
      <I size={15} weight={weight} className={`status-icon si-${slug(status)}`} aria-hidden="true" />
      {label ? <span className="status-label">{status}</span> : <span className="sr-only">{status}</span>}
    </span>
  )
}

/** Severity is a short bar plus the word, never color alone. */
export function SeverityTag({ severity, compact = false }: { severity: Severity; compact?: boolean }) {
  return (
    <span className={`sev sev-${slug(severity)}`}>
      <span className="sev-bar" aria-hidden="true" />
      {compact && severity === 'Informational' ? 'Info' : severity}
    </span>
  )
}

export function Method({ m }: { m: string }) {
  return <span className={`method method-${m.toLowerCase()}`}>{m}</span>
}

export function Code({ code }: { code: number }) {
  return <span className={`code ${statusClass(code)}`}>{code || '-'}</span>
}

/** The Vigil mark (assets/logo.svg): a vesica lens with a white core, the
    watchful eye. `flat` draws it in currentColor for small monochrome places. */
export function Logo({ size = 22, flat = false }: { size?: number; flat?: boolean }) {
  return (
    <svg width={size} height={size} viewBox="0 0 48 48" aria-hidden="true" className="logo">
      {!flat && (
        <defs>
          <linearGradient id="vigil-stroke" x1="0.2" y1="0" x2="0.8" y2="1">
            <stop offset="0" stopColor="#F6E6FF" /><stop offset="0.28" stopColor="#D06BF7" />
            <stop offset="0.62" stopColor="#7A3CF0" /><stop offset="1" stopColor="#3B1FB0" />
          </linearGradient>
        </defs>
      )}
      <path d="M24 4A25.39 25.39 0 0 1 24 44A25.39 25.39 0 0 1 24 4Z" fill="none"
        stroke={flat ? 'currentColor' : 'url(#vigil-stroke)'} strokeWidth="3.4" />
      <circle cx="24" cy="24" r="4" className="logo-core" />
    </svg>
  )
}

/** Starfield behind empty canvases (Constellation). `scanning` runs a slow
    sweep (CSS only, transform/opacity, off under reduced motion). */
export function Lattice({ scanning = false }: { scanning?: boolean }) {
  return (
    <div className={'lattice' + (scanning ? ' is-scanning' : '')} aria-hidden="true">
      {scanning && <span className="lattice-sweep" />}
    </div>
  )
}

export function Kbd({ children }: { children: React.ReactNode }) {
  return <kbd className="kbd">{children}</kbd>
}
