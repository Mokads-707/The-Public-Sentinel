import { createContext, useContext } from 'react'
import type { Assessment, HistoryEntry, LoginStep, ProxyStatus, ScanFinding, UiFinding, View } from './lib/types'

/** One pipeline row's progress. */
export interface ScanRun {
  stage: string
  done: boolean
  found: number
}

/** A scan job's full state, owned by the app shell so navigating between tabs
    never destroys it. The backend job is independent of any view; this mirrors
    it for rendering and is rehydrated from the core's task registry on reload. */
export interface ScanJobState {
  assessmentId: string | null
  running: boolean
  cancelling: boolean
  finished: boolean
  error: string
  runs: Record<string, ScanRun>
  results: ScanFinding[]
  taskId: string | null
  startedAt: string | null
  /** Phase reported by the core registry (used for recovery after a reload). */
  phase: string
  progress: number | null
}

export const emptyScanJob = (): ScanJobState => ({
  assessmentId: null,
  running: false,
  cancelling: false,
  finished: false,
  error: '',
  runs: {},
  results: [],
  taskId: null,
  startedAt: null,
  phase: '',
  progress: null,
})

export interface AppState {
  assessments: Assessment[]
  selected: Assessment | null
  select: (id: string | null) => void
  refreshAssessments: () => Promise<void>
  openNewProject: () => void
  projectsLoaded: boolean
  projectsError: string | null

  findings: UiFinding[]
  findingsLoading: boolean
  findingsError: string | null
  refreshFindings: () => Promise<void>
  focusFinding: string | null
  setFocusFinding: (id: string | null) => void
  /** Link to select when the attack graph opens. */
  focusLink: string | null
  setFocusLink: (id: string | null) => void

  proxy: ProxyStatus | null
  setProxy: (p: ProxyStatus) => void
  traffic: HistoryEntry[]
  freshIds: Set<string>
  trafficError: string | null
  refreshTraffic: () => Promise<void>

  repeaterReq: string
  setRepeaterReq: (s: string | ((cur: string) => string)) => void
  toRepeater: (raw: string) => void

  /** Extra endpoint URLs queued from the site map for the next scan; the
      Scanner consumes and clears them when it starts. */
  scanUrls: string[] | null
  setScanUrls: (urls: string[] | null) => void
  toScanner: (urls: string[]) => void

  /** Live scan job state, independent of which view is mounted. */
  scan: ScanJobState
  startScan: (
    target: string,
    login: LoginStep | null,
    extras: string[] | null,
    ruleIds: string[] | null,
  ) => Promise<void>
  cancelScan: () => Promise<void>

  view: View
  go: (v: View) => void
  fail: (e: unknown) => void
}

export const AppContext = createContext<AppState | null>(null)

export function useApp(): AppState {
  const ctx = useContext(AppContext)
  if (!ctx) throw new Error('useApp outside AppContext')
  return ctx
}
