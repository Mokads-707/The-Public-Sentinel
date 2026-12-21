import { useEffect, useState } from 'react'
import * as api from './bridge'
import type { AttackLink } from './types'

/** Attack graph links for a project. Re-fetched when the project or its findings change. */
export function useLinks(assessmentId: string | null, findingsKey: string) {
  const [links, setLinks] = useState<AttackLink[]>([])
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  useEffect(() => {
    let live = true
    if (!assessmentId) { setLinks([]); setLoading(false); return }
    setLoading(true)
    api.listAttackLinks(assessmentId)
      .then(l => { if (live) { setLinks(l); setError(null) } })
      .catch(e => { if (live) setError(String(e).replace(/^Error:\s*/, '')) })
      .finally(() => { if (live) setLoading(false) })
    return () => { live = false }
  }, [assessmentId, findingsKey])
  return { links, error, loading }
}
