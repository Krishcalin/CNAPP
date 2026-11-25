import { createContext, useContext } from 'react'
import type { RunnerStatus, TourApi, TourState } from './types'

// The tour's context and hook, apart from TourProvider.tsx so React fast refresh can
// reload the provider component.
export interface TourCtx {
  state: TourState
  status: RunnerStatus
  api: TourApi
  galleryOpen: boolean
  openGallery: () => void
  closeGallery: () => void
}

export const Ctx = createContext<TourCtx | null>(null)

export function useTour(): TourCtx {
  const c = useContext(Ctx)
  if (!c) throw new Error('useTour must be used within a TourProvider')
  return c
}
