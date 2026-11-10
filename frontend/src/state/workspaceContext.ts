import { createContext, useContext } from 'react'
import type { WorkspaceOption } from '../lib/workspace'

// The workspace context, apart from its provider (state/workspace.tsx) so that file
// exports only a component (react/only-export-components).
export type WorkspaceValue = {
  options: WorkspaceOption[]
  active: string | null
  setWorkspace: (ws: string) => void
  rejected: string | null
  dismissRejected: () => void
}

export const WorkspaceCtx = createContext<WorkspaceValue>({
  options: [], active: null, setWorkspace: () => {}, rejected: null, dismissRejected: () => {},
})

export const useWorkspace = () => useContext(WorkspaceCtx)
