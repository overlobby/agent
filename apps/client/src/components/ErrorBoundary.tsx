import { Component, type ReactNode } from 'react'
import { NoAnswer } from './Gate.tsx'

/** A screen that throws while drawing shows the no-answer screen, with a reload, instead of an empty window. */
export class ErrorBoundary extends Component<{ children: ReactNode; reload?: () => void }, { failed: boolean }> {
  state = { failed: false }

  static getDerivedStateFromError() {
    return { failed: true }
  }

  render() {
    if (!this.state.failed) return this.props.children
    return <NoAnswer retry={this.props.reload ?? (() => window.location.reload())} />
  }
}
