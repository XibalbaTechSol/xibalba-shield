import { useEffect, useId, useState } from 'react'
import { Activity } from 'lucide-react'

let renderQueue = Promise.resolve()

export function MermaidDiagram({ chart, label }) {
  const id = useId().replaceAll(':', '')
  const [svg, setSvg] = useState('')
  const [error, setError] = useState('')

  useEffect(() => {
    let active = true
    renderQueue = renderQueue.then(() => import('mermaid')).then(({ default: mermaid }) => {
      const scope = document.documentElement
      const token = (name, fallback) =>
        getComputedStyle(scope).getPropertyValue(name).trim() || fallback
      mermaid.initialize({
        startOnLoad: false,
        securityLevel: 'strict',
        theme: 'base',
        themeVariables: {
          background: token('--bg-inset', '#080b0f'),
          primaryColor: token('--bg-raise2', '#171c26'),
          primaryTextColor: token('--text', '#e6edf3'),
          primaryBorderColor: token('--border-strong', '#2d3748'),
          lineColor: token('--accent', '#22c55e'),
          secondaryColor: token('--bg-raise', '#11151d'),
          tertiaryColor: token('--bg', '#0b0e13'),
          edgeLabelBackground: token('--bg-raise', '#11151d'),
          fontFamily: token('--sans', 'Inter, system-ui, sans-serif'),
          fontSize: '12.5px',
        },
        flowchart: {
          curve: 'monotoneX',
          htmlLabels: true,
          nodeSpacing: 46,
          rankSpacing: 54,
          padding: 16,
          useMaxWidth: true,
        },
      })
      return mermaid.render(`mermaid-${id}`, chart)
    })
    renderQueue.then(({ svg: rendered }) => { if (active) setSvg(rendered) })
      .catch(() => { if (active) setError('Diagram unavailable') })
    return () => { active = false }
  }, [chart, id])

  return (
    <div className="mermaid-frame" role="img" aria-label={label}>
      <div className="mermaid-frame-header">
        <span className="mermaid-frame-title">
          <Activity size={12} aria-hidden="true" />
          {label || 'Architecture Topology'}
        </span>
        <span className="mermaid-frame-badge">TOPOLOGY SPECIFICATION</span>
      </div>
      {svg ? (
        <div className="mermaid-svg" dangerouslySetInnerHTML={{ __html: svg }} />
      ) : (
        <span className="mermaid-loading">{error || 'Rendering architecture…'}</span>
      )}
    </div>
  )
}
