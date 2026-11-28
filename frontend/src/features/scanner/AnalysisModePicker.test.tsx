import { useState } from 'react'
import { cleanup, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { AnalysisModePicker } from './AnalysisModePicker'
import type { AnalysisMode } from './analysisMode'

afterEach(cleanup)

function modeRadio(label: RegExp) {
  return screen.getByRole<HTMLInputElement>('radio', { name: label })
}

function ControlledPicker() {
  const [mode, setMode] = useState<AnalysisMode>('bandit')
  return <AnalysisModePicker value={mode} onChange={setMode} />
}

describe('AnalysisModePicker', () => {
  it('offers Bandit, LLM, and Hybrid in one labeled group', () => {
    render(<AnalysisModePicker value="bandit" onChange={vi.fn()} />)

    const group = screen.getByRole('group', { name: /analysis mode/i })
    expect(within(group).getAllByRole('radio')).toHaveLength(3)
    expect(modeRadio(/bandit/i).checked).toBe(true)
    expect(modeRadio(/llm/i).checked).toBe(false)
    expect(modeRadio(/hybrid/i).checked).toBe(false)
  })

  it('reflects changes to the selected mode provided by the parent', () => {
    const onChange = vi.fn()
    const { rerender } = render(<AnalysisModePicker value="bandit" onChange={onChange} />)

    rerender(<AnalysisModePicker value="hybrid" onChange={onChange} />)

    expect(modeRadio(/bandit/i).checked).toBe(false)
    expect(modeRadio(/hybrid/i).checked).toBe(true)
    expect(onChange).not.toHaveBeenCalled()
  })

  it('sends the API mode value when a user selects an option', async () => {
    const user = userEvent.setup()
    const onChange = vi.fn()
    render(<AnalysisModePicker value="bandit" onChange={onChange} />)

    await user.click(modeRadio(/llm/i))

    expect(onChange).toHaveBeenCalledExactlyOnceWith('llm')
  })

  it('supports keyboard navigation in a controlled group', async () => {
    const user = userEvent.setup()
    render(<ControlledPicker />)

    await user.tab()
    expect(document.activeElement).toBe(modeRadio(/bandit/i))
    await user.keyboard('{ArrowRight}')

    expect(document.activeElement).toBe(modeRadio(/llm/i))
    expect(modeRadio(/llm/i).checked).toBe(true)
    expect(modeRadio(/bandit/i).checked).toBe(false)
  })

  it('ignores selection attempts when disabled', async () => {
    const user = userEvent.setup()
    const onChange = vi.fn()
    render(<AnalysisModePicker value="bandit" onChange={onChange} disabled />)

    await user.click(modeRadio(/hybrid/i))

    expect(modeRadio(/bandit/i).checked).toBe(true)
    expect(onChange).not.toHaveBeenCalled()
    expect(screen.getAllByRole('radio').every((radio) => radio.matches(':disabled'))).toBe(true)
  })
})
