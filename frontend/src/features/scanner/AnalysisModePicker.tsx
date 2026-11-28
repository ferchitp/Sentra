import type { AnalysisMode } from './analysisMode'

export interface AnalysisModePickerProps {
  value: AnalysisMode
  onChange: (mode: AnalysisMode) => void
  disabled?: boolean
}

export function AnalysisModePicker({
  value, // currenly selected mode
  onChange, //function that updates the parent's selection
  disabled = false, // whether selection is temporarily disabled
}: AnalysisModePickerProps) {
  return (
    <fieldset disabled={disabled}>
      <legend>Analysis mode</legend>

      <label>
        <input
          type="radio"
          name="analysis-mode"
          value="bandit"
          checked={value === "bandit"}
          onChange={() => onChange("bandit")}
        />
                Bandit
      </label>

      {/* LLM option */}
      <label>
        <input
          type="radio"
          name="analysis-mode"
          value="llm"
          checked={value === "llm"}
          onChange={() => onChange("llm")}
        />
        LLM
      </label>

      {/* Hybrid option */}
      <label>
        <input
          type="radio"
          name="analysis-mode"
          value="hybrid"
          checked={value === "hybrid"}
          onChange={() => onChange("hybrid")}
        />
        Hybrid
      </label>

    </fieldset>
  )
}
