import { describe, it, expect } from 'vitest'
import { render, screen } from '@testing-library/react'
import React from 'react'

const SampleComponent: React.FC<{ title: string }> = ({ title }) => {
  return (
    <div data-testid="sample-container" className="p-4 bg-gray-900 text-white">
      <h1>{title}</h1>
      <p>Infrastructure smoke test component</p>
    </div>
  )
}

describe('Frontend Testing Infrastructure (Task 29)', () => {
  it('renders React component and finds text with Testing Library', () => {
    render(<SampleComponent title="PhishScope Testing Pipeline" />)
    expect(screen.getByText('PhishScope Testing Pipeline')).toBeInTheDocument()
  })

  it('verifies jest-dom matchers work properly', () => {
    render(<SampleComponent title="Match Test" />)
    const element = screen.getByTestId('sample-container')
    expect(element).toBeInTheDocument()
    expect(element).toHaveClass('bg-gray-900')
    expect(element).toBeVisible()
  })
})
