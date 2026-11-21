import { describe, it, expect } from 'vitest'
import { render, screen } from '@testing-library/react'
import IocList from '../components/IocList'
import type { Ioc } from '../types'

describe('IocList (Task 30.2)', () => {
  const sampleIocs: Ioc[] = [
    { type: 'url', value: 'http://malicious-login.com/auth' },
    { type: 'domain', value: 'malicious-login.com' },
    { type: 'ip_address', value: '198.51.100.42' },
    { type: 'email_address', value: 'attacker@evil.com' },
  ]

  it('renders a list of IOCs and strictly asserts no <a> elements are present', () => {
    const { container } = render(<IocList iocs={sampleIocs} />)

    // Check all types and values are displayed
    expect(screen.getByText('http://malicious-login.com/auth')).toBeInTheDocument()
    expect(screen.getByText('malicious-login.com')).toBeInTheDocument()
    expect(screen.getByText('198.51.100.42')).toBeInTheDocument()
    expect(screen.getByText('attacker@evil.com')).toBeInTheDocument()

    // Assert NO <a> elements exist in the entire container
    const links = container.querySelectorAll('a')
    expect(links.length).toBe(0)

    // Assert each value is rendered inside a <code> element
    const codeElements = container.querySelectorAll('code')
    expect(codeElements.length).toBe(sampleIocs.length)
  })

  it('renders clean empty state when iocs array is empty', () => {
    render(<IocList iocs={[]} />)
    expect(screen.getByText(/No indicators of compromise extracted/i)).toBeInTheDocument()
  })
})
