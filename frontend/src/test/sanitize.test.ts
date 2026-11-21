import { describe, it, expect } from 'vitest'
import { sanitizeText } from '../utils/sanitize'

describe('sanitizeText (Task 30.6)', () => {
  it('passes plain text through unchanged', () => {
    expect(sanitizeText('Hello world 123!@#')).toBe('Hello world 123!@#')
    expect(sanitizeText('Standard phishing notification text.')).toBe(
      'Standard phishing notification text.'
    )
  })

  it('handles null, undefined, or empty string gracefully', () => {
    expect(sanitizeText('')).toBe('')
    expect(sanitizeText(null)).toBe('')
    expect(sanitizeText(undefined)).toBe('')
  })

  it('strips <script> tags and embedded content', () => {
    const malicious = 'Test<script>alert("XSS")</script>Message'
    expect(sanitizeText(malicious)).toBe('Testalert("XSS")Message')
  })

  it('strips HTML tags and attributes', () => {
    const html = '<div class="alert" onclick="evil()"><span style="color:red">Warning</span></div>'
    expect(sanitizeText(html)).toBe('Warning')
  })

  it('strips anchor tags from suspicious links', () => {
    const link = '<a href="http://evil.com">Click Here</a>'
    expect(sanitizeText(link)).toBe('Click Here')
  })
})
