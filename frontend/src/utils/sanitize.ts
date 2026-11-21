/**
 * Sanitize untrusted text by stripping all HTML tags.
 * Ensures API strings and IOC values cannot inject markup into the DOM.
 */
export function sanitizeText(str: string | null | undefined): string {
  if (!str) return ''
  return str.replace(/<[^>]*>?/gm, '')
}
