/**
 * promptTotpCode asks a question that is confirmed with a code from the
 * authenticator app. Returns undefined if the admin cancels or enters nothing.
 */
export function promptTotpCode(question: string): string | undefined {
  return prompt(`${question}\n\nTo confirm, enter the current code from your authenticator app:`)?.trim() || undefined
}
