import { useEffect, useRef, useState } from 'react'
import { Link, useLocation } from 'react-router'
import { api, DATA_CHANGED, type StarterLimits } from '../api/client.ts'

// Shown on every page while a Starter server is above the plan's limits, which
// happens when Pro ends. It has no close button on purpose: it goes away once
// the server is back within the limits or on Pro.
export default function StarterLimitNotice({ canUpgrade }: { canUpgrade: boolean }) {
  const { pathname } = useLocation()
  const [limits, setLimits] = useState<StarterLimits | null>(null)
  const latest = useRef(0)

  useEffect(() => {
    const load = () => {
      const call = ++latest.current
      api.starterLimits()
        .then(l => { if (call === latest.current) setLimits(l) })
        .catch(() => { /* keep showing what we last knew */ })
    }
    load()
    window.addEventListener(DATA_CHANGED, load)
    return () => window.removeEventListener(DATA_CHANGED, load)
  }, [pathname])

  if (!limits?.over_limit) return null

  const { domains, domains_over_mailbox_limit: crowded, starter_max_domains: maxDomains, starter_max_mailboxes_per_domain: maxMailboxes } = limits
  const one = crowded === 1
  let facts: string, blocked: string
  if (domains <= maxDomains) {
    facts = `${crowded} ${one ? 'domain has' : 'domains have'} more than the ${maxMailboxes} mailboxes Starter includes.`
    blocked = `mailboxes to ${one ? 'it' : 'them'}`
  } else if (crowded === 0) {
    facts = `It has ${domains} domains and Starter includes ${maxDomains}.`
    blocked = 'domains'
  } else {
    facts = `It has ${domains} domains (Starter includes ${maxDomains}), and ${crowded} of them ${one ? 'has' : 'have'} more than ${maxMailboxes} mailboxes.`
    blocked = `domains, or mailboxes to ${one ? 'that one' : 'those'},`
  }

  return (
    <div className="alert alert-limit" role="status">
      <strong>This server is above the Starter limits.</strong> {facts}{' '}
      Your email keeps working, but you can't add more {blocked} on Starter.{' '}
      {canUpgrade ? <Link to="/admin/license">Upgrade to Pro</Link> : 'A super admin can upgrade to Pro'} for
      unlimited domains and mailboxes.
    </div>
  )
}
