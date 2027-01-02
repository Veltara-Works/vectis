import { useState, useEffect, FormEvent } from 'react'
import { api, type DNSRecord } from '../api/client.ts'
import BackupNotice from '../components/BackupNotice.tsx'
import DnsRecordTable from '../components/DnsRecordTable.tsx'
import OldMailChoice, { oldMailOf, type OldMail } from '../components/OldMailChoice.tsx'
import { extractError } from '../lib/errors.ts'

interface Domain {
  id: string; name: string; active: boolean; dkim_enabled: boolean;
  dkim_selector: string; verification_status?: string; verification_token?: string; created_at: string;
}

interface Mailbox {
  id: string; domain_id: string; local_part: string;
  display_name?: string; quota_mb: number; active: boolean; created_at: string;
}

interface Check { name: string; status: string; value?: string; hint?: string }

const STEPS = [
  { num: 1, title: 'Add Domain', desc: 'Register your first domain' },
  { num: 2, title: 'DNS Records', desc: 'Configure MX, SPF, DKIM & DMARC' },
  { num: 3, title: 'Verify Domain', desc: 'Prove domain ownership via TXT record' },
  { num: 4, title: 'Create Mailbox', desc: 'Set up your first email account' },
  { num: 5, title: 'Deliverability', desc: 'Check your email configuration' },
]

const recordTitles: Record<DNSRecord['id'], string> = {
  mx: 'MX Record', spf: 'SPF Record', dkim: 'DKIM Record', dkim_next: 'New DKIM Record', dmarc: 'DMARC Record',
  verification: 'Verification TXT Record', server_spf: 'Server SPF Record',
}

export default function SetupWizard({ webmailURL }: { webmailURL?: string }) {
  const [step, setStep] = useState(1)
  const [domains, setDomains] = useState<Domain[]>([])
  const [mailboxes, setMailboxes] = useState<Mailbox[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')

  // Step 1 — domain creation
  const [domainName, setDomainName] = useState('')
  const [createdDomain, setCreatedDomain] = useState<Domain | null>(null)

  // Step 2 — DNS records
  const [records, setRecords] = useState<DNSRecord[]>([])
  const [recordsFailed, setRecordsFailed] = useState(false)

  // Step 3 — verification
  const [verifying, setVerifying] = useState(false)
  const [verifyHint, setVerifyHint] = useState<{ name: string; value: string } | null>(null)

  // Step 4 — mailbox creation
  const [mbForm, setMbForm] = useState({ local_part: '', password: '', display_name: '', quota_mb: '1024' })
  const [showPassword, setShowPassword] = useState(false)
  const [passwordError, setPasswordError] = useState('')
  const [oldMail, setOldMail] = useState<OldMail | null>(null)
  const [copied, setCopied] = useState('')

  // Step 5 — deliverability
  const [checks, setChecks] = useState<Check[]>([])
  const [checkLoading, setCheckLoading] = useState(false)

  // Server hostname for the "Connect Your Mail App" panel: the server's real
  // name, not a guess based on the mail domain.
  const [serverHost, setServerHost] = useState('')

  // Load existing state to determine starting step
  useEffect(() => {
    loadState()
  }, [])

  const loadRecords = async (domainId: string) => {
    setRecordsFailed(false)
    try {
      const dns = await api.dnsRecords(domainId)
      setRecords(dns.records)
      setServerHost(dns.server)
    } catch {
      setRecordsFailed(true)
    }
  }

  const loadState = async () => {
    setLoading(true)
    try {
      const allDomains = await api.listDomains()
      setDomains(allDomains || [])

      if (allDomains && allDomains.length > 0) {
        const domain = allDomains[0]
        setCreatedDomain(domain as Domain)

        await loadRecords(domain.id)

        const mbs = await api.listMailboxes(domain.id)
        setMailboxes(mbs || [])
        if (mbs && mbs.length > 0) {
          setStep(5) // All done except deliverability review
        } else if (domain.verification_status === 'verified') {
          setStep(4) // Need mailbox
        } else {
          setStep(3) // Need verification
        }
      }
      // else step stays at 1
    } catch {
      setError('Failed to load setup state')
    } finally {
      setLoading(false)
    }
  }

  const activeDomain = createdDomain
  const verification = records.find(r => r.id === 'verification')
    ?? (verifyHint && { type: 'TXT', name: verifyHint.name, value: verifyHint.value })

  // ─── Step 1: Create domain ───
  const handleCreateDomain = async (e: FormEvent) => {
    e.preventDefault()
    setError(''); setSuccess('')
    try {
      const result = await api.createDomain(domainName)
      const allDomains = await api.listDomains()
      const domain = (allDomains || []).find((d: Domain) => d.id === result.domain.id) || allDomains[0]
      setCreatedDomain(domain as Domain)
      setDomains(allDomains || [])

      await loadRecords(result.domain.id)

      setSuccess(`Domain ${result.domain.name} created`)
      setStep(2)
    } catch (err: unknown) {
      setError(extractError(err, 'Failed to create domain'))
    }
  }

  // ─── Step 3: Verify domain ───
  const handleVerify = async () => {
    if (!activeDomain) return
    setError(''); setSuccess(''); setVerifying(true)
    try {
      const result = await api.verifyDomain(activeDomain.id)
      if (result.found) {
        setSuccess('Domain verified successfully!')
        setCreatedDomain({ ...activeDomain, verification_status: 'verified' })
        setVerifyHint(null)
        setStep(4)
      } else {
        setVerifyHint({ name: result.txt_record_name, value: result.txt_record_value })
        setError('TXT record not found yet. Add the record shown below and try again.')
      }
    } catch (err: unknown) {
      setError(extractError(err, 'Verification failed'))
    } finally {
      setVerifying(false)
    }
  }

  // ─── Step 4: Create mailbox ───
  const generatePassword = (): string => {
    const lower = 'abcdefghijklmnopqrstuvwxyz'
    const upper = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
    const digits = '0123456789'
    const symbols = '!@#$%&*-_=+'
    const all = lower + upper + digits + symbols
    const arr = new Uint8Array(20)
    crypto.getRandomValues(arr)
    let pw = lower[arr[0] % lower.length]
      + upper[arr[1] % upper.length]
      + digits[arr[2] % digits.length]
      + symbols[arr[3] % symbols.length]
    for (let i = 4; i < arr.length; i++) pw += all[arr[i] % all.length]
    return pw.split('').sort(() => Math.random() - 0.5).join('')
  }

  const validatePassword = (pw: string): string => {
    if (pw.length < 12) return 'Password must be at least 12 characters'
    if (!/[a-zA-Z]/.test(pw)) return 'Password must contain at least one letter'
    if (!/[0-9]/.test(pw)) return 'Password must contain at least one number'
    return ''
  }

  const copyToClipboard = (text: string, label: string) => {
    navigator.clipboard.writeText(text).then(() => {
      setCopied(label); setTimeout(() => setCopied(''), 2000)
    })
  }

  const newAddress = `${mbForm.local_part}@${activeDomain?.name}`

  const handleCreateMailbox = async (existing?: 'keep' | 'delete') => {
    if (!activeDomain) return
    setError(''); setSuccess('')
    const pwErr = validatePassword(mbForm.password)
    if (pwErr) { setPasswordError(pwErr); return }
    setPasswordError('')
    try {
      const created = await api.createMailbox(
        activeDomain.id, mbForm.local_part, mbForm.password,
        mbForm.display_name || undefined, parseInt(mbForm.quota_mb) || undefined, existing
      )
      setOldMail(null)
      setSuccess(`Mailbox ${created.local_part}@${activeDomain.name} created`)
      const mbs = await api.listMailboxes(activeDomain.id)
      setMailboxes(mbs || [])
      setStep(5)
    } catch (err: unknown) {
      const old = oldMailOf(err, newAddress)
      setOldMail(old)
      if (old) return
      setError(extractError(err, 'Failed to create mailbox'))
    }
  }

  // ─── Step 5: Deliverability ───
  const runDeliverability = async () => {
    if (!activeDomain) return
    setCheckLoading(true); setError('')
    try {
      const result = await api.deliverability(activeDomain.id)
      setChecks(result?.checks || [])
    } catch (err: unknown) {
      setError(extractError(err, 'Failed to run checks'))
    } finally {
      setCheckLoading(false)
    }
  }

  useEffect(() => {
    if (step === 5 && activeDomain && checks.length === 0) runDeliverability()
  }, [step])

  const checkLabel = (name: string) => {
    switch (name) {
      case 'mx': return 'MX Record'
      case 'spf': return 'SPF Record'
      case 'dkim': return 'DKIM Record'
      case 'dmarc': return 'DMARC Policy'
      case 'ptr': return 'PTR (Reverse DNS)'
      default: return name.toUpperCase()
    }
  }

  const statusBadge = (status: string) => {
    switch (status) {
      case 'pass': return 'badge-success'
      case 'fail': return 'badge-danger'
      default: return 'badge-warning'
    }
  }

  if (loading) {
    return <div style={{ display: 'flex', justifyContent: 'center', padding: '4rem', color: 'var(--text-muted)' }}>Loading setup state...</div>
  }

  const passCount = checks.filter(c => c.status === 'pass').length
  const allPassed = checks.length > 0 && passCount === checks.length

  return (
    <div>
      <h2 className="page-title">Setup Wizard</h2>

      {/* Progress bar */}
      <div className="wizard-steps">
        {STEPS.map(s => (
          <div key={s.num} className={`wizard-step ${step === s.num ? 'wizard-step-active' : ''} ${step > s.num ? 'wizard-step-done' : ''}`}>
            <div className="wizard-step-num">
              {step > s.num ? '\u2713' : s.num}
            </div>
            <div className="wizard-step-label">
              <div className="wizard-step-title">{s.title}</div>
              <div className="wizard-step-desc">{s.desc}</div>
            </div>
          </div>
        ))}
      </div>

      {error && <div className="alert alert-error">{error}</div>}
      {success && <div className="alert alert-success">{success}</div>}

      {/* ─── Step 1: Add Domain ─── */}
      {step === 1 && (
        <div className="card">
          <h3 style={{ marginTop: 0, marginBottom: '0.5rem' }}>Add Your Domain</h3>
          <p className="text-muted mb-1">
            Enter the domain name you want to use for email. This will be the part after the @ in your email addresses.
          </p>
          <form onSubmit={handleCreateDomain}>
            <div className="form-group">
              <label>Domain Name</label>
              <input value={domainName} onChange={e => setDomainName(e.target.value)}
                placeholder="example.com" required autoFocus />
            </div>
            <button className="btn" type="submit">Create Domain</button>
          </form>
        </div>
      )}

      {/* ─── Step 2: DNS Records ─── */}
      {step === 2 && activeDomain && (
        <div>
          <div className="card">
            <h3 style={{ marginTop: 0, marginBottom: '0.5rem' }}>Configure DNS Records</h3>
            <p className="text-muted mb-1">
              Your domain needs these records for email delivery and security.
              Add them where <strong>{activeDomain.name}</strong>'s DNS is
              managed — usually your domain registrar (GoDaddy, Namecheap,
              etc.) or <strong>Cloudflare</strong> if your nameservers point
              there. Use the <em>Copy</em> buttons to take over each name and value.
            </p>
            <p className="text-muted mb-1" style={{ fontSize: '0.9em' }}>
              Not sure where to go? Check your registrar's dashboard for a
              "DNS" or "Nameservers" section. If the nameservers read{' '}
              <code>*.ns.cloudflare.com</code>, your DNS lives at Cloudflare.
            </p>
            <p className="text-muted mb-1" style={{ fontSize: '0.9em' }}>
              Most providers add the domain to the name themselves, so enter only the part in front of it, and <code>@</code>{' '}
              for the domain itself. If yours wants the full name, or shows the domain twice after saving, correct the name.
            </p>
          </div>

          {records.map(rec => (
            <div className="card" key={rec.id}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <strong>{recordTitles[rec.id]}</strong>
                <span className={`badge ${rec.required ? 'badge-warning' : 'badge-success'}`}>
                  {rec.required ? 'required' : rec.id === 'verification' ? 'optional' : 'recommended'}
                </span>
              </div>
              {rec.id === 'verification' && (
                <p className="text-muted" style={{ fontSize: '0.85rem', margin: '0.5rem 0 0' }}>
                  Marks the domain as verified in Vectis. Mail works without it, and you can add it later.
                </p>
              )}
              {rec.id === 'server_spf' && (
                <p className="text-muted" style={{ fontSize: '0.85rem', margin: '0.5rem 0 0' }}>
                  Lets password reset and alert emails from this server reach other mail providers.
                  Add it where the DNS for <strong>{rec.name}</strong> is managed. You only need it once per server.
                  If that name already has an SPF record, add <code>a</code> to it instead of creating a second one.
                </p>
              )}
              {rec.id === 'dmarc' && (
                <p className="text-muted" style={{ fontSize: '0.85rem', margin: '0.5rem 0 0' }}>
                  Other mail providers send reports to <strong>dmarc@{activeDomain.name}</strong>. If you want to read them,
                  create a mailbox or an alias with that address.
                </p>
              )}
              <DnsRecordTable record={rec} what={recordTitles[rec.id]} />
            </div>
          ))}
          {recordsFailed && (
            <div className="alert alert-error">
              The records could not be loaded.{' '}
              <button className="btn btn-sm" onClick={() => loadRecords(activeDomain.id)}>Try again</button>
            </div>
          )}

          <p className="text-muted" style={{ fontSize: '0.85rem', marginBottom: '1rem' }}>
            DNS changes can take up to 24 hours to propagate. You can proceed to verification once your records are in place.
          </p>

          <div style={{ display: 'flex', gap: '0.5rem' }}>
            <button className="btn" onClick={() => setStep(3)}>Continue to Verification</button>
          </div>
        </div>
      )}

      {/* ─── Step 3: Verify Domain ─── */}
      {step === 3 && activeDomain && (
        <div>
          <div className="card">
            <h3 style={{ marginTop: 0, marginBottom: '0.5rem' }}>Verify Domain Ownership</h3>
            <p className="text-muted mb-1">
              Click the button below to check if your DNS TXT verification record for <strong>{activeDomain.name}</strong> has propagated.
            </p>

            <p className="text-muted mb-1">
              Sending and receiving mail doesn't wait for this step. You can go on now and verify later on the Domains page.
            </p>

            {verification && (
              <div style={{ background: 'var(--bg)', borderRadius: '6px', padding: '1rem', marginBottom: '1rem' }}>
                <p className="text-muted" style={{ fontSize: '0.85rem', marginBottom: '0.5rem' }}>This TXT record has to be in your DNS:</p>
                <DnsRecordTable record={verification} what="verification record" />
              </div>
            )}

            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem' }}>
              <button className="btn" onClick={handleVerify} disabled={verifying}>
                {verifying ? 'Checking...' : 'Verify Now'}
              </button>
              <button className="btn" style={{ background: 'var(--bg-input)' }} onClick={() => {
                setError(''); setStep(mailboxes.length > 0 ? 5 : 4)
              }}>
                Continue without verifying
              </button>
              <button className="btn btn-sm" style={{ background: 'var(--bg-input)' }} onClick={() => setStep(2)}>
                Back to DNS Records
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ─── Step 4: Create Mailbox ─── */}
      {step === 4 && activeDomain && (
        <div className="card">
          <h3 style={{ marginTop: 0, marginBottom: '0.5rem' }}>Create Your First Mailbox</h3>
          <p className="text-muted mb-1">
            Set up an email account on <strong>{activeDomain.name}</strong>. A welcome email with connection details will be delivered to the new mailbox.
          </p>
          <form onSubmit={e => { e.preventDefault(); handleCreateMailbox() }}>
            <div className="form-group">
              <label>Username</label>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <input value={mbForm.local_part} onChange={e => setMbForm({ ...mbForm, local_part: e.target.value })}
                  placeholder="e.g. john.doe" required autoFocus style={{ flex: 1 }} />
                <span className="text-muted">@{activeDomain.name}</span>
              </div>
            </div>
            <div className="form-group">
              <label>Password</label>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <input type={showPassword ? 'text' : 'password'} value={mbForm.password}
                  onChange={e => { setMbForm({ ...mbForm, password: e.target.value }); setPasswordError('') }}
                  placeholder="Min 12 characters, letters + numbers" required style={{ flex: 1 }} />
                <button type="button" className="btn btn-sm" onClick={() => setShowPassword(!showPassword)}
                  style={{ whiteSpace: 'nowrap' }}>{showPassword ? 'Hide' : 'Show'}</button>
                <button type="button" className="btn btn-sm" onClick={() => {
                  const pw = generatePassword(); setMbForm({ ...mbForm, password: pw }); setShowPassword(true); setPasswordError('')
                }} style={{ whiteSpace: 'nowrap' }}>Generate</button>
                {mbForm.password && <button type="button" className="btn btn-sm" onClick={() => copyToClipboard(mbForm.password, 'pw')}
                  style={{ whiteSpace: 'nowrap' }}>{copied === 'pw' ? 'Copied!' : 'Copy'}</button>}
              </div>
              {passwordError && <small style={{ color: 'var(--danger)', marginTop: '0.25rem', display: 'block' }}>{passwordError}</small>}
              {mbForm.password && !passwordError && (
                <small style={{ color: mbForm.password.length >= 12 && /[a-zA-Z]/.test(mbForm.password) && /[0-9]/.test(mbForm.password) ? 'var(--success)' : 'var(--warning)', marginTop: '0.25rem', display: 'block' }}>
                  {mbForm.password.length < 12 ? `${mbForm.password.length}/12 characters` : 'Password meets requirements'}
                </small>
              )}
            </div>
            <div className="form-group">
              <label>Display Name (optional)</label>
              <input value={mbForm.display_name} onChange={e => setMbForm({ ...mbForm, display_name: e.target.value })}
                placeholder="John Doe" />
            </div>
            <div className="form-group">
              <label>Quota (MB)</label>
              <input type="number" value={mbForm.quota_mb} onChange={e => setMbForm({ ...mbForm, quota_mb: e.target.value })} />
            </div>
            {oldMail?.address === newAddress
              ? <OldMailChoice oldMail={oldMail} onChoose={handleCreateMailbox} onCancel={() => setOldMail(null)} />
              : <button className="btn" type="submit">Create Mailbox</button>}
          </form>
        </div>
      )}

      {/* ─── Step 5: Deliverability Review ─── */}
      {step === 5 && activeDomain && (
        <div>
          <div className="card">
            <h3 style={{ marginTop: 0, marginBottom: '0.5rem' }}>Deliverability Review</h3>
            <p className="text-muted mb-1">
              Checking email configuration for <strong>{activeDomain.name}</strong>. All checks should pass for reliable email delivery.
            </p>
            {checks.length > 0 && (
              <div style={{ marginBottom: '0.5rem' }}>
                <span className={`badge ${allPassed ? 'badge-success' : 'badge-warning'}`}>
                  {passCount}/{checks.length} checks passed
                </span>
              </div>
            )}
            <button className="btn btn-sm" onClick={runDeliverability} disabled={checkLoading}>
              {checkLoading ? 'Checking...' : 'Refresh'}
            </button>
          </div>

          {checkLoading && checks.length === 0 && (
            <div className="card"><p className="text-muted">Running deliverability checks...</p></div>
          )}

          {checks.map(check => (
            <div className="card" key={check.name}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: check.value || (check.status !== 'pass' && check.hint) ? '0.75rem' : 0 }}>
                <strong>{checkLabel(check.name)}</strong>
                <span className={`badge ${statusBadge(check.status)}`}>{check.status}</span>
              </div>
              {check.value && (
                <p className="mono text-muted" style={{ wordBreak: 'break-all', marginBottom: check.status !== 'pass' && check.hint ? '0.5rem' : 0 }}>
                  {check.value}
                </p>
              )}
              {check.status !== 'pass' && check.hint && (
                <p style={{ color: check.status === 'fail' ? 'var(--danger)' : 'var(--warning)', fontSize: '0.85rem' }}>
                  {check.hint}
                </p>
              )}
            </div>
          ))}

          {mailboxes.length > 0 && serverHost && (
            <div className="card">
              <h3 style={{ marginTop: 0, marginBottom: '0.5rem' }}>Connect Your Mail App</h3>
              <p className="text-muted mb-1">
                Use these settings in Outlook, Apple Mail, Thunderbird, or any
                IMAP/SMTP client. SSL/TLS is recommended — the alternative
                (STARTTLS on 587/143) works but is less robust on flaky networks.
              </p>
              <div className="card" style={{ background: 'var(--bg-input)', marginBottom: '0.75rem' }}>
                <strong>Secure SSL/TLS Settings (Recommended)</strong>
                <table style={{ marginTop: '0.5rem', width: '100%' }}>
                  <tbody>
                    <tr>
                      <td className="text-muted" style={{ width: '180px', verticalAlign: 'top' }}>Username</td>
                      <td className="mono">{mailboxes[0].local_part}@{activeDomain.name}</td>
                    </tr>
                    <tr>
                      <td className="text-muted" style={{ verticalAlign: 'top' }}>Password</td>
                      <td>The mailbox password you set when creating it.</td>
                    </tr>
                    <tr>
                      <td className="text-muted" style={{ verticalAlign: 'top' }}>Incoming Server</td>
                      <td>
                        <div className="mono">{serverHost}</div>
                        <div className="mono text-muted" style={{ fontSize: '0.85rem' }}>IMAP Port: 993 &nbsp;&nbsp; POP3 Port: 995</div>
                      </td>
                    </tr>
                    <tr>
                      <td className="text-muted" style={{ verticalAlign: 'top' }}>Outgoing Server</td>
                      <td>
                        <div className="mono">{serverHost}</div>
                        <div className="mono text-muted" style={{ fontSize: '0.85rem' }}>SMTP Port: 465 (SSL) or 587 (STARTTLS)</div>
                      </td>
                    </tr>
                    <tr>
                      <td className="text-muted">Authentication</td>
                      <td>Required for IMAP, POP3, and SMTP.</td>
                    </tr>
                    {webmailURL && (
                      <tr>
                        <td className="text-muted">Webmail</td>
                        <td><a className="mono" href={webmailURL} target="_blank" rel="noopener noreferrer">{webmailURL}<span className="sr-only"> (opens in a new tab)</span></a></td>
                      </tr>
                    )}
                  </tbody>
                </table>
                <button className="btn btn-sm mt-1" onClick={() => copyToClipboard(
                  `Username: ${mailboxes[0].local_part}@${activeDomain.name}\nIncoming (IMAP/SSL): ${serverHost}:993\nIncoming (POP3/SSL): ${serverHost}:995\nOutgoing (SMTP/SSL): ${serverHost}:465\nOutgoing (SMTP/STARTTLS): ${serverHost}:587`,
                  'connect'
                )}>
                  {copied === 'connect' ? 'Copied!' : 'Copy All Settings'}
                </button>
              </div>
              <p className="text-muted" style={{ fontSize: '0.85rem' }}>
                <strong>IMAP vs POP3:</strong> IMAP keeps mail in sync across devices (read on phone, marked read on laptop too).
                POP3 downloads mail to one device only — older clients sometimes default to it. <strong>Use IMAP unless you have a specific reason not to.</strong>
              </p>
            </div>
          )}

          <BackupNotice />

          {allPassed && (
            <div className="card" style={{ borderColor: 'var(--success)' }}>
              <h3 style={{ marginTop: 0, color: 'var(--success)' }}>Setup Complete!</h3>
              <p className="text-muted">
                Your mail server is fully configured and ready to send and receive email.
                You can manage domains, mailboxes, and aliases from the admin panel.
              </p>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
