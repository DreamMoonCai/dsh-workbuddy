/**
 * Render an error together with everything it wraps.
 *
 * undici reports every network failure as `TypeError: fetch failed` and puts the
 * reason (`ECONNREFUSED`, `UND_ERR_CONNECT_TIMEOUT`, a TLS failure, a proxy
 * refusal) on `error.cause`; `String(error)` drops it. This walks the
 * `cause` chain and the members of an `AggregateError`, and keeps the Node
 * system-error fields that name the failing endpoint.
 *
 * @module dsh-workbuddy/error-detail
 */

/** System-error fields that identify what failed and where. */
const DETAIL_FIELDS = ['code', 'errno', 'syscall', 'hostname', 'address', 'port'] as const

/** Stop walking after this many links, so a cyclic `cause` cannot loop forever. */
const MAX_DEPTH = 8

function describeOne(error: unknown): string {
  if (!(error instanceof Error)) return String(error)
  const head = error.message === '' ? error.name : `${error.name}: ${error.message}`
  const record = error as unknown as Record<string, unknown>
  const details = DETAIL_FIELDS
    .filter(field => record[field] !== undefined && record[field] !== null && record[field] !== '')
    .map(field => `${field}=${String(record[field])}`)
  return details.length === 0 ? head : `${head} (${details.join(' ')})`
}

/**
 * One line naming the error and every cause beneath it, outermost first.
 *
 * @example
 * `TypeError: fetch failed <- Error: connect ECONNREFUSED 127.0.0.1:7890 (code=ECONNREFUSED syscall=connect address=127.0.0.1 port=7890)`
 */
export function describeError(error: unknown): string {
  const parts: string[] = []
  const seen = new Set<unknown>()
  let current: unknown = error
  while (current !== undefined && current !== null && !seen.has(current) && parts.length < MAX_DEPTH) {
    seen.add(current)
    let part = describeOne(current)
    if (current instanceof AggregateError && current.errors.length > 0) {
      part += ` [${current.errors.map(inner => describeError(inner)).join('; ')}]`
    }
    parts.push(part)
    current = current instanceof Error ? current.cause : undefined
  }
  return parts.join(' <- ')
}
