import { describe, expect, it } from 'vitest'
import { describeError } from '../src/error-detail.ts'

const systemError = (message: string, fields: Record<string, unknown>): Error => Object.assign(new Error(message), fields)

describe('describeError', () => {
  it('keeps the cause undici hides behind "fetch failed"', () => {
    const cause = systemError('connect ECONNREFUSED 127.0.0.1:7890', {
      code: 'ECONNREFUSED', errno: -4078, syscall: 'connect', address: '127.0.0.1', port: 7890,
    })
    expect(describeError(new TypeError('fetch failed', { cause }))).toBe(
      'TypeError: fetch failed <- Error: connect ECONNREFUSED 127.0.0.1:7890 '
      + '(code=ECONNREFUSED errno=-4078 syscall=connect address=127.0.0.1 port=7890)',
    )
  })

  it('lists every member of an AggregateError', () => {
    const aggregate = new AggregateError([
      systemError('connect ETIMEDOUT ::1:443', { code: 'ETIMEDOUT' }),
      systemError('connect ETIMEDOUT 1.2.3.4:443', { code: 'ETIMEDOUT' }),
    ], '')
    const text = describeError(new TypeError('fetch failed', { cause: aggregate }))
    expect(text).toContain('AggregateError [')
    expect(text).toContain('::1:443 (code=ETIMEDOUT)')
    expect(text).toContain('1.2.3.4:443 (code=ETIMEDOUT)')
  })

  it('stops on a cyclic cause chain', () => {
    const a = new Error('a')
    const b = new Error('b', { cause: a })
    ;(a as { cause?: unknown }).cause = b
    expect(describeError(a)).toBe('Error: a <- Error: b')
  })

  it('renders non-errors as strings', () => {
    expect(describeError('boom')).toBe('boom')
  })
})
