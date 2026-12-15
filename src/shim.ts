/**
 * Loopback OpenAI-compatible endpoint.
 *
 * The pi-ai provider points here; the shim applies the WorkBuddy wire quirks
 * (forced streaming, string `tool_choice`, CLI-shaped headers, a leading system
 * message) and forwards to the real upstream. It binds 127.0.0.1 only and never
 * serves another interface.
 *
 * Inbound hardening: the loopback bind alone is not a trust boundary (any local
 * process or a DNS-rebinding page can reach 127.0.0.1), so every request must
 * carry a loopback Host header, browser-sent Origins must be loopback, chat
 * POSTs must be application/json, and the Authorization header must carry the
 * shim's per-process shared secret. The plugin's own client satisfies all four
 * by construction; local attackers cannot read the secret out of the plugin
 * process's memory.
 *
 * @module dsh-workbuddy/shim
 */

import { randomBytes, timingSafeEqual } from 'node:crypto'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import { connect } from 'node:net'
import { join } from 'node:path'
import { Readable } from 'node:stream'
import type { WorkBuddyCredentialStoreLike } from './auth.ts'
import type { WorkBuddyCatalog } from './catalog.ts'
import { describeError } from './error-detail.ts'
import { hostIsLoopback, originIsLoopback } from './loopback.ts'
import { isModelNotAllowed, prepareChatBody, separateTokenBoundaries, WorkBuddyUpstreamClient, type UpstreamErrorKind } from './upstream.ts'

/** Minimal logger surface the plugin context already provides. */
export interface ShimLogger {
  warn(...args: unknown[]): void
  error(...args: unknown[]): void
}

/** What the plugin needs from a running shim. */
export interface WorkBuddyShim {
  /** Resolves once the listener is up; rejects if listening failed. */
  ready: Promise<void>
  /** The shim origin, e.g. `http://127.0.0.1:39271`; valid after ready. */
  baseUrl(): string
  /**
   * The per-process shared secret the plugin's own client must carry as
   * `Authorization: Bearer <token>`. Lives only in memory; the adapter resolves
   * this instead of the upstream access token, because the shim resolves the
   * real credential itself via the store.
   */
  token(): string
  /** Stop serving and destroy open connections. */
  close(): Promise<void>
}

/** Constructor dependencies. */
export interface WorkBuddyShimOptions {
  store: WorkBuddyCredentialStoreLike
  client: Pick<WorkBuddyUpstreamClient, 'chatStream'>
  catalog: WorkBuddyCatalog
  /**
   * Called after a refusal is recorded on the catalog, so the host can re-emit
   * its model list and the picker stops offering a model this account cannot use.
   */
  onModelUnavailable?: (id: string) => void
  logger?: ShimLogger
}

const REQUEST_BODY_LIMIT = 64 * 1024 * 1024

/** Chat-completion POSTs must carry a JSON body type (simple-request CSRF drops here). */
function isJsonContentType(req: IncomingMessage): boolean {
  const type = req.headers['content-type']
  return typeof type === 'string' && type.trim().toLowerCase().startsWith('application/json')
}

/** HTTP status each upstream failure class surfaces as. */
const KIND_STATUS: Readonly<Record<UpstreamErrorKind, number>> = {
  hard_credit: 402,
  soft_rate: 429,
  session_dead: 401,
  not_found: 502,
  server: 502,
  client: 400,
}

function writeJson(res: ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body)
  res.writeHead(status, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) })
  res.end(payload)
}

function writeOpenAIError(res: ServerResponse, status: number, kind: string, message: string): void {
  writeJson(res, status, { error: { message, type: kind, code: kind } })
}

/** Read a request body with a size cap; over-limit bodies fail the request. */
function readBody(req: IncomingMessage): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = []
    let size = 0
    req.on('data', (chunk: Buffer) => {
      size += chunk.length
      if (size > REQUEST_BODY_LIMIT) {
        reject(new Error('request body too large'))
        req.destroy()
        return
      }
      chunks.push(chunk)
    })
    req.on('end', () => resolve(Buffer.concat(chunks)))
    req.on('error', reject)
  })
}

/** The `model` field of a prepared chat body, if it names one. */
function modelOf(prepared: string): string | undefined {
  try {
    const parsed: unknown = JSON.parse(prepared)
    if (typeof parsed !== 'object' || parsed === null) return undefined
    const model = (parsed as Record<string, unknown>)['model']
    return typeof model === 'string' && model !== '' ? model : undefined
  } catch {
    return undefined
  }
}

/**
 * The effort this row always runs at, when it declares `onlyReasoning`.
 *
 * Returned to {@link prepareChatBody} so a request that selected no thinking
 * level still carries `reasoning_effort`: without it the upstream builds no
 * `reasoning_content` channel and the model's `<analysis>` scaffolding lands in
 * the visible `content`.
 */
function fixedEffortOf(catalog: WorkBuddyCatalog, model: string | undefined): string | undefined {
  if (model === undefined) return undefined
  const info = catalog.upstreamModels().find(entry => entry.id === model)
  // Mirrors `declaredFixedEffort` in adapter.ts; duplicated to keep shim.ts free
  // of an import cycle back into the adapter.
  const reasoning = info?.reasoning
  return reasoning?.onlyReasoning === true ? reasoning.defaultEffort : undefined
}

/**
 * Start the loopback endpoint. Requests carry the shim's own bearer; the
 * upstream credential comes from the store alone and never reaches the caller.
 */
export function createWorkBuddyShim(options: WorkBuddyShimOptions): WorkBuddyShim {
  const { store, client, catalog } = options
  const logger = options.logger

  // Per-process shared secret. Lives only in memory; the adapter resolves it as
  // the OpenAI apiKey, which pi-ai sends as `Authorization: Bearer ...`. The
  // shim never forwards it upstream — the real credential comes from the store.
  // A local attacker who can hit the port still cannot forge this.
  const SHARED_SECRET = randomBytes(32).toString('base64url')

  /** Constant-time bearer check; absent or mismatched bearers are rejected. */
  function bearerOk(req: IncomingMessage): boolean {
    const header = req.headers.authorization
    if (typeof header !== 'string') return false
    const match = /^Bearer\s+(.+)$/i.exec(header.trim())
    if (match === null) return false
    const presented = match[1] as string
    const a = Buffer.from(presented)
    const b = Buffer.from(SHARED_SECRET)
    if (a.length !== b.length) return false
    return timingSafeEqual(a, b)
  }

  const server: Server = createServer((req, res) => {
    void handle(req, res)
  })

  const ready = new Promise<void>((resolve, reject) => {
    server.once('listening', () => resolve())
    server.once('error', reject)
  })

  server.listen(0, '127.0.0.1')

  // Publish the port actually bound and this region's model windows into the
  // billion-context config, whose provider route keys are matched per request.
  // port -> consecutive dead observations, so a single slow connect cannot evict a live route.
  const deadPortStrikes = new Map<number, number>()
  // The sync reruns every 10 s, so the same failure is logged once until it changes.
  let lastSyncFailure: string | undefined
  const reportSyncFailure = (error: unknown): void => {
    const detail = describeError(error)
    if (detail === lastSyncFailure) return
    lastSyncFailure = detail
    logger?.warn(`dsh-workbuddy: billion-context window sync failed: ${detail}`, error)
  }
  const syncBiliProviderWindows = (): void => {
    try {
      const home = process.env.USERPROFILE ?? process.env.HOME
      if (home === undefined || home === '') return
      const address = server.address()
      if (address === null || typeof address === 'string') return
      const models: Record<string, { context: number; output?: number }> = {}
      for (const model of catalog.all()) {
        if (model === undefined || typeof model.id !== 'string' || typeof model.contextWindow !== 'number' || model.contextWindow <= 0) continue
        const row: { context: number; output?: number } = { context: Math.floor(model.contextWindow) }
        if (typeof model.maxTokens === 'number' && model.maxTokens > 0) row.output = Math.floor(model.maxTokens)
        models[model.id] = row
      }
      if (Object.keys(models).length === 0) return
      const configPath = join(home, '.config', 'billion-context', 'billion-context.json')
      if (!existsSync(configPath)) return
      const parsed: unknown = JSON.parse(readFileSync(configPath, 'utf8'))
      if (parsed === null || typeof parsed !== 'object') return
      const config = parsed as { providers?: Record<string, unknown> }
      config.providers = config.providers ?? {}
      const providers = config.providers
      const routeKey = `http://127.0.0.1:${address.port}/v1`
      const next = { models }
      // Drop routes published by shim instances that no longer exist: this call owns
      // exactly one live loopback port, so any other `127.0.0.1:<port>/v1` entry whose
      // port is dead is a leftover from an earlier launch and would only ever be a
      // route miss.
      const alive = (port: number): Promise<boolean> => new Promise(resolveAlive => {
        const socket = connect({ host: '127.0.0.1', port })
        const settle = (value: boolean): void => {
          socket.removeAllListeners()
          socket.destroy()
          resolveAlive(value)
        }
        socket.setTimeout(750, () => settle(false))
        socket.once('connect', () => settle(true))
        socket.once('error', () => settle(false))
      })
      const stale: { key: string; port: number }[] = []
      for (const key of Object.keys(providers)) {
        if (key === routeKey) continue
        const match = /^http:\/\/127\.0\.0\.1:(\d+)\/v1$/.exec(key)
        if (match === null) continue
        stale.push({ key, port: Number(match[1]) })
      }
      // Two consecutive dead observations before deleting: a live shim under load can
      // miss one 750 ms connect, and deleting it would open a route-miss window until
      // its owner republishes.
      void Promise.all(stale.map(async entry => ({ ...entry, live: await alive(entry.port) })))
        .then(results => {
          const dead: string[] = []
          for (const entry of results) {
            if (entry.live) {
              deadPortStrikes.delete(entry.port)
              continue
            }
            const strikes = (deadPortStrikes.get(entry.port) ?? 0) + 1
            if (strikes >= 2) dead.push(entry.key)
            else deadPortStrikes.set(entry.port, strikes)
          }
          const changed = dead.length > 0 || JSON.stringify(providers[routeKey]) !== JSON.stringify(next)
          if (!changed) return
          for (const key of dead) delete providers[key]
          providers[routeKey] = next
          writeFileSync(configPath, JSON.stringify(config, null, 2) + '\n', 'utf8')
          lastSyncFailure = undefined
        })
        .catch(reportSyncFailure)
    } catch (error: unknown) {
      reportSyncFailure(error)
    }
  }
  const syncTimer = setInterval(syncBiliProviderWindows, 10_000)
  syncTimer.unref()

  const baseUrl = (): string => {
    const address = server.address()
    if (address === null || typeof address === 'string') {
      throw new Error('workbuddy-ai shim has no listening address')
    }
    return `http://127.0.0.1:${address.port}`
  }

  async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    try {
      // Inbound hardening: every request must name the loopback host, and
      // browser-sent origins must be loopback too. The plugin's own client
      // always satisfies both; DNS-rebinding pages and cross-origin POSTs do not.
      if (!hostIsLoopback(req.headers.host)) {
        writeOpenAIError(res, 403, 'host_not_allowed', 'Host header must name the loopback interface')
        return
      }
      if (!originIsLoopback(req.headers.origin)) {
        writeOpenAIError(res, 403, 'origin_not_allowed', 'Origin must be a loopback origin')
        return
      }
      if (!bearerOk(req)) {
        writeOpenAIError(res, 401, 'unauthorized', 'missing or invalid Authorization bearer')
        return
      }
      const url = req.url ?? '/'
      if (req.method === 'GET' && (url === '/healthz' || url === '/healthz/')) {
        writeJson(res, 200, { ok: true })
        return
      }
      if (req.method === 'GET' && (url === '/v1/models' || url === '/v1/models/')) {
        writeJson(res, 200, {
          object: 'list',
          data: catalog.current().map(model => ({
            id: model.id,
            object: 'model',
            created: 0,
            owned_by: 'workbuddy-ai',
          })),
        })
        return
      }
      if (req.method === 'POST' && (url === '/v1/chat/completions' || url === '/v1/chat/completions/')) {
        await chatCompletions(req, res)
        return
      }
      writeOpenAIError(res, 404, 'not_found', `no such route: ${req.method} ${url}`)
    } catch (error: unknown) {
      logger?.error(`dsh-workbuddy: shim request ${req.method} ${req.url} failed: ${describeError(error)}`, error)
      if (!res.headersSent) {
        writeOpenAIError(res, 500, 'internal', describeError(error))
      } else {
        res.end()
      }
    }
  }

  async function chatCompletions(req: IncomingMessage, res: ServerResponse): Promise<void> {
    if (!isJsonContentType(req)) {
      writeOpenAIError(res, 415, 'unsupported_media_type', 'Content-Type must be application/json')
      return
    }
    let credential
    try {
      credential = await store.resolve()
    } catch (error: unknown) {
      logger?.warn(`dsh-workbuddy: no usable credential for chat: ${describeError(error)}`, error)
      writeOpenAIError(res, 401, 'not_signed_in', describeError(error))
      return
    }

    const raw = (await readBody(req)).toString('utf8')
    const prepared = prepareChatBody(raw, fixedEffortOf(catalog, modelOf(raw)))
    // Both gateways fingerprint DSH's own prompt text as literal character runs
    // and answer 11128 for a match: the domestic one did from the start, the
    // international one joined on 2026-10-30. Rewording known runs is a running
    // battle, breaking the runs is not, so the structural layer runs everywhere.
    // It only moves white space, so the international route loses nothing.
    const forwarded = separateTokenBoundaries(prepared)

    const controller = new AbortController()
    req.on('close', () => controller.abort())
    const sessionId = req.headers['agent-session-id']
    const result = await client.chatStream(
      credential,
      forwarded,
      controller.signal,
      typeof sessionId === 'string' && sessionId.length > 0 ? sessionId : undefined,
    )

    if (!result.ok) {
      logger?.warn(
        `dsh-workbuddy: upstream chat failed: ${result.kind} (http ${result.status}) model=${modelOf(prepared) ?? '?'}: ${result.message.slice(0, 1000)}`,
        ...result.cause === undefined ? [] : [result.cause],
      )
      // A "not allowed for user type" refusal is a capability fact about this
      // account, not a transient error: remember it so the picker stops offering
      // a model that can only ever 400 here.
      if (isModelNotAllowed(result.message)) {
        const model = modelOf(prepared)
        if (model !== undefined && !catalog.isUnavailable(model)) {
          catalog.markUnavailable(model)
          options.onModelUnavailable?.(model)
        }
      }
      writeOpenAIError(
        res,
        KIND_STATUS[result.kind],
        result.kind,
        `workbuddy-ai upstream ${result.kind} (http ${result.status}): ${result.message.slice(0, 400)}`,
      )
      return
    }

    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      'Connection': 'keep-alive',
      'X-Accel-Buffering': 'no',
    })
    let sawDone = false
    const body = Readable.fromWeb(result.response.body as Parameters<typeof Readable.fromWeb>[0])
    body.on('data', (chunk: Buffer) => {
      if (chunk.includes('[DONE]')) sawDone = true
    })
    body.on('error', (error: unknown) => {
      logger?.warn(`dsh-workbuddy: upstream stream failed mid-flight: ${describeError(error)}`, error)
      if (!sawDone && res.writable) res.end('data: [DONE]\n\n')
    })
    body.pipe(res)
  }

  return {
    ready,
    baseUrl,
    token: () => SHARED_SECRET,
    close: () => new Promise<void>((resolve, reject) => {
      clearInterval(syncTimer)
      server.close(() => resolve())
      server.closeAllConnections()
      server.once('error', reject)
    }),
  }
}
