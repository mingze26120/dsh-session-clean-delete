import {
  deleteSessionsCleanly,
  listWorkspaceSessionsForCleanup,
} from './cleaner.js'

export const name = 'dsh-session-clean-delete'

const API_PREFIX = '/dsh-session-clean-delete/api'
const MAX_BODY_BYTES = 1024 * 1024 // 1 MiB

function isLoopbackHostname(hostname) {
  const h = String(hostname || '').toLowerCase().replace(/^\[/, '').replace(/\]$/, '')
  if (!h) return false
  if (h === 'localhost' || h.endsWith('.localhost') || h === '::1') return true
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h)
  if (!m || Number(m[1]) !== 127) return false
  return [m[2], m[3], m[4]].every((n) => Number(n) <= 255)
}

/**
 * Fail-closed request trust check (Host/Origin/Sec-Fetch-Site + DSH connection fence).
 */
function rejectUntrusted(ctx, req, res) {
  const deny = (code) => {
    try {
      res.statusCode = code || 403
      res.setHeader('Content-Type', 'application/json; charset=utf-8')
      res.end(JSON.stringify({ ok: false, error: 'Forbidden' }))
    } catch { /* ignore */ }
    return true
  }

  try {
    const headers = req?.headers || {}
    let hostUrl
    try {
      hostUrl = new URL(`http://${String(headers.host || '')}`)
    } catch {
      return deny(403)
    }

    const conn = resolveConnection(ctx)
    const hasFence = !!(conn && (typeof conn.requestRejection === 'function' || typeof conn.admit === 'function'))

    if (!isLoopbackHostname(hostUrl.hostname) && !hasFence) {
      return deny(403)
    }

    const fetchSite = String(headers['sec-fetch-site'] || '').toLowerCase()
    if (fetchSite === 'cross-site') return deny(403)

    const origin = headers.origin
    if (typeof origin === 'string' && origin && origin !== 'null') {
      let originUrl
      try {
        originUrl = new URL(origin)
      } catch {
        return deny(403)
      }
      if (originUrl.host.toLowerCase() !== hostUrl.host.toLowerCase()) {
        return deny(403)
      }
    }

    if (hasFence && typeof conn.requestRejection === 'function') {
      const code = conn.requestRejection(req)
      if (code !== undefined && code !== null && code !== false) {
        return deny(typeof code === 'number' ? code : 403)
      }
    } else if (hasFence && typeof conn.admit === 'function') {
      // DSH >= 0.2.2 removed requestRejection; owner admission is the fence.
      const admission = conn.admit(req)
      if (!admission || typeof admission !== 'object' || typeof admission.then === 'function') {
        return deny(503)
      }
      if ('rejection' in admission) {
        const status = admission.rejection
        return deny(status === 401 || status === 403 ? status : 503)
      }
      if (admission.peer?.principal?.kind !== 'owner') {
        return deny(403)
      }
    }
    return false
  } catch {
    return deny(403)
  }
}

const ownerScopes = new WeakMap()
function resolveConnection(ctx) {
  // DSH 0.2.3+ resolves connection.authentication through the calling fiber,
  // so admit() needs a scope injecting both names (same approach as dsh-purge).
  try {
    if (ctx && typeof ctx.inject === 'function') {
      let state = ownerScopes.get(ctx)
      if (!state) {
        state = {}
        ownerScopes.set(ctx, state)
        ctx.inject(['connection', 'connection.authentication'], (child) => {
          state.child = child
          return () => { if (state.child === child) state.child = undefined }
        })
      }
      if (state.child?.connection) return state.child.connection
    }
  } catch { /* fall through to bare lookup */ }
  try {
    return ctx.get?.('connection') ?? ctx.connection
  } catch {
    return undefined
  }
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload)
  res.statusCode = statusCode
  res.setHeader('Content-Type', 'application/json; charset=utf-8')
  res.setHeader('Cache-Control', 'no-store')
  res.end(body)
}

async function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = []
    let total = 0
    req.on('data', (chunk) => {
      total += chunk.length
      if (total > MAX_BODY_BYTES) {
        reject(new Error('Request body too large'))
        req.destroy()
        return
      }
      chunks.push(chunk)
    })
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8').trim()
        resolve(raw ? JSON.parse(raw) : {})
      } catch {
        reject(new Error('Invalid JSON body'))
      }
    })
    req.on('error', reject)
  })
}

export function apply(root) {
  root.inject(['webServer'], (ctx) => {
    const disposeRoute = ctx.webServer.register({
      kind: 'prefix',
      path: API_PREFIX,
      handler: async (req, res) => {
        if (rejectUntrusted(ctx, req, res)) return

        const method = String(req.method || 'GET').toUpperCase()
        const url = new URL(req.url || '/', 'http://localhost')
        const subPath = url.pathname.slice(API_PREFIX.length) || '/'

        try {
          // GET /dsh-session-clean-delete/api/workspace-sessions?workspaceId=...
          if (method === 'GET' && subPath === '/workspace-sessions') {
            const workspaceId = url.searchParams.get('workspaceId') || ''
            if (!workspaceId) {
              return sendJson(res, 400, { ok: false, error: 'workspaceId is required' })
            }
            const data = await listWorkspaceSessionsForCleanup(ctx, workspaceId)
            return sendJson(res, 200, { ok: true, ...data })
          }

          // POST /dsh-session-clean-delete/api/delete
          if (method === 'POST' && subPath === '/delete') {
            const body = await readJsonBody(req)
            const sessionId = typeof body?.sessionId === 'string' ? body.sessionId.trim() : ''
            if (!sessionId) {
              return sendJson(res, 400, { ok: false, error: 'sessionId is required' })
            }
            const result = await deleteSessionsCleanly(ctx, [sessionId], {
              force: body?.force === true,
              cascadeChildren: body?.cascadeChildren !== false,
            })
            return sendJson(res, result.ok ? 200 : 409, result)
          }

          // POST /dsh-session-clean-delete/api/delete-batch
          if (method === 'POST' && subPath === '/delete-batch') {
            const body = await readJsonBody(req)
            const sessionIds = Array.isArray(body?.sessionIds)
              ? body.sessionIds.filter((s) => typeof s === 'string' && s.trim()).map((s) => s.trim())
              : []
            if (sessionIds.length === 0) {
              return sendJson(res, 400, { ok: false, error: 'sessionIds must be a non-empty array' })
            }
            const result = await deleteSessionsCleanly(ctx, sessionIds, {
              force: body?.force === true,
              cascadeChildren: body?.cascadeChildren !== false,
            })
            return sendJson(res, result.ok ? 200 : 409, result)
          }

          return sendJson(res, 404, { ok: false, error: 'Not found' })
        } catch (err) {
          const message = err instanceof Error ? err.message : String(err)
          ctx.logger?.warn?.(`[dsh-session-clean-delete] ${method} ${subPath} failed: ${message}`)
          return sendJson(res, 500, { ok: false, error: message })
        }
      },
    })

    ctx.effect(() => () => {
      try {
        disposeRoute()
      } catch { /* ignore */ }
    }, 'dsh-session-clean-delete:routes')
  })
}

export default { name, apply }
