import { test } from 'node:test'
import assert from 'node:assert/strict'
import { apply } from '../lib/index.js'

// Drive the registered route handler with a mocked DSH context.
// Unknown subpaths return 404 once auth passes, so 404 = allowed, 403/401/503 = denied.
function makeHandler(connection) {
  let handler
  const ctx = {
    webServer: {
      register: (route) => {
        handler = route.handler
        return () => {}
      },
    },
    effect: () => {},
    logger: { warn: () => {} },
    get: (name) => (name === 'connection' ? connection : undefined),
    inject: (deps, cb) => {
      cb({ connection })
      return () => {}
    },
  }
  const root = {
    inject: (deps, cb) => cb(ctx),
  }
  apply(root)
  return handler
}

async function call(handler, headers = {}) {
  const req = {
    method: 'GET',
    url: '/dsh-session-clean-delete/api/nope',
    headers: { host: '192.168.2.242:36335', ...headers },
    on: () => {},
  }
  const res = {
    statusCode: 0,
    headers: {},
    body: '',
    setHeader(k, v) { this.headers[k] = v },
    end(body) { this.body = body || '' },
  }
  await handler(req, res)
  return res.statusCode
}

const ownerAdmission = { peer: { principal: { kind: 'owner' } } }

test('legacy requestRejection: allow when it returns undefined', async () => {
  const handler = makeHandler({ requestRejection: () => undefined })
  assert.equal(await call(handler), 404)
})

test('legacy requestRejection: deny with its status code', async () => {
  const handler = makeHandler({ requestRejection: () => 403 })
  assert.equal(await call(handler), 403)
})

test('new admit: owner is allowed', async () => {
  const handler = makeHandler({ admit: () => ownerAdmission })
  assert.equal(await call(handler), 404)
})

test('new admit: non-owner principal is denied', async () => {
  const handler = makeHandler({ admit: () => ({ peer: { principal: { kind: 'guest' } } }) })
  assert.equal(await call(handler), 403)
})

test('new admit: rejection status is passed through', async () => {
  const handler = makeHandler({ admit: () => ({ rejection: 401 }) })
  assert.equal(await call(handler), 401)
})

test('new admit: unknown rejection shape fails closed with 503', async () => {
  const handler = makeHandler({ admit: () => ({ rejection: 'nope' }) })
  assert.equal(await call(handler), 503)
})

test('new admit: async admission fails closed with 503', async () => {
  const handler = makeHandler({ admit: async () => ownerAdmission })
  assert.equal(await call(handler), 503)
})

test('new admit: empty admission fails closed with 503', async () => {
  const handler = makeHandler({ admit: () => undefined })
  assert.equal(await call(handler), 503)
})

test('no fence on non-loopback host is denied', async () => {
  const handler = makeHandler(undefined)
  assert.equal(await call(handler), 403)
})

test('no fence on loopback host is allowed', async () => {
  const handler = makeHandler(undefined)
  assert.equal(await call(handler, { host: '127.0.0.1:3080' }), 404)
})

test('cross-site fetch is denied even for owner', async () => {
  const handler = makeHandler({ admit: () => ownerAdmission })
  assert.equal(await call(handler, { 'sec-fetch-site': 'cross-site' }), 403)
})

test('origin mismatch is denied even for owner', async () => {
  const handler = makeHandler({ admit: () => ownerAdmission })
  assert.equal(await call(handler, { origin: 'http://evil.example' }), 403)
})
