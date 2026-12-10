/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before, after, beforeEach, afterEach } from 'node:test'
import assert from 'node:assert/strict'
import request from 'supertest'
import type { Express } from 'express'
import * as http from 'http'
import fs from 'node:fs'
import { io as ioClient } from 'socket.io-client'
import { createTestApp } from './helpers/setup'
import registerWebsocketEvents from '../../lib/startup/registerWebsocketEvents'

let app: Express
let server: http.Server
let serverPort: number

before(async () => {
  const result = await createTestApp()
  app = result.app
  await new Promise<void>((resolve) => {
    server = http.createServer(app)
    registerWebsocketEvents(server)
    server.listen(0, () => {
      const addr = server.address()
      if (addr && typeof addr === 'object') {
        serverPort = addr.port
      }
      resolve()
    })
  })
}, { timeout: 60000 })

after(() => {
  if (server) {
    server.close()
  }
})

void describe('/snippets/fixes/:key', () => {
  void it('GET fixes for unknown challenge key throws error', async () => {
    const res = await request(app)
      .get('/snippets/fixes/doesNotExistChallenge')

    assert.equal(res.status, 404)
    assert.equal(res.body.error, 'No fixes found for the snippet!')
  })

  void it('GET fixes for existing challenge key', async () => {
    const res = await request(app)
      .get('/snippets/fixes/resetPasswordBenderChallenge')

    assert.equal(res.status, 200)
    assert.ok(Array.isArray(res.body.fixes))
    assert.equal(res.body.fixes.length, 3)
    for (const fix of res.body.fixes) {
      assert.equal(typeof fix, 'string')
    }
  })
})

void describe('/snippets/fixes', () => {
  let socket: ReturnType<typeof ioClient>

  beforeEach(async () => {
    await new Promise<void>((resolve) => {
      socket = ioClient(`http://localhost:${serverPort}`, {
        reconnectionDelay: 0,
        forceNew: true
      })
      socket.on('connect', () => {
        resolve()
      })
    })
  })

  afterEach(() => {
    if (socket.connected) {
      socket.disconnect()
    }
  })

  void it('POST fix for non-existing challenge key throws error', async () => {
    const res = await request(app)
      .post('/snippets/fixes')
      .send({
        key: 'doesNotExistChallenge',
        selectedFix: 1
      })

    assert.equal(res.status, 404)
    assert.equal(res.body.error, 'No fixes found for the snippet!')
  })

  void it('POST wrong fix for existing challenge key gives negative verdict and explanation', async () => {
    const res = await request(app)
      .post('/snippets/fixes')
      .send({
        key: 'resetPasswordBenderChallenge',
        selectedFix: 0
      })

    assert.equal(res.status, 200)
    assert.equal(res.body.verdict, false)
    assert.equal(res.body.explanation, 'While not necessarily as trivial to research via a user\'s LinkedIn profile, the question is still easy to research or brute force when answered truthfully.')
  })

  void it('POST non-existing fix for existing challenge key gives negative verdict and no explanation', async () => {
    const res = await request(app)
      .post('/snippets/fixes')
      .send({
        key: 'resetPasswordBenderChallenge',
        selectedFix: 42
      })

    assert.equal(res.status, 200)
    assert.equal(res.body.verdict, false)
  })

  void it('POST correct fix for existing challenge key gives positive verdict and explanation', async () => {
    const websocketReceivedPromise = new Promise<void>((resolve) => {
      socket.once('code challenge solved', (data: any) => {
        assert.deepStrictEqual(data, {
          key: 'resetPasswordBenderChallenge',
          codingChallengeStatus: 2
        })
        resolve()
      })
    })

    const res = await request(app)
      .post('/snippets/fixes')
      .send({
        key: 'resetPasswordBenderChallenge',
        selectedFix: 1
      })

    assert.equal(res.status, 200)
    assert.equal(res.body.verdict, true)
    assert.equal(res.body.explanation, 'When answered truthfully, all security questions are susceptible to online research (on Facebook, LinkedIn etc.) and often even brute force. If at all, they should not be used as the only factor for a security-relevant function.')

    await websocketReceivedPromise
  })
})

void describe('/snippets/fixes key validation', () => {
  const plantedKey = 'plantedCodeFixRegression'
  const plantedFixFile = `data/static/codefixes/${plantedKey}_1_correct.ts`
  const plantedInfoFile = `data/static/codefixes/${plantedKey}.info.yml`

  before(() => {
    fs.writeFileSync(plantedFixFile, 'planted fix')
    fs.writeFileSync(plantedInfoFile, "fixes:\n  find: !!js/function 'function () { global.__plantedCodeFixExecuted = true }'\n")
  })

  after(() => {
    fs.rmSync(plantedFixFile, { force: true })
    fs.rmSync(plantedInfoFile, { force: true })
    delete (global as any).__plantedCodeFixExecuted
  })

  void it('POST fix for planted non-challenge key is rejected without parsing its info YAML', async () => {
    const res = await request(app)
      .post('/snippets/fixes')
      .send({ key: plantedKey, selectedFix: 0 })

    assert.equal(res.status, 404)
    assert.equal(res.body.error, 'No fixes found for the snippet!')
    assert.equal((global as any).__plantedCodeFixExecuted, undefined)
  })

  void it('GET fixes for planted non-challenge key is rejected', async () => {
    const res = await request(app)
      .get(`/snippets/fixes/${plantedKey}`)

    assert.equal(res.status, 404)
  })

  void it('POST fix with path traversal key is rejected', async () => {
    const res = await request(app)
      .post('/snippets/fixes')
      .send({ key: '../../../data/static/codefixes/resetPasswordBenderChallenge', selectedFix: 1 })

    assert.equal(res.status, 404)
    assert.equal(res.body.error, 'No fixes found for the snippet!')
  })

  void it('POST fix with non-string key is rejected', async () => {
    const res = await request(app)
      .post('/snippets/fixes')
      .send({ key: ['resetPasswordBenderChallenge'], selectedFix: 1 })

    assert.equal(res.status, 404)
  })

  void it('GET fixes with encoded path traversal key is rejected', async () => {
    const res = await request(app)
      .get('/snippets/fixes/..%2F..%2F..%2Fdata%2Fstatic%2Fcodefixes%2FresetPasswordBenderChallenge')

    assert.equal(res.status, 404)
  })
})
