/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { describe, it, before } from 'node:test'
import assert from 'node:assert/strict'
import { retrieveChallengesWithCodeSnippet } from '../../routes/vulnCodeSnippet'
import { readFixes, readCodingChallengeInfo, isValidFixKey } from '../../routes/vulnCodeFixes'
import fs from 'graceful-fs'

void describe('codingChallengeFixes', () => {
  let codingChallenges: string[]
  before(async () => {
    codingChallenges = await retrieveChallengesWithCodeSnippet()
  })

  void it('should have a correct fix for each coding challenge', async () => {
    for (const challenge of codingChallenges) {
      const fixes = readFixes(challenge)
      assert.ok(fixes.correct > -1, `Coding challenge ${challenge} does not have a correct fix file`)
    }
  })

  void it('should have a total of three or more fix options for each coding challenge', async () => {
    for (const challenge of codingChallenges) {
      const fixes = readFixes(challenge)
      assert.ok(fixes.fixes.length >= 3, `Coding challenge ${challenge} does not have enough fix option files`)
    }
  })

  void it('should have an info YAML file for each coding challenge', async () => {
    for (const challenge of codingChallenges) {
      assert.equal(fs.existsSync('./data/static/codefixes/' + challenge + '.info.yml'), true, `Coding challenge ${challenge} does not have an info YAML file`)
    }
  })

  void it('should accept every coding challenge key as a valid fix key', () => {
    for (const challenge of codingChallenges) {
      assert.equal(isValidFixKey(challenge), true, `Coding challenge key ${challenge} is rejected`)
    }
  })

  void it('should reject fix keys that could escape the codefixes directory', () => {
    for (const key of ['../package', '..\\package', 'a/b', 'resetPasswordBenderChallenge_1', '', 'x.info', undefined, 42, ['a']]) {
      assert.equal(isValidFixKey(key), false, `Fix key ${String(key)} is accepted`)
      if (typeof key === 'string') {
        assert.deepEqual(readFixes(key), { fixes: [], correct: -1 })
        assert.equal(readCodingChallengeInfo(key), undefined)
      }
    }
  })

  void it('should not execute JavaScript tags in coding challenge info YAML files', () => {
    const key = 'unsafeYamlRegression'
    const infoFile = `./data/static/codefixes/${key}.info.yml`
    fs.writeFileSync(infoFile, "fixes:\n  find: !!js/function 'function () { global.__unsafeYamlExecuted = true }'\n")
    try {
      assert.throws(() => readCodingChallengeInfo(key), { name: 'YAMLException' })
      assert.equal((global as any).__unsafeYamlExecuted, undefined)
    } finally {
      fs.rmSync(infoFile, { force: true })
    }
  })
})
