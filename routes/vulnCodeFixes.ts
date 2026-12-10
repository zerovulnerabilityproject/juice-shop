import fs from 'node:fs'
import path from 'node:path'
import yaml from 'js-yaml'
import { type NextFunction, type Request, type Response } from 'express'

import * as accuracy from '../lib/accuracy'
import * as challengeUtils from '../lib/challengeUtils'
import { getCodeChallenges } from '../lib/codingChallenges'
import { type ChallengeKey } from '@juice-shop/models/challenge'

const FixesDir = 'data/static/codefixes'
const FixKeyPattern = /^[A-Za-z0-9-]+$/

interface codeFix {
  fixes: string[]
  correct: number
}

interface CodingChallengeInfo {
  fixes?: Array<{ id: number, explanation?: string }>
}

type cache = Record<string, codeFix>

const CodeFixes: cache = {}

export const isValidFixKey = (key: unknown): key is string => typeof key === 'string' && FixKeyPattern.test(key)

export const isKnownCodingChallenge = async (key: unknown): Promise<boolean> => {
  if (!isValidFixKey(key)) return false
  const codeChallenges = await getCodeChallenges()
  return codeChallenges.has(key)
}

export const readCodingChallengeInfo = (key: string): CodingChallengeInfo | undefined => {
  if (!isValidFixKey(key)) return undefined
  const fixesDir = path.resolve(FixesDir)
  const infoFile = path.resolve(fixesDir, `${key}.info.yml`)
  if (!infoFile.startsWith(fixesDir + path.sep) || !fs.existsSync(infoFile)) return undefined
  return yaml.safeLoad(fs.readFileSync(infoFile, 'utf8')) as CodingChallengeInfo | undefined
}

export const readFixes = (key: string) => {
  if (!isValidFixKey(key)) {
    return { fixes: [], correct: -1 }
  }
  if (CodeFixes[key]) {
    return CodeFixes[key]
  }
  const files = fs.readdirSync(FixesDir)
  const fixes: string[] = []
  let correct: number = -1
  for (const file of files) {
    if (file.startsWith(`${key}_`)) {
      const fix = fs.readFileSync(`${FixesDir}/${file}`).toString()
      const metadata = file.split('_')
      const number = metadata[1]
      fixes.push(fix)
      if (metadata.length === 3) {
        correct = parseInt(number, 10)
        correct--
      }
    }
  }

  CodeFixes[key] = {
    fixes,
    correct
  }
  return CodeFixes[key]
}

interface FixesRequestParams {
  key: string
}

interface VerdictRequestBody {
  key: ChallengeKey
  selectedFix: number
}

export const serveCodeFixes = () => async (req: Request<FixesRequestParams, Record<string, unknown>, Record<string, unknown>>, res: Response, next: NextFunction) => {
  const key = req.params.key
  const fixData = await isKnownCodingChallenge(key) ? readFixes(key) : undefined
  if (fixData === undefined || fixData.fixes.length === 0) {
    res.status(404).json({
      error: 'No fixes found for the snippet!'
    })
    return
  }
  res.status(200).json({
    fixes: fixData.fixes
  })
}

export const checkCorrectFix = () => async (req: Request<Record<string, unknown>, Record<string, unknown>, VerdictRequestBody>, res: Response, next: NextFunction) => {
  const key = req.body.key
  const selectedFix = req.body.selectedFix
  const fixData = await isKnownCodingChallenge(key) ? readFixes(key) : undefined
  if (fixData === undefined || fixData.fixes.length === 0) {
    res.status(404).json({
      error: 'No fixes found for the snippet!'
    })
  } else {
    let explanation
    const codingChallengeInfos = readCodingChallengeInfo(key)
    const selectedFixInfo = codingChallengeInfos?.fixes?.find(({ id }) => id === selectedFix + 1)
    if (selectedFixInfo?.explanation) explanation = res.__(selectedFixInfo.explanation)
    if (selectedFix === fixData.correct) {
      await challengeUtils.solveFixIt(key)
      res.status(200).json({
        verdict: true,
        explanation
      })
    } else {
      accuracy.storeFixItVerdict(key, false)
      res.status(200).json({
        verdict: false,
        explanation
      })
    }
  }
}
