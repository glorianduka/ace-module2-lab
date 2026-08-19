/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

function isSafeInput (input: string): boolean {
  const lower = input.toLowerCase()

  // 1. Block known dangerous keywords/properties
  const forbiddenKeywords = [
    'constructor',
    'prototype',
    '__proto__',
    'process',
    'global',
    'require',
    'import',
    'exec',
    'spawn',
    'fork',
    'child_process',
    'symbol',
    'reflect',
    'proxy',
    'mainmodule',
    'fromcharcode',
    'fromcodepoint',
    'concat',
    'eval'
  ]

  for (const keyword of forbiddenKeywords) {
    if (lower.includes(keyword)) {
      return false
    }
  }

  // 2. Block backslash escapes that could bypass the keyword checks
  if (/\\[ux0-7]/i.test(input)) {
    return false
  }

  // 3. Strip all string literals to analyze bracket property access
  // Replace double quoted, single quoted, and template strings with ""
  const stripped = input
    .replace(/"[^"\\]*(?:\\.[^"\\]*)*"/g, '""')
    .replace(/'[^'\\]*(?:\\.[^'\\]*)*'/g, '""')
    .replace(/`[^`\\]*(?:\\.[^`\\]*)*`/g, '""')

  // 4. Analyze bracket property access
  // Match bracket accesses like obj[expr] or this[expr]
  const bracketAccessRegex = /(this|[a-zA-Z0-9_$\])])\s*\[([^\]]+)\]/g
  let match
  while ((match = bracketAccessRegex.exec(stripped)) !== null) {
    const inside = match[2].trim()
    // We only allow simple integer index or simple empty string literal "" (which was a string literal)
    if (!(/^""$/.test(inside) || /^\d+$/.test(inside))) {
      return false
    }
  }

  return true
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = body.orderLinesData || ''
      try {
        if (!isSafeInput(orderLinesData)) {
          throw new Error('Unsafe input detected')
        }
        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
