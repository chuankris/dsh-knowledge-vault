import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'
import {
  confirmPending, mapBelongsTo, parseCard, projectConversation, projectSessionEvents, sanitizeFilename, scanSensitive,
  stageDraft, validateDraft,
} from '../src/core.js'

const draft = {
  title: '建立安全归档流程', belongs_to: '能力资产/知识工程', work_type: 'implementation', reusable: true,
  sensitivity: '内部', tags: ['知识工程'], core: '新知识必须先进入待确认区。', background: '多个 Agent 需要共享规则。',
  body: '使用显式触发、脱敏、去重和人工确认。', evidence: '规则和模板已存在。', reuse_boundary: '适合本地 Markdown Vault。',
  related: [], duplicate_query: '安全归档 人工确认', archive_kind: 'create', target_note: '',
}

test('safe projection includes only direct human and final model text', () => {
  const messages = [
    { role: 'system', source: { kind: 'plugin' }, content: [{ type: 'text', text: 'secret system' }] },
    { role: 'user', source: { kind: 'plugin' }, content: [{ type: 'text', text: 'injected' }] },
    { role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'human' }, { type: 'image' }] },
    { role: 'user', source: { kind: 'tool' }, content: [{ type: 'tool-result' }] },
    { role: 'assistant', source: { kind: 'model' }, content: [{ type: 'reasoning', text: 'hidden' }, { type: 'text', text: 'answer' }, { type: 'tool-call' }] },
  ]
  assert.deepEqual(projectConversation(messages), [
    { index: 2, role: 'user', text: 'human' },
    { index: 4, role: 'assistant', text: 'answer' },
  ])
})

test('raw event projection excludes injected, tool, interrupted, and unsuccessful-turn content', () => {
  const events = [
    { seq: 0, type: 'turn/start', data: { turn: 1 } },
    { seq: 1, type: 'user/message', data: { role: 'user', source: { kind: 'user' }, content: [{ type: 'text', text: 'human' }] } },
    { seq: 2, type: 'user/message', data: { role: 'user', source: { kind: 'plugin' }, content: [{ type: 'text', text: 'injected' }] } },
    { seq: 3, type: 'assistant/message', data: { turn: 1, step: 1, message: { content: [{ type: 'reasoning', text: 'hidden' }, { type: 'text', text: 'answer' }] } } },
    { seq: 4, type: 'turn/end', data: { turn: 1, reason: { kind: 'completed' } } },
    { seq: 5, type: 'turn/start', data: { turn: 2 } },
    { seq: 6, type: 'assistant/message', data: { turn: 2, step: 1, interrupted: true, message: { content: [{ type: 'text', text: 'partial' }] } } },
    { seq: 7, type: 'turn/end', data: { turn: 2, reason: { kind: 'aborted' } } },
  ]
  assert.deepEqual(projectSessionEvents(events), [
    { index: 1, role: 'user', text: 'human' },
    { index: 3, role: 'assistant', text: 'answer' },
  ])
})

test('schema and destination mapping fail closed', () => {
  assert.equal(validateDraft(draft).title, draft.title)
  assert.equal(mapBelongsTo('能力资产/知识工程'), path.join('20-能力资产', '知识工程'))
  assert.throws(() => validateDraft({ ...draft, work_type: 'chat' }), /work_type/)
  assert.throws(() => validateDraft({ ...draft, belongs_to: '能力资产/../外部' }), /safe/)
})

test('secret and PII scanner reports detector names without values', () => {
  const findings = scanSensitive({ body: 'Authorization: Bearer abcdefghijklmnopqrstuvwxyz123' })
  assert.deepEqual(findings, [{ detector: 'bearer-token', field: 'body' }])
  assert(!JSON.stringify(findings).includes('abcdefghijklmnopqrstuvwxyz'))
  assert.throws(() => validateDraft({ ...draft, body: 'token=abcdefghijklmnopqrstuvwxyz123456' }), /sensitive-data/)
})

test('filename sanitizer blocks traversal and Windows device names', () => {
  assert.equal(sanitizeFilename('../A:B?'), '..-A-B-')
  assert.equal(sanitizeFilename('CON'), '_CON')
})

test('stage creates only pending card and confirm promotes exactly it', async () => {
  const root = await mkdtemp(path.join(tmpdir(), 'dsh-knowledge-vault-'))
  try {
    for (const directory of ['00-待确认', '10-项目', '20-能力资产', '30-方案与表达', '40-组织与经营', '50-研究雷达', '_规则', '_模板']) await import('node:fs/promises').then(fs => fs.mkdir(path.join(root, directory), { recursive: true }))
    const staged = await stageDraft(root, draft, { sessionId: 's1', start: 0, end: 1, messages: [{ role: 'user', text: '建立归档' }, { role: 'assistant', text: '方案完成' }] })
    assert.equal(staged.status, 'staged')
    assert(staged.path.startsWith(`00-待确认${path.sep}`))
    const pendingText = await readFile(path.join(root, staged.path), 'utf8')
    assert.equal(parseCard(pendingText).meta.maturity, 'capture')
    const confirmed = await confirmPending(root, staged.archiveId)
    assert(confirmed.to.startsWith(path.join('20-能力资产', '知识工程')))
    const formal = await readFile(path.join(root, confirmed.to), 'utf8')
    assert.equal(parseCard(formal).meta.maturity, 'validated')
  } finally { await rm(root, { recursive: true, force: true }) }
})

test('user-added secret blocks confirmation and leaves pending untouched', async () => {
  const root = await mkdtemp(path.join(tmpdir(), 'dsh-knowledge-vault-secret-'))
  try {
    for (const directory of ['00-待确认', '20-能力资产']) await import('node:fs/promises').then(fs => fs.mkdir(path.join(root, directory), { recursive: true }))
    const staged = await stageDraft(root, draft, { sessionId: 's1', start: 0, end: 0, messages: [{ role: 'user', text: 'x' }] })
    const file = path.join(root, staged.path)
    await writeFile(file, `${await readFile(file, 'utf8')}\ntoken=abcdefghijklmnopqrstuvwxyz123456\n`)
    await assert.rejects(confirmPending(root, staged.archiveId), /not ready|sensitive/i)
    assert.equal(typeof await readFile(file, 'utf8'), 'string')
  } finally { await rm(root, { recursive: true, force: true }) }
})
