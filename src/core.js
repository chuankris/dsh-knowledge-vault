import { createHash, randomUUID } from 'node:crypto'
import { mkdir, open, readFile, readdir, realpath, rename, rm, stat, writeFile } from 'node:fs/promises'
import path from 'node:path'

export const WORK_TYPES = Object.freeze(['research', 'decision', 'implementation', 'delivery', 'incident', 'artifact'])
export const MATURITIES = Object.freeze(['capture', 'validated', 'reusable', 'obsolete'])
export const SENSITIVITIES = Object.freeze(['普通', '内部', '受限'])
export const DOMAIN_MAP = Object.freeze({
  项目: '10-项目',
  能力资产: '20-能力资产',
  方案与表达: '30-方案与表达',
  组织与经营: '40-组织与经营',
  研究雷达: '50-研究雷达',
})

const FRONTMATTER_KEYS = Object.freeze([
  'title', 'belongs_to', 'work_type', 'maturity', 'source', 'reusable', 'sensitivity',
  'created', 'updated', 'tags', 'source_ref', 'archive_id', 'archive_kind', 'target_note',
  'source_start', 'source_end', 'source_hash', 'duplicate_candidates',
])
const REQUIRED_KEYS = Object.freeze([
  'title', 'belongs_to', 'work_type', 'maturity', 'source', 'reusable', 'sensitivity',
  'created', 'updated', 'tags', 'source_ref', 'archive_id', 'archive_kind',
  'source_start', 'source_end', 'source_hash', 'duplicate_candidates',
])
const ARCHIVE_ID = /^archive-[0-9]{8}-[0-9a-f]{8}$/u
const SECRET_PATTERNS = Object.freeze([
  ['private-key', /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/iu],
  ['bearer-token', /\bBearer\s+[A-Za-z0-9._~+\/-]{16,}={0,2}/iu],
  ['jwt', /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/u],
  ['github-token', /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b/u],
  ['openai-token', /\bsk-[A-Za-z0-9_-]{20,}\b/u],
  ['aws-access-key', /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/u],
  ['credential-assignment', /\b(?:password|passwd|pwd|secret|token|api[_-]?key|cookie)\s*[:=]\s*["']?[^\s"']{12,}/iu],
  ['url-credentials', /\b[a-z][a-z0-9+.-]*:\/\/[^\s\/@:]+:[^\s\/@]+@/iu],
  ['email', /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/iu],
  ['prc-id', /(?<!\d)\d{17}[\dXx](?!\d)/u],
])

function ensureString(value, name, { empty = false } = {}) {
  if (typeof value !== 'string') throw new Error(`${name} must be a string`)
  const normalized = value.normalize('NFC').replace(/\r\n?/gu, '\n').trim()
  if (!empty && normalized.length === 0) throw new Error(`${name} must not be empty`)
  if (/\0|[\u202A-\u202E\u2066-\u2069]/u.test(normalized)) throw new Error(`${name} contains prohibited control characters`)
  return normalized
}

function exactKeys(value, allowed, name) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new Error(`${name} must be an object`)
  const keys = Object.keys(value)
  for (const key of keys) if (!allowed.includes(key)) throw new Error(`${name} has unknown key ${JSON.stringify(key)}`)
}

export function sha256(value) {
  return createHash('sha256').update(value, 'utf8').digest('hex')
}

export function archiveId(date = new Date(), random = randomUUID()) {
  const day = date.toISOString().slice(0, 10).replaceAll('-', '')
  return `archive-${day}-${random.replaceAll('-', '').slice(0, 8).toLowerCase()}`
}

export function sanitizeFilename(title) {
  const safe = ensureString(title, 'title')
    .replace(/[<>:"/\\|?*\u0000-\u001F]/gu, '-')
    .replace(/[. ]+$/gu, '')
    .replace(/-+/gu, '-')
    .slice(0, 100)
    .trim()
  if (safe.length === 0) throw new Error('title produces an empty filename')
  if (/^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)/iu.test(safe)) return `_${safe}`
  return safe
}

export function scanSensitive(fields) {
  const findings = []
  for (const [field, raw] of Object.entries(fields)) {
    if (typeof raw !== 'string') continue
    const source = raw.normalize('NFKC')
    for (const [detector, pattern] of SECRET_PATTERNS) {
      if (pattern.test(source)) findings.push({ detector, field })
    }
  }
  return findings
}

function textBlocks(content) {
  const parts = []
  for (const block of content ?? []) if (block?.type === 'text' && typeof block.text === 'string') parts.push(block.text)
  return parts.join('\n').trim()
}

/** Build a security projection from raw Session events, closing only completed turns. */
export function projectSessionEvents(events) {
  const completedTurns = new Set(events
    .filter(event => event?.type === 'turn/end' && event.data?.reason?.kind === 'completed')
    .map(event => event.data.turn))
  const projected = []
  for (const event of events) {
    if (event?.type === 'user/message' && event.data?.source?.kind === 'user') {
      const text = textBlocks(event.data.content)
      if (text.length > 0) projected.push({ index: event.seq, role: 'user', text })
      continue
    }
    if (event?.type === 'assistant/message' && !event.data?.interrupted && completedTurns.has(event.data?.turn)) {
      const text = textBlocks(event.data.message?.content)
      if (text.length > 0) projected.push({ index: event.seq, role: 'assistant', text })
    }
  }
  return projected
}

/** Compatibility projection for immutable Message arrays used by isolated tests. */
export function projectConversation(messages, { start = 0, end = Number.MAX_SAFE_INTEGER } = {}) {
  const projected = []
  for (let index = 0; index < messages.length; index += 1) {
    if (index < start || index > end) continue
    const message = messages[index]
    if (message?.role === 'user' && message?.source?.kind !== 'user') continue
    if (message?.role === 'assistant' && message?.source?.kind !== 'model') continue
    if (message?.role !== 'user' && message?.role !== 'assistant') continue
    const text = textBlocks(message.content)
    if (text.length > 0) projected.push({ index, role: message.role, text })
  }
  return projected
}

export function validateDraft(raw) {
  exactKeys(raw, ['title', 'belongs_to', 'work_type', 'reusable', 'sensitivity', 'tags', 'core', 'background', 'body', 'evidence', 'reuse_boundary', 'related', 'duplicate_query', 'archive_kind', 'target_note'], 'draft')
  const title = ensureString(raw.title, 'title')
  const belongsTo = ensureString(raw.belongs_to, 'belongs_to')
  if (belongsTo !== '待确认') mapBelongsTo(belongsTo)
  if (!WORK_TYPES.includes(raw.work_type)) throw new Error(`work_type must be one of ${WORK_TYPES.join(', ')}`)
  if (typeof raw.reusable !== 'boolean') throw new Error('reusable must be boolean')
  if (!SENSITIVITIES.includes(raw.sensitivity)) throw new Error(`sensitivity must be one of ${SENSITIVITIES.join(', ')}`)
  const tags = Array.isArray(raw.tags) ? raw.tags.map((tag, index) => ensureString(tag, `tags[${index}]`)) : (() => { throw new Error('tags must be an array') })()
  if (new Set(tags.map(tag => tag.toLocaleLowerCase())).size !== tags.length) throw new Error('tags must not contain duplicates')
  const archiveKind = raw.archive_kind ?? 'create'
  if (!['create', 'update'].includes(archiveKind)) throw new Error('archive_kind must be create or update')
  const targetNote = raw.target_note === undefined ? '' : ensureString(raw.target_note, 'target_note', { empty: true })
  if (archiveKind === 'update' && targetNote.length === 0) throw new Error('update drafts require target_note')
  const draft = {
    title, belongs_to: belongsTo, work_type: raw.work_type, reusable: raw.reusable,
    sensitivity: raw.sensitivity, tags,
    core: ensureString(raw.core, 'core'),
    background: ensureString(raw.background ?? '无额外背景。', 'background'),
    body: ensureString(raw.body, 'body'),
    evidence: ensureString(raw.evidence ?? '待验证', 'evidence'),
    reuse_boundary: ensureString(raw.reuse_boundary ?? '待确认', 'reuse_boundary'),
    related: Array.isArray(raw.related) ? raw.related.map((item, index) => ensureString(item, `related[${index}]`)) : [],
    duplicate_query: ensureString(raw.duplicate_query ?? title, 'duplicate_query'),
    archive_kind: archiveKind,
    target_note: targetNote,
  }
  const findings = scanSensitive(draft)
  if (findings.length > 0) throw Object.assign(new Error(`draft blocked by sensitive-data scanner: ${findings.map(item => `${item.detector}:${item.field}`).join(', ')}`), { code: 'SENSITIVE_DATA' })
  return draft
}

function yamlScalar(value) {
  if (typeof value === 'boolean' || typeof value === 'number') return String(value)
  if (Array.isArray(value)) return `[${value.map(item => JSON.stringify(item)).join(', ')}]`
  return JSON.stringify(value)
}

export function renderCard(meta, draft) {
  const related = draft.related.length === 0 ? '- 暂无' : draft.related.map(item => `- ${item}`).join('\n')
  const frontmatter = FRONTMATTER_KEYS.filter(key => Object.hasOwn(meta, key)).map(key => `${key}: ${yamlScalar(meta[key])}`).join('\n')
  return `---\n${frontmatter}\n---\n\n# ${draft.title}\n\n## 核心结论\n\n${draft.core}\n\n## 背景与问题\n\n${draft.background}\n\n## 知识正文\n\n${draft.body}\n\n## 证据与产物\n\n${draft.evidence}\n\n## 可复用边界\n\n${draft.reuse_boundary}\n\n## 待确认\n\n- [ ] 标题准确\n- [ ] \`belongs_to\` 正确\n- [ ] 不含敏感信息\n- [ ] 与已有知识不重复\n- [ ] 核心结论可独立理解\n\n## 关联知识\n\n${related}\n`
}

function parseScalar(raw) {
  const value = raw.trim()
  if (value === 'true') return true
  if (value === 'false') return false
  if (/^-?\d+$/u.test(value)) return Number(value)
  try { return JSON.parse(value) } catch { return value }
}

export function parseCard(text) {
  const normalized = text.replace(/\r\n?/gu, '\n')
  if (!normalized.startsWith('---\n')) throw new Error('card must start with frontmatter')
  const end = normalized.indexOf('\n---\n', 4)
  if (end < 0) throw new Error('card frontmatter is not terminated')
  const meta = {}
  for (const line of normalized.slice(4, end).split('\n')) {
    const colon = line.indexOf(':')
    if (colon <= 0) throw new Error(`invalid frontmatter line ${JSON.stringify(line)}`)
    const key = line.slice(0, colon)
    if (!FRONTMATTER_KEYS.includes(key)) throw new Error(`unknown frontmatter key ${JSON.stringify(key)}`)
    if (Object.hasOwn(meta, key)) throw new Error(`duplicate frontmatter key ${JSON.stringify(key)}`)
    meta[key] = parseScalar(line.slice(colon + 1))
  }
  for (const key of REQUIRED_KEYS) if (!Object.hasOwn(meta, key)) throw new Error(`missing frontmatter key ${JSON.stringify(key)}`)
  if (!ARCHIVE_ID.test(meta.archive_id)) throw new Error('invalid archive_id')
  if (!['create', 'update'].includes(meta.archive_kind)) throw new Error('invalid archive_kind')
  if (!WORK_TYPES.includes(meta.work_type)) throw new Error('invalid work_type')
  if (!MATURITIES.includes(meta.maturity)) throw new Error('invalid maturity')
  if (!SENSITIVITIES.includes(meta.sensitivity)) throw new Error('invalid sensitivity')
  if (typeof meta.reusable !== 'boolean') throw new Error('invalid reusable')
  if (!Array.isArray(meta.tags) || !meta.tags.every(item => typeof item === 'string')) throw new Error('invalid tags')
  if (!Array.isArray(meta.duplicate_candidates) || !meta.duplicate_candidates.every(item => typeof item === 'string')) throw new Error('invalid duplicate_candidates')
  return { meta, body: normalized.slice(end + 5) }
}

export function mapBelongsTo(value) {
  const normalized = ensureString(value, 'belongs_to')
  const [domain, ...rest] = normalized.split('/')
  if (!Object.hasOwn(DOMAIN_MAP, domain)) throw new Error(`belongs_to must start with one of ${Object.keys(DOMAIN_MAP).join(', ')}`)
  if (rest.length === 0 || rest.some(part => part.length === 0 || part === '.' || part === '..' || /[<>:"\\|?*]/u.test(part))) throw new Error('belongs_to requires a safe concrete object/category')
  return path.join(DOMAIN_MAP[domain], ...rest)
}

export function duplicateScore(query, text) {
  const terms = [...new Set(query.normalize('NFKC').toLocaleLowerCase().split(/[^\p{L}\p{N}]+/u).filter(term => term.length >= 2))]
  if (terms.length === 0) return 0
  const haystack = text.normalize('NFKC').toLocaleLowerCase()
  return terms.filter(term => haystack.includes(term)).length / terms.length
}

async function walkMarkdown(root, relative = '') {
  const directory = path.join(root, relative)
  const entries = await readdir(directory, { withFileTypes: true })
  const files = []
  for (const entry of entries) {
    if (entry.name === '.obsidian' || entry.name === '.dsh-knowledge-vault') continue
    const child = path.join(relative, entry.name)
    if (entry.isDirectory()) files.push(...await walkMarkdown(root, child))
    else if (entry.isFile() && entry.name.toLocaleLowerCase().endsWith('.md')) files.push(child)
  }
  return files
}

export async function findDuplicates(vaultRoot, query, exclude = []) {
  const excluded = new Set(exclude.map(item => path.normalize(item).toLocaleLowerCase()))
  const results = []
  for (const relative of await walkMarkdown(vaultRoot)) {
    if (relative.startsWith(`00-待确认${path.sep}`) || excluded.has(path.normalize(relative).toLocaleLowerCase())) continue
    const content = await readFile(path.join(vaultRoot, relative), 'utf8')
    const score = duplicateScore(query, content)
    if (score >= 0.5) results.push({ path: relative, score })
  }
  return results.sort((a, b) => b.score - a.score || a.path.localeCompare(b.path, 'zh-CN')).slice(0, 5)
}

export async function ensureVault(vaultRoot) {
  const canonical = await realpath(vaultRoot)
  const info = await stat(canonical)
  if (!info.isDirectory()) throw new Error('vaultRoot must be a directory')
  await Promise.all(['00-待确认', '.dsh-knowledge-vault'].map(directory => mkdir(path.join(canonical, directory), { recursive: true })))
  return canonical
}

async function exclusiveWrite(file, content) {
  const handle = await open(file, 'wx')
  try { await handle.writeFile(content, 'utf8'); await handle.sync() } finally { await handle.close() }
}

export async function stageDraft(vaultRoot, draftInput, source) {
  const root = await ensureVault(vaultRoot)
  const draft = validateDraft(draftInput)
  const id = archiveId()
  const now = new Date().toISOString().slice(0, 10)
  const duplicates = await findDuplicates(root, draft.duplicate_query)
  if (duplicates.some(item => item.score >= 0.95) && draft.archive_kind === 'create') {
    return { status: 'duplicate', archiveId: id, duplicates }
  }
  const projectionText = source.messages.map(item => `${item.role}: ${item.text}`).join('\n')
  const sourceHash = sha256(projectionText)
  const meta = {
    title: draft.title, belongs_to: draft.belongs_to, work_type: draft.work_type, maturity: 'capture', source: 'dsh',
    reusable: draft.reusable, sensitivity: draft.sensitivity, created: now, updated: now, tags: draft.tags,
    source_ref: `dsh:${source.sessionId}#${source.start}-${source.end}`, archive_id: id,
    archive_kind: draft.archive_kind, target_note: draft.target_note, source_start: source.start,
    source_end: source.end, source_hash: sourceHash, duplicate_candidates: duplicates.map(item => item.path),
  }
  const text = renderCard(meta, draft)
  const findings = scanSensitive({ card: text })
  if (findings.length > 0) throw Object.assign(new Error(`rendered card blocked by sensitive-data scanner: ${findings.map(item => item.detector).join(', ')}`), { code: 'SENSITIVE_DATA' })
  const file = path.join(root, '00-待确认', `${now}-${sanitizeFilename(draft.title)}--${id}.md`)
  await exclusiveWrite(file, text)
  await writeLedger(root, { type: 'staged', archiveId: id, file: path.relative(root, file), sourceHash, at: new Date().toISOString() })
  return { status: 'staged', archiveId: id, path: path.relative(root, file), duplicates }
}

async function ledgerPath(root) { return path.join(root, '.dsh-knowledge-vault', 'events.jsonl') }
async function writeLedger(root, event) { await writeFile(await ledgerPath(root), `${JSON.stringify(event)}\n`, { encoding: 'utf8', flag: 'a' }) }

export async function listPending(vaultRoot) {
  const root = await ensureVault(vaultRoot)
  const directory = path.join(root, '00-待确认')
  const entries = await readdir(directory, { withFileTypes: true })
  const results = []
  for (const entry of entries) {
    if (!entry.isFile() || !entry.name.toLocaleLowerCase().endsWith('.md')) continue
    const relative = path.join('00-待确认', entry.name)
    try {
      const text = await readFile(path.join(root, relative), 'utf8')
      const parsed = parseCard(text)
      const findings = scanSensitive({ card: text })
      const blockers = []
      if (parsed.meta.maturity !== 'capture') blockers.push('maturity-not-capture')
      if (parsed.meta.belongs_to === '待确认') blockers.push('destination-ambiguous')
      else { try { mapBelongsTo(parsed.meta.belongs_to) } catch { blockers.push('destination-invalid') } }
      if (findings.length > 0) blockers.push(...findings.map(item => `sensitive:${item.detector}`))
      if (parsed.meta.duplicate_candidates.length > 0 && parsed.meta.archive_kind === 'create') blockers.push('duplicate-review-required')
      results.push({ archiveId: parsed.meta.archive_id, path: relative, title: parsed.meta.title, belongsTo: parsed.meta.belongs_to, workType: parsed.meta.work_type, sensitivity: parsed.meta.sensitivity, ready: blockers.length === 0, blockers })
    } catch (error) {
      results.push({ archiveId: '', path: relative, title: entry.name, belongsTo: '', workType: '', sensitivity: '', ready: false, blockers: [`invalid:${error instanceof Error ? error.message : String(error)}`] })
    }
  }
  return results.sort((a, b) => a.path.localeCompare(b.path, 'zh-CN'))
}

async function locatePending(root, id) {
  const all = await listPending(root)
  const matches = all.filter(item => item.archiveId === id)
  if (matches.length === 0) throw Object.assign(new Error(`pending archive ${id} not found`), { code: 'PENDING_NOT_FOUND' })
  if (matches.length > 1) throw Object.assign(new Error(`pending archive ${id} is ambiguous`), { code: 'PENDING_AMBIGUOUS' })
  return matches[0]
}

function markValidated(text, day) {
  return text.replace(/^maturity: .*$/mu, 'maturity: "validated"').replace(/^updated: .*$/mu, `updated: ${JSON.stringify(day)}`)
}

export async function confirmPending(vaultRoot, id) {
  if (!ARCHIVE_ID.test(id)) throw new Error('invalid archive id')
  const root = await ensureVault(vaultRoot)
  const pending = await locatePending(root, id)
  if (!pending.ready) throw Object.assign(new Error(`pending archive is not ready: ${pending.blockers.join(', ')}`), { code: 'PENDING_BLOCKED' })
  const source = path.join(root, pending.path)
  const original = await readFile(source, 'utf8')
  const parsed = parseCard(original)
  const findings = scanSensitive({ card: original })
  if (findings.length > 0) throw Object.assign(new Error('pending archive contains sensitive data'), { code: 'SENSITIVE_DATA' })
  if (parsed.meta.archive_kind === 'update') throw Object.assign(new Error('reviewed amendment application is not implemented in P0'), { code: 'UPDATE_NOT_IMPLEMENTED' })
  const relativeDirectory = mapBelongsTo(parsed.meta.belongs_to)
  const directory = path.join(root, relativeDirectory)
  await mkdir(directory, { recursive: true })
  const day = new Date().toISOString().slice(0, 10)
  const destination = path.join(directory, `${day}-${sanitizeFilename(parsed.meta.title)}.md`)
  let collision = false
  try { await stat(destination); collision = true } catch (error) { if (error?.code !== 'ENOENT') throw error }
  if (collision) throw Object.assign(new Error('destination file already exists'), { code: 'DESTINATION_COLLISION' })
  const validated = markValidated(original, day)
  const temp = `${destination}.${id}.tmp`
  await exclusiveWrite(temp, validated)
  try {
    await rename(temp, destination)
    await rm(source)
  } catch (error) {
    await rm(temp, { force: true })
    throw error
  }
  await writeLedger(root, { type: 'confirmed', archiveId: id, from: pending.path, to: path.relative(root, destination), contentHash: sha256(validated), at: new Date().toISOString() })
  return { archiveId: id, from: pending.path, to: path.relative(root, destination), maturity: 'validated' }
}

export async function rejectPending(vaultRoot, id) {
  const root = await ensureVault(vaultRoot)
  const pending = await locatePending(root, id)
  await writeLedger(root, { type: 'rejected', archiveId: id, file: pending.path, at: new Date().toISOString() })
  return { archiveId: id, path: pending.path, disposition: 'left-pending' }
}
