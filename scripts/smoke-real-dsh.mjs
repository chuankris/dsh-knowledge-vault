import { Context } from '@deepseek-ai/cordis'
import ToolRuntime from '@deepseek-ai/dsh-tools'
import CommandRuntime from '@deepseek-ai/dsh-commands'
import SystemPromptRuntime from '@deepseek-ai/dsh-system-prompt'
import LlmRuntime from '@deepseek-ai/dsh-llm'
import * as plugin from '../src/index.js'

const ctx = new Context()
await ctx.plugin(ToolRuntime)
await ctx.plugin(CommandRuntime)
await ctx.plugin(SystemPromptRuntime)
await ctx.plugin(LlmRuntime)
const fiber = ctx.plugin(plugin, {
  vaultRoot: 'D:\\知识库的实践', provider: 'test', model: 'test', maxOutputTokens: 6000,
  maxProjectionChars: 100000, extractionPrompt: 'test',
})
await fiber
for (const name of ['knowledge_archive', 'knowledge_pending', 'knowledge_confirm', 'knowledge_reject']) {
  if (ctx.tools.get(name) === undefined) throw new Error(`missing tool ${name}`)
}
await fiber.dispose()
if (ctx.tools.get('knowledge_archive') !== undefined) throw new Error('tool survived plugin disposal')
await ctx.fiber.dispose()
console.log('real DSH smoke passed')
