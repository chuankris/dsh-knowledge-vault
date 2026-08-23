# dsh-knowledge-vault

面向 DeepSeek Harness 的本地 Obsidian 知识归档插件。它实现“显式触发 → 安全会话投影 → 原子知识提炼 → 脱敏与去重 → `00-待确认` → 人工逐项确认 → 正式知识域”的 P0 闭环。

## 不变量

- 只处理当前 Session 中直接的人类消息和模型最终可见文本；不把 System、Reasoning、Tool Call、Tool Result 或运行状态送给归档模型。
- 预览零写入；暂存只能写入 `00-待确认`。
- 确认必须指定一个稳定 `archive_id`，不能把模糊确认解释为批量确认。
- 写入前和确认前都运行敏感信息扫描；命中时失败关闭且不返回命中原文。
- 创建前搜索正式 Markdown；相似候选写入待确认卡，未经确认不修改正式知识。
- 正式确认将 `maturity` 从 `capture` 改为 `validated`，不会自动改为 `reusable`。
- 拒绝不删除文件；P0 只记录拒绝并保留在待确认区。

## 触发方式

自然语言触发：

- `归档当前会话`、`沉淀一下`、`把刚才的结论写进知识库`：调用 `knowledge_archive` 的 `stage` 模式。
- `先预览，不写入`：调用 `knowledge_archive` 的 `preview` 模式。
- `整理待确认`：调用 `knowledge_pending`。
- `确认归档 archive-YYYYMMDD-xxxxxxxx`：调用 `knowledge_confirm`。

命令：

```text
/knowledge-pending
/knowledge-confirm archive-YYYYMMDD-xxxxxxxx
```

## 工具

- `knowledge_archive({ mode: "preview" | "stage" })`
- `knowledge_pending({})`
- `knowledge_confirm({ archive_id })`
- `knowledge_reject({ archive_id })`

## 配置

```yaml
- id: knowledge-vault
  name: dsh-knowledge-vault
  config:
    vaultRoot: 'D:\知识库的实践'
    provider: codex-chatgpt
    model: gpt-5.6-sol
    reasoningEffort: high
    maxOutputTokens: 6000
    maxProjectionChars: 100000
```

归档模型必须是具体 provider/model，不能使用 `dsh-auto/dynamic`，避免“归档当前会话”这条短指令被误判成简单任务。

## 状态和文件

待确认卡包含：

- 稳定 `archive_id`
- 来源 Session 及投影范围
- 安全投影 SHA-256
- 新建/更新提案类型
- 重复候选路径
- 标准知识卡片属性和人工检查清单

插件的最小审计日志位于 `.dsh-knowledge-vault/events.jsonl`。它不保存对话全文。

## P0 限制

- P0 支持识别更新提案，但正式卡片的 reviewed diff 合并仍失败关闭；不会静默覆盖已有知识。
- 去重是本地关键词覆盖率，不是向量语义检索。
- 敏感扫描不能发现所有人名、地址或未知 Secret 格式。
- 状态日志是追加式审计记录，还不是跨进程锁和哈希链事务日志；当前部署按单 DSH 进程使用。
- 当前安全投影使用 Session 派生消息并按 source/block 严格过滤；压缩后的会话只保留当前有效表面，不扫描被替换的历史。
