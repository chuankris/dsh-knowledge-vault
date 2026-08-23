# dsh-knowledge-vault

Host-side Cordis plugin for a human-reviewed, local-first Obsidian capture workflow in DeepSeek Harness.

It exposes preview/stage, pending-list, item-specific confirmation, and reversible rejection operations. The extraction model sees only direct human text and final visible model text from the current effective Session surface. System prompts, reasoning, tool calls, tool results, injected context, and runtime state are excluded. Preview writes nothing; staging writes only to `00-待确认`; confirmation revalidates and promotes exactly one stable archive ID.

See [README.zh-CN.md](README.zh-CN.md) for the complete behavior, configuration, safety properties, and P0 limitations.

## Development

```bash
npm install --ignore-scripts
npm run check
npm run smoke:real-dsh
npm run pack:check
```

## License

MIT
