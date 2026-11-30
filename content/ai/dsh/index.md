---
title: "DeepSeek Harness (dsh)"
date: 2026-10-24T00:00:00+08:00
summary: "DeepSeek 开源的插件化 AI Agent 运行框架"
categories:
  - ai
tags:
  - agent
  - dsh
---

DeepSeek Harness（简称 `dsh`）是 DeepSeek 开源的 AI Agent 运行框架。它基于 [Cordis](https://github.com/cordiverse/cordis)，将模型适配器、工具注册、会话日志和 Agent 循环等能力组织为插件。运行时通过 profile 组合插件，而不是把这些能力固定在单一核心中。

## 架构
https://github.com/deepseek-ai/deepseek-harness/blob/master/docs/architecture.md

- **插件**：向共享上下文注册服务、事件和可撤销的扩展能力。
- **Bundle**：提供一组插件及其配置。
- **Profile**：按顺序组合 Bundle 和配置补丁，决定一个 `dsh` 进程启动哪些能力。官方提供 `web`、`headless`、`sdk`、`sdk-minimal` 和 `acp` 等模板。

插件树和配置叠加方式见[官方架构文档](https://github.com/deepseek-ai/deepseek-harness/blob/master/docs/architecture.md)。项目仍处于预览阶段，插件和配置接口可能发生不兼容变更。

## 快速体验

安装 Node.js 后，在需要访问的项目目录运行：

```shell
npx @deepseek-ai/dsh web
```

默认会在 `http://127.0.0.1:3080` 启动 Web UI。首次使用时，在 **Settings → Models** 配置模型，然后选择工作目录，才能开始会话。运行前应阅读项目的[安全说明](https://github.com/deepseek-ai/deepseek-harness/blob/master/SAFETY.md)。

## 参考

- [DeepSeek Harness 官方仓库](https://github.com/deepseek-ai/deepseek-harness)
- [Web UI 使用指南](https://github.com/deepseek-ai/deepseek-harness/blob/master/docs/user/guide/index.md)
