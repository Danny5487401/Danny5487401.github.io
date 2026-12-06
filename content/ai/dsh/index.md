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



三层运行结构: 
{{<figure src="./transformer_architecture.png#center" width=800px >}}

- 最上面是组合层。Profile 选择一种完整的运行方式，Bundle 提供一组可以复用的插件配置，Patch 再叠加当前用户、机器或环境的差异。Cordis 最终把这些配置展开成一棵真正运行的插件树。
- 中间是执行层。任务进入一个 Turn，Turn 中包含一个或多个 Step。每个 Step 通常对应一次模型推进：准备上下文、发出模型请求、接收模型输出、执行模型提出的工具调用，再判断是否需要进入下一步。
- 最下面是记录层。用户消息、模型输出、工具调用、工具结果以及各种状态变化，都被写入 Session Log。下一次模型请求所需的历史、Web 界面的展示、会话恢复、分叉、回放与遥测，不再各自维护一份状态，而是尽量从同一份日志派生出来。




## 快速体验

安装 Node.js 后，在需要访问的项目目录运行：

```shell
npx @deepseek-ai/dsh web
```

默认会在 `http://127.0.0.1:3080` 启动 Web UI。首次使用时，在 **Settings → Models** 配置模型，然后选择工作目录，才能开始会话。运行前应阅读项目的[安全说明](https://github.com/deepseek-ai/deepseek-harness/blob/master/SAFETY.md)。



## 参考

- [DeepSeek Harness 官方仓库](https://github.com/deepseek-ai/deepseek-harness)
- [Web UI 使用指南](https://github.com/deepseek-ai/deepseek-harness/blob/master/docs/user/guide/index.md)
- [极客时间: DeepSeek Harness (dsh) 全插件化架构的组合、执行与记录](https://time.geekbang.org/column/article/1007075)
