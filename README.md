# Danny 博客

## 基本知识
![](.README_images/blog_section.png)

### Front-matter 前言

[**Front-matter**](https://docs.hugoblox.com/reference/front-matter/) 是 markdown 文件最上方以 --- 分隔的区域，用于指定个别markdown的变量。

```markdown
---
title: Blogging Like a Hacker
lang: en-US
---
```

### page bundle: https://gohugo.io/content-management/page-bundles/

```shell
# this site has an “about” page and a “privacy” page:
content/
├── about/ # 这个是 page bundle 
│   ├── index.md
│   └── welcome.jpg
└── privacy.md
```


## 配置

[站点目录结构](https://docs.hugoblox.com/reference/site-structure/)

```shell
$ tree -L 2 .
.
├── LICENSE.md
├── README.md
├── assets
│   └── media
├── config
│   └── _default
├── content
│   ├── _index.md
│   ├── authors
│   ├── en
│   ├── golang
│   ├── kubernetes
│   ├── post
│   ├── security
│   ├── tags
│   ├── uses.md
│   └── zh
├── go.mod # 升级使用
├── go.sum
├── hugo_stats.json
├── netlify.toml
├── notebooks
│   └── blog-with-jupyter.ipynb
├ # ...
├── resources
│   └── _gen
└── static
    └── uploads # 阅读者可以下载的文件

```



### 配置文件

> The root configuration keys are build, caches, cascade, deployment, frontmatter, imaging, languages, markup, mediatypes,
menus, minify, module, outputformats, outputs, params, permalinks, privacy, related, security, segments, server, services, sitemap, and taxonomies.



### 索引页面: _index.md

_index.md索引页面在Hugo内容中是个特殊角色。它允许您在列表模板中添加前置设置和内容。
这些列表模板包括区块模板, tag模板,tag列表模板和您的主页模板。


### 菜单 menu

3 种方式

- 自动定义
- 在 front matter 正文区域
- In site configuration



## markdown 使用: https://docs.hugoblox.com/reference/markdown/




### 图片处理

- 全局资源是位于 assets 目录中或装载到 assets 目录中任意目录中的文件,这里是 assets/media/
- 页面资源是页面束（page bundle）中的文件。




1. 使用 [shortcodes](https://gohugo.io/content-management/shortcodes/#figure)

```markdown
{{<figure src="informer.png#center" width=800px title="informer 信息" >}}
```

2. 引用全局资源
```markdown
![deltaFIFO 队列架构](deltafifo.png "deltaFIFO 队列")
```



## 本地运行

本站使用 HugoBlox Kit v0.12.0、Hugo Extended 0.159.2、Go、Node.js 22、pnpm 10.14.0 和 Python 3。作者资料在 `data/authors/admin.yaml`，头像在 `assets/media/authors/admin.jpg`。

首次构建时为 Hugo 单独准备可写的模块缓存，避免和 Go 默认的只读模块缓存冲突。每次打开新终端都应设置同一个 `GOMODCACHE`。

```sh
hugo version
pnpm install --frozen-lockfile
export GOMODCACHE="$PWD/node_modules/.cache/hugo-mod"
go mod download -modcacherw all
pnpm run build
pnpm test
python3 -m http.server 1313 --bind 127.0.0.1 --directory public
```

打开 [本地预览](http://localhost:1313/)。全文搜索使用构建时生成的 Pagefind 索引。更新文章后运行 `pnpm run build` 重建索引。

日常编辑可用 `pnpm dev` 开启热更新。添加草稿时可运行 `hugo new content content/kubernetes/workqueue/index.md`，再用 `pnpm dev --buildDrafts` 预览。

## 模板升级和发布

- 根据 [HugoBlox 发布说明](https://github.com/HugoBlox/kit/releases) 核对支持的 Hugo 版本，更新 `go.mod`、`go.sum` 和对应构建配置。
- 保留原有文章路径，Giscus 根据 pathname 匹配讨论。用 `python3 tests/check_blog.py public --baseline /path/to/old/public` 检查历史页面和 RSS 地址。
- 推送到 `main` 后，GitHub Actions 会构建站点、生成搜索索引并检查页面，通过后发布到 GitHub Pages。

## 扩展:https://docs.hugoblox.com/reference/extend/


## 参考
- [Hugo Academic Blog Theme 本文采用的模版](https://github.com/HugoBlox/hugo-theme-data-science-blog)
- [hugoblox 文档](https://docs.hugoblox.com/)
- [hugo 官方中文文档](https://hugo.opendocs.io/content-management/)
- [hugo 官方英文文档](https://gohugo.io/documentation/)


