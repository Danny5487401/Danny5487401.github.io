"""构建后验证博客。可用 --baseline 传入升级前的 public 目录。"""
import argparse
from html.parser import HTMLParser
from pathlib import Path
import re
import sys
from urllib.parse import unquote, urlsplit


class ImageSources(HTMLParser):
    def __init__(self):
        super().__init__()
        self.sources = []

    def handle_starttag(self, tag, attrs):
        if tag == "img":
            self.sources.append(dict(attrs).get("src", ""))


def missing_images(site):
    for page in site.rglob("index.html"):
        parser = ImageSources()
        parser.feed(page.read_text())
        for source in parser.sources:
            url = urlsplit(source)
            if url.scheme or url.netloc:
                continue
            base = site if url.path.startswith("/") else page.parent
            if not (base / unquote(url.path.lstrip("/"))).is_file():
                yield f"{page.relative_to(site)} 找不到图片 {source}"


def check_site(site, baseline):
    home = (site / "index.html").read_text()
    archive = (site / "articles/index.html").read_text()
    article = (site / "ai/vector_database/index.html").read_text()
    pod = (site / "kubernetes/pod/index.html").read_text()
    checks = {
        "HugoBlox 0.12.0": "Hugo Blox Kit 0.12.0" in home,
        "作者与简介": "Danny" in home and "把酒倒满" in home,
        "文章列表入口": "/articles/" in home,
        "归档包含 AI 和 Kubernetes": all(
            path in archive for path in ("/ai/vector_database/", "/kubernetes/pod/")
        ),
        "评论继续按路径关联": "giscus.app/client.js" in pod
        and re.search(r'data-mapping=["\']?pathname', pod),
        "Python 示例": "pyodide-runner-0" in article and "未找到 Pyodide 示例脚本" not in article,
        "重置示例保留 Python 原文": "editor.defaultValue" in article,
        "数学公式": "katex" in article.lower() or "mathjax" in article.lower(),
        "搜索索引": (site / "pagefind/pagefind.js").is_file(),
        "RSS": (site / "post/index.xml").is_file(),
    }
    for label, passed in checks.items():
        if not passed:
            yield label
    yield from missing_images(site)
    if baseline:
        for name in ("index.html", "index.xml"):
            for old in sorted(baseline.rglob(name)):
                path = old.relative_to(baseline)
                if not (site / path).is_file():
                    yield f"缺少历史路径 {path}"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("site", type=Path, nargs="?", default=Path("public"))
    parser.add_argument("--baseline", type=Path)
    args = parser.parse_args()
    print(f"检查博客 {args.site}", flush=True)
    errors = list(check_site(args.site, args.baseline))
    if errors:
        sys.exit("\n".join(errors))
    print("博客检查通过")
