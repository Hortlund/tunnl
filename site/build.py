"""Generate an offline site from repository Markdown. No analytics or remote assets."""
import html
import json
from pathlib import Path
import re
import shutil
from urllib.parse import urlsplit
import markdown
from markdown.extensions.toc import TocExtension

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "dist" / "docs"
GROUPS = {
    "Start here": {"README": "Overview", "docs/client": "Use the CLI", "docs/troubleshooting": "Troubleshooting"},
    "Run a relay": {"docs/production": "Installation", "docs/hosting": "Account portal", "docs/admin": "Admin panel",
                    "docs/management": "Access controls", "docs/configuration": "Configuration", "docs/operations": "Operations"},
    "Develop": {"docs/development": "Local development", "docs/compatibility": "Compatibility",
                "docs/releases": "Releases", "docs/roadmap": "Roadmap", "CONTRIBUTING": "Contributing", "SECURITY": "Security"},
}
pages = {ROOT / (p + ".md"): label for group in GROUPS.values() for p, label in group.items()}
for p in sorted((ROOT / "docs").rglob("*.md")):
    if p not in pages:
        title = p.read_text().splitlines()[0].lstrip("# ")
        GROUPS.setdefault("Reference", {})[str(p.relative_to(ROOT).with_suffix(""))] = title
        pages[p] = title

def filename(p):
    return "index.html" if p.name == "README.md" else str(p.relative_to(ROOT).with_suffix("")).replace("/", "-")+".html"

def rewrite(m):
    url = m[1]
    if url.startswith(("#", "https:", "http:", "mailto:")):
        return m[0]
    link = urlsplit(url)
    target = (path.parent / link.path).resolve()
    relative = target.relative_to(ROOT)
    if not target.exists():
        raise ValueError(f"{path}: missing link {target}")
    href = filename(target) if target in pages else "https://github.com/Hortlund/tunnl/"+("tree" if target.is_dir() else "blob")+"/main/"+str(relative)
    return 'href="'+href+("#"+link.fragment if link.fragment else "")+'"'

def slug(text, _):
    return re.sub(r"[^\w -]", "", html.unescape(re.sub(r"<[^>]*>", "", text)).lower()).replace(" ", "-")

OUT.mkdir(exist_ok=True, parents=True)
for name in ("style.css", "search.js"):
    shutil.copyfile(ROOT/"site"/name, OUT/name)
template = (ROOT/"site"/"layout.html").read_text()
index = []
for path, title in pages.items():
    nav = []
    for group, items in GROUPS.items():
        nav.append(f"<h2>{group}</h2>")
        for target, label in items.items():
            dest = ROOT/(target+".md")
            active = ' aria-current="page"' if dest == path else ''
            nav.append(f'<a href="{filename(dest)}"{active}>{html.escape(label)}</a>')
    md = markdown.Markdown(extensions=["fenced_code", "tables", "sane_lists", TocExtension(slugify=slug,toc_depth="2-3")])
    body = re.sub('href="([^"]+)"', rewrite, md.convert(path.read_text()))
    # Include headings, command examples and configuration keys in the local index.
    for block in re.split(r"(?=<h[23] )",body):
        m = re.match('<h[23] id="([^"]+)">(.*?)</h',block)
        label = title + (" / "+html.unescape(re.sub("<[^>]+>","",m[2])) if m else "")
        index.append([label,filename(path)+("#"+m[1] if m else ""),html.unescape(re.sub(r"\s+"," ",re.sub("<[^>]+>"," ",block))).strip()])
    page = template.replace("@TITLE@",html.escape(title)).replace("@NAV@","".join(nav)).replace("@TOC@",md.toc).replace("@BODY@",body)
    (OUT/filename(path)).write_text(page)
(OUT/"index.js").write_text("const entries = "+json.dumps(index)+";\n")
print(f"Built {len(pages)} pages and {len(index)} searchable sections")
