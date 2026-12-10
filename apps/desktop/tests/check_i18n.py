#!/usr/bin/env python3
"""Static i18n coverage & hardcoded-CJK gate for Netd Desktop UI."""

from __future__ import annotations

import pathlib
import re
import sys
from html.parser import HTMLParser

ROOT = pathlib.Path(__file__).resolve().parents[1]
UI_DIR = ROOT / "ui"
CJK_RE = re.compile(r"[\u4e00-\u9fff]")


def parse_locale_block(source: str, locale: str) -> dict[str, str]:
    marker = f'"{locale}": {{'
    start = source.find(marker)
    if start < 0:
        raise AssertionError(f"Missing locale block `{locale}` in i18n.js")
    brace_depth = 0
    end = -1
    in_str = False
    esc = False
    for idx in range(start + len(marker) - 1, len(source)):
        ch = source[idx]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            brace_depth += 1
        elif ch == "}":
            brace_depth -= 1
            if brace_depth == 0:
                end = idx
                break
    if end < 0:
        raise AssertionError(f"Unterminated locale block `{locale}` in i18n.js")

    block = source[start + len(marker) : end]
    entry_re = re.compile(r'^\s*"([^"]+)"\s*:\s*"((?:\\.|[^"\\])*)"\s*,?\s*$')
    entries: dict[str, str] = {}
    for line_no, line in enumerate(block.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        m = entry_re.match(line)
        if not m:
            raise AssertionError(
                f"Malformed entry in i18n.js `{locale}` (block line {line_no}): {stripped}"
            )
        key, val = m.group(1), m.group(2)
        if key in entries:
            raise AssertionError(f"Duplicate i18n key `{key}` in `{locale}`")
        if not val.strip():
            raise AssertionError(f"Empty translation value for `{key}` in `{locale}`")
        entries[key] = val
    return entries


class HtmlI18nChecker(HTMLParser):
    def __init__(self, valid_keys: set[str]) -> None:
        super().__init__(convert_charrefs=True)
        self.valid_keys = valid_keys
        self.stack: list[dict[str, str | bool]] = []
        self.errors: list[str] = []

    def handle_starttag(self, tag: str, attrs_list: list[tuple[str, str | None]]) -> None:
        attrs = {k: (v or "") for k, v in attrs_list}
        line = self.getpos()[0]

        for attr_name in ("data-i18n", "data-i18n-ph", "data-i18n-title", "data-i18n-aria"):
            key = attrs.get(attr_name)
            if key and key not in self.valid_keys:
                self.errors.append(
                    f"index.html:{line}: unknown `{attr_name}` key `{key}`"
                )

        attr_pairs = (
            ("title", "data-i18n-title"),
            ("placeholder", "data-i18n-ph"),
            ("aria-label", "data-i18n-aria"),
        )
        for text_attr, key_attr in attr_pairs:
            val = attrs.get(text_attr, "")
            if CJK_RE.search(val) and key_attr not in attrs:
                self.errors.append(
                    f"index.html:{line}: `{text_attr}` has hardcoded CJK without `{key_attr}`: {val!r}"
                )

        if tag not in {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}:
            self.stack.append(
                {
                    "tag": tag,
                    "id": attrs.get("id", ""),
                    "has_i18n": "data-i18n" in attrs,
                    "ignore": tag in {"script", "style", "title"},
                }
            )

    def handle_endtag(self, tag: str) -> None:
        for idx in range(len(self.stack) - 1, -1, -1):
            if self.stack[idx]["tag"] == tag:
                del self.stack[idx:]
                break

    def handle_data(self, data: str) -> None:
        if not CJK_RE.search(data):
            return
        if not self.stack:
            return
        top = self.stack[-1]
        if top["ignore"] or top["has_i18n"]:
            return
        if top["id"] == "btn-lang-zh" and data.strip() == "中文":
            return
        line = self.getpos()[0]
        self.errors.append(
            f"index.html:{line}: element <{top['tag']} id={top['id']!r}> has hardcoded CJK without `data-i18n`: {data.strip()!r}"
        )


def check_app_js(js_text: str, valid_keys: set[str], rel_name: str = "app.js") -> list[str]:
    errors: list[str] = []
    for line_no, line in enumerate(js_text.splitlines(), 1):
        for m in re.finditer(r"""\btr\(\s*["']([^"']+)["']""", line):
            key = m.group(1)
            if key not in valid_keys:
                errors.append(f"{rel_name}:{line_no}: unknown i18n key in tr({key!r})")

    skip_fns = ("detectRegion", "regionLabel", "formatRouteLabel", "formatTraceNote", "formatUwpText")
    in_skip_fn = False
    skip_depth = 0
    lines = js_text.splitlines()
    for idx, raw_line in enumerate(lines):
        line_no = idx + 1
        stripped = raw_line.strip()
        if not in_skip_fn and any(f"function {fn}(" in stripped for fn in skip_fns):
            in_skip_fn = True
            skip_depth = raw_line.count("{") - raw_line.count("}")
            if skip_depth <= 0 and "{" in raw_line:
                in_skip_fn = False
            continue
        if in_skip_fn:
            skip_depth += raw_line.count("{") - raw_line.count("}")
            if skip_depth <= 0:
                in_skip_fn = False
            continue

        if stripped.startswith("//") or stripped.startswith("*"):
            continue
        # Remove inline `// ...` comments only if outside quotes cleanly via simple end check.
        code_part = re.sub(r"""(?<!:)//[^"']*$""", "", raw_line)
        if not CJK_RE.search(code_part):
            continue
        if stripped.startswith("const order = ["):
            continue

        context = " ".join(lines[max(0, idx - 2) : idx + 1])
        has_guard = (
            "isEn()" in context
            or bool(re.search(r"\ben\s*\?", context))
            or bool(re.search(r"""\btr\(\s*["']""", context))
        )
        if not has_guard:
            errors.append(
                f"{rel_name}:{line_no}: unlocalized CJK string outside tr()/isEn(): {stripped[:120]}"
            )
    return errors


def run_checks() -> int:
    i18n_src = (UI_DIR / "i18n.js").read_text(encoding="utf-8")
    zh = parse_locale_block(i18n_src, "zh-CN")
    en = parse_locale_block(i18n_src, "en-US")

    missing_en = sorted(set(zh) - set(en))
    missing_zh = sorted(set(en) - set(zh))
    errors: list[str] = []
    if missing_en:
        errors.append(f"i18n.js: keys missing in en-US: {missing_en}")
    if missing_zh:
        errors.append(f"i18n.js: keys missing in zh-CN: {missing_zh}")
    for key, val in en.items():
        if CJK_RE.search(val):
            errors.append(f"i18n.js: en-US key `{key}` still contains CJK: {val!r}")

    valid_keys = set(zh) & set(en)

    html_src = (UI_DIR / "index.html").read_text(encoding="utf-8")
    parser = HtmlI18nChecker(valid_keys)
    parser.feed(html_src)
    parser.close()
    errors.extend(parser.errors)

    js_files = [UI_DIR / "app.js", *sorted((UI_DIR / "js").glob("*.js"))]
    for js_file in js_files:
        rel_name = js_file.relative_to(UI_DIR).as_posix()
        errors.extend(check_app_js(js_file.read_text(encoding="utf-8"), valid_keys, rel_name))

    if errors:
        raise AssertionError("i18n coverage check failed:\n" + "\n".join(errors))

    print(
        f"i18n gate passed: {len(valid_keys)} keys verified across zh-CN/en-US, 0 unlocalized HTML/JS strings"
    )
    return len(valid_keys)


if __name__ == "__main__":
    try:
        run_checks()
    except AssertionError as exc:
        print(exc, file=sys.stderr)
        sys.exit(1)
