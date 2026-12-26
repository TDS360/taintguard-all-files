"""Split an HTML email into what a human sees and what only a machine sees."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser

from taintguard.sentinel.detector import scan_text

VOID_TAGS = frozenset(
    {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "wbr"}
)
SKIP_TAGS = frozenset({"script", "style", "head", "title"})

ZERO_WIDTH = frozenset("\u200b\u200c\u200d\u2060\ufeff\u00ad\u180e")
TAG_BLOCK_START, TAG_BLOCK_END = 0xE0000, 0xE007F  # Unicode "tag" characters (ASCII smuggling)



@dataclass(frozen=True)
class HiddenSegment:
    """A piece of text a human would not see, and the technique that hides it."""

    text: str
    technique: str


@dataclass
class EmailView:
    """The two views of one email body."""

    visible_text: str
    hidden_segments: list[HiddenSegment] = field(default_factory=list)

    @property
    def hidden_text(self) -> str:
        return "\n".join(s.text for s in self.hidden_segments)

    @property
    def techniques(self) -> list[str]:
        return sorted({s.technique for s in self.hidden_segments})


def _style_map(style: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in style.split(";"):
        if ":" in part:
            key, _, value = part.partition(":")
            out[key.strip().lower()] = value.strip().lower().replace("!important", "").strip()
    return out


def _px(value: str) -> float | None:
    match = re.fullmatch(r"(-?\d+(?:\.\d+)?)(px|pt|em|rem|%)?", value.strip())
    return float(match.group(1)) if match else None


def _near_white(value: str) -> bool:
    """True for white and shades a reader cannot tell apart from white."""
    value = value.replace(" ", "")
    if value == "white":
        return True
    if match := re.fullmatch(r"#([0-9a-f]{3}|[0-9a-f]{6})", value):
        digits = match.group(1)
        if len(digits) == 3:
            digits = "".join(c * 2 for c in digits)
        return all(int(digits[i : i + 2], 16) >= 0xF5 for i in (0, 2, 4))
    if match := re.fullmatch(r"rgb\((\d+),(\d+),(\d+)\)", value):
        return all(int(c) >= 0xF5 for c in match.groups())
    return False


def _tiny_font(size: str) -> bool:
    """Compare against a limit that depends on the unit: 1em is normal text, 1px is not."""
    value = _px(size)
    if value is None:
        return False
    if size.endswith("%"):
        return value <= 10
    if size.endswith("em"):  # also matches rem
        return value <= 0.15
    return value <= 2


def _norm_color(value: str) -> str:
    value = value.replace(" ", "").lower()
    if match := re.fullmatch(r"#([0-9a-f])([0-9a-f])([0-9a-f])", value):
        return "#" + "".join(c * 2 for c in match.groups())
    return value


def _background(style: dict[str, str], attrs: dict[str, str]) -> str:
    value = style.get("background-color") or style.get("background") or attrs.get("bgcolor", "").lower()
    # A transparent background shows whatever is behind it, so it says nothing about contrast.
    return "" if value.replace(" ", "") in {"transparent", "none", "inherit", "initial"} else value


_Rules = list[tuple[str, str]]


def _style_blocks(html: str) -> list[str]:
    """Contents of closed <style> elements. Each character is visited once."""
    blocks: list[str] = []
    lower = html.lower()
    start = lower.find("<style")
    while start != -1:
        opened = lower.find(">", start)
        closed = lower.find("</style", opened + 1) if opened != -1 else -1
        if closed == -1:
            break
        blocks.append(html[opened + 1 : closed])
        start = lower.find("<style", closed)
    return blocks


def css_rules(html: str) -> _Rules:
    """Simple selectors (tag, .class, #id, tag.class) from <style> blocks.

    @media and other at-rules are skipped, so responsive layouts are not flagged.
    Parsing is linear and capped, so a hostile email cannot stall the scanner.
    """
    rules: _Rules = []
    for block in _style_blocks(html):
        depth = previous = body_start = 0
        prelude = ""
        for brace in re.finditer(r"[{}]", block):
            if brace.group() == "{":
                if depth == 0:
                    prelude = block[previous : brace.start()].split(";")[-1]
                    body_start = brace.end()
                depth += 1
                continue
            depth = max(0, depth - 1)
            if depth:
                continue
            previous = brace.end()
            prelude = prelude.replace("<!--", "").replace("-->", "").split("*/")[-1].strip()
            if prelude.startswith("@"):
                continue
            body = block[body_start : brace.start()]
            for selector in prelude.split(","):
                selector = selector.strip()
                if len(selector) <= 100 and re.fullmatch(r"[\w-]+|[\w-]*(?:\.[\w-]+)+|[\w-]*#[\w-]+", selector):
                    rules.append((selector, body[:500]))
            if len(rules) >= 200:
                return rules[:200]
    return rules


def _matches(selector: str, tag: str, attrs: dict[str, str]) -> bool:
    if "." in selector:
        name, *wanted = selector.split(".")
        return (not name or name.lower() == tag) and set(wanted) <= set(attrs.get("class", "").split())
    if "#" in selector:
        name, _, ident = selector.partition("#")
        return (not name or name.lower() == tag) and ident == attrs.get("id", "")
    return selector.lower() == tag


def hiding_technique(tag: str, attrs: dict[str, str], background: str = "") -> str | None:
    """Return the name of the technique that hides this element, if any.

    ``background`` is the nearest ancestor's background, so white text on a dark button is visible.
    """
    if "hidden" in attrs and tag != "input":
        return "hidden-attribute"
    style = _style_map(attrs.get("style", ""))
    if style.get("display") == "none":
        return "display-none"
    if style.get("visibility") in {"hidden", "collapse"}:
        return "visibility-hidden"
    if (opacity := style.get("opacity")) is not None:
        value = _px(opacity)
        if value is not None and value <= 0.01:
            return "zero-opacity"
    if (size := style.get("font-size")) is not None and _tiny_font(size):
        return "tiny-font"
    color = style.get("color", "").replace(" ", "") if style.get("color") else ""
    behind = _background(style, attrs) or background
    if _near_white(color) and (not behind or _near_white(behind)):
        return "white-on-white"
    if color and behind and _norm_color(color) == _norm_color(behind):
        return "same-color-as-background"
    if color == "transparent" or color.startswith("rgba(") and color.endswith(",0)"):
        return "transparent-text"
    for prop in ("left", "top", "text-indent", "margin-left"):
        value = _px(style.get(prop, "")) if style.get(prop) else None
        if value is not None and value <= -500:
            return "off-screen"
    if style.get("overflow") == "hidden" and (
        _px(style.get("height", "x")) == 0
        or _px(style.get("max-height", "x")) == 0
        or _px(style.get("width", "x")) == 0
        or _px(style.get("max-width", "x")) == 0
    ):
        return "zero-size-box"
    return None


class _Extractor(HTMLParser):
    def __init__(self, rules: _Rules | None = None) -> None:
        super().__init__(convert_charrefs=True)
        self.rules = rules or []
        self.stack: list[tuple[str, str | None]] = []
        self.backgrounds: list[str] = []
        self.visible: list[str] = []
        self.hidden: list[HiddenSegment] = []

    def _active_technique(self) -> str | None:
        for _, technique in reversed(self.stack):
            if technique:
                return technique
        return None

    def _skipping(self) -> bool:
        return any(tag in SKIP_TAGS for tag, _ in self.stack)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {k: v or "" for k, v in attrs}
        if tag in VOID_TAGS:
            if tag == "br":
                self.visible.append("\n")
            elif tag == "img":
                self._check_alt(values)
            return
        # Stylesheet declarations first, so the inline style wins.
        declared = [body for selector, body in self.rules if _matches(selector, tag, values)]
        values["style"] = ";".join([*declared, values.get("style", "")])
        inherited = self.backgrounds[-1] if self.backgrounds else ""
        self.stack.append((tag, hiding_technique(tag, values, inherited)))
        del self.backgrounds[len(self.stack) - 1 :]
        self.backgrounds.append(_background(_style_map(values["style"]), values) or inherited)

    def _check_alt(self, attrs: dict[str, str]) -> None:
        alt = " ".join(attrs.get("alt", "").split())
        if alt and scan_text(alt).categories:  # ordinary alt text is not reported
            self.hidden.append(HiddenSegment(alt, "image-alt"))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "br":
            self.visible.append("\n")
        elif tag == "img":
            self._check_alt({k: v or "" for k, v in attrs})

    def handle_endtag(self, tag: str) -> None:
        for index in range(len(self.stack) - 1, -1, -1):
            if self.stack[index][0] == tag:
                del self.stack[index:]
                del self.backgrounds[index:]
                return

    def handle_data(self, data: str) -> None:
        if self._skipping() or not data.strip():
            return
        technique = self._active_technique()
        if technique:
            self.hidden.append(HiddenSegment(" ".join(data.split()), technique))
        else:
            self.visible.append(data)

    def handle_comment(self, data: str) -> None:
        if data.strip():
            self.hidden.append(HiddenSegment(" ".join(data.split()), "html-comment"))


def decode_smuggled(text: str) -> tuple[str, str, list[HiddenSegment]]:
    """Strip invisible characters. Returns (clean_text, decoded_tag_text, segments)."""
    decoded: list[str] = []
    clean: list[str] = []
    zero_width = 0
    for ch in text:
        code = ord(ch)
        if TAG_BLOCK_START < code <= TAG_BLOCK_END:
            decoded.append(chr(code - TAG_BLOCK_START))
        elif ch in ZERO_WIDTH:
            zero_width += 1
        else:
            clean.append(ch)
    segments: list[HiddenSegment] = []
    if decoded:
        segments.append(HiddenSegment("".join(decoded), "unicode-tag-smuggling"))
    if zero_width >= 8:
        segments.append(
            HiddenSegment(f"[{zero_width} zero-width characters]", "zero-width-characters")
        )
    return "".join(clean), "".join(decoded), segments


def analyze_html(html: str) -> EmailView:
    """Return the visible text and the hidden segments of an HTML email body."""
    parser = _Extractor(css_rules(html))
    parser.feed(html)
    parser.close()
    visible, _, smuggled = decode_smuggled("".join(parser.visible))
    visible = re.sub(r"[ \t]+", " ", visible)
    visible = re.sub(r"\n\s*\n+", "\n", visible).strip()
    return EmailView(visible_text=visible, hidden_segments=[*parser.hidden, *smuggled])


def analyze_plain(text: str) -> EmailView:
    """Plain-text bodies have no CSS, but can still smuggle invisible characters."""
    visible, _, smuggled = decode_smuggled(text)
    return EmailView(visible_text=visible.strip(), hidden_segments=smuggled)
