import re
from dataclasses import dataclass
from pathlib import Path

EXT_TO_LANG = {
    ".py": "python",
    ".js": "js",
    ".ts": "js",
    ".go": "go",
    ".rs": "rust",
    ".rb": "ruby",
    ".java": "java",
}
SCAN_EXTS = frozenset(EXT_TO_LANG)

_PY_EXTRACTOR = re.compile(
    r're\s*\.\s*(?:compile|search|match|fullmatch|findall|finditer|sub|split)'
    r'\s*\(\s*r?(["\'])(.+?)\1'
)
_JS_REGEXP = re.compile(r'new\s+RegExp\s*\(\s*(["\'])(.+?)\1')
_JS_LITERAL = re.compile(
    r'(?:=|return|[(,\[!&|:])\s*\/([^/\n*\s][^/\n]{2,80}?)\/[gimsuy]{0,6}'
    r'(?=\s*[;),.\]|&?]|\s*$)'
)
_GO_EXTRACTOR = re.compile(
    r'regexp\s*\.\s*(?:MustCompile|Compile)\s*\(\s*'
    r'(?:`([^`]+)`|(["\'])(.+?)\3)'
)
_RS_EXTRACTOR = re.compile(r'Regex\s*::\s*new\s*\(\s*r?(["\'])(.+?)\1')
_RUBY_REGEXP_NEW = re.compile(r'Regexp\s*\.\s*new\s*\(\s*(["\'])(.+?)\1')
_RUBY_LITERAL = re.compile(
    r'(?:=~|!~|=|return|[(,\[!&|:])\s*\/([^/\n*\s][^/\n]{2,80}?)\/[imxo]{0,4}'
    r'(?=\s*[;),.\]|&?]|\s*$)'
)
_JAVA_EXTRACTOR = re.compile(r'Pattern\s*\.\s*compile\s*\(\s*(["\'])(.+?)\1')


@dataclass
class ExtractedPattern:
    file_path: str
    line: int
    pattern: str
    language: str


def extract_from_line(line: str, lang: str) -> list[str]:
    patterns = []
    if lang == "python":
        for m in _PY_EXTRACTOR.finditer(line):
            p = m.group(2)
            if p and len(p) >= 3:
                patterns.append(p)
    elif lang == "js":
        for m in _JS_REGEXP.finditer(line):
            p = m.group(2)
            if p and len(p) >= 3:
                patterns.append(p)
        for m in _JS_LITERAL.finditer(line):
            p = m.group(1)
            if p and len(p) >= 3:
                patterns.append(p)
    elif lang == "go":
        for m in _GO_EXTRACTOR.finditer(line):
            p = m.group(1) or m.group(3)
            if p and len(p) >= 3:
                patterns.append(p)
    elif lang == "rust":
        for m in _RS_EXTRACTOR.finditer(line):
            p = m.group(2)
            if p and len(p) >= 3:
                patterns.append(p)
    elif lang == "ruby":
        for m in _RUBY_REGEXP_NEW.finditer(line):
            p = m.group(2)
            if p and len(p) >= 3:
                patterns.append(p)
        for m in _RUBY_LITERAL.finditer(line):
            p = m.group(1)
            if p and len(p) >= 3:
                patterns.append(p)
    elif lang == "java":
        for m in _JAVA_EXTRACTOR.finditer(line):
            p = m.group(2)
            if p and len(p) >= 3:
                patterns.append(p)
    return patterns


def extract_from_file(file_path: Path) -> list[ExtractedPattern]:
    lang = EXT_TO_LANG.get(file_path.suffix.lower())
    if lang is None:
        return []
    try:
        text = file_path.read_text(errors="replace")
    except OSError:
        return []

    extracted = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for pattern in extract_from_line(line, lang):
            extracted.append(
                ExtractedPattern(
                    file_path=str(file_path), line=lineno, pattern=pattern, language=lang
                )
            )
    return extracted
