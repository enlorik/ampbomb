import time
from pathlib import Path

from ampbomb.checks.redos.extractors import extract_from_file, extract_from_line


def _write(tmp_path: Path, name: str, content: str) -> Path:
    file_path = tmp_path / name
    file_path.write_text(content)
    return file_path


def test_ruby_literal_and_regexp_new_both_extracted(tmp_path):
    content = (
        "def valid?(value)\n"
        "  return true if value =~ /^(a+)+$/\n"
        "  pattern = Regexp.new(\"(a|aa)+b\")\n"
        "  pattern.match?(value)\n"
        "end\n"
    )
    file_path = _write(tmp_path, "validator.rb", content)

    patterns = {p.pattern for p in extract_from_file(file_path)}

    assert "^(a+)+$" in patterns
    assert "(a|aa)+b" in patterns


def test_js_regex_literal_with_slash_in_character_class_is_extracted_in_full(tmp_path):
    # A `/` inside `[...]` is just a class member, not the delimiter that
    # ends the literal - treating it as the terminator truncates the
    # pattern and drops everything from the class onward, including the
    # trailing `$` that's part of what makes this vulnerable.
    content = "const p = /^(a+)+[/]$/;\n"
    file_path = _write(tmp_path, "validator.js", content)

    patterns = {p.pattern for p in extract_from_file(file_path)}

    assert "^(a+)+[/]$" in patterns


def test_ruby_regex_literal_with_slash_in_character_class_is_extracted_in_full(tmp_path):
    content = "pattern.match?(value) if value =~ /^(a+)+[/]$/\n"
    file_path = _write(tmp_path, "validator.rb", content)

    patterns = {p.pattern for p in extract_from_file(file_path)}

    assert "^(a+)+[/]$" in patterns


def test_java_pattern_compile_extracted(tmp_path):
    content = (
        "import java.util.regex.Pattern;\n\n"
        "class Validator {\n"
        "    static Pattern TOKEN = Pattern.compile(\"(a+)+$\");\n"
        "}\n"
    )
    file_path = _write(tmp_path, "Validator.java", content)

    patterns = {p.pattern for p in extract_from_file(file_path)}

    assert "(a+)+$" in patterns


def test_python_raw_string_with_escaped_quote_is_extracted_in_full(tmp_path):
    # r"...\"$" is a valid raw string literal whose value keeps the
    # backslash - stopping extraction at that escaped quote instead of the
    # real closing quote truncates the pattern and drops the trailing `$`.
    content = (
        "import re\n\n"
        'PATTERN = re.compile(r"^(a+)+\\"$")\n'
    )
    file_path = _write(tmp_path, "validator.py", content)

    patterns = {p.pattern for p in extract_from_file(file_path)}

    assert r'^(a+)+\"$' in patterns


def test_java_pattern_compile_with_escaped_quote_is_extracted_in_full(tmp_path):
    # The Java string literal "^(a+)+\\\"$" decodes to the regex ^(a+)+\"$
    # (one backslash, then a literal quote) - stopping extraction at that
    # escaped quote instead of the real closing quote truncates the
    # pattern and drops the trailing `$`.
    content = (
        "import java.util.regex.Pattern;\n\n"
        "class Validator {\n"
        '    static Pattern TOKEN = Pattern.compile("^(a+)+\\\\\\"$");\n'
        "}\n"
    )
    file_path = _write(tmp_path, "Validator.java", content)

    patterns = {p.pattern for p in extract_from_file(file_path)}

    assert r'^(a+)+\"$' in patterns


def test_js_new_regexp_with_escaped_quote_is_extracted_in_full(tmp_path):
    content = 'const pattern = new RegExp("^(a+)+\\\\\\"$");\n'
    file_path = _write(tmp_path, "validator.js", content)

    patterns = {p.pattern for p in extract_from_file(file_path)}

    assert r'^(a+)+\"$' in patterns


def test_unterminated_quote_with_many_backslashes_does_not_backtrack(tmp_path):
    # `\\.` and an "any char" branch both accept a backslash, so a run of
    # backslashes with no closing quote can be partitioned between the two
    # branches in exponentially many ways before the overall match fails.
    # The ordinary-char branch must exclude `\` so each backslash has only
    # one way to be consumed.
    line = '# re.compile("' + "\\" * 60
    start = time.monotonic()
    result = extract_from_line(line, "python")
    assert time.monotonic() - start < 1.0
    assert result == []


def test_unterminated_char_class_with_many_backslashes_does_not_backtrack(tmp_path):
    # Same ambiguity as above, but inside `_SLASH_LITERAL_CLASS` itself:
    # `\\.` and its own "any char" branch both accept a backslash, so an
    # unterminated `[...]` full of backslashes can be partitioned between
    # the two in exponentially many ways. Affects both the JS and Ruby
    # literal extractors, since both reuse the same class helper.
    line = "// const p = /[" + "\\" * 60
    start = time.monotonic()
    result = extract_from_line(line, "js")
    assert time.monotonic() - start < 1.0
    assert result == []

    start = time.monotonic()
    result = extract_from_line(line, "ruby")
    assert time.monotonic() - start < 1.0
    assert result == []


def test_unterminated_classes_do_not_make_extraction_quadratic():
    # `[` is itself a valid lead-in char (`arr[0] = /re/`), so a run of
    # unterminated classes with no closing `]` anywhere makes `.finditer()`
    # retry `_SLASH_LITERAL_CLASS` from every one of them. Without a bound
    # on how far each retry searches, that's O(n) retries x O(n) backtrack
    # each - confirmed quadratic by doubling the input and checking the
    # time roughly doubles too, rather than quadrupling.
    short_line = "// " + "[/" * 8_000
    long_line = "// " + "[/" * 16_000

    start = time.monotonic()
    assert extract_from_line(short_line, "js") == []
    short_elapsed = time.monotonic() - start

    start = time.monotonic()
    assert extract_from_line(long_line, "js") == []
    long_elapsed = time.monotonic() - start

    assert long_elapsed < max(short_elapsed * 3, 1.0)


def test_cpp_file_produces_zero_patterns_and_no_crash(tmp_path):
    content = (
        "#include <regex>\n\n"
        "bool is_valid(const std::string& value) {\n"
        '    std::regex re("(a+)+$");\n'
        "    return std::regex_match(value, re);\n"
        "}\n"
    )
    file_path = _write(tmp_path, "validator.cpp", content)

    assert extract_from_file(file_path) == []


def test_java_string_escapes_are_decoded(tmp_path):
    # Java string literals have no \w/\d/\s escape, so a regex author must
    # double the backslash ("\\w") to produce a single-backslash \w at
    # runtime. The raw source slice keeps both backslashes; extraction must
    # decode it to the single-backslash pattern Pattern.compile() actually
    # receives.
    content = (
        "import java.util.regex.Pattern;\n\n"
        "class Validator {\n"
        "    static Pattern TOKEN = Pattern.compile(\"^(\\\\w+)+$\");\n"
        "}\n"
    )
    file_path = _write(tmp_path, "Validator.java", content)

    patterns = {p.pattern for p in extract_from_file(file_path)}

    assert r"^(\w+)+$" in patterns
    assert r"^(\\w+)+$" not in patterns


def test_java_quote_literal_is_escaped_not_left_as_regex_syntax(tmp_path):
    # java.util.regex.Pattern's \Q...\E quotes everything between as
    # literal text, not regex syntax - Java itself matches `(a+)+` here as
    # nine literal characters. Both confirmation engines model JS/Python
    # regex syntax, which has no \Q/\E, so passing it through unresolved
    # reads the quoted text as real catastrophic-backtracking syntax.
    content = (
        "import java.util.regex.Pattern;\n\n"
        "class Validator {\n"
        '    static Pattern TOKEN = Pattern.compile("^\\\\Q(a+)+\\\\E$");\n'
        "}\n"
    )
    file_path = _write(tmp_path, "Validator.java", content)

    patterns = {p.pattern for p in extract_from_file(file_path)}

    assert r"^\(a\+\)\+$" in patterns
    assert r"^\Q(a+)+\E$" not in patterns


def test_js_regex_literal_flags_are_captured(tmp_path):
    content = "const pattern = /^(a|A)+$/i;\n"
    file_path = _write(tmp_path, "validator.js", content)

    extracted = extract_from_file(file_path)

    assert any(p.pattern == "^(a|A)+$" and p.flags == "i" for p in extracted)


def test_js_regex_literal_with_escaped_delimiter_is_extracted(tmp_path):
    # `\/` inside a JS regex literal is an escaped delimiter, not the end of
    # the literal - treating it as the closing slash truncates the pattern
    # and can hide a real vulnerability that only shows up with the full
    # expression (e.g. the trailing `$` is dropped entirely).
    content = "const pattern = /^(a+)+\\/$/;\n"
    file_path = _write(tmp_path, "validator.js", content)

    patterns = {p.pattern for p in extract_from_file(file_path)}

    assert r"^(a+)+\/$" in patterns


def test_ruby_literal_with_escaped_delimiter_is_extracted(tmp_path):
    content = "value =~ /^(a+)+\\/$/\n"
    file_path = _write(tmp_path, "validator.rb", content)

    patterns = {p.pattern for p in extract_from_file(file_path)}

    assert r"^(a+)+\/$" in patterns


def test_js_regex_literal_longer_than_old_cap_is_still_extracted(tmp_path):
    # The old {2,80} bound on the literal body silently dropped anything
    # longer than 80 chars - including the vulnerable suffix tacked onto a
    # long-but-ordinary prefix.
    body = "x" * 85 + "(a+)+"
    content = f"const pattern = /^{body}$/;\n"
    file_path = _write(tmp_path, "validator.js", content)

    patterns = {p.pattern for p in extract_from_file(file_path)}

    assert f"^{body}$" in patterns


def test_ruby_literal_longer_than_old_cap_is_still_extracted(tmp_path):
    body = "x" * 85 + "(a+)+"
    content = f"value =~ /^{body}$/\n"
    file_path = _write(tmp_path, "validator.rb", content)

    patterns = {p.pattern for p in extract_from_file(file_path)}

    assert f"^{body}$" in patterns


def test_go_quoted_string_pattern_is_extracted(tmp_path):
    # Non-backtick Go strings use the same backslash-escaping rules as
    # Java/JS strings, and previously tripped a backreference bug that kept
    # this branch from matching at all.
    content = (
        "package validator\n\n"
        'var tokenPattern = regexp.MustCompile("(a+)+$")\n'
    )
    file_path = _write(tmp_path, "validator.go", content)

    patterns = {p.pattern for p in extract_from_file(file_path)}

    assert "(a+)+$" in patterns


def test_python_search_call_is_marked_unanchored(tmp_path):
    content = (
        "import re\n\n"
        "def has_token(value):\n"
        '    return re.search(r"([^,]+,)+", value) is not None\n'
    )
    file_path = _write(tmp_path, "validator.py", content)

    extracted = extract_from_file(file_path)

    assert any(p.pattern == "([^,]+,)+" and p.unanchored_search for p in extracted)


def test_python_match_call_is_not_marked_unanchored(tmp_path):
    content = (
        "import re\n\n"
        "def has_token(value):\n"
        '    return re.match(r"([^,]+,)+", value) is not None\n'
    )
    file_path = _write(tmp_path, "validator.py", content)

    extracted = extract_from_file(file_path)

    assert any(
        p.pattern == "([^,]+,)+" and not p.unanchored_search for p in extracted
    )


def test_python_fullmatch_call_is_marked_full_match(tmp_path):
    content = (
        "import re\n\n"
        "def is_valid(value):\n"
        '    return re.fullmatch(r"(a+)+", value) is not None\n'
    )
    file_path = _write(tmp_path, "validator.py", content)

    extracted = extract_from_file(file_path)

    assert any(p.pattern == "(a+)+" and p.full_match for p in extracted)


def test_python_match_call_is_not_marked_full_match(tmp_path):
    content = (
        "import re\n\n"
        "def is_valid(value):\n"
        '    return re.match(r"(a+)+", value) is not None\n'
    )
    file_path = _write(tmp_path, "validator.py", content)

    extracted = extract_from_file(file_path)

    assert any(p.pattern == "(a+)+" and not p.full_match for p in extracted)
