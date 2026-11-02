from pathlib import Path

from ampbomb.checks.redos.extractors import extract_from_file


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
