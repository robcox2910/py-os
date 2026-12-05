"""Tests for shell word splitting: quotes, backslashes and ``$VAR``."""

import pytest

from py_os.kernel import ExecutionMode, Kernel
from py_os.shell import Shell
from py_os.shell.words import MASK_CHAR, mask_quoted, split_words


def _lookup(name: str) -> str:
    """Return a fixed value for NAME and nothing for any other variable."""
    return "pyos" if name == "NAME" else ""


def _booted_shell() -> Shell:
    """Create a booted kernel and a shell for it."""
    kernel = Kernel()
    kernel.boot()
    kernel._execution_mode = ExecutionMode.KERNEL
    return Shell(kernel=kernel)


class TestSplitWords:
    """Verify split_words() follows the shell's quoting rules."""

    def test_plain_words(self) -> None:
        """Spaces separate words; extra spaces are ignored."""
        assert split_words("  ls   -l /  ", _lookup) == ["ls", "-l", "/"]

    def test_backslash_escapes_space(self) -> None:
        """A backslash keeps a space inside the word."""
        assert split_words(r"a\ b c", _lookup) == ["a b", "c"]

    def test_backslash_escapes_dollar(self) -> None:
        r"""``\$NAME`` stays as plain text."""
        assert split_words(r"\$NAME", _lookup) == ["$NAME"]

    def test_backslash_in_double_quotes_kept_before_letter(self) -> None:
        """Inside double quotes a backslash before a letter is kept."""
        assert split_words(r'"a\b"', _lookup) == [r"a\b"]

    def test_escaped_quote_in_double_quotes(self) -> None:
        r"""``\"`` inside double quotes is a quote character."""
        assert split_words(r'"say \"hi\""', _lookup) == ['say "hi"']

    def test_trailing_backslash_kept(self) -> None:
        """A backslash at the very end is kept as text."""
        assert split_words("a\\", _lookup) == ["a\\"]

    def test_empty_quotes_make_empty_word(self) -> None:
        """``""`` is an empty word, not nothing."""
        assert split_words('echo ""', _lookup) == ["echo", ""]

    def test_unset_variable_adds_no_word(self) -> None:
        """An unset variable outside quotes disappears."""
        assert split_words("echo $NOPE x", _lookup) == ["echo", "x"]

    def test_variable_joined_to_text(self) -> None:
        """A variable can sit in the middle of a word."""
        assert split_words("pre-$NAME-post", _lookup) == ["pre-pyos-post"]

    def test_lone_dollar_is_text(self) -> None:
        """A ``$`` with no name after it is kept."""
        assert split_words("cost $5", _lookup) == ["cost", "$5"]

    def test_unclosed_single_quote(self) -> None:
        """An unclosed single quote is an error."""
        with pytest.raises(ValueError, match="missing closing '"):
            split_words("echo 'oops", _lookup)


class TestMaskQuoted:
    """Verify mask_quoted() hides quoted text and keeps the length."""

    def test_same_length(self) -> None:
        """The mask is exactly as long as the line."""
        line = "echo \"a | b\" 'c > d' e\\|f | wc"
        assert len(mask_quoted(line)) == len(line)

    def test_only_real_pipe_left(self) -> None:
        """Quoted and escaped pipes are hidden; the real one stays."""
        assert mask_quoted('echo "a|b" c\\|d | wc').count("|") == 1

    def test_escape_inside_double_quotes(self) -> None:
        """An escaped quote does not end a double-quoted part."""
        assert mask_quoted(r'"a\"b" >') == MASK_CHAR * 6 + " >"

    def test_trailing_backslash(self) -> None:
        """A backslash at the end is masked without running past the end."""
        assert mask_quoted("a\\") == "a" + MASK_CHAR


class TestShellRedirectWords:
    """Verify redirect targets are words too."""

    def test_quoted_filename(self) -> None:
        """A quoted file name may contain spaces."""
        shell = _booted_shell()
        shell.execute('echo hi > "/my file.txt"')
        assert shell.execute('cat "/my file.txt"') == "hi"

    def test_variable_filename(self) -> None:
        """``$VAR`` works in a redirect target."""
        shell = _booted_shell()
        shell.execute("export OUT=/out.txt")
        shell.execute("echo hi > $OUT")
        assert shell.execute("cat /out.txt") == "hi"

    def test_empty_target_is_ambiguous(self) -> None:
        """A target that expands to nothing is an error."""
        shell = _booted_shell()
        assert shell.execute("echo hi > $NOPE").startswith("Error: ambiguous redirect")

    def test_input_target_unclosed_quote(self) -> None:
        """A broken quote in an input target is reported."""
        shell = _booted_shell()
        assert shell.execute("grep a < '/x").startswith("Error:")

    def test_quoted_ampersand_is_not_background(self) -> None:
        """A quoted ``&`` is text, not a request to run in the background."""
        shell = _booted_shell()
        assert shell.execute("echo 'fish &'") == "fish &"
