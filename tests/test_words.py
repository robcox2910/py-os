"""Tests for shell word splitting: quotes, backslashes and ``$VAR``."""

import pytest

from py_os.kernel import ExecutionMode, Kernel
from py_os.shell import Shell
from py_os.shell.words import MASK_CHAR, mask_quoted, split_words, strip_comment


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


class TestStripComment:
    """Verify strip_comment() cuts a ``#`` comment only where a word starts."""

    def test_whole_line_comment(self) -> None:
        """A line that is only a comment becomes empty."""
        assert strip_comment("# just a note") == ""

    def test_comment_after_command(self) -> None:
        """A ``#`` after a space starts a comment."""
        assert strip_comment("echo hi # note") == "echo hi "

    def test_comment_after_tab(self) -> None:
        """Any blank before the ``#`` counts, tabs included."""
        assert strip_comment("echo hi\t#note") == "echo hi\t"

    def test_hash_inside_word_kept(self) -> None:
        """A ``#`` in the middle of a word is just a character."""
        assert strip_comment("echo abc#def") == "echo abc#def"

    def test_hash_in_double_quotes_kept(self) -> None:
        """A ``#`` inside double quotes is text."""
        assert strip_comment('echo "a # b"') == 'echo "a # b"'

    def test_hash_in_single_quotes_kept(self) -> None:
        """A ``#`` inside single quotes is text."""
        assert strip_comment("echo '# b'") == "echo '# b'"

    def test_escaped_hash_kept(self) -> None:
        r"""``\#`` is a plain ``#``, not a comment."""
        assert strip_comment(r"echo \# b") == r"echo \# b"

    def test_hash_right_after_quote_kept(self) -> None:
        """A ``#`` glued to a closing quote is still mid-word."""
        assert strip_comment('echo "a"#b') == 'echo "a"#b'

    def test_comment_after_quoted_hash(self) -> None:
        """Only the first unquoted word-starting ``#`` begins the comment."""
        assert strip_comment('echo "#1" # the first') == 'echo "#1" '

    def test_no_comment(self) -> None:
        """A line with no ``#`` comes back unchanged."""
        assert strip_comment("ls /") == "ls /"


class TestShellComments:
    """Verify comments typed at the prompt are ignored, like a real shell."""

    def test_comment_only_line_does_nothing(self) -> None:
        """A comment on its own prints nothing and is not an error."""
        shell = _booted_shell()
        assert shell.execute("# set things up") == ""

    def test_indented_comment_does_nothing(self) -> None:
        """Spaces before the ``#`` do not matter."""
        shell = _booted_shell()
        assert shell.execute("   # still a comment") == ""

    def test_comment_after_echo(self) -> None:
        """``echo hi # note`` prints just ``hi``."""
        shell = _booted_shell()
        assert shell.execute("echo hi # note") == "hi"

    def test_quoted_hash_printed(self) -> None:
        """A quoted ``#`` is printed, not treated as a comment."""
        shell = _booted_shell()
        assert shell.execute('echo "a # b"') == "a # b"

    def test_mid_word_hash_printed(self) -> None:
        """``abc#def`` is one word."""
        shell = _booted_shell()
        assert shell.execute("echo abc#def") == "abc#def"

    def test_comment_after_pipe(self) -> None:
        """A comment at the end of a pipeline is ignored."""
        shell = _booted_shell()
        assert shell.execute("echo apple | grep app # find it") == "apple"

    def test_hash_in_later_stage_is_comment(self) -> None:
        """Everything after the comment is ignored, even a ``|``."""
        shell = _booted_shell()
        assert shell.execute("echo apple # | grep pear") == "apple"

    def test_comment_after_redirect(self) -> None:
        """The comment is not taken as part of the file name."""
        shell = _booted_shell()
        assert shell.execute("echo hi > /note.txt # save it") == ""
        assert shell.execute("cat /note.txt") == "hi"

    def test_comment_after_background(self) -> None:
        """A comment after ``&`` still runs the command in the background."""
        shell = _booted_shell()
        assert shell.execute("run hello & # off you go").startswith("[1]")

    def test_comment_kept_in_history(self) -> None:
        """History shows the line as typed, comment and all (like bash)."""
        shell = _booted_shell()
        shell.execute("echo hi # note")
        assert "echo hi # note" in shell.execute("history")

    def test_alias_defined_with_comment(self) -> None:
        """The comment is not part of the alias."""
        shell = _booted_shell()
        shell.execute("alias greet='echo hello' # say hi")
        assert shell.execute("greet") == "hello"

    def test_comment_inside_alias_value(self) -> None:
        """A ``#`` comment inside an alias's text is dropped when it runs."""
        shell = _booted_shell()
        shell.execute("alias greet='echo hello # friendly'")
        assert shell.execute("greet") == "hello"
