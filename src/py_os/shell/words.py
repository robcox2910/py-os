r"""Split a command line into words, the way a Unix shell does.

Think of quotes as a box you put words in.  ``echo "hello world"`` puts
two words in one box, so ``echo`` gets a single argument, ``hello world``.
The shell opens the box (removes the quotes) before the command sees it.

Two kinds of box behave a little differently:

- Double quotes ``"..."`` keep spaces together but still swap ``$NAME``
  for the value of the variable ``NAME``.
- Single quotes ``'...'`` keep everything exactly as typed, ``$`` included.

A backslash ``\`` protects the next character, so ``\$HOME`` stays as the
text ``$HOME``.

A ``#`` at the start of a word begins a **comment**: the shell ignores it
and everything after it on the line.  A ``#`` in quotes, after a
backslash, or in the middle of a word (``abc#def``) is just a character.

PyOS keeps one simplification: a variable's value always stays one word,
even when it contains spaces (bash would split it into several words).
"""

import re
from collections.abc import Callable

# A variable reference: $ followed by a letter or underscore, then
# letters, digits or underscores (like $HOME or $MY_VAR).
_VARIABLE = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)")

# Inside double quotes a backslash only escapes these characters.
_ESCAPABLE_IN_DOUBLE_QUOTES = '"\\$'

# Stands in for a quoted character in mask_quoted(), so searches for
# |, > or & skip anything inside quotes.
MASK_CHAR = "\x00"


def mask_quoted(line: str) -> str:
    """Return *line* with quoted and escaped characters hidden.

    Every character inside quotes (and the quotes themselves), and every
    backslash with the character it protects, becomes ``MASK_CHAR``.  The
    result has the same length as *line*, so a position found in the mask
    (say, of a ``|``) is the same position in the real line.
    """
    masked: list[str] = []
    quote = ""
    i = 0
    while i < len(line):
        ch = line[i]
        step = 1
        if quote:
            if ch == quote:
                quote = ""
            elif ch == "\\" and quote == '"':
                step = 2
        elif ch in "'\"":
            quote = ch
        elif ch != "\\":
            masked.append(ch)
            i += 1
            continue
        else:
            step = 2
        step = min(step, len(line) - i)
        masked.append(MASK_CHAR * step)
        i += step
    return "".join(masked)


def strip_comment(line: str) -> str:
    r"""Return *line* with its ``#`` comment (if any) cut off.

    Like a real shell, ``#`` starts a comment only at the start of a word:
    at the very beginning of the line or straight after a blank.  So
    ``echo hi # note`` becomes ``echo hi `` but ``echo abc#def``,
    ``echo "a # b"`` and ``echo \#`` keep their ``#``.

    Args:
        line: A command line, e.g. ``echo hi # say hello``.

    Returns:
        The part of the line before the comment, or the whole line when
        there is no comment.

    """
    masked = mask_quoted(line)
    for i, ch in enumerate(masked):
        if ch == "#" and (i == 0 or masked[i - 1].isspace()):
            return line[:i]
    return line


class _WordSplitter:
    """Walk a command line one character at a time, building words."""

    def __init__(self, line: str, lookup: Callable[[str], str]) -> None:
        """Prepare to split *line*, using *lookup* to find variable values."""
        self._line = line
        self._lookup = lookup
        self._words: list[str] = []
        self._current: list[str] = []
        self._in_word = False
        self._quote = ""
        self._pos = 0

    def split(self) -> list[str]:
        """Return the list of words, with quotes removed and variables expanded.

        Raises:
            ValueError: If a quote is opened but never closed.

        """
        while self._pos < len(self._line):
            if self._quote == "'":
                self._single_quoted_char()
            else:
                self._normal_char()
        if self._quote:
            msg = f"missing closing {self._quote}"
            raise ValueError(msg)
        self._end_word()
        return self._words

    def _single_quoted_char(self) -> None:
        """Inside single quotes every character is kept as typed."""
        ch = self._line[self._pos]
        if ch == "'":
            self._quote = ""
        else:
            self._current.append(ch)
        self._pos += 1

    def _normal_char(self) -> None:
        """Handle one character outside single quotes."""
        ch = self._line[self._pos]
        if ch == "\\":
            self._backslash()
        elif ch == "$" and (match := _VARIABLE.match(self._line, self._pos)):
            self._variable(match)
        elif ch == '"':
            self._quote = "" if self._quote else '"'
            self._in_word = True
            self._pos += 1
        elif ch == "'" and not self._quote:
            self._quote = "'"
            self._in_word = True
            self._pos += 1
        elif ch.isspace() and not self._quote:
            self._end_word()
            self._pos += 1
        else:
            self._add(ch)
            self._pos += 1

    def _backslash(self) -> None:
        """Keep the next character as plain text (if a backslash may escape it)."""
        nxt = self._line[self._pos + 1 : self._pos + 2]
        if nxt and (not self._quote or nxt in _ESCAPABLE_IN_DOUBLE_QUOTES):
            self._add(nxt)
            self._pos += 2
        else:
            self._add("\\")
            self._pos += 1

    def _variable(self, match: re.Match[str]) -> None:
        """Swap ``$NAME`` for its value; an empty unquoted value adds no word."""
        value = self._lookup(match.group(1))
        if value or self._quote:
            self._add(value)
        self._pos = match.end()

    def _add(self, text: str) -> None:
        """Add text to the word being built."""
        self._current.append(text)
        self._in_word = True

    def _end_word(self) -> None:
        """Finish the current word (if there is one)."""
        if self._in_word:
            self._words.append("".join(self._current))
        self._current.clear()
        self._in_word = False


def split_words(line: str, lookup: Callable[[str], str]) -> list[str]:
    """Split *line* into words like a shell: honour quotes and expand ``$VAR``.

    Args:
        line: The command line, e.g. ``echo "hi $NAME"``.
        lookup: Return a variable's value (``""`` when it is not set).

    Returns:
        The words, e.g. ``["echo", "hi pyos"]``.

    Raises:
        ValueError: If a quote is opened but never closed.

    """
    return _WordSplitter(line, lookup).split()
