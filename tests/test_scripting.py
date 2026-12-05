"""Tests for shell scripting.

Real shells can execute **scripts** — files containing a sequence of
commands.  This is how system administration, automation, and boot-up
scripts work (``/etc/init.d/*``, ``.bashrc``, cron jobs, etc.).

Our scripting support includes:
    - **Multi-line execution** — run a sequence of commands from a string.
    - **Comments** — a ``#`` that starts a word begins a comment, which is ignored.
    - **Variable substitution** — ``$VAR`` is replaced with the env value.
    - **Conditionals** — ``if``/``then``/``else``/``fi`` blocks.
    - **source command** — run a script file line by line, stopping at the
      first failing line with an error naming the file and line.
"""

from py_os.kernel import ExecutionMode, Kernel
from py_os.shell import Shell
from py_os.syscalls import SyscallNumber

# How deeply ``source`` may nest before it gives up (see MAX_SOURCE_DEPTH).
SOURCE_DEPTH_LIMIT = 16


def _write_script(kernel: Kernel, path: str, lines: list[str]) -> None:
    """Save *lines* to *path*, one per line, so ``source`` can run them."""
    kernel.syscall(SyscallNumber.SYS_CREATE_FILE, path=path)
    data = "\n".join(lines) + "\n"
    kernel.syscall(SyscallNumber.SYS_WRITE_FILE, path=path, data=data.encode())


def _booted_shell() -> tuple[Kernel, Shell]:
    """Create a booted kernel and shell for testing."""
    kernel = Kernel()
    kernel.boot()
    kernel._execution_mode = ExecutionMode.KERNEL
    shell = Shell(kernel=kernel)
    return kernel, shell


# -- Basic script execution ----------------------------------------------------


class TestScriptExecution:
    """Verify running a sequence of commands as a script."""

    def test_run_multiple_commands(self) -> None:
        """A script with multiple lines should execute each in order."""
        _kernel, shell = _booted_shell()
        script = "mkdir /data\ntouch /data/file.txt"
        results = shell.run_script(script)
        result_count = 2
        assert len(results) == result_count

    def test_results_collected(self) -> None:
        """Each command's output should be captured."""
        _kernel, shell = _booted_shell()
        script = "whoami"
        results = shell.run_script(script)
        assert "root" in results[0]

    def test_empty_script(self) -> None:
        """An empty script should produce no results."""
        _kernel, shell = _booted_shell()
        assert shell.run_script("") == []

    def test_blank_lines_skipped(self) -> None:
        """Blank lines should be ignored."""
        _kernel, shell = _booted_shell()
        script = "whoami\n\n\nwhoami"
        results = shell.run_script(script)
        result_count = 2
        assert len(results) == result_count

    def test_commands_execute_in_order(self) -> None:
        """Later commands should see effects of earlier ones."""
        _kernel, shell = _booted_shell()
        script = "mkdir /data\ntouch /data/hello.txt\nls /data"
        results = shell.run_script(script)
        assert "hello.txt" in results[-1]

    def test_error_in_script_continues(self) -> None:
        """Errors in one command should not stop the script."""
        _kernel, shell = _booted_shell()
        script = "cat /nonexistent\nwhoami"
        results = shell.run_script(script)
        result_count = 2
        assert len(results) == result_count
        assert "root" in results[1]


# -- Comments ------------------------------------------------------------------


class TestComments:
    """Lines starting with # should be ignored."""

    def test_comment_line(self) -> None:
        """A comment line should be skipped entirely."""
        _kernel, shell = _booted_shell()
        script = "# This is a comment\nwhoami"
        results = shell.run_script(script)
        assert len(results) == 1
        assert "root" in results[0]

    def test_all_comments(self) -> None:
        """A script of only comments produces no output."""
        _kernel, shell = _booted_shell()
        script = "# comment 1\n# comment 2"
        results = shell.run_script(script)
        assert results == []

    def test_inline_comment_stripped(self) -> None:
        """A ``#`` that starts a word ends the line, as in a real shell."""
        _kernel, shell = _booted_shell()
        results = shell.run_script("echo hi # this is a note")
        assert results == ["hi"]

    def test_comment_after_block_keywords(self) -> None:
        """Comments after ``then``, ``fi``, ``do`` and ``done`` are ignored."""
        _kernel, shell = _booted_shell()
        script = (
            "if whoami # who is here?\n"
            "then # yes\n"
            "  echo yes\n"
            "fi # end of if\n"
            "for X in a b # two letters\n"
            "do # loop body\n"
            "  echo $X\n"
            "done # end of loop"
        )
        assert shell.run_script(script) == ["yes", "a", "b"]


# -- Variable substitution ----------------------------------------------------


class TestVariableSubstitution:
    """$VAR in commands should be replaced with env values."""

    def test_simple_substitution(self) -> None:
        """$HOME should be replaced with its env value."""
        _kernel, shell = _booted_shell()
        script = "export GREETING=hello\necho $GREETING"
        results = shell.run_script(script)
        assert "hello" in results[-1]

    def test_path_substitution(self) -> None:
        """$HOME should expand to /root (boot default)."""
        _kernel, shell = _booted_shell()
        results = shell.run_script("echo $HOME")
        assert "/root" in results[0]

    def test_undefined_var_becomes_empty(self) -> None:
        """An undefined variable should expand to empty string."""
        _kernel, shell = _booted_shell()
        results = shell.run_script("echo $UNDEFINED_VAR")
        # echo with empty arg just returns empty or the remaining text
        assert len(results) == 1

    def test_multiple_vars_in_one_line(self) -> None:
        """Multiple variables on one line should all be expanded."""
        _kernel, shell = _booted_shell()
        results = shell.run_script("echo $USER $HOME")
        assert "root" in results[0]
        assert "/root" in results[0]


# -- Conditionals (if/then/else/fi) -------------------------------------------


class TestConditionals:
    """if/then/else/fi blocks for branching logic."""

    def test_if_true_branch(self) -> None:
        """When condition succeeds, the then-block should execute."""
        _kernel, shell = _booted_shell()
        script = "mkdir /data\nif ls /data\nthen\ntouch /data/ok.txt\nfi"
        shell.run_script(script)
        kernel = shell._kernel
        result = kernel.syscall(SyscallNumber.SYS_LIST_DIR, path="/data")
        assert "ok.txt" in result

    def test_if_false_else_branch(self) -> None:
        """When condition fails, the else-block should execute."""
        _kernel, shell = _booted_shell()
        script = "if ls /nonexistent\nthen\ntouch /yes.txt\nelse\ntouch /no.txt\nfi"
        shell.run_script(script)
        kernel = shell._kernel
        result = kernel.syscall(SyscallNumber.SYS_LIST_DIR, path="/")
        assert "no.txt" in result

    def test_if_true_skips_else(self) -> None:
        """When condition succeeds, else-block should NOT execute."""
        _kernel, shell = _booted_shell()
        script = "mkdir /data\nif ls /data\nthen\ntouch /yes.txt\nelse\ntouch /no.txt\nfi"
        shell.run_script(script)
        kernel = shell._kernel
        root_contents = kernel.syscall(SyscallNumber.SYS_LIST_DIR, path="/")
        assert "yes.txt" in root_contents
        assert "no.txt" not in root_contents

    def test_if_without_else(self) -> None:
        """if/then/fi without else should work when condition is true."""
        _kernel, shell = _booted_shell()
        script = "mkdir /test\nif ls /test\nthen\ntouch /test/ok.txt\nfi"
        shell.run_script(script)
        kernel = shell._kernel
        result = kernel.syscall(SyscallNumber.SYS_LIST_DIR, path="/test")
        assert "ok.txt" in result

    def test_if_false_without_else(self) -> None:
        """if/then/fi without else should do nothing when condition fails."""
        _kernel, shell = _booted_shell()
        script = "if ls /nonexistent\nthen\ntouch /shouldnt_exist.txt\nfi"
        shell.run_script(script)
        kernel = shell._kernel
        result = kernel.syscall(SyscallNumber.SYS_LIST_DIR, path="/")
        assert "shouldnt_exist.txt" not in result


# -- Source command (run script from file) -------------------------------------


class TestSourceCommand:
    """The source command loads and runs a script from a file."""

    def test_source_from_file(self) -> None:
        """Source should execute commands stored in a file."""
        kernel, shell = _booted_shell()
        # Write a script to a file
        kernel.syscall(SyscallNumber.SYS_CREATE_FILE, path="/setup.sh")
        kernel.syscall(
            SyscallNumber.SYS_WRITE_FILE,
            path="/setup.sh",
            data=b"mkdir /data\ntouch /data/readme.txt",
        )
        shell.execute("source /setup.sh")
        result = kernel.syscall(SyscallNumber.SYS_LIST_DIR, path="/data")
        assert "readme.txt" in result

    def test_source_missing_file(self) -> None:
        """Source of a missing file should report an error."""
        _kernel, shell = _booted_shell()
        result = shell.execute("source /nonexistent.sh")
        assert "Error" in result

    def test_source_usage(self) -> None:
        """Source without args should show usage."""
        _kernel, shell = _booted_shell()
        result = shell.execute("source")
        assert "Usage" in result

    def test_source_runs_many_lines_in_order(self) -> None:
        """Every line runs, in order, and each line's output is shown."""
        kernel, shell = _booted_shell()
        _write_script(kernel, "/hello.sh", ["echo one", "echo two", "echo three"])
        assert shell.execute("source /hello.sh") == "one\ntwo\nthree"

    def test_source_skips_blank_and_comment_lines(self) -> None:
        """Blank lines and comment lines do nothing."""
        kernel, shell = _booted_shell()
        _write_script(
            kernel,
            "/notes.sh",
            ["# A friendly script", "", "echo hi # say hello", "   # indented note", "echo bye"],
        )
        assert shell.execute("source /notes.sh") == "hi\nbye"

    def test_source_runs_blocks_across_lines(self) -> None:
        """``if``, ``for`` and ``while`` blocks work across lines in a file."""
        kernel, shell = _booted_shell()
        _write_script(
            kernel,
            "/blocks.sh",
            [
                "touch /flag",
                "while cat /flag",
                "do",
                "  echo looping",
                "  rm /flag",
                "done",
                "for X in a b",
                "do",
                "  if whoami",
                "  then",
                "    echo $X",
                "  fi",
                "done",
            ],
        )
        assert shell.execute("source /blocks.sh") == "looping\na\nb"

    def test_source_sets_variables_for_later_lines(self) -> None:
        """A variable set on one line is seen by the next, and after the script."""
        kernel, shell = _booted_shell()
        _write_script(kernel, "/vars.sh", ["export NAME=pyos", "echo hello $NAME"])
        assert shell.execute("source /vars.sh") == "hello pyos"
        assert shell.execute("echo $NAME") == "pyos"

    def test_source_stops_at_first_error(self) -> None:
        """A failing line stops the script and names the file and line."""
        kernel, shell = _booted_shell()
        _write_script(
            kernel,
            "/broken.sh",
            ["# line 1 is a comment", "echo before", "", "cat /missing.txt", "echo after"],
        )
        result = shell.execute("source /broken.sh")
        lines = result.splitlines()
        assert lines[0] == "before"
        assert lines[1].startswith("Error: /broken.sh line 4: ")
        assert "/missing.txt" in lines[1]
        assert "after" not in result

    def test_source_unknown_command_reports_line(self) -> None:
        """An unknown command is a failure too."""
        kernel, shell = _booted_shell()
        _write_script(kernel, "/typo.sh", ["ehco hi"])
        result = shell.execute("source /typo.sh")
        assert result == "Error: /typo.sh line 1: Unknown command: ehco"

    def test_source_error_inside_block_reports_its_line(self) -> None:
        """An error inside a loop body names the line it is really on."""
        kernel, shell = _booted_shell()
        _write_script(kernel, "/loop.sh", ["for X in a b", "do", "  cat /$X", "done"])
        result = shell.execute("source /loop.sh")
        assert result.startswith("Error: /loop.sh line 3: ")
        assert "/a" in result

    def test_source_missing_fi_reports_line(self) -> None:
        """An ``if`` with no ``fi`` names the line the ``if`` is on."""
        kernel, shell = _booted_shell()
        _write_script(kernel, "/nofi.sh", ["echo start", "if whoami", "then", "  echo yes"])
        result = shell.execute("source /nofi.sh")
        assert result == "start\nError: /nofi.sh line 2: missing 'fi'"

    def test_source_of_source(self) -> None:
        """A script may source another script."""
        kernel, shell = _booted_shell()
        _write_script(kernel, "/inner.sh", ["echo inner"])
        _write_script(kernel, "/outer.sh", ["echo outer", "source /inner.sh", "echo back"])
        assert shell.execute("source /outer.sh") == "outer\ninner\nback"

    def test_nested_error_names_inner_file(self) -> None:
        """An error in a sourced script names that script, not the outer one."""
        kernel, shell = _booted_shell()
        _write_script(kernel, "/inner.sh", ["echo inner", "nosuchcmd"])
        _write_script(kernel, "/outer.sh", ["echo outer", "source /inner.sh", "echo back"])
        result = shell.execute("source /outer.sh")
        assert result == "outer\ninner\nError: /inner.sh line 2: Unknown command: nosuchcmd"

    def test_failing_source_as_condition_is_false(self) -> None:
        """A sourced script that fails in an ``if`` condition just means "no"."""
        kernel, shell = _booted_shell()
        _write_script(kernel, "/check.sh", ["cat /missing.txt"])
        _write_script(
            kernel,
            "/main.sh",
            ["if source /check.sh", "then", "  echo found", "else", "  echo missing", "fi"],
        )
        assert shell.execute("source /main.sh") == "missing"

    def test_script_that_sources_itself_stops(self) -> None:
        """A script that sources itself hits the nesting limit with a clear error."""
        kernel, shell = _booted_shell()
        _write_script(kernel, "/again.sh", ["echo again", "source /again.sh"])
        result = shell.execute("source /again.sh")
        lines = result.splitlines()
        assert lines[:SOURCE_DEPTH_LIMIT] == ["again"] * SOURCE_DEPTH_LIMIT
        assert lines[-1] == (
            f"Error: /again.sh line 2: source: too many nested scripts (limit {SOURCE_DEPTH_LIMIT})"
        )

    def test_source_works_again_after_error(self) -> None:
        """After a failed script, the shell can source scripts again."""
        kernel, shell = _booted_shell()
        _write_script(kernel, "/again.sh", ["source /again.sh"])
        shell.execute("source /again.sh")
        _write_script(kernel, "/ok.sh", ["echo fine"])
        assert shell.execute("source /ok.sh") == "fine"

    def test_source_in_pipeline(self) -> None:
        """A script's output can be piped like any command's."""
        kernel, shell = _booted_shell()
        _write_script(kernel, "/fruit.sh", ["echo apple", "echo banana"])
        assert shell.execute("source /fruit.sh | grep ban") == "banana"

    def test_source_quoted_path(self) -> None:
        """A script whose name has a space can be sourced with quotes."""
        kernel, shell = _booted_shell()
        _write_script(kernel, "/my script.sh", ["echo hi"])
        assert shell.execute('source "/my script.sh"') == "hi"


# -- Echo command (needed for variable substitution) ---------------------------


class TestEcho:
    """Echo command outputs its arguments."""

    def test_echo_simple(self) -> None:
        """Echo should return its arguments joined by spaces."""
        _kernel, shell = _booted_shell()
        result = shell.execute("echo hello world")
        assert result == "hello world"

    def test_echo_empty(self) -> None:
        """Echo with no args should return empty string."""
        _kernel, shell = _booted_shell()
        result = shell.execute("echo")
        assert result == ""

    def test_help_includes_echo(self) -> None:
        """Help should list the echo command."""
        _kernel, shell = _booted_shell()
        result = shell.execute("help")
        assert "echo" in result

    def test_help_includes_source(self) -> None:
        """Help should list the source command."""
        _kernel, shell = _booted_shell()
        result = shell.execute("help")
        assert "source" in result
