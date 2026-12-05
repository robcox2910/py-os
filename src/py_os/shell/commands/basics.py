"""Shell basics commands -- the everyday helpers: help, variables, echo, history, aliases and scripts."""

from py_os.shell.base import ScriptError, ShellBase
from py_os.syscalls import SyscallError, SyscallNumber

# How many scripts may ``source`` each other at once.  A script that
# sources itself would otherwise go round and round for ever.
MAX_SOURCE_DEPTH = 16


class BasicCommands(ShellBase):
    """Shell commands for the everyday helpers: help, variables, echo, history, aliases and scripts."""

    def _cmd_help(self, _args: list[str]) -> str:
        """List available commands."""
        return "Available commands: " + ", ".join(sorted(self._commands))

    def _cmd_env(self, _args: list[str]) -> str:
        """List all environment variables."""
        items: list[tuple[str, str]] = self._kernel.syscall(SyscallNumber.SYS_LIST_ENV)
        return "\n".join(f"{k}={v}" for k, v in sorted(items)) if items else "No variables set."

    def _cmd_export(self, args: list[str]) -> str:
        """Set an environment variable (KEY=VALUE)."""
        if not args:
            return "Usage: export KEY=VALUE"
        pair = args[0]
        if "=" not in pair:
            return "Usage: export KEY=VALUE"
        key, value = pair.split("=", 1)
        self._kernel.syscall(SyscallNumber.SYS_SET_ENV, key=key, value=value)
        return ""

    def _cmd_unset(self, args: list[str]) -> str:
        """Remove an environment variable."""
        if not args:
            return "Usage: unset KEY"
        try:
            self._kernel.syscall(SyscallNumber.SYS_DELETE_ENV, key=args[0])
        except SyscallError as e:
            return f"Error: {e}"
        return ""

    def _cmd_log(self, _args: list[str]) -> str:
        """Show recent log entries."""
        entries: list[str] = self._kernel.syscall(SyscallNumber.SYS_READ_LOG)
        return "\n".join(entries) if entries else "No log entries."

    def _cmd_exit(self, _args: list[str]) -> str:
        """Shut down the kernel and signal the REPL to stop."""
        self._kernel.syscall(SyscallNumber.SYS_SHUTDOWN)
        return self.EXIT_SENTINEL

    def _cmd_history(self, _args: list[str]) -> str:
        """Show command history."""
        if not self._history:
            return "No history."
        lines = [f"  {i + 1}  {cmd}" for i, cmd in enumerate(self._history)]
        return "\n".join(lines)

    def _cmd_alias(self, args: list[str]) -> str:
        """Create or list command aliases."""
        if not args:
            if not self._aliases:
                return "No aliases defined."
            return "\n".join(f"{name}={cmd}" for name, cmd in sorted(self._aliases.items()))
        pair = " ".join(args)
        if "=" not in pair:
            return "Usage: alias NAME=COMMAND"
        name, cmd = pair.split("=", 1)
        self._aliases[name.strip()] = cmd.strip()
        return ""

    def _cmd_unalias(self, args: list[str]) -> str:
        """Remove a command alias."""
        if not args:
            return "Usage: unalias <name>"
        self._aliases.pop(args[0], None)
        return ""

    def _cmd_echo(self, args: list[str]) -> str:
        """Echo arguments back as output, ending with a newline like Unix ``echo``."""
        return " ".join(args) + "\n"

    def _cmd_source(self, args: list[str]) -> str:
        """Run a script file line by line, stopping at the first line that fails.

        Like ``sh -e``, a failing line stops the script with
        ``Error: <file> line <n>: <what went wrong>``, after the output of
        the lines that already ran.  When scripts source each other, the
        error names the innermost script, where the problem really is.
        """
        if not args:
            return "Usage: source <path>"
        if self._source_depth >= MAX_SOURCE_DEPTH:
            return f"Error: source: too many nested scripts (limit {MAX_SOURCE_DEPTH})"
        path = args[0]
        try:
            data: bytes = self._kernel.syscall(SyscallNumber.SYS_READ_FILE, path=path)
            script = data.decode()
        except SyscallError as e:
            return f"Error: {e}"
        results: list[str] = []
        self._source_depth += 1
        try:
            self.run_script_strict(script, results)
        except ScriptError as err:
            if err.path is None:
                err.path = path
            err.output = _join_output([*results, err.output])
            if self._source_depth > 1:
                raise  # let the outermost source report it
            message = f"Error: {err.path} line {err.line}: {err.message}"
            return _join_output([err.output, message])
        finally:
            self._source_depth -= 1
        return _join_output(results)

    # Command name -> handler. ShellBase builds its dispatch table from these.
    COMMANDS = (
        ("help", _cmd_help),
        ("exit", _cmd_exit),
        ("log", _cmd_log),
        ("env", _cmd_env),
        ("export", _cmd_export),
        ("unset", _cmd_unset),
        ("echo", _cmd_echo),
        ("source", _cmd_source),
        ("history", _cmd_history),
        ("alias", _cmd_alias),
        ("unalias", _cmd_unalias),
    )


def _join_output(parts: list[str]) -> str:
    """Join command outputs one per line, leaving out any that are empty."""
    return "\n".join(part for part in parts if part)
