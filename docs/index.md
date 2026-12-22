---
title: "Build your own operating system in Python"
description: "A working operating system simulator in Python: processes, schedulers, virtual memory, a filesystem and networking, with a shell to explore it all."
---

# PyOS: Build Your Own Operating System in Python

An operating system is like the principal of a busy school: it decides which
programs get to run, where everything is kept, and how programs talk to each
other. PyOS builds a small working one in Python, so you can see every piece
and poke at it from a real shell.

[Switch it on in your browser](https://robcox2910.github.io/py-os/try/){ .md-button .md-button--primary }

Nothing to install: PyOS runs inside the page.

## What You'll Learn

- How running programs (processes) take turns on the CPU, and the different
  ways an OS can choose who goes next
- How memory is shared out in pages, and how each program gets its own
  private view of it
- How files and folders are stored, and how the OS decides who may read them
- How a shell turns the commands you type into requests to the kernel
- How computers talk to each other, from sockets up to reliable TCP

## Where to Start

1. [Try PyOS in your browser](https://robcox2910.github.io/py-os/try/). Six
   short steps show you programs, permissions and a crash.
2. Build the heart of a tiny OS yourself in the
   [build-along tutorial](tutorial.md): processes that take turns at the CPU,
   and system calls to print, sleep and wait.
3. Read the first concept page, [What Is an OS?](concepts/what-is-an-os.md).
4. Then follow the menu in order. Each page ends with a link to the next one.

## Install

You need Python 3.14 or newer. Install PyOS with `pip` and start it:

```bash
pip install fromscratch-pyos
pyos
```

PyOS boots, prints its start-up checklist, and gives you a prompt like
`root@pyos $`. Type `help` to see every command, `learn` for guided lessons,
and `exit` to leave.

Want the browser-based terminal too?

```bash
pip install "fromscratch-pyos[web]"
pyos-web
```

(The quotes stop some shells, such as the zsh shell on a Mac, from treating
the square brackets as a pattern.)

If you are working from a clone of the repository, use
[uv](https://docs.astral.sh/uv/) (a tool that installs Python packages and
runs commands in the project's own environment; see
[installing uv](https://docs.astral.sh/uv/getting-started/installation/)):

```bash
git clone https://github.com/robcox2910/py-os.git
cd py-os
uv sync --all-extras
uv run pyos
```

## Our Building Blocks

| Concept | Analogy | What It Does |
|---------|---------|-------------|
| **Processes** | Students | Programs that are running |
| **Memory** | Lockers | Where programs store their stuff |
| **Filesystem** | The library | Where files and folders are kept |
| **Kernel** | The principal's office | The brain that runs everything |
| **Shell** | The intercom | How you talk to the OS |
| **Networking** | The phone system | How computers talk to each other |
| **Scheduling** | The class timetable | Who gets to run and when |
| **Synchronisation** | Hall passes | Preventing two programs from crashing into each other |

## Learn the Concepts

Each guide explains one part of the OS with real-world analogies and simple language.

| Guide | What You'll Learn |
|-------|-------------------|
| [What Is an OS?](concepts/what-is-an-os.md) | The big picture -- what an OS does and why you need one |
| [Processes](concepts/processes.md) | Programs that are running, how they take turns, forking, and threads |
| [Memory](concepts/memory.md) | How the OS manages limited memory with pages, virtual addresses, and swap |
| [Filesystem](concepts/filesystem.md) | How files and folders are organised, and how they're saved to disk |
| [The Kernel](concepts/kernel-and-syscalls.md) | The brain of the OS -- boot sequence and system calls |
| [The Shell](concepts/shell.md) | Typing commands, pipes, scripting, and environment variables |
| [Users and Safety](concepts/users-and-safety.md) | Permissions, signals, logging, and deadlocks |
| [Permissions](concepts/permissions.md) | File ownership, read/write/execute bits, groups, and ACLs |
| [Synchronisation](concepts/synchronization.md) | Mutexes, semaphores, condition variables, and race conditions |
| [Interrupts and Timers](concepts/interrupts.md) | Interrupt controller, vectors, masking, timer, preemption |
| [Devices and Networking](concepts/devices-and-networking.md) | Hardware, inter-process communication, disk scheduling, and sockets |
| [TCP: Reliable Delivery](concepts/tcp.md) | Three-way handshake, flow control, congestion control, retransmission |
| [Inter-Machine Networking](concepts/inter-machine-networking.md) | Connecting multiple kernels with bridges and clusters |
| [Binary Loader](concepts/binary-loader.md) | Loading and running programs -- how `exec` works |
| [Containers](concepts/containers.md) | Lightweight isolation with PID, mount, and network namespaces |
| [The Boot Chain](concepts/bootloader.md) | What happens between pressing power and seeing a prompt |
| [Framebuffer](concepts/framebuffer.md) | A text screen made of character cells, and drawing text and shapes on it |
| [Interactive Tutorials](concepts/tutorials.md) | Guided lessons that teach OS concepts hands-on |
| [TUI Dashboard](concepts/tui.md) | A live terminal dashboard that shows OS internals in real time |
| [Web UI](concepts/web-ui.md) | Browser-based terminal interface |

For a technical overview of every module, see [Architecture](architecture.md).

For the full command listing, see [Shell Reference](shell-reference.md).

## Web UI

PyOS includes an optional browser-based terminal. Install the `web` extra (it brings in Flask, a small Python web framework) and start the server:

```bash
pip install "fromscratch-pyos[web]"
pyos-web
```

Then open `http://localhost:8080` in your browser. See [Web UI](concepts/web-ui.md) for details.

## Development

```bash
# Run tests with coverage
uv run pytest --cov

# Format code
uv run ruff format src/ tests/

# Lint and type check
uv run ruff check src/ tests/
uv run pyright src/

# Pre-commit hooks (ruff, pyright, commitizen)
uv run pre-commit run --all-files
```

**Branch workflow:** `feat/`, `fix/`, `chore/` prefixes, squash merges to protected `main`.

**TDD cycle:** Write failing tests (Red) -> Implement (Green) -> Lint and refactor (Refactor).

This project is part of the [From scratch in Python](https://robcox2910.github.io/) series.
