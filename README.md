# PyOS

Build your own operating system in Python, then play with it from a real shell.

Part of the [From scratch in Python](https://robcox2910.github.io/) series.

[![Python 3.14+](https://img.shields.io/badge/python-3.14%2B-blue)](https://www.python.org/downloads/)
[![CI](https://github.com/robcox2910/py-os/actions/workflows/ci.yml/badge.svg)](https://github.com/robcox2910/py-os/actions/workflows/ci.yml)
[![Docs](https://github.com/robcox2910/py-os/actions/workflows/docs.yml/badge.svg)](https://robcox2910.github.io/py-os/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Ever wondered what happens when you open a program, save a file, or connect to the internet? PyOS is a complete operating system simulator that lets you see every piece -- processes, memory, filesystems, networking -- and poke at them from a real shell. Built with test-driven development and written for learners.

**[Switch it on in your browser](https://robcox2910.github.io/py-os/try/)**, with nothing to install.

## What Does It Look Like?

```
  ======================================
            PyOS v0.3.1
     A simulated operating system
  ======================================

  [POST] Memory: 64 frames ... OK
  [POST] Disk: accessible ... OK
  [POST] Devices: ready ... OK
  [BOOT] Loading kernel image v0.1.0 ... OK
  [OK] Logger
  [OK] Memory manager (64 frames)
  ...
  [OK] Scheduler (FCFS)
  [OK] /proc filesystem
  [OK] Init process (PID 1)
  [OK] /bin (3 programs)
  [OK] Container manager
Kernel running. Type 'help' for commands, 'exit' to quit.

root@pyos $ ps
PID    CPU  STATE       NAME
1      0    ready       init

root@pyos $ fork 1
Forked pid 1 → child pid 2 (init (fork))

root@pyos $ pstree
└── init (pid=1)
    └── init (fork) (pid=2)

root@pyos $ learn
Available lessons:
  filesystem
  interrupts
  ipc
  memory
  networking
  processes
  scheduling
  signals
  tcp

Usage: learn <lesson> or learn all
```

## Features

- **Six CPU schedulers** -- FCFS, Round Robin, Priority, Aging, MLFQ, and CFS with multi-core support
- **Virtual memory** -- page tables, address translation, swap (FIFO/LRU/Clock), slab allocator, and mmap
- **Journaled filesystem** -- inodes, directories, hard/soft links, file descriptors, /proc, and crash recovery
- **Full network stack** -- sockets, DNS, HTTP, and TCP with three-way handshake, flow control, and congestion control
- **Shell scripting** -- pipes, variables, conditionals, job control, tab completion, and 80+ built-in commands
- **Interactive tutorials** -- guided lessons that teach OS concepts hands-on using real system calls

## Install

You need Python 3.14 or newer.

```bash
pip install fromscratch-pyos
pyos
```

Want the browser-based terminal too?

```bash
pip install "fromscratch-pyos[web]"
pyos-web
```

## Learn the Concepts

Each guide explains one part of the OS with real-world analogies and simple language.

| Guide | What You'll Learn |
|-------|-------------------|
| [What Is an OS?](docs/concepts/what-is-an-os.md) | The big picture -- what an OS does and why you need one |
| [Processes](docs/concepts/processes.md) | Programs that are running, how they take turns, forking, and threads |
| [Memory](docs/concepts/memory.md) | How the OS manages limited memory with pages, virtual addresses, and swap |
| [Filesystem](docs/concepts/filesystem.md) | How files and folders are organised, and how they're saved to disk |
| [The Kernel](docs/concepts/kernel-and-syscalls.md) | The brain of the OS -- boot sequence and system calls |
| [The Shell](docs/concepts/shell.md) | Typing commands, pipes, scripting, and environment variables |
| [Users and Safety](docs/concepts/users-and-safety.md) | Permissions, signals, logging, and deadlocks |
| [Permissions](docs/concepts/permissions.md) | File ownership, read/write/execute bits, groups, and ACLs |
| [Synchronisation](docs/concepts/synchronization.md) | Mutexes, semaphores, condition variables, and race conditions |
| [Interrupts and Timers](docs/concepts/interrupts.md) | Interrupt controller, vectors, masking, timer, preemption |
| [Devices and Networking](docs/concepts/devices-and-networking.md) | Hardware, inter-process communication, disk scheduling, and sockets |
| [TCP: Reliable Delivery](docs/concepts/tcp.md) | Three-way handshake, flow control, congestion control, retransmission |
| [Inter-Machine Networking](docs/concepts/inter-machine-networking.md) | Connecting multiple kernels with bridges and clusters |
| [Binary Loader](docs/concepts/binary-loader.md) | Loading and running programs -- how `exec` works |
| [Containers](docs/concepts/containers.md) | Lightweight isolation with PID, mount, and network namespaces |
| [The Boot Chain](docs/concepts/bootloader.md) | What happens between pressing power and seeing a prompt |
| [Framebuffer](docs/concepts/framebuffer.md) | A text screen made of character cells, and drawing text and shapes on it |
| [Interactive Tutorials](docs/concepts/tutorials.md) | Guided lessons that teach OS concepts hands-on |
| [TUI Dashboard](docs/concepts/tui.md) | A live terminal dashboard that shows OS internals in real time |
| [Web UI](docs/concepts/web-ui.md) | Browser-based terminal interface |

## Development

```bash
git clone https://github.com/robcox2910/py-os.git
cd py-os
uv sync --all-extras
uv run pytest
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for coding standards and PR workflow.

## Releasing

Other projects in the series ([PyStack](https://github.com/robcox2910/pystack)) use a released version of this one from PyPI,
not whatever is on `main`. To publish a change for them:

1. Merge the change to `main`.
2. Release it: `gh release create vX.Y.Z --target main --generate-notes`
   (or push a `vX.Y.Z` tag); the release workflow publishes it to PyPI.
   A change to the public API bumps the minor version (`v0.1.0` → `v0.2.0`);
   anything else bumps the patch (`v0.1.0` → `v0.1.1`).
3. In each project that uses it, raise the `fromscratch-pyos>=X.Y.Z` floor in
   `pyproject.toml`, run `uv lock --upgrade-package fromscratch-pyos`, and open
   a pull request so CI checks the pair together.

<!-- series:start -->
## Related Projects

This project is one of a series that builds real systems "from scratch in Python" to teach how they work. See the [series home](https://robcox2910.github.io/) for the full story.

| Project | What it teaches | Repository | Docs | PyPI |
| --- | --- | --- | --- | --- |
| **PyOS** | **Operating systems** | [py-os](https://github.com/robcox2910/py-os) | [Docs](https://robcox2910.github.io/py-os/) | [fromscratch-pyos](https://pypi.org/project/fromscratch-pyos/) |
| Pebble | Compilers and programming languages | [pebble-lang](https://github.com/robcox2910/pebble-lang) | [Docs](https://robcox2910.github.io/pebble-lang/) | [fromscratch-pebble](https://pypi.org/project/fromscratch-pebble/) |
| PyDB | Relational databases | [pydb](https://github.com/robcox2910/pydb) | [Docs](https://robcox2910.github.io/pydb/) | [fromscratch-pydb](https://pypi.org/project/fromscratch-pydb/) |
| PyKV | Key-value stores | [pykv](https://github.com/robcox2910/pykv) | [Docs](https://robcox2910.github.io/pykv/) | [fromscratch-pykv](https://pypi.org/project/fromscratch-pykv/) |
| PyDocDB | Document databases | [pydoc-db](https://github.com/robcox2910/pydoc-db) | [Docs](https://robcox2910.github.io/pydoc-db/) | [fromscratch-pydocdb](https://pypi.org/project/fromscratch-pydocdb/) |
| PyGraphDB | Graph databases | [pygraphdb](https://github.com/robcox2910/pygraphdb) | [Docs](https://robcox2910.github.io/pygraphdb/) | [fromscratch-pygraphdb](https://pypi.org/project/fromscratch-pygraphdb/) |
| PyTSDB | Time-series databases | [pytsdb](https://github.com/robcox2910/pytsdb) | [Docs](https://robcox2910.github.io/pytsdb/) | [fromscratch-pytsdb](https://pypi.org/project/fromscratch-pytsdb/) |
| PyVecDB | Vector databases | [pyvecdb](https://github.com/robcox2910/pyvecdb) | [Docs](https://robcox2910.github.io/pyvecdb/) | [fromscratch-pyvecdb](https://pypi.org/project/fromscratch-pyvecdb/) |
| PyColDB | Column-family databases | [pycoldb](https://github.com/robcox2910/pycoldb) | [Docs](https://robcox2910.github.io/pycoldb/) | [fromscratch-pycoldb](https://pypi.org/project/fromscratch-pycoldb/) |
| PyCrypt | Cryptography | [pycrypt](https://github.com/robcox2910/pycrypt) | [Docs](https://robcox2910.github.io/pycrypt/) | [fromscratch-pycrypt](https://pypi.org/project/fromscratch-pycrypt/) |
| PyNet | Computer networking | [pynet](https://github.com/robcox2910/pynet) | [Docs](https://robcox2910.github.io/pynet/) | [fromscratch-pynet](https://pypi.org/project/fromscratch-pynet/) |
| PyWeb | HTTP web servers | [pyweb](https://github.com/robcox2910/pyweb) | [Docs](https://robcox2910.github.io/pyweb/) | [fromscratch-pyweb](https://pypi.org/project/fromscratch-pyweb/) |
| PyGit | Version control | [pygit](https://github.com/robcox2910/pygit) | [Docs](https://robcox2910.github.io/pygit/) | [fromscratch-pygit](https://pypi.org/project/fromscratch-pygit/) |
| PySearch | Search engines | [pysearch](https://github.com/robcox2910/pysearch) | [Docs](https://robcox2910.github.io/pysearch/) | [fromscratch-pysearch](https://pypi.org/project/fromscratch-pysearch/) |
| PyMQ | Message queues | [pymq](https://github.com/robcox2910/pymq) | [Docs](https://robcox2910.github.io/pymq/) | [fromscratch-pymq](https://pypi.org/project/fromscratch-pymq/) |
| PyLLM | Language models (the brain) | [pyllm](https://github.com/robcox2910/pyllm) | [Docs](https://robcox2910.github.io/pyllm/) | [fromscratch-pyllm](https://pypi.org/project/fromscratch-pyllm/) |
| PyScheduler | Job scheduling | [pyscheduler](https://github.com/robcox2910/pyscheduler) | [Docs](https://robcox2910.github.io/pyscheduler/) | [fromscratch-pyscheduler](https://pypi.org/project/fromscratch-pyscheduler/) |
| PyCPU | Computers from logic gates | [pycpu](https://github.com/robcox2910/pycpu) | [Docs](https://robcox2910.github.io/pycpu/) | [fromscratch-pycpu](https://pypi.org/project/fromscratch-pycpu/) |
| PyStack | Full-stack integration | [pystack](https://github.com/robcox2910/pystack) | [Docs](https://robcox2910.github.io/pystack/) | [fromscratch-pystack](https://pypi.org/project/fromscratch-pystack/) |
<!-- series:end -->

## Links

- [Documentation](https://robcox2910.github.io/py-os/)
- [Shell Reference](docs/shell-reference.md) -- all 80+ commands by category
- [Architecture](docs/architecture.md) -- technical overview of every module
- [Visual Guide](docs/diagrams.md) -- architecture diagrams

<!-- docs:start -->
## Documentation

Full docs (with kid-friendly explanations of every idea): https://robcox2910.github.io/py-os/

## Install

[![PyPI](https://img.shields.io/pypi/v/fromscratch-pyos)](https://pypi.org/project/fromscratch-pyos/)

```bash
pip install fromscratch-pyos
```

Or get the whole series at once: `pip install fromscratch-pystack`.
<!-- docs:end -->
