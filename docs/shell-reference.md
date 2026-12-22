---
title: "PyOS shell reference: every command"
description: "Every command in the PyOS shell, grouped by subsystem: files, processes, memory, users, networking, scheduling and more."
---

# Shell Reference

Complete list of shell commands, grouped by subsystem. All commands are available in both the terminal REPL (`pyos`) and the web UI (`pyos-web`).

A live terminal dashboard is also available via `pyos-tui` (requires the `[tui]` extra — see [TUI Dashboard](concepts/tui.md)).

Commands can be piped: `ls / | grep txt | wc`

Quotes keep spaces inside one word (`echo "a  b"`), `$NAME` is replaced by a variable's value (except inside single quotes), and `>`, `>>`, `<` and `2>` redirect to and from files. See [The Shell](concepts/shell.md) for how each works.

## General

| Command | Description |
|---------|-------------|
| `help` | List available commands |
| `echo args` | Print arguments, followed by a newline |
| `history` | Show command history |
| `alias N=CMD` | Create a command alias |
| `unalias N` | Remove a command alias |
| `exit` | Shut down the kernel |

## Processes

| Command | Description |
|---------|-------------|
| `ps` | Show running processes |
| `run prog [p]` | Run a built-in program with optional priority |
| `run /path` | Load and execute a binary file from the filesystem (needs execute permission) |
| `compile name` | Build a demo program into `/bin` |
| `compile list` | List available demo programs |
| `hexdump path` | Show an annotated hex dump of a binary file |
| `kill pid` | Terminate a process by PID |
| `fork pid` | Fork a process (create a child copy) |
| `wait ppid` | Wait for any child of process `ppid` to terminate and collect its exit code |
| `waitpid ppid cpid` | Wait for a specific child (`cpid`) of a parent (`ppid`) to terminate |
| `pstree` | Show the process tree hierarchy |
| `threads pid` | List threads of a process |
| `top` | System status dashboard |
| `signal pid SIG` | Send a signal (SIGTERM, SIGKILL, SIGUSR1, etc.) |
| `handle pid SIG act` | Register a signal handler (`log` or `ignore`) |

## Scheduling

| Command | Description |
|---------|-------------|
| `scheduler` | Show or switch scheduling policy (fcfs, rr, priority, aging, mlfq, cfs) |
| `scheduler boost` | Reset MLFQ levels (anti-starvation) |
| `scheduler balance` | Rebalance processes across CPUs |
| `cpu` | Show per-CPU status and scheduling info |
| `taskset pid [cpus]` | Show or set CPU affinity for a process |
| `benchmark run [cpu\|io\|mixed]` | Compare the scheduling policies on five jobs of different lengths |
| `benchmark demo` | The same comparison, explained as a sports day |
| `tick [N]` | Advance the system clock by N ticks (default 1) |

## Memory

| Command | Description |
|---------|-------------|
| `mmap pid path [--shared]` | Memory-map a file into a process |
| `munmap pid addr` | Unmap a memory-mapped region |
| `msync pid addr` | Write a shared mapping back to its file |
| `slabcreate name size` | Create a slab cache |
| `slaballoc name` | Allocate from a slab cache |
| `slabfree name slab slot` | Free a slab allocation |
| `slabinfo` | Show slab allocator statistics |
| `swap` | Show swap space status (policy, usage, page faults) |
| `swap policy P` | Change replacement policy (fifo, lru, clock) |
| `swap demo` | Exercise the pager — force page faults and show stats |

## Files

| Command | Description |
|---------|-------------|
| `ls [path]` | List directory contents |
| `mkdir path` | Create a directory |
| `touch path` | Create an empty file |
| `write path content` | Write content to a file |
| `cat path` | Read file contents |
| `rm path` | Remove a file or directory |
| `ln [-s] target link` | Create a hard link, or a symbolic link with `-s` |
| `readlink path` | Read a symlink target |
| `stat path` | Show file metadata (type, size, links) |
| `open pid path [r\|w\|rw]` | Open a file for a process and get a file descriptor |
| `close pid fd` | Close a file descriptor |
| `readfd pid fd count` | Read up to `count` bytes from a file descriptor |
| `writefd pid fd content` | Write to a file descriptor |
| `seek pid fd offset [set\|cur\|end]` | Reposition a file descriptor's offset |
| `lsfd pid` | List a process's open file descriptors |
| `journal cmd` | Manage journaling (status, checkpoint, recover, crash) |
| `proc` | /proc virtual filesystem demo |

## Users and Permissions

| Command | Description |
|---------|-------------|
| `whoami` | Show the current user |
| `adduser name` | Create a new user |
| `su uid` | Switch to another user |
| `chmod path mode` | Set file permissions (e.g. `rwxr-xr--`) |
| `chown path uid [gid]` | Change file owner and/or group |
| `getfacl path` | Show permissions and ACL entries for a file |
| `setfacl path spec` | Add an ACL entry (e.g. `user:1:rwx` or `group:2:r-x`) |
| `groups` | Show current user's group memberships |
| `groups list` | List all groups and their members |
| `groups add name` | Create a new group |
| `groups adduser uid gid` | Add a user to a group |
| `groups removeuser uid gid` | Remove a user from a group |

## Environment

| Command | Description |
|---------|-------------|
| `env` | List environment variables |
| `export K=V` | Set an environment variable |
| `unset key` | Remove an environment variable |

## Jobs

| Command | Description |
|---------|-------------|
| `jobs` | List background jobs |
| `bg pid` | Move a process to background |
| `fg job_id` | Bring a job to foreground |
| `waitjob [id]` | Collect output from all background jobs, or just one |

## Devices

| Command | Description |
|---------|-------------|
| `devices` | List registered devices |
| `devread dev` | Read from a device |
| `devwrite dev data` | Write to a device |
| `fb` | Show framebuffer info (dimensions, status) |
| `fb render` | Display the current framebuffer contents |
| `fb pixel x y c` | Set a character at position (x, y) |
| `fb text x y msg` | Draw text starting at (x, y) |
| `fb rect x1 y1 x2 y2 c` | Fill a rectangle with a character |
| `fb clear` | Clear the framebuffer |
| `fb demo` | Draw a demo pattern with borders and text |

## Networking

| Command | Description |
|---------|-------------|
| `socket cmd` | Socket operations (create, bind, listen, connect, accept, send, recv, close, list) |
| `dns cmd` | DNS operations (register, lookup, remove, list, flush, demo) |
| `http cmd` | HTTP demo (end-to-end request/response over sockets) |
| `tcp cmd` | TCP connections (listen, connect, send, recv, close, info, list, demo) |

## Containers

| Command | Description |
|---------|-------------|
| `container create name` | Create a new container with isolated namespaces |
| `container list` | List all containers (name, state, processes, fs root) |
| `container exec name prog` | Run a program inside a container |
| `container info name` | Show container namespace details |
| `container destroy name` | Destroy a container and clean up |
| `container demo` | Run a container demonstration |

## Cluster (Inter-Machine Networking)

| Command | Description |
|---------|-------------|
| `cluster create` | Initialise a cluster with this kernel |
| `cluster add` | Add a new kernel to the cluster |
| `cluster remove id` | Remove a kernel from the cluster |
| `cluster list` | List all kernels (ID, state, pending packets) |
| `cluster send id msg` | Send a message to another kernel |
| `cluster recv` | Receive the next message |
| `cluster ping id` | Check if a kernel is reachable |
| `cluster dns id host` | Look up a hostname on another kernel |
| `cluster demo` | Run a cluster demonstration |

## Synchronisation

| Command | Description |
|---------|-------------|
| `mutex cmd` | Manage mutexes (create, list) |
| `semaphore cmd` | Manage semaphores (create, list) |
| `rwlock cmd` | Manage reader-writer locks (create, list) |
| `resources` | Show resource allocation status |
| `deadlock` | Run deadlock detection |
| `pi cmd` | Priority inheritance (demo, status) |
| `ordering cmd` | Resource ordering (register, status, mode, violations, demo) |
| `shm cmd` | Shared memory (create, attach, detach, write, read, list, destroy, demo) |

## Interrupts and Timers

| Command | Description |
|---------|-------------|
| `interrupt cmd` | Manage interrupts (list, mask, unmask) |
| `timer cmd` | Manage the timer (info, set) |

## Scripting

| Command | Description |
|---------|-------------|
| `source path` | Run a script file line by line, stopping at the first line that fails |
| `grep pattern` | Filter piped input (used with `\|`) |
| `wc` | Count lines in piped input |

## Diagnostics

| Command | Description |
|---------|-------------|
| `log` | Show kernel log entries |
| `dmesg` | Show kernel boot log |
| `perf` | Show performance metrics |
| `strace cmd` | Syscall tracing (on, off, show, clear, demo) |
| `dashboard cmd` | System dashboard (cpu, memory, processes, fs) |

## Tutorials

| Command | Description |
|---------|-------------|
| `learn [topic]` | Interactive tutorials (processes, memory, filesystem, scheduling, signals, ipc, networking, interrupts, tcp; `learn all` runs them all) |
