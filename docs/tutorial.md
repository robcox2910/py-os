---
title: "Build your own operating system in Python, step by step"
description: "A hands-on tutorial: build the heart of a tiny operating system in plain Python, with processes as generators, a process table, a round-robin scheduler and system calls to print, sleep, start a process and wait for it."
---

# Build your own operating system, step by step

In this tutorial you'll write the heart of a tiny operating system from
nothing, in plain Python. The OS itself is about 110 lines, and there are
a few small programs to run on it. There are no libraries and nothing to
install. You need Python 3.10 or newer and a text editor.

Think of the school from the [home page](index.md). Lots of students
(processes) want to use one whiteboard (the CPU), and only one of them
can stand at it at a time. They queue up, each gets a short turn, then
goes to the back of the line. When a student needs something only the
office can do, they go to the front desk and fill in a form (a system
call). Your OS will do all of that: keep a table of processes, give them
turns at the CPU, and handle their requests.

A real OS runs on real hardware and a real clock. Yours keeps time with a
counter that goes up by one tick each time a process gets the CPU for a
moment, so nothing actually waits and the program prints exactly the
same thing every time. PyOS, the full project these docs describe, is
the grown-up version of what you're about to write. It also counts time
in ticks.

Make a new file called `tiny_os.py` and build it up as you go.

## Step 1: A Process Is a Generator

A program in a real computer runs for a bit, then the OS pauses it and
lets something else run, then later picks it up where it left off.
Python already has something that can be paused and picked up again: a
generator. That's any function with `yield` in it.

Each `yield` is the moment a process hands the CPU back to the kernel.
What it yields is a request. `("write", "hello")` asks the kernel to
print something for it. Later you'll add requests to sleep, to start
another process and to wait for one. When the function returns, the
process has finished, and the value it returns is its exit code. An exit
code of 0 means "everything went fine", just like on Linux.

```python
def chatty(word, times):
    """Say a word a few times, asking the kernel to print it each time."""
    for number in range(1, times + 1):
        yield ("write", f"{word} {number}")
    return 0
```

Calling `chatty` doesn't run it. You get back a paused generator, and
each `send` runs it up to the next `yield`. When it runs off the end,
Python raises `StopIteration`, carrying the return value with it:

```python
program = chatty("hello", 2)
print(program.send(None))
print(program.send(None))
try:
    program.send(None)
except StopIteration as finished:
    print("finished with exit code", finished.value)
```

```text
('write', 'hello 1')
('write', 'hello 2')
finished with exit code 0
```

The OS needs to keep a few facts about every process alongside its
generator. Real operating systems keep a record like this for each
process, often called a process control block. PyOS's `Process` class
is one. Yours holds the process's ID number (its PID), its name, its
state, and some fields you'll use in later steps:

```python
from collections import deque

TIME_SLICE = 2  # ticks a process may run before the next one in line gets a go


class Process:
    """One entry in the process table: a running program with a PID and a state."""

    def __init__(self, pid, name, program):
        self.pid = pid
        self.name = name
        self.program = program  # a generator: every yield hands the CPU back to the kernel
        self.state = "ready"  # ready, running, waiting or terminated
        self.reply = None  # the answer to its last system call, handed over when it next runs
        self.wake_at = None  # the tick a sleeping process should wake up
        self.waiting_for = None  # the PID of the child it's waiting for, if any
        self.exit_code = None
```

A process can be in one of four states. It's `ready` when it's in the
queue for the CPU, `running` while it has the CPU, `waiting` while it
can't carry on until something happens (a nap to end, say), and
`terminated` once it has finished. PyOS uses the same names, plus a
`new` state for a process that has been created but not yet joined the
queue.

Try it:

```python
hello = Process(1, "hello", chatty("hello", 2))
print(hello.pid, hello.name, hello.state)
```

```text
1 hello ready
```

## Step 2: The Kernel and Its Process Table

The kernel is the part of the OS in charge of everything else. Yours
keeps three things:

- the process table, a dictionary from each PID to its `Process`
- the ready queue, the line of processes waiting for a turn
- the clock, a tick counter that starts at 0

The ready queue is a `deque` (say "deck"), a list that's quick to add to
at one end and take from at the other, which is just what a queue
needs.

`spawn` starts a new process. It hands out the next free PID, writes the
process into the table and puts it at the back of the queue. `ps` prints
the table, a bit like the `ps` command on Linux or in the PyOS shell.

```python
class Kernel:
    """The heart of a tiny OS: a process table, a ready queue and a clock that ticks."""

    def __init__(self):
        self.processes = {}  # the process table: PID -> Process
        self.ready = deque()  # the ready queue, with the front of the line on the left
        self.tick = 0
        self.next_pid = 1

    def log(self, message):
        """Print a message with the current tick in front of it."""
        print(f"[tick {self.tick:2}] {message}")

    def spawn(self, name, program):
        """Add a new process to the process table and put it at the back of the ready queue."""
        process = Process(self.next_pid, name, program)
        self.processes[process.pid] = process
        self.ready.append(process)
        self.next_pid += 1
        return process.pid

    def ps(self):
        """Print the process table, like the ps command."""
        print("PID  STATE       NAME")
        for process in self.processes.values():
            print(f"{process.pid:<4} {process.state:<11} {process.name}")
```

Try it:

```python
kernel = Kernel()
kernel.spawn("ping", chatty("ping", 3))
kernel.spawn("pong", chatty("pong", 3))
kernel.ps()
print("next in line:", kernel.ready[0].name)
```

```text
PID  STATE       NAME
1    ready       ping
2    ready       pong
next in line: ping
```

Nothing has run yet. Both processes are queued up, and `ping` is at the
front because it was spawned first.

## Step 3: System Calls

A program on a real computer isn't allowed to touch the screen, the
disks or other programs' memory itself. It has to ask the kernel, and
the way it asks is called a system call. On Linux, printing to the
screen goes through a system call named `write`. In PyOS, programs ask
through `kernel.syscall(...)` and its table of numbered syscalls (the
"front desk" in [The Kernel](concepts/kernel-and-syscalls.md)).

In your OS, a system call is whatever a process yields: a tuple whose
first item is the name of the request and whose other items are the
details. `syscall` splits the tuple up, finds the kernel method whose
name is `sys_` plus the request's name, and calls it. So
`("write", "hi")` ends up calling `sys_write(process, "hi")`.

Add these to `Kernel`:

<!-- fmt:off -->
```python
    def syscall(self, process, request):
        """Handle a system call by finding the kernel method named after it."""
        name, *args = request
        handler = getattr(self, f"sys_{name}")
        handler(process, *args)

    def sys_write(self, process, text):
        """Print a line of text for a process."""
        self.log(f"pid {process.pid} says: {text}")

    def sys_spawn(self, process, name, program):
        """Start a new process and give its PID back to the one that asked."""
        process.reply = self.spawn(name, program)
        self.log(f"pid {process.pid} starts {name} as pid {process.reply}")
```
<!-- fmt:on -->

Some system calls have an answer. When a process starts another one, it
needs to know the new PID. The kernel can't hand the answer over
straight away because the process is paused, so `sys_spawn` keeps it in
`reply`. In the next step, the kernel sends the reply in when the
process runs again, and it comes out of the `yield` as its value.

You can make system calls by hand to see them work:

```python
kernel = Kernel()
first = kernel.processes[kernel.spawn("first", chatty("first", 1))]
kernel.syscall(first, ("write", "hello, kernel"))
kernel.syscall(first, ("spawn", "ping", chatty("ping", 3)))
print("reply waiting for pid 1:", first.reply)
kernel.ps()
```

```text
[tick  0] pid 1 says: hello, kernel
[tick  0] pid 1 starts ping as pid 2
reply waiting for pid 1: 2
PID  STATE       NAME
1    ready       first
2    ready       ping
```

## Step 4: Taking Turns

The scheduler is the part of the kernel that decides who gets the CPU
next. Yours uses round robin, one of the simplest fair rules. The process at the
front of the queue runs for at most `TIME_SLICE` ticks, then goes to the
back of the line, and the next one has a go. PyOS calls that slice of
time a quantum.

`run_slice` gives one process its turn. Each tick, it sends the process
its reply and runs it up to its next `yield`. If the process yielded a
request, the kernel handles it. If the generator has finished,
`terminate` marks the process as done. If a system call has put the
process into the `waiting` state, its turn ends early. Otherwise, once
its ticks are used up, it goes back in the queue.

A process can also just `yield` on its own, with no request, which means
"I've done a bit of work, carry on". `run_slice` lets that through.

<!-- fmt:off -->
```python
    def run_slice(self, process):
        """Let a process run for up to TIME_SLICE ticks, then send it to the back of the line."""
        process.state = "running"
        for _ in range(TIME_SLICE):
            self.tick += 1
            try:
                request = process.program.send(process.reply)
            except StopIteration as finished:
                self.terminate(process, finished.value)
                return
            process.reply = None
            if request is not None:
                self.syscall(process, request)
            if process.state != "running":
                return
        process.state = "ready"
        self.ready.append(process)

    def terminate(self, process, exit_code):
        """Mark a finished process as terminated, and wake anyone waiting for it."""
        process.state = "terminated"
        process.exit_code = exit_code
        self.log(f"pid {process.pid} exits with code {exit_code}")
        for waiter in self.processes.values():
            if waiter.waiting_for == process.pid:
                waiter.waiting_for = None
                waiter.reply = exit_code
                waiter.state = "ready"
                self.ready.append(waiter)
```
<!-- fmt:on -->

The loop at the end of `terminate` is for Step 5, when a process can wait
for another one to finish. A finished process stays in the table as
`terminated`, keeping its exit code, so a parent can still ask for it
later. On Linux, a finished process that's waiting for its parent to
collect its exit code is called a zombie.

Try ping and pong taking turns:

```python
kernel = Kernel()
kernel.spawn("ping", chatty("ping", 3))
kernel.spawn("pong", chatty("pong", 3))
while kernel.ready:
    kernel.run_slice(kernel.ready.popleft())
kernel.ps()
```

```text
[tick  1] pid 1 says: ping 1
[tick  2] pid 1 says: ping 2
[tick  3] pid 2 says: pong 1
[tick  4] pid 2 says: pong 2
[tick  5] pid 1 says: ping 3
[tick  6] pid 1 exits with code 0
[tick  7] pid 2 says: pong 3
[tick  8] pid 2 exits with code 0
PID  STATE       NAME
1    terminated  ping
2    terminated  pong
```

Each process gets two ticks, then the other one has a go. At tick 6,
`ping` is resumed after its last `yield`, runs off the end of its loop
and returns 0, so the kernel learns that it has finished.

Your kernel only gets the CPU back when a process yields, and that's
the biggest difference between your OS and a real one. A process stuck
in a loop that never yields would keep the CPU forever, and the whole OS
would freeze. That way of sharing is called cooperative multitasking, and early
systems such as Windows 3.1 and the classic Mac OS worked like that. A
modern kernel such as Linux uses preemption instead. A hardware timer
interrupts the CPU many times a second, the kernel gets control back
whether the running program likes it or not, and it can switch to
another process when the time slice is up. PyOS copies that with its own
timer device: see [Interrupts and Timers](concepts/interrupts.md).

## Step 5: Sleeping and Waiting

`sleep` puts a process to bed for a number of ticks. The kernel marks it
`waiting` and notes the tick it should wake up at. A waiting process
isn't in the ready queue, so it doesn't use any CPU while it sleeps.
`wake_sleepers` checks the clock and puts any process whose time is up
back in the queue.

`wait` lets a parent wait for a child process to finish and collect its
exit code. If the child has already finished, the parent gets the code
straight away. If not, the parent waits, and the loop you wrote in
`terminate` wakes it when the child exits. PyOS has the same pair of
ideas in its `SYS_WAIT` and `SYS_WAITPID` syscalls.

Finally, `run` is the kernel's main loop. It keeps going while there's
someone in the queue or someone asleep. When the queue is empty but a
process is sleeping, the CPU has nothing to do, so the clock moves on a
tick and the kernel checks again.

<!-- fmt:off -->
```python
    def sys_sleep(self, process, ticks):
        """Put a process to sleep until the clock has moved on by `ticks`."""
        process.state = "waiting"
        process.wake_at = self.tick + ticks
        self.log(f"pid {process.pid} sleeps until tick {process.wake_at}")

    def sys_wait(self, process, pid):
        """Give a process its child's exit code, waiting for the child to finish first if need be."""
        child = self.processes[pid]
        if child.state == "terminated":
            process.reply = child.exit_code
            return
        process.state = "waiting"
        process.waiting_for = pid
        self.log(f"pid {process.pid} waits for pid {pid}")

    def wake_sleepers(self):
        """Move every sleeping process whose time is up back into the ready queue."""
        for process in self.processes.values():
            if process.wake_at is not None and process.wake_at <= self.tick:
                process.wake_at = None
                process.state = "ready"
                self.ready.append(process)
                self.log(f"pid {process.pid} wakes up")

    def run(self):
        """Take turns until no process is ready to run and none is asleep."""
        while self.ready or any(p.wake_at is not None for p in self.processes.values()):
            self.wake_sleepers()
            if self.ready:
                self.run_slice(self.ready.popleft())
            else:
                self.tick += 1  # nobody can run, so the CPU sits idle for a tick
```
<!-- fmt:on -->

Here are two programs that use them. `napper` sleeps. `parent` starts a
napper, waits for it, and reports its exit code. Notice how the answers
to `spawn` and `wait` come back out of the `yield`:

```python
def napper(ticks):
    """Say goodnight, sleep for a while, then say good morning."""
    yield ("write", "goodnight")
    yield ("sleep", ticks)
    yield ("write", "good morning")
    return 0


def parent():
    """Start a napper, wait for it to finish, then report its exit code."""
    child = yield ("spawn", "napper", napper(5))
    code = yield ("wait", child)
    yield ("write", f"my child finished with exit code {code}")
    return 0
```

Try a napper next to a busy process. This runs one turn by hand first,
so you can catch the napper asleep in the process table:

```python
kernel = Kernel()
kernel.spawn("napper", napper(3))
kernel.spawn("ping", chatty("ping", 4))
kernel.run_slice(kernel.ready.popleft())
kernel.ps()
kernel.run()
```

```text
[tick  1] pid 1 says: goodnight
[tick  2] pid 1 sleeps until tick 5
PID  STATE       NAME
1    waiting     napper
2    ready       ping
[tick  3] pid 2 says: ping 1
[tick  4] pid 2 says: ping 2
[tick  5] pid 2 says: ping 3
[tick  6] pid 2 says: ping 4
[tick  6] pid 1 wakes up
[tick  7] pid 2 exits with code 0
[tick  8] pid 1 says: good morning
[tick  9] pid 1 exits with code 0
```

While the napper slept, `ping` was the only process in the queue, so it
got two turns in a row. The napper's alarm was set for tick 5, but your
kernel only checks alarms between turns. It noticed at tick 6, when
`ping`'s turn ended, and put the napper back in the queue behind `ping`.

## The Whole Program

Here's everything together, with a demo at the bottom. Save it as
`tiny_os.py` and run `python tiny_os.py`:

<!-- tutorial:program:start -->
```python
from collections import deque

TIME_SLICE = 2  # ticks a process may run before the next one in line gets a go


class Process:
    """One entry in the process table: a running program with a PID and a state."""

    def __init__(self, pid, name, program):
        self.pid = pid
        self.name = name
        self.program = program  # a generator: every yield hands the CPU back to the kernel
        self.state = "ready"  # ready, running, waiting or terminated
        self.reply = None  # the answer to its last system call, handed over when it next runs
        self.wake_at = None  # the tick a sleeping process should wake up
        self.waiting_for = None  # the PID of the child it's waiting for, if any
        self.exit_code = None


class Kernel:
    """The heart of a tiny OS: a process table, a ready queue and a clock that ticks."""

    def __init__(self):
        self.processes = {}  # the process table: PID -> Process
        self.ready = deque()  # the ready queue, with the front of the line on the left
        self.tick = 0
        self.next_pid = 1

    def log(self, message):
        """Print a message with the current tick in front of it."""
        print(f"[tick {self.tick:2}] {message}")

    def spawn(self, name, program):
        """Add a new process to the process table and put it at the back of the ready queue."""
        process = Process(self.next_pid, name, program)
        self.processes[process.pid] = process
        self.ready.append(process)
        self.next_pid += 1
        return process.pid

    def ps(self):
        """Print the process table, like the ps command."""
        print("PID  STATE       NAME")
        for process in self.processes.values():
            print(f"{process.pid:<4} {process.state:<11} {process.name}")

    def syscall(self, process, request):
        """Handle a system call by finding the kernel method named after it."""
        name, *args = request
        handler = getattr(self, f"sys_{name}")
        handler(process, *args)

    def sys_write(self, process, text):
        """Print a line of text for a process."""
        self.log(f"pid {process.pid} says: {text}")

    def sys_spawn(self, process, name, program):
        """Start a new process and give its PID back to the one that asked."""
        process.reply = self.spawn(name, program)
        self.log(f"pid {process.pid} starts {name} as pid {process.reply}")

    def run_slice(self, process):
        """Let a process run for up to TIME_SLICE ticks, then send it to the back of the line."""
        process.state = "running"
        for _ in range(TIME_SLICE):
            self.tick += 1
            try:
                request = process.program.send(process.reply)
            except StopIteration as finished:
                self.terminate(process, finished.value)
                return
            process.reply = None
            if request is not None:
                self.syscall(process, request)
            if process.state != "running":
                return
        process.state = "ready"
        self.ready.append(process)

    def terminate(self, process, exit_code):
        """Mark a finished process as terminated, and wake anyone waiting for it."""
        process.state = "terminated"
        process.exit_code = exit_code
        self.log(f"pid {process.pid} exits with code {exit_code}")
        for waiter in self.processes.values():
            if waiter.waiting_for == process.pid:
                waiter.waiting_for = None
                waiter.reply = exit_code
                waiter.state = "ready"
                self.ready.append(waiter)

    def sys_sleep(self, process, ticks):
        """Put a process to sleep until the clock has moved on by `ticks`."""
        process.state = "waiting"
        process.wake_at = self.tick + ticks
        self.log(f"pid {process.pid} sleeps until tick {process.wake_at}")

    def sys_wait(self, process, pid):
        """Give a process its child's exit code, waiting for the child to finish first if need be."""
        child = self.processes[pid]
        if child.state == "terminated":
            process.reply = child.exit_code
            return
        process.state = "waiting"
        process.waiting_for = pid
        self.log(f"pid {process.pid} waits for pid {pid}")

    def wake_sleepers(self):
        """Move every sleeping process whose time is up back into the ready queue."""
        for process in self.processes.values():
            if process.wake_at is not None and process.wake_at <= self.tick:
                process.wake_at = None
                process.state = "ready"
                self.ready.append(process)
                self.log(f"pid {process.pid} wakes up")

    def run(self):
        """Take turns until no process is ready to run and none is asleep."""
        while self.ready or any(p.wake_at is not None for p in self.processes.values()):
            self.wake_sleepers()
            if self.ready:
                self.run_slice(self.ready.popleft())
            else:
                self.tick += 1  # nobody can run, so the CPU sits idle for a tick


def chatty(word, times):
    """Say a word a few times, asking the kernel to print it each time."""
    for number in range(1, times + 1):
        yield ("write", f"{word} {number}")
    return 0


def napper(ticks):
    """Say goodnight, sleep for a while, then say good morning."""
    yield ("write", "goodnight")
    yield ("sleep", ticks)
    yield ("write", "good morning")
    return 0


def parent():
    """Start a napper, wait for it to finish, then report its exit code."""
    child = yield ("spawn", "napper", napper(5))
    code = yield ("wait", child)
    yield ("write", f"my child finished with exit code {code}")
    return 0


if __name__ == "__main__":
    kernel = Kernel()
    kernel.spawn("parent", parent())
    kernel.spawn("ping", chatty("ping", 4))
    kernel.spawn("pong", chatty("pong", 4))
    kernel.run()
    print()
    kernel.ps()
```
<!-- tutorial:program:end -->

<!-- tutorial:output:start -->
```text
[tick  1] pid 1 starts napper as pid 4
[tick  2] pid 1 waits for pid 4
[tick  3] pid 2 says: ping 1
[tick  4] pid 2 says: ping 2
[tick  5] pid 3 says: pong 1
[tick  6] pid 3 says: pong 2
[tick  7] pid 4 says: goodnight
[tick  8] pid 4 sleeps until tick 13
[tick  9] pid 2 says: ping 3
[tick 10] pid 2 says: ping 4
[tick 11] pid 3 says: pong 3
[tick 12] pid 3 says: pong 4
[tick 13] pid 2 exits with code 0
[tick 13] pid 4 wakes up
[tick 14] pid 3 exits with code 0
[tick 15] pid 4 says: good morning
[tick 16] pid 4 exits with code 0
[tick 17] pid 1 says: my child finished with exit code 0
[tick 18] pid 1 exits with code 0

PID  STATE       NAME
1    terminated  parent
2    terminated  ping
3    terminated  pong
4    terminated  napper
```
<!-- tutorial:output:end -->

The parent starts a napper as pid 4 and then waits for it, so it leaves
the queue. `ping` and `pong` take turns two ticks at a time. The napper
gets its first turn at tick 7, says goodnight and goes to sleep until
tick 13, and meanwhile `ping` and `pong` finish their counting. At tick
13 the napper wakes up and joins the back of the queue. When it exits at
tick 16, `terminate` hands its exit code to the parent and puts the
parent back in the queue. The parent reports the code and exits, and
there's nobody left to run.

## Make It Better

Your OS works, but a real one has a lot more to think about. Here are
some things to try, with the PyOS pages that show how it does them:

- Make the kernel take the CPU back itself instead of waiting for a
  `yield`. PyOS has a timer device that fires an interrupt every few
  ticks, and the kernel preempts a process whose quantum is used up. See
  [Interrupts and Timers](concepts/interrupts.md).
- Try other rules for picking the next process. PyOS can switch between
  first come first served, round robin, priority, priority with aging,
  a multilevel feedback queue and a "completely fair" scheduler while
  it's running. See [Processes](concepts/processes.md).
- Clean up finished processes. In PyOS a child that has exited stays in
  the table as a zombie until its parent collects its exit code with
  `wait()` or `waitpid()`, and an orphan with no parent is removed
  straight away. The same page covers `fork`, which copies a whole
  process. See [Processes](concepts/processes.md#zombies-and-waiting).
- Give syscalls numbers and check every request. Your kernel crashes if
  a process asks for a system call that doesn't exist. PyOS gives each
  syscall a number, looks it up in a table, and hands back a
  `SyscallError` when something goes wrong. It also switches between
  user mode and kernel mode, and can trace every call with `strace`. See
  [The Kernel](concepts/kernel-and-syscalls.md).
- Give each process its own memory, so one program can't scribble on
  another's. See [Memory](concepts/memory.md).
- Let processes share things safely with locks and semaphores, and spot
  deadlocks, where processes wait for each other forever. See
  [Synchronisation](concepts/synchronization.md).

Or install PyOS and compare it with yours: `pip install fromscratch-pyos`,
then run `pyos` and try `ps`, `scheduler rr 2` and `learn processes`.

<!-- series:next-tutorial:start -->
## What's Next

Want to go deeper? The [PyOS docs](index.md) explain every idea from this tutorial in more detail and show what the full project can do.

Next tutorial: [Pebble](https://robcox2910.github.io/pebble-lang/tutorial/): you'll build Tiny Pebble, a small language with sums, variables and print, plus the lexer, parser and evaluator that run it.

Or pick any other tutorial from the [Build It Yourself](https://robcox2910.github.io/tutorials/) page. Each one stands on its own, so you can start wherever you like.
<!-- series:next-tutorial:end -->
