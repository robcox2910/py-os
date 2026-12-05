---
title: "How a command-line shell works: pipes and redirection"
description: "How a shell reads your commands, runs them, and connects them with pipes and redirection, explained simply with a working shell in Python."
---

# The Shell

You know how when you walk into a hotel, you don't just wander into the back
office, open filing cabinets, and flip light switches yourself? You go to the
front desk and tell the receptionist what you need. "I'd like to check in."
"Can I get extra towels?" The receptionist listens, translates your request
into whatever the hotel's internal system requires, and comes back with an
answer.

The **shell** is the receptionist of your operating system.

You type commands. The shell reads what you typed, figures out what you're
asking for, and passes the request to the [kernel](kernel-and-syscalls.md)
through system calls. The kernel does the real work, and the shell hands the
result back to you as text.

Here's the important rule: the shell *never* touches the kernel's internals
directly. It doesn't reach into the filesystem, it doesn't poke the scheduler,
it doesn't fiddle with memory. It always goes through the official front door
-- system calls. This keeps things clean and safe, just like how the
receptionist uses the hotel's booking system instead of personally moving
furniture between rooms.

In fact, the kernel **enforces** this. The shell runs in **user mode**, where
accessing kernel subsystems directly raises an error. The only way to get
anything done is through `kernel.syscall(...)`, which temporarily switches to
**kernel mode** for the duration of the request. See
[User Mode vs Kernel Mode](kernel-and-syscalls.md#8-user-mode-vs-kernel-mode)
for the full story.

One more thing to know: everything the shell gives back to you is a **string**
(text). Even a list of processes or a count of files comes back as plain text.
That turns out to be really powerful, as you'll see when we get to pipes.

## Commands

So how does the shell know what `ls` or `mkdir` means? It uses something
called a **dispatch table**. That's a fancy name for a Python dictionary that
maps command names to functions.

In PyOS the commands are split into groups (files, processes, memory, and so
on), one file per group in `shell/commands/`. Each group lists its commands in
a `COMMANDS` table of (name, method) pairs. Here is the start of the one for
files:

```python
COMMANDS = (
    ("ls", _cmd_ls),
    ("mkdir", _cmd_mkdir),
    ("touch", _cmd_touch),
    # ... and so on
)
```

When the shell starts, it gathers every group's table into one big dictionary
from command name to method.

When you type `ls /`, the shell splits that into the command name (`ls`) and
the arguments (`/`). It looks up `"ls"` in the dictionary, finds the matching
function, and calls it with the arguments. Done. (Splitting into words is a
little cleverer than "cut at every space": see [Quotes and Spaces](#quotes-and-spaces)
below.)

Want to add a brand new command to PyOS? Write a method that does the thing,
then add one line to its group's `COMMANDS` table. That's it. No long chain of
`if`/`elif`/`else` -- just a clean dictionary lookup.

Here are the commands grouped by what they do. You don't need to memorise them
-- just know they exist so you can come back and look them up.

**Files** -- working with files and directories:

| Command | What it does |
|---------|-------------|
| `ls`    | List the contents of a directory |
| `mkdir` | Create a new directory |
| `touch` | Create an empty file |
| `cat`   | Read and display a file's contents |
| `write` | Write text into a file |
| `rm`    | Remove (delete) a file or directory |

**Processes** -- managing running programs:

| Command | What it does |
|---------|-------------|
| `ps`      | List all running processes |
| `kill`    | Terminate a process by its PID |
| `fork`    | Create a copy of an existing process |
| `pstree`  | Show the parent-child process tree |
| `threads` | List the threads inside a process |
| `run`     | Create a process and run a built-in program |
| `wait`    | Wait for any child process to finish and collect its exit code |
| `waitpid` | Wait for a specific child process to finish |
| `signal`  | Send a signal (like SIGTERM or SIGKILL) to a process |
| `handle`  | Register a custom signal handler for a process |
| `taskset` | Show or set a process's CPU affinity (which CPUs it can run on) |

**Users** -- who's using the system:

| Command  | What it does |
|----------|-------------|
| `whoami`  | Show the current user |
| `adduser` | Create a new user |
| `su`      | Switch to a different user |

**System** -- checking on the OS itself:

| Command   | What it does |
|-----------|-------------|
| `top`     | Show a system status dashboard (memory, processes, uptime) |
| `log`     | Display recent log entries |
| `env`     | List all environment variables |
| `export`  | Set an environment variable |
| `history` | Show every command you've typed this session |
| `perf`    | Show performance metrics (context switches, wait time, throughput) |
| `strace`  | Syscall tracing: on, off, show, clear, demo |
| `dmesg`   | Display the kernel boot log |
| `exit`    | Shut down the kernel and leave the shell |

**Synchronisation** -- managing shared resources:

| Command     | What it does |
|-------------|-------------|
| `mutex`     | Create or list mutexes |
| `semaphore` | Create or list semaphores |
| `rwlock`    | Create or list reader-writer locks |
| `pi`        | Priority inheritance demo and status |
| `ordering`  | Deadlock prevention: register ranks, set mode, view violations, demo |
| `shm`       | Shared memory: create, attach, detach, write, read, list, destroy, demo |

**Networking and System** -- network protocols and system inspection:

| Command     | What it does |
|-------------|-------------|
| `dns`       | DNS: register, lookup, remove, list, flush, demo |
| `socket`    | Raw sockets: create, bind, listen, connect, accept, send, recv, close, list |
| `http`      | HTTP protocol demo (request/response over sockets) |
| `proc`      | /proc virtual filesystem demo (live kernel state as files) |

**Virtual filesystem** -- inspecting the system through /proc:

`cat` and `ls` automatically detect `/proc` paths and read from the
virtual filesystem instead of the real one. For example:

```
cat /proc/meminfo       -- memory statistics
cat /proc/uptime        -- system uptime
cat /proc/stat          -- performance metrics (context switches, throughput)
ls /proc                -- list all /proc entries
ls /proc/42             -- list files for process 42
cat /proc/42/status     -- process 42's details
cat /proc/42/sched      -- per-process timing (wait, CPU, response, turnaround)
```

**Scheduling** -- controlling how processes share the CPU:

| Command     | What it does |
|-------------|-------------|
| `scheduler` | Switch scheduling policies, view settings, or trigger load balancing |
| `cpu`       | Show per-CPU status (policy, queue size, current process) |

**Storage** -- crash recovery and disk management:

| Command   | What it does |
|-----------|-------------|
| `journal` | Show the write-ahead log status for crash recovery |

**Learning and monitoring** -- explore the OS in action:

| Command     | What it does |
|-------------|-------------|
| `learn`     | Interactive tutorials (processes, memory, filesystem, scheduling, signals, ipc, networking, interrupts, tcp) |
| `perf`      | Show performance metrics (demo) |
| `strace`    | Syscall tracing (on, off, show, clear, demo) |
| `dmesg`     | Show kernel boot log |
| `proc`      | /proc virtual filesystem (demo) |

## Quotes and Spaces

The shell cuts what you type into **words** at each space. Most of the time
that is what you want: `write /notes.txt buy milk` gives `write` the three
words `/notes.txt`, `buy` and `milk`.

But sometimes a space belongs inside one word. Quotes are like a box: anything
you put inside travels together as one word, and the shell takes the box away
before the command sees it.

```
root@pyos $ echo "hello   world"
hello   world
root@pyos $ echo 'hi $USER'
hi $USER
root@pyos $ echo "hi $USER"
hi root
```

There are two kinds of box:

| Quotes | Spaces kept together? | `$NAME` filled in? |
|--------|-----------------------|--------------------|
| `"double"` | Yes | Yes |
| `'single'` | Yes | No, kept exactly as typed |

A backslash protects just the next character, so `echo \$USER` prints `$USER`.
Quotes also hide the special characters `|`, `>`, `<` and `&`: `echo "a | b"`
prints `a | b` instead of starting a pipe.

PyOS splits words in `shell/words.py`, a small character-by-character reader
you can follow line by line.

## Comments

A **comment** is a note for humans. The shell ignores it completely, like the
pencil notes in the margin of a recipe book: the cook reads them, the oven
doesn't care.

A comment starts with `#` and runs to the end of the line. It can fill a whole
line, or sit after a command:

```
root@pyos $ # this whole line is a note for humans
root@pyos $ echo hi # say hello
hi
```

The first line does nothing at all (and is not an error). On the second line,
`echo` only ever sees `hi`.

There is one rule to remember: `#` starts a comment only **at the start of a
word**, meaning at the very beginning of the line or straight after a space. A
`#` in quotes, after a backslash, or in the middle of a word is just a
character:

```
root@pyos $ echo "a # b"
a # b
root@pyos $ echo abc#def
abc#def
root@pyos $ echo \#hashtag
#hashtag
```

| You type | The command sees |
|----------|------------------|
| `echo hi # note` | `hi` |
| `echo "a # b"` | `a # b` (quoted) |
| `echo abc#def` | `abc#def` (middle of a word) |
| `echo \#hashtag` | `#hashtag` (backslash) |

This is the same rule real Unix shells follow. Because the comment is removed
before anything else happens, a `|` or `>` inside a comment does nothing:
`echo apple # | grep pear` just prints `apple`. Your history still shows the
line exactly as you typed it, comment and all.

## Pipes

Imagine an assembly line in a factory. The first worker makes a part, then
slides it down the conveyor belt to the second worker, who modifies it, who
slides it to the third worker, who counts the results. Each worker does one
small job, and together they produce the final product.

Pipes work exactly like that. The `|` character connects commands so that the
output of one becomes the input of the next.

```
root@pyos $ touch /a.txt
root@pyos $ touch /b.txt
root@pyos $ ls / | grep txt | wc
2 lines
```

Here's what happens step by step:

1. `ls /` lists all the files in the root directory. Its output is a bunch of
   lines of text.
2. That text slides down the pipe to `grep txt`, which reads every line and
   keeps only the ones containing "txt". Everything else gets thrown away.
3. The filtered lines slide down another pipe to `wc`, which counts how many
   lines it received and prints the total.

Three tiny tools, each doing one thing well, connected together to answer the
question "how many files in `/` have 'txt' in their name?"

This idea has a name: the **Unix philosophy**. Build small, focused tools that
each do one thing, then connect them with pipes to solve bigger problems. It's
like building with LEGO bricks -- each brick is simple, but you can combine
them into anything.

Remember how the shell returns everything as strings? That's why pipes work so
smoothly. Since every command produces text, any command's output can become
any other command's input.

## Redirection

Pipes connect commands to each other. But what if you want to send a command's
output to a **file** instead? Or read a command's input from a file instead of
typing it? That's what **redirection** does.

Think of it like mail. Normally, when a command finishes, it hands you the
result directly -- like someone handing you a letter. Redirection says "don't
hand it to me, put it in that mailbox over there instead."

### Output Redirection (`>`)

The `>` operator takes a command's output and writes it into a file:

```
echo hello > /greeting.txt
cat /greeting.txt
```

The first command writes "hello" into `/greeting.txt`. The second reads it
back. Notice that `echo hello >` showed nothing on screen -- the output went
to the file instead of being displayed.

If the file doesn't exist, `>` creates it. If it already exists, `>` **erases
everything in it** and writes the new content. It's like ripping out all the
pages of a notebook and starting fresh.

### Append Redirection (`>>`)

What if you don't want to erase the file? Use `>>` to **add** to the end:

```
root@pyos $ echo dear diary >> /diary.txt
root@pyos $ echo today was great >> /diary.txt
root@pyos $ cat /diary.txt
dear diary
today was great
```

Each `echo` lands on its own line because `echo` ends its output with a
**newline**, the invisible "start a new line" character. When output goes to
a file, PyOS makes sure it ends with a newline, just as Unix commands do. On
the screen you don't see that last newline: the shell drops it, as a
terminal would.

Think of `>>` as "keep writing where I left off" and `>` as "start a brand new
page." If you're building a log file where you want to add entries over time,
`>>` is what you want.

### Input Redirection (`<`)

The `<` operator goes the other direction. Instead of redirecting output, it
redirects **input** -- it feeds the contents of a file into a command. First
make a file to read (`write` needs the file to exist, so `touch` it first):

```
root@pyos $ touch /fruits.txt
root@pyos $ write /fruits.txt apple pie
root@pyos $ grep apple < /fruits.txt
apple pie
```

This is like saying "open that file and read it out loud to `grep`." The
`grep` command then filters the lines just like it would with piped input. It
works with any pipe-aware command like `grep` or `wc`:

```
root@pyos $ wc < /fruits.txt
1 lines
```

You can even combine input and output redirection:

```
grep apple < /fruits.txt > /results.txt
```

That reads from `/fruits.txt`, filters for lines containing "apple", and writes
the matching lines into `/results.txt`.

### Error Redirection (`2>`)

Sometimes a command fails. When that happens, the shell produces an **error
message** instead of normal output. The `2>` operator captures those error
messages and sends them to a file:

```
cat /nonexistent 2> /errors.txt
```

If `/nonexistent` doesn't exist, the error message goes into `/errors.txt`
instead of being displayed. Normal (successful) output is unaffected -- `2>`
only catches errors.

Think of it like sorting mail. You have two piles: one for regular letters
(normal output) and one for bills and complaints (errors). The `>` operator
redirects the regular pile, and `2>` redirects the complaints pile. You can
even use both at once:

```
ls / > /output.txt 2> /errors.txt
```

**Why the `2`?** In real Unix systems, every program has numbered channels
called **file descriptors**. Channel 1 is "standard output" (stdout) and
channel 2 is "standard error" (stderr). So `2>` literally means "redirect
channel 2." PyOS simulates this by looking at whether the output string starts
with "Error:" -- if it does, it's treated as stderr.

### Redirection and Pipes Together

You can combine redirection with pipes. Redirection applies to whatever stage
it appears in:

```
ls / | grep txt > /matches.txt
```

Here, `ls /` produces a listing, the pipe feeds it to `grep txt`, and then `>`
sends grep's filtered output to a file.

**Limitation:** You can't combine redirection with background execution (`&`).
If you try `echo hello > /out.txt &`, you'll get an error. This keeps things
simple -- the interaction between backgrounding and file I/O adds complexity
that belongs in a later feature.

### All Redirection Operators

| Operator | What it does |
|----------|-------------|
| `>` | Write output to a file (create or overwrite) |
| `>>` | Append output to a file (create if needed) |
| `<` | Read input from a file |
| `2>` | Write error output to a file |

### Vocabulary

- **Redirection** -- routing a command's input or output to/from a file instead
  of the screen
- **Standard output (stdout)** -- the normal output channel (file descriptor 1)
- **Standard error (stderr)** -- the error output channel (file descriptor 2)
- **Overwrite** -- `>` replaces the file's contents completely
- **Append** -- `>>` adds to the end of the file without erasing

## Loops

Imagine you have a big stack of trading cards and you need to sort them. You
wouldn't write a separate instruction for each card -- you'd say "keep doing
this until the stack is empty" or "do this for every card in the pile." That's
what loops do in a script: they repeat a block of commands automatically.

### While Loops

A while loop is like a traffic light. Keep going as long as the light is green.
The moment it turns red, stop.

```bash
touch /flag
while cat /flag
do
  echo still going
  rm /flag
done
```

Here's what happens:

1. `touch /flag` makes the flag file. Then the shell runs `cat /flag`. If it succeeds (the file exists), the light is
   "green" -- enter the loop body.
2. Inside the body, we echo a message and delete the flag file.
3. Back to the top: try `cat /flag` again. This time it fails (file is gone),
   so the light turns "red" and the loop stops.

The condition is checked **every time** before entering the body. If the
condition fails on the very first check, the body never runs at all -- just like
a red light stopping you before you even start.

**Important:** The condition is re-expanded each iteration. If you use `$VAR`
in the condition, it picks up the latest value of that variable every time
around the loop. This is how you can change a variable inside the body and have
the condition notice.

### For Loops

A for loop is like taking attendance at school. The teacher has a list of names,
and for each name on the list, they call it out and mark it down.

```bash
for FRUIT in apple banana cherry
do
  echo $FRUIT
done
```

This outputs:

```
apple
banana
cherry
```

The shell takes each item after `in`, assigns it to the variable `FRUIT`, and
runs the body once. Then it assigns the next item and runs the body again, until
the list is exhausted.

You can put a variable in the list, too:

```bash
export FIRST=red
for C in $FIRST green blue
do
  echo $C
done
```

The shell replaces `$FIRST` with `red` before the loop starts, so the loop goes
over `red`, `green` and `blue`.

A variable can hold a whole list, too, if you put quotes around it. The `for`
line splits the value at its spaces:

```bash
export COLORS="red green blue"
for C in $COLORS
do
  echo $C
done
```

This prints `red`, `green` and `blue`, one per line.

### Nesting

Loops can go inside other loops, and loops can go inside `if` blocks (and vice
versa). Think of Russian nesting dolls -- each doll can contain another doll
inside.

```bash
for DIR in /data /logs
do
  mkdir $DIR
  for FILE in a.txt b.txt
  do
    touch $DIR/$FILE
  done
done
```

This creates two directories and puts two files in each one. The outer loop runs
twice (once for `/data`, once for `/logs`), and for each outer iteration, the
inner loop runs twice (once for `a.txt`, once for `b.txt`). Total: four files
created.

You can also put a while loop inside a for loop, an if inside a while, or any
combination. The shell handles nesting by running each inner block as its own
mini-script -- the same technique that makes the whole scripting engine work.

### Safety Net

What if you accidentally write a while loop whose condition never fails?

```bash
touch /always-exists
while cat /always-exists
do
  echo forever!
done
```

In a real OS, this would run until you kill the process (Ctrl+C). In PyOS, we
have a built-in safety limit: **1,000 iterations**. If a loop hits this limit,
it stops and reports `Error: loop exceeded 1000 iterations limit`. This prevents your scripts from running away and
freezing the system.

### All Loop Commands

| Syntax | What it does |
|--------|-------------|
| `while <cmd>` / `do` / `done` | Repeat while `<cmd>` succeeds |
| `for VAR in items...` / `do` / `done` | Iterate over a list of items |

### Vocabulary

- **While loop** -- repeat a block as long as a condition is true
- **For loop** -- repeat a block once for each item in a list
- **Iteration** -- one pass through the loop body
- **Nesting** -- putting one loop (or conditional) inside another
- **Infinite loop** -- a loop that never stops (PyOS limits these to 1,000
  iterations)

## Scripting

So far you've been giving the receptionist one request at a time. But what if
you had a whole checklist of things to do? You could hand them the entire list
and say "do all of these, in order."

That's a **script** -- a text file with commands, one per line. Instead of
typing commands one by one, you write them all down and tell the shell to run
the file.

```bash
# Set up a data directory and create a file in it
mkdir /data
export NAME=hello
echo $NAME
if ls /data
then
  touch /data/$NAME.txt
fi
```

Let's break down the special features you see here.

**Comments** start with `#`. They're notes for humans, and the shell ignores
them (see [Comments](#comments) for the exact rule). Use comments to explain
*why* you're doing something so that future-you (or someone else) can
understand the script.

**Variables** use the `$` sign. When the shell sees `$NAME`, it replaces it
with whatever value `NAME` holds before running the command. So if `NAME` is
`hello`, then `touch /data/$NAME.txt` actually runs `touch /data/hello.txt`.
Think of `$NAME` as a placeholder that gets filled in.

**Conditionals** let you make decisions. The `if`/`then`/`else`/`fi` block
works like this:

```bash
if some_command
then
  # This runs if some_command succeeded
else
  # This runs if some_command failed
fi
```

The shell runs `some_command`. If it works (no error), it runs the `then`
block. If it fails, it runs the `else` block. The `else` part is optional --
you can leave it out. `fi` marks the end (it's `if` spelled backwards, which
is a real thing that actual Unix shells do).

Variables work the same way at the normal prompt: `echo $NAME` prints the
value there too.

### Running a Script With `source`

**source** runs a script from a file. Each line runs in order, as if you had
typed it yourself, so a variable set on one line is there on the next (and is
still there when the script has finished). Blank lines and comments are
skipped, and `if`, `while` and `for` blocks can spread over as many lines as
they need.

You can build a script file at the prompt with `echo` and `>>`, which adds one
line to the end of a file each time:

```
root@pyos $ echo "# A tiny setup script" > /setup.sh
root@pyos $ echo "mkdir /data" >> /setup.sh
root@pyos $ echo "for F in a.txt b.txt # two files" >> /setup.sh
root@pyos $ echo do >> /setup.sh
root@pyos $ echo "  touch /data/\$F" >> /setup.sh
root@pyos $ echo done >> /setup.sh
root@pyos $ echo "ls /data" >> /setup.sh
root@pyos $ cat /setup.sh
# A tiny setup script
mkdir /data
for F in a.txt b.txt # two files
do
  touch /data/$F
done
ls /data
root@pyos $ source /setup.sh
a.txt
b.txt
```

The `\$F` has a backslash so that `echo` writes the text `$F` into the file,
instead of filling in `F` straight away. The `$F` is filled in later, each time
round the loop.

### When a Line Fails

Imagine following a recipe that says "crack the eggs", but there are no eggs.
A sensible cook stops there and tells you which step went wrong, instead of
carrying on and baking an eggless cake. `source` does the same: the first line
that fails stops the script, and the error says which file and which line it
was.

```
root@pyos $ echo "echo first" > /oops.sh
root@pyos $ echo "cat /missing.txt" >> /oops.sh
root@pyos $ echo "echo never printed" >> /oops.sh
root@pyos $ source /oops.sh
first
Error: /oops.sh line 2: not found — File not found: /missing.txt
```

A line "fails" when its output starts with `Error:` or `Unknown command:`, the
same rule that stops a [pipe](#pipes) part-way. Line numbers count every line
in the file, blank lines and comments too, so they match what you see in
`cat`. An error inside a loop names the line it is really on, not the `for`
line.

Two things are *not* failures:

- The condition of an `if` or `while`. Its whole job is to answer "yes" or
  "no", and "no" is a perfectly good answer.
- Anything you type at the prompt. A mistake there just shows its error and
  the shell waits for your next command.

Real shells keep going after a failing line unless you start them with
`sh -e` ("stop on error"). PyOS scripts always behave like `sh -e`, because
for small scripts it is much easier to find a mistake when the script stops
right on top of it.

### Scripts That Run Scripts

A script can `source` another script. If the inner script fails, the error
names the inner script, because that is where the problem is.

But what if a script sources *itself*? It would start itself again, which would
start itself again, for ever, like two mirrors facing each other. PyOS allows
scripts to be nested **16** deep and then stops:

```
root@pyos $ echo "echo round we go" > /loop.sh
root@pyos $ echo "source /loop.sh" >> /loop.sh
root@pyos $ source /loop.sh
```

This prints `round we go` 16 times (once for each copy of the script that got
started), and then:

```
Error: /loop.sh line 2: source: too many nested scripts (limit 16)
```

## Job Control

Imagine you're at a restaurant. You order your food, and while the kitchen is
working on it, you don't just sit there staring at the kitchen door. You talk
to your friends, check your phone, maybe order a drink. When the food is
ready, the waiter brings it over.

**Job control** works the same way. You can send a process to the background
so it runs on its own, and you keep typing other commands. Meanwhile, the
background process keeps doing its thing.

Here's the important bit: jobs are a **shell** concept, not a kernel concept.
The [kernel](kernel-and-syscalls.md) knows about processes, but it doesn't
know or care which ones you consider "background jobs." The shell keeps its own
list.

### The `&` Operator

Adding `&` to the end of a `run` command is like telling the kitchen "bring it
when it's ready, I don't need to watch you cook." The program runs, but instead
of showing its output right away, the shell captures it silently and gives you
a job notification:

```
root@pyos $ run hello &
[1] 2
```

That `[1]` is the **job number** and `2` is the process ID (PID). The program has
already finished -- its output is waiting for you whenever you're ready to look
at it.

**Important:** In a real operating system, `&` makes a process run *at the
same time* as your other commands (true concurrency). PyOS is a simulator
without threads, so the process actually runs to completion immediately -- the
only difference is that the output gets stored in the job instead of being
printed. Think of it like a restaurant that cooks your food instantly but keeps
it warm on a shelf instead of bringing it to your table right away.

The `&` operator is only meaningful for `run` commands (which create and
execute processes). Other commands like `touch` or `ls` are so fast that
backgrounding them doesn't make sense -- they just run normally.

One limitation: you can't combine pipes with `&` (like `ls / | grep txt &`).
Real shells can do this, but it adds complexity that we'll save for later.

### Retrieving Output

Once a job is running in the background, you have two ways to get its output:

**`fg <job_id>`** -- brings the job to the foreground and shows its captured
output. This also removes the job from the list.

```
root@pyos $ run hello &
[1] 2
root@pyos $ fg 1
Hello from PyOS!
[exit code: 0]
```

**`waitjob`** -- collects output from background jobs without "bringing them
forward." Use `waitjob` to see all jobs, or `waitjob <job_id>` for a specific
one. Either way, the jobs are removed after you collect them.

```
root@pyos $ run hello &
[1] 2
root@pyos $ run counter &
[2] 3
root@pyos $ jobs
[1] done hello (pid=2)
[2] done counter (pid=3)
root@pyos $ waitjob
[1] hello:
Hello from PyOS!
[exit code: 0]
[2] counter:
1
2
3
4
5
[exit code: 0]
```

Why is `waitjob` a separate command from `wait`? Because they're different
concepts. `wait` is a **kernel-level** command -- it tells a parent process to
wait for a child process to finish (like a parent waiting for their kid to come
home). `waitjob` is a **shell-level** command -- it retrieves output from a
background job you started with `&`. Keeping them separate helps reinforce
where each concept lives in the OS layers.

### All Job Commands

| Command | What it does |
|---------|-------------|
| `run <program> &` | Run a program in the background |
| `bg <pid>` | Add an existing process as a background job |
| `fg <job_id>` | Bring a job to the foreground (shows output, removes job) |
| `jobs` | List all background jobs |
| `waitjob` | Collect output from all jobs and remove them |
| `waitjob <job_id>` | Collect output from a specific job and remove it |

### Vocabulary

- **Background job** -- a process whose output is captured silently instead of
  shown immediately
- **Foreground** -- the normal mode where a command's output is shown right away
- **`&` operator** -- the ampersand at the end of a command that triggers
  background execution
- **Job number** -- a small number like `[1]` or `[2]` that the shell assigns
  for your convenience (much easier to remember than a PID)

## History and Aliases

### History

The shell remembers every command you type. It's like a diary of your entire
session. Type `history` and you'll see a numbered list of everything you've
run:

```
  1  ls /
  2  mkdir /data
  3  touch /data/notes.txt
  4  cat /data/notes.txt
```

This is useful when you want to remember what you did, or when you want to
double-check the exact command you ran earlier.

### Aliases

An alias is a shortcut you create. Let's say you're tired of typing `ls /`
over and over. You can make a shortcut:

```
alias ll=ls /
```

Now typing `ll` does the exact same thing as typing `ls /`. The shell sees
`ll`, checks its alias list, and quietly replaces it with `ls /` before
running anything.

Think of aliases like speed dial on a phone. Instead of dialing a full number
every time, you press one button and the phone fills in the rest.

Use `alias` with no arguments to see all your current aliases, and
`unalias <name>` to remove one.

## Tab Completion

You know how your phone suggests the rest of a word while you're typing? Tab
completion works the same way. Start typing a command, press the **Tab** key,
and the shell fills in the rest for you. If there's more than one possibility,
press Tab twice to see all the options.

For example, type `pst` and press Tab -- the shell completes it to `pstree`
because that's the only command starting with "pst". Type `ls /` and press Tab
-- you'll see every file and directory in the root folder.

Tab completion isn't just for commands. It works in several contexts depending
on what you're typing:

| Where you are | What completes |
|---------------|----------------|
| First word on the line | Command names (`ls`, `cat`, `mkdir`, ...) |
| After `scheduler`, `mutex`, `semaphore`, `rwlock`, `journal`, `pi`, `ordering`, `shm`, `dns`, `socket`, `http`, `proc` | Subcommands (`fcfs`, `create`, `list`, `status`, `demo`, `register`, `mode`, `violations`, ...) |
| After a file command (`ls`, `cat`, `rm`, ...) | Filesystem paths |
| After `run` | Built-in program names |
| After `unset` | Environment variable names |
| After `signal <pid>` or `handle <pid>` | Signal names (`SIGTERM`, `SIGKILL`, ...) |
| `$` prefix anywhere | Environment variable names with `$` prefix |

Under the hood, this works by importing Python's `readline` module and giving
it a **completer function**. Every time you press Tab, readline calls that
function with whatever partial text you've typed so far. The completer looks at
the context -- which command you're typing, where in the line you are -- and
returns a list of suggestions. All the logic lives in a separate `Completer`
class so it can be tested without any I/O.

### Vocabulary

- **Tab completion** -- pressing Tab to auto-fill a partial command, path, or
  name
- **Completer** -- the code that decides what suggestions to offer based on
  context
- **readline** -- a library that adds line-editing features (Tab completion,
  arrow keys, history) to terminal input

## Environment Variables

Environment variables are like sticky notes on your desk. Each one has a name
and a value, and they store settings that any program can read:

```
root@pyos $ env
HOME=/root
PATH=/bin:/usr/bin
USER=root
```

To set one:

```
export GREETING=hello
```

To see all of them:

```
env
```

To use one, put a `$` in front of the name:

```
root@pyos $ export GREETING=hello
root@pyos $ echo $GREETING
hello
```

The shell swaps `$GREETING` for its value before the command runs, at the
prompt and in scripts alike. To store a value with spaces, use quotes:
`export GREETING="hello there"`. One simplification to know: when PyOS fills
in a variable, the value stays one word even if it contains spaces (bash
would split it into several words unless you put the variable in quotes).
The `for` line is the exception, as the Loops section shows.

In real operating systems, when you `fork` a process (create a copy of it),
the child process gets its own **copy** of all the environment variables. If
the child changes a variable, the parent's copy stays the same. It's like
photocopying all your sticky notes for a coworker -- they can scribble on
their copies all they want, and your originals are untouched. That's how
parent processes pass settings to their children without the children
messing up the parent's settings.

PyOS keeps this simpler: the whole system shares one set of environment
variables, and `fork` doesn't copy them. (The `Environment` class in `env.py`
has a `copy()` method, ready for the day it does.)

## Putting It All Together

The shell is your window into the operating system. It takes your plain-English
(well, plain-command) requests, translates them into system calls, and gives
you back the results. It adds convenience features on top -- pipes, scripts,
job control, history, aliases, tab completion, variables -- that make the raw
power of the kernel accessible and pleasant to use.

If the kernel is the engine of a car, the shell is the steering wheel, the
pedals, and the dashboard. You don't need to understand every piston and valve
to drive somewhere, but it sure helps to know what all those controls do.

## What's Next

Next in the menu is [Users and Safety](users-and-safety.md): how the OS keeps users apart, stops runaway programs and avoids deadlocks.

Other pages that connect to this one:

- [The Kernel](kernel-and-syscalls.md) -- What happens on the other side of those system calls
