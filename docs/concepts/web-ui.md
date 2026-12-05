---
title: "Run an operating system in your browser"
description: "The PyOS web UI: a terminal in your browser, served by a small Flask app, that talks to the same simulated kernel as the shell."
---

# Web UI

## What Is the Web UI?

The web UI lets you use PyOS from a **web browser** instead of the
terminal. It looks like a dark terminal window with green text on a
dark blue background -- just like computers in old movies!

## How It Works

Think of the web UI like a **TV remote for your OS**:

1. **You** type a command in the browser (press a button on the remote).
2. The browser sends that command to a **web server** running on your
   computer (the remote sends a signal to the TV).
3. The server passes the command to the PyOS **shell** (the TV processes
   the signal).
4. The shell's output travels back to the browser (the TV changes
   channel).

Behind the scenes, a small Python web framework called **Flask** handles
the communication.  Flask is like a postal worker -- it receives your
letters (HTTP requests), delivers them to the right person (the shell),
and brings back the reply (JSON responses).

## Endpoints

The web server exposes three endpoints:

| Endpoint | Method | What It Does |
|----------|--------|-------------|
| `/` | GET | Serves the HTML terminal page |
| `/api/execute` | POST | Runs a shell command and returns the output |
| `/api/status` | GET | Returns whether the OS is running plus a dashboard |

## Running the Web UI

Install the optional ``web`` extra, then start the server:

```bash
pip install "fromscratch-pyos[web]"
pyos-web
```

Open your browser to ``http://localhost:8080`` and start typing
commands -- just like the regular terminal, but in your browser!

## Why a Web UI?

A web interface makes PyOS easy to try from a browser. You still need
Python and a terminal to install and start the server, but after that
everything happens in the browser window.  It is
also a great example of the **client-server model** -- the same
pattern used by every website you visit.

## What's Next

That's the last concept page. Head back to the [home page](../index.md) to choose where to go next, or try the [build-along tutorial](../tutorial.md) if you haven't yet.

Other pages that connect to this one:

- [The Shell](shell.md) -- All the commands available in the web terminal
- [Interactive Tutorials](tutorials.md) -- Try the guided lessons from your browser
- [Devices and Networking](devices-and-networking.md) -- How the client-server model works under the hood
