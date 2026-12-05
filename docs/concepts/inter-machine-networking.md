---
title: "Connecting computers: bridges and clusters"
description: "How several simulated computers send messages to each other through a bridge and a cluster, explained simply with a working OS in Python."
---

# Inter-Machine Networking

## What Is a Cluster?

Imagine a computer lab at school. Every computer has its own screen,
keyboard, and memory — but they're all connected by cables to a central
switch. Any computer can send a message to any other.

That's a **cluster**: a group of computers (or in our case, PyOS kernels)
connected by a network so they can work together.

In the real world, clusters power things like big search engines and
weather forecasting. Instead of one giant computer, you connect many
smaller ones and split the work between them.

## The Network Bridge

The bridge is the **switch** in our computer lab analogy. It sits in
the middle and routes messages between kernels.

```
┌──────────┐         ┌──────────┐         ┌──────────┐
│ Kernel 1 │◄───────►│  Bridge  │◄───────►│ Kernel 2 │
│ (web)    │         │  (switch)│         │ (db)     │
└──────────┘         └──────────┘         └──────────┘
                          ▲
                          │
                     ┌──────────┐
                     │ Kernel 3 │
                     │ (cache)  │
                     └──────────┘
```

Each kernel **registers** with the bridge and gets an ID. When one
kernel wants to talk to another, it creates a **packet** and hands it
to the bridge, which drops it in the destination kernel's inbox.

## Packets

A **packet** is like an envelope in the post. It has:

- **From**: which kernel sent it (source ID)
- **To**: which kernel should receive it (destination ID)
- **Contents**: the actual data (payload)
- **Type**: what kind of message it is

### Packet Types

| Type | What It's For |
|------|--------------|
| `DATA` | Regular messages between kernels |
| `PING` | "Are you there?" check |
| `PONG` | "Yes, I'm here!" reply |
| `DNS_QUERY` | "What's the IP for this hostname?" |
| `DNS_RESPONSE` | "Here's the IP address!" |

## What Can Clusters Do?

### Send Messages

Any kernel can send a message (bytes) to any other kernel in the cluster.
This is the foundation of all inter-machine communication.

### Ping

Ping is the simplest network test: "Can I reach you?" One kernel sends
a `PING` packet, and the other replies with `PONG`. If you get a pong
back, the other machine is alive and connected.

This is exactly what the `ping` command does on a real computer!

### Cross-Machine DNS

Each kernel has its own DNS resolver (phone book for hostnames).
With a cluster, you can ask *another* kernel to look up a hostname
for you. This is like calling a friend and asking them to look up a
phone number in their contacts.

## Try It in the Shell

```
root@pyos $ cluster create
Cluster created. This kernel is ID 1

root@pyos $ cluster add
Added kernel 2 to cluster

root@pyos $ cluster list
ID    STATE      PENDING
1     running    0
2     running    0

root@pyos $ cluster ping 2
Kernel 2: reachable

root@pyos $ cluster send 2 Hello!
Sent to kernel 2: Hello!

root@pyos $ cluster demo
=== Cluster Demo ===

Created kernel 1 and kernel 2
Kernel 1 -> Kernel 2: 'Hello from kernel 1!'
Kernel 2 received: Hello from kernel 1!
Ping 1 -> 2: OK

2 kernel(s) in cluster
Cluster cleaned up.
```

## How Real Networks Work

Our cluster is a simplified version of real networking, but the
concepts are the same:

| Our Concept | Real-World Equivalent |
|-------------|----------------------|
| `NetworkBridge` | Network switch / router |
| `Packet` | TCP/IP packet |
| `Cluster` | Server cluster (like a Kubernetes cluster) |
| `PING`/`PONG` | ICMP Echo Request/Reply |
| Cross-kernel DNS | DNS forwarding / recursive lookup |

The main difference is that our packets travel through Python objects
in memory, while real packets travel through copper cables, fibre optic
lines, or radio waves. But the *idea* — addressing, routing, and
message delivery — is the same.

## Why Does This Matter?

Big websites, apps and services don't run on a single computer. They
run on a **cluster** of machines working together:

- **Search engines** spread their work across huge numbers of servers
- **Video streaming** services keep copies of videos on servers close to viewers
- **Online games** use many servers to handle lots of players at once

By understanding how machines communicate — packets, bridges, ping,
DNS — you're learning the building blocks of the internet itself!

## Key Terms

| Term | Definition |
|------|-----------|
| **Packet** | A small chunk of data with a source, destination, and payload that travels across a network |
| **Bridge** | A device (or software) that connects multiple machines and routes packets between them |
| **Cluster** | A group of machines connected together that work as one system |
| **Ping** | A quick "are you there?" message used to check if another machine is reachable |
| **Pong** | The reply to a ping -- "yes, I'm here!" |
| **DNS** | Domain Name System -- translates hostnames (like "web-server") into addresses |
| **Kernel ID** | A unique number assigned to each kernel when it registers with the bridge |

## What's Next

Next in the menu is [Binary Loader](binary-loader.md): how a program file is checked and loaded before it runs.

Other pages that connect to this one:

- [Devices and Networking](devices-and-networking.md) -- Single-machine networking with sockets and DNS
- [TCP: Reliable Delivery](tcp.md) -- How TCP guarantees delivery over unreliable networks
- [Containers](containers.md) -- Lightweight isolation on a single machine
