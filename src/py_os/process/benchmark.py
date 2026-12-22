"""Scheduler benchmark, like running one sports day under five different coaches.

Every scheduling policy gets the same five jobs, all waiting at the start line.
A pretend clock counts ticks, and the real ``Scheduler`` decides who runs next.
Because the clock is pretend, the results are the same every time.
"""

from collections.abc import Callable
from dataclasses import dataclass

from py_os.process.pcb import Process
from py_os.process.scheduler import (
    AgingPriorityPolicy,
    CFSPolicy,
    FCFSPolicy,
    PriorityPolicy,
    RoundRobinPolicy,
    Scheduler,
    SchedulingPolicy,
)

QUANTUM = 2


@dataclass(frozen=True)
class Job:
    """A pretend program that needs the CPU for *ticks* ticks."""

    ticks: int
    priority: int


@dataclass(frozen=True)
class Result:
    """How one policy did: averages are in ticks, per job."""

    policy: str
    switches: int
    avg_wait: float
    avg_first_turn: float


# Policy name -> (how to build it, ticks per turn).  ``None`` means a job keeps
# the CPU until it finishes.
POLICIES: dict[str, tuple[Callable[[], SchedulingPolicy], int | None]] = {
    "FCFS": (FCFSPolicy, None),
    "RR": (lambda: RoundRobinPolicy(quantum=QUANTUM), QUANTUM),
    "Priority": (PriorityPolicy, None),
    "Aging": (AgingPriorityPolicy, QUANTUM),
    "CFS": (CFSPolicy, QUANTUM),
}

# CPU-bound jobs hog the CPU, IO-bound jobs only need it briefly, and the mixed
# workload has one long job in front of four short ones.
WORKLOADS: dict[str, tuple[Job, ...]] = {
    "cpu": (Job(12, 1), Job(6, 3), Job(4, 5), Job(8, 2), Job(5, 4)),
    "io": (Job(2, 1), Job(1, 3), Job(1, 5), Job(2, 2), Job(1, 4)),
    "mixed": (Job(12, 1), Job(1, 3), Job(1, 5), Job(2, 2), Job(1, 4)),
}


def run_policy(name: str, jobs: tuple[Job, ...]) -> Result:
    """Run *jobs* to the end under one policy and return its scores."""
    build, turn = POLICIES[name]
    scheduler = Scheduler(policy=build())
    left: dict[int, int] = {}
    for number, job in enumerate(jobs, start=1):
        process = Process(name=f"job-{number}", priority=job.priority)
        process.admit()
        scheduler.add(process)
        left[process.pid] = job.ticks

    clock = 0
    first_turns: dict[int, int] = {}
    finish_times: list[int] = []
    while (running := scheduler.dispatch()) is not None:
        pid = running.pid
        first_turns.setdefault(pid, clock)
        used = left[pid] if turn is None else min(turn, left[pid])
        clock += used
        left[pid] -= used
        if left[pid] == 0:
            finish_times.append(clock)
            scheduler.terminate_current()
        else:
            scheduler.preempt()

    # All jobs start queueing at tick 0, so any time before the finish that
    # wasn't spent running was spent waiting.
    waited = sum(finish_times) - sum(job.ticks for job in jobs)
    return Result(
        policy=name,
        switches=scheduler.context_switches,
        avg_wait=waited / len(jobs),
        avg_first_turn=sum(first_turns.values()) / len(jobs),
    )


def compare(workload: str) -> list[Result]:
    """Run the named workload under every policy, in table order."""
    return [run_policy(name, WORKLOADS[workload]) for name in POLICIES]
