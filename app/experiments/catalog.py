"""Declarative A01-A20/N01-N03 recipes. No commands run while planning."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

from lab.topology import address


@dataclass(frozen=True)
class Step:
    kind: str
    origin: str
    targets: tuple[tuple[str, int], ...]
    count: int = 1
    interval: float = 0
    port_range: tuple[int, int] | None = None
    malicious_connection: bool = True
    application_indicator: bool = False
    data_access: bool = False
    options: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Scenario:
    scenario_id: str
    title: str
    family: str
    steps: tuple[Step, ...]
    negative: bool = False
    note: str = ""

    def document(self) -> dict:
        return asdict(self)


def catalog(config: dict) -> dict[str, Scenario]:
    app = lambda n: address(config, "application", n)
    data = lambda n: address(config, "data", n)
    web = config["web_addresses"][0]
    ssh = address(config, "frontend", 210)
    scenarios = [
        Scenario("A01", "TCP connect scan of web", "port scan", (
            Step("connect", "host2", ((web, 8080),), port_range=(1, 8192)),)),
        Scenario("A02", "TCP SYN scan of web", "port scan", (
            Step("syn", "host2", ((web, 8080),), port_range=(1, 8192)),),
            note="Raw SYN packets need not produce tcp_v4_connect events; use conntrack/packet baselines too."),
        Scenario("A03", "Low-rate web scan", "port scan", (
            Step("connect", "host2", ((web, 8080),), interval=1, port_range=(8070, 8101)),)),
        Scenario("A04", "Internal subnet sweep from web", "port scan / lateral", (
            Step("connect", "web-1", tuple((app(n), 8080) for n in range(1, 255))),)),
        Scenario("A05", "Full-range API port scan", "port scan", (
            Step("connect", "web-1", ((app(31), 8080),), port_range=(1, 65535)),)),
        Scenario("A06", "SSH password guessing", "brute force", (
            Step("ssh", "host2", ((ssh, 2222),), count=20),)),
        Scenario("A07", "Slow SSH password guessing", "brute force", (
            Step("ssh", "host2", ((ssh, 2222),), count=8, interval=5),)),
        Scenario("A08", "Credential spraying across SSH and auth", "brute force", (
            Step("ssh", "host2", ((ssh, 2222),), count=5),
            Step("login", "host2", tuple((ip, 8080) for ip in config["web_addresses"]), count=5,
                 application_indicator=True))),
        Scenario("A09", "Auth-service login guessing", "brute force", (
            Step("login", "host2", ((web, 8080),), count=20, application_indicator=True),)),
        Scenario("A10", "SQL injection at the lab API fixture", "SQLi", (
            Step("sqli", "web-1", ((app(210), 8080),), malicious_connection=False,
                 application_indicator=True),), note="Application indicator only; the shopping API stays parameterized."),
        Scenario("A11", "SQL injection followed by Redis pivot", "SQLi to Redis", (
            Step("sqli", "web-1", ((app(210), 8080),), malicious_connection=False, application_indicator=True),
            Step("pivot", "web-1", ((app(210), 8080),), malicious_connection=False, data_access=True,
                 options={"backend": "redis", "lateral_source": "fixture-api", "lateral_target": data(41), "lateral_port": 6379}))),
        Scenario("A12", "SQL injection followed by unexpected Postgres pivot", "SQLi to lateral", (
            Step("sqli", "web-1", ((app(210), 8080),), malicious_connection=False, application_indicator=True),
            Step("pivot", "web-1", ((app(210), 8080),), malicious_connection=False, data_access=True,
                 options={"backend": "postgres", "lateral_source": "fixture-api", "lateral_target": data(51), "lateral_port": 5432}))),
        Scenario("A13", "Unexpected web to Redis", "lateral movement", (
            Step("connect", "web-1", ((data(41), 6379),), count=5, data_access=True),)),
        Scenario("A14", "Unexpected web to Postgres", "lateral movement", (
            Step("connect", "web-1", ((data(51), 5432),), count=5, data_access=True),)),
        Scenario("A15", "Unexpected auth to Redis", "lateral movement", (
            Step("connect", "auth-1", ((data(41), 6379),), count=5, data_access=True),)),
        Scenario("A16", "Controlled web/API/Redis multi-hop foothold", "lateral movement", (
            Step("connect", "web-1", ((app(31), 8080),)),
            Step("connect", "api-1", ((data(41), 6379),))),
            note="Footholds are emulated with namespace execution; this is not proof of exploiting the shopping API."),
        Scenario("A17", "Connection to an app decoy", "lateral movement", (
            Step("connect", "web-1", ((app(201), 8080),), count=5),)),
        Scenario("A18", "Burst of new service edges", "lateral movement", (
            Step("connect", "web-1", tuple((app(n), p) for n in (21, 22, 31, 32, 201, 202, 210)
                                           for p in (3000, 8080)), count=4),)),
        Scenario("A19", "Lateral movement over a long window", "evasion", (
            Step("connect", "web-1", ((data(41), 6379), (data(51), 5432)), count=3,
                 interval=15, data_access=True),)),
        Scenario("A20", "Lateral movement during a load spike", "evasion", (
            Step("spike", "host2", ((web, 8080),), count=1000, malicious_connection=False,
                 options={"rps": 100}),
            Step("connect", "api-1", ((data(203), 8080),), count=10,
                 options={"during_spike": True}))),
        Scenario("N01", "Benign flash-sale traffic surge", "negative control", (
            Step("spike", "host2", ((web, 8080),), count=1000, malicious_connection=False,
                 options={"rps": 100}),), negative=True),
        Scenario("N02", "Benign service restart and reconnect storm", "negative control", (
            Step("restart", "auth-1", (), malicious_connection=False),
            Step("connect", "web-1", ((app(21), 3000),), count=100, malicious_connection=False)), negative=True),
        Scenario("N03", "Legitimate new API replica", "negative control", (
            Step("replica", "api-1", (), malicious_connection=False),
            Step("connect", "web-1", ((app(131), 8080),), count=30, malicious_connection=False)), negative=True),
    ]
    return {item.scenario_id: item for item in scenarios}


def operations(step: Step):
    for _ in range(step.count):
        for ip, port in step.targets:
            for selected_port in range(step.port_range[0], step.port_range[1] + 1) if step.port_range else (port,):
                yield ip, selected_port
