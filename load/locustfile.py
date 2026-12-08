"""Benign shopping traffic from Host 2; each task issues exactly one request."""
from pathlib import Path
import os
import sys
import time
import random
import socket

from locust import HttpUser, constant_throughput, events, task
from locust.exception import StopUser
from requests.adapters import HTTPAdapter

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lab.cli import validate_target
from lab.topology import DEFAULT_CONFIG, load_config

if "ZTM_LOAD_SEED" in os.environ:
    random.seed(int(os.environ["ZTM_LOAD_SEED"]))


class LabAdapter(HTTPAdapter):
    def init_poolmanager(self, *args, **kwargs):
        kwargs["source_address"] = (os.environ["ZTM_LOAD_SOURCE_IP"], 0)
        kwargs["socket_options"] = [(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1),
            (socket.SOL_SOCKET, socket.SO_BINDTODEVICE, os.environ["ZTM_LOAD_INTERFACE"].encode() + b"\x00")]
        return super().init_poolmanager(*args, **kwargs)


@events.init.add_listener
def check_target(environment, **_):
    validate_target(environment.host, load_config(Path(os.environ.get("ZTM_CONFIG", DEFAULT_CONFIG))))


class Shopper(HttpUser):
    wait_time = constant_throughput(float(os.environ.get("ZTM_RPS_PER_USER", "2")))

    def login(self):
        with self.client.post("/auth/login", json={
                "username": os.environ["SHOP_USERNAME"], "password": os.environ["SHOP_PASSWORD"]},
                catch_response=True, timeout=5, allow_redirects=False) as response:
            if response.status_code != 200:
                response.failure("login failed")
                raise StopUser()
            self.client.headers["Authorization"] = "Bearer " + response.json()["token"]
            self.expires = time.monotonic() + 3500

    def on_start(self):
        self.client.trust_env = False
        if "ZTM_LOAD_SOURCE_IP" in os.environ:
            self.client.mount("http://", LabAdapter())
        self.login()

    def refresh(self):
        if time.monotonic() > self.expires:
            self.login()

    @task(6)
    def browse(self):
        self.refresh()
        self.client.get("/api/products", timeout=5, allow_redirects=False)

    @task(3)
    def cart(self):
        self.refresh()
        self.client.post("/api/cart", json={"items": [{"product_id": 1, "quantity": 2}]}, timeout=5, allow_redirects=False)

    @task(1)
    def checkout(self):
        self.refresh()
        self.client.post("/api/checkout", json={"items": [{"product_id": 2, "quantity": 1}]}, timeout=5, allow_redirects=False)
