"""Locust bidirectional transfer stress test for concurrency and latency benchmarking."""

import random
import uuid

from locust import HttpUser, between, task


class LedgerTransferUser(HttpUser):
    """Simulates concurrent bidirectional transfers between pre-seeded accounts."""

    wait_time = between(0.01, 0.05)

    def on_start(self) -> None:
        self.currency = "EUR"
        self.account_ids: list[int] = []
        treasury_resp = self.client.post(
            "/v1/accounts",
            json={
                "external_ref": f"locust-sys-{uuid.uuid4().hex[:10]}",
                "currency": self.currency,
                "account_type": "system",
            },
        )
        if treasury_resp.status_code == 201:
            treasury_id = treasury_resp.json()["id"]
            for idx in range(2):
                acc_resp = self.client.post(
                    "/v1/accounts",
                    json={
                        "external_ref": f"locust-cust-{uuid.uuid4().hex[:10]}-{idx}",
                        "currency": self.currency,
                        "account_type": "customer",
                    },
                )
                if acc_resp.status_code == 201:
                    acc_id = acc_resp.json()["id"]
                    self.account_ids.append(acc_id)
                    self.client.post(
                        "/v1/transfers",
                        headers={"Idempotency-Key": str(uuid.uuid4())},
                        json={
                            "source_account_id": treasury_id,
                            "dest_account_id": acc_id,
                            "currency": self.currency,
                            "amount_minor": 1_000_000,
                            "description": "locust seed funding",
                        },
                    )

    @task
    def bidirectional_transfer(self) -> None:
        if len(self.account_ids) < 2:
            return
        src, dst = random.sample(self.account_ids, 2)
        self.client.post(
            "/v1/transfers",
            headers={"Idempotency-Key": str(uuid.uuid4())},
            json={
                "source_account_id": src,
                "dest_account_id": dst,
                "currency": self.currency,
                "amount_minor": random.randint(100, 500),
                "description": "locust stress transfer",
            },
        )
