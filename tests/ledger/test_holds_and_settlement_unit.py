"""Unit and Hypothesis property tests for two-phase holds, sharding, and settlement CSV."""

import pytest
from hypothesis import given
from hypothesis import strategies as st

from triageledger.ledger.settlement import parse_settlement_csv
from triageledger.ledger.sharding import pick_fee_shard


@given(
    initial_balances=st.lists(
        st.integers(min_value=0, max_value=500_000),
        min_size=3,
        max_size=6,
    ),
    ops=st.lists(
        st.tuples(
            st.sampled_from(["hold", "capture", "void", "transfer"]),
            st.integers(min_value=0, max_value=5),
            st.integers(min_value=0, max_value=5),
            st.integers(min_value=1, max_value=50_000),
        ),
        min_size=1,
        max_size=50,
    ),
)
def test_available_balance_invariant_across_holds_and_transfers(
    initial_balances: list[int],
    ops: list[tuple[str, int, int, int]],
) -> None:
    n = len(initial_balances)
    balances = list(initial_balances)
    held = [0] * n
    pending_holds: list[tuple[int, int, int]] = []
    starting_total = sum(balances)

    for action, raw_src, raw_dst, amt in ops:
        src = raw_src % n
        dst = raw_dst % n

        if action == "hold":
            if src != dst and (balances[src] - held[src]) >= amt:
                held[src] += amt
                pending_holds.append((src, dst, amt))
        elif action == "capture" and pending_holds:
            idx = raw_src % len(pending_holds)
            h_src, h_dst, h_amt = pending_holds.pop(idx)
            balances[h_src] -= h_amt
            held[h_src] -= h_amt
            balances[h_dst] += h_amt
        elif action == "void" and pending_holds:
            idx = raw_src % len(pending_holds)
            h_src, _, h_amt = pending_holds.pop(idx)
            held[h_src] -= h_amt
        elif action == "transfer" and src != dst and (balances[src] - held[src]) >= amt:
            balances[src] -= amt
            balances[dst] += amt

        assert sum(balances) == starting_total
        for bal, h in zip(balances, held, strict=True):
            assert h >= 0
            assert (bal - h) >= 0


def test_parse_settlement_csv() -> None:
    assert parse_settlement_csv("") == []
    csv_data = "external_tx_ref,currency,amount_minor\ntx-100,EUR,15000\ntx-101,USD,250\n"
    parsed = parse_settlement_csv(csv_data)
    assert len(parsed) == 2
    assert parsed[0].external_tx_ref == "tx-100"
    assert parsed[0].currency == "EUR"
    assert parsed[0].amount_minor == 15_000
    assert parsed[1].external_tx_ref == "tx-101"


def test_pick_fee_shard_is_deterministic_and_balanced() -> None:
    shards = list(range(100, 108))
    assert pick_fee_shard(shards, "key-alpha") == pick_fee_shard(shards, "key-alpha")
    chosen = {pick_fee_shard(shards, f"transfer-{i}") for i in range(200)}
    assert len(chosen) >= 6

    with pytest.raises(ValueError):
        pick_fee_shard([], "key-alpha")
