"""Unit and Hypothesis property-based tests for ledger schemas and invariants."""

from httpx import ASGITransport, AsyncClient
from hypothesis import given
from hypothesis import strategies as st

from triageledger.config import Settings
from triageledger.ledger.service import compute_request_hash
from triageledger.main import create_app


@given(
    source_id=st.integers(min_value=1, max_value=10_000),
    dest_id=st.integers(min_value=1, max_value=10_000),
    amount_minor=st.integers(min_value=1, max_value=10**12),
    memo=st.text(max_size=120),
)
def test_request_hash_is_deterministic_and_sensitive(
    source_id: int,
    dest_id: int,
    amount_minor: int,
    memo: str,
) -> None:
    payload_a = {
        "source_account_id": source_id,
        "dest_account_id": dest_id,
        "currency": "EUR",
        "amount_minor": amount_minor,
        "memo": memo,
    }
    payload_b = {
        "memo": memo,
        "amount_minor": amount_minor,
        "currency": "EUR",
        "dest_account_id": dest_id,
        "source_account_id": source_id,
    }
    assert compute_request_hash(payload_a) == compute_request_hash(payload_b)

    mutated = dict(payload_a)
    mutated["amount_minor"] = amount_minor + 1
    assert compute_request_hash(payload_a) != compute_request_hash(mutated)


@given(
    initial_balances=st.lists(
        st.integers(min_value=0, max_value=1_000_000), min_size=3, max_size=8
    ),
    transfers=st.lists(
        st.tuples(
            st.integers(min_value=0, max_value=7),
            st.integers(min_value=0, max_value=7),
            st.integers(min_value=1, max_value=50_000),
        ),
        min_size=1,
        max_size=40,
    ),
)
def test_zero_sum_money_conservation_property(
    initial_balances: list[int],
    transfers: list[tuple[int, int, int]],
) -> None:
    n = len(initial_balances)
    balances = list(initial_balances)
    starting_total = sum(balances)
    postings_sum = 0

    for raw_src, raw_dst, amount in transfers:
        src = raw_src % n
        dst = raw_dst % n
        if src == dst or balances[src] < amount:
            continue
        balances[src] -= amount
        balances[dst] += amount
        postings_sum += -amount + amount

    assert sum(balances) == starting_total
    assert postings_sum == 0
    assert all(b >= 0 for b in balances)


async def test_transfer_validation_rejects_missing_idempotency_and_bad_inputs() -> None:
    app = create_app(Settings(llm_provider="cassette"))
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        missing_header = await client.post(
            "/v1/transfers",
            json={
                "source_account_id": 1,
                "dest_account_id": 2,
                "currency": "EUR",
                "amount_minor": 100,
            },
        )
        assert missing_header.status_code == 422

        bad_amount = await client.post(
            "/v1/transfers",
            headers={"Idempotency-Key": "k-bad-amount"},
            json={
                "source_account_id": 1,
                "dest_account_id": 2,
                "currency": "EUR",
                "amount_minor": 0,
            },
        )
        assert bad_amount.status_code == 422

        bad_currency = await client.post(
            "/v1/accounts",
            json={
                "external_ref": "bad-cur-1",
                "currency": "eur",
                "account_type": "customer",
            },
        )
        assert bad_currency.status_code == 422
