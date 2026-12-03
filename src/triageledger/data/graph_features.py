"""Strictly backward-looking temporal graph & Tarjan SCC feature engine (NetworkX)."""

import time
from collections import Counter, defaultdict, deque
from typing import Any

import networkx as nx
import pandas as pd

from triageledger.data.features import FEATURE_COLUMNS, build_point_in_time_features

GRAPH_FEATURE_COLUMNS: tuple[str, ...] = (
    "closes_cycle_2_to_5_hops_7d",
    "scc_size_7d",
    "temporal_pagerank_7d",
    "two_hop_fan_out_24h",
)

ENRICHED_FEATURE_COLUMNS: tuple[str, ...] = FEATURE_COLUMNS + GRAPH_FEATURE_COLUMNS

_ONE_DAY = 86_400
_SEVEN_DAYS = 7 * _ONE_DAY


def _check_cycle_closure_bfs(
    adj: dict[int, Counter[int]],
    *,
    curr_src: int,
    curr_dst: int,
    max_depth: int = 4,
    visited_cap: int = 256,
) -> int:
    """Return 1 iff `curr_src` is reachable from `curr_dst` in 1..max_depth past hops."""
    if curr_src == curr_dst:
        return 1
    first_neighbors = adj.get(curr_dst)
    if not first_neighbors:
        return 0
    if curr_src in first_neighbors:
        return 1

    visited: set[int] = {curr_dst}
    queue: deque[tuple[int, int]] = deque()
    for nxt in first_neighbors:
        if nxt not in visited:
            visited.add(nxt)
            queue.append((nxt, 1))

    while queue and len(visited) < visited_cap:
        node, depth = queue.popleft()
        if depth >= max_depth:
            continue
        neighbors = adj.get(node)
        if not neighbors:
            continue
        for nxt in neighbors:
            if nxt == curr_src:
                return 1
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, depth + 1))
                if len(visited) >= visited_cap:
                    break
    return 0


def _compute_snapshot_scc_and_pagerank(
    adj_7d: dict[int, Counter[int]],
    edge_weights_7d: dict[tuple[int, int], float],
) -> tuple[dict[int, int], dict[int, float]]:
    """Run Tarjan SCC and weighted PageRank strictly over past 7-day edges."""
    if not adj_7d:
        return {}, {}

    graph = nx.DiGraph()
    for (u, v), weight in edge_weights_7d.items():
        if weight > 0.0:
            graph.add_edge(u, v, weight=weight)

    if graph.number_of_nodes() == 0:
        return {}, {}

    scc_size_map: dict[int, int] = {}
    for component in nx.strongly_connected_components(graph):
        comp_size = len(component)
        if comp_size >= 2:
            for node in component:
                scc_size_map[int(node)] = comp_size

    try:
        pr_raw = nx.pagerank(graph, alpha=0.85, max_iter=40, tol=1e-4, weight="weight")
        pr_map = {int(node): float(score) * 1000.0 for node, score in pr_raw.items()}
    except nx.PowerIterationFailedConvergence:
        inv = 1000.0 / max(graph.number_of_nodes(), 1)
        pr_map = {int(node): inv for node in graph.nodes()}

    return scc_size_map, pr_map


def build_temporal_graph_features(
    transactions_df: pd.DataFrame,
    *,
    snapshot_interval_hours: int = 6,
) -> pd.DataFrame:
    """Compute 4 strictly backward-looking NetworkX cycle, SCC, PageRank, and 2-hop features."""
    if transactions_df.empty:
        return pd.DataFrame(columns=pd.Index(["tx_id", *GRAPH_FEATURE_COLUMNS]))

    df = transactions_df.sort_values(
        by=["tx_ts", "tx_id"] if "tx_id" in transactions_df.columns else ["tx_ts"],
        kind="mergesort",
    ).reset_index(drop=True)

    ts_series = pd.to_datetime(df["tx_ts"], utc=True)
    ts_secs = (
        (ts_series - pd.Timestamp("1970-01-01", tz="UTC")) // pd.Timedelta(seconds=1)
    ).tolist()

    src_list = df["src_account_id"].astype(int).tolist()
    dst_list = df["dest_account_id"].astype(int).tolist()
    amt_list = df["amount_minor"].astype(int).tolist()
    tx_id_list = (
        df["tx_id"].astype(int).tolist() if "tx_id" in df.columns else list(range(1, len(df) + 1))
    )

    snapshot_step_sec = max(int(snapshot_interval_hours), 1) * 3600
    next_snapshot_ts = int(ts_secs[0]) if ts_secs else 0

    edges_7d: deque[tuple[int, int, int, float]] = deque()
    adj_7d: dict[int, Counter[int]] = defaultdict(Counter)
    edge_weights_7d: dict[tuple[int, int], float] = defaultdict(float)

    edges_24h: deque[tuple[int, int, int]] = deque()
    adj_24h: dict[int, Counter[int]] = defaultdict(Counter)

    scc_size_map: dict[int, int] = {}
    pr_map: dict[int, float] = {}
    rows: list[dict[str, Any]] = []

    for i in range(len(df)):
        ts = int(ts_secs[i])
        src = src_list[i]
        dst = dst_list[i]
        amt_eur = max(float(amt_list[i]) / 100.0, 1.0)

        cutoff_7d = ts - _SEVEN_DAYS
        while edges_7d and edges_7d[0][0] < cutoff_7d:
            _, u, v, w = edges_7d.popleft()
            cnt = adj_7d[u]
            cnt[v] -= 1
            if cnt[v] <= 0:
                del cnt[v]
                if not cnt:
                    del adj_7d[u]
            new_w = edge_weights_7d[(u, v)] - w
            if new_w <= 1e-6 or (u not in adj_7d) or (v not in adj_7d[u]):
                edge_weights_7d.pop((u, v), None)
            else:
                edge_weights_7d[(u, v)] = new_w

        cutoff_24h = ts - _ONE_DAY
        while edges_24h and edges_24h[0][0] < cutoff_24h:
            _, u, v = edges_24h.popleft()
            cnt24 = adj_24h[u]
            cnt24[v] -= 1
            if cnt24[v] <= 0:
                del cnt24[v]
                if not cnt24:
                    del adj_24h[u]

        if ts >= next_snapshot_ts:
            scc_size_map, pr_map = _compute_snapshot_scc_and_pagerank(adj_7d, edge_weights_7d)
            while next_snapshot_ts <= ts:
                next_snapshot_ts += snapshot_step_sec

        closes_cycle = _check_cycle_closure_bfs(adj_7d, curr_src=src, curr_dst=dst)
        scc_size = max(scc_size_map.get(src, 1), scc_size_map.get(dst, 1))
        temporal_pr = max(pr_map.get(src, 0.0), pr_map.get(dst, 0.0))

        hop1 = set(adj_24h.get(src, {}).keys())
        hop2: set[int] = set()
        for mid in hop1:
            if mid in adj_24h:
                hop2.update(adj_24h[mid].keys())
        two_hop_fan_out = len((hop1 | hop2) - {src})

        rows.append(
            {
                "tx_id": tx_id_list[i],
                "closes_cycle_2_to_5_hops_7d": closes_cycle,
                "scc_size_7d": scc_size,
                "temporal_pagerank_7d": round(temporal_pr, 6),
                "two_hop_fan_out_24h": two_hop_fan_out,
            }
        )

        # Insert current edge AFTER computing features (zero future leakage).
        edges_7d.append((ts, src, dst, amt_eur))
        adj_7d[src][dst] += 1
        edge_weights_7d[(src, dst)] += amt_eur

        edges_24h.append((ts, src, dst))
        adj_24h[src][dst] += 1

    return pd.DataFrame(rows)


def build_enriched_features(
    transactions_df: pd.DataFrame,
    *,
    snapshot_interval_hours: int = 6,
) -> tuple[pd.DataFrame, float]:
    """Build combined 23-feature (19 PIT + 4 NetworkX Graph) DataFrame and return elapsed secs."""
    t0 = time.perf_counter()
    pit_df = build_point_in_time_features(transactions_df)
    graph_df = build_temporal_graph_features(
        transactions_df,
        snapshot_interval_hours=snapshot_interval_hours,
    )
    if pit_df.empty:
        return pit_df, round(time.perf_counter() - t0, 3)

    merged = pit_df.merge(graph_df, on="tx_id", how="left", sort=False)
    for col in GRAPH_FEATURE_COLUMNS:
        merged[col] = merged[col].fillna(0)
    elapsed_s = round(time.perf_counter() - t0, 3)
    return merged, elapsed_s
