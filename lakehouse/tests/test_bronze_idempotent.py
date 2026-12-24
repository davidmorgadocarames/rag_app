"""Bronze Delta tables are append-only, but a payload whose sha256 is unchanged from the
latest known row for the same URL must NEVER create a new row -- only a genuine upstream
change does. Local filesystem Delta path, no network, no S3."""

from __future__ import annotations

from pathlib import Path

from deltalake import DeltaTable
from lakehouse.bronze import append_bronze
from lakehouse.fetchers import FetchedPayload


def test_fetching_the_same_payload_twice_yields_one_row(tmp_path: Path) -> None:
    table_uri = str(tmp_path / "bronze_cwe")
    payload = FetchedPayload(
        source_id="cwe", url="https://example.invalid/cwe.zip", payload=b"same bytes"
    )

    first = append_bronze(table_uri, [payload])
    second = append_bronze(table_uri, [payload])

    assert first == 1
    assert second == 0  # unchanged sha256 -> no new row
    dt = DeltaTable(table_uri)
    assert dt.to_pyarrow_table().num_rows == 1


def test_a_changed_payload_yields_a_second_row_with_a_new_sha256(tmp_path: Path) -> None:
    table_uri = str(tmp_path / "bronze_cwe")
    url = "https://example.invalid/cwe.zip"
    first_payload = FetchedPayload(source_id="cwe", url=url, payload=b"version one")
    second_payload = FetchedPayload(
        source_id="cwe", url=url, payload=b"version two -- upstream changed"
    )

    appended_first = append_bronze(table_uri, [first_payload])
    appended_second = append_bronze(table_uri, [second_payload])

    assert appended_first == 1
    assert appended_second == 1
    dt = DeltaTable(table_uri)
    table = dt.to_pyarrow_table()
    assert table.num_rows == 2
    shas = set(table.column("sha256").to_pylist())
    assert len(shas) == 2  # two distinct sha256 values, one per version


def test_two_different_urls_never_interfere_with_each_others_idempotency(tmp_path: Path) -> None:
    table_uri = str(tmp_path / "bronze_mixed")
    payload_a = FetchedPayload(source_id="capec", url="https://example.invalid/a.xml", payload=b"a")
    payload_b = FetchedPayload(source_id="capec", url="https://example.invalid/b.xml", payload=b"b")

    appended_first = append_bronze(table_uri, [payload_a, payload_b])
    appended_second = append_bronze(table_uri, [payload_a, payload_b])

    assert appended_first == 2
    assert appended_second == 0
    dt = DeltaTable(table_uri)
    assert dt.to_pyarrow_table().num_rows == 2


def test_no_payloads_is_a_no_op_not_an_error(tmp_path: Path) -> None:
    table_uri = str(tmp_path / "bronze_empty")
    assert append_bronze(table_uri, []) == 0
