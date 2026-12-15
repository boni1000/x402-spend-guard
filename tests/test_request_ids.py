"""Request ids are (block << 32) | hash since agentgov stopped using available_primary_key(); Spring
writes uint64 values above 2**32 as JSON strings, so the gateway's row helpers turn them into ints."""
from pathlib import Path

from spend_guard.gateway import ID_CLASH
from spend_guard.spring import Spring


def test_request_rows_get_int_ids():
    big = (7_948_297 << 32) | 0x1234ABCD
    row = Spring._req([{"id": str(big), "agent": "agent1"}])
    assert row["id"] == big and isinstance(row["id"], int)
    assert Spring._req([{"id": 7}])["id"] == 7          # old sequential ids come back as numbers
    assert Spring._req([]) is None


def test_row_helper_does_not_change_the_chain_rows():
    rows = [{"id": "34144356542103552"}]
    Spring._req(rows)
    assert rows[0]["id"] == "34144356542103552"        # the auditor hashes rows as the chain returns them


def test_gateway_knows_the_contracts_clash_message():
    source = (Path(__file__).parent.parent / "contract" / "agentgov.cpp").read_text()
    assert f'"{ID_CLASH}' in source        # reworded in the contract only, the gateway would stop retrying
