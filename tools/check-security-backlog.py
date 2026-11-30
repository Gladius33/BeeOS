"""Guard the persistent P0 backlog against silent deletion/downgrade."""
import json
from pathlib import Path
p=Path(__file__).resolve().parents[1]/"SECURITY_BACKLOG.json"
data=json.loads(p.read_text())
assert data["schema_version"] == 1
items=data["items"]
ids=[x["id"] for x in items]
assert len(ids)==len(set(ids)), "duplicate security IDs"
assert {"P0-ISO","P0-SMP","P0-DMA","P0-REVOKE"} <= set(ids), "mandatory security obligation removed"
for item in items:
    assert item["priority"]=="P0", "security priority downgraded"
    assert item["status"] in {"open","in-progress","closed"}
    for field in ("target","blocks","requirements","acceptance"):
        assert item[field], f"missing {field} for {item['id']}"
    if item["status"]=="closed":
        assert item["evidence"], f"closure without evidence: {item['id']}"
print("Mandatory P0 security backlog: PASS (structural check, not security proof)")
