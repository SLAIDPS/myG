from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from central.permissions import has_permission, pages_for_role


def test_admin_pages_and_actions():
    assert set(pages_for_role("admin")) == {"P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8", "P9"}
    assert has_permission("admin", "C6")
    assert has_permission("admin", "U5")
    assert has_permission("admin", "T1")


def test_security_user_pages_and_actions():
    assert set(pages_for_role("security_user")) == {"P1", "P2", "P3", "P10"}
    assert has_permission("security_user", "L1")
    assert has_permission("security_user", "L2")
    assert not has_permission("security_user", "C1")
    assert not has_permission("security_user", "T1")
