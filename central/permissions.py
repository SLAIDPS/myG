from __future__ import annotations


ROLE_PAGES = {
    "admin": {"P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8", "P9"},
    "security_user": {"P1", "P2", "P3", "P10"},
}

ROLE_ACTIONS = {
    "admin": {
        "A1", "A2", "A3", "A4", "A5", "A6", "A7", "A8", "A10",
        "L1", "L2", "L3", "L4",
        "C1", "C2", "C3", "C4", "C5", "C6",
        "F1", "F2", "F3", "F4", "F5",
        "U1", "U2", "U3", "U4", "U5",
        "T1", "M1", "M2", "N1",
    },
    "security_user": {"A1", "A2", "A3", "A4", "A9", "A10", "L1", "L2"},
}


def pages_for_role(role: str) -> list[str]:
    return sorted(ROLE_PAGES.get(role, set()))


def actions_for_role(role: str) -> list[str]:
    return sorted(ROLE_ACTIONS.get(role, set()))


def has_permission(role: str, permission: str) -> bool:
    if permission.startswith("P"):
        return permission in ROLE_PAGES.get(role, set())
    return permission in ROLE_ACTIONS.get(role, set())
