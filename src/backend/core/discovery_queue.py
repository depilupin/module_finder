from __future__ import annotations

from collections import defaultdict, deque
from typing import Any
from urllib.parse import urlparse


DISCOVER = "DISCOVER"
DOWNLOAD = "DOWNLOAD"
ANALYZE = "ANALYZE"
EXTRACT_REFS = "EXTRACT_REFS"
COMPLETE = "COMPLETE"
FAILED = "FAILED"


class DiscoveryQueue:
    """A minimal global discovery graph that deduplicates resources and tracks state.

    The queue keeps one record per resource and supports the phased lifecycle from
    DISCOVER -> DOWNLOAD -> ANALYZE -> EXTRACT_REFS -> COMPLETE. Re-adding an
    already seen resource is ignored unless a caller explicitly forces a reset.
    """

    VALID_STATES = {DISCOVER, DOWNLOAD, ANALYZE, EXTRACT_REFS, COMPLETE, FAILED}

    def __init__(self):
        self._resources: dict[str, dict[str, Any]] = {}
        self._order: deque[str] = deque()
        self._refs: dict[str, set[str]] = defaultdict(set)

    @staticmethod
    def _normalise_resource(resource: str) -> str:
        if resource is None:
            return ""
        value = str(resource).strip()
        if not value:
            return ""
        parsed = urlparse(value)
        if parsed.scheme and parsed.netloc:
            return value.rstrip("/")
        return value.rstrip("/")

    def __contains__(self, resource: str) -> bool:
        return self._normalise_resource(resource) in self._resources

    def __len__(self) -> int:
        return len(self._resources)

    def _ensure_resource(self, resource: str, *, state: str = DISCOVER, metadata: dict[str, Any] | None = None) -> str:
        key = self._normalise_resource(resource)
        if not key:
            raise ValueError("resource must be a non-empty string")

        if key not in self._resources:
            self._resources[key] = {
                "state": state,
                "metadata": dict(metadata or {}),
                "created_at": len(self._resources),
            }
            self._order.append(key)
        return key

    def enqueue(self, resource: str, *, state: str = DISCOVER, metadata: dict[str, Any] | None = None) -> bool:
        """Queue a resource if it has not already been seen. Returns True when the resource is new."""
        key = self._normalise_resource(resource)
        if not key:
            return False
        if key in self._resources:
            return False
        self._resources[key] = {
            "state": state,
            "metadata": dict(metadata or {}),
            "created_at": len(self._resources),
        }
        self._order.append(key)
        return True

    def add(self, resource: str, *, state: str = DISCOVER, metadata: dict[str, Any] | None = None) -> bool:
        return self.enqueue(resource, state=state, metadata=metadata)

    def push(self, resource: str, *, state: str = DISCOVER, metadata: dict[str, Any] | None = None) -> bool:
        return self.enqueue(resource, state=state, metadata=metadata)

    def mark(self, resource: str, state: str, **metadata: Any) -> dict[str, Any]:
        key = self._ensure_resource(resource, state=state, metadata=metadata)
        self._resources[key]["state"] = state
        self._resources[key]["metadata"].update(metadata)
        return self._resources[key]

    def set_state(self, resource: str, state: str, **metadata: Any) -> dict[str, Any]:
        if state not in self.VALID_STATES:
            raise ValueError(f"Unsupported state: {state}")
        return self.mark(resource, state, **metadata)

    def is_seen(self, resource: str) -> bool:
        return self._normalise_resource(resource) in self._resources

    def already_enqueued(self, resource: str) -> bool:
        return self.is_seen(resource)

    def get(self, resource: str) -> dict[str, Any] | None:
        key = self._normalise_resource(resource)
        return self._resources.get(key)

    def pending(self) -> list[str]:
        return [key for key in self._order if self._resources[key]["state"] not in {COMPLETE, FAILED}]

    def next(self) -> str | None:
        for key in list(self._order):
            if self._resources[key]["state"] not in {COMPLETE, FAILED}:
                self._resources[key]["state"] = DOWNLOAD if self._resources[key]["state"] == DISCOVER else self._resources[key]["state"]
                return key
        return None

    def pop(self) -> str | None:
        return self.next()

    def record_reference(self, source: str, target: str) -> None:
        src = self._ensure_resource(source, state=DISCOVER)
        dst = self._ensure_resource(target, state=DISCOVER)
        self._refs[src].add(dst)

    def get_references(self, resource: str) -> set[str]:
        key = self._normalise_resource(resource)
        return set(self._refs.get(key, set()))

    def complete(self, resource: str, **metadata: Any) -> dict[str, Any]:
        return self.mark(resource, COMPLETE, **metadata)

    def fail(self, resource: str, **metadata: Any) -> dict[str, Any]:
        return self.mark(resource, FAILED, **metadata)

    def stats(self) -> dict[str, int]:
        counts = {state: 0 for state in self.VALID_STATES}
        for item in self._resources.values():
            counts[item["state"]] = counts.get(item["state"], 0) + 1
        return counts

    def clear(self) -> None:
        self._resources.clear()
        self._order.clear()
        self._refs.clear()


__all__ = [
    "DISCOVER",
    "DOWNLOAD",
    "ANALYZE",
    "EXTRACT_REFS",
    "COMPLETE",
    "FAILED",
    "DiscoveryQueue",
]
