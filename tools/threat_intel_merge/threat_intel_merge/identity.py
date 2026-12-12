from __future__ import annotations

from dataclasses import dataclass, field
from itertools import combinations

from .models import SourceEvent
from .normalization import (
    compact_text,
    jaccard,
    normalize_indicator_type,
    normalize_text,
    text_similarity,
)

DEFAULT_IDENTITY_WINDOW_SECONDS = 14 * 24 * 60 * 60
DEFAULT_TITLE_THRESHOLD = 0.92
DEFAULT_JACCARD_THRESHOLD = 0.34
STRONG_INDICATOR_TYPES = {
    "md5",
    "sha1",
    "sha224",
    "sha256",
    "sha384",
    "sha512",
    "cve",
}


@dataclass
class IdentityCluster:
    events: list[SourceEvent] = field(default_factory=list)


class IdentityClusterer:
    """Cluster source records that describe the same incident.

    Blocking keeps pair comparison bounded by shared identity tokens.
    The final predicate is conservative: a shared generic indicator alone
    never merges two unrelated campaigns.
    """

    def __init__(
        self,
        *,
        window_seconds: float = DEFAULT_IDENTITY_WINDOW_SECONDS,
        title_threshold: float = DEFAULT_TITLE_THRESHOLD,
        jaccard_threshold: float = DEFAULT_JACCARD_THRESHOLD,
        max_block_pairs: int = 4096,
    ) -> None:
        self.window_seconds = float(window_seconds)
        self.title_threshold = float(title_threshold)
        self.jaccard_threshold = float(jaccard_threshold)
        self.max_block_pairs = int(max_block_pairs)

    def cluster(self, events: list[SourceEvent]) -> list[IdentityCluster]:
        ordered = [event for _, event in sorted(
            enumerate(events),
            key=lambda item: self._sort_key(item[1]),
        )]
        count = len(ordered)
        if count == 0:
            return []

        parent = list(range(count))
        size = [1] * count

        def find(index: int) -> int:
            while parent[index] != index:
                parent[index] = parent[parent[index]]
                index = parent[index]
            return index

        def union(left: int, right: int) -> None:
            left_root = find(left)
            right_root = find(right)
            if left_root == right_root:
                return
            if size[left_root] < size[right_root]:
                left_root, right_root = right_root, left_root
            parent[right_root] = left_root
            size[left_root] += size[right_root]

        blocks: dict[str, list[int]] = {}
        for index, event in enumerate(ordered):
            for token in self._block_tokens(event):
                blocks.setdefault(token, []).append(index)

        candidate_pairs: set[tuple[int, int]] = set()
        for token, indices in blocks.items():
            if len(indices) < 2:
                continue
            pair_count = len(indices) * (len(indices) - 1) // 2
            if pair_count > self.max_block_pairs and not self._high_specificity_block(token):
                continue
            for left_index, right_index in combinations(indices, 2):
                candidate_pairs.add((min(left_index, right_index), max(left_index, right_index)))

        for left_index, right_index in candidate_pairs:
            if self.same_event(ordered[left_index], ordered[right_index]):
                union(left_index, right_index)

        groups: dict[int, list[SourceEvent]] = {}
        for index, event in enumerate(ordered):
            groups.setdefault(find(index), []).append(event)
        return [IdentityCluster(events=group) for group in groups.values()]

    def same_event(self, left: SourceEvent, right: SourceEvent) -> bool:
        if left is right:
            return True

        if left.event_uuid and right.event_uuid:
            if left.event_uuid.strip().lower() == right.event_uuid.strip().lower():
                return True

        if (
            left.external_id
            and right.external_id
            and left.source_id == right.source_id
            and left.external_id.strip() == right.external_id.strip()
        ):
            return True

        if not self._time_compatible(left, right):
            return False

        left_fingerprints = left.fingerprint_set
        right_fingerprints = right.fingerprint_set
        shared = left_fingerprints.intersection(right_fingerprints)
        shared_strong = {
            fingerprint
            for fingerprint in shared
            if self._is_strong_fingerprint(fingerprint)
        }
        types_compatible = self._types_compatible(left.event_type, right.event_type)

        if shared_strong and types_compatible:
            return True

        title_score = text_similarity(left.title, right.title)
        if title_score >= self.title_threshold and (shared or types_compatible):
            return True

        overlap = jaccard(left_fingerprints, right_fingerprints)
        if len(shared) >= 2 and overlap >= self.jaccard_threshold and types_compatible:
            return True
        if shared and overlap >= 0.80 and types_compatible:
            return True
        return False

    def matches_any(self, cluster_events: list[SourceEvent], candidate: SourceEvent) -> bool:
        return any(self.same_event(event, candidate) for event in cluster_events)

    @staticmethod
    def choose_anchor(events: list[SourceEvent]) -> SourceEvent:
        return max(
            events,
            key=lambda event: (
                len(
                    {
                        fingerprint
                        for fingerprint in event.fingerprint_set
                        if IdentityClusterer._is_strong_fingerprint(fingerprint)
                    }
                ),
                len(event.indicators),
                event.source_reliability * event.confidence,
                event.observed_at,
            ),
        )

    def _time_compatible(self, left: SourceEvent, right: SourceEvent) -> bool:
        return abs(float(left.observed_at) - float(right.observed_at)) <= self.window_seconds

    @staticmethod
    def _types_compatible(left_type: str, right_type: str) -> bool:
        left_normalized = normalize_indicator_type(left_type)
        right_normalized = normalize_indicator_type(right_type)
        if left_normalized == "unknown" or right_normalized == "unknown":
            return True
        return (
            left_normalized == right_normalized
            or left_normalized in right_normalized
            or right_normalized in left_normalized
        )

    @staticmethod
    def _is_strong_fingerprint(fingerprint: str) -> bool:
        indicator_type = fingerprint.split(":", 1)[0]
        return indicator_type in STRONG_INDICATOR_TYPES

    @staticmethod
    def _high_specificity_block(token: str) -> bool:
        return token.startswith("uuid:") or token.startswith("source-external:") or (
            token.startswith("ioc:")
            and IdentityClusterer._is_strong_fingerprint(token.removeprefix("ioc:"))
        )

    @staticmethod
    def _block_tokens(event: SourceEvent) -> list[str]:
        tokens: list[str] = []
        if event.event_uuid:
            tokens.append(f"uuid:{event.event_uuid.strip().lower()}")
        if event.external_id:
            tokens.append(
                "source-external:"
                f"{event.source_id}:{event.external_id.strip()}"
            )
        title_key = compact_text(event.title)
        if title_key:
            tokens.append(f"title:{title_key}")
        for fingerprint in sorted(event.fingerprint_set):
            tokens.append(f"ioc:{fingerprint}")
        return tokens

    @staticmethod
    def _sort_key(event: SourceEvent) -> tuple[float, str, str, str]:
        return (
            float(event.observed_at),
            event.source_id,
            event.external_id or "",
            normalize_text(event.title),
        )
