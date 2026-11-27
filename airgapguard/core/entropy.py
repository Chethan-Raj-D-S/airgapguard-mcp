"""Shannon entropy calculation engine for detecting raw passwords and unformatted API keys."""
from __future__ import annotations

import math
import re
from typing import List, Tuple

from airgapguard.core.models import EntropyMatch


def calculate_shannon_entropy(text: str) -> float:
    """Calculates the Shannon entropy (bits per character) of a string."""
    if not text:
        return 0.0

    length = len(text)
    freq: dict[str, int] = {}
    for char in text:
        freq[char] = freq.get(char, 0) + 1

    entropy = 0.0
    for count in freq.values():
        p = count / length
        entropy -= p * math.log2(p)

    return round(entropy, 3)


class EntropyScanner:
    """Scans text for high-entropy strings likely representing cryptographic tokens or passwords."""

    def __init__(self, min_length: int = 16, threshold: float = 4.3):
        self.min_length = min_length
        self.threshold = threshold
        # Token pattern: non-whitespace chunks of at least min_length characters
        self.token_pattern = re.compile(r"[A-Za-z0-9_\-\.\$\/\+\#\!\@\^\&\*\=\~]{16,}")

    def scan(self, text: str) -> List[EntropyMatch]:
        """Finds all tokens exceeding the entropy threshold."""
        matches: List[EntropyMatch] = []
        lines = text.splitlines()

        for line_no, line in enumerate(lines, start=1):
            for match in self.token_pattern.finditer(line):
                token = match.group(0)
                # Ignore common programmatic false positives
                if token.startswith("http://") or token.startswith("https://"):
                    continue
                if all(c.isdigit() for c in token):
                    continue  # Ignore long numbers

                ent = calculate_shannon_entropy(token)
                if ent >= self.threshold:
                    preview = token[:4] + "*" * (len(token) - 8) + token[-4:] if len(token) > 8 else "****"
                    matches.append(
                        EntropyMatch(
                            token=token,
                            token_preview=preview,
                            entropy_score=ent,
                            threshold=self.threshold,
                            line_number=line_no,
                        )
                    )

        return matches
