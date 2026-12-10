import secrets
import string
from dataclasses import dataclass


AMBIGUOUS_CHARS = "Il1O0"


@dataclass
class PasswordConfig:
    length: int = 16
    use_upper: bool = True
    use_lower: bool = True
    use_digits: bool = True
    use_symbols: bool = True
    exclude_ambiguous: bool = False


class PasswordGenerator:
    """Generates cryptographically secure passwords with guaranteed character diversity."""

    def __init__(self, config: PasswordConfig):
        self.config = config
        self.pools = self._build_character_pools()

    def _build_character_pools(self) -> list[str]:
        pools = []
        mapping = [
            (self.config.use_upper, string.ascii_uppercase),
            (self.config.use_lower, string.ascii_lowercase),
            (self.config.use_digits, string.digits),
            (self.config.use_symbols, "!@#$%^&*()-_=+[]{}|;:,.<>?"),
        ]

        for enabled, chars in mapping:
            if enabled:
                if self.config.exclude_ambiguous:
                    chars = "".join(c for c in chars if c not in AMBIGUOUS_CHARS)
                if chars:
                    pools.append(chars)

        if not pools:
            raise ValueError("At least one character set must be enabled.")
        if self.config.length < len(pools):
            raise ValueError(
                f"Password length ({self.config.length}) must be at least "
                f"{len(pools)} to satisfy all selected character rules."
            )
        return pools

    @property
    def pool_size(self) -> int:
        return sum(len(pool) for pool in self.pools)

    def generate(self) -> str:
        # Guarantee at least one character from each enabled character set
        password_chars = [secrets.choice(pool) for pool in self.pools]

        # Fill remaining length from combined character pool
        combined_pool = "".join(self.pools)
        remaining = self.config.length - len(password_chars)
        password_chars.extend(secrets.choice(combined_pool) for _ in range(remaining))

        # Cryptographically secure Fisher-Yates shuffle
        for i in range(len(password_chars) - 1, 0, -1):
            j = secrets.randbelow(i + 1)
            password_chars[i], password_chars[j] = password_chars[j], password_chars[i]

        return "".join(password_chars)
