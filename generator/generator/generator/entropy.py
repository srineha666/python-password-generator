import math


def calculate_entropy(length: int, pool_size: int) -> float:
    """Calculates password entropy in bits: E = L * log2(R)."""
    if length <= 0 or pool_size <= 0:
        return 0.0
    return round(length * math.log2(pool_size), 2)


def classify_strength(entropy_bits: float) -> str:
    if entropy_bits < 40:
        return "Weak"
    if entropy_bits < 60:
        return "Moderate"
    if entropy_bits < 80:
        return "Strong"
    return "Very Strong (Cryptographic Grade)"
