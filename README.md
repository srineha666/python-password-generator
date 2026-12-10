# Python Password Generator

A configurable, security-focused CLI utility for generating high-entropy credentials using cryptographically secure randomization (`secrets`) and algorithmic character-set enforcement.

## Key Features
- **CSPRNG Security:** Uses Python's `secrets` module rather than standard pseudorandom generators (`random`) to prevent seed-prediction attacks.
- **Guaranteed Rule Enforcement:** Ensures every generated credential contains at least one character from each enabled character class, followed by a Fisher-Yates shuffle.
- **Entropy Analysis:** Computes exact bit-level entropy ($E = L \times \log_2(R)$) and evaluates password strength.
- **Customizable Rules:** Toggle uppercase, lowercase, digits, symbols, batch counts, and ambiguous character filtering (`I`, `l`, `1`, `O`, `0`).

## Project Structure
```text
python-password-generator/
├── generator/
│   ├── __init__.py
│   ├── core.py
│   └── entropy.py
└── cli.py
