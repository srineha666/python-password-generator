import argparse
from generator.core import PasswordConfig, PasswordGenerator
from generator.entropy import calculate_entropy, classify_strength


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Cryptographically Secure Python Password Generator"
    )
    parser.add_argument("-l", "--length", type=int, default=16, help="Password length (default: 16)")
    parser.add_argument("-c", "--count", type=int, default=1, help="Number of passwords to generate")
    parser.add_argument("--no-upper", action="store_true", help="Exclude uppercase letters")
    parser.add_argument("--no-lower", action="store_true", help="Exclude lowercase letters")
    parser.add_argument("--no-digits", action="store_true", help="Exclude digits")
    parser.add_argument("--no-symbols", action="store_true", help="Exclude special symbols")
    parser.add_argument("--no-ambiguous", action="store_true", help="Exclude ambiguous characters (I, l, 1, O, 0)")
    return parser.parse_args()


def main():
    args = parse_args()
    config = PasswordConfig(
        length=args.length,
        use_upper=not args.no_upper,
        use_lower=not args.no_lower,
        use_digits=not args.no_digits,
        use_symbols=not args.no_symbols,
        exclude_ambiguous=args.no_ambiguous,
    )

    try:
        gen = PasswordGenerator(config)
    except ValueError as err:
        print(f"[Error] {err}")
        return

    entropy = calculate_entropy(config.length, gen.pool_size)
    strength = classify_strength(entropy)

    print(f"\nConfiguration : Length={config.length} | Pool Size={gen.pool_size} chars")
    print(f"Entropy Audit : {entropy} bits [{strength}]")
    print("-" * 55)
    for idx in range(1, args.count + 1):
        print(f"[{idx}] {gen.generate()}")
    print("-" * 55)


if __name__ == "__main__":
    main()
