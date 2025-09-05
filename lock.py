import re
from collections import Counter
from math import log2
import unicodedata
from typing import Tuple, List, Set

BREACHED_PASSWORDS: Set[str] = {
    "123456", "password", "qwerty", "abc123", "letmein",
    "password1", "admin", "welcome", "iloveyou", "123456789",
    "12345678", "football", "1234567890", "1234567", "princess",
    "1234", "login", "welcome", "solo", "abc", "admin", "121212",
    "flower", "passw0rd", "dragon", "sunshine", "master", "hottie",
    "loveme", "zaq1zaq1", "password123", "test", "123qwe"
}

COMMON_PATTERNS: List[str] = [
    r'(.)\1{2,}',
    r'(01|12|23|34|45|56|67|78|89|90){3,}',
    r'(ab|bc|cd|de|ef|fg|gh|hi|ij|jk|kl|lm|mn|no|op|pq|qr|rs|st|tu|uv|vw|wx|xy|yz){3,}',
]

STRENGTH_THRESHOLDS = {
    'very_strong': 8.0,
    'strong': 6.0,
    'moderate': 4.0,
    'weak': 2.0
}

def calculate_entropy(password: str) -> float:
    if not password:
        return 0.0
    char_counts = Counter(password)
    total_chars = len(password)
    entropy = 0.0
    for count in char_counts.values():
        probability = count / total_chars
        entropy -= probability * log2(probability)
    return entropy

def estimate_charset_size(password: str) -> int:
    charset_size = 0
    if any(c.islower() for c in password):
        charset_size += 26
    if any(c.isupper() for c in password):
        charset_size += 26
    if any(c.isdigit() for c in password):
        charset_size += 10
    if any(not c.isalnum() for c in password):
        special_chars = set(c for c in password if not c.isalnum())
        charset_size += len(special_chars) * 2
    return max(charset_size, 1)

def calculate_theoretical_entropy(password: str) -> float:
    charset_size = estimate_charset_size(password)
    return len(password) * log2(charset_size) if charset_size > 1 else 0

def has_keyboard_pattern(password: str) -> bool:
    keyboard_layouts = [
        "qwertyuiop", "asdfghjkl", "zxcvbnm",
        "1234567890", "!@#$%^&*()", "qaz", "wsx",
        "edc", "rfv", "tgb", "yhn", "ujm", "ik",
        "ol", "p", "147", "258", "369", "159", "357"
    ]
    lower_pass = password.lower()
    for layout in keyboard_layouts:
        for i in range(len(layout) - 2):
            sequence = layout[i:i+3]
            if sequence in lower_pass or sequence[::-1] in lower_pass:
                return True
        for i in range(len(layout) - 3):
            sequence = layout[i:i+4]
            if sequence in lower_pass or sequence[::-1] in lower_pass:
                return True
    return False

def has_common_patterns(password: str) -> bool:
    lower_pass = password.lower()
    for pattern in COMMON_PATTERNS:
        if re.search(pattern, lower_pass):
            return True
    return False

def has_dictionary_words(password: str) -> bool:
    common_words = {
        "password", "admin", "user", "login", "welcome", "master",
        "secret", "dragon", "monkey", "letmein", "love", "sex",
        "god", "money", "princess", "summer", "football", "shadow",
        "superman", "michael", "nicole", "family", "jesus", "sunshine"
    }
    lower_pass = password.lower()
    for word in common_words:
        if word in lower_pass and len(word) >= 4:
            return True
    return False

def has_personal_info_patterns(password: str) -> bool:
    if re.search(r'(19|20)\d{2}', password):
        return True
    if re.search(r'\d{3}-?\d{3}-?\d{4}', password):
        return True
    name_patterns = [
        r'john\d+', r'mike\d+', r'sarah\d+', r'admin\d+',
        r'\d+john', r'\d+mike', r'\d+sarah', r'\d+admin'
    ]
    lower_pass = password.lower()
    for pattern in name_patterns:
        if re.search(pattern, lower_pass):
            return True
    return False

def has_class_diversity(password: str) -> int:
    return sum([
        any(c.islower() for c in password),
        any(c.isupper() for c in password),
        any(c.isdigit() for c in password),
        any(not c.isalnum() for c in password)
    ])

def is_in_breach_list(password: str) -> bool:
    return password.lower() in BREACHED_PASSWORDS

def get_length_score(password: str) -> float:
    length = len(password)
    if length < 6:
        return 0
    elif length < 8:
        return 1
    elif length < 12:
        return 3
    elif length < 16:
        return 5
    return 6

def evaluate_password(password: str) -> Tuple[bool, float, List[str]]:
    if not password:
        return False, 0.0, ["Password cannot be empty"]
    score = 0.0
    feedback = []
    length_score = get_length_score(password)
    score += length_score
    if len(password) < 8:
        feedback.append("Password should be at least 8 characters long")
    elif len(password) >= 12:
        feedback.append("Good length")
    diversity_score = has_class_diversity(password)
    score += diversity_score
    if diversity_score < 3:
        feedback.append("Add more character types (uppercase, lowercase, numbers, symbols)")
    else:
        feedback.append("Good character diversity")
    actual_entropy = calculate_entropy(password)
    theoretical_entropy = calculate_theoretical_entropy(password)
    entropy_score = min(actual_entropy, theoretical_entropy) / 3.5
    score += entropy_score
    if actual_entropy < 3.0:
        feedback.append("Password is too predictable")
    penalties = []
    if has_keyboard_pattern(password):
        score -= 4
        penalties.append("Contains keyboard patterns")
    if has_common_patterns(password):
        score -= 3
        penalties.append("Contains common patterns (repeated chars, sequences)")
    if has_dictionary_words(password):
        score -= 2
        penalties.append("Contains dictionary words")
    if has_personal_info_patterns(password):
        score -= 2
        penalties.append("May contain personal information")
    if is_in_breach_list(password):
        score -= 8
        penalties.append("Password found in breach databases!")
    feedback.extend(penalties)
    if score >= STRENGTH_THRESHOLDS['very_strong']:
        is_strong = True
    elif score >= STRENGTH_THRESHOLDS['strong']:
        is_strong = True
    elif score >= STRENGTH_THRESHOLDS['moderate']:
        is_strong = False
        feedback.append("Consider making the password stronger")
    elif score >= STRENGTH_THRESHOLDS['weak']:
        is_strong = False
        feedback.append("Password is weak - please improve")
    else:
        is_strong = False
        feedback.append("Password is very weak - major improvements needed")
    if not feedback:
        feedback.append("Password looks good!")
    return is_strong, round(score, 2), feedback

def is_valid_password(password: str) -> bool:
    is_strong, _, _ = evaluate_password(password)
    return is_strong

def get_password_suggestions() -> List[str]:
    return [
        "Use a mix of uppercase and lowercase letters",
        "Include numbers and special characters",
        "Make it at least 12 characters long",
        "Avoid keyboard patterns (qwerty, 123456, etc.)",
        "Don't use dictionary words or personal information",
        "Consider using a passphrase with random words",
        "Use a password manager to generate and store passwords",
        "Never reuse passwords across different accounts",
        "Avoid substituting numbers for letters (p@ssw0rd)",
        "Test your password with multiple strength checkers"
    ]

def display_detailed_analysis(password: str) -> None:
    print(f"\n{'='*60}")
    print("DETAILED TECHNICAL ANALYSIS")
    print(f"{'='*60}")
    print(f"Length: {len(password)} characters")
    print(f"Character classes: {has_class_diversity(password)}/4")
    print(f"Estimated charset size: {estimate_charset_size(password)}")
    actual_entropy = calculate_entropy(password)
    theoretical_entropy = calculate_theoretical_entropy(password)
    print(f"Actual entropy: {actual_entropy:.2f} bits")
    print(f"Theoretical entropy: {theoretical_entropy:.2f} bits")
    print(f"Entropy efficiency: {(actual_entropy/theoretical_entropy*100) if theoretical_entropy > 0 else 0:.1f}%")
    print(f"\nPattern Analysis:")
    print(f"  Keyboard patterns: {'Yes' if has_keyboard_pattern(password) else 'No'}")
    print(f"  Common patterns: {'Yes' if has_common_patterns(password) else 'No'}")
    print(f"  Dictionary words: {'Yes' if has_dictionary_words(password) else 'No'}")
    print(f"  Personal info patterns: {'Yes' if has_personal_info_patterns(password) else 'No'}")
    print(f"  Found in breaches: {'Yes' if is_in_breach_list(password) else 'No'}")

def main() -> None:
    print("🔐 Enhanced Smart Password Checker")
    print("=" * 40)
    print("Advanced password security analysis tool")
    print("Features: Entropy analysis, pattern detection, breach checking")
    while True:
        print("\n" + "="*50)
        print("OPTIONS MENU")
        print("="*50)
        print("1. Check password strength")
        print("2. Get password creation tips")
        print("3. Detailed technical analysis")
        print("4. Quit")
        choice = input("\nChoose option (1-4): ").strip()
        if choice == "1":
            pwd = input("\nEnter password to check: ")
            if not pwd:
                print("Please enter a password.")
                continue
            is_strong, score, feedback = evaluate_password(pwd)
            print(f"\n{'='*50}")
            print("PASSWORD STRENGTH ANALYSIS")
            print(f"{'='*50}")
            print(f"Password: {'*' * len(pwd)} ({len(pwd)} characters)")
            print(f"Overall Score: {score}/10")
            print(f"Entropy: {calculate_entropy(pwd):.2f} bits")
            if score >= STRENGTH_THRESHOLDS['very_strong']:
                print("🟢 VERY STRONG PASSWORD")
            elif score >= STRENGTH_THRESHOLDS['strong']:
                print("✅ STRONG PASSWORD")
            elif score >= STRENGTH_THRESHOLDS['moderate']:
                print("🟡 MODERATE PASSWORD")
            elif score >= STRENGTH_THRESHOLDS['weak']:
                print("🟠 WEAK PASSWORD")
            else:
                print("🔴 VERY WEAK PASSWORD")
            print("\nDetailed Feedback:")
            for i, msg in enumerate(feedback, 1):
                print(f"  {i}. {msg}")
        elif choice == "2":
            print(f"\n{'='*50}")
            print("PASSWORD CREATION GUIDELINES")
            print(f"{'='*50}")
            for i, tip in enumerate(get_password_suggestions(), 1):
                print(f"  {i:2d}. {tip}")
        elif choice == "3":
            pwd = input("\nEnter password for technical analysis: ")
            if not pwd:
                print("Please enter a password.")
                continue
            display_detailed_analysis(pwd)
        elif choice == "4":
            print("\n" + "="*50)
            print("Thank you for using Enhanced Password Checker!")
            print("Stay secure! 🔒")
            print("="*50)
            break
        else:
            print("❌ Invalid choice. Please enter a number between 1-4.")

if __name__ == "__main__":
    main()