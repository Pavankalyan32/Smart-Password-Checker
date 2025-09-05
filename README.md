# 🔐 Enhanced Smart Password Checker

An advanced Python-based password analysis tool that goes beyond simple length checks.  
It evaluates password **entropy, patterns, diversity, and breach history** to provide a comprehensive security assessment.  

---

## 🚀 Features

- **Strength Evaluation**  
  Scores passwords on length, entropy, diversity, and complexity.  

- **Entropy Analysis**  
  - Shannon entropy calculation  
  - Theoretical entropy estimation  
  - Efficiency percentage (actual vs theoretical)  

- **Pattern Detection**  
  - Keyboard sequences (`qwerty`, `123456`)  
  - Repeated characters (`aaa111`)  
  - Common sequences (`abcd`, `1234`)  
  - Dictionary word detection (`password`, `admin`)  
  - Personal info patterns (years, phone-like numbers, names)  

- **Breach Check**  
  - Cross-check against a set of common breached passwords  

- **Feedback & Suggestions**  
  - Clear guidance to strengthen weak passwords  
  - List of best practices for password creation  

- **Detailed Technical Analysis**  
  - Shows entropy values, character class diversity, charset size, and efficiency  

- **Interactive CLI Menu**  
  1. Check password strength  
  2. Get password creation tips  
  3. Detailed technical analysis  
  4. Quit  

---

## 📂 Project Structure

```
enhanced-password-checker/
│── password_checker.py    # Main script
│── README.md              # Documentation
```

---

## ⚙️ Installation

1. **Clone the repository**
   ```bash
   git clone https://github.com/your-username/enhanced-password-checker.git
   cd enhanced-password-checker
   ```

2. **Run the script** (Python 3.7+)
   ```bash
   python password_checker.py
   ```

---

## 📖 Usage

When you run the tool, you will see the **options menu**:

```
🔐 Enhanced Smart Password Checker
========================================
Advanced password security analysis tool
Features: Entropy analysis, pattern detection, breach checking

==================================================
OPTIONS MENU
==================================================
1. Check password strength
2. Get password creation tips
3. Detailed technical analysis
4. Quit
```

### Example: Password Strength Check
```
Enter password to check: MyS3cur3P@ss!

==================================================
PASSWORD STRENGTH ANALYSIS
==================================================
Password: ************* (13 characters)
Overall Score: 8.75/10
Entropy: 3.65 bits
✅ STRONG PASSWORD

Detailed Feedback:
  1. Good length
  2. Good character diversity
```

---

## 📊 Scoring System

- **Length score** → up to 6 points  
- **Character diversity** → up to 4 points  
- **Entropy contribution** → scaled score  
- **Penalties**:  
  - Keyboard patterns `-4`  
  - Common sequences `-3`  
  - Dictionary words `-2`  
  - Personal info patterns `-2`  
  - Breach match `-8`  

### Strength Levels
- 🔴 Very Weak → `<2`  
- 🟠 Weak → `2–4`  
- 🟡 Moderate → `4–6`  
- ✅ Strong → `6–8`  
- 🟢 Very Strong → `8+`  

---

## 💡 Password Creation Tips

The tool recommends:

- Use **12+ characters**  
- Mix **uppercase, lowercase, digits, and symbols**  
- Avoid dictionary words, names, and personal info  
- Do not use keyboard patterns like `qwerty` or `123456`  
- Use a passphrase with **random words**  
- Use a **password manager** to generate and store strong credentials  

---

## 🔬 Detailed Technical Analysis

Example output:

```
============================================================
DETAILED TECHNICAL ANALYSIS
============================================================
Length: 14 characters
Character classes: 4/4
Estimated charset size: 76
Actual entropy: 3.74 bits
Theoretical entropy: 84.41 bits
Entropy efficiency: 4.4%

Pattern Analysis:
  Keyboard patterns: No
  Common patterns: No
  Dictionary words: No
  Personal info patterns: No
  Found in breaches: No
```

---

## ✅ Future Improvements

- Integration with **real HaveIBeenPwned API** for live breach checks  
- Configurable scoring thresholds  
- GUI or web-based version  
- Multi-language support  

---

## 📜 License

MIT License – free to use, modify, and distribute.  
