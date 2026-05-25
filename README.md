 #
 Password Strength Analyzer

Evaluates password length, complexity, uniqueness, and suggests stronger alternatives. Includes SQLite database to prevent password reuse (stores hashes only).

```bash
cd 1-password-strength-analyzer
python password_analyzer.py --interactive
python password_analyzer.py -p "MyP@ssw0rd123" -u john --store
```

**Features:**
- Length, uppercase, lowercase, digits, special characters
- Common password and pattern detection
- Stronger password suggestions
- Optional password history reuse check (SHA-256 hashes)
