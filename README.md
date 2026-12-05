# 🔐 Password Strength Analyzer and Secure Password Generator

## 📌 About the Project

The **Password Strength Analyzer and Secure Password Generator** is a Python-based security project designed to help users understand how secure their passwords are and create stronger passwords.

The main purpose of this project is to analyze a password and determine whether it is very weak, weak, fair, strong, or very strong. It checks different password characteristics, such as length, character types, repeated characters, common passwords, and predictable patterns.

In addition to checking password strength, the project can generate secure random passwords and memorable passphrases. This makes it useful for anyone who wants to improve their password security and learn more about creating strong passwords.

The project is developed using Python and its built-in libraries, so there is no need to install external packages.

## 🎯 Project Objectives

- To identify weak and strong passwords.
- To evaluate passwords based on different security characteristics.
- To detect common passwords and predictable patterns.
- To estimate how long a password might take to crack under an assumed offline guessing rate.
- To generate secure random passwords.
- To create memorable passphrases using randomly selected words.
- To encourage users to follow better password security practices.

## ✨ Main Features

### 1. Password Strength Analysis

The system analyzes a given password and assigns a score from 0 to 100.

It evaluates:
- Password length.
- Uppercase and lowercase letters.
- Numbers and special characters.
- Common password usage.
- Repeated characters.
- Repeated blocks and predictable sequences.
- Keyboard patterns.
- Passwords containing only numbers or letters.
- Passwords ending with a predictable year.

### 2. Password Strength Classification

After analyzing the password, the system displays one of five strength levels:

| Score | Password Strength |
|---|---|
| 0–24 | Very Weak |
| 25–44 | Weak |
| 45–64 | Fair |
| 65–84 | Strong |
| 85–100 | Very Strong |

### 3. Secure Password Generator

The project includes a random password generator that allows users to customize their passwords.

Users can:
- Choose the password length.
- Include lowercase letters.
- Include uppercase letters.
- Include numbers.
- Include special characters.
- Avoid confusing characters such as I, l, 1, O, and 0.

The generator uses Python's `secrets` module to generate unpredictable random characters.

### 4. Passphrase Generator

The project also provides a passphrase generator that creates passwords using randomly selected words.

For example:

`River-Glacier-Bamboo-Anchor-Thunder-42`

Users can choose the number of words and the separator used between them.

### 5. Password Crack-Time Estimation

The analyzer estimates how long it could take to guess a password using an assumed offline guessing speed.

It uses an estimated effective entropy value to calculate the time.

**Note:** This is an educational estimate, not a guarantee of real-world password security. Actual cracking time depends on the password, hashing algorithm, attacker resources, and other factors.

### 6. Secure Password Input

When users analyze a password through the interactive menu or the `analyze` command without supplying a password argument, the program uses Python's `getpass` module to hide password input while typing.

## 🛠️ Technologies and Libraries Used

This project is developed using Python 3.8+ and the Python standard library.

| Library | Purpose |
|---|---|
| `argparse` | Handles command-line arguments |
| `getpass` | Accepts passwords without displaying them |
| `math` | Performs entropy and crack-time calculations |
| `re` | Detects password patterns |
| `secrets` | Generates cryptographically secure random values |
| `string` | Provides character sets |
| `dataclasses` | Organizes password analysis results |

No external Python packages are required.

## 📂 Project Structure

```text
Password-Strength-Analyzer/
│
├── password_tool.py
│
└── README.md
```

## ⚙️ Installation and Setup

### Step 1: Install Python

Make sure Python 3.8 or a newer version is installed on your computer.

Check your Python version:

```bash
python --version
```

### Step 2: Clone the Repository

```bash
git clone https://github.com/your-username/Password-Strength-Analyzer.git
```

### Step 3: Open the Project Folder

```bash
cd Password-Strength-Analyzer
```

### Step 4: Run the Program

```bash
python password_tool.py
```

The interactive menu will appear.

## 🚀 How to Use the Project

### 1. Interactive Menu

Run:

```bash
python password_tool.py
```

You will see the following menu:

```text
Password Tool

1) Analyze a password
2) Generate a random password
3) Generate a passphrase
4) Quit

Choose:
```

Select an option depending on what you want to do.

### 2. Analyze Password Strength

Run:

```bash
python password_tool.py analyze
```

Enter your password when prompted.

The password will be hidden while typing.

You can also provide a password directly as a command-line argument:

```bash
python password_tool.py analyze
```

For security reasons, the hidden-input method is recommended. Passing passwords directly as command-line arguments may expose them in shell history or process listings.

### 3. Generate a Random Password

Generate a 20-character password:

```bash
python password_tool.py generate -l 20
```

Generate multiple passwords:

```bash
python password_tool.py generate -l 20 -n 5
```

Generate a password without special characters:

```bash
python password_tool.py generate --no-symbols
```

Avoid confusing characters:

```bash
python password_tool.py generate -l 20 --avoid-ambiguous
```

### 4. Generate a Passphrase

Generate a five-word passphrase:

```bash
python password_tool.py passphrase -w 5
```

Use a different separator:

```bash
python password_tool.py passphrase -w 5 -s _
```

## 📊 Example Output

When a password is analyzed, the program displays a report similar to this:

```text
==================================================
 Rating : Strong (score 78/100)
 [#######################-------]
 Length : 16   Charset size: 94
 Entropy: 104.9 bits (effective: 78.0 bits)
 Est. offline crack time: ...

 Issues:
  - Contains a sequence or keyboard pattern.

 Suggestions:
  - Longer is stronger: aim for 12+ characters.
==================================================
```

*The values above are illustrative; actual results depend on the password entered.*

## 🔒 Security Considerations

Security is an important part of this project.

- The `secrets` module is used instead of the ordinary `random` module for password generation.
- Password input is hidden using `getpass` when prompted securely.
- Passwords are not intentionally saved to a file or database.
- The project checks for common passwords and predictable patterns.
- Users are encouraged to use unique passwords for different accounts.
- Generated passwords should be stored in a trusted password manager.

**Important:** The built-in common-password list is small and intended for demonstration. The project also supports loading a larger newline-separated wordlist through its `load_wordlist()` function, although this function is not currently exposed as a command-line option.

## 🔮 Future Improvements

Some features that could be added in future versions include:

- Developing a graphical user interface (GUI).
- Adding a real-time password strength indicator.
- Integrating a larger common-password database.
- Adding an option to load custom wordlists.
- Improving password entropy estimation.
- Adding password generation customization through the interactive menu.
- Creating automated unit tests.
- Adding support for checking passwords against known compromised-password databases using privacy-preserving methods.

## 🎓 Project Purpose

This project is developed for educational purposes to demonstrate the importance of password security and the use of Python in developing basic cybersecurity tools.

It provides practical experience with password analysis, regular expressions, entropy calculations, secure random generation, and command-line application development.

## 👨‍💻 Author

**Name:** mulatie maralem

**Project Name:** Password Strength Analyzer and Secure Password Generator

**Programming Language:** Python

## 📄 License

This project is intended for educational and learning purposes. You may modify and improve it for personal or academic use.
