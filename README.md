# PVMEP: PICO-VIRTUALMACHINE-EMULATOR-PROTECTION

A lightweight, micro-scale x86 (32-bit) CPU emulator environment designed for secure **PROTECTION**, dynamic file scanning, and behavioral malware inspection inside an isolated **16 KB** memory boundary.

Built as a core security engine for the **VORTEXIA** ecosystem, PVMEP executes and analyzes suspicious files in a completely isolated sandbox with zero host operating system footprint.

---

## Features

- **Micro-Scale 16 KB Sandbox:** Allocates only 16 KB of RAM (8 KB for executable code and 8 KB for stack data) for ultra-fast, low-resource scanning.
- **W^X Memory Protection:** Strictly separates executable code regions (`READ | EXEC`) from writable stack regions (`READ | WRITE`) to catch self-modifying code and shellcode injection attempts.
- **Syscall & Interrupt Traps:** Intercepts unauthorized OS interrupts (`UC_HOOK_INTR`) and immediately halts execution before any host interaction can occur.
- **Anti-Evasion Countermeasures:** Limits instruction cycles (`MAX_INSTRUCTIONS = 5000`) to detect and neutralize infinite loops or sleep-based sandbox evasion tactics.
- **Behavioral Threat Scoring:** Evaluates suspicious actions in real time and generates a clear security report (`CLEAN`, `SUSPICIOUS`, or `MALICIOUS`).

---

## Requirements

- Python 3.7 or higher
- Unicorn Engine (`unicorn`)

---

## Installation

1. Clone or download this repository to your local machine.
2. Install the required dependency via terminal or command prompt:

```bash
pip install unicorn
```

---

## Usage

Run the scanner from the command line by passing the target file path:

```bash
python PVMEP.py path/to/file.exe
```

Or run the script directly and enter the file path when prompted:

```bash
python PVMEP.py
```

---

## Update Log

### Version 1.1 (Latest)
- **Expanded Memory Sandbox:** Upgraded isolated RAM footprint to **16 KB** (previously 4 KB) to support separate code and stack memory regions.
- **Real File Scanning:** Added support for dynamically scanning local files from disk.
- **Threat Detection Engine:** Integrated syscall/interrupt traps, W^X memory protection, and behavioral threat scoring.

### Version 1.0
- Initial Proof-of-Concept release with a 4 KB isolated CPU emulation boundary.

---

## License

This project is licensed under the **MIT License**. See the `LICENSE` file for details.

