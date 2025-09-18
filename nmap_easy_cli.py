import subprocess
import sys

SECTIONS = [
    "TARGET SPECIFICATION",
    "HOST DISCOVERY",
    "SCAN TECHNIQUES",
    "PORT SPECIFICATION AND SCAN ORDER",
    "SCRIPT SCAN",
    "OS DETECTION",
    "TIMING AND PERFORMANCE",
    "FIREWALL/IDS EVASION AND SPOOFING",
    "OUTPUT",
    "MISC"
]

EXAMPLES = [
    "nmap -v -A scanme.nmap.org",
    "nmap -v -sn 192.168.0.0/16 10.0.0.0/8",
    "nmap -v -iR 10000 -Pn -p 80"
]

# Simple options for each section (expandable)
SECTION_OPTIONS = {
    "TARGET SPECIFICATION": [
        ("Scan a single host (hostname or IP)", lambda: input("  Enter host/IP: ").strip()),
        ("Scan a range of IPs", lambda: input("  Enter IP range (e.g. 192.168.1.1-50): ").strip()),
        ("Skip", lambda: None)
    ],
    "HOST DISCOVERY": [
        ("Ping scan (discover live hosts only, no port scan)", "-sn"),
        ("Treat all hosts as online (skip discovery)", "-Pn"),
        ("Skip", None)
    ],
    "SCAN TECHNIQUES": [
        ("SYN scan (default, requires root)", "-sS"),
        ("Connect scan (no root needed)", "-sT"),
        ("UDP scan", "-sU"),
        ("Skip", None)
    ],
    "PORT SPECIFICATION AND SCAN ORDER": [
        ("Specify ports", lambda: f"-p {input('  Enter ports (e.g. 22,80,443 or 1-1000): ').strip()}"),
        ("Skip", lambda: None)
    ],
    "SCRIPT SCAN": [
        ("Enable default scripts", "-sC"),
        ("Skip", None)
    ],
    "OS DETECTION": [
        ("Enable OS detection", "-O"),
        ("Enable version detection", "-sV"),
        ("Aggressive scan (-A)", "-A"),
        ("Skip", None)
    ],
    "TIMING AND PERFORMANCE": [
        ("Increase speed (may be less accurate)", "-T4"),
        ("Decrease speed (stealthier)", "-T2"),
        ("Skip", None)
    ],
    "FIREWALL/IDS EVASION AND SPOOFING": [
        ("Decoy scan", lambda: f"-D {input('  Enter decoy IPs (comma-separated): ').strip()}"),
        ("Fragment packets", "-f"),
        ("Skip", lambda: None)
    ],
    "OUTPUT": [
        ("Normal output (default)", None),
        ("XML output", lambda: f"-oX {input('  Enter output file name: ').strip()}"),
        ("Skip", lambda: None)
    ],
    "MISC": [
        ("Enable verbose", "-v"),
        ("Skip", None)
    ]
}

# Conflict rules (simple example, can be expanded)
CONFLICTS = [
    # Scan types (only one allowed)
    ("-sS", "-sT"), ("-sS", "-sU"), ("-sS", "-sA"), ("-sS", "-sW"), ("-sS", "-sM"), ("-sS", "-sn"), ("-sS", "-sL"),
    ("-sT", "-sU"), ("-sT", "-sA"), ("-sT", "-sW"), ("-sT", "-sM"), ("-sT", "-sn"), ("-sT", "-sL"),
    ("-sU", "-sA"), ("-sU", "-sW"), ("-sU", "-sM"), ("-sU", "-sn"), ("-sU", "-sL"),
    ("-sA", "-sW"), ("-sA", "-sM"), ("-sA", "-sn"), ("-sA", "-sL"),
    ("-sW", "-sM"), ("-sW", "-sn"), ("-sW", "-sL"),
    ("-sM", "-sn"), ("-sM", "-sL"),
    ("-sn", "-sL"),
    # -A (aggressive) includes -O, -sC, -sV, --traceroute
    ("-A", "-O"), ("-A", "-sC"), ("-A", "-sV"), ("-A", "--traceroute"),
    # -Pn vs -sn
    ("-Pn", "-sn"),
    # Output formats (only one allowed)
    ("-oN", "-oX"), ("-oN", "-oG"), ("-oN", "-oS"), ("-oX", "-oG"), ("-oX", "-oS"), ("-oG", "-oS"),
    # --reason and --unreason
    ("--reason", "--unreason"),
    # --open and --closed
    ("--open", "--closed"),
    # -6 (IPv6) vs -S (spoof source address)
    ("-6", "-S"),
    # Timing templates (only one allowed)
    ("-T0", "-T1"), ("-T0", "-T2"), ("-T0", "-T3"), ("-T0", "-T4"), ("-T0", "-T5"),
    ("-T1", "-T2"), ("-T1", "-T3"), ("-T1", "-T4"), ("-T1", "-T5"),
    ("-T2", "-T3"), ("-T2", "-T4"), ("-T2", "-T5"),
    ("-T3", "-T4"), ("-T3", "-T5"),
    ("-T4", "-T5"),
    # Decoy and Idle scan
    ("-D", "-sI"),
    # -f and --mtu
    ("-f", "--mtu"),
    # --data-length and --data-string
    ("--data-length", "--data-string"),
    # --source-port and --proxies
    ("--source-port", "--proxies"),
    # -g and --proxies
    ("-g", "--proxies"),
    # -r and --top-ports
    ("-r", "--top-ports")
]

# List of options that require root access
ROOT_REQUIRED_OPTIONS = [
    "-sS", "-sF", "-sX", "-sN", "-sA", "-sW", "-sM", "-sI", "-sU", "-sY", "-sZ",
    "-O", "--traceroute", "-e", "--spoof-mac", "-S", "-D", "-g", "--source-port", "-f", "--mtu", "--data-length"
]

def print_welcome():
    print("""
NMAP EASY CLI\n
This tool guides you through Nmap's main options in simple steps.\nJust answer the questions, or skip any section.\nAt the end, you'll see the full command before it runs.\n""")

def choose_from_section(section):
    options = SECTION_OPTIONS[section]
    print(f"\n{section}:")
    for i, (desc, _) in enumerate(options):
        print(f"  {i+1}. {desc}")
    while True:
        choice = input(f"Choose an option for '{section}' (1-{len(options)}): ").strip()
        if not choice.isdigit() or not (1 <= int(choice) <= len(options)):
            print("  Invalid choice. Try again.")
            continue
        idx = int(choice) - 1
        val = options[idx][1]
        if callable(val):
            result = val()
            return result
        else:
            return val

def check_conflicts(selected):
    # selected: list of str (nmap args)
    for a, b in CONFLICTS:
        if a in selected and b in selected:
            return (a, b)
    return None

def needs_root(args):
    # Check if any root-required option is present in args
    for opt in ROOT_REQUIRED_OPTIONS:
        for arg in args:
            # Handle options with values (e.g., -e eth0)
            if arg == opt or (opt in ["-e", "-S", "-D", "-g", "--source-port", "--mtu", "--data-length"] and arg.startswith(opt)):
                return True
    return False

def main():
    print_welcome()
    while True:
        nmap_args = []
        targets = None
        for section in SECTIONS:
            res = choose_from_section(section)
            if section == "TARGET SPECIFICATION":
                targets = res
            elif res:
                if isinstance(res, str):
                    nmap_args.extend(res.split())
        conflict = check_conflicts(nmap_args)
        if conflict:
            print(f"\n[!] Conflict detected between options: {conflict[0]} and {conflict[1]}.")
            print("    Please choose compatible options. Restarting...\n")
            continue
        # Show summary and get confirmation
        cmd = ["nmap"] + nmap_args + ([targets] if targets else [])
        print("\nYour Nmap command will be:")
        print("  ", " ".join(cmd))
        confirm = input("\nProceed with this scan? (y/n): ").strip().lower()
        if confirm == "y":
            run_nmap(nmap_args + ([targets] if targets else []))
        # Show examples
        print("\nEXAMPLES:")
        for ex in EXAMPLES:
            print("  ", ex)
        again = input("\nWould you like to scan again? (y/n): ").strip().lower()
        if again != "y":
            print("Goodbye!")
            sys.exit(0)

def run_nmap(args):
    try:
        use_sudo = needs_root(args)
        cmd = (["sudo", "nmap"] if use_sudo else ["nmap"]) + args
        print(f"\nRunning: {' '.join(cmd)}\n")
        result = subprocess.run(cmd, capture_output=True, text=True)
        print(result.stdout)
        if result.stderr:
            print("[Error]", result.stderr)
    except FileNotFoundError:
        print("Nmap is not installed or not found in PATH. Please install Nmap and try again.")
    except Exception as e:
        print(f"An error occurred: {e}")

if __name__ == "__main__":
    main()
