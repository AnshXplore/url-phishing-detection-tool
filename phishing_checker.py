import re
from urllib.parse import urlparse

# -------------------------
# Simple URL phishing check
# -------------------------

# List of words often used in phishing links
SUSPICIOUS_KEYWORDS = [
    "login", "verify", "update", "secure", "bank", "account",
    "password", "free", "gift", "offer", "prize", "bonus"
]


def is_ip_address(host: str) -> bool:
    """Check if host looks like a raw IP (e.g. 192.168.0.1)."""
    return re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host) is not None


def score_url(url: str):
    """
    Analyze the URL and return:
    (score, label, reasons_list)
    Higher score = more suspicious.
    """
    score = 0
    reasons = []

    # Basic parsing
    parsed = urlparse(url if "://" in url else "http://" + url)
    host = parsed.netloc or parsed.path

    # 1) Very long URLs are suspicious
    if len(url) > 75:
        score += 1
        reasons.append("Very long URL")

    # 2) Too many digits
    digit_count = sum(c.isdigit() for c in url)
    if digit_count > 10:
        score += 1
        reasons.append("Contains many digits")

    # 3) Raw IP instead of domain name
    if is_ip_address(host.split(":")[0]):
        score += 2
        reasons.append("Uses IP address instead of domain")

    # 4) Suspicious keywords
    lower_url = url.lower()
    for kw in SUSPICIOUS_KEYWORDS:
        if kw in lower_url:
            score += 1
            reasons.append(f"Contains suspicious keyword: {kw}")
            break

    # 5) Many hyphens in domain (often used in fake sites)
    if host.count("-") >= 2:
        score += 1
        reasons.append("Domain has many hyphens")

    # 6) Strange TLD
    common_tlds = [".com", ".in", ".net", ".org"]
    if not any(host.endswith(tld) for tld in common_tlds):
        score += 1
        reasons.append("Uncommon top-level domain (TLD)")

    # Map score to label
    if score >= 4:
        label = "HIGH RISK (likely phishing)"
    elif score >= 2:
        label = "MEDIUM RISK (suspicious)"
    else:
        label = "LOW RISK"

    return score, label, reasons


def analyze_single_url():
    url = input("Enter a URL to analyze: ").strip()
    if not url:
        print("No URL entered.")
        return

    score, label, reasons = score_url(url)
    print(f"\nURL: {url}")
    print(f"Risk: {label} (score={score})")
    if reasons:
        print("Reasons:")
        for r in reasons:
            print(f" - {r}")
    else:
        print("No major suspicious patterns detected.")


def analyze_from_file():
    path = input("Enter path to file containing URLs (one per line): ").strip()
    try:
        with open(path, encoding="utf-8") as f:
            urls = [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        print("File not found. Check the path.")
        return

    if not urls:
        print("File is empty or has no valid URLs.")
        return

    print(f"\nFound {len(urls)} URLs. Analyzing...\n")
    for url in urls:
        score, label, reasons = score_url(url)
        print(f"URL: {url}")
        print(f"  Risk: {label} (score={score})")
        if reasons:
            for r in reasons:
                print(f"   - {r}")
        else:
            print("   - No major suspicious patterns detected.")
        print("-" * 50)


def main():
    while True:
        print("\n================= URL Phishing Detection Tool =================")
        print("1. Analyze a single URL")
        print("2. Analyze URLs from a file")
        print("3. Exit")
        choice = input("Choose an option (1-3): ").strip()

        if choice == "1":
            analyze_single_url()
        elif choice == "2":
            analyze_from_file()
        elif choice == "3":
            print("Exiting tool. Stay safe online!")
            break
        else:
            print("Invalid choice. Please enter 1, 2, or 3.")


if __name__ == "__main__":
    main()
