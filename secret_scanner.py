import os
import re

# File extensions to scan
SCAN_EXTENSIONS = (
    ".php", ".env", ".js", ".json", ".yaml", ".yml",
    ".py", ".txt", ".md"
)

# Secret patterns
SECRET_PATTERNS = {
    "Telegram Bot Token": r"\b\d{6,12}:[A-Za-z0-9_-]{30,50}\b",
    "AWS Access Key": r"\bAKIA[0-9A-Z]{16}\b",
    "AWS Secret Key": r"\b[0-9a-zA-Z/+]{40}\b",
    "JWT Secret": r"jwt[_-]?secret\s*[:=]\s*[\"'][^\"']+[\"']",
    "API Key": r"api[_-]?key\s*[:=]\s*[\"'][^\"']+[\"']",
    "Database Password": r"(DB_PASSWORD|password)\s*[:=]\s*[\"'][^\"']+[\"']",
    "Laravel APP_KEY": r"APP_KEY\s*=\s*[A-Za-z0-9:+/=_-]{20,}",
    "Generic Secret": r"(secret|token|key)\s*[:=]\s*[\"'][^\"']{8,}[\"']",
}

EXCLUDED_DIRS = {
    ".git", "vendor", "node_modules", "storage", "bootstrap/cache"
}

def is_binary(file_path):
    try:
        with open(file_path, "rb") as f:
            return b"\0" in f.read(1024)
    except:
        return True

def scan_file(file_path):
    findings = []
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            for line_number, line in enumerate(f, start=1):
                for secret_type, pattern in SECRET_PATTERNS.items():
                    match = re.search(pattern, line, re.IGNORECASE)
                    if match:
                        value = match.group(0)
                        masked = value[:6] + "****" + value[-4:]
                        findings.append({
                            "file": file_path,
                            "line": line_number,
                            "type": secret_type,
                            "value": masked
                        })
    except Exception:
        pass
    return findings

def scan_repository(root_dir):
    results = []
    for root, dirs, files in os.walk(root_dir):
        dirs[:] = [d for d in dirs if d not in EXCLUDED_DIRS]

        for file in files:
            if file.endswith(SCAN_EXTENSIONS):
                full_path = os.path.join(root, file)
                if not is_binary(full_path):
                    results.extend(scan_file(full_path))
    return results

def main():
    print("🔍 Scanning repository for hard-coded secrets...\n")
    results = scan_repository(os.getcwd())

    if not results:
        print("✅ No hard-coded secrets found.")
        return

    print(f"❌ Found {len(results)} potential secrets:\n")
    for r in results:
        print(
            f"[{r['type']}] {r['file']} "
            f"(line {r['line']}) → {r['value']}"
        )

    print("\n⚠️ Secrets found in source code violate secure secrets management.")

if __name__ == "__main__":
    main()

