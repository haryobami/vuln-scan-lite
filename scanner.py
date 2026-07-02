import socket
import json

# Common ports with basic service mapping and predefined risk/CVE references
port_security_profiles = {
    21: {"service": "FTP", "risk": "High", "note": "Cleartext authentication. Vulnerable to interception. Check for anonymous login (CVE-1999-0497)."},
    22: {"service": "SSH", "risk": "Low", "note": "Secure channel. Ensure strong key-based authentication is used."},
    23: {"service": "Telnet", "risk": "Critical", "note": "Unencrypted management protocol. High risk of credential theft (CVE-2020-10188)."},
    25: {"service": "SMTP", "risk": "Medium", "note": "Mail server. Check for user enumeration vulnerabilities (CVE-2010-4344)."},
    53: {"service": "DNS", "risk": "Low", "note": "Domain Name System. Check for zone transfer misconfigurations."},
    80: {"service": "HTTP", "risk": "Medium", "note": "Unencrypted web traffic. Inspect server headers for outdated software versions."},
    443: {"service": "HTTPS", "risk": "Low", "note": "Encrypted web traffic. Verify SSL/TLS cipher suites and certificate validity."},
    3306: {"service": "MySQL", "risk": "High", "note": "Database port exposed. High target for brute-force attacks (CVE-2012-2122)."}
}

target = input("Enter target IP or Domain: ")
results = []

print(f"\n[*] Starting scan on target: {target}")
print("[*] Checking common service ports...\n")

for port, profile in port_security_profiles.items():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(1.5)

    result = sock.connect_ex((target, port))

    if result == 0:
        print(f"[+] Port {port} ({profile['service']}) is OPEN")
        
        try:
            banner = sock.recv(1024).decode().strip()
            if not banner:
                banner = "Banner accessible but returned empty response"
        except Exception:
            banner = "Response timeout / Banner grabbing blocked"

        findings = {
            "port": port,
            "service": profile["service"],
            "banner": banner,
            "risk_score": profile["risk"],
            "vuln_mapping": profile["note"]
        }
        results.append(findings)
    
    sock.close()

output_filename = "report.json"
with open(output_filename, "w") as file:
    json.dump(results, file, indent=4)

print(f"\n[+] Scan complete. Technical report successfully saved to '{output_filename}'.")