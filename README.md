\# vuln-scan-lite



A lightweight Python vulnerability scanner for detecting open ports, grabbing service banners, and generating JSON reports mapped to potential CVE risks.



\## Features



\- \*\*Multi-port scanning:\*\* Scans common network infrastructure ports.

\- \*\*Banner grabbing:\*\* Attempts service identification on open ports.

\- \*\*Risk classification:\*\* Maps open ports to qualitative risk scores (Low, Medium, High, Critical).

\- \*\*Vulnerability references:\*\* Contextualizes exposed services against common CVE vulnerabilities.

\- \*\*JSON generation:\*\* Automatically outputs findings to a structured `report.json` file for SecOps parsing.



\## Usage



```bash

python scanner.py

