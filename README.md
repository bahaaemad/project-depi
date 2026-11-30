# VulnInsight

CLI web vulnerability and framework scanner (XSS & SQLi) with grouped findings, lab-solved detection, and native PDF reporting.

## Installation
open commend line 

  chmod +x install.sh
  ./install.sh

 ## usage 
 vulninsight -u "https://target-url/" -c "session=YOUR_SESSION_ID" -t 15 -o "reports/lab.pdf"


 -u, --url: Target URL (required)

-c, --cookie: Session or custom cookie in name=value format (can be used multiple times)

-t, --threads: Number of worker threads (default: 10)

-o, --output: Output PDF report path (default: reports/report.pdf)
EOF
