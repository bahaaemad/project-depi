class Fingerprinter:
    FRAMEWORK_COOKIES = {
        "PHPSESSID": "PHP",
        "JSESSIONID": "Java / JSP",
        "csrftoken": "Django (Python)",
        "sessionid": "Django / Flask (Python)",
        "laravel_session": "Laravel (PHP)",
        "ASP.NET_SessionId": "ASP.NET",
    }

    FRAMEWORK_BODY_SIGNATURES = {
        "WordPress": ["/wp-content/", "/wp-includes/"],
        "Next.js": ["__NEXT_DATA__", "/_next/static/"],
        "Nuxt": ["__NUXT__"],
        "Angular": ["ng-version="],
    }

    def detect(self, response):
        findings = {
            "server": "Unknown / Hidden",
            "x_powered_by": "Not disclosed",
            "frameworks": [],
            "evidence": [],
        }

        if isinstance(response, dict) and "error" in response:
            return findings

        headers = {k.lower(): v for k, v in response.headers.items()}
        if "server" in headers:
            findings["server"] = headers["server"]
            findings["evidence"].append(f"Server header: {headers['server']}")

        if "x-powered-by" in headers:
            findings["x_powered_by"] = headers["x-powered-by"]
            findings["evidence"].append(f"X-Powered-By header: {headers['x-powered-by']}")

        for cookie_name, fw_name in self.FRAMEWORK_COOKIES.items():
            if cookie_name in response.cookies:
                if fw_name not in findings["frameworks"]:
                    findings["frameworks"].append(fw_name)
                findings["evidence"].append(f"Cookie '{cookie_name}' indicates {fw_name}")

        body = response.text or ""
        for fw_name, markers in self.FRAMEWORK_BODY_SIGNATURES.items():
            for marker in markers:
                if marker in body:
                    if fw_name not in findings["frameworks"]:
                        findings["frameworks"].append(fw_name)
                    findings["evidence"].append(f"Body marker '{marker}' indicates {fw_name}")
                    break

        if not findings["frameworks"]:
            findings["frameworks"].append("Undetermined")

        return findings
