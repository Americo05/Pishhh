CLOUD_DOMAINS= [
    "amazonaws.com",
    "storage.googleapis.com",
    "firebasestorage.googleapis.com",
    "blob.core.windows.net",
    "r2.dev"
    ]

SEVERITY_ORDER = [
    "CRITICAL", "WARNING", "LOW", "INFO", "UNKNOWN", "OK"
    ]
SCHEME_SEVERITY = {
    # Normal web links
    "http": "OK",
    "https": "OK",

    # No scheme at all legitimate emails almost always have one
    "": "LOW",

    # Contact links lead the victim to write, call or message someone
    "mailto": "INFO",
    "tel": "INFO",
    "callto": "INFO",
    "sip": "INFO",
    "sms": "INFO",
    "whatsapp": "INFO",
    "tg": "INFO",
    "skype": "INFO",

    # Old or unusual protocols
    "ftp": "LOW",
    "magnet": "LOW",

    # Payments, common in scams and extortion
    "bitcoin": "WARNING",

    # Open documents directly in Office
    "ms-word": "WARNING",
    "ms-excel": "WARNING",
    "ms-powerpoint": "WARNING",

    # Install apps outside the official stores
    "itms-services": "WARNING",
    "intent": "WARNING",

    # Run code, embed content or reach local and network files
    "javascript": "CRITICAL",
    "vbscript": "CRITICAL",
    "data": "CRITICAL",
    "file": "CRITICAL",
    "ms-msdt": "CRITICAL",
    "search-ms": "CRITICAL",
}