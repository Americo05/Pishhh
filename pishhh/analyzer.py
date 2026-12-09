import ipaddress
from pishhh.indicators import CLOUD_DOMAINS
from pishhh.indicators import SCHEME_SEVERITY

def finding(check, severity, message, evidence=None):
    return {
        "check": check,
        "severity": severity,
        "message": message,
        "evidence": evidence or {},
    }

def return_path_matches_from(data):

    if not data["return-path-email"] or not data["from-email"]:
        return [finding("return-path", "INFO", "Missing From or Return-Path, not checked")]
    else:
        domainf = data["from-email"].split("@")[-1].lower() #Split the email in 2 and takes the domain part after the @ symbol
        domainr = data["return-path-email"].split("@")[-1].lower()
        if domainf != domainr:
            return [finding("return-path", "LOW", "From doesn't match Return-Path. Weak signal: common in newsletters and bulk mail services", {"from-domain": domainf, "return-path-domain": domainr})]
        else:
            return [finding("return-path", "OK", "From matches Return-Path", {"from-domain": domainf, "return-path-domain": domainr})]

def reply_to_matches_from(data):
    if not data["reply-to-email"] or not data["from-email"]:
        return [finding("reply-to", "INFO", "Missing From or Reply-To, not checked")]
    else:
        domainr = data["reply-to-email"].split("@")[-1].lower()
        domainf = data["from-email"].split("@")[-1].lower()
        if domainr != domainf:
            return [finding("reply-to", "WARNING", "From doesn't match Reply-To", {"from-domain": domainf, "reply-to-domain": domainr})]
        else:
            return [finding("reply-to", "OK", "From matches Reply-to", {"from-domain": domainf, "reply-to-domain": domainr})]
        
def auth_analyzer(data):
    errors={"fail": 3, 
            "softfail": 2,
            "neutral": 1,
            "none": 1,
            "temperror": 1,
            "permerror": 1,
            "policy": 1
            }
    #Dictionary from 1 to 3 1-Weak 2-Alarming 3-Critical 
    results=[]
    for key, value in data["auth"].items():
        if value == "pass":
            results.append(finding("auth", "OK", key.upper() + ": " + value, {"mechanism": key, "result": value}))
            continue

        if value is None:
            results.append(finding("auth", "INFO", key.upper() + ": no result found, not checked", {"mechanism": key, "result": value}))
        elif value in errors and errors[value] == 3:
            results.append(finding("auth", "CRITICAL", key.upper() + ": " + value + " The email failed authentication and may be spoofed", {"mechanism": key, "result": value}))
        elif value in errors and errors[value] == 2:
            results.append(finding("auth", "WARNING", key.upper() + ": " + value + " The domain does not fully authorize this sender", {"mechanism": key, "result": value}))
        elif value in errors and errors[value] == 1:
            results.append(finding("auth", "LOW", key.upper() + ": " + value + " Weak signal; the domain may lack protection or had an error", {"mechanism": key, "result": value}))
        else:
            results.append(finding("auth", "UNKNOWN", key.upper() + ": " + value + " is not a recognized result. Check the original header", {"mechanism": key, "result": value}))
    return results

def analyze_links(data):
    results=[]
    clean = 0
    if not data["links"]:
        results.append(finding("link", "INFO", "No links found on the file"))
    else:
        checked = 0
        for link in data["links"]:
            # Anchors and unreadable links: nothing to check
            if link["scheme"] is None:
                continue
            checked += 1
            flagged = False
            evidence = {"href": link["href"], "text": link["text"], "scheme": link["scheme"], "domain": link["domain"]}

            # Scheme check
            severity = SCHEME_SEVERITY.get(link["scheme"], "UNKNOWN")
            if severity != "OK":
                flagged = True
                if link["scheme"] == "":
                    results.append(finding("link", severity, "Link has no scheme", evidence))
                else:
                    results.append(finding("link", severity, "Link uses the '" + link["scheme"] + "' scheme", evidence))

            # Domain checks
            if link["domain"]:
                if is_ip(link["domain"]):
                    flagged = True
                    results.append(finding("link", "WARNING", "Link points to an IP address instead of a domain", evidence))
                if is_cloud(link["domain"]):
                    flagged = True
                    results.append(finding("link", "WARNING", "Link points to a cloud storage service", evidence))

            if not flagged:
                clean += 1
        results.append(finding("link", "INFO", "There are " + str(clean) + " clean links out of " + str(checked), {"all-links": str(checked),"clean-links": str(clean)})) 


    return results

def is_ip(domain):
    try:
        ipaddress.ip_address(domain)
        return True
    except ValueError:
        return False

def is_cloud(domain):
    suffixes = tuple("." + service for service in CLOUD_DOMAINS)
    return domain in CLOUD_DOMAINS or domain.endswith(suffixes)
    