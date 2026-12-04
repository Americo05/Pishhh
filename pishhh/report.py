SEVERITY_ORDER = ["CRITICAL", "WARNING", "LOW", "INFO", "UNKNOWN", "OK"]
def show_report(data, findings):
    show_summary(findings)
    show_basic(data)
    show_sortedfindings(findings)

def show_summary(findings):
    counts = {}
    for severity in SEVERITY_ORDER: #Change list to dictionary and start every severity at zero, in report order
        counts[severity] = 0

    print("Summary -", end = " ")

    for i in findings:
        counts[i["severity"]] = counts.get(i["severity"], 0) + 1
    for key, value in counts.items():
        if value > 0:
            print(key + ":", value, end = " ")

    print()

def show_basic(data):
    print("Date:", data["date"])
    print("From:", data["from"])
    print("To:", data["to"])
    print("Subject:", data["subject"])
    print("Return-path:", data["return-path-email"])
    print("Reply-to:", data["reply-to-email"])
    print("--Received Data--",)
    for jump in data["jumps"]:  
        print(jump["from"], "->", jump["by"])
        print(jump["ip"])
        print(jump["date"])
    print("-----------------")

def show_sortedfindings(findings):
    def severity_rank(f):
        return SEVERITY_ORDER.index(f["severity"]) #Give ranks to each severity level
    
    sortedf = sorted(findings, key=severity_rank) #sort findings according to ranks 

    for f in sortedf:
        print("[" + f["severity"] + "] " + f["message"])
        for key, value in f["evidence"].items():
            print(" ", key + ":", value)