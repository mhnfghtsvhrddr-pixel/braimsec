from flask import redirect, request
def login():
    nxt = request.args.get("next", "/")
    # VULN: redirect target fully user-controlled (open redirect /
    # phishing via trusted domain).
    return redirect(nxt)
