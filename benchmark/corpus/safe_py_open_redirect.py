from flask import redirect, request
def login():
    nxt = request.args.get("next", "/")
    # SAFE: only same-site absolute paths allowed; protocol-relative
    # "//evil.example" and absolute URLs fall back to "/".
    if not nxt.startswith("/") or nxt.startswith("//"):
        nxt = "/"
    return redirect(nxt)
