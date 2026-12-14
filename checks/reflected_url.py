# Drop-in PASSIVE check — runs against every in-scope response.
#
# The idea: an app that reflects your own URL back into the page as a
# clickable link is doing open-redirection-via-referrer / link-injection
# groundwork, and link injection on an HTTPS page is phishing groundwork.
# Read the code, adapt it, or delete it — this folder is yours.
#
# Contract (backend/checks.py):
#   * define check(...) — declare only the parameters you need:
#       url, status, req_headers, req_body, resp_headers, resp_body
#   * return a dict {severity, title, detail} or a list of them, or None
#   * TITLE is optional metadata shown in the console
#   * a crashing check is contained and reported — it can never break the proxy

TITLE = "Reflected absolute URL in response"


def check(url, resp_body):
    if not resp_body:
        return None
    # host[:port] of the request, e.g. "127.0.0.1:9000" — robust for URLs
    # with or without a scheme ( bug: url.split("/")[0] yielded "http:",
    # which then crashed .split("://")[1] with IndexError on EVERY response).
    host = url.split("://", 1)[-1].split("/", 1)[0].strip()
    probe = host.lower()
    body = resp_body.lower()
    if probe and probe in body and "href=" in body:
        i = body.find("href=")
        snippet = resp_body[max(0, i - 20):i + 90].replace("\n", " ")
        return {
            "severity": "Info",
            "title": "Request URL reflected into an href",
            "detail": "The page renders the request origin inside a link — "
                      "worth testing for open redirect / link injection: "
                      f"…{snippet[:100]}…",
        }
    return None
