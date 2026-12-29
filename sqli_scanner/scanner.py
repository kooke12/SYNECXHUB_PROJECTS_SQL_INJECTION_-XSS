import difflib, re
from run import main

ERRORS = re.compile(r"SQL syntax.*?MySQL|You have an error in your SQL syntax|mysqli?_sql_exception|"
                    r"SQLite3?::|sqlite3\.OperationalError|unrecognized token|PostgreSQL.*?ERROR|"
                    r"unterminated quoted string|Unclosed quotation mark|ORA-\d{5}", re.I | re.S)

def similar(a, b):
    return difflib.SequenceMatcher(None, a[:20000], b[:20000], autojunk=False).ratio()

def test_param(client, method, url, params, name):
    value = params[name] or "1"
    def get(v):
        status, _, body = client.send(method, url, {**params, name: v})
        return status, body.replace(v, "")  # ignore echoed input
    base_status, base = get(value)
    _, broken = get(value + "'")
    m = ERRORS.search(broken)
    if m and not ERRORS.search(base):
        return {"type": "Error-based SQL injection", "payload": value + "'", "evidence": m.group(0)[:100]}
    for true, false in ((" AND 1=1", " AND 1=2"), ("' AND '1'='1", "' AND '1'='2")):
        ts, t = get(value + true)
        fs, f = get(value + false)
        if ts == base_status and similar(base, t) > 0.98 and (fs != ts or t != f and similar(t, f) < 0.98):
            if get(value + true)[1] == t:  # confirm the page is stable
                return {"type": "Boolean-based SQL injection (verify manually)", "payload": value + true,
                        "evidence": f"true matches baseline, false ({value + false}) differs"}
    return None

if __name__ == "__main__":
    main("SQL Injection Scanner", test_param)
