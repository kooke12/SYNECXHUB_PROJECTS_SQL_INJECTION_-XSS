"""HTTP, target safety check, rate limiting and crawling. Standard library only."""
import ipaddress, socket, threading, time, urllib.error, urllib.request
from html.parser import HTMLParser
from urllib.parse import urlencode, urljoin, urlsplit, urlunsplit, parse_qsl

ALLOWED = [ipaddress.ip_network(n) for n in
           ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7")]
# Pages that could end the session or change the lab's setup
SKIP = ("logout", "setup", "security", "reset", "delete", "csrf", "password")

def check_target(url):
    p = urlsplit(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("Use a full http:// or https:// URL")
    for info in socket.getaddrinfo(p.hostname, None):
        ip = ipaddress.ip_address(info[4][0])
        if not any(ip in net for net in ALLOWED):
            raise ValueError(f"Refused: {p.hostname} is not a local/private lab address")

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a):  # never leave the checked target
        return None

class Client:
    def __init__(self, rate=5.0, cookie=None, timeout=10):
        self.gap, self.cookie, self.timeout = 1.0 / rate, cookie, timeout
        self.lock, self.next = threading.Lock(), 0.0
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)

    def send(self, method, url, params):
        check_target(url)
        with self.lock:  # one shared limiter for all threads
            wait = self.next - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            self.next = time.monotonic() + self.gap
        data = None
        if method == "POST":
            data = urlencode(params).encode()
        else:
            url = urlunsplit(urlsplit(url)._replace(query=urlencode(params), fragment=""))
        req = urllib.request.Request(url, data=data, method=method)
        if self.cookie:
            req.add_header("Cookie", self.cookie)
        try:
            r = self.opener.open(req, timeout=self.timeout)
        except urllib.error.HTTPError as e:
            r = e
        with r:
            return r.getcode(), r.headers.get("Content-Type", ""), r.read(2_000_000).decode("utf-8", "replace")

class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.forms, self.form = [], [], None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "form":
            self.form = {"action": a.get("action") or "", "method": (a.get("method") or "get").upper(),
                         "fields": {}, "password": False}
            self.forms.append(self.form)
        elif tag in ("input", "textarea", "select") and self.form is not None and a.get("name"):
            self.form["fields"][a["name"]] = a.get("value") or "1"
            self.form["password"] |= a.get("type") == "password"

    def handle_endtag(self, tag):
        if tag == "form":
            self.form = None

def crawl(client, start, max_pages=30, include_post=False):
    """Return a list of (method, url, params) endpoints found on the same site."""
    check_target(start)
    host = urlsplit(start).netloc
    queue, seen, found = [start], set(), {}

    def add(method, url, params):
        if params:
            found.setdefault((method, url, tuple(sorted(params))), (method, url, params))

    while queue and len(seen) < max_pages:
        url = queue.pop(0).split("#")[0]
        p = urlsplit(url)
        if url in seen or p.netloc != host or any(s in url.lower() for s in SKIP):
            continue
        seen.add(url)
        params = dict(parse_qsl(p.query, keep_blank_values=True))
        base = urlunsplit(p._replace(query=""))
        add("GET", base, params)
        try:
            _, _, body = client.send("GET", base, params)
        except OSError as e:
            print(f"  crawl error {url}: {e}")
            continue
        page = Page()
        page.feed(body)
        queue += [urljoin(url, link) for link in page.links]
        for f in page.forms:
            target = urljoin(url, f["action"] or url).split("#")[0]
            if urlsplit(target).netloc != host or f["password"] or any(s in target.lower() for s in SKIP):
                continue
            if f["method"] == "GET":
                add("GET", target.split("?")[0], f["fields"])
            elif include_post:
                add("POST", target, f["fields"])
    return list(found.values())
