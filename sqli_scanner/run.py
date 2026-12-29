"""Shared command line, concurrency, logging and reports."""
import argparse, json, logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from core import Client, crawl

def main(name, test_param):
    ap = argparse.ArgumentParser(description=f"{name} (local/private lab targets only)")
    ap.add_argument("url")
    ap.add_argument("--cookie", help='e.g. "PHPSESSID=abc; security=low"')
    ap.add_argument("--threads", type=int, default=4)
    ap.add_argument("--rate", type=float, default=5, help="max requests per second")
    ap.add_argument("--max-pages", type=int, default=30)
    ap.add_argument("--post", action="store_true", help="also test POST forms (may write data)")
    args = ap.parse_args()
    if args.rate <= 0 or args.threads < 1:
        ap.error("--rate and --threads must be positive")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                        handlers=[logging.StreamHandler(), logging.FileHandler("scan.log")])
    client = Client(args.rate, args.cookie)
    try:
        endpoints = crawl(client, args.url, args.max_pages, args.post)
    except (ValueError, OSError) as e:
        ap.error(str(e))
    jobs = [(m, u, p, k) for m, u, p in endpoints for k in p if k.lower() not in ("submit", "user_token")]
    logging.info("%d parameters to test", len(jobs))
    findings, errors = [], 0
    with ThreadPoolExecutor(args.threads) as pool:
        futures = {pool.submit(test_param, client, *j): j for j in jobs}
        for f in as_completed(futures):
            m, u, _, k = futures[f]
            try:
                hit = f.result()
            except Exception as e:
                errors += 1
                logging.error("%s %s [%s]: %s", m, u, k, e)
                continue
            if hit:
                findings.append({"method": m, "url": u, "parameter": k, **hit})
                logging.warning("FOUND %s %s [%s] %s", m, u, k, hit["type"])
            else:
                logging.info("no finding: %s %s [%s]", m, u, k)
    with open("report.json", "w") as out:
        json.dump({"target": args.url, "tested": len(jobs), "errors": errors, "findings": findings}, out, indent=2)
    md = [f"# {name} report", f"Target: {args.url}", f"Tested: {len(jobs)} | Findings: {len(findings)} | Errors: {errors}", ""]
    for x in findings:
        md += [f"## {x['type']}"] + [f"- {k}: `{v}`" for k, v in x.items() if k != "type"] + [""]
    with open("report.md", "w") as out:
        out.write("\n".join(md))
    logging.info("Done: %d finding(s). See report.md and report.json", len(findings))
