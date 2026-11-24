"""Characterization benchmark for URL feature extraction over 1,000 synthetic URLs.

Measures extraction latency distribution and records host system specifications
without imposing arbitrary pass/fail gates.
"""

from __future__ import annotations

import json
import platform
import random
import string
import sys
import time
from pathlib import Path

from ml.src.features.extractor import URLExtractor
from ml.src.psl import get_psl


def generate_synthetic_urls(count: int = 1000, seed: int = 42) -> list[str]:
    """Generate diverse synthetic URLs reflecting various structural categories."""
    rng = random.Random(seed)
    schemes = ["http", "https"]
    tlds = ["com", "org", "net", "io", "co.uk", "xyz", "top", "tk", "github.io", "azurewebsites.net"]
    keywords = ["login", "verify", "secure", "account", "banking", "update", "auth"]
    brands = ["paypal", "microsoft", "google", "apple", "amazon"]

    urls: list[str] = []
    for i in range(count):
        cat = i % 8
        scheme = rng.choice(schemes)

        if cat == 0:
            # Standard benign URL
            host = f"www.{''.join(rng.choices(string.ascii_lowercase, k=8))}.{rng.choice(tlds)}"
            path = f"/{rng.choice(keywords)}/{''.join(rng.choices(string.ascii_lowercase, k=6))}"
            query = f"?uid={i}&amp;ref=mail"
            urls.append(f"{scheme}://{host}{path}{query}")
        elif cat == 1:
            # IPv4 host literal
            ip = f"{rng.randint(1, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
            port = f":{rng.choice([8080, 8443, 3000, 80])}"
            urls.append(f"{scheme}://{ip}{port}/{rng.choice(keywords)}.php?id={i}")
        elif cat == 2:
            # Multi-tenant private suffix
            tenant = "".join(rng.choices(string.ascii_lowercase, k=10))
            urls.append(f"https://{tenant}.github.io/app/{rng.choice(keywords)}")
        elif cat == 3:
            # Brand lookalike / typosquatting
            brand = rng.choice(brands)
            urls.append(f"http://{brand}.secure-update-{i}.{rng.choice(['xyz', 'top', 'tk'])}/signin")
        elif cat == 4:
            # Deep path with encoded characters and long query
            host = f"sub.{''.join(rng.choices(string.ascii_lowercase, k=6))}.co.uk"
            path = f"/v1/api/{rng.choice(keywords)}/token%20auth/file%2Ehtml"
            query = f"?token={''.join(rng.choices(string.ascii_letters + string.digits, k=32))}&amp;redirect=dashboard"
            urls.append(f"https://{host}{path}{query}#step=2")
        elif cat == 5:
            # Punycode URL
            urls.append(f"https://xn--{''.join(rng.choices(string.ascii_lowercase, k=8))}.com/{rng.choice(keywords)}")
        elif cat == 6:
            # URL shortener
            urls.append(f"https://bit.ly/{''.join(rng.choices(string.ascii_letters + string.digits, k=7))}")
        else:
            # IPv6 literal
            urls.append(f"http://[2001:db8::{i:x}]:8080/{rng.choice(keywords)}")

    return urls


def run_benchmark(sample_count: int = 1000) -> dict:
    """Execute latency benchmark and profile extraction throughput."""
    psl = get_psl()
    extractor = URLExtractor(psl=psl)
    synthetic_urls = generate_synthetic_urls(count=sample_count)

    # Warmup
    for warmup_url in synthetic_urls[:50]:
        extractor.extract(warmup_url)

    # Timing run
    durations_ns: list[int] = []
    start_total = time.perf_counter()

    for url in synthetic_urls:
        t0 = time.perf_counter_ns()
        extractor.extract(url)
        t1 = time.perf_counter_ns()
        durations_ns.append(t1 - t0)

    total_time_sec = time.perf_counter() - start_total
    durations_ns.sort()

    mean_us = (sum(durations_ns) / len(durations_ns)) / 1000.0
    p50_us = durations_ns[int(len(durations_ns) * 0.50)] / 1000.0
    p95_us = durations_ns[int(len(durations_ns) * 0.95)] / 1000.0
    p99_us = durations_ns[int(len(durations_ns) * 0.99)] / 1000.0
    min_us = durations_ns[0] / 1000.0
    max_us = durations_ns[-1] / 1000.0
    throughput = sample_count / total_time_sec

    report = {
        "benchmark_timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "sample_count": sample_count,
        "host_system": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "processor": platform.processor(),
            "python_version": sys.version,
        },
        "latency_microseconds": {
            "mean": round(mean_us, 2),
            "p50_median": round(p50_us, 2),
            "p95": round(p95_us, 2),
            "p99": round(p99_us, 2),
            "min": round(min_us, 2),
            "max": round(max_us, 2),
        },
        "latency_milliseconds": {
            "mean": round(mean_us / 1000.0, 4),
            "p95": round(p95_us / 1000.0, 4),
        },
        "throughput_urls_per_sec": round(throughput, 1),
        "total_elapsed_sec": round(total_time_sec, 4),
    }

    output_dir = Path(__file__).resolve().parent.parent / "artifacts"
    output_dir.mkdir(parents=True, exist_ok=True)
    report_path = output_dir / "benchmark_report.json"
    with report_path.open("w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    return report


if __name__ == "__main__":
    results = run_benchmark()
    print("\n--- MailTrace Phase 1 Feature Extractor Benchmark ---")
    print(f"Sample count:       {results['sample_count']} URLs")
    print(f"Host platform:      {results['host_system']['platform']}")
    print(f"Python:             {results['host_system']['python_version'].split()[0]}")
    print(f"Mean latency:       {results['latency_microseconds']['mean']} µs ({results['latency_milliseconds']['mean']} ms)")
    print(f"P95 latency:        {results['latency_microseconds']['p95']} µs ({results['latency_milliseconds']['p95']} ms)")
    print(f"P99 latency:        {results['latency_microseconds']['p99']} µs")
    print(f"Throughput:         {results['throughput_urls_per_sec']} URLs/sec")
    print(f"Report saved to:    ml/artifacts/benchmark_report.json\n")
