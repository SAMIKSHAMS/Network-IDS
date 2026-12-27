"""Measure end-to-end analyze_pcap() throughput on one or more captures."""

import argparse
import time
import json

from pathlib import Path
from statistics import median
from ids_engine import analyze_pcap


def benchmark(filename, runs):

    durations = []

    for _ in range(runs):

        start = time.perf_counter()

        report = analyze_pcap(filename)

        end = time.perf_counter()

        durations.append(end - start)

    duration = median(durations)

    throughput = report["total_packets"] / duration

    return {
        "capture": Path(filename).name,
        "total_packets": report["total_packets"],
        "median_time_seconds": round(duration, 4),
        "packets_per_second": round(throughput, 2)
    }


def main():

    parser = argparse.ArgumentParser(
        description="Benchmark PCAP analysis throughput."
    )
    parser.add_argument(
        "captures",
        nargs="*",
        default=["captures/test.pcap", "captures/sample.pcap"],
        help="captures to benchmark; missing files are skipped"
    )
    parser.add_argument(
        "--runs",
        type=int,
        default=3,
        help="timed runs per capture; the median is reported (default: 3)"
    )
    parser.add_argument(
        "-o", "--output",
        default="results/benchmark_results.json",
        help="results path (default: results/benchmark_results.json)"
    )
    args = parser.parse_args()

    results = []

    for filename in args.captures:

        if not Path(filename).exists():
            print("Skipping missing capture:", filename)
            continue

        result = benchmark(filename, args.runs)

        results.append(result)

        print(json.dumps(result, indent=4))

    if not results:
        parser.error("no captures found; run generate_test.py first")

    Path(args.output).parent.mkdir(parents=True, exist_ok=True)

    with open(args.output, "w") as file:

        json.dump(results, file, indent=4)

    print("\nBenchmark completed")


if __name__ == "__main__":
    main()
