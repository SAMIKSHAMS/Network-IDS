import time
import json

from pathlib import Path
from statistics import median
from ids_engine import analyze_pcap

results = []

files = [
    "captures/test.pcap",
    "captures/sample.pcap"
]

for filename in files:

    if not Path(filename).exists():
        continue

    durations = []

    for _ in range(3):

        start = time.perf_counter()

        report = analyze_pcap(filename)

        end = time.perf_counter()

        durations.append(end - start)

    duration = median(durations)

    throughput = report["total_packets"] / duration

    result = {
        "capture": Path(filename).name,
        "total_packets": report["total_packets"],
        "median_time_seconds": round(duration, 4),
        "packets_per_second": round(throughput, 2)
    }

    results.append(result)

    print(json.dumps(result, indent=4))

with open("benchmark_results.json", "w") as file:

    json.dump(results, file, indent=4)

print("\nBenchmark completed")