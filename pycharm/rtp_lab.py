"""Воспроизводимый дискретно-событийный эксперимент с RTP/PCMU."""
import argparse
import csv
import gzip
import hashlib
import platform
import random
import struct
from collections import defaultdict
from pathlib import Path
from statistics import mean, stdev

HEADER = struct.Struct("!BBHII")
START_SEQ = 65530
START_TS = 0xFFFFFF00
SSRC = 0x52545036
SAMPLES = 160
PERIOD = 20
BASE = 20
PLAYOUT = 60
N = 1000
REPEATS = 30
AMPLITUDES = (0, 10, 20, 40, 60, 80, 120, 160)
LOSSES = (0, 1, 3, 5, 10)


def packet(i):
    seq = (START_SEQ + i) % 65536
    stamp = (START_TS + SAMPLES * i) % (2**32)
    payload = hashlib.shake_128(str(i).encode("ascii")).digest(SAMPLES)
    return HEADER.pack(0x80, 0, seq, stamp, SSRC) + payload


def simulate(generated, amplitude, loss_pct, seed, delays=None):
    channel = random.Random(seed)
    limit = BASE + amplitude
    count = len(generated)
    events = defaultdict(list)
    send = [i * PERIOD for i in range(count)]
    timeout = [t + limit for t in send]
    arrival = [None] * count
    release = [None] * count
    arrival_rank = [None] * count
    archive = []
    buffer = {}
    for i, frame in enumerate(generated):
        drop = channel.random() < loss_pct / 100
        variation = channel.randint(0, amplitude)
        delay = BASE + variation if delays is None else delays[i]
        if not drop and delay is not None:
            arrival[i] = send[i] + delay
            events[arrival[i]].append(frame)
        events[timeout[i]]

    expected = rank = peak = 0
    for time in sorted(events):
        for frame in events[time]:
            _, _, seq, _, _ = HEADER.unpack_from(frame)
            i = (seq - START_SEQ) % 65536
            arrival_rank[i] = rank
            rank += 1
            buffer[i] = frame
        while expected < count:
            if expected in buffer:
                archive.append((expected, buffer.pop(expected)))
                release[expected] = time
            elif time < timeout[expected]:
                break
            expected += 1
        peak = max(peak, len(buffer))

    delivered = [i for i, t in enumerate(arrival) if t is not None]
    assert [i for i, frame in archive] == delivered
    assert all(frame == generated[i] for i, frame in archive)
    waiting = [release[i] - arrival[i] for i in delivered]
    reordered = sum(w > 0 for w in waiting)
    late = sum(arrival[i] > send[i] + PLAYOUT for i in delivered)
    n_received = len(delivered)
    stats = {
        "sent": count, "received": n_received,
        "lost_pct": 100 * (count - n_received) / count,
        "late_count": late,
        "saved_pct": 100 * n_received / count,
        "deadline_pct": 100 * (n_received - late) / count,
        "network_ms": mean(arrival[i] - send[i] for i in delivered),
        "ordered_ms": mean(release[i] - send[i] for i in delivered),
        "wait_ms": mean(waiting),
        "peak_packets": peak,
        "waited_pct": 100 * reordered / n_received,
    }
    rows = []
    for i, frame in enumerate(generated):
        _, _, seq, stamp, _ = HEADER.unpack_from(frame)
        on_time = arrival[i] is not None and arrival[i] <= send[i] + PLAYOUT
        rows.append((i, seq, stamp, send[i], timeout[i], arrival[i],
                     arrival_rank[i], release[i], int(on_time)))
    return stats, rows, archive


def verify():
    frames = [packet(i) for i in range(10)]
    _, rows, archive = simulate(frames[:3], 60, 0, 0, [80, 20, 20])
    assert [row[7] for row in rows] == [80, 80, 80]
    assert [i for i, _ in archive] == [0, 1, 2]
    _, rows, archive = simulate(frames[:3], 60, 0, 0, [None, 20, 20])
    assert [row[7] for row in rows] == [None, 80, 80]
    assert [i for i, _ in archive] == [1, 2]
    _, rows, _ = simulate(frames, 0, 0, 0)
    assert rows[5][1] == 65535 and rows[6][1] == 0
    assert rows[2][2] == 64
    assert all(row[7] - row[3] == 20 for row in rows)
    _, rows, _ = simulate(frames[:3], 40, 0, 0, [60, 20, 20])
    assert rows[0][7:9] == (60, 1)
    assert rows[2][5:8] == (60, 2, 60)


TRACE_FIELDS = (
    "index", "seq", "timestamp", "send_ms", "timeout_ms", "arrival_ms",
    "arrival_rank", "release_ms", "on_time",
)
KEYS = ("series", "amplitude_ms", "loss_probability_pct")


def save_csv(path, fields, rows):
    with path.open("w", newline="", encoding="utf-8-sig") as file:
        writer = csv.writer(file)
        writer.writerow(fields)
        writer.writerows(rows)


def write_pcap(path, timeline):
    """Записать модельные события как IPv4/UDP/RTP для Wireshark."""
    with path.open("wb") as file:
        # LINKTYPE_RAW = 101. Начало имитации соответствует времени 0.
        file.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
        for time, frame in timeline:
            udp = struct.pack("!HHHH", 5000, 5004, 8 + len(frame), 0)
            src = bytes((192, 0, 2, 10))
            dst = bytes((198, 51, 100, 20))
            ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp) + len(frame),
                             0, 0, 64, 17, 0, src, dst)
            total = sum(struct.unpack("!10H", ip))
            total = (total & 0xFFFF) + (total >> 16)
            total = (total & 0xFFFF) + (total >> 16)
            ip = ip[:10] + struct.pack("!H", 0xFFFF ^ total) + ip[12:]
            raw = ip + udp + frame
            seconds, ms = divmod(time, 1000)
            file.write(struct.pack("<IIII", seconds, ms * 1000, len(raw), len(raw)))
            file.write(raw)


def save_captures(out, rows, generated):
    send = [(row[3], generated[row[0]]) for row in rows]
    received = sorted((row[6], row[5], generated[row[0]])
                      for row in rows if row[5] is not None)
    write_pcap(out / "example_tx.pcap", send)
    write_pcap(out / "example_rx.pcap", ((time, frame) for _, time, frame in received))


def plot(summary, out):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    definitions = [
        ("delay", "Амплитуда вариации A, мс", "Средняя задержка, мс",
         (("network_ms", "В канале"), ("ordered_ms", "До записи"))),
        ("delay", "Амплитуда вариации A, мс", "Объём буфера, пакеты",
         (("peak_packets", "Средний максимум за прогон"),)),
        ("delay", "Амплитуда вариации A, мс", "Сохранено, %",
         (("saved_pct", "Сохранение данных"), ("deadline_pct", "Срок 60 мс"))),
        ("loss", "Заданная вероятность потерь, %", "Сохранено, %",
         (("saved_pct", "Сохранение данных"), ("deadline_pct", "Срок 60 мс"))),
    ]
    for number, (series, xlabel, ylabel, lines) in enumerate(definitions, 1):
        records = [row for row in summary if row["series"] == series]
        x_key = KEYS[1 if series == "delay" else 2]
        x = [row[x_key] for row in records]
        fig, ax = plt.subplots(figsize=(6.5, 3.1), layout="constrained")
        for (key, label), marker in zip(lines, ("o", "s")):
            ax.errorbar(x, [row[key] for row in records],
                        yerr=[row[key + "_ci95"] for row in records],
                        marker=marker, capsize=3, label=label)
        ax.set(xlabel=xlabel, ylabel=ylabel, xticks=x)
        ax.grid(alpha=0.25)
        ax.legend(loc="best")
        fig.savefig(out / f"figure_{number}.png", dpi=200)
        plt.close(fig)


def experiment(out):
    out.mkdir(parents=True, exist_ok=True)
    verify()
    generated = [packet(i) for i in range(N)]
    settings = [("delay", a, 0) for a in AMPLITUDES]
    settings += [("loss", 80, p) for p in LOSSES]
    runs = []
    summary = []
    with gzip.open(out / "trace.csv.gz", "wt", newline="", encoding="utf-8-sig") as file:
        writer = csv.writer(file)
        writer.writerow((*KEYS, "seed", *TRACE_FIELDS))
        for group, config in enumerate(settings):
            series, amplitude, loss_pct = config
            metrics = []
            for rep in range(REPEATS):
                seed = 36000 + group * 100 + rep
                values, rows, archive = simulate(generated, amplitude, loss_pct, seed)
                metrics.append(values)
                runs.append((*config, seed, *values.values()))
                writer.writerows((*config, seed, *row) for row in rows)
                if config == ("loss", 80, 5) and rep == 0:
                    save_csv(out / "example_trace.csv", TRACE_FIELDS, rows)
                    save_captures(out, rows, generated)
                    data = b"".join(frame for _, frame in archive)
                    path = out / "example.rtpbin"
                    path.write_bytes(data)
                    assert path.read_bytes() == data
                    (out / "example.sha256").write_text(
                        hashlib.sha256(data).hexdigest() + "  example.rtpbin\n",
                        encoding="ascii",
                    )
            entry = dict(zip(KEYS, config))
            for key in metrics[0]:
                sample = [values[key] for values in metrics]
                entry[key] = mean(sample)
                entry[key + "_ci95"] = 2.04523 * stdev(sample) / REPEATS**0.5
            expected_share = min(amplitude + 1, PLAYOUT - BASE + 1)
            entry["theory_deadline_pct"] = (
                (100 - loss_pct) * expected_share / (amplitude + 1)
            )
            summary.append(entry)
    save_csv(out / "runs.csv", (*KEYS, "seed", *metrics[0]), runs)
    save_csv(out / "summary.csv", summary[0], (row.values() for row in summary))
    plot(summary, out)
    import matplotlib
    (out / "run_info.txt").write_text(
        f"Python {platform.python_version()}\nMatplotlib {matplotlib.__version__}\n"
        f"Scenarios: {len(settings)}\nRuns: {len(runs)}\n"
        f"Modeled packets: {len(runs) * N}\nSelf-checks: passed\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=Path("results"))
    args = parser.parse_args()
    experiment(args.out)
