#!/usr/bin/env python3
"""Fixed-load ECMP research measurement helper (AI-assisted reference implementation).

Run inside the course fattree_ecmp.py --hash Mininet CLI, not as standalone.
Purpose: measure forward TX-byte concentration and verify offered/delivered UDP load.
Logic: reuse the four course uplinks, sample before/after, save iperf3 JSON on
both endpoints, and persist each completed trial. Modes: hashcheck, pilot, full.
Assumptions: no other traffic, unchanged topology, IPv4, equal 1200-byte UDP
datagrams, one iperf3 server per trial. The full mode uses OS-selected UDP
source ports, records them, and varies trial order reproducibly.
Limits: counters include control/other traffic; sequential reads are not atomic;
iperf3 pacing and WSL/OVS performance may affect results. The server interval
bytes are used rather than trusting the older UDP end.sum bitrate field.
Testing: syntax and synthetic parser checks only outside the actual Mininet lab.
Fallback: inspect raw logs if parsing fails; do not infer missing results.
If 32 Mb/s is unsustainable, use a common lower rate for all conditions,
document the change and retain the original runs. Do not edit away failures.
Review/adapt comments yourself and disclose AI assistance in the paper.
"""
import csv
import datetime as dt
import json
import random
import re
import shlex
import subprocess
import time
from pathlib import Path

PORTS = (("a00", 3, "c00"), ("a00", 4, "c01"),
         ("a01", 3, "c10"), ("a01", 4, "c11"))
TX = re.compile(r"(?m)^\s*tx\s+pkts=(\d+),\s*bytes=(\d+)")
ROOT = Path("/work/RESEARCH_ECMP/results")

def stamp():
    return dt.datetime.now(dt.timezone.utc).isoformat()

def snapshot(folder, name):
    values = {}
    for sw, port, core in PORTS:
        cmd = ["ovs-ofctl", "-O", "OpenFlow13", "dump-ports", sw, str(port)]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        (folder / f"{name}_{core}.txt").write_text(
            f"{stamp()}\n{shlex.join(cmd)}\n{result.stdout}\n{result.stderr}")
        result.check_returncode()
        match = TX.search(result.stdout)
        if not match:
            raise ValueError(f"Missing TX counters: {sw} port {port}")
        values[core] = int(match.group(2))
    return values

def load_json(path):
    data = json.loads(path.read_text())
    if data.get("error"):
        raise ValueError(f"{path.name}: {data['error']}")
    return data

def interval_metrics(data):
    # Each interval's sum is across all parallel streams, not one stream.
    # Read locally measured bytes at each endpoint; do not treat client bytes
    # as receiver throughput (especially with older iperf3 UDP JSON output).
    sums = [item["sum"] for item in data["intervals"]
            if "sum" in item and not item["sum"].get("omitted", False)]
    seconds = sum(float(s["seconds"]) for s in sums)
    size = sum(int(s["bytes"]) for s in sums)
    if seconds <= 0 or size <= 0:
        raise ValueError("No positive measured interval bytes/time")
    return size, seconds, 8 * size / seconds / 1e6

def stop(proc):
    if proc is not None and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

def one_trial(net, out, mode, n, index, seconds, aggregate_mbps, cport=None):
    folder = out / f"N{n:02d}_trial{index:02d}"
    folder.mkdir()
    src, dst = net.get("h000"), net.get("h300")
    rate = round(aggregate_mbps * 1e6 / n)
    server_cmd = ["iperf3", "-s", "-1", "-J", "-p", "5201"]
    client_cmd = ["iperf3", "-c", "10.3.0.2", "-u", "-P", str(n),
                  "-b", str(rate), "-l", "1200", "-t", str(seconds),
                  "-i", "1", "-p", "5201", "-J"]
    if cport is not None:
        client_cmd += ["--cport", str(cport)]
    (folder / "commands.txt").write_text(
        f"{stamp()}\nh300 {shlex.join(server_cmd)}\nh000 {shlex.join(client_cmd)}\n")
    server = client = None
    try:
        with (folder/"server.json").open("w") as so, (folder/"server.stderr").open("w") as se, \
             (folder/"client.json").open("w") as co, (folder/"client.stderr").open("w") as ce:
            server = dst.popen(server_cmd, stdout=so, stderr=se)
            time.sleep(0.8)
            if server.poll() is not None:
                raise RuntimeError("Server exited before test. Inspect server logs.")
            before = snapshot(folder, "before")
            client = src.popen(client_cmd, stdout=co, stderr=ce)
            cr = client.wait(timeout=seconds+25)
            sr = server.wait(timeout=15)
            time.sleep(0.5)  # allow counter updates; not an atomic snapshot
            after = snapshot(folder, "after")
        if cr or sr:
            raise RuntimeError(f"iperf3 exit codes client={cr}, server={sr}; inspect raw logs.")
    finally:
        stop(client)
        stop(server)

    c = load_json(folder/"client.json")
    s = load_json(folder/"server.json")
    keys = c["start"]["connected"]
    ports = [int(k["local_port"]) for k in keys]
    if len(ports) != n or len(set(ports)) != n:
        raise ValueError(f"Expected {n} distinct data source ports; got {ports}")
    if cport is not None and ports != [cport]:
        raise ValueError(f"Requested source port {cport}, observed {ports}")
    cb, ct, cm = interval_metrics(c)
    sb, st, sm = interval_metrics(s)
    # The loss counts come from the receiver's own final report.
    end = s["end"]
    loss = end.get("sum_received", end.get("sum"))
    if not loss or "lost_packets" not in loss or "packets" not in loss:
        raise ValueError("Receiver loss fields missing. Retain JSON and inspect schema.")
    lost, packets = int(loss["lost_packets"]), int(loss["packets"])
    if packets <= 0:
        raise ValueError("Receiver reported no packet total.")
    loss_pct = 100 * lost / packets
    delta = {k: after[k]-before[k] for k in before}
    total = sum(delta.values())
    if total <= 0 or min(delta.values()) < 0:
        raise ValueError("Invalid counter deltas; check switch state.")
    busiest = max(delta, key=delta.get)
    share = 100 * delta[busiest] / total
    warn = []
    if abs(cm-aggregate_mbps) > aggregate_mbps*.10:
        warn.append("sender outside 10% target")
    if abs(sm-aggregate_mbps) > aggregate_mbps*.10:
        warn.append("receiver outside 10% target")
    if loss_pct > 1:
        warn.append("receiver loss >1%")
    # Warnings are preserved; no data are silently excluded.
    row = dict(mode=mode, N=n, trial=index, timestamp_utc=stamp(),
               seconds_requested=seconds, per_flow_target_bps=rate,
               aggregate_target_Mbps=aggregate_mbps, source_ports=";".join(map(str, ports)),
               sender_interval_bytes=cb, sender_interval_seconds=ct, sender_Mbps=cm,
               receiver_interval_bytes=sb, receiver_interval_seconds=st, receiver_Mbps=sm,
               receiver_lost_packets=lost, receiver_reported_packets=packets,
               receiver_loss_pct=loss_pct)
    for core in delta:
        row.update({f"{core}_before":before[core], f"{core}_after":after[core],
                    f"{core}_delta":delta[core], f"{core}_share_pct":100*delta[core]/total})
    row.update(total_delta_bytes=total, busiest_link=busiest, busiest_share_pct=share,
               max_mean_ratio=4*share/100, warnings="; ".join(warn),
               raw_folder=folder.name)
    print(f"{mode} N={n} trial={index} ports={row['source_ports']} "
          f"TX shares={[round(100*x/total,2) for x in delta.values()]} "
          f"busiest={busiest} {share:.2f}% "
          f"sender={cm:.3f} receiver={sm:.3f} Mb/s loss={loss_pct:.3f}% "
          f"{row['warnings']}", flush=True)
    return row

def run(net, mode="pilot", aggregate_mbps=32):
    if mode not in ("hashcheck", "pilot", "full"):
        raise ValueError("MODE must be hashcheck, pilot or full")
    if aggregate_mbps <= 0:
        raise ValueError("Aggregate rate must be positive")
    out = ROOT / (mode + "_" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ"))
    out.mkdir(parents=True)
    print("Saving to", out, flush=True)
    # Save configuration, including independent per-switch selection seeds.
    for sw in ("e00", "a00", "a01"):
        result = subprocess.run(["ovs-ofctl","-O","OpenFlow15","dump-groups",sw],
                                capture_output=True,text=True,check=True,timeout=15)
        (out/f"groups_{sw}.txt").write_text(result.stdout+result.stderr)
        print(result.stdout.strip(), flush=True)
        if "selection_method=hash" not in result.stdout or "udp_src" not in result.stdout:
            raise RuntimeError("Explicit UDP-field hash not found. Do not proceed.")
    if mode == "hashcheck":
        plan = [(1, i, 3, 1, 41000+i) for i in range(1,9)]
    elif mode == "pilot":
        plan = [(n, 1, 20, aggregate_mbps, None) for n in (4,32)]
    else:
        plan = [(n, i, 20, aggregate_mbps, None)
                for n in (4,8,16,32) for i in range(1,11)]
        random.Random(6410).shuffle(plan)
    (out/"plan.json").write_text(json.dumps(plan,indent=2))
    csv_path = out/"trials.csv"
    rows = []
    for n,i,seconds,rate,cp in plan:
        try:
            row = one_trial(net,out,mode,n,i,seconds,rate,cp)
        except Exception as exc:
            (out/"failure.txt").write_text(f"{stamp()} N={n} trial={i}: {exc}\n")
            print(f"STOPPED: {exc}. Raw evidence retained in {out}", flush=True)
            raise
        with csv_path.open("a",newline="") as f:
            w = csv.DictWriter(f,fieldnames=list(row))
            if not rows:
                w.writeheader()
            w.writerow(row)
        rows.append(row)
        time.sleep(1)
    print(f"Completed {len(rows)}/{len(plan)} trials. CSV: {csv_path}", flush=True)
    if mode == "hashcheck":
        dominant = sorted({r["busiest_link"] for r in rows})
        print("Dominant uplinks observed:", dominant, flush=True)
        if len(dominant)<2:
            print("WARNING: no path diversity demonstrated; investigate before full run.")
    if mode in ("hashcheck","pilot"):
        print("Review logs and warnings before starting full mode.",flush=True)

if __name__ == "__main__":
    if "net" not in globals():
        raise SystemExit("Run from Mininet CLI with live net=net.")
    run(net, str(globals().get("MODE","pilot")), float(globals().get("AGGREGATE_MBPS",32)))
