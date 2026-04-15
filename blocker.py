import subprocess
import time
from collections import defaultdict
import re

THRESHOLD = 20
TIME_WINDOW = 10
blocked = set()
packet_times = defaultdict(list)

def block_host(ip):
    if ip not in blocked:
        blocked.add(ip)
        subprocess.run([
            'ovs-ofctl', 'add-flow', 's1',
            f'priority=100,ip,nw_src={ip},actions=drop'
        ])
        msg = f"[BLOCKED] Host {ip} blocked at {time.strftime('%H:%M:%S')}"
        print(msg)
        with open('block_log.txt', 'a') as f:
            f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} - BLOCKED {ip}\n")

def monitor():
    print("[*] Dynamic Host Blocker started...")
    print(f"[*] Threshold: {THRESHOLD} packets in {TIME_WINDOW} seconds")
    
    proc = subprocess.Popen(
        ['tcpdump', '-i', 's1-eth3', '-n', '--immediate-mode', '-l','src host 10.0.0.3'],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True
    )
    
    for line in proc.stdout:
        now = time.time()
        # Extract source IP
        match = re.search(r'IP (\d+\.\d+\.\d+\.\d+) >', line)
        if match:
            src_ip = match.group(1)
            if src_ip in blocked:
                continue
            
            packet_times[src_ip].append(now)
            packet_times[src_ip] = [
                t for t in packet_times[src_ip] 
                if now - t < TIME_WINDOW
            ]
            count = len(packet_times[src_ip])
            print(f"[INFO] {src_ip}: {count} packets in last {TIME_WINDOW}s")
            
            if count > THRESHOLD:
                print(f"[ALERT] {src_ip} is suspicious!")
                block_host(src_ip)

if __name__ == '__main__':
    monitor()
