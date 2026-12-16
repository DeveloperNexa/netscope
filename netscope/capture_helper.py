#!/usr/bin/env python3
"""NETSCOPE capture helper. Runs with raw-socket rights (python-cap); it never imports Qt.
The GUI starts it as a child process and stops it by closing its stdin.
  sniff  IFACE BPF            -> binary frames on stdout: '!dIB' (time, length, kind 0=Ether 1=IP) + bytes
  arp    IFACE NETWORK        -> lines 'ip mac' on stdout (one ARP sweep)
  record IFACE BPF OUTFILE    -> writes PCAPNG; prints the packet count every 500 ms"""
import sys, os, struct, threading, time, ipaddress

def die(msg, code=1):
    sys.stderr.write(str(msg).strip() + '\n'); sys.stderr.flush(); os._exit(code)

def watch_stdin(stop):
    def w():
        try: sys.stdin.buffer.read()
        except Exception: pass
        stop.set()
    threading.Thread(target=w, daemon=True).start()

def main():
    if len(sys.argv) < 3: die('usage: capture_helper.py sniff|arp|record IFACE ...')
    mode, iface = sys.argv[1], sys.argv[2]
    try:
        from scapy.all import AsyncSniffer, srp, Ether, ARP, conf
        from scapy.utils import PcapNgWriter
    except Exception as e:
        die(f'Scapy unavailable: {e}')
    stop = threading.Event()

    if mode == 'arp':
        net = ipaddress.ip_network(sys.argv[3], strict=False)
        targets = [str(h) for h in net.hosts()]
        try:
            ans, _ = srp(Ether(dst='ff:ff:ff:ff:ff:ff')/ARP(pdst=targets), iface=iface, timeout=3, retry=1, verbose=0, inter=0.005)
        except Exception as e:
            die(f'Sweep error: {e}')
        for _, r in ans: print(r.psrc, r.hwsrc.lower())
        sys.stdout.flush(); return

    bpf = sys.argv[3] if len(sys.argv) > 3 else ''
    watch_stdin(stop)

    if mode == 'sniff':
        out = sys.stdout.buffer; lock = threading.Lock()
        def on(p):
            try:
                raw = bytes(p); kind = 0 if p.__class__.__name__ == 'Ether' else 1
                with lock: out.write(struct.pack('!dIB', float(p.time), len(raw), kind) + raw)
            except Exception: pass
        def flusher():
            while not stop.is_set():
                time.sleep(0.1)
                try:
                    with lock: out.flush()
                except Exception: stop.set()
        threading.Thread(target=flusher, daemon=True).start()
        sn = AsyncSniffer(iface=iface, filter=bpf or None, prn=on, store=False)
        try: sn.start()
        except Exception as e: die(e)
        while not stop.is_set():
            time.sleep(0.2)
            if sn.thread is not None and not sn.thread.is_alive():
                die(getattr(sn, 'exception', None) or 'The sniffer stopped unexpectedly.')
        try:
            if sn.running: sn.stop(join=False)
        except Exception: pass
        os._exit(0)

    if mode == 'record':
        path = sys.argv[4]; count = [0]; lock = threading.Lock()
        try: w = PcapNgWriter(path)
        except Exception as e: die(e)
        def on(p):
            with lock:
                try: w.write(p); count[0] += 1
                except Exception: pass
        sn = AsyncSniffer(iface=iface, filter=bpf or None, prn=on, store=False)
        try: sn.start()
        except Exception as e: die(e)
        while not stop.is_set():
            time.sleep(0.5)
            print(count[0]); sys.stdout.flush()
            if sn.thread is not None and not sn.thread.is_alive():
                with lock:
                    try: w.close()
                    except Exception: pass
                die(getattr(sn, 'exception', None) or 'The recorder stopped unexpectedly.')
        try:
            if sn.running: sn.stop(join=True)
        except Exception: pass
        with lock:
            try: w.close()
            except Exception: pass
        return

    die(f'unknown mode: {mode}')

if __name__ == '__main__':
    main()
