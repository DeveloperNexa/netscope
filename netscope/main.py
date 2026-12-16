#!/usr/bin/env python3
"""NETSCOPE - local network traffic and image analyzer (authorized networks only)."""
import sys, os, re, time, socket, struct, ipaddress, threading, traceback, faulthandler, hashlib, shlex, subprocess
from collections import deque
from pathlib import Path
from datetime import datetime

from PySide6.QtCore import Qt, QThread, Signal, QSize, QTimer, QPointF, QItemSelectionModel
from PySide6.QtGui import QIcon, QColor, QFont, QPixmap, QPainter, QPen, QBrush, QPainterPath, QLinearGradient
from PySide6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QPushButton, QComboBox, QLineEdit, QTableWidget, QTableWidgetItem, QTabWidget,
    QFrame, QFileDialog, QMessageBox, QGridLayout, QListWidget, QListWidgetItem, QSplitter,
    QTextEdit, QPlainTextEdit, QHeaderView, QStatusBar, QCheckBox, QSpinBox)

SCAPY_ERR = ''
try:
    from scapy.all import AsyncSniffer, PcapReader, get_if_list, Ether, IP, IPv6, TCP, UDP, DNS, Raw, ARP
    from scapy.utils import PcapNgWriter
    SCAPY_OK = True
except Exception as _e:
    SCAPY_OK = False
    SCAPY_ERR = str(_e)

APP_DIR = Path.home() / '.netscope'
IMAGE_DIR = APP_DIR / 'images'
CAPTURE_DIR = APP_DIR / 'captures'
for _d in (APP_DIR, IMAGE_DIR, CAPTURE_DIR):
    try: _d.mkdir(parents=True, exist_ok=True)
    except OSError: pass

MAX_ROWS = 5000          # rows kept in each live table
MAX_PACKETS = 5000       # packets kept in memory for analysis
MAX_IMAGE_ITEMS = 500    # thumbnails kept in the image viewer
PCAP_PACKET_LIMIT = 200000

# Application-wide dark theme (applied in main()). Object names match the ones set in MainWindow / MetricCard.
DARK_STYLE = '''
* { font-family: "Noto Sans", "Segoe UI", "DejaVu Sans", sans-serif; }
QWidget { background-color: #0b1626; color: #d6e6f7; font-size: 10pt; }
QMainWindow, QDialog { background-color: #0b1626; }
QLabel { background: transparent; }
QLabel#Brand { font-size: 20pt; font-weight: 900; color: #55d6ff; }
QLabel#Muted { color: #8fa8c4; font-size: 9pt; }
QLabel#MetricTitle { color: #8fa8c4; font-size: 8pt; font-weight: 700; }
QLabel#Metric { font-size: 19pt; font-weight: 800; }

QFrame#Sidebar { background-color: #09121f; border-right: 1px solid #1b3048; }
QFrame#Panel { background-color: #101f32; border: 1px solid #263e59; border-radius: 12px; }
QFrame#Panel QLabel { border: none; }

QPushButton { background-color: #16293f; border: 1px solid #284664; border-radius: 8px; padding: 7px 14px; color: #d6e6f7; font-weight: 600; }
QPushButton:hover { background-color: #1d3a57; border-color: #36bde8; }
QPushButton:pressed { background-color: #0f2438; }
QPushButton:disabled { background-color: #0f1b2b; border-color: #1b2f45; color: #5b7390; }
QPushButton#Primary { background-color: #0a6f99; border: 1px solid #25c8f2; color: #ffffff; }
QPushButton#Primary:hover { background-color: #0d86b8; }
QPushButton#Primary:disabled { background-color: #0f1b2b; border-color: #1b2f45; color: #5b7390; }
QPushButton#Danger { background-color: #7a2230; border: 1px solid #e4566d; color: #ffffff; }
QPushButton#Danger:hover { background-color: #9a2b3c; }
QPushButton#Danger:disabled { background-color: #0f1b2b; border-color: #1b2f45; color: #5b7390; }

QLineEdit, QComboBox, QSpinBox, QTextEdit, QPlainTextEdit, QListWidget {
    background-color: #0e1b2d; border: 1px solid #284664; border-radius: 7px; color: #e3f0fc;
    selection-background-color: #0a6f99; selection-color: #ffffff; }
QLineEdit, QComboBox, QSpinBox { padding: 6px 9px; }
QTextEdit, QPlainTextEdit { padding: 6px; }
QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QTextEdit:focus, QPlainTextEdit:focus { border-color: #35c9f1; }
QComboBox::drop-down { border: none; width: 22px; }
QComboBox QAbstractItemView { background-color: #0e1b2d; border: 1px solid #284664; color: #e3f0fc;
    selection-background-color: #0a6f99; outline: none; }

QCheckBox { spacing: 8px; background: transparent; }
QCheckBox::indicator { width: 16px; height: 16px; border: 1px solid #3a5a7c; border-radius: 4px; background: #0e1b2d; }
QCheckBox::indicator:hover { border-color: #35c9f1; }
QCheckBox::indicator:checked { background: #1ab6e6; border-color: #35c9f1; }

QTableWidget { background-color: #0d1a2b; alternate-background-color: #11223a; gridline-color: #1b3048;
    border: 1px solid #263e59; border-radius: 8px; selection-background-color: #0a5f86; selection-color: #ffffff; }
QTableWidget::item { padding: 3px 6px; border: none; }
QHeaderView::section { background-color: #15283f; color: #9fc4e6; padding: 6px 8px; border: none;
    border-right: 1px solid #0b1626; border-bottom: 1px solid #284664; font-weight: 700; }
QTableCornerButton::section { background-color: #15283f; border: none; }

QTabWidget::pane { border: 1px solid #263e59; border-radius: 8px; top: -1px; background: #0b1626; }
QTabBar::tab { background: #12233a; color: #9fb7d1; padding: 8px 18px; border: 1px solid #263e59; border-bottom: none;
    border-top-left-radius: 7px; border-top-right-radius: 7px; margin-right: 3px; }
QTabBar::tab:selected { background: #0a6f99; color: #ffffff; border-color: #25c8f2; }
QTabBar::tab:hover:!selected { background: #1a3550; color: #ffffff; }

QSplitter::handle { background-color: #16293f; }
QSplitter::handle:horizontal { width: 5px; }
QSplitter::handle:vertical { height: 5px; }

QScrollBar:vertical { background: #0b1626; width: 12px; margin: 0; }
QScrollBar::handle:vertical { background: #2a4766; min-height: 28px; border-radius: 5px; margin: 2px; }
QScrollBar::handle:vertical:hover { background: #3a638c; }
QScrollBar:horizontal { background: #0b1626; height: 12px; margin: 0; }
QScrollBar::handle:horizontal { background: #2a4766; min-width: 28px; border-radius: 5px; margin: 2px; }
QScrollBar::handle:horizontal:hover { background: #3a638c; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; background: none; border: none; }
QScrollBar::add-page, QScrollBar::sub-page { background: none; }

QStatusBar { background-color: #09121f; color: #8fa8c4; border-top: 1px solid #1b3048; }
QStatusBar::item { border: none; }
QToolTip { background-color: #15283f; color: #e8f5ff; border: 1px solid #35c9f1; padding: 5px; }
QMessageBox { background-color: #0b1626; }
QMessageBox QLabel { color: #d6e6f7; }
'''


PYCAP = '/usr/lib/netscope/python-cap'
HELPER_PY = str(Path(__file__).resolve().with_name('capture_helper.py'))


def cap_command(args):
    """Command line that runs the capture helper with raw-socket rights, or None when this user may not use it.
    The window itself always runs as a normal program; only this small helper holds the capability."""
    base = [PYCAP, HELPER_PY] + [str(a) for a in args]
    if os.access(PYCAP, os.X_OK): return base
    try:
        import grp, pwd
        member = pwd.getpwuid(os.getuid()).pw_name in grp.getgrnam('netscope').gr_mem
    except Exception:
        member = False
    if member and os.path.exists(PYCAP) and os.path.exists('/usr/bin/sg'):
        return ['sg', 'netscope', '-c', ' '.join(shlex.quote(a) for a in base)]   # group added but session not refreshed yet
    return None


def helper_env():
    env = dict(os.environ); env['PYTHONHOME'] = '/usr'; env['PYTHONDONTWRITEBYTECODE'] = '1'
    return env


def has_capture_rights():
    """True if packets can be captured: directly (root / CAP_NET_RAW) or through the capture helper."""
    return has_direct_rights() or cap_command(['sniff']) is not None


def has_direct_rights():
    """True if this process itself can open raw sockets (root or CAP_NET_RAW)."""
    try:
        if os.geteuid() == 0: return True
        with open('/proc/self/status') as f:
            for line in f:
                if line.startswith('CapEff:'):
                    return bool(int(line.split()[1], 16) & (1 << 13))   # CAP_NET_RAW
    except Exception:
        pass
    return False


def default_interface(names):
    """Prefer the interface that carries the default route, then any non-loopback interface that is up."""
    try:
        with open('/proc/net/route') as f:
            for line in list(f)[1:]:
                parts=line.split()
                if len(parts)>2 and parts[1]=='00000000' and parts[0] in names: return parts[0]
    except Exception: pass
    for n in names:
        if n == 'lo': continue
        try:
            if open(f'/sys/class/net/{n}/operstate').read().strip() == 'up': return n
        except Exception: pass
    for n in names:
        if n != 'lo': return n
    return names[0] if names else 'lo'


GRANT_HELPER = '/usr/lib/netscope/grant-access'
PERMISSION_TEXT = ('This process cannot open raw sockets (it needs root or CAP_NET_RAW), so {what} would fail with '
                   '"Operation not permitted".\n\nPress "Grant access" once: you will be asked for your password, NETSCOPE '
                   'gives itself capture permission. No log-out or restart is needed.')


def interface_names():
    names = []
    if SCAPY_OK:
        try: names = [n for n in get_if_list() if n]
        except Exception: names = []
    if not names:
        try: names = sorted(os.listdir('/sys/class/net'))
        except Exception: names = []
    return names or ['lo']


def local_network(iface):
    """Private IPv4 network of `iface` (clamped to a /24 so a sweep never exceeds 256 addresses), or None."""
    try:
        import fcntl
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sk:
            req=struct.pack('256s',iface[:15].encode())
            ip=socket.inet_ntoa(fcntl.ioctl(sk.fileno(),0x8915,req)[20:24])       # SIOCGIFADDR
            mask=socket.inet_ntoa(fcntl.ioctl(sk.fileno(),0x891b,req)[20:24])     # SIOCGIFNETMASK
        ifc=ipaddress.ip_interface(f'{ip}/{mask}')
        net=ifc.network if ifc.network.prefixlen>=24 else ipaddress.ip_network(f'{ifc.ip}/24',strict=False)
        if net.is_loopback or not (net.is_private or net.is_link_local): return None
        return net
    except Exception:
        return None


ANSI_RE = re.compile(r'\x1b\[[0-9;]*m')

TOP_PORTS = [7,9,13,21,22,23,25,26,37,53,79,80,81,88,106,110,111,113,119,135,139,143,144,179,199,389,427,443,444,445,465,
    513,514,515,543,544,548,554,587,631,646,873,990,993,995,1025,1026,1027,1028,1029,1110,1433,1720,1723,1755,1900,2000,
    2001,2049,2121,2717,3000,3128,3306,3389,3986,4899,5000,5009,5051,5060,5101,5190,5357,5432,5631,5666,5800,5900,6000,
    6001,6646,7070,8000,8008,8009,8080,8081,8443,8888,9100,9999,10000,32768,49152,49153,49154,49155,49156,49157]


def make_display_filter(text):
    """Small built-in display filter. Terms joined by 'and': a protocol (tcp, udp, dns, arp, icmp), 'port == N' (also
    tcp.port / udp.port), 'ip.addr/ip.src/ip.dst == A', a leading 'not', or free text matched against the summary."""
    text=(text or '').strip().lower()
    if not text: return None
    terms=[t.strip() for t in re.split(r'\s+and\s+|&&',text) if t.strip()]
    def one(term,pkt,row):
        neg=False
        if term.startswith('not '): neg=True; term=term[4:].strip()
        ok=False
        m=re.match(r'^(?:(tcp|udp)\.)?port\s*==?\s*(\d+)$',term)
        a=re.match(r'^ip(?:v6)?\.(addr|src|dst)\s*==?\s*(\S+)$',term)
        if m:
            proto,port=m.group(1),int(m.group(2))
            for layer in ((TCP,UDP) if not proto else ((TCP,) if proto=='tcp' else (UDP,))):
                if pkt.haslayer(layer) and port in (pkt[layer].sport,pkt[layer].dport): ok=True
        elif a:
            kind,val=a.groups(); ips=[]
            for L in (IP,IPv6):
                if pkt.haslayer(L):
                    if kind in ('addr','src'): ips.append(pkt[L].src)
                    if kind in ('addr','dst'): ips.append(pkt[L].dst)
            ok=val in ips
        elif term==row[3].lower(): ok=True
        else: ok=term in row[5].lower() or term in row[1].lower() or term in row[2].lower()
        return ok!=neg
    return lambda pkt,row: all(one(t,pkt,row) for t in terms)


class Recorder:
    """Writes the traffic seen on an interface to a PCAPNG file using scapy (no external recorder)."""
    def __init__(self, iface, bpf, path):
        self.path=path; self.count=0; self._lock=threading.Lock(); self.writer=PcapNgWriter(str(path))
        self.sniffer=AsyncSniffer(iface=iface,filter=bpf or None,prn=self._on,store=False)
    def _on(self,p):
        with self._lock:
            try: self.writer.write(p); self.count+=1
            except Exception: pass
    def start(self): self.sniffer.start()
    def alive(self): return self.sniffer.thread is not None and self.sniffer.thread.is_alive()
    def error(self): return str(getattr(self.sniffer,'exception',None) or '')
    def stop(self):
        try:
            if self.sniffer.running: self.sniffer.stop(join=True)
        except Exception: pass
        with self._lock:
            try: self.writer.close()
            except Exception: pass


class HelperRecorder:
    """Same interface as Recorder, but the PCAPNG file is written by the capture helper."""
    def __init__(self, iface, bpf, path):
        self.iface=iface; self.bpf=bpf; self.path=path; self.count=0; self.proc=None; self._err=''
    def start(self):
        cmd=cap_command(['record',self.iface,self.bpf or '',str(self.path)])
        if cmd is None: raise RuntimeError('capture permission is missing')
        self.proc=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=helper_env(),text=True,bufsize=1)
        def out():
            for line in self.proc.stdout:
                try: self.count=int(line.strip())
                except ValueError: pass
        def err(): self._err=self.proc.stderr.read()
        threading.Thread(target=out,daemon=True).start(); threading.Thread(target=err,daemon=True).start()
    def alive(self): return self.proc is not None and self.proc.poll() is None
    def error(self): return (self._err or '').strip()
    def stop(self):
        if self.proc is None: return
        try: self.proc.stdin.close()
        except Exception: pass
        try: self.proc.wait(5)
        except Exception:
            try: self.proc.kill()
            except Exception: pass


class DiscoveryWorker(QThread):
    """ARP sweep of one local /24 (scapy). Repeats every 30 s while `continuous` is set (capture running)."""
    host=Signal(str,str); log=Signal(str)
    def __init__(self, iface, net, continuous=False):
        super().__init__(); self.iface=iface; self.net=net; self.continuous=continuous; self._stop=threading.Event()
    def request_stop(self): self._stop.set()
    def run(self):
        direct=has_direct_rights()
        if direct:
            try: from scapy.all import srp
            except Exception as e: self.log.emit(f'Scapy unavailable: {e}'); return
        targets=[str(h) for h in self.net.hosts()]; rounds=0
        while not self._stop.is_set():
            rounds+=1; self.log.emit(f'ARP sweep of {self.net} (round {rounds})')
            found=[]
            try:
                if direct:
                    ans,_=srp(Ether(dst='ff:ff:ff:ff:ff:ff')/ARP(pdst=targets),iface=self.iface,timeout=3,retry=1,verbose=0,inter=0.005)
                    found=[(r.psrc,r.hwsrc.lower()) for _,r in ans]
                else:
                    cmd=cap_command(['arp',self.iface,str(self.net)])
                    if cmd is None: self.log.emit('Sweep error: capture permission is missing'); break
                    r=subprocess.run(cmd,capture_output=True,text=True,timeout=90,env=helper_env(),stdin=subprocess.DEVNULL)
                    if r.returncode!=0: self.log.emit('Sweep error: '+(r.stderr.strip() or 'capture helper failed')); break
                    found=[tuple(l.split()[:2]) for l in r.stdout.splitlines() if len(l.split())>=2]
            except Exception as e:
                self.log.emit(f'Sweep error: {e}'); break
            for ip,mac in found: self.host.emit(ip,mac)
            if not self.continuous: break
            for _ in range(60):
                if self._stop.is_set(): break
                self.msleep(500)


class PortScanWorker(QThread):
    """TCP connect check of common ports with plain sockets (no external scanner)."""
    result=Signal(str,str); log=Signal(str)
    def __init__(self, ips):
        super().__init__(); self.ips=list(ips); self._stop=threading.Event()
    def request_stop(self): self._stop.set()
    @staticmethod
    def _probe(ip,port):
        try:
            with socket.create_connection((ip,port),timeout=0.7): return port
        except OSError: return None
    def run(self):
        from concurrent.futures import ThreadPoolExecutor
        for ip in self.ips:
            if self._stop.is_set(): break
            self.log.emit(f'Checking {len(TOP_PORTS)} ports on {ip}')
            found=[]
            with ThreadPoolExecutor(max_workers=100) as ex:
                futs=[ex.submit(self._probe,ip,p) for p in TOP_PORTS]
                for f in futs:
                    if self._stop.is_set(): ex.shutdown(wait=False,cancel_futures=True); break
                    p=f.result()
                    if p:
                        try: name=socket.getservbyport(p,'tcp')
                        except OSError: name='unknown'
                        found.append(f'{p}/{name}')
            if not self._stop.is_set(): self.result.emit(ip,', '.join(sorted(found,key=lambda x:int(x.split('/')[0]))) or 'none open')


class LogView(QPlainTextEdit):
    """Read-only log with a hard line limit. Much faster than QTextEdit and cannot grow without bound
    (huge outputs used to freeze the whole window)."""
    def __init__(self, parent=None, max_lines=20000):
        super().__init__(parent); self.setReadOnly(True); self.setMaximumBlockCount(max_lines)
    def append(self, text):
        self.appendPlainText(str(text))
        self.verticalScrollBar().setValue(self.verticalScrollBar().maximum())


def packet_info(pkt):
    try: ts = datetime.fromtimestamp(float(pkt.time)).strftime('%H:%M:%S.%f')[:-3]
    except Exception: ts = '--:--:--'
    src = dst = '—'; proto = 'OTHER'; sport = dport = ''
    length = len(pkt)
    if IP in pkt:
        src, dst = pkt[IP].src, pkt[IP].dst
    elif IPv6 in pkt:
        src, dst = pkt[IPv6].src, pkt[IPv6].dst
    elif ARP in pkt:
        proto = 'ARP'; src, dst = pkt[ARP].psrc, pkt[ARP].pdst
    if TCP in pkt:
        proto, sport, dport = 'TCP', str(pkt[TCP].sport), str(pkt[TCP].dport)
    elif UDP in pkt:
        proto, sport, dport = 'UDP', str(pkt[UDP].sport), str(pkt[UDP].dport)
    if DNS in pkt: proto = 'DNS'
    if pkt.haslayer('ICMP') or pkt.haslayer('ICMPv6ND_NS') or pkt.haslayer('ICMPv6EchoRequest'): proto = 'ICMP'
    if sport or dport:
        src = f'{src}:{sport}' if sport else src
        dst = f'{dst}:{dport}' if dport else dst
    summary = f'{proto} {src} → {dst}'
    return [ts, src, dst, proto, str(length), summary]


def extract_image_bytes(data: bytes):
    """Extract complete image signatures from a single observed payload (no TCP stream reassembly)."""
    signatures = [
        (b'\xff\xd8\xff', 'jpg', b'\xff\xd9'),
        (b'\x89PNG\r\n\x1a\n', 'png', b'IEND\xaeB`\x82'),
        (b'GIF87a', 'gif', b';'), (b'GIF89a', 'gif', b';'),
        (b'RIFF', 'webp', b'WEBP')
    ]
    found = []
    for sig, ext, end in signatures:
        start = 0
        while True:
            idx = data.find(sig, start)
            if idx < 0: break
            if ext == 'webp':
                if idx + 12 <= len(data) and data[idx+8:idx+12] == b'WEBP':
                    size = struct.unpack('<I', data[idx+4:idx+8])[0] + 8
                    chunk = data[idx:idx+min(size, len(data)-idx)]
                    if len(chunk) >= 16: found.append((ext, chunk))
            else:
                end_idx = data.find(end, idx + len(sig))
                if end_idx >= 0:
                    end_idx += len(end)
                    chunk = data[idx:end_idx]
                    if len(chunk) > 100: found.append((ext, chunk))
            start = idx + len(sig)
    return found


class CaptureWorker(QThread):
    """Sniffs with scapy's AsyncSniffer and hands packets to the GUI in batches.

    Fixes: (1) the old sniff(stop_filter=...) only checked the stop flag when a packet arrived, so Stop on a
    quiet network never ended the thread and the window crashed with 'QThread destroyed while running';
    (2) one Qt signal per packet flooded the GUI thread and froze the app on busy networks."""
    batch = Signal(object)     # list of packets
    error = Signal(str)
    MAX_BUFFER = 20000

    def __init__(self, iface, bpf=''):
        super().__init__(); self.iface = iface; self.bpf = bpf
        self._stop_evt = threading.Event(); self._lock = threading.Lock(); self._buf = []; self.dropped = 0

    def _on_packet(self, p):
        with self._lock:
            if len(self._buf) < self.MAX_BUFFER: self._buf.append(p)
            else: self.dropped += 1

    def _flush(self):
        with self._lock: buf, self._buf = self._buf, []
        if buf: self.batch.emit(buf)

    def run(self):
        if not SCAPY_OK:
            self.error.emit(f'Scapy is not installed or failed to load ({SCAPY_ERR}). Run install.sh first.'); return
        if not has_direct_rights():
            self._run_helper(); return
        sniffer = None
        try:
            sniffer = AsyncSniffer(iface=self.iface, filter=self.bpf or None, prn=self._on_packet, store=False)
            sniffer.start()
            while not self._stop_evt.is_set():
                self.msleep(200)
                self._flush()
                if sniffer.thread is not None and not sniffer.thread.is_alive():
                    ex = sniffer.exception
                    self.error.emit(str(ex) if ex else 'The sniffer stopped unexpectedly.'); break
        except Exception as e:
            self.error.emit(str(e))
        finally:
            try:
                if sniffer is not None and sniffer.running: sniffer.stop(join=False)
            except Exception: pass
            try:
                if sniffer is not None and sniffer.thread is not None: sniffer.thread.join(2)
            except Exception: pass
            self._flush()

    def _run_helper(self):
        cmd = cap_command(['sniff', self.iface, self.bpf or ''])
        if cmd is None:
            self.error.emit('Capture permission is missing.'); return
        try:
            proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=helper_env())
        except Exception as e:
            self.error.emit(f'Could not start the capture helper: {e}'); return
        errbuf = []
        threading.Thread(target=lambda: errbuf.append(proc.stderr.read().decode('utf-8', 'replace')), daemon=True).start()
        def pump():
            hdr = struct.Struct('!dIB'); f = proc.stdout
            try:
                while True:
                    h = f.read(hdr.size)
                    if len(h) < hdr.size: break
                    ts, n, kind = hdr.unpack(h); raw = f.read(n)
                    if len(raw) < n: break
                    try:
                        if kind == 0: pkt = Ether(raw)
                        else: pkt = IPv6(raw) if raw[:1] and (raw[0] >> 4) == 6 else IP(raw)
                        pkt.time = ts; self._on_packet(pkt)
                    except Exception: pass
            except Exception: pass
        t = threading.Thread(target=pump, daemon=True); t.start()
        try:
            while not self._stop_evt.is_set():
                self.msleep(200); self._flush()
                if proc.poll() is not None:
                    t.join(1); self._flush(); time.sleep(0.2)
                    self.error.emit((errbuf[0].strip() if errbuf else '') or 'The capture helper stopped unexpectedly.'); break
        finally:
            try: proc.stdin.close()
            except Exception: pass
            try: proc.wait(3)
            except Exception:
                try: proc.kill()
                except Exception: pass
            t.join(2); self._flush()

    def request_stop(self): self._stop_evt.set()


class PcapLoader(QThread):
    """Reads a capture file in the background, streaming (PcapReader) instead of loading it all in RAM."""
    chunk = Signal(object, object)   # rows, images[(ext, bytes)]
    done = Signal(int, bool)         # packets read, truncated
    failed = Signal(str)

    def __init__(self, path):
        super().__init__(); self.path = path; self._stop = False

    def request_stop(self): self._stop = True

    def run(self):
        rows, images, count, truncated = [], [], 0, False
        try:
            with PcapReader(self.path) as reader:
                for pkt in reader:
                    if self._stop: break
                    if count >= PCAP_PACKET_LIMIT: truncated = True; break
                    count += 1
                    try:
                        rows.append(packet_info(pkt))
                        if Raw in pkt: images.extend(extract_image_bytes(bytes(pkt[Raw].load)))
                    except Exception:
                        pass
                    if len(rows) >= 500:
                        self.chunk.emit(rows, images); rows, images = [], []
            if rows or images: self.chunk.emit(rows, images)
            self.done.emit(count, truncated)
        except Exception as e:
            self.failed.emit(str(e))


class MetricCard(QFrame):
    def __init__(self, title, value='0', accent='#55d6ff'):
        super().__init__(); self.setObjectName('MetricCardFrame'); self.setStyleSheet('QFrame#MetricCardFrame{background:#101f32;border:1px solid #263e59;border-radius:12px;} QLabel{background:transparent;border:none;}')
        lay=QVBoxLayout(self); lay.setContentsMargins(15,12,15,12)
        t=QLabel(title.upper()); t.setObjectName('MetricTitle')
        self.value=QLabel(value); self.value.setObjectName('Metric'); self.value.setStyleSheet(f'color:{accent};')
        lay.addWidget(t); lay.addWidget(self.value)
    def set_value(self, value): self.value.setText(str(value))


class TrafficChart(QWidget):
    """Lightweight native Qt traffic chart; no plotting dependency required."""
    def __init__(self, parent=None):
        super().__init__(parent)
        self.values = [0.0] * 60
        self.state = ''          # '' (idle) | 'LIVE' | 'STOPPED'
        self.setMinimumHeight(190)
        self.setSizePolicy(self.sizePolicy().horizontalPolicy(), self.sizePolicy().verticalPolicy())

    def set_state(self, state):
        self.state = state; self.update()

    def push(self, value):
        self.values.append(max(0.0, float(value)))
        self.values = self.values[-60:]
        self.update()

    def paintEvent(self, event):
        p=QPainter(self); p.setRenderHint(QPainter.Antialiasing)
        r=self.rect().adjusted(14,12,-14,-12)
        p.setPen(QColor('#8fa8c4')); p.setFont(QFont('Noto Sans',9,QFont.DemiBold))
        p.drawText(r.left(),r.top()+10,'NETWORK THROUGHPUT'+(f'  •  {self.state}' if self.state else ''))
        peak=max(max(self.values, default=0),1.0)
        p.setPen(QColor('#243a53'))
        plot=r.adjusted(0,27,0,-20)
        for i in range(1,4):
            y=plot.top()+plot.height()*i/4
            p.drawLine(int(plot.left()),int(y),int(plot.right()),int(y))
        path=QPainterPath()
        for i,v in enumerate(self.values):
            x=plot.left()+plot.width()*i/(len(self.values)-1)
            y=plot.bottom()-(v/peak)*plot.height()
            if i==0: path.moveTo(x,y)
            else: path.lineTo(x,y)
        fill=QPainterPath(path); fill.lineTo(plot.right(),plot.bottom()); fill.lineTo(plot.left(),plot.bottom()); fill.closeSubpath()
        grad=QLinearGradient(0,plot.top(),0,plot.bottom()); grad.setColorAt(0,QColor(35,194,238,95)); grad.setColorAt(1,QColor(35,194,238,4))
        p.fillPath(fill,QBrush(grad)); p.setPen(QPen(QColor('#35c9f1'),2.4)); p.drawPath(path)
        p.setPen(QColor('#7189a5')); p.setFont(QFont('Noto Sans',8))
        p.drawText(int(plot.left()),int(r.bottom()),'60s ago')
        p.drawText(int(plot.right()-35),int(r.bottom()),'now')
        current=self.values[-1] if self.values else 0
        if self.state!='STOPPED':
            p.setPen(QColor('#bdefff')); p.setFont(QFont('Noto Sans',9,QFont.Bold))
            p.drawText(int(r.right()-115),int(r.top()+10),f'{self._fmt(current)}/s')
        p.end()

    @staticmethod
    def _fmt(n):
        if n>=1024*1024: return f'{n/1024/1024:.2f} MB'
        if n>=1024: return f'{n/1024:.1f} KB'
        return f'{n:.0f} B'


class ProtocolChart(QWidget):
    def __init__(self,parent=None):
        super().__init__(parent); self.counts={}; self.setMinimumHeight(190)
    def set_counts(self,counts): self.counts=dict(counts); self.update()
    def paintEvent(self,event):
        p=QPainter(self); p.setRenderHint(QPainter.Antialiasing)
        r=self.rect().adjusted(14,12,-14,-12)
        p.setPen(QColor('#8fa8c4')); p.setFont(QFont('Noto Sans',9,QFont.DemiBold)); p.drawText(r.left(),r.top()+10,'PROTOCOL DISTRIBUTION')
        items=sorted(self.counts.items(),key=lambda x:x[1],reverse=True)[:5]
        total=sum(self.counts.values()) or 1
        colors=['#35c9f1','#8b7cf6','#55d6a2','#f6b85f','#e879a5']
        y=r.top()+35
        for i,(name,val) in enumerate(items):
            p.setFont(QFont('Noto Sans',8,QFont.DemiBold)); p.setPen(QColor('#c8d9eb')); p.drawText(int(r.left()),int(y+10),name)
            p.setPen(QColor('#7f96b2')); p.drawText(int(r.right()-42),int(y+10),f'{val/total:.0%}')
            bar= r.adjusted(0,0,0,0); bar_y=y+17
            p.setPen(Qt.NoPen); p.setBrush(QColor('#1b3048')); p.drawRoundedRect(int(r.left()),int(bar_y),int(r.width()),7,3,3)
            p.setBrush(QColor(colors[i%len(colors)])); p.drawRoundedRect(int(r.left()),int(bar_y),int(r.width()*val/total),7,3,3)
            y+=27
        if not items:
            p.setPen(QColor('#7189a5')); p.setFont(QFont('Noto Sans',9)); p.drawText(r,Qt.AlignCenter,'Waiting for packets…')
        p.end()


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__(); self.setWindowTitle('NETSCOPE 3.1 | Network Penetration Testing'); self.resize(1540,960); self.setMinimumSize(1050,680)
        self.worker=None; self._stopping=[]; self.live_dec_active=False; self._live_match=None; self._live_verbose=False; self.recorder=None; self.pcap_loader=None; self.total=0; self.bytes=0; self.images=0; self.packets=deque(maxlen=MAX_PACKETS); self.protocol_counts={}; self._last_chart_bytes=0; self.arp_guard_enabled=False; self.arp_table={}
        self._build_ui(); self.refresh_interfaces(); self.chart_timer=QTimer(self); self.chart_timer.timeout.connect(self.update_charts); self.rec_timer=QTimer(self); self.rec_timer.timeout.connect(self._tick_recorder)   # started by Start Capture, stopped by Stop
        self.statusBar().showMessage('Ready • Capture only on networks you own or are authorized to monitor')

    def _build_ui(self):
        root=QWidget(); outer=QHBoxLayout(root); outer.setContentsMargins(0,0,0,0); outer.setSpacing(0)
        self.sidebar=QFrame(); self.sidebar.setObjectName('Sidebar'); self.sidebar.setFixedWidth(238)
        sl=QVBoxLayout(self.sidebar); sl.setContentsMargins(18,22,18,18); sl.setSpacing(8)
        brand=QLabel('NETSCOPE'); brand.setObjectName('Brand'); sl.addWidget(brand)
        sub=QLabel('NETWORK INTELLIGENCE'); sub.setObjectName('Muted'); sl.addWidget(sub); sl.addSpacing(18)
        self.nav_buttons=[]
        nav_items=[('◈  DASHBOARD',0),('▤  PACKET LENS',1),('⌕  CAPTURE LAB',2),('⛨  ARP SHIELD',3),('ⓘ  ABOUT',4)]
        for txt,index in nav_items:
            button=QPushButton(txt); button.setCursor(Qt.PointingHandCursor); button.setMinimumHeight(43)
            button.setCheckable(True); button.setProperty('tab_index',index)
            button.setStyleSheet('QPushButton{text-align:left;padding:10px 12px;background:#14243a;border:1px solid #203a56;border-radius:8px;color:#b8cbe0;font-weight:650;} QPushButton:hover{background:#1c3854;border-color:#36bde8;} QPushButton:checked{background:#075b80;border:1px solid #25c8f2;color:#ffffff;}')
            button.clicked.connect(lambda checked=False, i=index: self.navigate(i))
            self.nav_buttons.append(button); sl.addWidget(button)
        sl.addStretch()
        outer.addWidget(self.sidebar)

        main=QWidget(); ml=QVBoxLayout(main); ml.setContentsMargins(22,16,22,18); ml.setSpacing(12)
        top=QHBoxLayout()
        title=QVBoxLayout(); h=QLabel('CYBER WATCHTOWER'); h.setStyleSheet('font-size:23pt;font-weight:900;color:#7fd8ff;letter-spacing:3px;')
        desc=QLabel('Authorized network penetration testing • live packet capture • active discovery • defensive ARP monitoring'); desc.setObjectName('Muted')
        title.addWidget(h); title.addWidget(desc); top.addLayout(title); top.addStretch()
        self.iface=QComboBox(); self.iface.setMinimumWidth(155); top.addWidget(QLabel('INTERFACE')); top.addWidget(self.iface)
        self.refresh_btn=QPushButton('↻'); self.refresh_btn.setFixedWidth(42); self.refresh_btn.clicked.connect(self.refresh_interfaces); top.addWidget(self.refresh_btn)
        self.start_btn=QPushButton('▶  Start Capture'); self.start_btn.setObjectName('Primary'); self.start_btn.clicked.connect(self.start_capture); top.addWidget(self.start_btn)
        self.stop_btn=QPushButton('■  Stop'); self.stop_btn.setObjectName('Danger'); self.stop_btn.setEnabled(False); self.stop_btn.clicked.connect(self.stop_capture); top.addWidget(self.stop_btn)
        self.record_btn=QPushButton('●  Record Session'); self.record_btn.clicked.connect(self.toggle_recorder); top.addWidget(self.record_btn)
        self.analyze_btn=QPushButton('▤  Analyze Packets'); self.analyze_btn.setObjectName('Primary')
        self.analyze_btn.setToolTip('Open analysis of the packets captured so far')
        self.analyze_btn.clicked.connect(lambda: self.navigate(1)); top.addWidget(self.analyze_btn)
        ml.addLayout(top)

        cards=QGridLayout(); cards.setSpacing(10)
        self.m_packets=MetricCard('Packets captured','0'); self.m_bytes=MetricCard('Data observed','0 B','#a7e879')
        self.m_hosts=MetricCard('Hosts found','0','#c6a5ff'); self.m_state=MetricCard('Capture state','IDLE','#ffc56b')
        for i,c in enumerate([self.m_packets,self.m_bytes,self.m_hosts,self.m_state]): cards.addWidget(c,0,i)
        ml.addLayout(cards)

        self.tabs=QTabWidget(); self.tabs.tabBar().hide(); ml.addWidget(self.tabs,1)
        self._build_live_tab(); self._build_packet_tab(); self._build_capture_lab(); self._build_arp_guard_tab(); self._build_about_tab()
        self.tabs.currentChanged.connect(self._sync_navigation)
        self.navigate(0)
        outer.addWidget(main,1); self.setCentralWidget(root)

    def _tool_page(self, title, description):
        w=QWidget(); layout=QVBoxLayout(w); layout.setContentsMargins(18,18,18,18); layout.setSpacing(10)
        h=QLabel(title); h.setStyleSheet('font-size:18pt;font-weight:800;color:#e8f5ff;')
        d=QLabel(description); d.setObjectName('Muted'); d.setWordWrap(True)
        layout.addWidget(h); layout.addWidget(d)
        return w, layout


    # ------------------------------------------------------------------ live decode (fed by the running capture)
    def _build_live_decode_tab(self):
        w,l=self._tool_page('Live Decode','Decodes the packets of the running capture in real time. It starts automatically with Start Capture and stops with Stop. The capture filter (BPF) from the Dashboard is applied first, then the display filter below.')
        row=QHBoxLayout()
        self.live_dec_auto=QCheckBox('Auto-run when capture starts'); self.live_dec_auto.setChecked(True)
        self.live_dec_mode=QComboBox(); self.live_dec_mode.addItems(['Summary (1 line / packet)','Verbose (full layer decode)'])
        self.live_dec_filter=QLineEdit(); self.live_dec_filter.setPlaceholderText('Display filter, e.g. dns  |  tcp and port == 443  |  ip.addr == 192.168.1.5  |  any text')
        clear=QPushButton('Clear'); clear.clicked.connect(lambda: self.live_dec_output.clear())
        self.live_dec_status=QLabel('IDLE'); self.live_dec_status.setObjectName('Muted')
        row.addWidget(self.live_dec_auto); row.addWidget(self.live_dec_mode); row.addWidget(self.live_dec_filter,1); row.addWidget(clear); row.addWidget(self.live_dec_status); l.addLayout(row)
        self.live_dec_output=LogView(max_lines=20000); self.live_dec_output.setPlaceholderText('Live Decode output appears here after you press Start Capture.')
        l.addWidget(self.live_dec_output,1)
        return w

    def start_live_decode(self):
        self._live_match=make_display_filter(self.live_dec_filter.text())
        self._live_verbose=self.live_dec_mode.currentIndex()==1
        self.live_dec_output.clear(); self.live_dec_output.append('Live Decode started.\n')
        self.live_dec_active=True; self.live_dec_status.setText('LIVE')

    def stop_live_decode(self, blocking=False):
        if self.live_dec_active:
            self.live_dec_active=False; self.live_dec_status.setText('STOPPED'); self.live_dec_output.append('Live Decode stopped.')

    def _live_decode(self, pkts):
        if not self.live_dec_active: return
        out=[]
        for pkt in pkts:
            try:
                row=packet_info(pkt)
                if self._live_match and not self._live_match(pkt,row): continue
                if self._live_verbose: out.append(ANSI_RE.sub('',pkt.show(dump=True))+'\n')
                else: out.append(f'{row[0]}  {row[3]:<6} {row[4]:>5}  {row[5]}')
            except Exception:
                continue
        if out: self.live_dec_output.append('\n'.join(out[-300:]))

    # ------------------------------------------------------------------ session recorder (scapy writes PCAPNG)
    def toggle_recorder(self):
        if self.recorder is not None:
            self._stop_recorder(); self.statusBar().showMessage('Recording stopped'); return
        if not SCAPY_OK:
            QMessageBox.warning(self,'Dependency missing','The capture library is not available. Run ./install.sh first.'); return
        if not has_capture_rights():
            self.offer_capture_fix('recording'); return
        answer=QMessageBox.warning(self,'Start packet recording',
            'Record packets from the selected interface to a local PCAPNG file? Confirm authorization to monitor this network.',
            QMessageBox.Yes|QMessageBox.Cancel,QMessageBox.Cancel)
        if answer!=QMessageBox.Yes: return
        iface=self.iface.currentText()
        outfile=CAPTURE_DIR/f'netscope-{datetime.now():%Y%m%d-%H%M%S}.pcapng'
        try:
            self.recorder=(Recorder if has_direct_rights() else HelperRecorder)(iface,self.bpf.text().strip(),outfile); self.recorder.start()
        except Exception as e:
            self.recorder=None; QMessageBox.critical(self,'Recorder error',f'Could not start recording: {e}'); return
        self.record_btn.setText('■  Stop recording'); self.statusBar().showMessage(f'Recording PCAPNG: {outfile}')
        self.rec_timer.start(1000); QTimer.singleShot(800,self._check_recorder)

    def _check_recorder(self):
        r=self.recorder
        if r is not None and not r.alive():
            err=r.error(); self._stop_recorder()
            QMessageBox.critical(self,'Recorder error',f'Recording stopped unexpectedly: {err or "unknown error"}\n\nCheck the interface and capture permission.')

    def _tick_recorder(self):
        if self.recorder is not None: self.statusBar().showMessage(f'Recording • {self.recorder.count:,} packets • {self.recorder.path}')

    def _stop_recorder(self):
        r=self.recorder; self.recorder=None; self.rec_timer.stop()
        if r is not None: r.stop()
        self.record_btn.setText('●  Record Session')


    # ------------------------------------------------------------------ host discovery (ARP sweep + port check, built in)
    def _build_hosts_panel(self):
        self.hosts={}; self._hosts_net=None; self._render_pending=False; self._authorized_nets=set(); self._disc_iface=''
        self.disc_worker=None; self.scan_worker=None; self._bg_workers=[]
        panel=QFrame(); panel.setObjectName('Panel'); v=QVBoxLayout(panel); v.setContentsMargins(12,10,12,10); v.setSpacing(8)
        head=QHBoxLayout(); t=QLabel('NETWORK HOSTS'); t.setObjectName('MetricTitle'); head.addWidget(t); head.addStretch()
        self.auto_discovery=QCheckBox('Auto-discover when capture starts'); self.auto_discovery.setChecked(True)
        self.auto_discovery.setToolTip('Runs an ARP sweep of the selected interface\'s local /24 (asks for authorization once per network).')
        head.addWidget(self.auto_discovery); v.addLayout(head)
        self.hosts_status=QLabel('No discovery run yet'); self.hosts_status.setObjectName('Muted'); v.addWidget(self.hosts_status)
        self.hosts_table=self._table(['IP','MAC','Found by','Open ports']); self.hosts_table.setSelectionMode(QTableWidget.ExtendedSelection)
        hh=self.hosts_table.horizontalHeader()
        for col in (0,1,2): hh.setSectionResizeMode(col,QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(3,QHeaderView.Stretch)
        v.addWidget(self.hosts_table,1)
        row=QHBoxLayout()
        self.btn_discover=QPushButton('Discover hosts'); self.btn_discover.setObjectName('Primary'); self.btn_discover.clicked.connect(lambda: self.start_discovery())
        self.btn_ports=QPushButton('Scan common ports'); self.btn_ports.setToolTip('Checks about 100 common TCP ports on the selected hosts, or on all discovered hosts if none are selected.'); self.btn_ports.clicked.connect(self.scan_ports)
        row.addWidget(self.btn_discover); row.addWidget(self.btn_ports); v.addLayout(row)
        self.host_log_view=LogView(max_lines=1500); self.host_log_view.setMaximumHeight(110); self.host_log_view.setPlaceholderText('Discovery and scan activity appears here.'); v.addWidget(self.host_log_view)
        return panel

    def host_log(self, msg):
        self.host_log_view.append(f'{datetime.now():%H:%M:%S}  {msg}')

    def _retire_worker(self, w):
        """Keep a reference to a stopping QThread until it finishes (never destroy a running QThread)."""
        w.request_stop(); self._bg_workers.append(w)
        def _done(w=w):
            if w in self._bg_workers: self._bg_workers.remove(w)
            w.deleteLater()
        w.finished.connect(_done)
        if w.isFinished(): _done()

    def start_discovery(self, auto=False):
        iface=self.iface.currentText()
        net=local_network(iface)
        if net is None:
            msg=f'Host discovery skipped: {iface or "no interface"} has no private IPv4 network.'
            self.host_log(msg)
            if not auto: QMessageBox.information(self,'No local network',msg)
            return
        if not has_capture_rights():
            self.host_log('Host discovery needs raw-socket permission (root or CAP_NET_RAW) - see README.'); 
            if not auto: self.offer_capture_fix('host discovery')
            return
        if self.disc_worker is not None:
            self.host_log('A discovery is already running.'); return
        if str(net) not in self._authorized_nets:
            answer=QMessageBox.warning(self,'Authorized active discovery',
                f'NETSCOPE will send an ARP request to every address in {net}.\n\nConfirm that you own this network or have explicit written authorization.',
                QMessageBox.Yes|QMessageBox.Cancel,QMessageBox.Cancel)
            if answer!=QMessageBox.Yes:
                self.host_log('Discovery cancelled by the operator.')
                if auto: self.auto_discovery.setChecked(False)
                return
            self._authorized_nets.add(str(net))
        if self._hosts_net!=str(net):
            self.hosts.clear(); self._hosts_net=str(net); self._schedule_render()
        self._disc_iface=iface
        self.hosts_status.setText(f'Network {net} • discovering…')
        w=DiscoveryWorker(iface,net,continuous=self.worker is not None)
        w.host.connect(lambda ip,mac: self._host_update(ip,source='ARP sweep',mac=mac)); w.log.connect(self.host_log)
        w.finished.connect(self._on_discovery_finished)
        self.disc_worker=w; self.btn_discover.setEnabled(False); w.start()

    def _on_discovery_finished(self):
        w=self.sender()
        if w is self.disc_worker: self.disc_worker=None
        if w is not None and w in self._bg_workers: return
        self.btn_discover.setEnabled(True)
        self.hosts_status.setText(f'Network {self._hosts_net} • {len(self.hosts)} host(s)')
        if w is not None: self.host_log('Discovery finished.')

    def stop_discovery(self):
        w=self.disc_worker
        if w is not None:
            self.disc_worker=None; self._retire_worker(w); self.btn_discover.setEnabled(True)
        w=self.scan_worker
        if w is not None:
            self.scan_worker=None; self._retire_worker(w); self.btn_ports.setEnabled(True)

    def _host_update(self, ip, source=None, mac=None, ports=None):
        try:
            addr=ipaddress.ip_address(ip)
            if self._hosts_net and addr not in ipaddress.ip_network(self._hosts_net): return
        except ValueError:
            return
        h=self.hosts.setdefault(ip,{'sources':set()})
        if source: h['sources'].add(source)
        if mac: h['mac']=mac
        if ports is not None: h['ports']=ports
        self._schedule_render()

    def _schedule_render(self):
        if not self._render_pending:
            self._render_pending=True; QTimer.singleShot(300,self._render_hosts)

    def _selected_host_ips(self):
        rows=self.hosts_table.selectionModel().selectedRows()
        return [self.hosts_table.item(r.row(),0).text() for r in rows if self.hosts_table.item(r.row(),0)]

    def _render_hosts(self):
        self._render_pending=False
        selected=set(self._selected_host_ips())
        items=sorted(self.hosts.items(),key=lambda kv: ipaddress.ip_address(kv[0]))
        t=self.hosts_table; t.setUpdatesEnabled(False)
        try:
            t.setRowCount(len(items))
            for r,(ip,h) in enumerate(items):
                for c,val in enumerate([ip,h.get('mac','—'),' + '.join(sorted(h['sources'])),h.get('ports','—')]): t.setItem(r,c,QTableWidgetItem(val))
                if ip in selected: t.selectionModel().select(t.model().index(r,0),QItemSelectionModel.Select|QItemSelectionModel.Rows)
        finally:
            t.setUpdatesEnabled(True)
        self.m_hosts.set_value(len(items))

    def scan_ports(self):
        ips=(self._selected_host_ips() or list(self.hosts))[:256]
        if not ips:
            QMessageBox.information(self,'No hosts yet','Run host discovery first.'); return
        answer=QMessageBox.warning(self,'Confirm authorized port scan',
            f'Check about 100 common TCP ports on {len(ips)} host(s) in {self._hosts_net}?\n\nConfirm that you own these hosts or have explicit written authorization.',
            QMessageBox.Yes|QMessageBox.Cancel,QMessageBox.Cancel)
        if answer!=QMessageBox.Yes: return
        if self.scan_worker is not None:
            self.host_log('A port scan is already running.'); return
        w=PortScanWorker(ips)
        w.result.connect(lambda ip,ports: self._host_update(ip,source='Port scan',ports=ports)); w.log.connect(self.host_log)
        w.finished.connect(self._on_scan_finished)
        self.scan_worker=w; self.btn_ports.setEnabled(False)
        self.hosts_status.setText(f'Network {self._hosts_net} • scanning ports on {len(ips)} host(s)…'); w.start()

    def _on_scan_finished(self):
        w=self.sender()
        if w is self.scan_worker: self.scan_worker=None
        if w is not None and w in self._bg_workers: return
        self.btn_ports.setEnabled(True); self.hosts_status.setText(f'Network {self._hosts_net} • {len(self.hosts)} host(s)')
        self.host_log('Port scan finished.')

    def _build_arp_guard_tab(self):
        w,l=self._tool_page('ARP Shield','Defensive detection only: watches ARP replies observed by the live capture and alerts when an IP address changes its advertised MAC address. This module does not perform ARP spoofing, MITM interception, or packet injection.')
        row=QHBoxLayout(); self.arp_guard_toggle=QCheckBox('Enable ARP change detection'); self.arp_guard_toggle.toggled.connect(self.set_arp_guard)
        self.arp_guard_clear=QPushButton('Clear alerts'); self.arp_guard_clear.clicked.connect(lambda: self.arp_guard_output.clear())
        row.addWidget(self.arp_guard_toggle); row.addStretch(); row.addWidget(self.arp_guard_clear); l.addLayout(row)
        self.arp_guard_status=QLabel('Status: disabled • Start Live capture to supply packets'); self.arp_guard_status.setObjectName('Muted'); l.addWidget(self.arp_guard_status)
        self.arp_guard_output=LogView(max_lines=5000); self.arp_guard_output.setPlaceholderText('ARP observations and possible address conflicts will appear here.'); l.addWidget(self.arp_guard_output,1)
        self.tabs.addTab(w,'ARP Shield')

    def set_arp_guard(self, enabled):
        self.arp_guard_enabled=bool(enabled)
        self.arp_guard_status.setText('Status: monitoring ARP replies from Live capture' if enabled else 'Status: disabled')
        if enabled: self.arp_guard_output.append('ARP Shield enabled. Detection is heuristic; validate alerts against your router/DHCP inventory.')

    def inspect_arp(self, pkt):
        if not self.arp_guard_enabled or not SCAPY_OK or not pkt.haslayer(ARP): return
        arp=pkt[ARP]
        if int(getattr(arp,'op',0)) != 2: return
        ip=str(getattr(arp,'psrc','')); mac=str(getattr(arp,'hwsrc','')).lower()
        if not ip or not mac: return
        previous=self.arp_table.get(ip)
        if previous and previous != mac:
            self.arp_guard_output.append(f'⚠ POSSIBLE ARP MAPPING CHANGE: {ip} was {previous}, now {mac}. Verify gateway/device identity; this alone does not prove MITM.')
        elif not previous:
            self.arp_guard_output.append(f'Observed ARP reply: {ip} → {mac}')
        self.arp_table[ip]=mac

    def _build_about_tab(self):
        w=QWidget(); layout=QVBoxLayout(w); layout.setContentsMargins(24,24,24,24); layout.setSpacing(16)
        hero=QFrame(); hero.setObjectName('HeroFrame'); hero.setStyleSheet('QFrame#HeroFrame{background:#122943;border:1px solid #285071;border-radius:12px;} QLabel{background:transparent;border:none;}')
        hl=QVBoxLayout(hero); hl.setContentsMargins(24,22,24,22)
        name=QLabel('NETSCOPE'); name.setStyleSheet('font-size:27pt;font-weight:900;color:#55d6ff;letter-spacing:3px;')
        tagline=QLabel('NETWORK PENETRATION TESTING & DEFENSIVE ANALYSIS'); tagline.setStyleSheet('color:#c2d7eb;font-size:10pt;font-weight:700;')
        version=QLabel('Version 3.1 • Arch Linux Edition'); version.setObjectName('Muted')
        hl.addWidget(name); hl.addWidget(tagline); hl.addWidget(version); layout.addWidget(hero)
        about=QTextEdit(); about.setReadOnly(True); about.setMinimumHeight(270)
        about.setHtml('''<h2 style="color:#55d6ff">About NETSCOPE</h2>
        <p>NETSCOPE is a desktop application that helps administrators and technical users monitor and analyze network traffic locally.</p>
        <h3 style="color:#8fcfff">Main modules</h3>
        <ul><li><b>Dashboard</b> — live packet capture, traffic charts, and a host inventory. Starting a capture automatically runs an ARP sweep of the local network (after a one-time authorization prompt); a built-in port checker examines the hosts you select.</li>
        <li><b>Packet Lens</b> — packet filtering plus protocol, host, DNS, and port summaries of captured packets.</li>
        <li><b>Capture Lab</b> — opens PCAP/PCAPNG files and shows images recognized in visible payloads.</li>
        <li><b>ARP Shield</b> — defensive detection of IP-to-MAC mapping changes in ARP replies; not a spoofing or interception tool.</li>
        <li><b>Record Session</b> — records traffic to a PCAPNG file (top bar).</li></ul>
        <h3 style="color:#8fcfff">Developed by</h3>
        <p><b style="color:#55d6ff;font-size:14pt">Nexa Developer</b><br>NETSCOPE was developed as a desktop network analysis tool for learning, troubleshooting, and lawful network monitoring.</p>
        <h3 style="color:#8fcfff">Privacy &amp; usage</h3>
        <p>Live packet capture observes the traffic visible on the interface; The ARP sweep and the port checker perform active discovery/scanning after operator confirmation. ARP Shield is defensive detection only. There is no spoofing, MITM interception, credential collection, or TLS decryption module. Use it only on devices and networks you own or are explicitly authorized to test. Encrypted HTTPS content is neither opened nor decrypted by NETSCOPE. Image recovery is only possible when the image data is available in readable form.</p>''')
        layout.addWidget(about,1)
        self.tabs.addTab(w,'ⓘ  About NETSCOPE')

    def navigate(self,index):
        if 0 <= index < self.tabs.count():
            self.tabs.setCurrentIndex(index)
            self._sync_navigation(index)

    def _sync_navigation(self,index):
        for button in self.nav_buttons:
            button.setChecked(button.property('tab_index')==index)
        labels=['Dashboard','Packet Lens','Capture Lab','ARP Shield','About NETSCOPE']
        if 0 <= index < len(labels):
            self.statusBar().showMessage(f'{labels[index]} • NETSCOPE 3.1 | Nexa Developer')

    def _table(self, headers):
        t=QTableWidget(0,len(headers)); t.setHorizontalHeaderLabels(headers); t.setAlternatingRowColors(True); t.setEditTriggers(QTableWidget.NoEditTriggers)
        t.setSelectionBehavior(QTableWidget.SelectRows); t.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch); t.verticalHeader().setVisible(False); return t

    def _build_live_tab(self):
        w=QWidget(); l=QVBoxLayout(w)
        bar=QHBoxLayout(); self.bpf=QLineEdit(); self.bpf.setPlaceholderText('Capture filter (BPF), e.g. tcp, udp, port 53, host 192.168.1.10'); bar.addWidget(QLabel('CAPTURE FILTER')); bar.addWidget(self.bpf)
        self.clear_btn=QPushButton('Clear packets'); self.clear_btn.clicked.connect(self.clear_packets); bar.addWidget(self.clear_btn); l.addLayout(bar)
        charts=QGridLayout(); charts.setSpacing(12)
        traffic_frame=QFrame(); traffic_frame.setObjectName('Panel')
        tf=QVBoxLayout(traffic_frame); tf.setContentsMargins(8,6,8,6); self.traffic_chart=TrafficChart(); self.traffic_chart.setMinimumHeight(150); tf.addWidget(self.traffic_chart)
        proto_frame=QFrame(); proto_frame.setObjectName('Panel')
        pf=QVBoxLayout(proto_frame); pf.setContentsMargins(8,6,8,6); self.protocol_chart=ProtocolChart(); self.protocol_chart.setMinimumHeight(150); pf.addWidget(self.protocol_chart)
        charts.addWidget(traffic_frame,0,0,1,2); charts.addWidget(proto_frame,0,2,1,1); l.addLayout(charts)
        split=QSplitter(Qt.Horizontal)
        self.live_table=self._table(['Time','Source','Destination','Protocol','Length','Info'])
        split.addWidget(self.live_table); split.addWidget(self._build_hosts_panel())
        split.setStretchFactor(0,3); split.setStretchFactor(1,2); split.setSizes([800,520])
        l.addWidget(split,1)
        self.tabs.addTab(w,'◈  Dashboard')

    def _build_packet_tab(self):
        w=QWidget(); l=QVBoxLayout(w)
        summary=QHBoxLayout()
        self.analysis_total=QLabel('PACKETS CAPTURED: 0'); self.analysis_total.setObjectName('Muted')
        self.analysis_protocols=QLabel('PROTOCOLS: —'); self.analysis_protocols.setObjectName('Muted')
        self.analysis_hosts=QLabel('HOST: 0'); self.analysis_hosts.setObjectName('Muted')
        summary.addWidget(self.analysis_total); summary.addSpacing(18); summary.addWidget(self.analysis_protocols); summary.addSpacing(18); summary.addWidget(self.analysis_hosts); summary.addStretch()
        l.addLayout(summary)
        bar=QHBoxLayout(); self.display_filter=QLineEdit(); self.display_filter.setPlaceholderText('Filter: tcp, udp, dns, IP address, or port'); self.display_filter.textChanged.connect(self.apply_display_filter); bar.addWidget(self.display_filter)
        self.analysis_refresh=QPushButton('Refresh analysis'); self.analysis_refresh.clicked.connect(self.update_packet_analysis); bar.addWidget(self.analysis_refresh); l.addLayout(bar)
        split=QSplitter(Qt.Vertical); self.packet_table=self._table(['Time','Source','Destination','Protocol','Length','Info']); self.packet_table.itemSelectionChanged.connect(self.show_packet_details)
        self.details=QTextEdit(); self.details.setReadOnly(True); self.details.setPlaceholderText('Select a packet to see its summary and metadata.')
        split.addWidget(self.packet_table); split.addWidget(self.details); split.setSizes([470,180]); l.addWidget(split); self.tabs.addTab(w,'▤  Packet Lens')

    def _build_image_tab(self):
        w=QWidget(); l=QVBoxLayout(w); note=QLabel('Images are recovered only when a complete image signature is visible in an individual payload. Encrypted HTTPS content is not decoded.'); note.setObjectName('Muted'); note.setWordWrap(True); l.addWidget(note)
        self.images_label=QLabel('Images recovered: 0'); self.images_label.setObjectName('Muted'); l.addWidget(self.images_label)
        self.image_list=QListWidget(); self.image_list.setViewMode(QListWidget.IconMode); self.image_list.setIconSize(QSize(150,110)); self.image_list.setResizeMode(QListWidget.Adjust); self.image_list.setSpacing(12); l.addWidget(self.image_list)
        return w

    def _build_pcap_tab(self):
        w=QWidget(); l=QVBoxLayout(w); row=QHBoxLayout(); btn=QPushButton('Open PCAP / PCAPNG'); btn.setObjectName('Primary'); btn.clicked.connect(self.open_pcap); row.addWidget(btn); self.pcap_label=QLabel('No capture file loaded'); self.pcap_label.setObjectName('Muted'); row.addWidget(self.pcap_label); row.addStretch(); l.addLayout(row)
        self.pcap_table=self._table(['Time','Source','Destination','Protocol','Length','Info']); l.addWidget(self.pcap_table); return w

    def _build_capture_lab(self):
        self.lab_tabs=QTabWidget()
        self.lab_tabs.addTab(self._build_pcap_tab(),'Open Capture')
        self.lab_tabs.addTab(self._build_live_decode_tab(),'Live Decode')
        self.lab_tabs.addTab(self._build_image_tab(),'Images')
        self.tabs.addTab(self.lab_tabs,'⌕  Capture Lab')

    def refresh_interfaces(self):
        current=self.iface.currentText(); names=interface_names(); self.iface.clear(); self.iface.addItems(names)
        self.iface.setCurrentText(current if current in names else default_interface(names))

    def offer_capture_fix(self, what='capture'):
        box=QMessageBox(self); box.setIcon(QMessageBox.Warning); box.setWindowTitle('Capture permission missing — NETSCOPE')
        box.setText(PERMISSION_TEXT.format(what=what))
        fix=None
        if os.path.exists(GRANT_HELPER): fix=box.addButton('Grant access',QMessageBox.AcceptRole)
        else: box.setInformativeText('Run once in a terminal:  sudo gpasswd -a "$USER" netscope  (then start NETSCOPE again). See the README.')
        box.addButton(QMessageBox.Close); box.exec()
        if fix is not None and box.clickedButton() is fix: self.run_grant_access()

    def run_grant_access(self):
        import subprocess
        try:
            r=subprocess.run(['pkexec',GRANT_HELPER],capture_output=True,text=True,timeout=180)
        except Exception as e:
            QMessageBox.critical(self,'Grant access',f'Could not start the authorization prompt: {e}\n\nRun in a terminal:  sudo {GRANT_HELPER}'); return
        if r.returncode != 0:
            QMessageBox.critical(self,'Grant access',(r.stderr or r.stdout or 'Authorization was cancelled or failed.').strip()+f'\n\nYou can also run in a terminal:  sudo {GRANT_HELPER}'); return
        QMessageBox.information(self,'Grant access','Permission granted. Press Start Capture again.')

    def start_capture(self):
        if not SCAPY_OK:
            QMessageBox.warning(self,'Dependency missing',f'Scapy is not available ({SCAPY_ERR}). Run ./install.sh first.'); return
        if self.worker is not None: return
        name=self.iface.currentText()
        if not name: return
        if not has_capture_rights():
            self.offer_capture_fix('capture'); return
        self.worker=CaptureWorker(name,self.bpf.text().strip()); self.worker.batch.connect(self.on_batch); self.worker.error.connect(self.capture_error); self.worker.start()
        self.start_btn.setEnabled(False); self.stop_btn.setEnabled(True); self.m_state.set_value('LIVE'); self.statusBar().showMessage(f'Live packet capture active on {name} • authorized networks only')
        self._last_chart_bytes=self.bytes; self.traffic_chart.set_state('LIVE'); self.chart_timer.start(1000)   # graphs run only while capturing
        if self.live_dec_auto.isChecked(): self.start_live_decode()
        if self.auto_discovery.isChecked(): self.start_discovery(auto=True)

    def stop_capture(self):
        w=self.worker
        self.chart_timer.stop(); self.traffic_chart.set_state('STOPPED')   # freeze graphs
        self.stop_live_decode()
        self.stop_discovery()
        if w is not None:
            # Never drop the last Python reference to a running QThread: that is what crashed the app
            # ("QThread: Destroyed while thread is still running"). Keep it until it reports finished.
            self.worker=None; w.request_stop(); self._stopping.append(w)
            w.finished.connect(lambda w=w: self._worker_done(w))
            if w.isFinished(): self._worker_done(w)
        self.start_btn.setEnabled(True); self.stop_btn.setEnabled(False); self.m_state.set_value('STOPPED'); self.statusBar().showMessage('Capture stopped')

    def _worker_done(self,w):
        if w in self._stopping:
            self._stopping.remove(w); w.deleteLater()
        # the worker's final flush may add packets after Stop: refresh the protocol chart once, then it stays frozen
        if hasattr(self,'protocol_chart'): self.protocol_chart.set_counts(self.protocol_counts)

    def capture_error(self, msg):
        self.stop_capture()
        QMessageBox.critical(self,'Capture error',msg+'\n\nMake sure the interface is correct and packet-capture permission is available (see README: "Capture permissions").')

    def on_batch(self, pkts):
        self._live_decode(pkts)
        new_rows=[]
        for pkt in pkts:
            try:
                self.inspect_arp(pkt)
                info=packet_info(pkt)
                self.total+=1; self.bytes+=len(pkt); self.packets.append(pkt)
                self.protocol_counts[info[3]]=self.protocol_counts.get(info[3],0)+1
                new_rows.append(info)
                if Raw in pkt:
                    for ext,blob in extract_image_bytes(bytes(pkt[Raw].load)): self.save_image(blob,ext)
            except Exception:
                continue   # one malformed packet must never take the GUI down
        if new_rows:
            show=new_rows[-MAX_ROWS:]
            self._append_rows(self.live_table,show,autoscroll=True)
            self._append_rows(self.packet_table,show,filter_new=True)
        self.m_packets.set_value(f'{self.total:,}'); self.m_bytes.set_value(self.format_bytes(self.bytes)); self.images_label.setText(f'Images recovered: {self.images}')

    def update_charts(self):
        delta=max(0,self.bytes-self._last_chart_bytes); self._last_chart_bytes=self.bytes
        if hasattr(self,'traffic_chart'): self.traffic_chart.push(delta)
        if hasattr(self,'protocol_chart'): self.protocol_chart.set_counts(self.protocol_counts)

    def _append_rows(self,table,rows,autoscroll=False,filter_new=False,max_rows=MAX_ROWS):
        """Insert many rows at once with repaints suspended (one insert per packet froze the UI)."""
        if not rows: return
        table.setUpdatesEnabled(False)
        try:
            start=table.rowCount(); table.setRowCount(start+len(rows))
            for i,vals in enumerate(rows):
                for col,val in enumerate(vals): table.setItem(start+i,col,QTableWidgetItem(str(val)))
            excess=table.rowCount()-max_rows
            if excess>0:
                if excess>=table.rowCount(): table.setRowCount(0)
                else:
                    for _ in range(excess): table.removeRow(0)
            if filter_new:
                q=self.display_filter.text().lower().strip()
                if q:
                    first=max(0,table.rowCount()-len(rows))
                    for r in range(first,table.rowCount()): self._filter_row(r,q)
        finally:
            table.setUpdatesEnabled(True)
        if autoscroll: table.scrollToBottom()

    def save_image(self,blob,ext):
        # Avoid duplicate artifacts and keep the viewer bounded.
        digest=hashlib.sha256(blob).hexdigest()[:16]; path=IMAGE_DIR/f'{digest}.{ext}'
        if path.exists(): return
        try: path.write_bytes(blob)
        except OSError: return
        self.images+=1; item=QListWidgetItem(f'{path.name}\n{self.format_bytes(len(blob))}')
        pix=QPixmap(str(path))
        if not pix.isNull(): item.setIcon(pix.scaled(150,110,Qt.KeepAspectRatio,Qt.SmoothTransformation))
        item.setData(Qt.UserRole,str(path)); self.image_list.addItem(item)
        while self.image_list.count()>MAX_IMAGE_ITEMS: self.image_list.takeItem(0)
        self.images_label.setText(f'Images recovered: {self.images}')

    def update_packet_analysis(self):
        if not hasattr(self, 'analysis_total'):
            return
        protocols = dict(self.protocol_counts)
        hosts = set()
        ports = {}
        dns_count = 0
        total_bytes = 0
        for pkt in list(self.packets):
            try:
                total_bytes += len(pkt)
                if IP in pkt: hosts.update((pkt[IP].src, pkt[IP].dst))
                elif IPv6 in pkt: hosts.update((pkt[IPv6].src, pkt[IPv6].dst))
                if TCP in pkt:
                    for port in (int(pkt[TCP].sport), int(pkt[TCP].dport)):
                        ports[port] = ports.get(port, 0) + 1
                elif UDP in pkt:
                    for port in (int(pkt[UDP].sport), int(pkt[UDP].dport)):
                        ports[port] = ports.get(port, 0) + 1
                if DNS in pkt:
                    dns_count += 1
            except Exception:
                continue
        top_protocols = ', '.join(f'{k} {v}' for k, v in sorted(protocols.items(), key=lambda x: x[1], reverse=True)[:4]) or '—'
        top_ports = ', '.join(f'{p} ({n})' for p, n in sorted(ports.items(), key=lambda x: x[1], reverse=True)[:8]) or '—'
        self.analysis_total.setText(f'PACKETS CAPTURED: {len(self.packets):,}  •  DATA: {self.format_bytes(total_bytes)}')
        self.analysis_protocols.setText(f'PROTOCOLS: {top_protocols}')
        self.analysis_hosts.setText(f'HOST: {len(hosts)}')
        self.details.setPlaceholderText(
            f'Current capture summary\n\n'
            f'Packets stored: {len(self.packets):,}\n'
            f'Total packet data: {self.format_bytes(total_bytes)}\n'
            f'Unique source/destination hosts: {len(hosts)}\n'
            f'DNS packets: {dns_count}\n'
            f'Most frequently seen ports: {top_ports}\n\n'
            'Select a packet row to see individual packet metadata. '
            'This analysis is based on captured packets, not on inspection of encrypted payloads.'
        )

    def _filter_row(self,r,q):
        vals=[self.packet_table.item(r,c).text().lower() if self.packet_table.item(r,c) else '' for c in range(6)]
        self.packet_table.setRowHidden(r,bool(q) and not any(q in v for v in vals))

    def apply_display_filter(self):
        # Runs only when the filter text changes (it used to run for EVERY captured packet over ALL rows).
        q=self.display_filter.text().lower().strip()
        self.packet_table.setUpdatesEnabled(False)
        try:
            for r in range(self.packet_table.rowCount()): self._filter_row(r,q)
        finally:
            self.packet_table.setUpdatesEnabled(True)

    def show_packet_details(self):
        rows=self.packet_table.selectionModel().selectedRows()
        if not rows: return
        r=rows[0].row(); vals=[self.packet_table.item(r,c).text() if self.packet_table.item(r,c) else '' for c in range(6)]
        self.details.setPlainText('\n'.join([f'{k}: {v}' for k,v in zip(['Time','Source','Destination','Protocol','Length','Summary'],vals)])+'\n\nNote: This panel shows packet metadata. Use Capture Lab > Live Decode for a full layer-by-layer view.')

    def clear_packets(self):
        self.packets.clear(); self.total=0; self.bytes=0; self.protocol_counts.clear(); self._last_chart_bytes=0; self.live_table.setRowCount(0); self.packet_table.setRowCount(0); self.m_packets.set_value('0'); self.m_bytes.set_value('0 B'); self.update_packet_analysis()

    def open_pcap(self):
        if not SCAPY_OK:
            QMessageBox.warning(self,'Dependency missing','Scapy is not installed. Run ./install.sh.'); return
        if self.pcap_loader is not None:
            QMessageBox.information(self,'Still loading','Wait for the previous file to finish loading.'); return
        path,_=QFileDialog.getOpenFileName(self,'Open capture file','','Capture files (*.pcap *.pcapng *.cap);;All files (*)')
        if not path: return
        self.pcap_table.setRowCount(0); self.pcap_name=Path(path).name; self.pcap_shown=0
        self.pcap_label.setText(f'Loading {self.pcap_name} …'); self.lab_tabs.setCurrentIndex(0); self.navigate(2)
        ld=PcapLoader(path); self.pcap_loader=ld
        ld.chunk.connect(self._pcap_chunk); ld.done.connect(self._pcap_done); ld.failed.connect(self._pcap_failed)
        ld.finished.connect(self._pcap_cleanup)
        ld.start()

    def _pcap_chunk(self,rows,images):
        self._append_rows(self.pcap_table,rows,max_rows=PCAP_PACKET_LIMIT)
        self.pcap_shown+=len(rows)
        for ext,blob in images: self.save_image(blob,ext)
        self.pcap_label.setText(f'Loading {self.pcap_name} • {self.pcap_shown:,} packets …')

    def _pcap_done(self,count,truncated):
        extra=f' (limited to the first {PCAP_PACKET_LIMIT:,} packets)' if truncated else ''
        self.pcap_label.setText(f'{self.pcap_name} • {count:,} packets{extra}')
        self.statusBar().showMessage(f'Loaded {count:,} packets from {self.pcap_name}{extra}')

    def _pcap_failed(self,msg):
        self.pcap_label.setText('Failed to open the capture file'); QMessageBox.critical(self,'PCAP error',msg)

    def _pcap_cleanup(self):
        ld=self.pcap_loader; self.pcap_loader=None
        if ld is not None: ld.deleteLater()

    @staticmethod
    def format_bytes(n):
        for unit in ['B','KB','MB','GB']:
            if n<1024: return f'{n:.1f} {unit}' if unit!='B' else f'{n} B'
            n/=1024
        return f'{n:.1f} TB'

    def closeEvent(self,event):
        self.chart_timer.stop()
        if self.worker: self.stop_capture()
        self.stop_live_decode()
        threads=list(self._stopping)+([self.pcap_loader] if self.pcap_loader else [])
        for t in threads:
            try:
                t.request_stop()
                t.wait(4000)
            except Exception: pass
        self._stop_recorder(); self.stop_discovery()
        for t in list(self._bg_workers):
            try: t.wait(8000)
            except Exception: pass
        event.accept()


def _install_crash_handlers():
    """Log every uncaught error (and hard crashes) to ~/.netscope/crash.log instead of dying silently."""
    log=APP_DIR/'crash.log'
    try:
        fh=open(log,'a',buffering=1); fh.write(f'\n=== NETSCOPE start {datetime.now().isoformat()} ===\n')
        faulthandler.enable(fh); _install_crash_handlers.fh=fh     # keep the handle alive
    except OSError:
        fh=None
    state={'last':0.0}
    def report(exc_type,exc,tb):
        text=''.join(traceback.format_exception(exc_type,exc,tb))
        sys.stderr.write(text)
        if fh:
            try: fh.write(text)
            except Exception: pass
        now=time.time()
        if QApplication.instance() is not None and now-state['last']>5:     # avoid dialog storms from paintEvent etc.
            state['last']=now
            try: QMessageBox.critical(None,'NETSCOPE error',f'{exc_type.__name__}: {exc}\n\nDetails saved to {log}')
            except Exception: pass
    sys.excepthook=report
    threading.excepthook=lambda a: report(a.exc_type,a.exc_value,a.exc_traceback)


def main():
    _install_crash_handlers()
    app=QApplication(sys.argv); app.setStyle('Fusion'); app.setStyleSheet(DARK_STYLE)
    app.setApplicationName('NETSCOPE'); app.setApplicationDisplayName('NETSCOPE'); app.setDesktopFileName('netscope')
    icon_path=Path(__file__).resolve().parent/'netscope.svg'
    if icon_path.is_file(): app.setWindowIcon(QIcon(str(icon_path)))
    elif not QIcon.fromTheme('netscope').isNull(): app.setWindowIcon(QIcon.fromTheme('netscope'))   # installed package: icon lives in the icon theme
    win=MainWindow(); win.show(); sys.exit(app.exec())

if __name__=='__main__': main()
