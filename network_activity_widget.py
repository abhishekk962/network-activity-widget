import csv
import ipaddress
import json
import math
import os
import sys
import time
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from PyQt5.QtCore import (
    QEasingCurve,
    QPropertyAnimation,
    QPoint,
    QRectF,
    Qt,
    QThread,
    QTimer,
    pyqtSignal,
)
from PyQt5.QtGui import (
    QColor,
    QFont,
    QFontDatabase,
    QPainter,
    QPainterPath,
    QPen,
)
from PyQt5.QtWidgets import (
    QApplication,
    QComboBox,
    QFrame,
    QGraphicsDropShadowEffect,
    QGraphicsOpacityEffect,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QStackedWidget,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

try:
    from scapy.all import AsyncSniffer, IP, TCP, UDP, sniff
except Exception:
    AsyncSniffer = IP = TCP = UDP = sniff = None

try:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.feature_selection import VarianceThreshold
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import RobustScaler
except Exception:
    RandomForestClassifier = VarianceThreshold = make_pipeline = RobustScaler = None


CSV_PATH = "network_activity_labeled.csv"
LABEL_STORE_PATH = "network_activity_labels.json"
INITIAL_CATEGORIES = ["new_chat_started", "long_chat_continued", "long_input_sent"]
MAX_POINTS_PER_FLOW = 5000
MAX_STORED_POINTS = 50000
VISIBLE_WINDOW_SECONDS = 120.0
INTERNAL_GUESS_WINDOW = 20
INFERENCE_WINDOW_SECONDS = 8.0
INFERENCE_INTERVAL_MS = 900
CSV_FLUSH_INTERVAL_MS = 250
PACKET_BATCH_SIZE = 40
PACKET_BATCH_LATENCY_MS = 60
PATTERN_BUCKETS = 40
MIN_SIGNAL_PACKET_SIZE = 120
MIN_PATTERN_PACKETS = 3
DETECTION_THRESHOLD = 0.85
RF_DETECTION_THRESHOLD = 0.62
DETECTION_SCAN_STEPS = 6
DETECTION_DISPLAY_MS = 2000
NEGATIVES_PER_LABEL = 4
PAINT_POINT_LIMIT = 900
MAX_INFERENCE_FLOWS = 12


@dataclass
class PacketPoint:
    timestamp: float
    internal_ip: str
    external_ip: str
    internal_port: str
    external_port: str
    protocol: str
    packet_size: int
    direction: int
    labels: Dict[str, int] = field(default_factory=dict)


@dataclass
class LabelRegion:
    external_ip: str
    start_ts: float
    end_ts: float
    label: str


@dataclass
class LabelPattern:
    label: str
    external_ip: str
    duration: float
    packet_count: int
    vector: List[float]


def privateish(ip: str) -> bool:
    try:
        parsed = ipaddress.ip_address(ip)
        return parsed.is_private or parsed.is_loopback or parsed.is_link_local
    except ValueError:
        return False


def globally_routable_ip(ip: str) -> bool:
    try:
        parsed = ipaddress.ip_address(ip)
        return parsed.is_global and not parsed.is_multicast and not parsed.is_unspecified
    except ValueError:
        return False


def extract_ports(pkt) -> Tuple[str, str, str]:
    if TCP is not None and pkt.haslayer(TCP):
        return str(pkt[TCP].sport), str(pkt[TCP].dport), "TCP"
    if UDP is not None and pkt.haslayer(UDP):
        return str(pkt[UDP].sport), str(pkt[UDP].dport), "UDP"
    return "", "", "IP"


def np_linspace(start: float, stop: float, count: int) -> List[float]:
    if count <= 1 or abs(stop - start) < 0.000001:
        return [start]
    step = (stop - start) / (count - 1)
    return [start + step * i for i in range(count)]


class PacketSniffer(QThread):
    packet_seen = pyqtSignal(list)
    status = pyqtSignal(str)

    def __init__(self):
        super().__init__()
        self.running = True
        self.sniffer = None

    def stop(self):
        self.running = False
        self.requestInterruption()
        if self.sniffer is not None:
            try:
                self.sniffer.stop()
            except Exception:
                pass

    def run(self):
        if IP is None or (sniff is None and AsyncSniffer is None):
            self.status.emit("Scapy is not available")
            return

        self.status.emit("Listening")
        pending_packets: List[dict] = []
        last_emit = time.monotonic()

        def flush_pending(force: bool = False):
            nonlocal pending_packets, last_emit
            now = time.monotonic()
            if not pending_packets:
                last_emit = now
                return
            if not force and len(pending_packets) < PACKET_BATCH_SIZE and (now - last_emit) * 1000.0 < PACKET_BATCH_LATENCY_MS:
                return
            self.packet_seen.emit(pending_packets)
            pending_packets = []
            last_emit = now

        def handle(pkt):
            try:
                if not self.running or self.isInterruptionRequested():
                    flush_pending(force=True)
                    return True
                if not pkt.haslayer(IP):
                    return
                src = pkt[IP].src
                dst = pkt[IP].dst
                sport, dport, protocol = extract_ports(pkt)
                pending_packets.append(
                    {
                        "timestamp": time.time(),
                        "src": src,
                        "dst": dst,
                        "sport": sport,
                        "dport": dport,
                        "protocol": protocol,
                        "packet_size": int(len(pkt)),
                    }
                )
                flush_pending()
            except Exception:
                return

        try:
            if AsyncSniffer is not None:
                self.sniffer = AsyncSniffer(prn=handle, store=False)
                self.sniffer.start()
                while self.running and not self.isInterruptionRequested():
                    flush_pending()
                    self.msleep(100)
            else:
                while self.running and not self.isInterruptionRequested():
                    sniff(prn=handle, store=False, timeout=0.25)
                    flush_pending()
        except PermissionError:
            self.status.emit("Run as administrator for packet sniffing")
        except KeyboardInterrupt:
            self.status.emit("Stopped")
        except Exception as exc:
            if self.running:
                self.status.emit(f"Sniffer stopped: {exc}")
        finally:
            flush_pending(force=True)
            if self.sniffer is not None:
                try:
                    self.sniffer.stop()
                except Exception:
                    pass
                self.sniffer = None


class FlowStore:
    def __init__(self):
        self.ip_window = deque(maxlen=INTERNAL_GUESS_WINDOW)
        self.internal_ips = set()
        self.flows: Dict[str, deque] = defaultdict(lambda: deque(maxlen=MAX_POINTS_PER_FLOW))
        self.all_points: deque = deque(maxlen=MAX_STORED_POINTS)
        self.csv_logging_enabled = True
        self.categories = list(INITIAL_CATEGORIES)
        self.labels: List[LabelRegion] = []
        self.labels_by_ip: Dict[str, List[LabelRegion]] = defaultdict(list)
        self.patterns: List[LabelPattern] = []
        self.rf_model = None
        self.rf_feature_names: List[str] = []
        self.rf_durations: List[float] = []
        self.rf_status = "not trained"
        self.inference_ignore_before = 0.0
        self.pending_csv_rows: List[Dict[str, object]] = []
        self._csv_header_checked = False
        self._csv_header_columns: List[str] = []
        self.csv_columns = [
            "timestamp",
            "internal_ip",
            "external_ip",
            "internal_port",
            "external_port",
            "protocol",
            "packet_size",
            "direction",
        ]
        self.load_labels()

    def load_labels(self):
        if not os.path.exists(LABEL_STORE_PATH):
            return
        try:
            with open(LABEL_STORE_PATH, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            self.categories = data.get("categories", self.categories)
            self.labels = [LabelRegion(**item) for item in data.get("labels", [])]
            self.reindex_labels()
        except Exception:
            self.labels = []
            self.labels_by_ip = defaultdict(list)

    def save_labels(self):
        with open(LABEL_STORE_PATH, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "categories": self.categories,
                    "labels": [region.__dict__ for region in self.labels],
                },
                fh,
                indent=2,
            )

    def add_category(self, name: str):
        name = name.strip().replace(" ", "_")
        if name and name not in self.categories:
            self.categories.append(name)
            self._csv_header_checked = False
            self.save_labels()
            self.rewrite_all_csv()

    def add_label_region(self, external_ip: str, start_ts: float, end_ts: float, label: str):
        if not label:
            return
        if start_ts > end_ts:
            start_ts, end_ts = end_ts, start_ts
        self.add_category(label)
        self.labels.append(LabelRegion(external_ip, start_ts, end_ts, label))
        self.reindex_labels()
        for point in self.all_points:
            if point.external_ip == external_ip and start_ts <= point.timestamp <= end_ts:
                point.labels[label] = 1
        self.save_labels()
        self.rewrite_all_csv()

    def clear_live_view(self):
        self.ip_window.clear()
        self.internal_ips.clear()
        self.flows.clear()
        self.all_points.clear()
        self.pending_csv_rows.clear()
        self.inference_ignore_before = time.time()

    def dismiss_detection(self):
        self.inference_ignore_before = time.time()
        for external_ip in list(self.flows.keys()):
            kept = [point for point in self.flows[external_ip] if point.timestamp >= self.inference_ignore_before]
            self.flows[external_ip].clear()
            self.flows[external_ip].extend(kept)

    def ingest(self, raw: dict) -> Optional[PacketPoint]:
        self.ip_window.append((raw["src"], raw["dst"]))
        recent_ips = [ip for pair in self.ip_window for ip in pair]
        private_candidates = [ip for ip in recent_ips if privateish(ip)]
        common_ip = Counter(private_candidates or recent_ips).most_common(1)
        inferred_internal = common_ip[0][0] if common_ip else raw["src"]

        if privateish(raw["src"]):
            self.internal_ips.add(raw["src"])
        if privateish(raw["dst"]):
            self.internal_ips.add(raw["dst"])
        if inferred_internal:
            self.internal_ips.add(inferred_internal)

        src_internal = raw["src"] in self.internal_ips
        dst_internal = raw["dst"] in self.internal_ips

        if src_internal and not dst_internal:
            internal_ip, external_ip = raw["src"], raw["dst"]
            internal_port, external_port = raw["sport"], raw["dport"]
            direction = -1
        elif dst_internal and not src_internal:
            internal_ip, external_ip = raw["dst"], raw["src"]
            internal_port, external_port = raw["dport"], raw["sport"]
            direction = 1
        else:
            internal_ip = inferred_internal
            if raw["src"] == inferred_internal:
                external_ip = raw["dst"]
                internal_port, external_port = raw["sport"], raw["dport"]
                direction = -1
            else:
                external_ip = raw["src"]
                internal_port, external_port = raw["dport"], raw["sport"]
                direction = 1

        point = PacketPoint(
            timestamp=raw["timestamp"],
            internal_ip=internal_ip,
            external_ip=external_ip,
            internal_port=internal_port,
            external_port=external_port,
            protocol=raw["protocol"],
            packet_size=raw["packet_size"],
            direction=direction,
            labels=self.labels_for(external_ip, raw["timestamp"]),
        )
        if self.is_inference_ip(external_ip):
            self.flows[external_ip].append(point)
        self.all_points.append(point)
        if self.csv_logging_enabled:
            self.write_csv(point)
        return point

    def labels_for(self, external_ip: str, ts: float) -> Dict[str, int]:
        labels = {category: 0 for category in self.categories}
        for region in self.labels_by_ip.get(external_ip, []):
            if region.external_ip == external_ip and region.start_ts <= ts <= region.end_ts:
                labels[region.label] = 1
        return labels

    def write_csv(self, point: PacketPoint):
        self.pending_csv_rows.append(self.point_to_row(point))

    def point_to_row(self, point: PacketPoint) -> Dict[str, object]:
        row = {
            "timestamp": f"{point.timestamp:.6f}",
            "internal_ip": point.internal_ip,
            "external_ip": point.external_ip,
            "internal_port": point.internal_port,
            "external_port": point.external_port,
            "protocol": point.protocol,
            "packet_size": point.packet_size,
            "direction": point.direction,
        }
        row.update({category: point.labels.get(category, 0) for category in self.categories})
        return row

    def row_key(self, row: Dict[str, object]) -> Tuple[object, ...]:
        return tuple(row.get(column, "") for column in self.csv_columns)

    def rewrite_csv_header(self, columns: List[str]):
        old_rows = []
        if os.path.exists(CSV_PATH):
            with open(CSV_PATH, "r", encoding="utf-8", newline="") as fh:
                reader = csv.DictReader(fh)
                old_rows = list(reader)
        with open(CSV_PATH, "w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=columns)
            writer.writeheader()
            for row in old_rows:
                writer.writerow({col: row.get(col, "0" if col not in self.csv_columns else "") for col in columns})
        self._csv_header_checked = True
        self._csv_header_columns = list(columns)

    def rewrite_all_csv(self):
        self.flush_csv_writes()
        columns = self.csv_columns + self.categories
        existing_rows = []
        if os.path.exists(CSV_PATH):
            with open(CSV_PATH, "r", encoding="utf-8", newline="") as fh:
                existing_rows = list(csv.DictReader(fh))

        live_rows = {}
        for point in self.all_points:
            point.labels = self.labels_for(point.external_ip, point.timestamp)
            row = self.point_to_row(point)
            live_rows[self.row_key(row)] = row

        with open(CSV_PATH, "w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=columns)
            writer.writeheader()
            for row in existing_rows:
                live_row = live_rows.pop(self.row_key(row), None)
                source = live_row or row
                writer.writerow({col: source.get(col, "0" if col not in self.csv_columns else "") for col in columns})
            for row in live_rows.values():
                writer.writerow({col: row.get(col, "0" if col not in self.csv_columns else "") for col in columns})
        self._csv_header_checked = True
        self._csv_header_columns = list(columns)

    def flow_keys(self) -> List[str]:
        return sorted(
            [key for key in self.flows.keys() if self.is_inference_ip(key)],
            key=lambda key: self.flows[key][-1].timestamp if self.flows[key] else 0,
            reverse=True,
        )

    def is_inference_ip(self, ip: str) -> bool:
        if not ip or ip in self.internal_ips:
            return False
        return globally_routable_ip(ip)

    def points_for(self, external_ip: str) -> List[PacketPoint]:
        if not self.is_inference_ip(external_ip):
            return []
        return list(self.flows.get(external_ip, []))

    def csv_points_by_ip(self) -> Dict[str, List[PacketPoint]]:
        grouped: Dict[str, List[PacketPoint]] = defaultdict(list)
        self.flush_csv_writes()
        if not os.path.exists(CSV_PATH):
            return grouped
        try:
            with open(CSV_PATH, "r", encoding="utf-8", newline="") as fh:
                for row in csv.DictReader(fh):
                    ts = float(row.get("timestamp", "0") or 0)
                    external_ip = row.get("external_ip", "")
                    if not external_ip:
                        continue
                    grouped[external_ip].append(
                        PacketPoint(
                            timestamp=ts,
                            internal_ip=row.get("internal_ip", ""),
                            external_ip=external_ip,
                            internal_port=row.get("internal_port", ""),
                            external_port=row.get("external_port", ""),
                            protocol=row.get("protocol", ""),
                            packet_size=int(float(row.get("packet_size", "0") or 0)),
                            direction=int(float(row.get("direction", "0") or 0)),
                        )
                    )
        except Exception:
            return defaultdict(list)
        for points in grouped.values():
            points.sort(key=lambda point: point.timestamp)
        return grouped

    def reindex_labels(self):
        grouped: Dict[str, List[LabelRegion]] = defaultdict(list)
        for region in self.labels:
            grouped[region.external_ip].append(region)
        for regions in grouped.values():
            regions.sort(key=lambda region: (region.start_ts, region.end_ts, region.label))
        self.labels_by_ip = grouped

    def flush_csv_writes(self):
        if not self.pending_csv_rows and self._csv_header_checked:
            return
        columns = self.csv_columns + self.categories
        if not self._csv_header_checked or self._csv_header_columns != columns:
            exists = os.path.exists(CSV_PATH)
            header = []
            if exists:
                try:
                    with open(CSV_PATH, "r", encoding="utf-8", newline="") as fh:
                        header = next(csv.reader(fh), [])
                except Exception:
                    header = []
            if not exists or header != columns:
                self.rewrite_csv_header(columns)
            else:
                self._csv_header_checked = True
                self._csv_header_columns = list(columns)
        if not self.pending_csv_rows:
            return
        rows = self.pending_csv_rows
        self.pending_csv_rows = []
        with open(CSV_PATH, "a", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=columns)
            if fh.tell() == 0:
                writer.writeheader()
            writer.writerows(rows)

    def csv_points_for_region(
        self,
        external_ip: str,
        start_ts: float,
        end_ts: float,
        grouped: Optional[Dict[str, List[PacketPoint]]] = None,
    ) -> List[PacketPoint]:
        source = grouped if grouped is not None else self.csv_points_by_ip()
        return [point for point in source.get(external_ip, []) if start_ts <= point.timestamp <= end_ts]

    def signal_points(self, points: List[PacketPoint]) -> List[PacketPoint]:
        return [point for point in points if point.packet_size >= MIN_SIGNAL_PACKET_SIZE and point.direction in (-1, 1)]

    def overlaps_label(self, external_ip: str, start_ts: float, end_ts: float) -> bool:
        for region in self.labels_by_ip.get(external_ip, []):
            lo = min(region.start_ts, region.end_ts)
            hi = max(region.start_ts, region.end_ts)
            if start_ts < hi and end_ts > lo:
                return True
        return False

    def longest_run(self, values: List[bool]) -> int:
        best = 0
        current = 0
        for value in values:
            current = current + 1 if value else 0
            best = max(best, current)
        return best

    def weighted_moment(self, xs: List[float], weights: List[float], order: int) -> float:
        total = sum(weights)
        if total <= 0:
            return 0.0
        mean = sum(x * w for x, w in zip(xs, weights)) / total
        if order == 1:
            return mean
        spread = math.sqrt(sum(((x - mean) ** 2) * w for x, w in zip(xs, weights)) / total)
        if order == 2:
            return spread
        if spread <= 1e-9:
            return 0.0
        return sum((((x - mean) / spread) ** order) * w for x, w in zip(xs, weights)) / total

    def percentile(self, values: List[float], pct: float) -> float:
        values = sorted(v for v in values if v > 0)
        if not values:
            return 0.0
        pos = (len(values) - 1) * pct / 100.0
        lower = int(math.floor(pos))
        upper = int(math.ceil(pos))
        if lower == upper:
            return values[lower]
        return values[lower] + (values[upper] - values[lower]) * (pos - lower)

    def region_feature_dict(self, points: List[PacketPoint], start_ts: float, end_ts: float) -> Dict[str, float]:
        points = self.signal_points([point for point in points if start_ts <= point.timestamp <= end_ts])
        duration = max(end_ts - start_ts, 1e-6)
        bins = PATTERN_BUCKETS
        download = [0.0 for _ in range(bins)]
        upload = [0.0 for _ in range(bins)]
        download_counts = [0.0 for _ in range(bins)]
        upload_counts = [0.0 for _ in range(bins)]

        for point in points:
            ratio = min(0.999999, max(0.0, (point.timestamp - start_ts) / duration))
            idx = min(bins - 1, max(0, int(ratio * bins)))
            if point.direction > 0:
                download[idx] += point.packet_size
                download_counts[idx] += 1.0
            elif point.direction < 0:
                upload[idx] += point.packet_size
                upload_counts[idx] += 1.0

        signed = [d - u for d, u in zip(download, upload)]
        total_energy = [d + u for d, u in zip(download, upload)]
        abs_energy = [abs(value) for value in signed]
        nonzero_energy = [value for value in total_energy if value > 0]
        peak_threshold = self.percentile(nonzero_energy, 82)
        peak_mask = [value >= peak_threshold and peak_threshold > 0 for value in total_energy]
        peak_positions = [idx for idx, is_peak in enumerate(peak_mask) if is_peak]
        peak_spacing = [
            (peak_positions[i] - peak_positions[i - 1]) / max(bins - 1, 1)
            for i in range(1, len(peak_positions))
        ]
        total_bytes = sum(total_energy)
        upload_bytes = sum(upload)
        download_bytes = sum(download)
        packet_sizes = [point.packet_size for point in points]
        packet_count = len(points)
        xs = [i / max(bins - 1, 1) for i in range(bins)]
        probs = [value / max(total_bytes, 1.0) for value in total_energy]
        entropy = -sum(p * math.log(p, 2) for p in probs if p > 0) / max(math.log(bins, 2), 1.0)
        active_signs = [1 if value > 0 else -1 for value in signed if abs(value) > 0]
        zero_crossings = sum(1 for i in range(1, len(active_signs)) if active_signs[i] != active_signs[i - 1])
        ordered_dirs = [point.direction for point in sorted(points, key=lambda p: p.timestamp) if point.direction in (-1, 1)]
        direction_switches = sum(1 for i in range(1, len(ordered_dirs)) if ordered_dirs[i] != ordered_dirs[i - 1])

        features: Dict[str, float] = {}
        for i in range(bins):
            features[f"download_bytes_bin_{i:02d}"] = download[i]
            features[f"upload_bytes_bin_{i:02d}"] = upload[i]
            features[f"download_count_bin_{i:02d}"] = download_counts[i]
            features[f"upload_count_bin_{i:02d}"] = upload_counts[i]
            features[f"abs_energy_bin_{i:02d}"] = abs_energy[i]
            features[f"peak_mask_bin_{i:02d}"] = 1.0 if peak_mask[i] else 0.0

        mean_size = sum(packet_sizes) / packet_count if packet_count else 0.0
        sorted_sizes = sorted(packet_sizes)
        median_size = sorted_sizes[len(sorted_sizes) // 2] if sorted_sizes else 0.0
        p90_size = self.percentile(sorted_sizes, 90)
        max_size = max(sorted_sizes) if sorted_sizes else 0.0

        features.update(
            {
                "duration_s": duration,
                "packet_count": float(packet_count),
                "total_bytes": total_bytes,
                "upload_bytes": upload_bytes,
                "download_bytes": download_bytes,
                "net_bytes": download_bytes - upload_bytes,
                "packets_per_s": packet_count / duration,
                "bytes_per_s": total_bytes / duration,
                "upload_share": upload_bytes / max(total_bytes, 1.0),
                "download_share": download_bytes / max(total_bytes, 1.0),
                "mean_packet_size": mean_size,
                "median_packet_size": median_size,
                "p90_packet_size": p90_size,
                "max_packet_size": max_size,
                "peak_count": float(len(peak_positions)),
                "peak_mass_share": sum(total_energy[i] for i in peak_positions) / max(total_bytes, 1.0),
                "peak_position_mean": sum(peak_positions) / max(len(peak_positions), 1) / max(bins - 1, 1) if peak_positions else 0.0,
                "peak_position_std": math.sqrt(sum(((p / max(bins - 1, 1)) - (sum(peak_positions) / max(len(peak_positions), 1) / max(bins - 1, 1))) ** 2 for p in peak_positions) / max(len(peak_positions), 1)) if peak_positions else 0.0,
                "peak_spacing_mean": sum(peak_spacing) / len(peak_spacing) if peak_spacing else 0.0,
                "peak_spacing_std": math.sqrt(sum((value - (sum(peak_spacing) / len(peak_spacing))) ** 2 for value in peak_spacing) / len(peak_spacing)) if peak_spacing else 0.0,
                "longest_peak_run": self.longest_run(peak_mask) / bins,
                "shape_centroid": self.weighted_moment(xs, total_energy, 1),
                "shape_spread": self.weighted_moment(xs, total_energy, 2),
                "shape_skew": self.weighted_moment(xs, total_energy, 3),
                "shape_entropy": entropy,
                "signed_zero_crossings": float(zero_crossings),
                "direction_switches": float(direction_switches),
            }
        )
        return features

    def sample_unlabelled_rows(self, grouped: Dict[str, List[PacketPoint]], region: LabelRegion, duration: float) -> List[Dict[str, object]]:
        ip_points = grouped.get(region.external_ip, [])
        signal = self.signal_points(ip_points)
        if not signal:
            return []
        min_ts = signal[0].timestamp
        max_ts = signal[-1].timestamp
        if max_ts - min_ts <= duration:
            return []
        starts = np_linspace(min_ts, max_ts - duration, 220)
        rows = []
        stride = max(1, len(starts) // (NEGATIVES_PER_LABEL * 4))
        for start in starts[::stride]:
            end = start + duration
            if self.overlaps_label(region.external_ip, start, end):
                continue
            window_points = [point for point in signal if start <= point.timestamp <= end]
            if len(window_points) < MIN_PATTERN_PACKETS:
                continue
            rows.append({"label": "unlabelled", "features": self.region_feature_dict(window_points, start, end)})
            if len(rows) >= NEGATIVES_PER_LABEL:
                break
        return rows

    def train_random_forest_detector(self, grouped: Dict[str, List[PacketPoint]]) -> int:
        self.rf_model = None
        self.rf_feature_names = []
        self.rf_durations = []
        if RandomForestClassifier is None:
            self.rf_status = "sklearn unavailable"
            return 0

        rows = []
        for region in self.labels:
            start_ts = min(region.start_ts, region.end_ts)
            end_ts = max(region.start_ts, region.end_ts)
            duration = max(0.25, end_ts - start_ts)
            points = self.csv_points_for_region(region.external_ip, start_ts, end_ts, grouped)
            if len(self.signal_points(points)) >= MIN_PATTERN_PACKETS:
                rows.append({"label": region.label, "features": self.region_feature_dict(points, start_ts, end_ts)})
                self.rf_durations.append(duration)
                rows.extend(self.sample_unlabelled_rows(grouped, region, duration))

        labels = [row["label"] for row in rows]
        if len(set(labels)) < 2 or len(rows) < 4:
            self.rf_status = "not enough training regions"
            return 0

        feature_names = sorted({name for row in rows for name in row["features"].keys()})
        x_train = [[row["features"].get(name, 0.0) for name in feature_names] for row in rows]
        model = make_pipeline(
            VarianceThreshold(),
            RobustScaler(),
            RandomForestClassifier(
                n_estimators=500,
                random_state=7,
                class_weight="balanced",
                min_samples_leaf=1,
                n_jobs=1,
            ),
        )
        try:
            model.fit(x_train, labels)
        except Exception as exc:
            self.rf_status = f"RF training failed: {exc}"
            return 0
        self.rf_model = model
        self.rf_feature_names = feature_names
        self.rf_durations = sorted(set(round(duration, 3) for duration in self.rf_durations))
        self.rf_status = f"RF trained on {len(rows)} windows"
        return len(rows)

    def rebuild_patterns(self):
        patterns = []
        grouped = self.csv_points_by_ip()
        for region in self.labels:
            start_ts = min(region.start_ts, region.end_ts)
            end_ts = max(region.start_ts, region.end_ts)
            duration = max(0.25, end_ts - start_ts)
            points = self.csv_points_for_region(region.external_ip, start_ts, end_ts, grouped)
            vector = self.feature_vector(points, start_ts=start_ts, end_ts=end_ts)
            if len(points) >= MIN_PATTERN_PACKETS and vector:
                patterns.append(
                    LabelPattern(
                        label=region.label,
                        external_ip=region.external_ip,
                        duration=duration,
                        packet_count=len(points),
                        vector=vector,
                    )
                )
        self.patterns = patterns
        self.train_random_forest_detector(grouped)

    def feature_vector(
        self,
        points: List[PacketPoint],
        start_ts: Optional[float] = None,
        end_ts: Optional[float] = None,
    ) -> List[float]:
        if not points:
            return []
        buckets = PATTERN_BUCKETS
        start = points[0].timestamp if start_ts is None else start_ts
        end = points[-1].timestamp if end_ts is None else end_ts
        end = max(end, start + 0.001)
        signed_values = [0.0 for _ in range(buckets)]
        upload_values = [0.0 for _ in range(buckets)]
        download_values = [0.0 for _ in range(buckets)]
        count_values = [0.0 for _ in range(buckets)]
        bytes_up = 0.0
        bytes_down = 0.0
        for point in points:
            if point.timestamp < start or point.timestamp > end:
                continue
            ratio = (point.timestamp - start) / (end - start)
            idx = min(buckets - 1, max(0, int(ratio * buckets)))
            signed_size = point.packet_size * point.direction
            signed_values[idx] += signed_size
            count_values[idx] += 1.0
            if point.direction < 0:
                upload_values[idx] += point.packet_size
                bytes_up += point.packet_size
            elif point.direction > 0:
                download_values[idx] += point.packet_size
                bytes_down += point.packet_size
        total_bytes = bytes_up + bytes_down
        if total_bytes <= 0:
            return []
        peak = max(
            1.0,
            max(abs(v) for v in signed_values),
            max(upload_values),
            max(download_values),
        )
        count_peak = max(1.0, max(count_values))
        packet_count = sum(count_values)
        duration = end - start
        stats = [
            min(1.0, packet_count / 2000.0),
            min(1.0, total_bytes / 2_000_000.0),
            min(1.0, (packet_count / duration) / 120.0),
            download_values and bytes_down / max(1.0, total_bytes),
            (bytes_down - bytes_up) / max(1.0, total_bytes),
        ]
        return (
            [v / peak for v in signed_values]
            + [v / peak for v in upload_values]
            + [v / peak for v in download_values]
            + [v / count_peak for v in count_values]
            + stats
        )

    def vector_similarity(self, candidate: List[float], pattern: List[float]) -> float:
        if not candidate or not pattern or len(candidate) != len(pattern):
            return 0.0
        dot = sum(a * b for a, b in zip(candidate, pattern))
        left = math.sqrt(sum(a * a for a in candidate))
        right = math.sqrt(sum(b * b for b in pattern))
        cosine = dot / max(0.000001, left * right)
        distance = math.sqrt(sum((a - b) ** 2 for a, b in zip(candidate, pattern))) / math.sqrt(len(pattern))
        return max(0.0, min(1.0, (cosine + 1.0) * 0.5 * 0.65 + max(0.0, 1.0 - distance) * 0.35))

    def candidate_windows(self, points: List[PacketPoint], duration: float) -> List[Tuple[float, float, List[PacketPoint]]]:
        if len(points) < MIN_PATTERN_PACKETS:
            return []
        if duration <= 0 or not math.isfinite(duration):
            return []
        latest = points[-1].timestamp
        earliest = max(points[0].timestamp, latest - VISIBLE_WINDOW_SECONDS, self.inference_ignore_before)
        start_min = max(earliest, latest - max(duration * DETECTION_SCAN_STEPS, duration))
        if latest - start_min < duration:
            starts = [latest - duration]
        else:
            starts = np_linspace(start_min, latest - duration, DETECTION_SCAN_STEPS)
        windows = []
        for start in starts:
            end = start + duration
            window_points = [p for p in points if start <= p.timestamp <= end]
            if len(window_points) >= MIN_PATTERN_PACKETS:
                windows.append((start, end, window_points))
        return windows

    def infer_all(self) -> Tuple[str, float, str]:
        try:
            rf_result = self.infer_all_random_forest()
            if rf_result[0]:
                return rf_result
        except Exception as exc:
            self.rf_status = f"RF inference paused: {exc}"

        if not self.patterns:
            return "", 0.0, ""

        best_label = ""
        best_score = 0.0
        best_ip = ""
        for external_ip in self.flow_keys()[:MAX_INFERENCE_FLOWS]:
            points = self.points_for(external_ip)
            if len(points) < MIN_PATTERN_PACKETS:
                continue
            for pattern in self.patterns:
                for start, end, window_points in self.candidate_windows(points, pattern.duration):
                    try:
                        candidate_vec = self.feature_vector(window_points, start_ts=start, end_ts=end)
                        score = self.vector_similarity(candidate_vec, pattern.vector)
                        volume_ratio = len(window_points) / max(1, pattern.packet_count)
                        if volume_ratio < 0.15 or volume_ratio > 6.0:
                            score *= 0.82
                        if score > best_score:
                            best_label = pattern.label
                            best_score = score
                            best_ip = external_ip
                    except Exception:
                        continue
        return (best_label, best_score, best_ip) if best_score >= DETECTION_THRESHOLD else ("", best_score, best_ip)

    def infer_all_random_forest(self) -> Tuple[str, float, str]:
        if self.rf_model is None or not self.rf_feature_names or not self.rf_durations:
            return "", 0.0, ""

        best_label = ""
        best_score = 0.0
        best_ip = ""
        for external_ip in self.flow_keys():
            points = self.signal_points(self.points_for(external_ip))
            if len(points) < MIN_PATTERN_PACKETS:
                continue
            for duration in self.rf_durations:
                for start, end, window_points in self.candidate_windows(points, duration):
                    try:
                        feature_map = self.region_feature_dict(window_points, start, end)
                        row = [[feature_map.get(name, 0.0) for name in self.rf_feature_names]]
                        probabilities = self.rf_model.predict_proba(row)[0]
                        classes = list(self.rf_model.classes_)
                    except Exception:
                        continue
                    for class_name, probability in zip(classes, probabilities):
                        class_name = str(class_name)
                        if class_name == "unlabelled":
                            continue
                        probability = float(probability)
                        if probability > best_score:
                            best_label = class_name
                            best_score = probability
                            best_ip = external_ip
        if best_score >= RF_DETECTION_THRESHOLD:
            return best_label, best_score, best_ip
        return "", best_score, best_ip


class PatternBuildWorker(QThread):
    models_ready = pyqtSignal(object)
    failed = pyqtSignal(str)

    def __init__(self, labels: List[LabelRegion], categories: List[str]):
        super().__init__()
        self.labels = [LabelRegion(region.external_ip, region.start_ts, region.end_ts, region.label) for region in labels]
        self.categories = list(categories)

    def run(self):
        try:
            trainer = FlowStore()
            trainer.csv_logging_enabled = False
            trainer.categories = list(self.categories)
            trainer.labels = [LabelRegion(region.external_ip, region.start_ts, region.end_ts, region.label) for region in self.labels]
            trainer.reindex_labels()
            trainer.pending_csv_rows = []
            trainer._csv_header_checked = True
            trainer._csv_header_columns = trainer.csv_columns + trainer.categories
            trainer.rebuild_patterns()
            self.models_ready.emit(
                {
                    "patterns": trainer.patterns,
                    "rf_model": trainer.rf_model,
                    "rf_feature_names": trainer.rf_feature_names,
                    "rf_durations": trainer.rf_durations,
                    "rf_status": trainer.rf_status,
                }
            )
        except Exception as exc:
            self.failed.emit(str(exc))


class FlowChart(QWidget):
    region_selected = pyqtSignal(float, float)

    def __init__(self, store: FlowStore):
        super().__init__()
        self.store = store
        self.external_ip = ""
        self.label_mode = True
        self.drag_start: Optional[QPoint] = None
        self.drag_end: Optional[QPoint] = None
        self.setMinimumHeight(260)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.setMouseTracking(True)

    def set_flow(self, external_ip: str):
        self.external_ip = external_ip
        self.update()

    def set_label_mode(self, enabled: bool):
        self.label_mode = enabled
        self.update()

    def chart_rect(self) -> QRectF:
        return QRectF(12, 12, self.width() - 24, self.height() - 24)

    def time_range(self, points: Optional[List[PacketPoint]] = None) -> Tuple[float, float]:
        points = self.store.points_for(self.external_ip) if points is None else points
        now = time.time()
        end = max(now, points[-1].timestamp if points else now)
        return end - VISIBLE_WINDOW_SECONDS, end

    def visible_points(self, points: Optional[List[PacketPoint]] = None) -> List[PacketPoint]:
        points = self.store.points_for(self.external_ip) if points is None else points
        start, end = self.time_range(points)
        return [point for point in points if start <= point.timestamp <= end]

    def x_to_time(self, x: int) -> float:
        rect = self.chart_rect()
        start, end = self.time_range()
        ratio = min(1.0, max(0.0, (x - rect.left()) / max(1.0, rect.width())))
        return start + (end - start) * ratio

    def point_to_xy(self, point: PacketPoint, max_size: int) -> QPoint:
        rect = self.chart_rect()
        start, end = self.time_range()
        x_ratio = min(1.0, max(0.0, (point.timestamp - start) / max(0.001, end - start)))
        y_value = point.packet_size * point.direction
        y_ratio = min(1.0, abs(y_value) / max(1, max_size))
        center_y = rect.center().y()
        half_height = rect.height() * 0.42
        y = center_y - (half_height * y_ratio if y_value > 0 else -half_height * y_ratio)
        return QPoint(int(rect.left() + x_ratio * rect.width()), int(y))

    def sampled_points(self, points: List[PacketPoint], limit: int) -> List[PacketPoint]:
        if len(points) <= limit:
            return points
        stride = max(1, len(points) // limit)
        sampled = points[::stride]
        if sampled and sampled[-1] is not points[-1]:
            sampled.append(points[-1])
        return sampled

    def paintEvent(self, _):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        rect = self.chart_rect()
        path = QPainterPath()
        path.addRoundedRect(rect, 18, 18)
        painter.fillPath(path, QColor(10, 14, 18, 215))
        painter.setPen(QPen(QColor(255, 255, 255, 36), 1))
        painter.drawPath(path)

        flow_points = self.store.points_for(self.external_ip)
        start, end = self.time_range(flow_points)
        points = self.visible_points(flow_points)
        points = self.sampled_points(points, max(120, min(PAINT_POINT_LIMIT, int(rect.width() * 2))))
        center_y = rect.center().y()
        painter.setPen(QPen(QColor(255, 255, 255, 42), 1))
        painter.drawLine(int(rect.left() + 10), int(center_y), int(rect.right() - 10), int(center_y))
        painter.setPen(QPen(QColor(255, 255, 255, 18), 1))
        for tick in range(1, 6):
            x = rect.left() + rect.width() * tick / 6
            painter.drawLine(int(x), int(rect.top() + 10), int(x), int(rect.bottom() - 10))

        for region in self.store.labels:
            if region.external_ip != self.external_ip:
                continue
            if region.end_ts < start or region.start_ts > end:
                continue
            left = rect.left() + ((region.start_ts - start) / max(0.001, end - start)) * rect.width()
            right = rect.left() + ((region.end_ts - start) / max(0.001, end - start)) * rect.width()
            label_left = max(rect.left(), left)
            label_right = min(rect.right(), right)
            label_rect = QRectF(label_left, rect.top(), max(4, label_right - label_left), rect.height())
            painter.fillRect(label_rect, QColor(85, 184, 255, 42))
            painter.setPen(QColor(185, 226, 255, 190))
            painter.setFont(QFont("Montserrat", 8, QFont.DemiBold))
            painter.drawText(label_rect.adjusted(5, 5, -5, -5), Qt.AlignTop | Qt.AlignLeft, region.label)

        if points:
            max_size = max(80, max(point.packet_size for point in points))
            upload_pen = QPen(QColor(255, 95, 122, 225), 3, Qt.SolidLine, Qt.RoundCap)
            download_pen = QPen(QColor(69, 214, 162, 230), 3, Qt.SolidLine, Qt.RoundCap)
            glow_upload_pen = QPen(QColor(255, 95, 122, 60), 7, Qt.SolidLine, Qt.RoundCap)
            glow_download_pen = QPen(QColor(69, 214, 162, 65), 7, Qt.SolidLine, Qt.RoundCap)
            for point in points:
                x_ratio = min(1.0, max(0.0, (point.timestamp - start) / max(0.001, end - start)))
                y_value = point.packet_size * point.direction
                y_ratio = min(1.0, abs(y_value) / max(1, max_size))
                xy = QPoint(
                    int(rect.left() + x_ratio * rect.width()),
                    int(center_y - (rect.height() * 0.42 * y_ratio if y_value > 0 else -rect.height() * 0.42 * y_ratio)),
                )
                baseline = QPoint(xy.x(), int(center_y))
                if point.direction > 0:
                    painter.setPen(glow_download_pen)
                    painter.drawLine(baseline, xy)
                    painter.setPen(download_pen)
                else:
                    painter.setPen(glow_upload_pen)
                    painter.drawLine(baseline, xy)
                    painter.setPen(upload_pen)
                painter.drawLine(baseline, xy)
        else:
            painter.setPen(QColor(255, 255, 255, 120))
            painter.setFont(QFont("Montserrat", 12, QFont.Medium))
            painter.drawText(rect, Qt.AlignCenter, "Waiting for packets")

        painter.setPen(QColor(255, 255, 255, 105))
        painter.setFont(QFont("Montserrat", 8, QFont.Medium))
        painter.drawText(
            rect.adjusted(12, 0, -12, -8),
            Qt.AlignBottom | Qt.AlignRight,
            f"last {int(VISIBLE_WINDOW_SECONDS)}s",
        )

        if self.drag_start and self.drag_end:
            left = min(self.drag_start.x(), self.drag_end.x())
            right = max(self.drag_start.x(), self.drag_end.x())
            selection = QRectF(left, rect.top(), max(2, right - left), rect.height())
            painter.fillRect(selection, QColor(255, 255, 255, 45))
            painter.setPen(QPen(QColor(255, 255, 255, 170), 1, Qt.DashLine))
            painter.drawRect(selection)

    def mousePressEvent(self, event):
        if self.label_mode and event.button() == Qt.LeftButton and self.chart_rect().contains(event.pos()):
            self.drag_start = event.pos()
            self.drag_end = event.pos()
            self.update()

    def mouseMoveEvent(self, event):
        if self.drag_start:
            self.drag_end = event.pos()
            self.update()

    def mouseReleaseEvent(self, event):
        if self.drag_start and self.drag_end and event.button() == Qt.LeftButton:
            start = self.x_to_time(self.drag_start.x())
            end = self.x_to_time(self.drag_end.x())
            if abs(start - end) > 0.15:
                self.region_selected.emit(start, end)
        self.drag_start = None
        self.drag_end = None
        self.update()


class ActivityWidget(QWidget):
    def __init__(self):
        super().__init__()
        self.store = FlowStore()
        self.flow_index = 0
        self.selected_external_ip = ""
        self.drag_offset = QPoint()
        self.label_mode = True
        self.current_detection = ""
        self.flash_animation = None
        self.is_closing = False
        self.pattern_worker: Optional[PatternBuildWorker] = None
        self.pattern_rebuild_pending = False
        self.detection_clear_timer = QTimer(self)
        self.detection_clear_timer.setSingleShot(True)
        self.detection_clear_timer.timeout.connect(self.clear_detection_display)
        self.pattern_rebuild_timer = QTimer(self)
        self.pattern_rebuild_timer.setSingleShot(True)
        self.pattern_rebuild_timer.timeout.connect(self.start_pattern_rebuild)
        self.csv_flush_timer = QTimer(self)
        self.csv_flush_timer.timeout.connect(self.store.flush_csv_writes)

        self.setWindowFlags(Qt.FramelessWindowHint | Qt.WindowStaysOnTopHint | Qt.Tool)
        self.setAttribute(Qt.WA_TranslucentBackground)
        self.resize(480, 760)
        self.build_fonts()
        self.build_ui()

        self.sniffer = PacketSniffer()
        self.sniffer.packet_seen.connect(self.on_packets)
        self.sniffer.status.connect(self.status_label.setText)
        self.sniffer.start()

        self.repaint_timer = QTimer(self)
        self.repaint_timer.timeout.connect(self.refresh_view)
        self.repaint_timer.start(110)

        self.inference_timer = QTimer(self)
        self.inference_timer.timeout.connect(self.run_inference)
        self.inference_timer.start(INFERENCE_INTERVAL_MS)

        self.csv_flush_timer.start(CSV_FLUSH_INTERVAL_MS)
        self.schedule_pattern_rebuild("Loading detector")

    def build_fonts(self):
        for path in [
            os.path.join(os.environ.get("LOCALAPPDATA", ""), "Microsoft", "Windows", "Fonts", "Montserrat-Regular.ttf"),
            os.path.join(os.environ.get("WINDIR", "C:\\Windows"), "Fonts", "Montserrat-Regular.ttf"),
        ]:
            if os.path.exists(path):
                QFontDatabase.addApplicationFont(path)
        QApplication.instance().setFont(QFont("Montserrat", 10))

    def pill_button(self, text: str) -> QPushButton:
        button = QPushButton(text)
        button.setCursor(Qt.PointingHandCursor)
        button.setMinimumHeight(36)
        button.setFont(QFont("Montserrat", 10, QFont.DemiBold))
        return button

    def build_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)

        self.panel = QFrame()
        self.panel.setObjectName("panel")
        self.panel.setStyleSheet(
            """
            QFrame#panel {
                background: rgba(6, 10, 14, 226);
                border: 1px solid rgba(255, 255, 255, 42);
                border-radius: 28px;
            }
            QLabel { color: rgba(255, 255, 255, 218); background: transparent; }
            QPushButton {
                color: white;
                background: rgba(255, 255, 255, 18);
                border: 1px solid rgba(255, 255, 255, 32);
                border-radius: 12px;
                padding: 7px 12px;
            }
            QPushButton:hover { background: rgba(255, 255, 255, 34); border-color: rgba(135, 206, 255, 110); }
            QPushButton:pressed { background: rgba(255, 255, 255, 52); }
            QPushButton:disabled {
                color: rgba(255, 255, 255, 95);
                background: rgba(255, 255, 255, 10);
                border-color: rgba(255, 255, 255, 18);
            }
            QLineEdit, QComboBox, QListWidget {
                color: white;
                background: rgba(255, 255, 255, 16);
                border: 1px solid rgba(255, 255, 255, 30);
                border-radius: 12px;
                padding: 8px 10px;
                selection-background-color: rgba(85, 184, 255, 120);
            }
            QLineEdit:focus, QComboBox:focus, QListWidget:focus {
                border-color: rgba(116, 203, 255, 155);
                background: rgba(255, 255, 255, 22);
            }
            QLineEdit:disabled, QComboBox:disabled, QListWidget:disabled {
                color: rgba(255, 255, 255, 110);
                background: rgba(255, 255, 255, 8);
                border-color: rgba(255, 255, 255, 16);
            }
            QListWidget { padding: 7px; }
            QListWidget::item {
                min-height: 28px;
                border-radius: 8px;
                padding-left: 8px;
            }
            QListWidget::item:selected { background: rgba(85, 184, 255, 75); }
            """
        )
        panel_shadow = QGraphicsDropShadowEffect(self.panel)
        panel_shadow.setBlurRadius(34)
        panel_shadow.setOffset(0, 14)
        panel_shadow.setColor(QColor(0, 0, 0, 120))
        self.panel.setGraphicsEffect(panel_shadow)
        root.addWidget(self.panel)

        layout = QVBoxLayout(self.panel)
        layout.setContentsMargins(22, 18, 22, 20)
        layout.setSpacing(14)

        top = QHBoxLayout()
        self.mode_button = self.pill_button("Label Mode On")
        self.mode_button.setFixedWidth(148)
        self.mode_button.clicked.connect(self.toggle_label_mode)
        self.close_button = self.pill_button("X")
        self.close_button.setFixedWidth(42)
        self.close_button.clicked.connect(self.shutdown_and_close)
        top.addWidget(self.mode_button)
        top.addStretch()
        top.addWidget(self.close_button)
        layout.addLayout(top)

        self.flow_label = QLabel("External IP")
        self.flow_label.setFont(QFont("Montserrat", 15, QFont.Bold))
        self.flow_label.setAlignment(Qt.AlignCenter)
        layout.addWidget(self.flow_label)

        self.chart = FlowChart(self.store)
        self.chart.region_selected.connect(self.apply_region_label)
        layout.addWidget(self.chart)

        self.detected_label = QLabel("No pattern yet")
        self.detected_label.setAlignment(Qt.AlignCenter)
        self.detected_label.setMinimumHeight(52)
        self.detected_label.setFont(QFont("Montserrat", 18, QFont.Bold))
        self.detected_label.setStyleSheet(
            "background: rgba(255,255,255,18); border: 1px solid rgba(255,255,255,28); border-radius: 16px; color: rgba(255,255,255,225);"
        )
        self.flash_effect = QGraphicsOpacityEffect(self.detected_label)
        self.detected_label.setGraphicsEffect(self.flash_effect)
        self.flash_effect.setOpacity(1.0)
        layout.addWidget(self.detected_label)

        self.controls_stack = QStackedWidget()
        self.controls_stack.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.controls_stack.setFixedHeight(236)
        self.controls_stack.setStyleSheet("QStackedWidget { background: transparent; border: none; }")

        self.label_controls_page = QWidget()
        label_controls_layout = QVBoxLayout(self.label_controls_page)
        label_controls_layout.setContentsMargins(0, 0, 0, 0)
        label_controls_layout.setSpacing(12)

        self.nav_frame = QFrame()
        self.nav_frame.setObjectName("nav_frame")
        self.nav_frame.setStyleSheet("QFrame#nav_frame { background: transparent; border: none; }")
        nav = QHBoxLayout(self.nav_frame)
        nav.setContentsMargins(0, 0, 0, 0)
        self.prev_button = self.pill_button("Prev")
        self.next_button = self.pill_button("Next")
        self.clear_button = self.pill_button("Clear")
        self.prev_button.clicked.connect(self.previous_flow)
        self.next_button.clicked.connect(self.next_flow)
        self.clear_button.clicked.connect(self.clear_live_view)
        nav.addWidget(self.prev_button)
        nav.addWidget(self.next_button)
        nav.addWidget(self.clear_button)
        label_controls_layout.addWidget(self.nav_frame)

        self.category_combo = QComboBox()
        self.category_combo.addItems(self.store.categories)
        self.category_combo.setFont(QFont("Montserrat", 10, QFont.DemiBold))
        label_controls_layout.addWidget(self.category_combo)

        self.category_row = QWidget()
        add_row = QHBoxLayout(self.category_row)
        add_row.setContentsMargins(0, 0, 0, 0)
        add_row.setSpacing(12)
        self.category_input = QLineEdit()
        self.category_input.setPlaceholderText("Add category")
        self.add_category_button = self.pill_button("Add")
        self.add_category_button.clicked.connect(self.add_category)
        add_row.addWidget(self.category_input)
        add_row.addWidget(self.add_category_button)
        label_controls_layout.addWidget(self.category_row)

        self.category_list = QListWidget()
        self.category_list.setMaximumHeight(140)
        label_controls_layout.addWidget(self.category_list, 1)
        self.sync_categories()

        self.inference_controls_page = QWidget()
        inference_controls_layout = QVBoxLayout(self.inference_controls_page)
        inference_controls_layout.setContentsMargins(0, 0, 0, 0)
        inference_controls_layout.setSpacing(12)

        self.inference_state_label = QLabel("Detector idle")
        self.inference_state_label.setAlignment(Qt.AlignCenter)
        self.inference_state_label.setMinimumHeight(44)
        self.inference_state_label.setFont(QFont("Montserrat", 11, QFont.DemiBold))
        self.inference_state_label.setStyleSheet(
            "background: rgba(255,255,255,12); border: 1px solid rgba(255,255,255,22); border-radius: 14px; color: rgba(255,255,255,210);"
        )
        inference_controls_layout.addWidget(self.inference_state_label)

        self.inference_target_label = QLabel("No active detection")
        self.inference_target_label.setAlignment(Qt.AlignCenter)
        self.inference_target_label.setMinimumHeight(32)
        self.inference_target_label.setFont(QFont("Montserrat", 10, QFont.Medium))
        self.inference_target_label.setStyleSheet("color: rgba(255,255,255,150);")
        inference_controls_layout.addWidget(self.inference_target_label)

        self.dismiss_button = self.pill_button("Dismiss Detection")
        self.dismiss_button.clicked.connect(self.dismiss_detection)
        self.dismiss_button.setEnabled(False)
        inference_controls_layout.addWidget(self.dismiss_button)
        inference_controls_layout.addStretch(1)

        self.controls_stack.addWidget(self.label_controls_page)
        self.controls_stack.addWidget(self.inference_controls_page)
        layout.addWidget(self.controls_stack)

        self.status_label = QLabel("Starting sniffer")
        self.status_label.setAlignment(Qt.AlignCenter)
        self.status_label.setFont(QFont("Montserrat", 9, QFont.Medium))
        self.status_label.setStyleSheet("color: rgba(255,255,255,135);")
        layout.addWidget(self.status_label)
        self.apply_mode_ui()

    def sync_categories(self):
        current = self.category_combo.currentText()
        self.category_combo.blockSignals(True)
        self.category_combo.clear()
        self.category_combo.addItems(self.store.categories)
        if current in self.store.categories:
            self.category_combo.setCurrentText(current)
        self.category_combo.blockSignals(False)

        self.category_list.clear()
        for category in self.store.categories:
            item = QListWidgetItem(category)
            item.setFont(QFont("Montserrat", 10, QFont.DemiBold))
            self.category_list.addItem(item)

    def on_packets(self, batch: List[dict]):
        if self.is_closing:
            return
        ingested = 0
        for raw in batch:
            try:
                if self.store.ingest(raw) is not None:
                    ingested += 1
            except Exception as exc:
                self.status_label.setText(f"Packet skipped: {exc}")
                break
        if ingested and self.chart.external_ip == "":
            self.set_flow_by_index(0)

    def load_detection_patterns(self):
        self.schedule_pattern_rebuild("Refreshing detector", delay_ms=1)

    def schedule_pattern_rebuild(self, status: str, delay_ms: int = 180):
        if self.is_closing:
            return
        self.pattern_rebuild_status = status
        self.pattern_rebuild_timer.start(delay_ms)

    def start_pattern_rebuild(self):
        if self.is_closing:
            return
        if self.pattern_worker is not None and self.pattern_worker.isRunning():
            self.pattern_rebuild_pending = True
            return
        try:
            self.store.flush_csv_writes()
        except Exception as exc:
            self.status_label.setText(f"Pattern sync failed: {exc}")
            return
        self.csv_flush_timer.stop()
        self.status_label.setText(getattr(self, "pattern_rebuild_status", "Training detector"))
        self.pattern_rebuild_pending = False
        self.pattern_worker = PatternBuildWorker(self.store.labels, self.store.categories)
        self.pattern_worker.models_ready.connect(self.on_pattern_models_ready)
        self.pattern_worker.failed.connect(self.on_pattern_rebuild_failed)
        self.pattern_worker.finished.connect(self.on_pattern_worker_finished)
        self.pattern_worker.start()

    def on_pattern_models_ready(self, payload: dict):
        self.store.patterns = payload.get("patterns", [])
        self.store.rf_model = payload.get("rf_model")
        self.store.rf_feature_names = payload.get("rf_feature_names", [])
        self.store.rf_durations = payload.get("rf_durations", [])
        self.store.rf_status = payload.get("rf_status", "not trained")
        if self.store.rf_model is not None:
            self.status_label.setText(self.store.rf_status)
        else:
            self.status_label.setText(f"Loaded {len(self.store.patterns)} similarity patterns")
        self.update_inference_panel()

    def on_pattern_rebuild_failed(self, message: str):
        if not self.is_closing:
            self.csv_flush_timer.start(CSV_FLUSH_INTERVAL_MS)
        self.status_label.setText(f"Pattern loading failed: {message}")

    def on_pattern_worker_finished(self):
        if not self.is_closing:
            self.csv_flush_timer.start(CSV_FLUSH_INTERVAL_MS)
        if self.pattern_worker is not None:
            self.pattern_worker.deleteLater()
            self.pattern_worker = None
        if self.pattern_rebuild_pending and not self.is_closing:
            self.schedule_pattern_rebuild("Refreshing detector", delay_ms=1)

    def current_external_ip(self) -> str:
        keys = self.store.flow_keys()
        if not keys:
            return ""
        if self.selected_external_ip in keys:
            self.flow_index = keys.index(self.selected_external_ip)
            return self.selected_external_ip
        self.flow_index = min(self.flow_index, len(keys) - 1)
        self.selected_external_ip = keys[self.flow_index]
        return self.selected_external_ip

    def set_flow_by_index(self, index: int):
        keys = self.store.flow_keys()
        if not keys:
            self.selected_external_ip = ""
            self.flow_label.setText("Waiting for external IPs")
            self.chart.set_flow("")
            self.update_inference_panel()
            return
        self.flow_index = index % len(keys)
        external_ip = keys[self.flow_index]
        self.selected_external_ip = external_ip
        self.flow_label.setText(f"{external_ip}  {self.flow_index + 1}/{len(keys)}")
        self.chart.set_flow(external_ip)
        self.update_inference_panel()

    def next_flow(self):
        if not self.label_mode:
            return
        self.set_flow_by_index(self.flow_index + 1)

    def previous_flow(self):
        if not self.label_mode:
            return
        self.set_flow_by_index(self.flow_index - 1)

    def clear_live_view(self):
        if not self.label_mode:
            return
        self.store.clear_live_view()
        self.flow_index = 0
        self.selected_external_ip = ""
        self.current_detection = ""
        self.detection_clear_timer.stop()
        self.chart.set_flow("")
        self.flow_label.setText("Waiting for external IPs")
        self.detected_label.setText("Screen cleared")
        self.flash_label()
        self.chart.update()

    def dismiss_detection(self):
        self.store.dismiss_detection()
        self.current_detection = ""
        self.detection_clear_timer.stop()
        self.dismiss_button.setEnabled(False)
        if not self.label_mode:
            self.detected_label.setText("Looking for fresh packets")
            self.status_label.setText("Detection dismissed")
            self.update_inference_panel()
        self.chart.update()

    def refresh_view(self):
        keys = self.store.flow_keys()
        if keys and self.selected_external_ip in keys:
            self.flow_index = keys.index(self.selected_external_ip)
            self.flow_label.setText(f"{self.selected_external_ip}  {self.flow_index + 1}/{len(keys)}")
        elif keys:
            self.set_flow_by_index(0)
        else:
            self.flow_label.setText("Waiting for external IPs")
        if not self.label_mode:
            self.update_inference_panel()
        self.chart.update()

    def update_inference_panel(self):
        if self.label_mode:
            return
        if self.store.rf_model is not None:
            self.inference_state_label.setText("Random forest active")
        else:
            pattern_count = len(self.store.patterns)
            self.inference_state_label.setText(
                f"{pattern_count} saved patterns" if pattern_count else "No saved patterns"
            )
        if self.current_detection and self.selected_external_ip:
            self.inference_target_label.setText(self.selected_external_ip)
        elif self.selected_external_ip:
            self.inference_target_label.setText(self.selected_external_ip)
        else:
            self.inference_target_label.setText("No active detection")

    def apply_mode_ui(self):
        self.chart.set_label_mode(self.label_mode)
        self.mode_button.setText("Label Mode On" if self.label_mode else "Inference On")
        self.controls_stack.setCurrentWidget(self.label_controls_page if self.label_mode else self.inference_controls_page)
        if self.label_mode:
            self.category_input.setPlaceholderText("Add category")
            self.dismiss_button.setEnabled(False)
        else:
            self.category_input.clearFocus()
            self.category_input.setPlaceholderText("Labeling paused in inference mode")
            self.update_inference_panel()

    def toggle_label_mode(self):
        self.label_mode = not self.label_mode
        self.store.csv_logging_enabled = self.label_mode
        self.apply_mode_ui()
        if not self.label_mode:
            if not self.store.patterns and self.pattern_worker is None:
                self.schedule_pattern_rebuild("Preparing detector", delay_ms=1)
            pattern_count = len(self.store.patterns)
            if self.store.rf_model is not None:
                self.detected_label.setText("RF detector listening")
            else:
                self.detected_label.setText(f"Listening with {pattern_count} patterns" if pattern_count else "No saved patterns")
            self.current_detection = ""
            self.detection_clear_timer.stop()
            self.status_label.setText("Inference mode: CSV logging off")
            self.update_inference_panel()
        else:
            self.dismiss_button.setEnabled(False)
            self.status_label.setText("Label mode: CSV logging on")

    def apply_region_label(self, start_ts: float, end_ts: float):
        external_ip = self.current_external_ip()
        label = self.category_combo.currentText().strip()
        if not external_ip:
            return
        try:
            self.store.add_label_region(external_ip, start_ts, end_ts, label)
        except Exception as exc:
            self.status_label.setText(f"Could not save label: {exc}")
            return
        self.sync_categories()
        self.detected_label.setText(label)
        self.flash_label()
        self.schedule_pattern_rebuild("Refreshing detector")

    def add_category(self):
        try:
            self.store.add_category(self.category_input.text())
        except Exception as exc:
            self.status_label.setText(f"Could not save category: {exc}")
            return
        self.category_input.clear()
        self.sync_categories()
        self.schedule_pattern_rebuild("Refreshing detector")

    def run_inference(self):
        if self.label_mode or self.is_closing:
            return
        try:
            label, score, external_ip = self.store.infer_all()
        except Exception as exc:
            self.status_label.setText(f"Inference paused: {exc}")
            return
        detection_key = f"{label}:{external_ip}"
        if label and detection_key != self.current_detection:
            self.current_detection = detection_key
            self.selected_external_ip = external_ip
            self.chart.set_flow(external_ip)
            self.detected_label.setText(f"{label}  {score:.0%}")
            self.status_label.setText(f"Detected on {external_ip}")
            self.dismiss_button.setEnabled(True)
            self.update_inference_panel()
            QApplication.beep()
            self.flash_label()
            self.detection_clear_timer.start(DETECTION_DISPLAY_MS)
        elif not label and score > 0:
            self.status_label.setText(f"Closest pattern {score:.0%}")

    def clear_detection_display(self):
        if self.label_mode:
            return
        self.current_detection = ""
        self.dismiss_button.setEnabled(False)
        pattern_count = len(self.store.patterns)
        if self.store.rf_model is not None:
            self.detected_label.setText("RF detector listening")
        else:
            self.detected_label.setText(f"Listening with {pattern_count} patterns" if pattern_count else "No saved patterns")
        self.status_label.setText("Inference reset")
        self.update_inference_panel()

    def flash_label(self):
        self.flash_animation = QPropertyAnimation(self.flash_effect, b"opacity", self)
        self.flash_animation.setDuration(520)
        self.flash_animation.setStartValue(0.28)
        self.flash_animation.setKeyValueAt(0.45, 1.0)
        self.flash_animation.setEndValue(1.0)
        self.flash_animation.setEasingCurve(QEasingCurve.OutCubic)
        self.flash_animation.start()

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            self.drag_offset = event.globalPos() - self.frameGeometry().topLeft()
            event.accept()

    def mouseMoveEvent(self, event):
        if event.buttons() & Qt.LeftButton:
            self.move(event.globalPos() - self.drag_offset)
            event.accept()

    def keyPressEvent(self, event):
        if event.key() == Qt.Key_Escape:
            self.shutdown_and_close()
        elif event.key() == Qt.Key_Right and self.label_mode:
            self.next_flow()
        elif event.key() == Qt.Key_Left and self.label_mode:
            self.previous_flow()
        elif event.key() == Qt.Key_L:
            self.toggle_label_mode()

    def shutdown_and_close(self):
        if self.is_closing:
            QApplication.instance().quit()
            return
        self.is_closing = True
        self.status_label.setText("Closing")
        self.close_button.setEnabled(False)
        self.mode_button.setEnabled(False)
        self.repaint_timer.stop()
        self.inference_timer.stop()
        self.detection_clear_timer.stop()
        self.pattern_rebuild_timer.stop()
        self.csv_flush_timer.stop()
        self.store.flush_csv_writes()
        self.sniffer.stop()
        QTimer.singleShot(50, self.close)

    def closeEvent(self, event):
        self.is_closing = True
        self.repaint_timer.stop()
        self.inference_timer.stop()
        self.detection_clear_timer.stop()
        self.pattern_rebuild_timer.stop()
        self.csv_flush_timer.stop()
        self.store.flush_csv_writes()
        self.sniffer.stop()
        self.sniffer.wait(1500)
        if self.pattern_worker is not None:
            self.pattern_worker.wait(1500)
        event.accept()


def main():
    app = QApplication(sys.argv)
    app.setApplicationName("Network Activity Widget")
    widget = ActivityWidget()
    widget.show()
    try:
        sys.exit(app.exec_())
    except KeyboardInterrupt:
        widget.shutdown_and_close()
        sys.exit(0)


if __name__ == "__main__":
    main()
