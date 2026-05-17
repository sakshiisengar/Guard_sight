"""
GuardSight AI — Advanced Security Monitoring System v2.0
=========================================================
Features:
  ✅ Loitering detection with 3-tier risk escalation
  ✅ Unattended object detection with stable YOLO tracking IDs
  ✅ Mouse-drawn restricted zones with live intrusion highlighting
  ✅ Crowd density monitoring (person count threshold alerts)
  ✅ Non-blocking threaded email alerts with snapshot attachments
  ✅ Cooldown system to prevent duplicate alerts
  ✅ SQLite audit log (timestamp, type, camera, risk, snapshot)
  ✅ Structured logging to console + rotating log file
  ✅ Real-time HUD overlay (FPS, alerts, risk status, time)
  ✅ Graceful shutdown on any exit path
  ✅ Credentials via .env / environment variables (never hardcoded)
  ✅ After Hours Intrusion — instant Critical alert outside business hours
"""

import cv2
import time
import sqlite3
import os
import threading
import logging
import smtplib
import sys
from datetime import datetime
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.image import MIMEImage
from logging.handlers import RotatingFileHandler
from pathlib import Path
from collections import deque

import pygame
from ultralytics import YOLO

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

# =============================================================================
# CONFIGURATION
# =============================================================================
CONFIG = {
    "email_address":    os.environ.get("GUARDSIGHT_EMAIL", ""),
    "email_password":   os.environ.get("GUARDSIGHT_PASSWORD", ""),
    "email_recipient":  os.environ.get("GUARDSIGHT_RECIPIENT", ""),
    "smtp_host":        "smtp.gmail.com",
    "smtp_port":        465,

    "proximity_px":         150,
    "abandon_seconds":      10,
    "loiter_medium_sec":    5,
    "loiter_high_sec":      10,
    "loiter_alert_sec":     15,
    "crowd_threshold":      5,
    "alert_cooldown_sec":   30,

    "business_open_hour":   8,
    "business_close_hour":  22,
    "after_hours_enabled":  True,

    "camera_id":        0,
    "model_path":       "yolov8n.pt",
    "snapshot_dir":     "static/snapshots",
    "db_path":          "guardsight.db",
    "log_path":         "guardsight.log",
    "window_name":      "GuardSight AI v2.0",
    "camera_label":     "CAM-01",
}

TRACKED_BAG_CLASSES = {"backpack", "handbag", "suitcase"}
DISPLAY_FONT = cv2.FONT_HERSHEY_SIMPLEX


# =============================================================================
# LOGGING
# =============================================================================
def setup_logging():
    logger = logging.getLogger("GuardSight")
    logger.setLevel(logging.DEBUG)
    fmt = logging.Formatter("%(asctime)s  [%(levelname)-8s]  %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
    ch = logging.StreamHandler(sys.stdout)
    ch.setLevel(logging.INFO)
    ch.setFormatter(fmt)
    fh = RotatingFileHandler(CONFIG["log_path"], maxBytes=5*1024*1024, backupCount=3, encoding="utf-8")
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(fmt)
    logger.addHandler(ch)
    logger.addHandler(fh)
    return logger

log = setup_logging()


# =============================================================================
# DATABASE
# =============================================================================
class Database:
    def __init__(self, path):
        self.path = path
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self._lock = threading.Lock()
        self._create_tables()
        log.info("Database ready: %s", path)

    def _create_tables(self):
        with self.conn:
            self.conn.execute("""
                CREATE TABLE IF NOT EXISTS alerts (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp   TEXT    NOT NULL,
                    alert_type  TEXT    NOT NULL,
                    camera_id   TEXT    NOT NULL,
                    risk_level  TEXT    NOT NULL,
                    snapshot    TEXT,
                    details     TEXT
                )
            """)
            self.conn.execute("""
                CREATE TABLE IF NOT EXISTS analytics (
                    id           INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp    TEXT NOT NULL,
                    camera_id    TEXT NOT NULL,
                    person_count INTEGER,
                    fps          REAL
                )
            """)

    def log_alert(self, alert_type, risk_level, snapshot="", details=""):
        ts = datetime.now().isoformat(sep=" ", timespec="seconds")
        with self._lock:
            with self.conn:
                self.conn.execute(
                    "INSERT INTO alerts (timestamp, alert_type, camera_id, risk_level, snapshot, details) VALUES (?,?,?,?,?,?)",
                    (ts, alert_type, CONFIG["camera_label"], risk_level, snapshot, details)
                )

    def log_analytics(self, person_count, fps):
        ts = datetime.now().isoformat(sep=" ", timespec="seconds")
        with self._lock:
            with self.conn:
                self.conn.execute(
                    "INSERT INTO analytics (timestamp, camera_id, person_count, fps) VALUES (?,?,?,?)",
                    (ts, CONFIG["camera_label"], person_count, round(fps, 1))
                )

    def close(self):
        self.conn.close()


# =============================================================================
# COOLDOWN TRACKER
# =============================================================================
class CooldownTracker:
    def __init__(self, cooldown_sec):
        self._cooldown = cooldown_sec
        self._last = {}

    def can_fire(self, key):
        now = time.time()
        if now - self._last.get(key, 0.0) >= self._cooldown:
            self._last[key] = now
            return True
        return False

    def reset(self, key):
        self._last.pop(key, None)


# =============================================================================
# EMAIL ALERTER
# =============================================================================
class EmailAlerter:
    def __init__(self):
        self.address   = CONFIG["email_address"]
        self.password  = CONFIG["email_password"]
        self.recipient = CONFIG["email_recipient"]
        self._enabled  = bool(self.address and self.password and self.recipient)
        if not self._enabled:
            log.warning("Email not configured. Set GUARDSIGHT_EMAIL, GUARDSIGHT_PASSWORD, GUARDSIGHT_RECIPIENT in .env")

    def send(self, subject, body, snapshot_path=""):
        if not self._enabled:
            return
        threading.Thread(target=self._send_sync, args=(subject, body, snapshot_path), daemon=True).start()

    def _send_sync(self, subject, body, snapshot_path):
        msg = MIMEMultipart()
        msg["Subject"] = subject
        msg["From"]    = self.address
        msg["To"]      = self.recipient
        full_body = f"{body}\n\nTimestamp : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\nCamera    : {CONFIG['camera_label']}\nSystem    : GuardSight AI v2.0"
        msg.attach(MIMEText(full_body, "plain"))
        if snapshot_path and Path(snapshot_path).exists():
            with open(snapshot_path, "rb") as f:
                img_data = f.read()
            img_part = MIMEImage(img_data, name=Path(snapshot_path).name)
            img_part.add_header("Content-Disposition", "attachment", filename=Path(snapshot_path).name)
            msg.attach(img_part)
        try:
            with smtplib.SMTP_SSL(CONFIG["smtp_host"], CONFIG["smtp_port"]) as srv:
                srv.login(self.address, self.password)
                srv.send_message(msg)
            log.info("✅ Email sent: %s", subject)
        except Exception as exc:
            log.error("❌ Email failed: %s", exc)


# =============================================================================
# ALARM MANAGER
# =============================================================================
class AlarmManager:
    def __init__(self, mp3_path):
        pygame.mixer.init()
        self._sound  = pygame.mixer.Sound(mp3_path)
        self._sound.set_volume(1.0)
        self._playing = False
        log.info("Alarm loaded: %s", mp3_path)

    def play(self):
        if not self._playing:
            self._sound.play(-1)
            self._playing = True

    def stop(self):
        if self._playing:
            self._sound.stop()
            self._playing = False


# =============================================================================
# RESTRICTED ZONE
# =============================================================================
class RestrictedZone:
    def __init__(self):
        self.x1 = self.y1 = self.x2 = self.y2 = -1
        self.drawing = False
        self.defined = False

    def mouse_callback(self, event, x, y, flags, param):
        if event == cv2.EVENT_LBUTTONDOWN:
            self.x1, self.y1 = x, y
            self.x2, self.y2 = x, y
            self.drawing = True
            self.defined = False
        elif event == cv2.EVENT_MOUSEMOVE and self.drawing:
            self.x2, self.y2 = x, y
        elif event == cv2.EVENT_LBUTTONUP:
            self.x2, self.y2 = x, y
            self.drawing = False
            self.defined = True
            log.info("Restricted zone set: (%d,%d)→(%d,%d)", self.x1, self.y1, self.x2, self.y2)

    def contains(self, cx, cy):
        if not self.defined:
            return False
        return (min(self.x1, self.x2) < cx < max(self.x1, self.x2) and
                min(self.y1, self.y2) < cy < max(self.y1, self.y2))

    def draw(self, frame, intruder=False):
        if self.drawing or self.defined:
            color = (0, 0, 255) if intruder else (0, 0, 220)
            thickness = 3 if intruder else 2
            cv2.rectangle(frame,
                (min(self.x1, self.x2), min(self.y1, self.y2)),
                (max(self.x1, self.x2), max(self.y1, self.y2)),
                color, thickness)
            label = "⚠ BREACH DETECTED" if intruder else "RESTRICTED ZONE"
            cv2.putText(frame, label,
                (min(self.x1, self.x2), min(self.y1, self.y2) - 10),
                DISPLAY_FONT, 0.6, color, 2)


# =============================================================================
# FPS TRACKER
# =============================================================================
class FPSTracker:
    def __init__(self, smoothing=20):
        self._times = deque(maxlen=smoothing)
        self._last  = time.time()

    def tick(self):
        now = time.time()
        self._times.append(now - self._last)
        self._last = now
        return 1.0 / (sum(self._times) / len(self._times)) if self._times else 0.0


# =============================================================================
# AFTER HOURS CHECKER
# =============================================================================
def is_after_hours():
    hour = datetime.now().hour
    return hour < CONFIG["business_open_hour"] or hour >= CONFIG["business_close_hour"]

def after_hours_label():
    return f"{CONFIG['business_open_hour']:02d}:00 – {CONFIG['business_close_hour']:02d}:00"


# =============================================================================
# HUD OVERLAY
# =============================================================================
def draw_hud(frame, alert_count, fps, loiter_risk, risk_color, person_count, zone_breach, after_hours=False):
    h, w = frame.shape[:2]
    now_str = datetime.now().strftime("%H:%M:%S  %d-%b-%Y")

    overlay = frame.copy()
    cv2.rectangle(overlay, (0, 0), (w, 56), (10, 10, 10), -1)
    cv2.addWeighted(overlay, 0.6, frame, 0.4, 0, frame)
    cv2.putText(frame, "GuardSight AI  v2.0", (12, 36), DISPLAY_FONT, 0.85, (220, 220, 220), 2)
    cv2.putText(frame, now_str, (w - 290, 36), DISPLAY_FONT, 0.52, (180, 180, 180), 1)

    overlay2 = frame.copy()
    cv2.rectangle(overlay2, (0, 56), (w, 92), (20, 20, 20), -1)
    cv2.addWeighted(overlay2, 0.5, frame, 0.5, 0, frame)
    cv2.putText(frame, f"FPS: {fps:.1f}",       (12, 80),  DISPLAY_FONT, 0.55, (100, 255, 100), 1)
    cv2.putText(frame, f"Persons: {person_count}", (110, 80), DISPLAY_FONT, 0.55, (100, 200, 255), 1)
    cv2.putText(frame, f"Alerts: {alert_count}", (240, 80),  DISPLAY_FONT, 0.55, (255, 180, 50),  1)

    if after_hours:
        cv2.putText(frame, "AFTER HOURS", (340, 80), DISPLAY_FONT, 0.55, (0, 0, 255), 2)
    else:
        cv2.putText(frame, "BUSINESS HOURS", (340, 80), DISPLAY_FONT, 0.50, (50, 220, 50), 1)

    cam_color = (0, 0, 255) if zone_breach else (0, 0, 220)
    cv2.putText(frame, f"● {CONFIG['camera_label']}", (w - 110, 80), DISPLAY_FONT, 0.52, cam_color, 1)

    if loiter_risk:
        cv2.putText(frame, loiter_risk, (12, 130), DISPLAY_FONT, 1.0, risk_color, 3)

    cv2.putText(frame, "Draw zone: drag  |  Quit: Q  |  Screenshot: S",
                (12, h - 12), DISPLAY_FONT, 0.42, (100, 100, 100), 1)


# =============================================================================
# UTILITY
# =============================================================================
def save_snapshot(frame, prefix):
    snap_dir = Path(CONFIG["snapshot_dir"])
    snap_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"{prefix}_{ts}.jpg"
    full_path = str(snap_dir / filename)
    cv2.imwrite(full_path, frame)
    log.info("Snapshot saved: %s", full_path)
    return filename, full_path

def find_mp3():
    for f in Path(".").iterdir():
        if f.suffix.lower() == ".mp3":
            return str(f)
    log.error("No .mp3 alarm file found in current directory.")
    sys.exit(1)


# =============================================================================
# MAIN APPLICATION
# =============================================================================
def main():
    log.info("=" * 60)
    log.info("  GuardSight AI v2.0 — Starting")
    log.info("=" * 60)

    mp3_path    = find_mp3()
    db          = Database(CONFIG["db_path"])
    emailer     = EmailAlerter()
    alarm       = AlarmManager(mp3_path)
    zone        = RestrictedZone()
    cooldown    = CooldownTracker(CONFIG["alert_cooldown_sec"])
    fps_tracker = FPSTracker()
    model       = YOLO(CONFIG["model_path"])

    cap = cv2.VideoCapture(CONFIG["camera_id"])
    if not cap.isOpened():
        log.error("Cannot open camera %s", CONFIG["camera_id"])
        sys.exit(1)

    cap.set(cv2.CAP_PROP_FRAME_WIDTH, 1280)
    cap.set(cv2.CAP_PROP_FRAME_HEIGHT, 720)

    cv2.namedWindow(CONFIG["window_name"])
    cv2.setMouseCallback(CONFIG["window_name"], zone.mouse_callback)

    alert_count       = 0
    loiter_start      = None
    bag_timers        = {}
    analytics_timer   = time.time()
    zone_breach_active = False

    log.info("Camera open. Drag to draw restricted zone. Press Q to quit.")

    try:
        while True:
            ret, frame = cap.read()
            if not ret:
                time.sleep(0.05)
                continue

            fps     = fps_tracker.tick()
            results = model.track(frame, persist=True, verbose=False, iou=0.5, conf=0.55)
            annotated = results[0].plot()
            boxes   = results[0].boxes

            persons = []
            bags    = []

            for box in boxes:
                cls   = int(box.cls[0])
                label = model.names[cls]
                x1, y1, x2, y2 = map(int, box.xyxy[0])
                cx, cy = (x1 + x2) // 2, (y1 + y2) // 2
                conf  = float(box.conf[0])
                tid   = int(box.id[0]) if box.id is not None else hash((cx // 20, cy // 20))

                if label == "person" and conf > 0.6:
                    persons.append((cx, cy, tid))
                if label in TRACKED_BAG_CLASSES:
                    bags.append((cx, cy, tid))

            person_count   = len(persons)
            person_present = person_count > 0
            now            = time.time()
            after_hours    = is_after_hours()
            person_centers = [(cx, cy) for cx, cy, _ in persons]

            # ── After Hours Intrusion ─────────────────────────────────────────
            if CONFIG["after_hours_enabled"] and after_hours and person_present:
                cv2.putText(annotated, "!! AFTER HOURS INTRUSION !!",
                            (12, 170), DISPLAY_FONT, 0.9, (0, 0, 255), 3)
                if cooldown.can_fire("after_hours"):
                    fname, fpath = save_snapshot(frame, "AFTERHOURS")
                    db.log_alert("After Hours Intrusion", "Critical", fname,
                                 f"{person_count} person(s) outside business hours ({after_hours_label()})")
                    emailer.send("🌙 GuardSight ALERT: After Hours Intrusion!",
                                 f"{person_count} person(s) detected outside business hours ({after_hours_label()}).", fpath)
                    alarm.play()
                    alert_count += 1
                    log.critical("ALERT: After-hours intrusion — %d person(s)", person_count)

            # ── Crowd Density ─────────────────────────────────────────────────
            if person_count >= CONFIG["crowd_threshold"]:
                cv2.putText(annotated, f"⚠ CROWD ALERT: {person_count} persons",
                            (12, 220), DISPLAY_FONT, 0.8, (0, 140, 255), 2)
                if cooldown.can_fire("crowd"):
                    fname, fpath = save_snapshot(frame, "CROWD")
                    db.log_alert("Crowd Density", "High", fname, f"{person_count} persons detected simultaneously")
                    emailer.send("⚠ GuardSight ALERT: High Crowd Density",
                                 f"{person_count} persons detected simultaneously.", fpath)
                    alert_count += 1
                    log.warning("ALERT: Crowd density — %d persons", person_count)

            # ── Unattended Bag Detection ──────────────────────────────────────
            active_bag_ids = set()
            for bx, by, bid in bags:
                active_bag_ids.add(bid)
                owner_nearby = any(
                    ((bx - px) ** 2 + (by - py) ** 2) ** 0.5 < CONFIG["proximity_px"]
                    for px, py in person_centers
                )
                if not owner_nearby:
                    bag_timers.setdefault(bid, now)
                    elapsed_bag = now - bag_timers[bid]
                    if elapsed_bag >= CONFIG["abandon_seconds"]:
                        cv2.putText(annotated, "!! UNATTENDED BAG !!",
                                    (bx - 90, by - 20), DISPLAY_FONT, 0.75, (0, 0, 255), 2)
                        if cooldown.can_fire(f"bag_{bid}"):
                            fname, fpath = save_snapshot(frame, "ABANDON")
                            db.log_alert("Unattended Object", "Critical", fname,
                                         f"Bag ID {bid} unattended {elapsed_bag:.0f}s")
                            emailer.send("🎒 GuardSight ALERT: Unattended Bag",
                                         f"An unattended bag detected for {elapsed_bag:.0f} seconds.", fpath)
                            alarm.play()
                            alert_count += 1
                            log.warning("ALERT: Unattended bag ID=%s (%.0fs)", bid, elapsed_bag)
                else:
                    bag_timers.pop(bid, None)
                    cooldown.reset(f"bag_{bid}")
                    alarm.stop()

            for stale_id in list(bag_timers.keys()):
                if stale_id not in active_bag_ids:
                    del bag_timers[stale_id]

            # ── Loitering Detection ───────────────────────────────────────────
            loiter_risk = ""
            risk_color  = (50, 220, 50)

            if person_present:
                loiter_start   = loiter_start or now
                elapsed_loiter = now - loiter_start

                if elapsed_loiter < CONFIG["loiter_medium_sec"]:
                    loiter_risk = "LOW RISK";    risk_color = (50, 220, 50)
                elif elapsed_loiter < CONFIG["loiter_high_sec"]:
                    loiter_risk = "MEDIUM RISK"; risk_color = (0, 165, 255)
                else:
                    loiter_risk = "HIGH RISK";   risk_color = (0, 0, 255)

                if (not after_hours and
                        elapsed_loiter >= CONFIG["loiter_alert_sec"] and
                        cooldown.can_fire("loiter")):
                    fname, fpath = save_snapshot(frame, "LOITER")
                    db.log_alert("Loitering", "High", fname, f"Person loitering for {elapsed_loiter:.0f}s")
                    emailer.send("⏱ GuardSight ALERT: Sustained Loitering",
                                 f"A person has been loitering for {elapsed_loiter:.0f} seconds.", fpath)
                    alarm.play()
                    alert_count += 1
                    log.warning("ALERT: Loitering %.0fs", elapsed_loiter)
            else:
                loiter_start = None
                alarm.stop()

            # ── Restricted Zone ───────────────────────────────────────────────
            zone_breach_active = False
            if zone.defined and person_present:
                intruders = [(cx, cy) for cx, cy in person_centers if zone.contains(cx, cy)]
                if intruders:
                    zone_breach_active = True
                    if cooldown.can_fire("zone"):
                        fname, fpath = save_snapshot(frame, "ZONE")
                        db.log_alert("Zone Intrusion", "Critical", fname,
                                     f"{len(intruders)} intruder(s) in restricted zone")
                        emailer.send("🚧 GuardSight ALERT: Restricted Zone Breach",
                                     f"{len(intruders)} person(s) detected inside restricted zone.", fpath)
                        alarm.play()
                        alert_count += 1
                        log.warning("ALERT: Zone breach — %d intruder(s)", len(intruders))

            # ── Analytics ─────────────────────────────────────────────────────
            if now - analytics_timer >= 30:
                db.log_analytics(person_count, fps)
                analytics_timer = now

            # ── Draw & Display ────────────────────────────────────────────────
            zone.draw(annotated, zone_breach_active)
            draw_hud(annotated, alert_count, fps, loiter_risk, risk_color,
                     person_count, zone_breach_active, after_hours)

            cv2.imshow(CONFIG["window_name"], annotated)
            key = cv2.waitKey(1) & 0xFF
            if key == ord("s") or key == ord("S"):
                save_snapshot(frame, "MANUAL")
            if key == ord("q") or key == ord("Q"):
                log.info("Quit requested.")
                break

    finally:
        log.info("Shutting down...")
        alarm.stop()
        cap.release()
        cv2.destroyAllWindows()
        db.close()
        pygame.quit()
        log.info("GuardSight AI stopped. Total alerts: %d", alert_count)


if __name__ == "__main__":
    main()
