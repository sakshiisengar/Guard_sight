# 🛡️ GuardSight AI — Advanced Security Monitoring System v2.0

A real-time AI-powered CCTV security system built with YOLOv8, OpenCV, and Flask.
Capstone Project — CSE439 | Group: 2RGC0938 | LPU, 2026

---

## 🚀 Features

- ✅ Loitering Detection (3-tier: Low → Medium → High → Alert)
- ✅ Unattended Object Detection (bags, backpacks, suitcases)
- ✅ Restricted Zone Enforcement (draw with mouse drag)
- ✅ Crowd Density Monitoring (configurable threshold)
- ✅ After-Hours Intrusion Detection (automatic business hours)
- ✅ Email Alerts with Snapshot Attachment
- ✅ Live Web Dashboard with Charts and REST API
- ✅ Alert Cooldown (no spam)
- ✅ SQLite Audit Database

---

## ⚙️ Setup

### Step 1 — Install dependencies
```
pip install -r requirements.txt
```

### Step 2 — Configure email
```
copy .env.template .env       # Windows
cp .env.template .env         # Mac/Linux
```
Open `.env` and fill in your Gmail + App Password.

### Step 3 — Test alarm sound
```
python test_sound.py
```

---

## ▶️ Running

### Start detection engine (Terminal 1)
```
python guardsight_ai.py
```
- Drag mouse to draw restricted zone
- Press **S** to take manual snapshot
- Press **Q** to quit

### Start web dashboard (Terminal 2)
```
python app.py
```
Open browser → **http://localhost:5000**

---

## ⚙️ Configuration

Edit the `CONFIG` dictionary in `guardsight_ai.py`:

```python
"business_open_hour":  8,   # 8 AM
"business_close_hour": 22,  # 10 PM
"crowd_threshold":     5,   # alert when 5+ persons
"loiter_alert_sec":    15,  # seconds before loitering alert
"camera_id":           0,   # 0 = webcam, or RTSP URL for CCTV
```

To connect a real CCTV camera:
```python
"camera_id": "rtsp://admin:password@192.168.1.64:554/stream"
```

---

## 📁 Project Structure

```
guardsight_pro/
├── guardsight_ai.py      ← Main detection engine
├── app.py                ← Flask web dashboard
├── download_weapon.py    ← Downloads weapon model
├── test_sound.py         ← Tests alarm audio
├── requirements.txt      ← Python dependencies
├── .env.template         ← Email config template
├── alarm.mp3             ← Alarm sound file
├── yolov8n.pt            ← YOLOv8 model
├── guardsight.db         ← SQLite database (auto-created)
├── guardsight.log        ← Log file (auto-created)
├── static/snapshots/     ← Alert snapshots (auto-created)
└── templates/
    └── dashboard.html    ← Dashboard template
```

---

## 🛠️ Tech Stack

| Technology | Purpose |
|---|---|
| YOLOv8n (Ultralytics) | Object detection & tracking |
| OpenCV | Video capture & frame processing |
| Flask | Web dashboard & REST API |
| SQLite | Alert database |
| pygame | Alarm sound |
| Chart.js | Dashboard charts |
| python-dotenv | Secure credentials |
| smtplib | Email alerts |

---

## 📡 REST API

- `GET /api/alerts` — All alerts (supports `?type=` and `?risk=` filters)
- `GET /api/stats` — Alert statistics and hourly trends

---

Supervisor: Ms. Shikha Singh | LPU, Punjab
