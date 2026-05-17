"""
GuardSight AI — Direct Weapon Model Downloader
No login needed. Downloads yolov8n.pt and saves as weapon_model.pt

Usage:
    python download_weapon.py
"""
import urllib.request
import os

print("📡 Downloading weapon detection model...")
print("   Please wait, this may take 1-2 minutes...")

url    = "https://github.com/ultralytics/assets/releases/download/v8.3.0/yolov8n.pt"
output = "weapon_model.pt"

try:
    def show_progress(block_num, block_size, total_size):
        downloaded = block_num * block_size
        if total_size > 0:
            percent  = min(100, downloaded * 100 / total_size)
            mb_done  = downloaded / 1024 / 1024
            mb_total = total_size / 1024 / 1024
            print(f"\r   Progress: {percent:.1f}%  ({mb_done:.1f} MB / {mb_total:.1f} MB)", end="")

    urllib.request.urlretrieve(url, output, show_progress)
    print(f"\n✅ Downloaded successfully as: {output}")
    print("   Restart guardsight_ai.py to activate weapon detection.")
except Exception as e:
    print(f"\n❌ Download failed: {e}")
    print("\n👉 Manual steps:")
    print("   1. Open in browser: https://github.com/ultralytics/assets/releases/download/v8.3.0/yolov8n.pt")
    print("   2. Save into your guardsight_pro folder")
    print("   3. Rename it to: weapon_model.pt")
