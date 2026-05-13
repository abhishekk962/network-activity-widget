# Network Activity Label Widget

A standalone PyQt5 widget for sniffing local network traffic with Scapy, visualizing packet activity by external IP, manually labelling traffic windows, and detecting saved traffic patterns in inference mode.

The main script is:

```powershell
network_activity_widget.py
```

## Features

- Always-on-top, frameless, translucent PyQt5 widget.
- Live packet sniffing with Scapy.
- Automatic internal-device IP detection from recent packet traffic.
- Per-external-IP activity charts.
- Upload packets render below the center line; download packets render above it.
- Label mode for dragging chart windows and assigning labels.
- Inference mode hides chart/navigation controls and runs saved-pattern detection.
- Random Forest detector trained from saved labels and matched unlabelled windows.
- Dismissable detections that reset inference to fresh packets.
- CSV logging in label mode only; inference mode does not append CSV rows.

## Files

The script uses these local files:

```text
network_activity_widget.py
network_activity_labeled.csv
network_activity_labels.json
```

`network_activity_labeled.csv` stores packet rows with one-hot label columns.

`network_activity_labels.json` stores category names and labelled chart regions.

## Installation

### 1. Create or activate a virtual environment

From the project folder:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

If the virtual environment already exists:

```powershell
.\.venv\Scripts\Activate.ps1
```

### 2. Install Python packages

```powershell
pip install pyqt5 scapy scikit-learn numpy
```

### 3. Install Npcap on Windows

Scapy packet sniffing on Windows requires Npcap.

Install it from:

```text
https://npcap.com/
```

During installation, enabling WinPcap compatibility is usually helpful.

### 4. Run as Administrator

Packet sniffing often requires an Administrator PowerShell:

```powershell
.\.venv\Scripts\python.exe network_activity_widget.py
```

## Usage

### Label Mode

The app starts in label mode.

In label mode:

- The chart is visible.
- `Prev` and `Next` switch between external IP charts.
- `Clear` clears the live UI view.
- Drag across the chart to label a time window.
- Use the category dropdown to choose the label.
- Add new categories with the text box and `Add`.
- CSV logging is enabled.

### Inference Mode

Click `Label Mode On` to switch into inference mode.

In inference mode:

- The chart is hidden.
- `Prev`, `Next`, and `Clear` are hidden.
- CSV logging is disabled.
- The Random Forest detector scans live external-IP windows.
- Internal/private/local IPs are ignored.
- Detections flash in the label display and play a system beep.
- `Dismiss` clears the current detection and resumes detection only on fresh packets.

Detections also auto-clear after 3 seconds.

## Keyboard Shortcuts

- `L`: toggle label/inference mode.
- `Left`: previous chart, label mode only.
- `Right`: next chart, label mode only.
- `Esc`: close the widget.

## Troubleshooting

### The widget opens but shows no traffic

- Run PowerShell as Administrator.
- Make sure Npcap is installed.
- Generate network traffic, for example by loading a website.

### Scapy is not available

Install Scapy inside the active environment:

```powershell
pip install scapy
```

### PyQt5 is not available

Install PyQt5:

```powershell
pip install pyqt5
```

### Inference says no saved patterns

Create labels first in label mode. The detector trains from saved labelled regions in `network_activity_labels.json` and matching packet rows in `network_activity_labeled.csv`.

### Detections seem stale

Click `Dismiss`. This clears the current detection and ignores old packet windows before the dismiss time.

## Notes

- Inference only considers globally routable external IPs.
- Internal/private/local IPs are skipped to avoid detecting your own device.
- Small packets below the signal threshold are filtered from the Random Forest feature builder.
- If scikit-learn is unavailable or model training fails, the script can fall back to the older similarity-based detector.
