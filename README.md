# Windows Brute-Force Detector

A small defensive security tool that reads failed Windows logins (Event ID 4625), flags repeated attempts from one source, and shows the results on a Streamlit dashboard.

> **Use only on your own computer or systems you are authorised to monitor.** The test commands in this project target your own machine with a fake username.

## What it does
- Loads failed-login events from a CSV exported from the Windows Security log
- Groups failures by source (IP address or workstation) and time window
- Raises an alert when a source reaches a chosen number of failures
- Labels each alert as **Brute force** or **Password spraying** and gives it a severity
- Shows alerts, top sources, most targeted usernames and failed logins over time

## Key terms
| Term | Meaning |
|---|---|
| Brute-force attack | Many password guesses against one account |
| Password spraying | A few common passwords tried across many accounts |
| Event ID 4625 | Windows event for "an account failed to log on" |
| Threshold | Number of failures that triggers an alert |
| Time window | Period over which failures are counted |
| Logon type | How the login was attempted (2 = at the keyboard, 3 = over the network) |

## Tools used
| Tool | Purpose |
|---|---|
| Windows Event Log (Security) | Source of failed-login events |
| `auditpol` | Checks and enables failure auditing |
| PowerShell (`Get-WinEvent`) | Exports Event ID 4625 records to CSV |
| Python | Detection logic |
| pandas | Loading, grouping and counting events |
| Streamlit | Interactive dashboard |
| Jupyter Notebook | Creating project files and sample data |

## Project structure
```
detector.py              # loads events and detects suspicious sources
app.py                   # Streamlit dashboard
make_sample_data.py      # generates sample_failed_logins.csv
sample_failed_logins.csv # fake attack data for testing
requirements.txt
```

## Workflow
```
Failed login on Windows
        |
Windows Security Log records it (Event ID 4625)
        |
PowerShell exports events to failed_logins.csv
        |
detector.py (Python + pandas)
  - load and clean data
  - group by source and time window
  - count attempts and compare with threshold
  - label (Brute force / Password spraying) and set severity
        |
app.py (Streamlit dashboard)
        |
Review alerts, adjust sliders
```

## Detection logic
1. Failures are grouped by **source** and **time window** (default 5 minutes).
2. A group with attempts at or above the **threshold** becomes an alert.
3. If the group targets **3 or more usernames** it is labelled *Password spraying*; otherwise *Brute force*.
4. Severity: **High** at 20+ attempts, **Medium** at 10+, otherwise **Low**.

## Setup
```
pip install -r requirements.txt
python make_sample_data.py
streamlit run app.py
```
Open http://localhost:8501. The app starts with the sample data selected.

## Using your own Windows data
1. Open Command Prompt **as administrator** and check that failure auditing is on:
   ```
   auditpol /get /subcategory:"Logon"
   ```
   If failures are not audited:
   ```
   auditpol /set /subcategory:"Logon" /failure:enable
   ```
2. Create a few test failures on your own PC (fake username, so your real account is not locked out):
   ```
   for /L %i in (1,1,8) do net use \\localhost\IPC$ /user:faketest wrongpass
   ```
3. In PowerShell **as administrator**, export the events:
   ```powershell
   Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 5000 | ForEach-Object {
     $x = [xml]$_.ToXml()
     $d = @{}
     $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
     [PSCustomObject]@{
       TimeCreated     = $_.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
       TargetUserName  = $d['TargetUserName']
       IpAddress       = $d['IpAddress']
       LogonType       = $d['LogonType']
       WorkstationName = $d['WorkstationName']
     }
   } | Export-Csv -Path failed_logins.csv -NoTypeInformation
   ```
4. In the dashboard, untick **Use sample data** and upload `failed_logins.csv`.

Do not commit your real `failed_logins.csv` to GitHub; it can contain usernames and network details.

## Screenshots
Add your screenshots to a `screenshots` folder and link them here:

| Screenshot | What it shows |
|---|---|
| `![Summary and alerts](screenshots/summary.png)` | Metrics, sliders and the alerts table |
| `![Charts](screenshots/charts.png)` | Top sources and most targeted usernames |
| `![Timeline](screenshots/timeline.png)` | Failed logins per minute, with attack spikes |
| `![Raw events](screenshots/raw_events.png)` | The underlying failed-login records |

## Results on the sample data
- `203.0.113.50`: 60 attempts on `administrator` in about 4 minutes, flagged **Brute force (High)**
- `198.51.100.77`: 24 attempts across 8 usernames, flagged **Password spraying (High)**
- Normal typos from internal addresses stay below the threshold

(The sample IP addresses come from ranges reserved for documentation, not real machines.)

## Limitations
- Fixed time buckets can split an attack that crosses a bucket boundary, so it may fall under the threshold in both. A sliding window would fix this.
- Only failed logins are analysed. Successful logins (Event ID 4624) are not checked.
- Detection is rule-based, with no machine learning.
- Events are exported manually rather than read live.

## Future work
- Add successful logins (4624) to detect "many failures, then a success"
- Sliding-window detection
- Read the event log directly with `pywin32` for live monitoring
- Email or Telegram alerts
- IP geolocation on the dashboard

## License
MIT
