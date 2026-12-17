import pandas as pd

def load_events(source):
    df = pd.read_csv(source)
    df["TimeCreated"] = pd.to_datetime(df["TimeCreated"])
    df["IpAddress"] = df["IpAddress"].fillna("-").astype(str)
    df["WorkstationName"] = df["WorkstationName"].fillna("unknown").astype(str)
    df["TargetUserName"] = df["TargetUserName"].fillna("unknown").astype(str)
    df["IpAddress"] = df["IpAddress"].replace({"::1": "local", "127.0.0.1": "local"})
    # if there is no IP, fall back to the workstation name
    no_ip = df["IpAddress"].isin(["-", "", "nan"])
    df["Source"] = df["IpAddress"].where(~no_ip, df["WorkstationName"])
    return df.sort_values("TimeCreated").reset_index(drop=True)

def detect(df, threshold=5, window_minutes=5):
    d = df.copy()
    d["Window"] = d["TimeCreated"].dt.floor(f"{window_minutes}min")
    grouped = d.groupby(["Source", "Window"]).agg(
        Attempts=("TimeCreated", "count"),
        Usernames=("TargetUserName", "nunique"),
        FirstSeen=("TimeCreated", "min"),
        LastSeen=("TimeCreated", "max"),
        TopUser=("TargetUserName", lambda s: s.value_counts().index[0]),
    ).reset_index()
    alerts = grouped[grouped["Attempts"] >= threshold].copy()

    def label(row):
        if row["Usernames"] >= 3:
            return "Password spraying"
        return "Brute force"

    def severity(n):
        return "High" if n >= 20 else "Medium" if n >= 10 else "Low"

    alerts["Type"] = alerts.apply(label, axis=1)
    alerts["Severity"] = alerts["Attempts"].apply(severity)
    return alerts.sort_values("Attempts", ascending=False).reset_index(drop=True)
