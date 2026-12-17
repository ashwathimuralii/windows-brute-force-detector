import pandas as pd
import streamlit as st
from detector import load_events, detect

st.set_page_config(page_title="Brute-Force Detector", layout="wide")
st.title("Windows Brute-Force Detector")
st.write("Analyses failed logins (Event ID 4625) and flags repeated attempts from one source.")

uploaded = st.file_uploader("Upload a failed-logins CSV (or use the sample)", type="csv")
use_sample = st.checkbox("Use sample data", value=uploaded is None)

source = "sample_failed_logins.csv" if use_sample or uploaded is None else uploaded
df = load_events(source)

col1, col2 = st.columns(2)
threshold = col1.slider("Alert threshold (failed attempts)", 3, 50, 5)
window = col2.slider("Time window (minutes)", 1, 30, 5)

alerts = detect(df, threshold, window)

m1, m2, m3, m4 = st.columns(4)
m1.metric("Failed logins", len(df))
m2.metric("Unique sources", df["Source"].nunique())
m3.metric("Alerts", len(alerts))
m4.metric("High severity", int((alerts["Severity"] == "High").sum()) if len(alerts) else 0)

st.subheader("Alerts")
if alerts.empty:
    st.success("No suspicious activity found with these settings.")
else:
    st.dataframe(alerts, use_container_width=True)

c1, c2 = st.columns(2)
with c1:
    st.subheader("Top sources")
    st.bar_chart(df["Source"].value_counts().head(10))
with c2:
    st.subheader("Most targeted usernames")
    st.bar_chart(df["TargetUserName"].value_counts().head(10))

st.subheader("Failed logins over time")
per_min = df.set_index("TimeCreated").resample("1min").size()
st.line_chart(per_min)

with st.expander("Raw events"):
    st.dataframe(df, use_container_width=True)
