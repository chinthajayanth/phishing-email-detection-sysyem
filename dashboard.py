import streamlit as st
import pandas as pd
import matplotlib.pyplot as plt
from fpdf import FPDF
import os
import re

LOG_FILE = "email_scan_log.csv"

# Load data
@st.cache_data
def load_data():
    if os.path.exists(LOG_FILE):
        return pd.read_csv(LOG_FILE)
    else:
        st.warning("⚠️ Log file not found. Please run the scan first.")
        return pd.DataFrame(columns=[
            "timestamp", "subject", "prediction", "has_malicious_link",
            "malicious_links", "attachment_name", "attachment_status"
        ])

df = load_data()

# Title
st.title("📧 Phishing Email Detection Dashboard")

if df.empty:
    st.info("No data available to display.")
    st.stop()

# Metrics
phishing_count = (df['prediction'] == 'Phishing').sum()
legit_count = (df['prediction'] == 'Legitimate').sum()
total = len(df)

col1, col2, col3 = st.columns(3)
col1.metric("📨 Total Emails", total)
col2.metric("❌ Phishing", phishing_count)
col3.metric("✅ Legitimate", legit_count)

# Pie chart
st.subheader("📊 Email Classification Distribution")
fig, ax = plt.subplots()
ax.pie(
    [phishing_count, legit_count],
    labels=["Phishing", "Legitimate"],
    autopct='%1.1f%%',
    colors=["#ff4d4d", "#4CAF50"],
    startangle=90,
    textprops={'fontsize': 12}
)
ax.axis("equal")
st.pyplot(fig)

# Malicious links
st.subheader("⚠️ Emails with Malicious Links")
if 'has_malicious_link' in df.columns:
    malicious_df = df[df["has_malicious_link"] == True]
    if not malicious_df.empty:
        st.dataframe(malicious_df[["timestamp", "subject", "malicious_links"]])
    else:
        st.info("No emails with malicious links found.")
else:
    st.error("Column 'has_malicious_link' is missing in the log file.")

# Attachments
st.subheader("📎 Attachment Scan Results")
if {"attachment_name", "attachment_status"}.issubset(df.columns):
    st.dataframe(df[["timestamp", "subject", "attachment_name", "attachment_status"]])
else:
    st.info("No attachment scan results available.")

# Preview
st.subheader("🔍 Email Preview")
if not df["subject"].dropna().empty:
    selected = st.selectbox("Choose an email", df["subject"].dropna().unique())
    preview = df[df["subject"] == selected].iloc[-1]
    st.markdown(f"**🧾 Subject:** {preview.get('subject', 'N/A')}")
    st.markdown(f"**🧠 Prediction:** {preview.get('prediction', 'N/A')}")
    st.markdown(f"**🔗 Malicious Links:** {preview.get('malicious_links', 'None')}")
    st.markdown(f"**📎 Attachment:** {preview.get('attachment_name', 'None')} → {preview.get('attachment_status', 'Unknown')}")
else:
    st.info("No subjects available for preview.")

# Function to remove emojis/special chars
def sanitize(text):
    return re.sub(r'[^\x00-\x7F]+', '', str(text))

# PDF export
st.subheader("📄 Export Spam Report as PDF")

def export_pdf():
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Arial", size=12)
    pdf.cell(200, 10, txt="Phishing Email Report", ln=True, align='C')
    pdf.ln(10)

    if malicious_df.empty:
        pdf.multi_cell(0, 10, txt="No emails with malicious links detected.")
    else:
        for _, row in malicious_df.iterrows():
            pdf.multi_cell(0, 10, txt=(
                f"Time: {sanitize(row.get('timestamp'))}\n"
                f"Subject: {sanitize(row.get('subject'))}\n"
                f"Links: {sanitize(row.get('malicious_links'))}\n"
                f"{'-'*40}"
            ))
    output_path = "phishing_report.pdf"
    pdf.output(output_path)
    return output_path

if st.button("Generate PDF Report"):
    pdf_file = export_pdf()
    with open(pdf_file, "rb") as f:
        st.download_button("⬇️ Download Report", f, file_name=pdf_file)
