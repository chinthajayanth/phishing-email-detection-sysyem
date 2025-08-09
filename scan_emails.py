import os
import csv
from datetime import datetime
from gmail_connect import get_service, get_messages, read_message, move_to_spam
from bert_predict import predict_email
from malicious_link_scanner import has_malicious_link
from attachments_scanner import scan_attachments

LOG_FILE = "email_scan_log.csv"

# Ensure log file has headers
if not os.path.exists(LOG_FILE):
    with open(LOG_FILE, mode='w', newline='') as file:
        writer = csv.writer(file)
        writer.writerow([
            "timestamp", "subject", "prediction",
            "has_malicious_link", "malicious_links",
            "attachment_name", "attachment_status"
        ])

# Initialize Gmail API service
service = get_service()
messages = get_messages(service)

for msg in messages:
    msg_id = msg['id']
    subject, body = read_message(service, msg_id)
    if subject is None or body is None:
        continue

    # Predict phishing or not
    prediction = predict_email(subject, body)

    # Check for malicious links
    is_malicious, links = has_malicious_link(body)
    display_links = [link.split('?')[0].rstrip(').,^') for link in links][:3]

    # Scan for attachments
    attachment_results = scan_attachments(service, msg_id)
    if not attachment_results:
        attachment_results = [("None", False)]

    # Move to spam if phishing
    if prediction == "Phishing":
        move_to_spam(service, msg_id)

    for filename, att_malicious in attachment_results:
        attachment_status = "❌ MALICIOUS" if att_malicious else "✅ Clean"

        # Log result
        with open(LOG_FILE, mode='a', newline='') as file:
            writer = csv.writer(file)
            writer.writerow([
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                subject,
                prediction,
                is_malicious,
                "; ".join(links) if links else "",
                filename,
                attachment_status
            ])

        # Print summary
        print(f"\n📧 Subject: {subject}")
        print(f"🔍 Detection: {prediction}")
        if is_malicious:
            print(f"⚠️ Malicious Links Found: {display_links}...")
        print(f"📎 {filename} → {attachment_status}")
