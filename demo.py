from bert_predict import predict_email

# Sample test emails
test_emails = [
    "Subject: Important account update required. Click the link to secure your profile.",
    "Subject: Class Reminder: Machine Learning assignment due this weekend.",
    "Subject: You've won a free iPhone! Visit our site now to claim your reward.",
    "Subject: Team meeting rescheduled to 3 PM. Check your calendar."
]

print("\n📨 Email Scan Results:\n")
for email in test_emails:
    label, has_malicious, malicious_links = predict_email(email)
    print(f"📧 Subject: {email}")
    print(f"🔍 Detection: {label}")
    print(f"🔗 Malicious Link Detected: {has_malicious}")
    if has_malicious:
        print(f"🚨 Malicious Links: {malicious_links}")
    print("📦 Moved to Spam ✅\n" if label == "Phishing Email" else "✅ Marked Safe\n")
