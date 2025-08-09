import csv
import os
from datetime import datetime

LOG_FILE = "email_scan_log.csv"

# Initialize the CSV file if it doesn't exist
def initialize_log():
    if not os.path.exists(LOG_FILE):
        with open(LOG_FILE, mode='w', newline='', encoding='utf-8') as file:
            writer = csv.writer(file)
            writer.writerow(["timestamp", "subject", "prediction", "has_malicious_link", "malicious_links"])

# Append a new scan entry
def log_email_scan(subject, prediction, has_malicious_link, malicious_links=None):
    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    malicious_links_str = ', '.join(malicious_links) if malicious_links else ''
    
    with open(LOG_FILE, mode='a', newline='', encoding='utf-8') as file:
        writer = csv.writer(file)
        writer.writerow([timestamp, subject, prediction, has_malicious_link, malicious_links_str])
