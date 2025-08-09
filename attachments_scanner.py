import os
import hashlib
import requests
from googleapiclient.errors import HttpError

# Set your VirusTotal API key here
VIRUSTOTAL_API_KEY = "YOUR_VIRUSTOTAL_API_KEY"

def get_attachments(service, msg_id, user_id='me'):
    try:
        message = service.users().messages().get(userId=user_id, id=msg_id).execute()
        parts = message['payload'].get('parts', [])
        attachments = []

        for part in parts:
            filename = part.get('filename')
            body = part.get('body', {})
            attachment_id = body.get('attachmentId')

            if filename and attachment_id:
                attachment = service.users().messages().attachments().get(
                    userId=user_id, messageId=msg_id, id=attachment_id
                ).execute()

                data = attachment.get('data')
                if data:
                    file_data = base64.urlsafe_b64decode(data.encode('UTF-8'))
                    temp_path = f"/tmp/{filename}"
                    with open(temp_path, "wb") as f:
                        f.write(file_data)
                    attachments.append(temp_path)

        return attachments
    except HttpError as error:
        print(f"An error occurred while fetching attachments: {error}")
        return []

def hash_file(filepath):
    sha256_hash = hashlib.sha256()
    with open(filepath, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()

def scan_file_virustotal(filepath):
    url = "https://www.virustotal.com/api/v3/files"
    headers = {"x-apikey": VIRUSTOTAL_API_KEY}

    with open(filepath, "rb") as f:
        files = {"file": (os.path.basename(filepath), f)}
        response = requests.post(url, headers=headers, files=files)

    if response.status_code == 200:
        analysis_id = response.json()["data"]["id"]
        return get_vt_analysis_result(analysis_id)
    else:
        print(f"Upload failed: {response.status_code} - {response.text}")
        return None

def get_vt_analysis_result(analysis_id):
    url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
    headers = {"x-apikey": VIRUSTOTAL_API_KEY}
    
    # Wait for analysis to complete (could be improved with polling or delay)
    import time
    time.sleep(15)

    response = requests.get(url, headers=headers)
    if response.status_code == 200:
        data = response.json()["data"]["attributes"]
        stats = data.get("stats", {})
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        return malicious > 0 or suspicious > 0
    else:
        print(f"Error fetching scan result: {response.status_code}")
        return False

import os

def scan_attachments(service, msg_id, user_id='me'):
    attachments = get_attachments(service, msg_id, user_id)
    results = []

    if not attachments:
        # ✅ Fix: return dummy tuple when no attachments
        return [("None", False)]

    for filepath in attachments:
        print(f"Scanning: {filepath}")
        try:
            malicious = scan_file_virustotal(filepath)
            results.append((os.path.basename(filepath), malicious))
        except Exception as e:
            print(f"Error scanning {filepath}: {e}")
            results.append((os.path.basename(filepath), False))

        # Clean up
        os.remove(filepath)

    return results

