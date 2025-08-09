import os
import base64
import re
from google.oauth2.credentials import Credentials
from googleapiclient.discovery import build
from google.auth.transport.requests import Request
from google_auth_oauthlib.flow import InstalledAppFlow

# If modifying these SCOPES, delete the token.json file.
SCOPES = ['https://www.googleapis.com/auth/gmail.modify']

def get_service():
    """Authenticate and return Gmail API service."""
    creds = None
    if os.path.exists('token.json'):
        creds = Credentials.from_authorized_user_file('token.json', SCOPES)
    # If there are no valid credentials, let the user log in.
    if not creds or not creds.valid:
        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())
        else:
            flow = InstalledAppFlow.from_client_secrets_file(
                'credentials.json', SCOPES)
            creds = flow.run_local_server(port=0)
        # Save the credentials for future use
        with open('token.json', 'w') as token:
            token.write(creds.to_json())

    return build('gmail', 'v1', credentials=creds)

def get_messages(service, user_id='me', max_results=10):
    """Get unread messages from inbox."""
    try:
        response = service.users().messages().list(
            userId=user_id,
            labelIds=['INBOX'],
            q="is:unread",
            maxResults=max_results
        ).execute()
        messages = response.get('messages', [])
        return messages
    except Exception as error:
        print(f'⚠️ An error occurred while fetching messages: {error}')
        return []

def read_message(service, msg_id, user_id='me'):
    """Read a message: return subject and body."""
    try:
        msg = service.users().messages().get(userId=user_id, id=msg_id, format='full').execute()
        payload = msg['payload']
        headers = payload.get('headers', [])
        
        subject = next((header['value'] for header in headers if header['name'] == 'Subject'), "(No Subject)")

        parts = payload.get('parts', [])
        body = ""
        if parts:
            for part in parts:
                if part['mimeType'] == 'text/plain':
                    data = part['body'].get('data')
                    if data:
                        body = base64.urlsafe_b64decode(data).decode('utf-8')
                        break
        else:
            data = payload['body'].get('data')
            if data:
                body = base64.urlsafe_b64decode(data).decode('utf-8')

        # Remove HTML tags if any
        body = re.sub('<[^<]+?>', '', body)
        return subject, body
    except Exception as e:
        print(f"⚠️ Failed to read message {msg_id}: {e}")
        return None, None

def move_to_spam(service, msg_id, user_id='me'):
    """Move a message to the Spam folder."""
    try:
        service.users().messages().modify(
            userId=user_id,
            id=msg_id,
            body={'addLabelIds': ['SPAM']}
        ).execute()
        print(f"📦 Moved message {msg_id} to spam.")
    except Exception as e:
        print(f"⚠️ Failed to move message to spam: {e}")
