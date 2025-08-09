import joblib
import re
from urllib.parse import urlparse

# Load model and vectorizer
model = joblib.load("phishing_model.pkl")
vectorizer = joblib.load("vectorizer.pkl")

def extract_links(text):
    """Extracts URLs from the email body."""
    url_pattern = r'https?://[^\s<>"]+|www\.[^\s<>"]+'
    return re.findall(url_pattern, text)

def is_malicious_link(link):
    """
    Dummy logic: Consider all links with certain suspicious domains as malicious.
    This should be replaced with actual URL reputation checks.
    """
    parsed = urlparse(link)
    domain = parsed.netloc.lower()
    suspicious_keywords = ['free', 'login', 'click', 'verify', 'update', 'bank', 'paypal']
    return any(keyword in domain for keyword in suspicious_keywords)

def predict_email(subject, body):
    text = f"{subject} {body}"
    vector = vectorizer.transform([text])
    pred = model.predict(vector)[0]
    return "Phishing" if pred == 1 else "Legitimate"

