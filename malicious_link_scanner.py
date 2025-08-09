import re
import requests

def extract_links(text):
    # Regex pattern to extract all HTTP/HTTPS URLs
    url_regex = r'(https?://[^\s]+)'
    return re.findall(url_regex, text)

def is_link_malicious(link):
    # Basic keyword-based filtering for suspicious links
    suspicious_keywords = [
        "login", "verify", "update", "secure", "account", "bank", "paypal", "reset", "confirm"
    ]
    return any(keyword in link.lower() for keyword in suspicious_keywords)

def has_malicious_link(text):
    links = extract_links(text)
    for link in links:
        if is_link_malicious(link):
            return True, links
    return False, links
