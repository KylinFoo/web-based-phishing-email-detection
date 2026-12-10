import re
from urllib.parse import urlparse

def evaluate_rules(features):
    """
    全量 10 条启发式规则评估，
    生成具备证据、威胁机制与防御建议的详尽解释
    """
    triggered = []

    sender = features.get('sender', '')
    reply_to = features.get('reply_to', '')
    subject = features.get('subject', '')
    body = features.get('body', '')
    body_lower = body.lower()
    links = features.get('links', [])
    attachments = features.get('attachments', [])

    # -------------------------------------------------------------
    # R01: Sender & Reply-To Inconsistency (Weight: 25)
    # -------------------------------------------------------------
    if reply_to and sender and (reply_to.lower() not in sender.lower() and sender.lower() not in reply_to.lower()):
        triggered.append({
            'rule_id': 'R01_SENDER_REPLYTO_MISMATCH',
            'name': 'Sender and Reply-To Mismatch',
            'weight': 25,
            'evidence': f"Sender: '{sender}' | Reply-To: '{reply_to}'",
            'why': "The sender address and reply address use different domains, which may indicate that replies are being redirected.",
            'risk': "Attackers use this to spoof legitimate organizations while harvesting responses on their own rogue mail server.",
            'advice': "Do not click 'Reply'. Contact the alleged sender using an independently verified communication channel."
        })

    # -------------------------------------------------------------
    # R02: Public Webmail Impersonation (Weight: 15)
    # -------------------------------------------------------------
    public_domains = ['gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com', 'aol.com', 'icloud.com']
    sender_lower = sender.lower()
    if any(domain in sender_lower for domain in public_domains) and any(kw in subject.lower() or kw in body_lower for kw in ['support', 'security', 'bank', 'update', 'verify', 'account']):
        triggered.append({
            'rule_id': 'R02_PUBLIC_WEBMAIL_IMPERSONATION',
            'name': 'Public Webmail Impersonation',
            'weight': 15,
            'evidence': f"Sender address uses public webmail: '{sender}'",
            'why': "The email claims to represent an organisation or security team but was sent from an unexpected public email service.",
            'risk': "An unexpected sending domain is inconsistent with official organizational communication and indicates potential impersonation.",
            'advice': "Verify the authenticity of the sender through official organizational portals rather than replying directly."
        })

    # -------------------------------------------------------------
    # R03: Urgent or Coercive Language (Weight: 15) 
    # -------------------------------------------------------------
    urgency_keywords = [
        'urgent', 'immediately', 'suspend', 'verify your account', 
        'password reset', 'blocked', 'unauthorized', '24 hours', 'action required'
    ]
    matched_words = [w for w in urgency_keywords if w in body_lower or w in subject.lower()]
    if matched_words:
        triggered.append({
            'rule_id': 'R03_URGENCY_KEYWORDS',
            'name': 'Urgent or Coercive Language',
            'weight': 15,
            'evidence': f"Detected trigger words: {', '.join([f'\"{w}\"' for w in matched_words[:4]])}",
            'why': "The message uses urgent language to pressure you into taking immediate action.",
            'risk': "Urgency and pressure can be used in social engineering to encourage users to act before verifying the message.",
            'advice': "Legitimate organizations rarely demand immediate action under short deadlines. Pause and inspect carefully."
        })

    # -------------------------------------------------------------
    # R04: Credential Request (Weight: 20)
    # -------------------------------------------------------------
    cred_keywords = ['password', 'pin', 'credential', 'social security', 'credit card', 'login details', 'enter your password', 'banking profile']
    matched_creds = [w for w in cred_keywords if w in body_lower]
    if matched_creds:
        triggered.append({
            'rule_id': 'R04_CREDENTIAL_REQUEST',
            'name': 'Credential or Sensitive Information Request',
            'weight': 20,
            'evidence': f"Sensitive data keywords found: {', '.join([f'\"{w}\"' for w in matched_creds[:3]])}",
            'why': "The email asks for sensitive personal or account information that should not normally be provided through email.",
            'risk': "Requests for sensitive information through email may indicate an attempt to obtain credentials or other confidential information.",
            'advice': "Never input passwords, PINs, or sensitive credentials into forms accessed via email links."
        })

    # -------------------------------------------------------------
    # R05: IP Address Used as Host (Weight: 25)
    # -------------------------------------------------------------
    for link in links:
        href = link.get('href', '').strip()
        parsed = urlparse(href)
        hostname = parsed.hostname or ''
        if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', hostname):
            triggered.append({
                'rule_id': 'R05_IP_IN_URL',
                'name': 'IP Address Used as Host',
                'weight': 25,
                'evidence': f"Direct IP destination: {hostname}",
                'why': "The email contains a link that uses a numerical IP address instead of a recognisable domain name.",
                'risk': "Direct use of a numerical IP address can make the destination less recognisable and may obscure the actual website destination.",
                'advice': "Standard institutions never link users to raw IP addresses. Do not navigate to this page."
            })
            break

    # -------------------------------------------------------------
    # R06: Suspicious TLD (Weight: 15) [保留 TLD】
    # -------------------------------------------------------------
    suspicious_tlds = ['.xyz', '.top', '.tk', '.ml', '.ga', '.cf', '.gq', '.work', '.buzz', '.icu']
    for link in links:
        href = link.get('href', '').strip()
        parsed = urlparse(href)
        hostname = (parsed.hostname or '').lower()
        if any(hostname.endswith(tld) for tld in suspicious_tlds):
            triggered.append({
                'rule_id': 'R06_SUSPICIOUS_TLD',
                'name': 'High-Risk Top-Level Domain (TLD)',
                'weight': 15,
                'evidence': f"Suspicious target domain: {hostname}",
                'why': "The URL uses a domain extension frequently associated with disposable or low-cost abuse domains.",
                'risk': "These TLDs are heavily abused for disposable phishing campaigns due to cheap or free registrations.",
                'advice': "Verify whether you routinely interact with services hosted under this specific domain extension."
            })
            break

    # -------------------------------------------------------------
    # R07: Subdomain Obfuscation (Weight: 15)
    # -------------------------------------------------------------
    for link in links:
        href = link.get('href', '').strip()
        parsed = urlparse(href)
        hostname = parsed.hostname or ''
        parts = hostname.split('.')
        if len(parts) >= 4:
            triggered.append({
                'rule_id': 'R07_SUBDOMAIN_OBFUSCATION',
                'name': 'Subdomain Obfuscation',
                'weight': 15,
                'evidence': f"Deeply nested domain structure: {hostname}",
                'why': "The link contains an unusually complex domain structure that may be used to disguise its destination.",
                'risk': "Complex domain structures can be used to make a malicious destination appear similar to a legitimate domain.",
                'advice': "Look strictly at the last two segments of the domain name to determine the true website owner."
            })
            break

    # -------------------------------------------------------------
    # R08: Anchor and Destination Mismatch (Weight: 20)
    # -------------------------------------------------------------
    mismatched_links = []
    for link in links:
        text = link.get('text', '').strip()
        href = link.get('href', '').strip()
        if (text.startswith('http://') or text.startswith('https://')) and text != href:
            mismatched_links.append((text, href))

    if mismatched_links:
        display_url, actual_url = mismatched_links[0]
        triggered.append({
            'rule_id': 'R08_ANCHOR_DESTINATION_MISMATCH',
            'name': 'Anchor and Destination Mismatch',
            'weight': 20,
            'evidence': f"Visible Text: {display_url} ➔ Actual Target: {actual_url}",
            'why': "The link displayed in the email does not match its actual destination.",
            'risk': "A mismatch between displayed link information and the actual destination can deceive users about where a link leads.",
            'advice': "Never trust displayed link text. Always hover your mouse over the link to verify the real destination URL."
        })

    # -------------------------------------------------------------
    # R09: Potentially Dangerous File Extension (Weight: 25)
    # -------------------------------------------------------------
    dangerous_exts = ['.exe', '.scr', '.vbs', '.bat', '.cmd', '.iso', '.zip', '.rar', '.7z', '.js']
    for att in attachments:
        if any(att.lower().endswith(ext) for ext in dangerous_exts):
            triggered.append({
                'rule_id': 'R09_DANGEROUS_ATTACHMENT',
                'name': 'Potentially Dangerous File Extension',
                'weight': 25,
                'evidence': f"Suspicious file payload: '{att}'",
                'why': "The email contains an attachment with a potentially dangerous file type.",
                'risk': "Certain attachment types may present a higher security risk because they can be associated with executable or script-based content.",
                'advice': "Do NOT open, preview, or extract this attachment. Confirm directly with the sender first."
            })
            break

    # -------------------------------------------------------------
    # R10: Generic Salutation (Weight: 10) [保留Salutation]
    # -------------------------------------------------------------
    generic_greetings = [
        'dear customer', 'dear user', 'dear client', 
        'dear member', 'dear account holder', 'undisclosed recipients'
    ]
    if any(greet in body_lower[:250] for greet in generic_greetings):
        triggered.append({
            'rule_id': 'R10_GENERIC_SALUTATION',
            'name': 'Generic Salutation',
            'weight': 10,
            'evidence': "Greeting does not address you by your personal or registered name.",
            'why': "The email uses generic placeholders instead of addressing you by your personal or registered name.",
            'risk': "Mass-phishing campaigns blast the same template to thousands of targets without personalized CRM data.",
            'advice': "Legitimate services you hold accounts with will almost always greet you by your legal or account name."
        })

    return triggered