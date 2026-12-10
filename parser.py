import email
from email import policy
from bs4 import BeautifulSoup

def parse_email(raw_content):
    """
    负责把各种输入格式的邮件拆解成结构化零件
    """
    # 如果是上传的文件二进制流 (.eml)
    if isinstance(raw_content, bytes):
        msg = email.message_from_bytes(raw_content, policy=policy.default)
    else:
        # 如果是直接粘贴的纯文本
        msg = email.message_from_string(str(raw_content), policy=policy.default)

    # 1. 提取基础头信息 (Headers)
    sender = str(msg.get('From', '') or '')
    reply_to = str(msg.get('Reply-To', '') or '')
    subject = str(msg.get('Subject', '') or '')

    # 2. 提取正文文本与超链接 (Body & Hyperlinks)
    body_text = ""
    links = []

    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            if ctype == 'text/plain':
                body_text += str(part.get_content() or '')
            elif ctype == 'text/html':
                html = str(part.get_content() or '')
                soup = BeautifulSoup(html, 'html.parser')
                body_text += soup.get_text()
                for a in soup.find_all('a', href=True):
                    links.append({'text': a.get_text(strip=True), 'href': a['href']})
    else:
        payload = msg.get_content() if hasattr(msg, 'get_content') else msg.get_payload()
        if msg.get_content_type() == 'text/html':
            soup = BeautifulSoup(str(payload or ''), 'html.parser')
            body_text = soup.get_text()
            for a in soup.find_all('a', href=True):
                links.append({'text': a.get_text(strip=True), 'href': a['href']})
        else:
            body_text = str(payload or '')

    # 3. 提取附件名称 (Attachments)
    attachments = []
    if hasattr(msg, 'iter_attachments'):
        for part in msg.iter_attachments():
            filename = part.get_filename()
            if filename:
                attachments.append(filename)

    return {
        'sender': sender,
        'reply_to': reply_to,
        'subject': subject,
        'body': body_text,
        'links': links,
        'attachments': attachments
    }
