from pathlib import Path
from flask import Flask, render_template, request, jsonify
from parser import parse_email
from rules import evaluate_rules
from scorer import calculate_risk

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 10 * 1024 * 1024  # 10 MB 后端强制大小限制


@app.errorhandler(413)
def request_entity_too_large(e):
    return jsonify({
        'status': 'error',
        'message': 'Uploaded content exceeds the 10 MB size limit.'
    }), 413


# 路由 1：提供主页面
@app.route('/', methods=['GET'])
def index():
    return render_template('index.html')


# 路由 2：分析接口（支持 .eml 文件上传或纯文本输入）
@app.route('/analyze', methods=['POST'])
def analyze():
    try:
        # 模式 1: 检查是否上传了 .eml 文件
        if 'eml_file' in request.files and request.files['eml_file'].filename != '':
            uploaded_file = request.files['eml_file']

            # 校验文件扩展名（不区分大小写）
            file_extension = Path(uploaded_file.filename).suffix.lower()
            if file_extension != '.eml':
                return jsonify({
                    'status': 'error',
                    'message': 'Invalid file type. Please upload an .eml file only.'
                }), 400

            file_bytes = uploaded_file.read()
            email_features = parse_email(file_bytes)

        # 模式 2: 从表单读取用户粘贴的文本
        else:
            raw_text = request.form.get('raw_email', '')
            if not raw_text.strip():
                return jsonify({
                    'status': 'error',
                    'message': 'No email content provided. Please upload an .eml file or paste text.'
                }), 400
            email_features = parse_email(raw_text)

        # 核心处理：规则评估与计分
        triggered_rules = evaluate_rules(email_features)
        assessment = calculate_risk(triggered_rules)

        return jsonify({
            'status': 'success',
            'features': {
                'subject': email_features.get('subject', 'N/A'),
                'sender': email_features.get('sender', 'N/A'),
                'reply_to': email_features.get('reply_to', 'N/A'),
                'attachments_count': len(email_features.get('attachments', [])),
                'links_count': len(email_features.get('links', []))
            },
            'assessment': assessment
        })

    except Exception as e:
        return jsonify({
            'status': 'error',
            'message': f'Analysis error: {str(e)}'
        }), 500


if __name__ == '__main__':
    # 启动本地开发服务器，端口 5000
    app.run(debug=True, port=5000)