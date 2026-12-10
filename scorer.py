def calculate_risk(triggered_rules):
    """
    根据第 4 章公式计算累计风险分，并映射到三级风险阈值
    """
    # 累加所有触发规则的权重
    raw_score = sum(rule.get('weight', 0) for rule in triggered_rules)
    
    # 有界截断，最高上限为 100 分
    final_score = min(raw_score, 100)

    # 按照报告设定的 30 / 70 阈值进行三级分类
    if final_score < 30:
        risk_level = "Low Risk"
        badge_class = "success"  # 绿色
        advice = "No critical phishing indicators detected. The email appears relatively safe, but always verify unfamiliar requests."
    elif final_score < 70:
        risk_level = "Medium Risk"
        badge_class = "warning"  # 黄色
        advice = "Suspicious indicators found. Exercise caution: avoid clicking embedded links or providing sensitive credentials."
    else:
        risk_level = "High Risk"
        badge_class = "danger"   # 红色
        advice = "High phishing risk detected. Multiple suspicious indicators were identified. Do not click links, open attachments, or reply."

    return {
        'score': final_score,
        'level': risk_level,
        'badge_class': badge_class,
        'advice': advice,
        'triggered_rules': triggered_rules
    }
