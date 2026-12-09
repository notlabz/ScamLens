import re
import ipaddress
import os
from urllib.parse import urlparse

RULES = [
    ('Urgency or pressure', r'(?i)\b(urgent|immediately|act now|right now|limited time|expires today|within \d+ hours?|final warning)\b', 8, 'low'),
    ('Threat or account suspension', r'(?i)(account|card|service).{0,40}(suspend|block|lock|close|terminate)|\b(arrest|legal action|fine|penalty)\b', 20, 'high'),
    ('OTP or verification-code request', r'(?i)(send|share|tell|reply with|provide|confirm).{0,45}\b(otp|one.?time password|verification code|security code)\b|\b(otp|one.?time password|verification code)\b.{0,45}(send|share|tell|reply with|provide)', 32, 'high'),
    ('Password, PIN, or card-secret request', r'(?i)(send|share|provide|confirm|reply with|enter).{0,45}\b(password|passcode|pin|cvv|card number|security answer)\b|\b(password|passcode|pin|cvv|card number)\b.{0,45}(send|share|provide|confirm)', 30, 'high'),
    ('Bank or payment-service reference', r'(?i)\b(bank|banking team|card services|payment provider|wallet support|credit union)\b', 6, 'low'),
    ('Government or authority reference', r'(?i)\b(tax department|government agency|immigration|police department|court notice|social security office)\b', 6, 'low'),
    ('Claimed bank or payment-service identity', r'(?i)\b(?:we are|this is|calling from|message from|on behalf of)\s+(?:your\s+)?(?:bank|banking team|card services|payment provider|wallet support|credit union)\b', 12, 'medium'),
    ('Claimed government or authority identity', r'(?i)\b(?:we are|this is|calling from|message from|on behalf of)\s+(?:the\s+)?(?:tax department|government agency|immigration|police department|court|social security office)\b', 14, 'medium'),
    ('Sensitive personal-data request', r'(?i)(verify|confirm|update|send|share).{0,50}\b(date of birth|social security|national id|passport|account number|personal details)\b', 22, 'high'),
    ('Payment verification request', r'(?i)\b(payment|invoice|refund|transaction|billing)\b.{0,60}\b(verify|verification|confirm|validate|authenticate)\b|\b(verify|verification|confirm|validate|authenticate)\b.{0,45}\b(payment|invoice|refund|transaction|billing)\b', 18, 'medium'),
    ('Payment or fee demanded to unlock a benefit', r'(?i)\b(pay|transfer|send|deposit).{0,50}\b(fee|tax|deposit|processing|release|registration)\b|\b(fee|tax|deposit|processing|release|registration fee)\b.{0,50}\b(claim|unlock|release|receive|job|prize|refund)\b', 24, 'high'),
    ('Failed payment or refund requires an unusual transfer', r'(?i)(payment (failed|pending|blocked)|refund (failed|held|pending)).{0,100}(transfer|tax|fee|link|release)|(?:transfer|pay).{0,70}(release|unlock).{0,40}(refund|payment)', 20, 'high'),
    ('Lottery or unexpected reward claim', r'(?i)\b(won|winner|selected|lottery|jackpot|prize money|claim your reward|gift card)\b', 16, 'medium'),
    ('Fake job or recruitment offer', r'(?i)\b(job offer|work from home|remote position|hiring immediately|earn \$?\d+ per day|guaranteed income)\b', 14, 'medium'),
    ('Investment or guaranteed-return pressure', r'(?i)\b(guaranteed returns?|double your (money|investment)|risk.free investment|crypto investment|invest today)\b', 20, 'high'),
    ('Social-engineering secrecy or isolation', r'(?i)\b(do not tell|keep this secret|keep this confidential|act without telling|do not contact the bank)\b', 18, 'high'),
    ('Suspicious web link', r'(?i)https?://[^\s<>]+', 8, 'medium'),
]

SHORTENER_DOMAINS = {'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'cutt.ly', 'rebrand.ly', 'ow.ly'}
WATCHED_BRANDS = {'paypal', 'microsoft', 'google', 'apple', 'amazon', 'facebook', 'instagram', 'netflix', 'chase', 'wellsfargo', 'bankofamerica'}

def _classification(score):
    try:
        suspicious = int(os.getenv('RISK_SUSPICIOUS_THRESHOLD', '30'))
        dangerous = int(os.getenv('RISK_DANGEROUS_THRESHOLD', '70'))
    except ValueError:
        suspicious, dangerous = 30, 70
    suspicious = max(1, min(99, suspicious))
    dangerous = max(suspicious + 1, min(100, dangerous))
    if score >= dangerous:
        return 'Dangerous'
    if score >= suspicious:
        return 'Suspicious'
    return 'Safe'

def _add_finding(findings, title, evidence, score, severity, category):
    clean_evidence = re.sub(r'\s+', ' ', evidence).strip()[:220]
    findings.append({'indicator': title, 'evidence': clean_evidence, 'score_contribution': score, 'severity': severity, 'category': category})

def _is_negated_sensitive_request(text, match):
    context_start = max(0, match.start() - 40)
    context_end = min(len(text), match.end() + 40)
    context = text[context_start:context_end]
    return bool(re.search(r"(?i)\b(?:do not|don't|never|should not|must not)\s+(?:ever\s+)?(?:share|send|tell|provide|reveal|give)\b", context))

def _url_findings(text):
    findings = []
    matched_urls = re.findall(r'(?i)https?://[^\s<>]+|(?<![@\w])(?:www\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)+\b', text)
    for raw_url in matched_urls[:5]:
        candidate = raw_url.rstrip('.,!?;:)')
        parsed = urlparse(candidate if '://' in candidate else '//' + candidate)
        host = (parsed.hostname or '').lower().rstrip('.')
        if not host:
            continue
        if host in SHORTENER_DOMAINS:
            _add_finding(findings, 'Shortened URL hides its destination', candidate, 18, 'medium', 'phishing')
        if host.startswith('xn--') or '.xn--' in host:
            _add_finding(findings, 'Internationalized domain uses punycode', candidate, 22, 'high', 'phishing')
        if any(host.endswith(suffix) for suffix in ('.xyz', '.top', '.click', '.loan', '.gq', '.tk', '.ml')):
            _add_finding(findings, 'Uncommon high-risk top-level domain', candidate, 12, 'medium', 'phishing')
        labels = host.split('.')
        registrable = labels[-2] if len(labels) > 1 else labels[0]
        for brand in sorted(WATCHED_BRANDS):
            if registrable != brand and brand in registrable and len(registrable) <= len(brand) + 15:
                _add_finding(findings, f'Possible lookalike domain for {brand}', candidate, 24, 'high', 'impersonation')
                break
        try:
            ipaddress.ip_address(host)
            _add_finding(findings, 'URL uses an IP address instead of a domain', candidate, 22, 'high', 'phishing')
        except ValueError:
            pass
        if host.count('.') >= 4:
            _add_finding(findings, 'URL has unusually deep subdomains', candidate, 10, 'medium', 'phishing')
    return findings

def extract_suspicious_phrases(text):
    phrases = []
    for pattern, _title, _weight, _severity in RULES:
        match = re.search(pattern, text)
        if match and _title in ('OTP or verification-code request', 'Password, PIN, or card-secret request', 'Sensitive personal-data request') and _is_negated_sensitive_request(text, match):
            continue
        if match:
            phrase = re.sub(r'\s+', ' ', match.group(0)).strip()
            if phrase and phrase.lower() not in {item.lower() for item in phrases}:
                phrases.append(phrase[:160])
    return phrases[:10]

def analyze_message(text):
    text = (text or '').strip()
    findings = []
    for title, pattern, points, severity in RULES:
        match = re.search(pattern, text)
        if match and not (title in ('OTP or verification-code request', 'Password, PIN, or card-secret request', 'Sensitive personal-data request') and _is_negated_sensitive_request(text, match)):
            category = 'financial fraud' if any(word in title.lower() for word in ('payment', 'investment', 'lottery')) or severity == 'high' and 'bank' in title.lower() else 'financial context' if 'bank' in title.lower() else 'social engineering'
            _add_finding(findings, title, match.group(0), points, severity, category)
    findings.extend(_url_findings(text))

    titles = {item['indicator'] for item in findings}
    if 'Bank or payment-service reference' in titles and ('Threat or account suspension' in titles or 'OTP or verification-code request' in titles or 'Password, PIN, or card-secret request' in titles):
        _add_finding(findings, 'Bank reference combined with a threat or secret request', text[:220], 20, 'high', 'financial fraud')
    if 'Fake job or recruitment offer' in titles and 'Payment or fee demanded to unlock a benefit' in titles:
        _add_finding(findings, 'Recruitment offer requires an upfront fee', text[:220], 22, 'high', 'fake job')
    if 'Lottery or unexpected reward claim' in titles and 'Payment or fee demanded to unlock a benefit' in titles:
        _add_finding(findings, 'Reward claim requires an upfront fee', text[:220], 20, 'high', 'lottery scam')
    payment_verification = 'Payment verification request' in titles
    support_link_mentioned = bool(re.search(r'(?i)\b(support|customer service|help desk).{0,50}\b(link|url|website)\b|\b(link|url|website).{0,50}\b(support|customer service|help desk)\b', text))
    payment_link_mentioned = payment_verification and bool(re.search(r'(?i)\b(link|url|website|click here|click below)\b', text))
    supplied_url = re.search(r'(?i)https?://[^\s<>]+|www\.[^\s<>]+', text)
    if payment_link_mentioned:
        evidence = re.search(r'(?i)(.{0,50}(?:payment|invoice|refund|transaction|billing).{0,70}(?:link|url|website|click here|click below)|.{0,50}(?:link|url|website|click here|click below).{0,70}(?:payment|invoice|refund|transaction|billing))', text)
        _add_finding(findings, 'Payment verification depends on a support link', evidence.group(0) if evidence else text[:220], 20, 'high', 'payment verification')
    if support_link_mentioned and supplied_url:
        evidence = re.search(r'(?i)(.{0,50}(?:support|customer service|help desk).{0,60}(?:https?://|www\.)[^\s<>]+)', text)
        _add_finding(findings, 'Support message includes a destination that was not reputation-checked', evidence.group(0) if evidence else text[:220], 14, 'medium', 'support link')
    elif re.search(r'(?i)\b(support|customer service|help desk)\b', text) and supplied_url:
        _add_finding(findings, 'Support message contains a URL not checked by message analysis', supplied_url.group(0), 12, 'medium', 'support link')

    score = min(100, sum(item['score_contribution'] for item in findings))
    benign_confirmation = re.search(r'(?i)\b(payment|transaction|transfer)\b.{0,50}\b(received|confirmed|successful|processed)\b', text)
    asks_for_action_or_secrets = re.search(r'(?i)\b(click|visit|send|share|pay|transfer|verify|reply|password|otp|pin)\b', text)
    if benign_confirmation and not asks_for_action_or_secrets:
        score = min(score, 8)
        findings = [item for item in findings if item['severity'] == 'high']

    score = min(100, score)
    level = _classification(score)
    categories = list(dict.fromkeys(item['category'] for item in findings))
    warning_signs = list(dict.fromkeys(item['indicator'] for item in findings))
    if not warning_signs:
        warning_signs = ['No strong rule-based warning signs detected']
    if not categories:
        categories = ['none']

    evidence_found = list(dict.fromkeys(item['evidence'] for item in findings if item.get('evidence')))
    actual_url_present = bool(re.search(r'(?i)(?:https?://|www\.)[^\s<>]+|(?<![@\w])\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\b', text))
    information_gaps = []
    if not actual_url_present and re.search(r'(?i)\b(link|url|website|web address|click here)\b', text):
        information_gaps.append('Link mentioned but not provided')

    benign_signals = []
    if not findings and re.search(r'(?i)\b(hi|hello|hey|hope you are well|have a great day|see you soon|talk soon)\b', text):
        benign_signals.append('Ordinary friendly conversation')
    if benign_confirmation and not asks_for_action_or_secrets:
        benign_signals.append('Completed payment confirmation without a new action request')
    if re.search(r'(?i)\b(verification code|one.time code|otp)\b', text) and re.search(r'(?i)\b(do not|don.t|never) share\b', text) and not findings:
        benign_signals.append('Routine code-safety notice')
    if re.search(r'(?i)\bverify (your )?(email|identity)\b.{0,50}\b(in|through) (the )?(official )?app\b', text) and not findings:
        benign_signals.append('Routine in-app verification instruction')

    return {
        'risk_score': score,
        'risk_level': level,
        'classification': level,
        'scam_category': ', '.join(categories[:3]).title(),
        'category': ', '.join(categories[:3]).title(),
        'summary': f'Rule-based analysis found {len(findings)} contextual indicator(s).',
        'explanation': 'The rule engine evaluates combinations such as claimed authority plus threat, requests for secrets, upfront fees, and suspicious URL structure. A single urgency phrase is not enough to establish a scam.',
        'warning_signs': warning_signs,
        'indicators': warning_signs,
        'findings': findings,
        'matched_phrases': extract_suspicious_phrases(text),
        'evidence_found': evidence_found,
        'information_gaps': information_gaps,
        'benign_signals': benign_signals,
        'possible_categories': categories,
        'suspicious_phrases': extract_suspicious_phrases(text),
        'recommended_actions': ['Verify the sender independently before taking action.', 'Do not share passwords, PINs, or one-time codes.', 'Avoid paying unexpected fees or opening unverified links.'],
        'recommendations': ['Verify the sender independently before taking action.', 'Do not share passwords, PINs, or one-time codes.', 'Avoid paying unexpected fees or opening unverified links.'],
    }

SHORTENER_DOMAINS = {'bit.ly','tinyurl.com','t.co','goo.gl','is.gd','cutt.ly','rebrand.ly'}
SUSPICIOUS_TLDs = {'.xyz','.top','.click','.loan','.zip','.work','.gq','.tk','.ml','.ru'}

def analyze_url(url):
    raw = (url or '').strip()
    indicators = []
    score = 0
    parsed = urlparse(raw if '://' in raw else '//' + raw)
    host = (parsed.hostname or '').lower().rstrip('.')

    if not host:
        return {'risk_score': 100, 'risk_level': 'Dangerous', 'classification': 'Dangerous', 'category': 'Invalid URL', 'scam_category': 'Invalid URL', 'summary': 'The URL is malformed.', 'explanation': 'The submitted value could not be parsed as a usable URL.', 'indicators': ['Malformed or missing domain'], 'warning_signs': ['Malformed or missing domain'], 'suspicious_phrases': [], 'recommendations': ['Enter a complete URL such as https://example.com.', 'Do not follow malformed links.'], 'recommended_actions': ['Enter a complete URL such as https://example.com.', 'Do not follow malformed links.'], 'details': {'host': None, 'https': False, 'length': len(raw)}}

    length = len(raw)
    if parsed.scheme == 'https':
        pass
    else:
        indicators.append('HTTPS is not used')
        score += 12
    if len(host) > 30:
        indicators.append('Long domain name')
        score += 10
    if length > 75:
        indicators.append('Unusually long URL')
        score += 10
    if '-' in host:
        indicators.append('Hyphenated domain')
        score += 8
    if host.count('.') >= 3:
        indicators.append('Unusually many subdomains')
        score += 8
    try:
        ipaddress.ip_address(host)
        indicators.append('IP address used instead of domain name')
        score += 25
    except ValueError:
        pass
    if host in SHORTENER_DOMAINS:
        indicators.append('URL-shortening service hides destination')
        score += 15
    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDs):
        indicators.append('Uncommon or frequently abused top-level domain')
        score += 12

    suspicious_words = ('login','verify','secure','update','account','bank','payment','bonus','free')
    if sum(word in raw.lower() for word in suspicious_words) >= 2:
        indicators.append('Multiple scam-related words in URL')
        score += 12

    score = min(100, score)
    classification = 'Dangerous' if score >= 55 else ('Suspicious' if score >= 25 else 'Safe')
    if not indicators:
        indicators = ['No strong heuristic warning signs detected']

    category = 'Potential phishing URL' if classification != 'Safe' else 'Ordinary URL structure'
    explanation = 'The URL was checked locally for structural and phishing-like indicators. It was not opened or visited.'
    recommendations = ['Avoid entering credentials after following the link.', 'Verify the destination with the organization directly.', 'Check the full domain rather than the HTTPS icon alone.']

    return {'risk_score': score, 'risk_level': classification, 'classification': classification, 'category': category, 'scam_category': category, 'summary': 'URL heuristic analysis completed.', 'explanation': explanation, 'indicators': indicators, 'warning_signs': indicators, 'suspicious_phrases': [], 'recommendations': recommendations, 'recommended_actions': recommendations, 'details': {'host': host, 'https': parsed.scheme == 'https', 'length': length}}
