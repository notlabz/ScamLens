from flask import Blueprint, request, jsonify, Response
from sqlalchemy import func
from ..models import db, Scan, ScanResult, UserFeedback
from .auth import require_auth
from ..detection.rules import analyze_message, analyze_url
from ..services.analysis import AnalysisService
from ..services.fusion import AnalysisUnavailableError, combine_analyses
from ..services.gemini import GeminiAnalyzer

scans_bp = Blueprint('scans', __name__)

def scan_to_dict(scan):
    result = scan.result
    details = result.details_json if result and result.details_json else {}
    public_details = {key: value for key, value in details.items() if key != 'gemini_cache_key'}
    return {
        'id': scan.id,
        'scan_type': scan.scan_type,
        'submitted_content': scan.submitted_content,
        'risk_score': scan.risk_score,
        'risk_level': scan.classification,
        'classification': scan.classification,
        'analysis_mode': scan.analysis_mode,
        'created_at': scan.created_at.isoformat(),
        'category': result.category if result else None,
        'scam_category': result.category if result else None,
        'summary': details.get('summary'),
        'explanation': result.explanation if result else None,
        'indicators': result.indicators_json if result else [],
        'warning_signs': result.indicators_json if result else [],
        'suspicious_phrases': details.get('suspicious_phrases', []),
        'recommendations': result.recommendations_json if result else [],
        'recommended_actions': result.recommendations_json if result else [],
        'evidence_found': details.get('evidence_found', []),
        'ai_inferred_warnings': details.get('ai_inferred_warnings', []),
        'rule_findings': details.get('rule_findings', []),
        'information_gaps': details.get('information_gaps', []),
        'uncertainty': details.get('uncertainty'),
        'benign_signals': details.get('benign_signals', []),
        'rule_analysis': details.get('rule_analysis'),
        'gemini_analysis': details.get('gemini_analysis'),
        'hybrid_analysis': details.get('hybrid_analysis'),
        'details': public_details,
    }

@scans_bp.post('/scan/message')
@require_auth
def scan_message(user):
    data = request.get_json(silent=True) or {}
    raw_content = data.get('content')
    if not isinstance(raw_content, str):
        return jsonify({'error': 'Message content must be text'}), 400
    content = raw_content.strip()
    if len(content) < 3:
        return jsonify({'error':'Enter at least 3 characters of message text'}), 400
    if len(content) > 10000:
        return jsonify({'error':'Message content is too long'}), 400

    try:
        rule_result = analyze_message(content)
    except Exception:
        rule_result = None

    gemini_cache_key = GeminiAnalyzer.cache_key(content)
    gemini_status = None
    if gemini_cache_key:
        previous_scans = Scan.query.filter_by(
            user_id=user.id,
            scan_type='message',
            submitted_content=content,
        ).order_by(Scan.created_at.desc()).limit(50).all()
        for previous in previous_scans:
            previous_details = previous.result.details_json if previous.result and previous.result.details_json else {}
            previous_gemini = previous_details.get('gemini_analysis')
            if previous_details.get('gemini_cache_key') == gemini_cache_key and previous_gemini and previous_gemini.get('status') == 'ok':
                gemini_status = previous_gemini
                break

    if gemini_status is None:
        try:
            gemini_status = GeminiAnalyzer.analyze(content)
        except Exception:
            gemini_status = {'status': 'unavailable', 'reason': 'provider_error', 'result': None}

    try:
        final_result = combine_analyses(rule_result, gemini_status)
    except AnalysisUnavailableError:
        return jsonify({'error': 'Both message-analysis engines are temporarily unavailable. Please try again.'}), 503

    scan = Scan(user_id=user.id, scan_type='message', submitted_content=content,
                risk_score=final_result['risk_score'], classification=final_result['classification'], analysis_mode=final_result['analysis_mode'])
    db.session.add(scan)
    db.session.flush()
    details = {
        'summary': final_result.get('summary'),
        'gemini_cache_key': gemini_cache_key if gemini_status.get('status') == 'ok' else None,
        'suspicious_phrases': final_result.get('suspicious_phrases', []),
        'evidence_found': final_result.get('evidence_found', []),
        'ai_inferred_warnings': final_result.get('ai_inferred_warnings', []),
        'rule_findings': final_result.get('rule_findings', []),
        'information_gaps': final_result.get('information_gaps', []),
        'uncertainty': final_result.get('uncertainty'),
        'benign_signals': final_result.get('benign_signals', []),
        'rule_analysis': final_result.get('rule_analysis'),
        'gemini_analysis': final_result.get('gemini_analysis'),
        'hybrid_analysis': final_result.get('hybrid_analysis'),
    }
    scan.result = ScanResult(scan_id=scan.id, category=final_result['category'], explanation=final_result['explanation'],
                             indicators_json=final_result['indicators'], recommendations_json=final_result['recommendations'],
                             details_json=details)
    db.session.commit()
    return jsonify(scan_to_dict(scan)), 201

@scans_bp.post('/scan/url')
@require_auth
def scan_url(user):
    data = request.get_json(silent=True) or {}
    url = str(data.get('url','')).strip()
    if len(url) < 4:
        return jsonify({'error':'Enter a valid URL'}), 400
    if len(url) > 2048:
        return jsonify({'error':'URL is too long'}), 400

    rule_result = analyze_url(url)
    reputation = AnalysisService.google_safe_browsing(url)
    rule_result['details'] = {**rule_result.get('details',{}), 'threat_intelligence': reputation}
    if reputation.get('configured') and reputation.get('threats'):
        rule_result['risk_score'] = max(rule_result['risk_score'], 85)
        rule_result['classification'] = 'Dangerous'
        rule_result['indicators'] = list(dict.fromkeys(rule_result['indicators'] + ['Google threat intelligence match']))
        rule_result['explanation'] = 'Google Safe Browsing reported a known threat match for this URL. The URL was not directly opened.'

    mode = 'Rule-based heuristics + threat intelligence' if reputation.get('configured') else 'Rule-based heuristics'
    scan = Scan(user_id=user.id, scan_type='url', submitted_content=url,
                risk_score=rule_result['risk_score'], classification=rule_result['classification'], analysis_mode=mode)
    db.session.add(scan)
    db.session.flush()
    scan.result = ScanResult(scan_id=scan.id, category=rule_result['category'], explanation=rule_result['explanation'],
                             indicators_json=rule_result['indicators'], recommendations_json=rule_result['recommendations'],
                             details_json=rule_result['details'])
    db.session.commit()
    return jsonify(scan_to_dict(scan)), 201

@scans_bp.get('/dashboard')
@require_auth
def dashboard(user):
    scans = Scan.query.filter_by(user_id=user.id).order_by(Scan.created_at.desc()).all()
    counts = {'Safe':0,'Suspicious':0,'Dangerous':0,'Insufficient evidence':0}
    for scan in scans:
        counts[scan.classification] = counts.get(scan.classification,0)+1
    recent = [scan_to_dict(scan) for scan in scans[:6]]
    return jsonify({'stats':{'total':len(scans),'safe':counts['Safe'],'suspicious':counts['Suspicious'],'dangerous':counts['Dangerous'],'insufficient':counts['Insufficient evidence']},
                    'recent':recent,'distribution':counts})

@scans_bp.get('/history')
@require_auth
def history(user):
    scan_type = request.args.get('type','all')
    query = Scan.query.filter_by(user_id=user.id)
    if scan_type in ('message','url'):
        query = query.filter_by(scan_type=scan_type)
    scans = query.order_by(Scan.created_at.desc()).all()
    return jsonify({'scans':[scan_to_dict(scan) for scan in scans]})

@scans_bp.get('/scans/<int:scan_id>')
@require_auth
def scan_detail(user, scan_id):
    scan = Scan.query.filter_by(id=scan_id, user_id=user.id).first()
    if not scan:
        return jsonify({'error':'Scan not found'}), 404
    return jsonify(scan_to_dict(scan))

@scans_bp.delete('/scans/<int:scan_id>')
@require_auth
def delete_scan(user, scan_id):
    scan = Scan.query.filter_by(id=scan_id, user_id=user.id).first()
    if not scan:
        return jsonify({'error':'Scan not found'}), 404
    db.session.delete(scan)
    db.session.commit()
    return jsonify({'success':True})

@scans_bp.delete('/history')
@require_auth
def delete_history(user):
    Scan.query.filter_by(user_id=user.id).delete(synchronize_session=False)
    db.session.commit()
    return jsonify({'success':True})

@scans_bp.post('/feedback')
@require_auth
def feedback(user):
    data = request.get_json(silent=True) or {}
    scan_id = data.get('scan_id')
    if scan_id:
        scan = Scan.query.filter_by(id=scan_id, user_id=user.id).first()
        if not scan:
            return jsonify({'error':'Scan not found'}), 404
    item = UserFeedback(user_id=user.id, scan_id=scan_id, is_accurate=bool(data.get('is_accurate')), comment=str(data.get('comment',''))[:1000])
    db.session.add(item)
    db.session.commit()
    return jsonify({'success':True}), 201
