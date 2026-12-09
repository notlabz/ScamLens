import os


class AnalysisUnavailableError(Exception):
    pass


def _number_setting(name, default):
    try:
        return float(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        return default


def _classification(score):
    suspicious = int(_number_setting('RISK_SUSPICIOUS_THRESHOLD', 30))
    dangerous = int(_number_setting('RISK_DANGEROUS_THRESHOLD', 70))
    if score >= dangerous:
        return 'Dangerous'
    if score >= suspicious:
        return 'Suspicious'
    return 'Safe'


def _strings(*groups):
    output = []
    seen = set()
    for group in groups:
        for value in group or []:
            if not isinstance(value, str):
                continue
            clean = value.strip()
            if not clean or clean.lower().startswith('no strong ') or clean.casefold() in {'none', 'n/a', 'unknown'}:
                continue
            key = clean.casefold()
            if key not in seen:
                output.append(clean[:300])
                seen.add(key)
    return output


def combine_analyses(rule_result=None, gemini_status=None):
    gemini_status = gemini_status or {'status': 'unavailable', 'reason': 'not_configured', 'result': None}
    ai_result = gemini_status.get('result') if gemini_status.get('status') == 'ok' else None
    if rule_result is None and ai_result is None:
        raise AnalysisUnavailableError('Both analysis engines are unavailable')

    rule_score = int(rule_result['risk_score']) if rule_result else None
    ai_score = int(ai_result['risk_score']) if ai_result else None
    ai_confidence = max(0.05, min(0.95, float(ai_result.get('confidence', 0.0)))) if ai_result else 0.0

    rule_weight = max(0.0, _number_setting('HYBRID_RULE_WEIGHT', 0.45))
    ai_weight = max(0.0, _number_setting('HYBRID_AI_WEIGHT', 0.55))
    total_weight = rule_weight + ai_weight
    if total_weight <= 0:
        rule_weight, ai_weight, total_weight = 0.45, 0.55, 1.0
    rule_weight /= total_weight
    ai_weight /= total_weight

    rule_findings = (rule_result or {}).get('findings', [])
    severity_points = {'high': 0.24, 'medium': 0.08, 'low': 0.025}
    rule_reliability = min(1.0, 0.15 + sum(severity_points.get(item.get('severity'), 0) for item in rule_findings if isinstance(item, dict))) if rule_result else 0.0

    if rule_result is not None and ai_result is not None:
        rule_mass = rule_weight * rule_reliability
        ai_mass = ai_weight * ai_confidence
        mass_total = rule_mass + ai_mass
        if mass_total <= 0:
            raise AnalysisUnavailableError('No reliable analysis weight is available')
        effective_rule_weight = rule_mass / mass_total
        effective_ai_weight = ai_mass / mass_total
        score = rule_score * effective_rule_weight + ai_score * effective_ai_weight
        mode = 'Hybrid: Gemini + Rules'
    elif rule_result is not None:
        score = float(rule_score)
        effective_rule_weight, effective_ai_weight = 1.0, 0.0
        mode = 'Rules only: Gemini unavailable'
    else:
        score = float(ai_score)
        effective_rule_weight, effective_ai_weight = 0.0, 1.0
        mode = 'Gemini only: rules unavailable'

    final_score = max(0, min(100, round(score)))
    level = _classification(final_score)
    rule_warnings = (rule_result or {}).get('warning_signs', [])
    ai_warnings = (ai_result or {}).get('warning_signs') or [
        item.get('warning') for item in (ai_result or {}).get('inferred_warnings', []) if isinstance(item, dict)
    ]
    benign_signals = _strings((rule_result or {}).get('benign_signals', []), (ai_result or {}).get('benign_signals', []))
    if level == 'Safe' and not benign_signals:
        level = 'Insufficient evidence'
    warnings = _strings(rule_warnings, ai_warnings)
    if not warnings:
        warnings = ['No strong warning signs detected']

    rule_categories = (rule_result or {}).get('possible_categories', [])
    ai_category = (ai_result or {}).get('scam_category')
    categories = _strings(rule_categories, [ai_category] if ai_category and ai_category.lower() != 'none' else [])
    category = ' / '.join(categories[:2]).title() if categories else 'None identified'

    recommendations = _strings(
        (ai_result or {}).get('recommended_actions', []),
        (rule_result or {}).get('recommended_actions', []),
    )
    if not recommendations:
        recommendations = ['Verify the sender independently before taking action.']

    if rule_result is not None and ai_result is not None:
        difference = abs(rule_score - ai_score)
        agreement = 'broad agreement' if difference < 20 else 'material disagreement'
        rationale = (
            f'Final score = round({rule_score} x {effective_rule_weight:.3f} + {ai_score} x {effective_ai_weight:.3f}) = {final_score}. '
            f'Configured base weights are rules {rule_weight:.0%} and Gemini {ai_weight:.0%}; normalized reliability factors are '
            f'rules {rule_reliability:.2f} and Gemini confidence {ai_confidence:.2f}. The rule score is {rule_score}; '
            f'the Gemini score is {ai_score}. The engines show {agreement}.'
        )
        if agreement == 'material disagreement':
            explanation = f'Rule-based findings support a score of {rule_score}, while Gemini assessed {ai_score}. ' + (ai_result.get('explanation') or '') + ' ' + rationale
        else:
            explanation = (ai_result.get('explanation') or '') + ' ' + rationale
        summary = ai_result.get('summary') or f'Both Gemini and the rule engine completed; final hybrid risk is {level.lower()}.'
    elif rule_result is not None:
        reason = gemini_status.get('reason') or 'unavailable'
        summary = f'Rule-based analysis only; Gemini was unavailable ({reason.replace("_", " ")}).'
        explanation = (rule_result.get('explanation') or '') + ' Gemini analysis did not complete, so this assessment uses rule findings only.'
        rationale = f'Gemini status: unavailable ({reason}); final score is the rule engine score ({rule_score}).'
        agreement = 'not comparable; Gemini unavailable'
    else:
        summary = 'Gemini analysis completed, but the rule engine was unavailable.'
        explanation = (ai_result.get('explanation') or '') + ' The rule engine failed, so this score uses Gemini only.'
        rationale = f'Rule engine status: unavailable; final score is the Gemini score ({ai_score}).'
        agreement = 'not comparable; rule engine unavailable'

    if level == 'Insufficient evidence':
        summary = 'Insufficient evidence to determine whether this message is legitimate.'
        explanation = (explanation + ' No meaningful scam evidence or positive benign context was found; do not treat this result as proof that the message is safe.')[:3000]

    evidence_by_quote = {}
    for quote in (rule_result or {}).get('evidence_found', []):
        if isinstance(quote, str) and quote.strip():
            evidence_by_quote.setdefault(quote, set()).add('Rule engine')
    for finding in rule_findings:
        if isinstance(finding, dict) and finding.get('evidence'):
            evidence_by_quote.setdefault(finding['evidence'], set()).add('Rule engine')
    for quote in (ai_result or {}).get('observed_evidence', []):
        if isinstance(quote, str) and quote.strip():
            evidence_by_quote.setdefault(quote, set()).add('Gemini')
    evidence_found = [
        {'quote': quote, 'found_by': sorted(sources)}
        for quote, sources in evidence_by_quote.items()
    ][:20]
    information_gaps = _strings(
        (rule_result or {}).get('information_gaps', []),
        (ai_result or {}).get('information_gaps', []),
    )
    ai_inferred_warnings = (ai_result or {}).get('inferred_warnings', [])
    if level == 'Insufficient evidence':
        uncertainty = 'There is not enough evidence in this message to determine whether it is legitimate or a scam.'
    elif level == 'Safe':
        uncertainty = 'No strong scam indicators were substantiated. There is still insufficient information to verify the sender or confirm the message is legitimate.'
    elif not evidence_found:
        uncertainty = 'There is insufficient direct text evidence to make a reliable determination.'
    else:
        uncertainty = None

    result = {
        'risk_score': final_score,
        'risk_level': level,
        'classification': level,
        'scam_category': category,
        'category': category,
        'summary': summary[:1000],
        'explanation': explanation.strip()[:3000],
        'warning_signs': warnings[:20],
        'indicators': warnings[:20],
        'evidence_found': evidence_found,
        'ai_inferred_warnings': ai_inferred_warnings[:12],
        'rule_findings': rule_findings[:20],
        'information_gaps': information_gaps,
        'uncertainty': uncertainty,
        'benign_signals': benign_signals,
        'suspicious_phrases': _strings((rule_result or {}).get('matched_phrases', []), (ai_result or {}).get('suspicious_phrases', []))[:12],
        'recommended_actions': recommendations[:10],
        'recommendations': recommendations[:10],
        'analysis_mode': mode,
        'rule_analysis': rule_result,
        'gemini_analysis': {
            'status': gemini_status.get('status'),
            'reason': gemini_status.get('reason'),
            'result': ai_result,
        },
        'hybrid_analysis': {
            'agreement': agreement,
            'rationale': rationale,
            'formula': (
                'round(rule_score * effective_rule_weight + gemini_score * effective_gemini_weight)'
                if rule_result is not None and ai_result is not None
                else 'round(rule_score)' if rule_result is not None else 'round(gemini_score)'
            ),
            'rule_score': rule_score,
            'gemini_score': ai_score,
            'gemini_confidence': ai_confidence if ai_result else None,
            'configured_rule_weight': rule_weight,
            'configured_gemini_weight': ai_weight,
            'rule_reliability': rule_reliability if rule_result else None,
            'effective_rule_weight': effective_rule_weight,
            'effective_gemini_weight': effective_ai_weight,
            'final_score': final_score,
        },
    }
    return result
