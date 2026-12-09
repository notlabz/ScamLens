import os
import requests


class AnalysisService:
    @staticmethod
    def google_safe_browsing(url):
        api_key = os.getenv('GOOGLE_SAFE_BROWSING_API_KEY', '').strip()
        if not api_key:
            return {'configured': False, 'status': 'Not configured', 'threats': []}
        try:
            endpoint = f'https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}'
            body = {
                'client': {'clientId': 'scamlens', 'clientVersion': '1.0'},
                'threatInfo': {
                    'threatTypes': ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE', 'POTENTIALLY_HARMFUL_APPLICATION'],
                    'platformTypes': ['ANY_PLATFORM'],
                    'threatEntryTypes': ['URL'],
                    'threatEntries': [{'url': url}],
                },
            }
            response = requests.post(endpoint, json=body, timeout=10)
            response.raise_for_status()
            matches = response.json().get('matches', [])
            return {
                'configured': True,
                'status': 'Threat match found' if matches else 'No known threat match',
                'threats': [match.get('threatType') for match in matches],
            }
        except requests.exceptions.Timeout:
            return {'configured': True, 'status': 'Lookup timed out', 'threats': []}
        except requests.exceptions.RequestException:
            return {'configured': True, 'status': 'Lookup unavailable', 'threats': []}
