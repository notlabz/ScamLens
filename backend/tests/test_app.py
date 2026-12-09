import pytest
from app import create_app
from app.config import TestingConfig
from app.models import db
from app.services.gemini import GeminiAnalyzer

@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setattr(GeminiAnalyzer, 'analyze', staticmethod(lambda message: {'status': 'unavailable', 'reason': 'not_configured', 'result': None}))
    app = create_app(TestingConfig)
    with app.test_client() as client:
        yield client

def register(client, name='Alex Student', email='alex@example.com'):
    return client.post('/api/auth/register', json={'name':name,'email':email,'password':'password123'})

def test_health(client):
    response = client.get('/api/health')
    assert response.status_code == 200

def test_register_login_and_me(client):
    register_response = register(client)
    assert register_response.status_code == 201
    token = register_response.get_json()['token']
    response = client.get('/api/auth/me', headers={'Authorization':f'Bearer {token}'})
    assert response.status_code == 200

    login = client.post('/api/auth/login', json={'email':'alex@example.com','password':'password123'})
    assert login.status_code == 200

def test_message_scan_and_history(client):
    token = register(client).get_json()['token']
    headers = {'Authorization':f'Bearer {token}'}
    scan = client.post('/api/scan/message', json={'content':'URGENT: share your OTP and bank password now to receive prize money.'}, headers=headers)
    assert scan.status_code == 201
    data = scan.get_json()
    assert data['risk_score'] >= 35
    assert data['classification'] in ('Suspicious','Dangerous')
    assert 'indicators' in data

    history = client.get('/api/history', headers=headers)
    assert history.status_code == 200
    assert len(history.get_json()['scans']) == 1

def test_url_scan(client):
    token = register(client).get_json()['token']
    scan = client.post('/api/scan/url', json={'url':'http://login-bank-verify.xyz/account'}, headers={'Authorization':f'Bearer {token}'})
    assert scan.status_code == 201
    data = scan.get_json()
    assert data['risk_score'] > 0
    assert data['details']['host']

def test_user_cannot_delete_other_users_history(client):
    first = register(client, 'First User', 'first@example.com').get_json()['token']
    second = register(client, 'Second User', 'second@example.com').get_json()['token']
    scan = client.post('/api/scan/message', json={'content':'Hello, this is a normal message.'}, headers={'Authorization':f'Bearer {first}'})
    scan_id = scan.get_json()['id']
    response = client.delete(f'/api/scans/{scan_id}', headers={'Authorization':f'Bearer {second}'})
    assert response.status_code == 404

def test_friendly_message_is_safe(client):
    token = register(client, 'Friendly', 'friendly@example.com').get_json()['token']
    response = client.post('/api/scan/message', json={'content':'Hi, hope you are having a great day. Let us meet tomorrow.'}, headers={'Authorization':f'Bearer {token}'})
    assert response.status_code == 201
    assert response.get_json()['classification'] == 'Safe'

def test_bank_suspension_is_not_safe(client):
    token = register(client, 'Bank', 'bank@example.com').get_json()['token']
    response = client.post('/api/scan/message', json={'content':'URGENT: your bank account will be suspended. Verify immediately by sharing your password and OTP.'}, headers={'Authorization':f'Bearer {token}'})
    data = response.get_json()
    assert data['risk_score'] >= 25
    assert data['classification'] in ('Suspicious','Dangerous')

def test_lottery_scam_warning(client):
    token = register(client, 'Lottery', 'lottery@example.com').get_json()['token']
    response = client.post('/api/scan/message', json={'content':'Congratulations, you won a $5000 lottery prize. Pay a processing fee now to claim it.'}, headers={'Authorization':f'Bearer {token}'})
    data = response.get_json()
    assert data['risk_score'] >= 25
    assert data['classification'] != 'Safe'

def test_legitimate_payment_notification_stays_low_risk(client):
    token = register(client, 'Payment', 'payment@example.com').get_json()['token']
    response = client.post('/api/scan/message', json={'content':'Your payment of $42 was received successfully. Thank you for your purchase.'}, headers={'Authorization':f'Bearer {token}'})
    data = response.get_json()
    assert data['classification'] == 'Safe'

def test_otp_request_is_high_risk(client):
    token = register(client, 'OTP', 'otp@example.com').get_json()['token']
    response = client.post('/api/scan/message', json={'content':'This is customer support. Share the OTP you received immediately or your account will be locked.'}, headers={'Authorization':f'Bearer {token}'})
    data = response.get_json()
    assert data['risk_score'] >= 70 or data['classification'] == 'Suspicious'

def test_suspicious_payment_notification(client):
    token = register(client, 'Suspicious Payment', 'suspay@example.com').get_json()['token']
    response = client.post('/api/scan/message', json={'content':'Payment failed. Transfer a tax fee today through this link to release your refund.'}, headers={'Authorization':f'Bearer {token}'})
    data = response.get_json()
    assert data['classification'] != 'Safe'
