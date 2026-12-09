import re
from flask import Blueprint, request, jsonify, current_app
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from functools import wraps
from ..models import db, User

auth_bp = Blueprint('auth', __name__)
EMAIL_RE = re.compile(r'^[^\s@]+@[^\s@]+\.[^\s@]+$')

def get_serializer():
    return URLSafeTimedSerializer(current_app.config['JWT_SECRET'])

def token_for(user_id):
    return get_serializer().dumps({'user_id': user_id})

def require_auth(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        header = request.headers.get('Authorization','')
        if not header.startswith('Bearer '):
            return jsonify({'error':'Authentication required'}), 401
        token = header[7:].strip()
        try:
            data = get_serializer().loads(token, max_age=current_app.config['TOKEN_MAX_AGE'])
        except (BadSignature, SignatureExpired):
            return jsonify({'error':'Session expired or invalid'}), 401
        user = db.session.get(User, data.get('user_id'))
        if not user:
            return jsonify({'error':'User not found'}), 401
        return view(user, *args, **kwargs)
    return wrapped

@auth_bp.post('/register')
def register():
    data = request.get_json(silent=True) or {}
    name = str(data.get('name','')).strip()
    email = str(data.get('email','')).strip().lower()
    password = str(data.get('password',''))
    if len(name) < 2:
        return jsonify({'error':'Name must be at least 2 characters'}), 400
    if not EMAIL_RE.match(email):
        return jsonify({'error':'Enter a valid email address'}), 400
    if len(password) < 8:
        return jsonify({'error':'Password must be at least 8 characters'}), 400
    if User.query.filter_by(email=email).first():
        return jsonify({'error':'An account with this email already exists'}), 409
    user = User(name=name, email=email)
    user.set_password(password)
    db.session.add(user)
    db.session.commit()
    return jsonify({'token':token_for(user.id),'user':user.to_dict()}), 201

@auth_bp.post('/login')
def login():
    data = request.get_json(silent=True) or {}
    email = str(data.get('email','')).strip().lower()
    password = str(data.get('password',''))
    user = User.query.filter_by(email=email).first()
    if not user or not user.check_password(password):
        return jsonify({'error':'Invalid email or password'}), 401
    return jsonify({'token':token_for(user.id),'user':user.to_dict()})

@auth_bp.get('/me')
@require_auth
def me(user):
    return jsonify({'user':user.to_dict()})

@auth_bp.patch('/me')
@require_auth
def update_me(user):
    data = request.get_json(silent=True) or {}
    name = str(data.get('name','')).strip()
    if len(name) < 2:
        return jsonify({'error':'Name must be at least 2 characters'}), 400
    user.name = name
    db.session.commit()
    return jsonify({'user':user.to_dict()})
