import os
from pathlib import Path
from flask import Flask, jsonify
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parents[1] / '.env')

limiter = Limiter(key_func=get_remote_address, default_limits=['200 per hour'])

def create_app(config_object=None):
    app = Flask(__name__, instance_relative_config=True)
    from .config import Config
    app.config.from_object(config_object or Config)
    app.config['SQLALCHEMY_DATABASE_URI'] = app.config.get('SQLALCHEMY_DATABASE_URI') or Config.database_uri()

    os.makedirs(app.instance_path, exist_ok=True)
    allowed_origins = os.getenv('CORS_ORIGINS', 'http://localhost:5173').split(',')
    CORS(app, resources={r'/api/*': {'origins': allowed_origins}}, supports_credentials=True)
    limiter.init_app(app)

    from .models import db
    db.init_app(app)

    from .routes.auth import auth_bp
    from .routes.scans import scans_bp
    app.register_blueprint(auth_bp, url_prefix='/api/auth')
    app.register_blueprint(scans_bp, url_prefix='/api')

    @app.get('/api/health')
    def health():
        return jsonify({'status':'ok','database':'connected'})

    @app.errorhandler(404)
    def not_found(error):
        return jsonify({'error':'Not found'}), 404

    @app.errorhandler(500)
    def server_error(error):
        return jsonify({'error':'Internal server error'}), 500

    with app.app_context():
        db.create_all()

    return app
