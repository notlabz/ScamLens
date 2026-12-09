import os
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))

class Config:
    SECRET_KEY = os.getenv('SECRET_KEY', 'development-only-change-me')
    JWT_SECRET = os.getenv('JWT_SECRET', 'development-jwt-secret-change-me')
    TOKEN_MAX_AGE = 60 * 60 * 24 * 7
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    MYSQL_USER = os.getenv('MYSQL_USER')
    MYSQL_PASSWORD = os.getenv('MYSQL_PASSWORD')
    MYSQL_HOST = os.getenv('MYSQL_HOST', 'localhost')
    MYSQL_PORT = os.getenv('MYSQL_PORT', '3306')
    MYSQL_DATABASE = os.getenv('MYSQL_DATABASE', 'scamlens')
    GEMINI_API_KEY = os.getenv('GEMINI_API_KEY', '')
    GEMINI_MODEL = os.getenv('GEMINI_MODEL', 'gemini-3.5-flash-lite')
    GEMINI_TIMEOUT_MS = int(os.getenv('GEMINI_TIMEOUT_MS', '25000'))
    HYBRID_RULE_WEIGHT = float(os.getenv('HYBRID_RULE_WEIGHT', '0.45'))
    HYBRID_AI_WEIGHT = float(os.getenv('HYBRID_AI_WEIGHT', '0.55'))
    RISK_SUSPICIOUS_THRESHOLD = int(os.getenv('RISK_SUSPICIOUS_THRESHOLD', '30'))
    RISK_DANGEROUS_THRESHOLD = int(os.getenv('RISK_DANGEROUS_THRESHOLD', '70'))

    @classmethod
    def database_uri(cls):
        if cls.MYSQL_USER:
            return f'mysql+pymysql://{cls.MYSQL_USER}:{cls.MYSQL_PASSWORD}@{cls.MYSQL_HOST}:{cls.MYSQL_PORT}/{cls.MYSQL_DATABASE}'
        return 'sqlite:///' + os.path.join(BASE_DIR, 'scamlens.db')

class TestingConfig(Config):
    TESTING = True
    SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'
