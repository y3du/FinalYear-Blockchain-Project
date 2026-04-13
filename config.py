import os


class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'your-secret-key-here-change-in-production'
    SQLALCHEMY_DATABASE_URI = 'sqlite:///hospital.db'
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Ganache Configuration
    GANACHE_URL = "http://127.0.0.1:7545"

    # Contract details (will be updated after deployment)
    CONTRACT_ADDRESS = None
    CONTRACT_ABI = None

    # Encryption Configuration
    # Set MEDICAL_ENCRYPTION_KEY environment variable for production
    # If not set, a key file (medical_encryption.key) will be auto-generated
    MEDICAL_ENCRYPTION_KEY = os.environ.get('MEDICAL_ENCRYPTION_KEY', None)

    # Merkle Batch Configuration
    MERKLE_BATCH_SIZE = int(os.environ.get('MERKLE_BATCH_SIZE', 10))
    MERKLE_BATCH_TIMEOUT = int(os.environ.get('MERKLE_BATCH_TIMEOUT', 3600))  # seconds