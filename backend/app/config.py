import os
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# App Settings
PROJECT_NAME = "ThreatLens Security Analytics Platform"
VERSION = "1.0.0"
API_V1_STR = "/api/v1"

# Database Configuration
# Default to connecting to local PostgreSQL with user 'karthikeyaunnam'
DATABASE_URL = os.getenv(
    "DATABASE_URL", 
    "postgresql://karthikeyaunnam@localhost:5432/threatlens"
)

# Security & JWT Configuration
JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "super-secret-threatlens-key-change-in-production")
JWT_ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60 * 24  # 24 Hours

# Threat Intelligence API Keys (optional, with mock/simulated data fallbacks)
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
ALIENVAULT_OTX_API_KEY = os.getenv("ALIENVAULT_OTX_API_KEY", "")

# AI Security Analyst (Ollama configurations)
OLLAMA_HOST = os.getenv("OLLAMA_HOST", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3")
