import os
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    PROJECT_NAME: str = "SentinelOS Core"
    API_V1_STR: str = "/api/v1"
    
    # Security
    API_KEY_HEADER_NAME: str = "X-API-Key"
    ADMIN_API_KEY: str = os.getenv("SENTINEL_API_KEY", "dev-secret-key-change-in-prod")
    
    # Database Configurations
    NEO4J_URI: str = os.getenv("NEO4J_URI", "bolt://localhost:7687")
    NEO4J_USER: str = os.getenv("NEO4J_USER", "neo4j")
    NEO4J_PASSWORD: str = os.getenv("NEO4J_PASSWORD", "password")
    
    QDRANT_HOST: str = os.getenv("QDRANT_HOST", "localhost")
    QDRANT_PORT: int = int(os.getenv("QDRANT_PORT", 6333))

settings = Settings()