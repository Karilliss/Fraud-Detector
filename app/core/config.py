from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    database_url: str
    celery_broker_url: str
    redis_url: str = "redis://redis:6379/0"
    jwt_secret: str

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
