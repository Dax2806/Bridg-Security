import os
from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict

backend_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
env_path = os.path.join(backend_dir, ".env")


class Settings(BaseSettings):
    app_name: str = "Bridg Security"
    app_env: str = "development"
    debug: bool = False 

    supabase_url: str
    supabase_key: str

    model_config = SettingsConfigDict(
        env_file=(env_path, ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )


@lru_cache
def get_settings():
    return Settings()
