import os
import yaml
from pathlib import Path
from typing import Dict, Any, Optional
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    ENVIRONMENT: str = "development"
    LOG_LEVEL: str = "INFO"
    CONFIG_PATH: str = "config/default.yaml"
    THRESHOLDS_PATH: str = "config/thresholds.yaml"
    DATABASE_URL: str = "sqlite:///cyversec.db"
    SECRET_KEY: str = "supersecretkey_change_me_in_production"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )

    def load_config_dict(self) -> Dict[str, Any]:
        """Loads and parses the default/environment YAML configuration."""
        config_path = Path(self.CONFIG_PATH)
        if not config_path.exists():
            # Fallback path if run from a different CWD
            config_path = Path(__file__).resolve().parents[2] / self.CONFIG_PATH
        
        if not config_path.exists():
            return {}
        
        with open(config_path, "r") as f:
            config = yaml.safe_load(f) or {}

        # If environment development is specified, try loading development.yaml overrides
        if self.ENVIRONMENT == "development":
            dev_path = config_path.parent / "development.yaml"
            if dev_path.exists():
                with open(dev_path, "r") as f:
                    dev_config = yaml.safe_load(f) or {}
                    # Deep merge configuration overrides
                    for k, v in dev_config.items():
                        if isinstance(v, dict) and k in config:
                            config[k].update(v)
                        else:
                            config[k] = v
        return config

    def load_thresholds_dict(self) -> Dict[str, Any]:
        """Loads the rule and drift thresholds YAML config."""
        thresholds_path = Path(self.THRESHOLDS_PATH)
        if not thresholds_path.exists():
            thresholds_path = Path(__file__).resolve().parents[2] / self.THRESHOLDS_PATH
        
        if not thresholds_path.exists():
            return {}
        
        with open(thresholds_path, "r") as f:
            return yaml.safe_load(f) or {}

# Global settings instance
settings = Settings()
