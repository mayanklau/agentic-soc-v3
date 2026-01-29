"""
Configuration Management - Agentic SOC Platform
Centralized configuration with environment and file support
"""

import os
import json
import yaml
from pathlib import Path
from typing import Any, Dict, List, Optional, Union
from dataclasses import dataclass, field
from functools import lru_cache
import logging

logger = logging.getLogger(__name__)


# ============== Configuration Classes ==============

@dataclass
class DatabaseConfig:
    """Database configuration"""
    url: str = "sqlite:///./soc.db"
    pool_size: int = 5
    max_overflow: int = 10
    pool_timeout: int = 30
    echo: bool = False


@dataclass
class RedisConfig:
    """Redis configuration"""
    url: str = "redis://localhost:6379"
    db: int = 0
    password: Optional[str] = None
    ssl: bool = False
    max_connections: int = 10


@dataclass
class SecurityConfig:
    """Security configuration"""
    secret_key: str = "change-me-in-production"
    algorithm: str = "HS256"
    access_token_expire_minutes: int = 30
    refresh_token_expire_days: int = 7
    password_min_length: int = 12
    mfa_enabled: bool = True
    allowed_origins: List[str] = field(default_factory=lambda: ["*"])


@dataclass
class AgentConfig:
    """Agent configuration"""
    name: str = ""
    enabled: bool = True
    timeout_seconds: int = 300
    max_retries: int = 3
    retry_delay_seconds: int = 5
    max_concurrent_tasks: int = 5
    model_path: Optional[str] = None
    custom_settings: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SLMConfig:
    """Small Language Model configuration"""
    model_path: str = "./models/pretrained"
    device: str = "cpu"
    max_length: int = 2048
    temperature: float = 0.7
    top_p: float = 0.9
    batch_size: int = 1
    quantization: Optional[str] = None  # "int8", "int4", None


@dataclass
class IntegrationConfig:
    """External integration configuration"""
    name: str = ""
    enabled: bool = False
    url: str = ""
    api_key: Optional[str] = None
    timeout_seconds: int = 30
    verify_ssl: bool = True
    custom_headers: Dict[str, str] = field(default_factory=dict)


@dataclass
class LoggingConfig:
    """Logging configuration"""
    level: str = "INFO"
    format: str = "console"  # console, json
    file_path: Optional[str] = None
    security_log_path: Optional[str] = None
    audit_log_path: Optional[str] = None
    max_file_size_mb: int = 10
    backup_count: int = 5


@dataclass
class MemoryConfig:
    """Memory system configuration"""
    working_memory_ttl_seconds: int = 3600
    episodic_memory_max_entries: int = 10000
    semantic_memory_embedding_dim: int = 384
    bead_memory_correlation_threshold: float = 0.7
    persistence_enabled: bool = True
    persistence_path: str = "./data/memory"


@dataclass
class DetectionConfig:
    """Detection engine configuration"""
    rule_path: str = "./configs/detection_rules"
    model_path: str = "./models/detection"
    anomaly_threshold: float = 0.8
    correlation_window_seconds: int = 300
    max_events_per_second: int = 10000


@dataclass
class AppConfig:
    """Main application configuration"""
    env: str = "development"
    debug: bool = True
    host: str = "0.0.0.0"
    port: int = 8000
    api_prefix: str = "/api/v1"
    workers: int = 4
    
    # Sub-configurations
    database: DatabaseConfig = field(default_factory=DatabaseConfig)
    redis: RedisConfig = field(default_factory=RedisConfig)
    security: SecurityConfig = field(default_factory=SecurityConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)
    slm: SLMConfig = field(default_factory=SLMConfig)
    memory: MemoryConfig = field(default_factory=MemoryConfig)
    detection: DetectionConfig = field(default_factory=DetectionConfig)
    
    # Agent configurations
    agents: Dict[str, AgentConfig] = field(default_factory=dict)
    
    # Integration configurations
    integrations: Dict[str, IntegrationConfig] = field(default_factory=dict)


# ============== Configuration Loader ==============

class ConfigLoader:
    """Load and merge configuration from multiple sources"""
    
    def __init__(self, config_dir: str = "./configs"):
        self.config_dir = Path(config_dir)
        self._config: Optional[AppConfig] = None
    
    def load(self, env: Optional[str] = None) -> AppConfig:
        """
        Load configuration from files and environment
        
        Priority (highest to lowest):
        1. Environment variables
        2. Environment-specific config file (e.g., config.production.yaml)
        3. Base config file (config.yaml)
        4. Default values
        """
        env = env or os.getenv("SOC_ENV", "development")
        
        # Start with defaults
        config_dict: Dict[str, Any] = {}
        
        # Load base config
        base_config = self._load_file("config.yaml") or self._load_file("config.json")
        if base_config:
            config_dict = self._deep_merge(config_dict, base_config)
        
        # Load environment-specific config
        env_config = (
            self._load_file(f"config.{env}.yaml") or 
            self._load_file(f"config.{env}.json")
        )
        if env_config:
            config_dict = self._deep_merge(config_dict, env_config)
        
        # Load agent configs
        agents_config = self._load_agents_config()
        if agents_config:
            config_dict["agents"] = agents_config
        
        # Load integration configs
        integrations_config = self._load_integrations_config()
        if integrations_config:
            config_dict["integrations"] = integrations_config
        
        # Apply environment variables
        config_dict = self._apply_env_vars(config_dict)
        
        # Build config object
        self._config = self._dict_to_config(config_dict)
        self._config.env = env
        
        return self._config
    
    def _load_file(self, filename: str) -> Optional[Dict[str, Any]]:
        """Load a configuration file"""
        filepath = self.config_dir / filename
        
        if not filepath.exists():
            return None
        
        try:
            with open(filepath) as f:
                if filename.endswith(".yaml") or filename.endswith(".yml"):
                    return yaml.safe_load(f)
                elif filename.endswith(".json"):
                    return json.load(f)
        except Exception as e:
            logger.warning(f"Failed to load config file {filepath}: {e}")
        
        return None
    
    def _load_agents_config(self) -> Dict[str, Dict]:
        """Load agent-specific configurations"""
        agents_dir = self.config_dir / "agents"
        agents = {}
        
        if not agents_dir.exists():
            return agents
        
        for filepath in agents_dir.glob("*.yaml"):
            agent_name = filepath.stem
            try:
                with open(filepath) as f:
                    agents[agent_name] = yaml.safe_load(f)
            except Exception as e:
                logger.warning(f"Failed to load agent config {filepath}: {e}")
        
        return agents
    
    def _load_integrations_config(self) -> Dict[str, Dict]:
        """Load integration configurations"""
        integrations_file = self.config_dir / "integrations.yaml"
        
        if integrations_file.exists():
            try:
                with open(integrations_file) as f:
                    return yaml.safe_load(f) or {}
            except Exception as e:
                logger.warning(f"Failed to load integrations config: {e}")
        
        return {}
    
    def _apply_env_vars(self, config: Dict[str, Any]) -> Dict[str, Any]:
        """Apply environment variable overrides"""
        env_mappings = {
            "SOC_DEBUG": ("debug", lambda x: x.lower() == "true"),
            "SOC_HOST": ("host", str),
            "SOC_PORT": ("port", int),
            "SOC_API_PREFIX": ("api_prefix", str),
            "SOC_WORKERS": ("workers", int),
            
            # Database
            "SOC_DATABASE_URL": ("database.url", str),
            "SOC_DATABASE_POOL_SIZE": ("database.pool_size", int),
            
            # Redis
            "SOC_REDIS_URL": ("redis.url", str),
            
            # Security
            "SOC_SECRET_KEY": ("security.secret_key", str),
            "SOC_ACCESS_TOKEN_EXPIRE": ("security.access_token_expire_minutes", int),
            
            # Logging
            "SOC_LOG_LEVEL": ("logging.level", str),
            "SOC_LOG_FORMAT": ("logging.format", str),
            
            # SLM
            "SOC_SLM_MODEL_PATH": ("slm.model_path", str),
            "SOC_SLM_DEVICE": ("slm.device", str),
        }
        
        for env_var, (path, converter) in env_mappings.items():
            value = os.getenv(env_var)
            if value is not None:
                self._set_nested(config, path, converter(value))
        
        return config
    
    def _deep_merge(self, base: Dict, override: Dict) -> Dict:
        """Deep merge two dictionaries"""
        result = base.copy()
        
        for key, value in override.items():
            if key in result and isinstance(result[key], dict) and isinstance(value, dict):
                result[key] = self._deep_merge(result[key], value)
            else:
                result[key] = value
        
        return result
    
    def _set_nested(self, config: Dict, path: str, value: Any):
        """Set a nested value in a dictionary"""
        keys = path.split(".")
        current = config
        
        for key in keys[:-1]:
            if key not in current:
                current[key] = {}
            current = current[key]
        
        current[keys[-1]] = value
    
    def _dict_to_config(self, config_dict: Dict[str, Any]) -> AppConfig:
        """Convert dictionary to AppConfig object"""
        config = AppConfig()
        
        # Simple fields
        for field in ["env", "debug", "host", "port", "api_prefix", "workers"]:
            if field in config_dict:
                setattr(config, field, config_dict[field])
        
        # Sub-configurations
        if "database" in config_dict:
            config.database = DatabaseConfig(**config_dict["database"])
        
        if "redis" in config_dict:
            config.redis = RedisConfig(**config_dict["redis"])
        
        if "security" in config_dict:
            config.security = SecurityConfig(**config_dict["security"])
        
        if "logging" in config_dict:
            config.logging = LoggingConfig(**config_dict["logging"])
        
        if "slm" in config_dict:
            config.slm = SLMConfig(**config_dict["slm"])
        
        if "memory" in config_dict:
            config.memory = MemoryConfig(**config_dict["memory"])
        
        if "detection" in config_dict:
            config.detection = DetectionConfig(**config_dict["detection"])
        
        # Agents
        if "agents" in config_dict:
            config.agents = {
                name: AgentConfig(name=name, **cfg)
                for name, cfg in config_dict["agents"].items()
            }
        
        # Integrations
        if "integrations" in config_dict:
            config.integrations = {
                name: IntegrationConfig(name=name, **cfg)
                for name, cfg in config_dict["integrations"].items()
            }
        
        return config


# ============== Global Access ==============

_config_loader: Optional[ConfigLoader] = None
_app_config: Optional[AppConfig] = None


def init_config(config_dir: str = "./configs", env: Optional[str] = None) -> AppConfig:
    """Initialize and load configuration"""
    global _config_loader, _app_config
    
    _config_loader = ConfigLoader(config_dir)
    _app_config = _config_loader.load(env)
    
    logger.info(f"Configuration loaded for environment: {_app_config.env}")
    
    return _app_config


@lru_cache()
def get_config() -> AppConfig:
    """Get the current configuration"""
    global _app_config
    
    if _app_config is None:
        _app_config = init_config()
    
    return _app_config


def get_agent_config(agent_name: str) -> AgentConfig:
    """Get configuration for a specific agent"""
    config = get_config()
    return config.agents.get(agent_name, AgentConfig(name=agent_name))


def get_integration_config(integration_name: str) -> IntegrationConfig:
    """Get configuration for a specific integration"""
    config = get_config()
    return config.integrations.get(integration_name, IntegrationConfig(name=integration_name))


# ============== Configuration Validation ==============

def validate_config(config: AppConfig) -> List[str]:
    """Validate configuration and return list of issues"""
    issues = []
    
    # Check security settings
    if config.env == "production":
        if config.security.secret_key == "change-me-in-production":
            issues.append("Security: Default secret key used in production")
        
        if "*" in config.security.allowed_origins:
            issues.append("Security: Wildcard CORS origin in production")
        
        if config.debug:
            issues.append("Security: Debug mode enabled in production")
    
    # Check database
    if "sqlite" in config.database.url and config.env == "production":
        issues.append("Database: SQLite not recommended for production")
    
    # Check SLM
    if config.slm.model_path and not Path(config.slm.model_path).exists():
        issues.append(f"SLM: Model path does not exist: {config.slm.model_path}")
    
    return issues
