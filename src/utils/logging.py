"""
Logging Utilities - Agentic SOC Platform
Structured logging with security context
"""

import logging
import logging.handlers
import json
import sys
import os
from datetime import datetime
from typing import Any, Dict, Optional
from functools import wraps
import traceback
import uuid


# ============== Custom Log Formatter ==============

class JSONFormatter(logging.Formatter):
    """JSON log formatter for structured logging"""
    
    def __init__(self, include_timestamp: bool = True):
        super().__init__()
        self.include_timestamp = include_timestamp
    
    def format(self, record: logging.LogRecord) -> str:
        log_data = {
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "module": record.module,
            "function": record.funcName,
            "line": record.lineno,
        }
        
        if self.include_timestamp:
            log_data["timestamp"] = datetime.utcnow().isoformat() + "Z"
        
        # Add exception info if present
        if record.exc_info:
            log_data["exception"] = {
                "type": record.exc_info[0].__name__ if record.exc_info[0] else None,
                "message": str(record.exc_info[1]) if record.exc_info[1] else None,
                "traceback": self.formatException(record.exc_info)
            }
        
        # Add extra fields
        for key, value in record.__dict__.items():
            if key not in [
                "name", "msg", "args", "levelname", "levelno", "pathname",
                "filename", "module", "exc_info", "exc_text", "stack_info",
                "lineno", "funcName", "created", "msecs", "relativeCreated",
                "thread", "threadName", "processName", "process", "message"
            ]:
                log_data[key] = value
        
        return json.dumps(log_data)


class SecurityFormatter(logging.Formatter):
    """Formatter for security-related logs with OCSF-like structure"""
    
    def format(self, record: logging.LogRecord) -> str:
        log_data = {
            "time": int(datetime.utcnow().timestamp() * 1000),
            "time_dt": datetime.utcnow().isoformat() + "Z",
            "severity_id": self._severity_to_id(record.levelname),
            "severity": record.levelname,
            "class_name": "Security Finding",
            "class_uid": 2001,
            "category_name": "Findings",
            "category_uid": 2,
            "message": record.getMessage(),
            "metadata": {
                "version": "1.0.0",
                "product": {
                    "name": "Agentic SOC Platform",
                    "vendor_name": "SOC Platform"
                },
                "logged_time": int(datetime.utcnow().timestamp() * 1000)
            }
        }
        
        # Add security context if present
        for key in ["alert_id", "incident_id", "user_id", "source_ip", "dest_ip", "action", "outcome"]:
            if hasattr(record, key):
                log_data[key] = getattr(record, key)
        
        return json.dumps(log_data)
    
    def _severity_to_id(self, level: str) -> int:
        mapping = {
            "DEBUG": 1,
            "INFO": 2,
            "WARNING": 3,
            "ERROR": 4,
            "CRITICAL": 5
        }
        return mapping.get(level, 0)


class ConsoleFormatter(logging.Formatter):
    """Colored console formatter for development"""
    
    COLORS = {
        "DEBUG": "\033[36m",     # Cyan
        "INFO": "\033[32m",      # Green
        "WARNING": "\033[33m",   # Yellow
        "ERROR": "\033[31m",     # Red
        "CRITICAL": "\033[35m",  # Magenta
    }
    RESET = "\033[0m"
    
    def format(self, record: logging.LogRecord) -> str:
        color = self.COLORS.get(record.levelname, "")
        timestamp = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
        
        message = f"{color}[{timestamp}] {record.levelname:8}{self.RESET} "
        message += f"{record.name}: {record.getMessage()}"
        
        if record.exc_info:
            message += f"\n{self.formatException(record.exc_info)}"
        
        return message


# ============== Logger Configuration ==============

def configure_logging(
    log_level: str = "INFO",
    log_format: str = "console",
    log_file: Optional[str] = None,
    security_log_file: Optional[str] = None
) -> logging.Logger:
    """
    Configure logging for the application
    
    Args:
        log_level: Logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL)
        log_format: Output format (console, json)
        log_file: Path to main log file
        security_log_file: Path to security-specific log file
    
    Returns:
        Root logger instance
    """
    root_logger = logging.getLogger()
    root_logger.setLevel(getattr(logging, log_level.upper(), logging.INFO))
    
    # Clear existing handlers
    root_logger.handlers.clear()
    
    # Console handler
    console_handler = logging.StreamHandler(sys.stdout)
    if log_format == "json":
        console_handler.setFormatter(JSONFormatter())
    else:
        console_handler.setFormatter(ConsoleFormatter())
    root_logger.addHandler(console_handler)
    
    # File handler
    if log_file:
        os.makedirs(os.path.dirname(log_file), exist_ok=True)
        file_handler = logging.handlers.RotatingFileHandler(
            log_file,
            maxBytes=10 * 1024 * 1024,  # 10MB
            backupCount=5
        )
        file_handler.setFormatter(JSONFormatter())
        root_logger.addHandler(file_handler)
    
    # Security log handler
    if security_log_file:
        os.makedirs(os.path.dirname(security_log_file), exist_ok=True)
        security_handler = logging.handlers.RotatingFileHandler(
            security_log_file,
            maxBytes=10 * 1024 * 1024,
            backupCount=10
        )
        security_handler.setFormatter(SecurityFormatter())
        security_handler.setLevel(logging.INFO)
        
        # Create security logger
        security_logger = logging.getLogger("security")
        security_logger.addHandler(security_handler)
    
    return root_logger


# ============== Contextual Logger ==============

class ContextualLogger:
    """Logger with automatic context injection"""
    
    def __init__(self, name: str, context: Dict[str, Any] = None):
        self.logger = logging.getLogger(name)
        self.context = context or {}
    
    def _log(self, level: int, msg: str, *args, **kwargs):
        """Log with context"""
        extra = {**self.context, **kwargs.pop("extra", {})}
        kwargs["extra"] = extra
        self.logger.log(level, msg, *args, **kwargs)
    
    def debug(self, msg: str, *args, **kwargs):
        self._log(logging.DEBUG, msg, *args, **kwargs)
    
    def info(self, msg: str, *args, **kwargs):
        self._log(logging.INFO, msg, *args, **kwargs)
    
    def warning(self, msg: str, *args, **kwargs):
        self._log(logging.WARNING, msg, *args, **kwargs)
    
    def error(self, msg: str, *args, **kwargs):
        self._log(logging.ERROR, msg, *args, **kwargs)
    
    def critical(self, msg: str, *args, **kwargs):
        self._log(logging.CRITICAL, msg, *args, **kwargs)
    
    def exception(self, msg: str, *args, **kwargs):
        kwargs["exc_info"] = True
        self._log(logging.ERROR, msg, *args, **kwargs)
    
    def with_context(self, **kwargs) -> "ContextualLogger":
        """Create a new logger with additional context"""
        new_context = {**self.context, **kwargs}
        return ContextualLogger(self.logger.name, new_context)


def get_logger(name: str, **context) -> ContextualLogger:
    """Get a contextual logger"""
    return ContextualLogger(name, context)


# ============== Audit Logger ==============

class AuditLogger:
    """Specialized logger for audit trail"""
    
    def __init__(self):
        self.logger = logging.getLogger("audit")
    
    def log_action(
        self,
        action: str,
        actor: str,
        resource_type: str,
        resource_id: str,
        outcome: str = "success",
        details: Dict[str, Any] = None
    ):
        """Log an auditable action"""
        self.logger.info(
            f"Action: {action}",
            extra={
                "audit": True,
                "action": action,
                "actor": actor,
                "resource_type": resource_type,
                "resource_id": resource_id,
                "outcome": outcome,
                "details": details or {},
                "audit_id": str(uuid.uuid4())[:12],
                "timestamp": datetime.utcnow().isoformat()
            }
        )
    
    def log_authentication(
        self,
        user_id: str,
        method: str,
        outcome: str,
        source_ip: Optional[str] = None
    ):
        """Log authentication event"""
        self.logger.info(
            f"Authentication: {method}",
            extra={
                "audit": True,
                "action": "authentication",
                "actor": user_id,
                "method": method,
                "outcome": outcome,
                "source_ip": source_ip,
                "timestamp": datetime.utcnow().isoformat()
            }
        )
    
    def log_data_access(
        self,
        user_id: str,
        data_type: str,
        operation: str,
        record_count: int = 1
    ):
        """Log data access event"""
        self.logger.info(
            f"Data access: {data_type}",
            extra={
                "audit": True,
                "action": "data_access",
                "actor": user_id,
                "data_type": data_type,
                "operation": operation,
                "record_count": record_count,
                "timestamp": datetime.utcnow().isoformat()
            }
        )


audit_logger = AuditLogger()


# ============== Decorators ==============

def log_execution(logger_name: str = None):
    """Decorator to log function execution"""
    def decorator(func):
        @wraps(func)
        async def async_wrapper(*args, **kwargs):
            logger = logging.getLogger(logger_name or func.__module__)
            start_time = datetime.utcnow()
            
            logger.debug(f"Starting {func.__name__}")
            
            try:
                result = await func(*args, **kwargs)
                duration = (datetime.utcnow() - start_time).total_seconds()
                logger.debug(f"Completed {func.__name__} in {duration:.3f}s")
                return result
            except Exception as e:
                duration = (datetime.utcnow() - start_time).total_seconds()
                logger.error(
                    f"Error in {func.__name__} after {duration:.3f}s: {str(e)}",
                    exc_info=True
                )
                raise
        
        @wraps(func)
        def sync_wrapper(*args, **kwargs):
            logger = logging.getLogger(logger_name or func.__module__)
            start_time = datetime.utcnow()
            
            logger.debug(f"Starting {func.__name__}")
            
            try:
                result = func(*args, **kwargs)
                duration = (datetime.utcnow() - start_time).total_seconds()
                logger.debug(f"Completed {func.__name__} in {duration:.3f}s")
                return result
            except Exception as e:
                duration = (datetime.utcnow() - start_time).total_seconds()
                logger.error(
                    f"Error in {func.__name__} after {duration:.3f}s: {str(e)}",
                    exc_info=True
                )
                raise
        
        import asyncio
        if asyncio.iscoroutinefunction(func):
            return async_wrapper
        return sync_wrapper
    
    return decorator


def log_security_event(event_type: str):
    """Decorator to log security-relevant events"""
    def decorator(func):
        @wraps(func)
        async def async_wrapper(*args, **kwargs):
            security_logger = logging.getLogger("security")
            
            try:
                result = await func(*args, **kwargs)
                security_logger.info(
                    f"Security event: {event_type}",
                    extra={
                        "event_type": event_type,
                        "function": func.__name__,
                        "outcome": "success"
                    }
                )
                return result
            except Exception as e:
                security_logger.warning(
                    f"Security event failed: {event_type}",
                    extra={
                        "event_type": event_type,
                        "function": func.__name__,
                        "outcome": "failure",
                        "error": str(e)
                    }
                )
                raise
        
        @wraps(func)
        def sync_wrapper(*args, **kwargs):
            security_logger = logging.getLogger("security")
            
            try:
                result = func(*args, **kwargs)
                security_logger.info(
                    f"Security event: {event_type}",
                    extra={
                        "event_type": event_type,
                        "function": func.__name__,
                        "outcome": "success"
                    }
                )
                return result
            except Exception as e:
                security_logger.warning(
                    f"Security event failed: {event_type}",
                    extra={
                        "event_type": event_type,
                        "function": func.__name__,
                        "outcome": "failure",
                        "error": str(e)
                    }
                )
                raise
        
        import asyncio
        if asyncio.iscoroutinefunction(func):
            return async_wrapper
        return sync_wrapper
    
    return decorator
