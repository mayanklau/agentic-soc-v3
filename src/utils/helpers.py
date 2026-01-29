"""
Utility Helpers - Agentic SOC Platform
Common utility functions and classes
"""

import hashlib
import hmac
import json
import re
import uuid
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, TypeVar, Callable, Union
from functools import wraps
import asyncio
import ipaddress
import base64
import secrets
from enum import Enum


# ============== Type Variables ==============

T = TypeVar("T")


# ============== ID Generation ==============

def generate_id(prefix: str = "", length: int = 12) -> str:
    """Generate a unique identifier"""
    unique = str(uuid.uuid4()).replace("-", "")[:length]
    if prefix:
        return f"{prefix}-{unique}"
    return unique


def generate_secure_token(length: int = 32) -> str:
    """Generate a cryptographically secure token"""
    return secrets.token_urlsafe(length)


def generate_correlation_id() -> str:
    """Generate a correlation ID for request tracing"""
    timestamp = datetime.utcnow().strftime("%Y%m%d%H%M%S")
    unique = secrets.token_hex(4)
    return f"corr-{timestamp}-{unique}"


# ============== Hashing ==============

def hash_string(value: str, algorithm: str = "sha256") -> str:
    """Hash a string using specified algorithm"""
    hasher = hashlib.new(algorithm)
    hasher.update(value.encode("utf-8"))
    return hasher.hexdigest()


def hash_file(filepath: str, algorithm: str = "sha256", chunk_size: int = 8192) -> str:
    """Calculate hash of a file"""
    hasher = hashlib.new(algorithm)
    
    with open(filepath, "rb") as f:
        while chunk := f.read(chunk_size):
            hasher.update(chunk)
    
    return hasher.hexdigest()


def hmac_sign(message: str, secret: str, algorithm: str = "sha256") -> str:
    """Create HMAC signature"""
    return hmac.new(
        secret.encode("utf-8"),
        message.encode("utf-8"),
        algorithm
    ).hexdigest()


def hmac_verify(message: str, signature: str, secret: str, algorithm: str = "sha256") -> bool:
    """Verify HMAC signature"""
    expected = hmac_sign(message, secret, algorithm)
    return hmac.compare_digest(expected, signature)


# ============== Date/Time Utilities ==============

def utc_now() -> datetime:
    """Get current UTC datetime"""
    return datetime.utcnow()


def format_datetime(dt: datetime, format_str: str = "%Y-%m-%dT%H:%M:%SZ") -> str:
    """Format datetime to string"""
    return dt.strftime(format_str)


def parse_datetime(dt_str: str) -> datetime:
    """Parse datetime string (ISO format)"""
    formats = [
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d"
    ]
    
    for fmt in formats:
        try:
            return datetime.strptime(dt_str, fmt)
        except ValueError:
            continue
    
    raise ValueError(f"Unable to parse datetime: {dt_str}")


def time_ago(dt: datetime) -> str:
    """Get human-readable time difference"""
    now = datetime.utcnow()
    diff = now - dt
    
    seconds = diff.total_seconds()
    
    if seconds < 60:
        return "just now"
    elif seconds < 3600:
        minutes = int(seconds / 60)
        return f"{minutes} minute{'s' if minutes > 1 else ''} ago"
    elif seconds < 86400:
        hours = int(seconds / 3600)
        return f"{hours} hour{'s' if hours > 1 else ''} ago"
    elif seconds < 604800:
        days = int(seconds / 86400)
        return f"{days} day{'s' if days > 1 else ''} ago"
    else:
        weeks = int(seconds / 604800)
        return f"{weeks} week{'s' if weeks > 1 else ''} ago"


def within_time_window(dt: datetime, window_seconds: int) -> bool:
    """Check if datetime is within time window from now"""
    return (datetime.utcnow() - dt).total_seconds() <= window_seconds


# ============== Network Utilities ==============

def is_valid_ip(ip: str) -> bool:
    """Check if string is a valid IP address"""
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def is_valid_cidr(cidr: str) -> bool:
    """Check if string is a valid CIDR notation"""
    try:
        ipaddress.ip_network(cidr, strict=False)
        return True
    except ValueError:
        return False


def ip_in_network(ip: str, network: str) -> bool:
    """Check if IP is in network range"""
    try:
        ip_obj = ipaddress.ip_address(ip)
        network_obj = ipaddress.ip_network(network, strict=False)
        return ip_obj in network_obj
    except ValueError:
        return False


def is_private_ip(ip: str) -> bool:
    """Check if IP is in private range"""
    try:
        ip_obj = ipaddress.ip_address(ip)
        return ip_obj.is_private
    except ValueError:
        return False


def is_valid_domain(domain: str) -> bool:
    """Check if string is a valid domain name"""
    pattern = r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
    return bool(re.match(pattern, domain))


def extract_domain(url: str) -> Optional[str]:
    """Extract domain from URL"""
    pattern = r"(?:https?://)?(?:www\.)?([^/]+)"
    match = re.match(pattern, url)
    return match.group(1) if match else None


def defang_ioc(ioc: str) -> str:
    """Defang an IOC for safe display"""
    # Defang IP addresses
    ioc = re.sub(r"\.(?=\d)", "[.]", ioc)
    # Defang domains
    ioc = ioc.replace("http://", "hxxp://")
    ioc = ioc.replace("https://", "hxxps://")
    return ioc


def refang_ioc(ioc: str) -> str:
    """Refang a defanged IOC"""
    ioc = ioc.replace("[.]", ".")
    ioc = ioc.replace("hxxp://", "http://")
    ioc = ioc.replace("hxxps://", "https://")
    return ioc


# ============== String Utilities ==============

def truncate(text: str, max_length: int, suffix: str = "...") -> str:
    """Truncate text to max length"""
    if len(text) <= max_length:
        return text
    return text[:max_length - len(suffix)] + suffix


def sanitize_string(text: str, allowed_chars: str = "") -> str:
    """Remove potentially dangerous characters from string"""
    # Remove null bytes and control characters
    text = re.sub(r"[\x00-\x1f\x7f-\x9f]", "", text)
    
    if allowed_chars:
        pattern = f"[^a-zA-Z0-9{re.escape(allowed_chars)}]"
        text = re.sub(pattern, "", text)
    
    return text


def slugify(text: str) -> str:
    """Convert text to URL-safe slug"""
    text = text.lower()
    text = re.sub(r"[^\w\s-]", "", text)
    text = re.sub(r"[-\s]+", "-", text)
    return text.strip("-")


def mask_sensitive(text: str, visible_chars: int = 4) -> str:
    """Mask sensitive data, showing only last few characters"""
    if len(text) <= visible_chars:
        return "*" * len(text)
    return "*" * (len(text) - visible_chars) + text[-visible_chars:]


# ============== Data Utilities ==============

def deep_get(data: Dict, path: str, default: Any = None) -> Any:
    """Get nested value from dictionary using dot notation"""
    keys = path.split(".")
    current = data
    
    for key in keys:
        if isinstance(current, dict):
            current = current.get(key)
        elif isinstance(current, list) and key.isdigit():
            try:
                current = current[int(key)]
            except (IndexError, TypeError):
                return default
        else:
            return default
        
        if current is None:
            return default
    
    return current


def deep_set(data: Dict, path: str, value: Any) -> Dict:
    """Set nested value in dictionary using dot notation"""
    keys = path.split(".")
    current = data
    
    for key in keys[:-1]:
        if key not in current:
            current[key] = {}
        current = current[key]
    
    current[keys[-1]] = value
    return data


def flatten_dict(data: Dict, prefix: str = "", separator: str = ".") -> Dict:
    """Flatten nested dictionary"""
    result = {}
    
    for key, value in data.items():
        new_key = f"{prefix}{separator}{key}" if prefix else key
        
        if isinstance(value, dict):
            result.update(flatten_dict(value, new_key, separator))
        else:
            result[new_key] = value
    
    return result


def chunk_list(items: List[T], chunk_size: int) -> List[List[T]]:
    """Split list into chunks"""
    return [items[i:i + chunk_size] for i in range(0, len(items), chunk_size)]


def deduplicate(items: List[T], key: Callable[[T], Any] = None) -> List[T]:
    """Remove duplicates while preserving order"""
    seen = set()
    result = []
    
    for item in items:
        item_key = key(item) if key else item
        if item_key not in seen:
            seen.add(item_key)
            result.append(item)
    
    return result


# ============== Async Utilities ==============

async def gather_with_concurrency(
    tasks: List[Callable],
    max_concurrent: int = 10,
    return_exceptions: bool = True
) -> List[Any]:
    """Run async tasks with limited concurrency"""
    semaphore = asyncio.Semaphore(max_concurrent)
    
    async def bounded_task(task):
        async with semaphore:
            return await task()
    
    return await asyncio.gather(
        *[bounded_task(task) for task in tasks],
        return_exceptions=return_exceptions
    )


async def retry_async(
    func: Callable,
    max_retries: int = 3,
    delay: float = 1.0,
    backoff: float = 2.0,
    exceptions: tuple = (Exception,)
) -> Any:
    """Retry async function with exponential backoff"""
    last_exception = None
    
    for attempt in range(max_retries):
        try:
            return await func()
        except exceptions as e:
            last_exception = e
            if attempt < max_retries - 1:
                await asyncio.sleep(delay * (backoff ** attempt))
    
    raise last_exception


def run_sync(coro):
    """Run async function synchronously"""
    loop = asyncio.get_event_loop()
    return loop.run_until_complete(coro)


# ============== Encoding Utilities ==============

def base64_encode(data: Union[str, bytes]) -> str:
    """Encode data to base64"""
    if isinstance(data, str):
        data = data.encode("utf-8")
    return base64.b64encode(data).decode("utf-8")


def base64_decode(data: str) -> bytes:
    """Decode base64 data"""
    return base64.b64decode(data)


def json_serialize(obj: Any, indent: int = None) -> str:
    """Serialize object to JSON with datetime handling"""
    def default(o):
        if isinstance(o, datetime):
            return o.isoformat()
        if isinstance(o, Enum):
            return o.value
        if hasattr(o, "__dict__"):
            return o.__dict__
        raise TypeError(f"Object of type {type(o)} is not JSON serializable")
    
    return json.dumps(obj, default=default, indent=indent)


def json_deserialize(data: str) -> Any:
    """Deserialize JSON string"""
    return json.loads(data)


# ============== Validation Utilities ==============

def is_valid_email(email: str) -> bool:
    """Validate email format"""
    pattern = r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$"
    return bool(re.match(pattern, email))


def is_valid_uuid(value: str) -> bool:
    """Validate UUID format"""
    try:
        uuid.UUID(value)
        return True
    except ValueError:
        return False


def is_valid_hash(value: str, algorithm: str = "sha256") -> bool:
    """Validate hash format"""
    lengths = {
        "md5": 32,
        "sha1": 40,
        "sha256": 64,
        "sha512": 128
    }
    
    expected_length = lengths.get(algorithm.lower())
    if not expected_length:
        return False
    
    return bool(re.match(f"^[a-fA-F0-9]{{{expected_length}}}$", value))


# ============== Security Utilities ==============

def constant_time_compare(a: str, b: str) -> bool:
    """Compare strings in constant time to prevent timing attacks"""
    return hmac.compare_digest(a, b)


def sanitize_filename(filename: str) -> str:
    """Sanitize filename to prevent path traversal"""
    # Remove path separators
    filename = filename.replace("/", "_").replace("\\", "_")
    # Remove null bytes
    filename = filename.replace("\x00", "")
    # Remove leading dots
    filename = filename.lstrip(".")
    # Limit length
    if len(filename) > 255:
        name, ext = filename.rsplit(".", 1) if "." in filename else (filename, "")
        filename = name[:255 - len(ext) - 1] + "." + ext if ext else name[:255]
    
    return filename or "unnamed"


# ============== Decorators ==============

def memoize(func: Callable) -> Callable:
    """Simple memoization decorator"""
    cache = {}
    
    @wraps(func)
    def wrapper(*args, **kwargs):
        key = (args, tuple(sorted(kwargs.items())))
        if key not in cache:
            cache[key] = func(*args, **kwargs)
        return cache[key]
    
    wrapper.cache_clear = lambda: cache.clear()
    return wrapper


def debounce(wait_seconds: float):
    """Debounce decorator - only execute after wait period"""
    def decorator(func: Callable):
        last_called = [0.0]
        
        @wraps(func)
        def wrapper(*args, **kwargs):
            now = datetime.utcnow().timestamp()
            if now - last_called[0] >= wait_seconds:
                last_called[0] = now
                return func(*args, **kwargs)
            return None
        
        return wrapper
    return decorator


def rate_limit(max_calls: int, period_seconds: float):
    """Rate limiting decorator"""
    calls = []
    
    def decorator(func: Callable):
        @wraps(func)
        def wrapper(*args, **kwargs):
            now = datetime.utcnow().timestamp()
            
            # Remove old calls
            while calls and calls[0] < now - period_seconds:
                calls.pop(0)
            
            if len(calls) >= max_calls:
                raise Exception(f"Rate limit exceeded: {max_calls} calls per {period_seconds}s")
            
            calls.append(now)
            return func(*args, **kwargs)
        
        return wrapper
    return decorator
