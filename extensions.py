from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

# Shared extension instance keeps rate limiting centralized and easy to audit.
limiter = Limiter(
    key_func=get_remote_address,
    default_limits=[],
    storage_uri="memory://",
)
