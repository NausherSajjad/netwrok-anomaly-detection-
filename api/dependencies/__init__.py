"""
API Dependencies Package
Contains authentication, authorization, and other shared dependencies
"""

from .auth import (
    get_current_user,
    get_current_active_user,
    require_role,
    require_permission,
    User,
    Token,
)

__all__ = [
    "get_current_user",
    "get_current_active_user",
    "require_role",
    "require_permission",
    "User",
    "Token",
]
