#!/usr/bin/env python3
"""
Authentication and Authorization Module
Supports JWT, OAuth2, SAML for enterprise integration
"""

import os
import logging
from datetime import datetime, timedelta
from typing import Optional, List, Dict, Any
from jose import JWTError, jwt
from passlib.context import CryptContext
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials, OAuth2PasswordBearer
from pydantic import BaseModel
import hashlib

from database import get_db

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Security configuration
SECRET_KEY = os.getenv("JWT_SECRET_KEY", "your-secret-key-change-in-production")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60 * 24  # 24 hours

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
security_bearer = HTTPBearer()
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="api/v1/auth/login")

# Database
db = get_db()


# ============================================================================
# MODELS
# ============================================================================

class User(BaseModel):
    id: str
    username: str
    email: str
    role: str
    is_active: bool = True


class UserInDB(User):
    hashed_password: str


class Token(BaseModel):
    access_token: str
    token_type: str
    expires_in: int
    user: User


class TokenData(BaseModel):
    username: Optional[str] = None
    role: Optional[str] = None


class LoginRequest(BaseModel):
    username: str
    password: str


class RegisterRequest(BaseModel):
    username: str
    email: str
    password: str
    role: str = "analyst"  # Default role


class RolePermissions:
    """Define role-based permissions"""

    ADMIN = {
        "can_view_anomalies": True,
        "can_mark_false_positive": True,
        "can_modify_settings": True,
        "can_manage_users": True,
        "can_trigger_training": True,
        "can_manage_whitelist": True,
        "can_export_data": True
    }

    ANALYST = {
        "can_view_anomalies": True,
        "can_mark_false_positive": True,
        "can_modify_settings": False,
        "can_manage_users": False,
        "can_trigger_training": False,
        "can_manage_whitelist": False,
        "can_export_data": True
    }

    VIEWER = {
        "can_view_anomalies": True,
        "can_mark_false_positive": False,
        "can_modify_settings": False,
        "can_manage_users": False,
        "can_trigger_training": False,
        "can_manage_whitelist": False,
        "can_export_data": False
    }

    @classmethod
    def get_permissions(cls, role: str) -> Dict[str, bool]:
        """Get permissions for a role"""
        role_upper = role.upper()
        if hasattr(cls, role_upper):
            return getattr(cls, role_upper)
        return cls.VIEWER  # Default to viewer permissions


# ============================================================================
# PASSWORD HASHING
# ============================================================================

def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a password against its hash"""
    return pwd_context.verify(plain_password, hashed_password)


def get_password_hash(password: str) -> str:
    """Hash a password"""
    return pwd_context.hash(password)


# ============================================================================
# JWT TOKEN MANAGEMENT
# ============================================================================

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    """Create JWT access token"""
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)

    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt


def decode_access_token(token: str) -> Optional[TokenData]:
    """Decode and validate JWT token"""
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        role: str = payload.get("role")

        if username is None:
            return None

        return TokenData(username=username, role=role)
    except JWTError as e:
        logger.error(f"JWT decode error: {e}")
        return None


# ============================================================================
# USER MANAGEMENT
# ============================================================================

def get_user(username: str) -> Optional[UserInDB]:
    """Get user from database"""
    try:
        result = db.execute_query("""
            SELECT id, username, email, role, password_hash as hashed_password, is_active
            FROM users
            WHERE username = %s
        """, (username,), fetch_one=True)

        if result:
            # Convert UUID to string for Pydantic model
            user_data = dict(result)
            user_data['id'] = str(user_data['id'])
            return UserInDB(**user_data)
        return None
    except Exception as e:
        logger.error(f"Error getting user: {e}")
        return None


def create_user(username: str, email: str, password: str, role: str = "analyst") -> Optional[User]:
    """Create a new user"""
    try:
        # Truncate password to 72 bytes for bcrypt
        if len(password.encode('utf-8')) > 72:
            password = password.encode('utf-8')[:72].decode('utf-8', errors='ignore')

        hashed_password = get_password_hash(password)

        result = db.execute_query("""
            INSERT INTO users (username, email, password_hash, role, is_active, created_at)
            VALUES (%s, %s, %s, %s, TRUE, CURRENT_TIMESTAMP)
            RETURNING id, username, email, role, is_active
        """, (username, email, hashed_password, role), fetch_one=True)

        if result:
            logger.info(f"✅ User created in DB: {username} (role: {role})")
            logger.info(f"Raw result from DB: {result}")
            logger.info(f"Result type: {type(result)}")

            # Convert UUID to string for Pydantic model
            user_data = dict(result)
            logger.info(f"Converted to dict: {user_data}")
            user_data['id'] = str(user_data['id'])
            logger.info(f"After UUID conversion: {user_data}")

            user_obj = User(**user_data)
            logger.info(f"User object created successfully: {user_obj}")
            return user_obj
        else:
            logger.error("No result returned from INSERT query")
            return None
    except Exception as e:
        logger.error(f"❌ Error creating user: {e}")
        import traceback
        logger.error(f"Full traceback: {traceback.format_exc()}")
        return None


def authenticate_user(username: str, password: str) -> Optional[UserInDB]:
    """Authenticate user with username and password"""
    user = get_user(username)
    if not user:
        return None
    if not verify_password(password, user.hashed_password):
        return None
    if not user.is_active:
        return None
    return user


# ============================================================================
# AUTHENTICATION DEPENDENCIES
# ============================================================================

async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security_bearer)
) -> User:
    """Get current authenticated user from JWT token"""
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )

    token = credentials.credentials
    token_data = decode_access_token(token)

    if token_data is None or token_data.username is None:
        raise credentials_exception

    user = get_user(username=token_data.username)
    if user is None:
        raise credentials_exception

    return User(
        id=user.id,
        username=user.username,
        email=user.email,
        role=user.role,
        is_active=user.is_active
    )


async def get_current_active_user(current_user: User = Depends(get_current_user)) -> User:
    """Get current active user"""
    if not current_user.is_active:
        raise HTTPException(status_code=400, detail="Inactive user")
    return current_user


def require_role(required_role: str):
    """Dependency to require specific role"""
    async def role_checker(current_user: User = Depends(get_current_active_user)):
        if current_user.role != required_role and current_user.role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{required_role}' required"
            )
        return current_user
    return role_checker


def require_permission(permission: str):
    """Dependency to require specific permission"""
    async def permission_checker(current_user: User = Depends(get_current_active_user)):
        permissions = RolePermissions.get_permissions(current_user.role)
        if not permissions.get(permission, False):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission '{permission}' required"
            )
        return current_user
    return permission_checker


# ============================================================================
# OAUTH2 INTEGRATION (Placeholder - extend as needed)
# ============================================================================

class OAuth2Provider:
    """OAuth2 provider integration (Google, GitHub, etc.)"""

    def __init__(self, provider_name: str, client_id: str, client_secret: str):
        self.provider_name = provider_name
        self.client_id = client_id
        self.client_secret = client_secret
        logger.info(f"📱 OAuth2 provider initialized: {provider_name}")

    async def get_authorization_url(self, redirect_uri: str) -> str:
        """Get OAuth2 authorization URL"""
        # TODO: Implement provider-specific OAuth2 flow
        raise NotImplementedError("OAuth2 authorization not yet implemented")

    async def exchange_code_for_token(self, code: str, redirect_uri: str) -> Dict[str, Any]:
        """Exchange authorization code for access token"""
        # TODO: Implement token exchange
        raise NotImplementedError("OAuth2 token exchange not yet implemented")

    async def get_user_info(self, access_token: str) -> Dict[str, Any]:
        """Get user info from OAuth2 provider"""
        # TODO: Implement user info retrieval
        raise NotImplementedError("OAuth2 user info not yet implemented")


# ============================================================================
# SAML INTEGRATION (Placeholder - extend as needed)
# ============================================================================

class SAMLProvider:
    """SAML SSO integration"""

    def __init__(self, entity_id: str, sso_url: str, x509_cert: str):
        self.entity_id = entity_id
        self.sso_url = sso_url
        self.x509_cert = x509_cert
        logger.info(f"🔐 SAML provider initialized: {entity_id}")

    async def get_sso_url(self, relay_state: Optional[str] = None) -> str:
        """Get SAML SSO URL"""
        # TODO: Implement SAML SSO URL generation
        raise NotImplementedError("SAML SSO not yet implemented")

    async def validate_assertion(self, saml_response: str) -> Dict[str, Any]:
        """Validate SAML assertion"""
        # TODO: Implement SAML assertion validation
        raise NotImplementedError("SAML validation not yet implemented")


# ============================================================================
# INITIALIZATION
# ============================================================================

def init_default_users():
    """Initialize default admin user if not exists"""
    try:
        # Check if admin exists
        admin = get_user("admin")
        if not admin:
            # Create default admin
            create_user(
                username="admin",
                email="admin@ndr.local",
                password="admin123",  # Change this in production!
                role="admin"
            )
            logger.warning("⚠️  Default admin user created. Please change the password!")

        # Create default analyst if not exists
        analyst = get_user("analyst")
        if not analyst:
            create_user(
                username="analyst",
                email="analyst@ndr.local",
                password="analyst123",
                role="analyst"
            )
            logger.info("✅ Default analyst user created")

    except Exception as e:
        logger.error(f"Error initializing default users: {e}")


# Initialize on module load
try:
    init_default_users()
except Exception as e:
    logger.warning(f"Could not initialize default users: {e}")
