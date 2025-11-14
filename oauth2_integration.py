#!/usr/bin/env python3
"""
OAuth2 Integration Module
Implements OAuth2 authentication for Google, GitHub, and Microsoft
"""

import os
import logging
import secrets
import httpx
from typing import Dict, Any, Optional
from datetime import datetime, timedelta
from urllib.parse import urlencode

from database import get_db
from auth import create_user, get_user, create_access_token

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Database instance
db = get_db()


# ============================================================================
# OAUTH2 PROVIDER CONFIGURATIONS
# ============================================================================

class OAuth2Config:
    """OAuth2 provider configurations"""

    GOOGLE = {
        "authorization_url": "https://accounts.google.com/o/oauth2/v2/auth",
        "token_url": "https://oauth2.googleapis.com/token",
        "userinfo_url": "https://www.googleapis.com/oauth2/v2/userinfo",
        "scopes": ["openid", "email", "profile"],
        "user_mapping": {
            "email": "email",
            "username": "email",
            "full_name": "name"
        }
    }

    GITHUB = {
        "authorization_url": "https://github.com/login/oauth/authorize",
        "token_url": "https://github.com/login/oauth/access_token",
        "userinfo_url": "https://api.github.com/user",
        "scopes": ["user:email", "read:user"],
        "user_mapping": {
            "email": "email",
            "username": "login",
            "full_name": "name"
        }
    }

    MICROSOFT = {
        "authorization_url": "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
        "token_url": "https://login.microsoftonline.com/common/oauth2/v2.0/token",
        "userinfo_url": "https://graph.microsoft.com/v1.0/me",
        "scopes": ["openid", "email", "profile"],
        "user_mapping": {
            "email": "mail",
            "username": "userPrincipalName",
            "full_name": "displayName"
        }
    }


# ============================================================================
# OAUTH2 STATE MANAGEMENT
# ============================================================================

# In-memory state storage (use Redis in production)
oauth_states = {}


def generate_state() -> str:
    """Generate secure random state for CSRF protection"""
    return secrets.token_urlsafe(32)


def save_state(state: str, provider: str, redirect_uri: str):
    """Save OAuth2 state with expiration"""
    oauth_states[state] = {
        "provider": provider,
        "redirect_uri": redirect_uri,
        "expires_at": datetime.now() + timedelta(minutes=10)
    }


def validate_state(state: str) -> Optional[Dict[str, Any]]:
    """Validate OAuth2 state and return data if valid"""
    if state not in oauth_states:
        return None

    state_data = oauth_states[state]

    # Check expiration
    if datetime.now() > state_data["expires_at"]:
        del oauth_states[state]
        return None

    # Remove used state
    del oauth_states[state]
    return state_data


# ============================================================================
# OAUTH2 CLIENT CLASS
# ============================================================================

class OAuth2Client:
    """OAuth2 client for provider integration"""

    def __init__(self, provider_name: str):
        """Initialize OAuth2 client for specific provider"""
        self.provider_name = provider_name.lower()
        self.load_config()

    def load_config(self):
        """Load provider configuration from database"""
        try:
            result = db.execute_query("""
                SELECT * FROM oauth2_providers
                WHERE provider_name = %s AND enabled = TRUE
            """, (self.provider_name,), fetch_one=True)

            if not result:
                raise ValueError(f"OAuth2 provider '{self.provider_name}' not found or disabled")

            self.client_id = result['client_id']
            self.client_secret = result['client_secret']
            self.redirect_uri = result['redirect_uri']
            self.scopes = result.get('scopes', [])
            self.default_role = result.get('default_role', 'analyst')

            # Get provider-specific config
            if self.provider_name == 'google':
                self.config = OAuth2Config.GOOGLE
            elif self.provider_name == 'github':
                self.config = OAuth2Config.GITHUB
            elif self.provider_name == 'microsoft':
                self.config = OAuth2Config.MICROSOFT
            else:
                raise ValueError(f"Unsupported OAuth2 provider: {self.provider_name}")

            logger.info(f"✅ OAuth2 client initialized: {self.provider_name}")

        except Exception as e:
            logger.error(f"❌ Error loading OAuth2 config for {self.provider_name}: {e}")
            raise

    def get_authorization_url(self) -> tuple[str, str]:
        """
        Generate OAuth2 authorization URL

        Returns:
            Tuple of (authorization_url, state)
        """
        # Generate and save state
        state = generate_state()
        save_state(state, self.provider_name, self.redirect_uri)

        # Build authorization URL
        params = {
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "response_type": "code",
            "scope": " ".join(self.scopes or self.config["scopes"]),
            "state": state,
        }

        # GitHub needs specific scope format
        if self.provider_name == 'github':
            params["scope"] = ",".join(self.scopes or self.config["scopes"])

        authorization_url = f"{self.config['authorization_url']}?{urlencode(params)}"

        return authorization_url, state

    async def exchange_code_for_token(self, code: str) -> Dict[str, Any]:
        """
        Exchange authorization code for access token

        Args:
            code: Authorization code from provider

        Returns:
            Token response dictionary
        """
        try:
            async with httpx.AsyncClient() as client:
                data = {
                    "client_id": self.client_id,
                    "client_secret": self.client_secret,
                    "code": code,
                    "redirect_uri": self.redirect_uri,
                    "grant_type": "authorization_code"
                }

                headers = {"Accept": "application/json"}

                response = await client.post(
                    self.config["token_url"],
                    data=data,
                    headers=headers,
                    timeout=30
                )

                if response.status_code != 200:
                    raise Exception(f"Token exchange failed: {response.text}")

                token_data = response.json()

                logger.info(f"✅ Token exchanged for {self.provider_name}")
                return token_data

        except Exception as e:
            logger.error(f"❌ Token exchange error for {self.provider_name}: {e}")
            raise

    async def get_user_info(self, access_token: str) -> Dict[str, Any]:
        """
        Get user information from OAuth2 provider

        Args:
            access_token: OAuth2 access token

        Returns:
            User information dictionary
        """
        try:
            async with httpx.AsyncClient() as client:
                headers = {
                    "Authorization": f"Bearer {access_token}",
                    "Accept": "application/json"
                }

                response = await client.get(
                    self.config["userinfo_url"],
                    headers=headers,
                    timeout=30
                )

                if response.status_code != 200:
                    raise Exception(f"User info fetch failed: {response.text}")

                user_data = response.json()

                # GitHub email might need separate call
                if self.provider_name == 'github' and not user_data.get('email'):
                    user_data['email'] = await self._get_github_email(access_token)

                logger.info(f"✅ User info fetched for {self.provider_name}")
                return user_data

        except Exception as e:
            logger.error(f"❌ User info fetch error for {self.provider_name}: {e}")
            raise

    async def _get_github_email(self, access_token: str) -> Optional[str]:
        """Get primary email from GitHub (requires separate API call)"""
        try:
            async with httpx.AsyncClient() as client:
                headers = {
                    "Authorization": f"Bearer {access_token}",
                    "Accept": "application/json"
                }

                response = await client.get(
                    "https://api.github.com/user/emails",
                    headers=headers,
                    timeout=30
                )

                if response.status_code == 200:
                    emails = response.json()
                    # Find primary email
                    for email_obj in emails:
                        if email_obj.get('primary'):
                            return email_obj.get('email')
                    # Fallback to first email
                    if emails:
                        return emails[0].get('email')

        except Exception as e:
            logger.error(f"Error fetching GitHub email: {e}")

        return None

    def map_user_data(self, provider_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Map provider user data to NDR user format

        Args:
            provider_data: User data from OAuth2 provider

        Returns:
            Mapped user data
        """
        mapping = self.config["user_mapping"]

        mapped_data = {
            "email": provider_data.get(mapping["email"]),
            "username": provider_data.get(mapping["username"]),
            "full_name": provider_data.get(mapping.get("full_name", "name")),
            "oauth_provider": self.provider_name,
            "oauth_sub": provider_data.get("id") or provider_data.get("sub"),
            "avatar_url": provider_data.get("picture") or provider_data.get("avatar_url")
        }

        return mapped_data

    async def authenticate(self, code: str, state: str) -> Dict[str, Any]:
        """
        Complete OAuth2 authentication flow

        Args:
            code: Authorization code
            state: State parameter for CSRF protection

        Returns:
            Authentication result with JWT token
        """
        try:
            # Validate state
            state_data = validate_state(state)
            if not state_data:
                raise Exception("Invalid or expired state")

            # Exchange code for token
            token_data = await self.exchange_code_for_token(code)
            access_token = token_data.get("access_token")

            if not access_token:
                raise Exception("No access token in response")

            # Get user info
            provider_user_data = await self.get_user_info(access_token)

            # Map to NDR user format
            user_data = self.map_user_data(provider_user_data)

            # Check if user exists
            existing_user = get_user(user_data["email"])

            if existing_user:
                # User exists, just login
                ndr_user = existing_user
                logger.info(f"✅ Existing user logged in via OAuth2: {user_data['email']}")
            else:
                # Create new user
                ndr_user = create_user(
                    username=user_data["email"],
                    email=user_data["email"],
                    password=secrets.token_urlsafe(32),  # Random password (not used)
                    role=self.default_role
                )

                if not ndr_user:
                    raise Exception("Failed to create user")

                logger.info(f"✅ New user created via OAuth2: {user_data['email']}")

            # Create JWT token
            jwt_token = create_access_token(
                data={"sub": ndr_user.username, "role": ndr_user.role}
            )

            return {
                "success": True,
                "access_token": jwt_token,
                "token_type": "bearer",
                "user": {
                    "user_id": ndr_user.id,
                    "username": ndr_user.username,
                    "email": ndr_user.email,
                    "role": ndr_user.role,
                    "oauth_provider": self.provider_name
                }
            }

        except Exception as e:
            logger.error(f"❌ OAuth2 authentication error: {e}")
            raise


# ============================================================================
# HELPER FUNCTIONS
# ============================================================================

def get_oauth_client(provider: str) -> OAuth2Client:
    """Get OAuth2 client for provider"""
    return OAuth2Client(provider)


async def oauth_login(provider: str, code: str, state: str) -> Dict[str, Any]:
    """Complete OAuth2 login flow"""
    client = get_oauth_client(provider)
    return await client.authenticate(code, state)


def get_authorization_url(provider: str) -> tuple[str, str]:
    """Get OAuth2 authorization URL for provider"""
    client = get_oauth_client(provider)
    return client.get_authorization_url()
