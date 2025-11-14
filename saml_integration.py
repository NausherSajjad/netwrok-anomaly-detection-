#!/usr/bin/env python3
"""
SAML SSO Integration Module
Implements SAML 2.0 authentication for enterprise SSO

Note: This implementation uses python3-saml library
Install: pip install python3-saml
"""

import os
import logging
import secrets
from typing import Dict, Any, Optional
from datetime import datetime, timedelta
from urllib.parse import urlparse

try:
    from onelogin.saml2.auth import OneLogin_Saml2_Auth
    from onelogin.saml2.settings import OneLogin_Saml2_Settings
    from onelogin.saml2.utils import OneLogin_Saml2_Utils
    SAML_AVAILABLE = True
except ImportError:
    SAML_AVAILABLE = False
    logging.warning("⚠️  python3-saml not installed. SAML SSO will not be available.")

from database import get_db
from auth import create_user, get_user, create_access_token

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Database instance
db = get_db()

# SAML state storage (use Redis in production)
saml_states = {}


# ============================================================================
# SAML STATE MANAGEMENT
# ============================================================================

def generate_saml_state() -> str:
    """Generate secure random state for SAML"""
    return secrets.token_urlsafe(32)


def save_saml_state(state: str, relay_state: Optional[str] = None):
    """Save SAML state"""
    saml_states[state] = {
        "relay_state": relay_state,
        "expires_at": datetime.now() + timedelta(minutes=10)
    }


def validate_saml_state(state: str) -> Optional[Dict[str, Any]]:
    """Validate SAML state"""
    if state not in saml_states:
        return None

    state_data = saml_states[state]

    # Check expiration
    if datetime.now() > state_data["expires_at"]:
        del saml_states[state]
        return None

    # Remove used state
    del saml_states[state]
    return state_data


# ============================================================================
# SAML CLIENT CLASS
# ============================================================================

class SAMLClient:
    """SAML SSO client for enterprise integration"""

    def __init__(self, provider_id: Optional[str] = None):
        """Initialize SAML client"""
        if not SAML_AVAILABLE:
            raise ImportError("python3-saml library not installed. Install with: pip install python3-saml")

        self.provider_id = provider_id
        self.load_config()

    def load_config(self):
        """Load SAML provider configuration from database"""
        try:
            query = """
                SELECT * FROM saml_providers
                WHERE enabled = TRUE
            """
            params = ()

            if self.provider_id:
                query += " AND id = %s::uuid"
                params = (self.provider_id,)
            else:
                query += " LIMIT 1"

            result = db.execute_query(query, params if params else None, fetch_one=True)

            if not result:
                raise ValueError("No enabled SAML provider found")

            self.provider_name = result['provider_name']
            self.entity_id = result['entity_id']
            self.sso_url = result['sso_url']
            self.slo_url = result.get('slo_url')
            self.x509_cert = result['x509_cert']
            self.acs_url = result['acs_url']
            self.attribute_mapping = result.get('attribute_mapping', {})
            self.default_role = result.get('default_role', 'analyst')

            logger.info(f"✅ SAML client initialized: {self.provider_name}")

        except Exception as e:
            logger.error(f"❌ Error loading SAML config: {e}")
            raise

    def get_saml_settings(self, request_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Generate SAML settings for OneLogin library

        Args:
            request_data: HTTP request data (url, query_string, etc.)

        Returns:
            SAML settings dictionary
        """
        # Parse ACS URL to get base URL
        parsed_acs = urlparse(self.acs_url)
        base_url = f"{parsed_acs.scheme}://{parsed_acs.netloc}"

        settings = {
            "strict": True,
            "debug": False,
            "sp": {
                "entityId": f"{base_url}/api/v1/auth/saml/metadata",
                "assertionConsumerService": {
                    "url": self.acs_url,
                    "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
                },
                "singleLogoutService": {
                    "url": f"{base_url}/api/v1/auth/saml/slo",
                    "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
                },
                "NameIDFormat": "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
                "x509cert": "",  # SP certificate (optional)
                "privateKey": ""  # SP private key (optional)
            },
            "idp": {
                "entityId": self.entity_id,
                "singleSignOnService": {
                    "url": self.sso_url,
                    "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
                },
                "singleLogoutService": {
                    "url": self.slo_url or self.sso_url,
                    "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
                },
                "x509cert": self.x509_cert
            },
            "security": {
                "nameIdEncrypted": False,
                "authnRequestsSigned": False,
                "logoutRequestSigned": False,
                "logoutResponseSigned": False,
                "signMetadata": False,
                "wantMessagesSigned": False,
                "wantAssertionsSigned": True,
                "wantAssertionsEncrypted": False,
                "wantNameIdEncrypted": False,
                "requestedAuthnContext": True,
                "requestedAuthnContextComparison": "exact",
                "metadataValidUntil": "",
                "metadataCacheDuration": ""
            }
        }

        return settings

    def prepare_request_data(self, http_host: str, script_name: str, get_data: Dict, post_data: Dict) -> Dict[str, Any]:
        """
        Prepare request data for OneLogin SAML library

        Args:
            http_host: HTTP host header
            script_name: Script name (e.g., /api/v1/auth)
            get_data: GET parameters
            post_data: POST parameters

        Returns:
            Request data dictionary
        """
        return {
            'https': 'on' if 'https' in http_host else 'off',
            'http_host': http_host,
            'script_name': script_name,
            'get_data': get_data,
            'post_data': post_data
        }

    def get_sso_url(self, relay_state: Optional[str] = None, http_host: str = "localhost", **kwargs) -> str:
        """
        Generate SAML SSO URL for redirecting user to IdP

        Args:
            relay_state: Optional relay state (return URL)
            http_host: HTTP host for request

        Returns:
            SAML SSO URL
        """
        try:
            # Generate state
            state = generate_saml_state()
            save_saml_state(state, relay_state)

            # Prepare request data
            request_data = self.prepare_request_data(
                http_host=http_host,
                script_name="/api/v1/auth",
                get_data={'RelayState': state},
                post_data={}
            )

            # Create SAML Auth object
            settings = self.get_saml_settings(request_data)
            auth = OneLogin_Saml2_Auth(request_data, settings)

            # Get SSO URL
            sso_url = auth.login(return_to=relay_state)

            logger.info(f"✅ SAML SSO URL generated")
            return sso_url

        except Exception as e:
            logger.error(f"❌ Error generating SAML SSO URL: {e}")
            raise

    async def validate_assertion(self, saml_response: str, http_host: str, relay_state: Optional[str] = None) -> Dict[str, Any]:
        """
        Validate SAML assertion and extract user information

        Args:
            saml_response: Base64-encoded SAML response
            http_host: HTTP host
            relay_state: Relay state parameter

        Returns:
            User information dictionary
        """
        try:
            # Prepare request data
            request_data = self.prepare_request_data(
                http_host=http_host,
                script_name="/api/v1/auth",
                get_data={},
                post_data={'SAMLResponse': saml_response, 'RelayState': relay_state or ''}
            )

            # Create SAML Auth object
            settings = self.get_saml_settings(request_data)
            auth = OneLogin_Saml2_Auth(request_data, settings)

            # Process SAML response
            auth.process_response()

            # Check for errors
            errors = auth.get_errors()
            if errors:
                error_reason = auth.get_last_error_reason()
                raise Exception(f"SAML validation failed: {error_reason}")

            # Check if authenticated
            if not auth.is_authenticated():
                raise Exception("SAML authentication failed")

            # Get user attributes
            attributes = auth.get_attributes()
            name_id = auth.get_nameid()

            # Map attributes to user data
            user_data = self.map_saml_attributes(attributes, name_id)

            logger.info(f"✅ SAML assertion validated for user: {user_data.get('email')}")
            return user_data

        except Exception as e:
            logger.error(f"❌ SAML validation error: {e}")
            raise

    def map_saml_attributes(self, attributes: Dict[str, Any], name_id: str) -> Dict[str, Any]:
        """
        Map SAML attributes to NDR user format

        Args:
            attributes: SAML attributes dictionary
            name_id: SAML NameID

        Returns:
            Mapped user data
        """
        # Default attribute mapping
        default_mapping = {
            "email": ["email", "mail", "emailAddress"],
            "username": ["username", "uid", "sAMAccountName"],
            "first_name": ["givenName", "firstName"],
            "last_name": ["sn", "surname", "lastName"],
            "full_name": ["displayName", "cn", "name"]
        }

        # Use custom mapping if provided, otherwise use default
        mapping = self.attribute_mapping or default_mapping

        def get_attribute_value(attr_names):
            """Get first available attribute value"""
            if isinstance(attr_names, str):
                attr_names = [attr_names]

            for attr_name in attr_names:
                if attr_name in attributes:
                    value = attributes[attr_name]
                    return value[0] if isinstance(value, list) else value
            return None

        # Map attributes
        email = get_attribute_value(mapping.get("email", [])) or name_id
        username = get_attribute_value(mapping.get("username", [])) or email
        first_name = get_attribute_value(mapping.get("first_name", []))
        last_name = get_attribute_value(mapping.get("last_name", []))
        full_name = get_attribute_value(mapping.get("full_name", [])) or f"{first_name} {last_name}".strip()

        return {
            "email": email,
            "username": username,
            "full_name": full_name,
            "first_name": first_name,
            "last_name": last_name,
            "saml_name_id": name_id,
            "saml_attributes": attributes
        }

    async def authenticate(self, saml_response: str, http_host: str, relay_state: Optional[str] = None) -> Dict[str, Any]:
        """
        Complete SAML authentication flow

        Args:
            saml_response: SAML response from IdP
            http_host: HTTP host
            relay_state: Relay state

        Returns:
            Authentication result with JWT token
        """
        try:
            # Validate SAML assertion
            user_data = await self.validate_assertion(saml_response, http_host, relay_state)

            # Check if user exists
            existing_user = get_user(user_data["email"])

            if existing_user:
                # User exists, just login
                ndr_user = existing_user
                logger.info(f"✅ Existing user logged in via SAML: {user_data['email']}")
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

                logger.info(f"✅ New user created via SAML: {user_data['email']}")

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
                    "auth_method": "saml"
                },
                "relay_state": relay_state
            }

        except Exception as e:
            logger.error(f"❌ SAML authentication error: {e}")
            raise


# ============================================================================
# HELPER FUNCTIONS
# ============================================================================

def get_saml_client(provider_id: Optional[str] = None) -> SAMLClient:
    """Get SAML client instance"""
    return SAMLClient(provider_id)


async def saml_login(saml_response: str, http_host: str, relay_state: Optional[str] = None) -> Dict[str, Any]:
    """Complete SAML login flow"""
    client = get_saml_client()
    return await client.authenticate(saml_response, http_host, relay_state)


def get_saml_sso_url(relay_state: Optional[str] = None, http_host: str = "localhost") -> str:
    """Get SAML SSO URL"""
    client = get_saml_client()
    return client.get_sso_url(relay_state, http_host)
