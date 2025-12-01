#!/usr/bin/env python3
"""
Authentication endpoints for API server
Add these to your main API server
"""

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm
from datetime import timedelta

from api.dependencies.auth import (
    authenticate_user, create_access_token, get_current_active_user,
    create_user, User, Token, RegisterRequest, LoginRequest,
    ACCESS_TOKEN_EXPIRE_MINUTES, RolePermissions
)

# Create router
auth_router = APIRouter(prefix="/api/v1/auth", tags=["Authentication"])


@auth_router.post("/login", response_model=Token)
async def login(form_data: OAuth2PasswordRequestForm = Depends()):
    """
    OAuth2 compatible token login
    Use username and password to get access token
    """
    user = authenticate_user(form_data.username, form_data.password)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Create access token
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": user.username, "role": user.role},
        expires_delta=access_token_expires
    )

    return Token(
        access_token=access_token,
        token_type="bearer",
        expires_in=ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user=User(
            id=user.id,
            username=user.username,
            email=user.email,
            role=user.role,
            is_active=user.is_active
        )
    )


@auth_router.post("/login/json", response_model=Token)
async def login_json(login_data: LoginRequest):
    """
    JSON-based login (alternative to OAuth2 form)
    """
    user = authenticate_user(login_data.username, login_data.password)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
        )

    # Create access token
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": user.username, "role": user.role},
        expires_delta=access_token_expires
    )

    return Token(
        access_token=access_token,
        token_type="bearer",
        expires_in=ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user=User(
            id=user.id,
            username=user.username,
            email=user.email,
            role=user.role,
            is_active=user.is_active
        )
    )


@auth_router.post("/register", response_model=User)
async def register(register_data: RegisterRequest):
    """
    Register a new user
    """
    # Check if user already exists
    from api.dependencies.auth import get_user
    existing_user = get_user(register_data.username)
    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username already registered"
        )

    # Create user
    new_user = create_user(
        username=register_data.username,
        email=register_data.email,
        password=register_data.password,
        role=register_data.role
    )

    if not new_user:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to create user"
        )

    return new_user


@auth_router.get("/me", response_model=User)
async def get_current_user_info(current_user: User = Depends(get_current_active_user)):
    """
    Get current authenticated user information
    """
    return current_user


@auth_router.get("/permissions")
async def get_user_permissions(current_user: User = Depends(get_current_active_user)):
    """
    Get permissions for current user based on role
    """
    permissions = RolePermissions.get_permissions(current_user.role)
    return {
        "user": current_user.username,
        "role": current_user.role,
        "permissions": permissions
    }


@auth_router.post("/logout")
async def logout(current_user: User = Depends(get_current_active_user)):
    """
    Logout (invalidate token)
    Note: JWT tokens can't be invalidated server-side without additional infrastructure
    This endpoint is here for completeness - client should discard the token
    """
    # In a production system, you would:
    # 1. Add token to a blacklist/revocation list
    # 2. Or use shorter-lived tokens with refresh tokens
    # 3. Or use session-based auth instead of JWT

    return {"message": "Logged out successfully", "username": current_user.username}


# OAuth2 endpoints (FULLY IMPLEMENTED)
@auth_router.get("/oauth/{provider}/authorize")
async def oauth_authorize(provider: str):
    """
    OAuth2 authorization endpoint
    Redirect to provider's authorization URL

    Supported providers: google, github, microsoft
    """
    try:
        from oauth2_integration import get_authorization_url
        from fastapi.responses import RedirectResponse

        authorization_url, state = get_authorization_url(provider)

        # Redirect to provider's authorization page
        return RedirectResponse(url=authorization_url)

    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"OAuth2 authorization error: {str(e)}"
        )


@auth_router.get("/oauth/{provider}/callback")
async def oauth_callback(provider: str, code: str, state: str):
    """
    OAuth2 callback endpoint
    Exchange authorization code for access token and create user session

    Query Parameters:
    - code: Authorization code from provider
    - state: State parameter for CSRF protection
    """
    try:
        from oauth2_integration import oauth_login

        # Complete OAuth2 authentication
        result = await oauth_login(provider, code, state)

        if not result.get("success"):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="OAuth2 authentication failed"
            )

        return {
            "access_token": result["access_token"],
            "token_type": "bearer",
            "user": result["user"]
        }

    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"OAuth2 callback error: {str(e)}"
        )


# SAML endpoints (FULLY IMPLEMENTED)
@auth_router.get("/saml/login")
async def saml_sso_login(relay_state: str = None):
    """
    SAML SSO login
    Redirect to SAML IdP for authentication

    Query Parameters:
    - relay_state: Optional return URL after authentication
    """
    try:
        from saml_integration import get_saml_sso_url
        from fastapi.responses import RedirectResponse
        from fastapi import Request

        # Get SAML SSO URL
        sso_url = get_saml_sso_url(relay_state=relay_state, http_host="localhost:8000")

        # Redirect to IdP
        return RedirectResponse(url=sso_url)

    except ImportError:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="SAML not available. Install python3-saml: pip install python3-saml"
        )
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"SAML SSO error: {str(e)}"
        )


@auth_router.post("/saml/acs")
async def saml_assertion_consumer_service(SAMLResponse: str, RelayState: str = None):
    """
    SAML Assertion Consumer Service
    Handle SAML response from IdP and create user session

    Form Parameters:
    - SAMLResponse: Base64-encoded SAML response from IdP
    - RelayState: Optional relay state parameter
    """
    try:
        from saml_integration import saml_login

        # Complete SAML authentication
        result = await saml_login(
            saml_response=SAMLResponse,
            http_host="localhost:8000",
            relay_state=RelayState
        )

        if not result.get("success"):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="SAML authentication failed"
            )

        return {
            "access_token": result["access_token"],
            "token_type": "bearer",
            "user": result["user"],
            "relay_state": result.get("relay_state")
        }

    except ImportError:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="SAML not available. Install python3-saml: pip install python3-saml"
        )
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"SAML ACS error: {str(e)}"
        )


@auth_router.get("/saml/metadata")
async def saml_metadata():
    """
    SAML Service Provider Metadata
    Returns SP metadata XML for IdP configuration
    """
    try:
        from saml_integration import get_saml_client

        client = get_saml_client()
        request_data = client.prepare_request_data(
            http_host="localhost:8000",
            script_name="/api/v1/auth",
            get_data={},
            post_data={}
        )

        settings = client.get_saml_settings(request_data)

        from onelogin.saml2.settings import OneLogin_Saml2_Settings
        saml_settings = OneLogin_Saml2_Settings(settings)
        metadata = saml_settings.get_sp_metadata()

        from fastapi.responses import Response
        return Response(content=metadata, media_type="application/xml")

    except ImportError:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="SAML not available. Install python3-saml: pip install python3-saml"
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"SAML metadata error: {str(e)}"
        )
