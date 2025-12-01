"""
API Routers Package
Contains all FastAPI routers for different endpoint categories
"""

from .auth_endpoints import auth_router
from .settings_api import router as settings_router
from .statistics_api import router as statistics_router
from .analyzers_api import router as analyzers_router
from .retrain_api import router as retrain_router
from .integrations_api import router as integrations_router

__all__ = [
    "auth_router",
    "settings_router",
    "statistics_router",
    "analyzers_router",
    "retrain_router",
    "integrations_router",
]
