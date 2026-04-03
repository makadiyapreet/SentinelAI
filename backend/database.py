"""
SentinelAI Database Module

Database connection, session management, and migrations.
"""

import logging
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from config import Settings, get_settings
from models import Base

logger = logging.getLogger("sentinelai.database")

# Global engine and session factory
_engine = None
_async_session_factory = None


def get_engine(settings: Settings = None):
    """
    Get or create the database engine.
    
    Args:
        settings: Application settings
        
    Returns:
        AsyncEngine instance
    """
    global _engine
    
    if _engine is None:
        if settings is None:
            settings = get_settings()
        
        _engine = create_async_engine(
            settings.database_url,
            echo=settings.debug,
            pool_size=settings.db_pool_size,
            max_overflow=settings.db_max_overflow,
            pool_pre_ping=True,
        )
        logger.info(f"Database engine created: {settings.database_url.split('@')[1] if '@' in settings.database_url else 'local'}")
    
    return _engine


def get_session_factory(settings: Settings = None) -> async_sessionmaker[AsyncSession]:
    """
    Get or create the session factory.
    
    Args:
        settings: Application settings
        
    Returns:
        Session factory
    """
    global _async_session_factory
    
    if _async_session_factory is None:
        engine = get_engine(settings)
        _async_session_factory = async_sessionmaker(
            engine,
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
        )
    
    return _async_session_factory


@asynccontextmanager
async def get_db_session() -> AsyncGenerator[AsyncSession, None]:
    """
    Async context manager for database sessions.
    
    Usage:
        async with get_db_session() as session:
            result = await session.execute(query)
    
    Yields:
        AsyncSession instance
    """
    session_factory = get_session_factory()
    session = session_factory()
    
    try:
        yield session
        await session.commit()
    except Exception:
        await session.rollback()
        raise
    finally:
        await session.close()


async def init_db():
    """
    Initialize database tables.
    
    Creates all tables defined in models.py if they don't exist.
    """
    engine = get_engine()
    
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    
    logger.info("Database tables initialized")


async def close_db():
    """Close database connections."""
    global _engine, _async_session_factory
    
    if _engine:
        await _engine.dispose()
        _engine = None
        _async_session_factory = None
        logger.info("Database connections closed")


# Dependency for FastAPI
async def get_session() -> AsyncGenerator[AsyncSession, None]:
    """
    FastAPI dependency for database sessions.
    
    Usage:
        @app.get("/items")
        async def get_items(db: AsyncSession = Depends(get_session)):
            ...
    """
    async with get_db_session() as session:
        yield session
