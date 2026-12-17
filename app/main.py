from contextlib import asynccontextmanager

from fastapi import FastAPI
from sqlalchemy import select

from .config import settings
from .database import Base, SessionLocal, engine
from .models import User
from .routers import auth, posts, users
from .security import hash_password


def seed_admin() -> None:
    if not (settings.admin_username and settings.admin_password):
        return
    with SessionLocal() as db:
        if db.scalar(select(User.id).where(User.username == settings.admin_username)):
            return
        db.add(
            User(
                username=settings.admin_username,
                email=settings.admin_email.lower(),
                hashed_password=hash_password(settings.admin_password),
                role="admin",
            )
        )
        db.commit()


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(engine)
    seed_admin()
    yield


app = FastAPI(title="Blog API", version="1.0.0", lifespan=lifespan)
app.include_router(auth.router)
app.include_router(users.router)
app.include_router(posts.router)


@app.get("/health", tags=["meta"])
def health():
    return {"status": "ok"}
