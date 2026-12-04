from fastapi import FastAPI, APIRouter, HTTPException, Depends, Query, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from dotenv import load_dotenv
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
import os
import logging
import asyncio
from pathlib import Path
from pydantic import BaseModel, Field, ConfigDict
from typing import Generic, List, Optional, TypeVar, Union
import uuid
import re
from datetime import datetime, timezone, timedelta
import jwt
from passlib.context import CryptContext
from datetime import datetime


ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

# MongoDB connection
mongo_url = os.environ['MONGO_URL']
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ['DB_NAME']]

# Security
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
security = HTTPBearer()
JWT_SECRET = os.environ.get('JWT_SECRET', 'default-secret-key')
ALGORITHM = "HS256"

# Create the main app without a prefix
app = FastAPI()

# Create a router with the /api prefix
api_router = APIRouter(prefix="/api")

# ============ Models ============

class AdminLogin(BaseModel):
    username: str
    password: str

class AdminChangePassword(BaseModel):
    current_password: str
    new_password: str

class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"

T = TypeVar("T")

class PaginatedResponse(BaseModel, Generic[T]):
    items: List[T]
    page: int
    limit: int
    total: int
    total_pages: int

class Show(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str
    description: Optional[str] = None
    poster_url: Optional[str] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class ShowCreate(BaseModel):
    name: str
    description: Optional[str] = None
    poster_url: Optional[str] = None

class Season(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    show_id: str
    season_number: int
    name: Optional[str] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class SeasonCreate(BaseModel):
    show_id: str
    season_number: int
    name: Optional[str] = None

class Episode(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    season_id: str
    show_id: str
    episode_number: int
    title: str
    description: Optional[str] = None
    video_url: str
    duration: Optional[float] = None  # in seconds
    thumbnail_url: Optional[str] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class EpisodeCreate(BaseModel):
    season_id: str
    show_id: str
    episode_number: int
    title: str
    description: Optional[str] = None
    video_url: str
    duration: Optional[float] = None
    thumbnail_url: Optional[str] = None

class Movie(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    show_id: str
    title: str
    description: Optional[str] = None
    video_url: str
    duration: Optional[float] = None  # in seconds
    thumbnail_url: Optional[str] = None
    poster_url: Optional[str] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

#now movie create model
class MovieCreate(BaseModel):
    show_id: Optional[str] = None  # now optional
    title: str                     # still required
    description: Optional[str] = None
    video_url: str
    duration: Optional[float] = None
    thumbnail_url: Optional[str] = None
    poster_url: Optional[str] = None


class WatchProgress(BaseModel):
    model_config = ConfigDict(extra="ignore")
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    user_session: str  # For non-logged users, use browser fingerprint or random ID
    episode_id: str
    progress: float  # seconds
    last_watched: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class WatchProgressUpdate(BaseModel):
    user_session: str
    episode_id: str
    progress: float

DEFAULT_PAGE_SIZE = 20
MAX_PAGE_SIZE = 100

async def list_collection(
    collection,
    query: dict,
    page: Optional[int],
    limit: Optional[int],
    search: Optional[str] = None,
    search_field: Optional[str] = None,
):
    if search and search_field:
        query = {
            **query,
            search_field: {"$regex": re.escape(search.strip()), "$options": "i"},
        }

    if page is None and limit is None:
        return await collection.find(query, {"_id": 0}).to_list(100000)

    page = page or 1
    limit = limit or DEFAULT_PAGE_SIZE
    total = await collection.count_documents(query)
    items = await (
        collection.find(query, {"_id": 0})
        .sort("id", 1)
        .skip((page - 1) * limit)
        .limit(limit)
        .to_list(length=limit)
    )
    return {
        "items": items,
        "page": page,
        "limit": limit,
        "total": total,
        "total_pages": (total + limit - 1) // limit,
    }

def combine_query_filters(query: dict, search_filters: list[dict]) -> dict:
    if not search_filters:
        return query
    search_query = {"$or": search_filters}
    if not query:
        return search_query
    return {"$and": [query, search_query]}

async def matching_show_ids(search: Optional[str]) -> list[str]:
    if not search or not search.strip():
        return []
    cursor = db.shows.find(
        {"name": {"$regex": re.escape(search.strip()), "$options": "i"}},
        {"_id": 0, "id": 1},
    )
    return [show["id"] for show in await cursor.to_list(100000)]

def normalize_created_at(result):
    items = result["items"] if isinstance(result, dict) else result
    for item in items:
        if isinstance(item.get("created_at"), str):
            item["created_at"] = datetime.fromisoformat(item["created_at"])
    return result

def catalog_source_indices(start: int, end: int, show_total: int, movie_total: int):
    show_indices = []
    movie_indices = []
    paired_count = min(show_total, movie_total)

    for catalog_index in range(start, end):
        if catalog_index < paired_count * 2:
            source_index = catalog_index // 2
            if catalog_index % 2 == 0:
                show_indices.append(source_index)
            else:
                movie_indices.append(source_index)
        elif show_total > movie_total:
            show_indices.append(movie_total + catalog_index - paired_count * 2)
        else:
            movie_indices.append(show_total + catalog_index - paired_count * 2)

    return show_indices, movie_indices

async def fetch_catalog_range(collection, query: dict, indices: List[int]):
    if not indices:
        return []

    start = indices[0]
    return await (
        collection.find(query, {"_id": 0})
        .sort([("created_at", -1), ("id", 1)])
        .skip(start)
        .limit(len(indices))
        .to_list(length=len(indices))
    )

# ============ Auth Helper Functions ============

def hash_password(password: str) -> str:
    return pwd_context.hash(password)

def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)

def create_access_token(data: dict, expires_delta: timedelta = timedelta(days=7)):
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + expires_delta
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, JWT_SECRET, algorithm=ALGORITHM)
    return encoded_jwt

async def get_current_admin(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        token = credentials.credentials
        payload = jwt.decode(token, JWT_SECRET, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
        return username
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token expired")
    except jwt.JWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")

# ============ Auth Routes ============

@api_router.post("/auth/login", response_model=TokenResponse)
async def admin_login(login_data: AdminLogin):
    admin_username = os.environ.get('ADMIN_USERNAME', 'admin')
    admin_password = os.environ.get('ADMIN_PASSWORD', 'admin123')
    
    # Check if password is already hashed in DB
    admin_doc = await db.admin.find_one({"username": admin_username})
    
    if login_data.username != admin_username:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    
    # If admin exists in DB, verify against hashed password
    if admin_doc and "password_hash" in admin_doc:
        if not verify_password(login_data.password, admin_doc["password_hash"]):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    else:
        # First time login with env password
        if login_data.password != admin_password:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
        # Store hashed password in DB
        await db.admin.update_one(
            {"username": admin_username},
            {"$set": {"password_hash": hash_password(admin_password)}},
            upsert=True
        )
    
    access_token = create_access_token(data={"sub": login_data.username})
    return TokenResponse(access_token=access_token)

@api_router.post("/auth/change-password")
async def change_password(change_data: AdminChangePassword, current_admin: str = Depends(get_current_admin)):
    admin_username = os.environ.get('ADMIN_USERNAME', 'admin')
    admin_doc = await db.admin.find_one({"username": admin_username})
    
    if not admin_doc or "password_hash" not in admin_doc:
        # Compare with env password
        if change_data.current_password != os.environ.get('ADMIN_PASSWORD', 'admin123'):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Current password is incorrect")
    else:
        # Verify current password
        if not verify_password(change_data.current_password, admin_doc["password_hash"]):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Current password is incorrect")
    
    # Update password
    new_password_hash = hash_password(change_data.new_password)
    await db.admin.update_one(
        {"username": admin_username},
        {"$set": {"password_hash": new_password_hash}},
        upsert=True
    )
    
    return {"message": "Password changed successfully"}

@api_router.get("/auth/verify")
async def verify_token(current_admin: str = Depends(get_current_admin)):
    return {"username": current_admin}

# ============ Show Routes ============

def slugify(text: str) -> str:
    import re
    if not text:
        return ""
    text = text.lower().strip()
    text = re.sub(r'\s+', '-', text)
    text = re.sub(r'[^\w\-]+', '', text)
    text = re.sub(r'\-+', '-', text)
    return text

@api_router.post("/shows", response_model=Show)
async def create_show(show: ShowCreate, current_admin: str = Depends(get_current_admin)):
    show_obj = Show(**show.model_dump())
    doc = show_obj.model_dump()
    doc['created_at'] = doc['created_at'].isoformat()
    await db.shows.insert_one(doc)
    return show_obj

@api_router.get(
    "/shows",
    response_model=Union[List[Show], PaginatedResponse[Show]],
)
async def get_shows(
    page: Optional[int] = Query(None, ge=1),
    limit: Optional[int] = Query(None, ge=1, le=MAX_PAGE_SIZE),
    search: Optional[str] = Query(None, max_length=100),
    ids: Optional[List[str]] = None,
):
    query = {"id": {"$in": ids}} if ids else {}
    shows = await list_collection(db.shows, query, page, limit, search, "name")
    return normalize_created_at(shows)

@api_router.get(
    "/catalog",
    response_model=PaginatedResponse[dict],
)
async def get_catalog(
    page: int = Query(1, ge=1),
    limit: int = Query(12, ge=1, le=MAX_PAGE_SIZE),
    search: Optional[str] = Query(None, max_length=100),
):
    eligible_show_ids = await db.seasons.distinct("show_id")
    show_query = {"id": {"$in": eligible_show_ids}}
    movie_query = {}
    if search and search.strip():
        search_pattern = {"$regex": re.escape(search.strip()), "$options": "i"}
        show_query["name"] = search_pattern
        movie_query["title"] = search_pattern

    show_total, movie_total = await asyncio.gather(
        db.shows.count_documents(show_query),
        db.movies.count_documents(movie_query),
    )
    total = show_total + movie_total
    offset = (page - 1) * limit
    end = min(offset + limit, total)
    show_indices, movie_indices = catalog_source_indices(
        offset, end, show_total, movie_total
    )
    shows, movies = await asyncio.gather(
        fetch_catalog_range(db.shows, show_query, show_indices),
        fetch_catalog_range(db.movies, movie_query, movie_indices),
    )

    show_by_index = dict(zip(show_indices, shows))
    movie_by_index = dict(zip(movie_indices, movies))
    items = []
    for catalog_index in range(offset, end):
        if catalog_index < min(show_total, movie_total) * 2:
            source_index = catalog_index // 2
            item = (
                show_by_index[source_index]
                if catalog_index % 2 == 0
                else movie_by_index[source_index]
            )
            content_type = "show" if catalog_index % 2 == 0 else "movie"
        elif show_total > movie_total:
            source_index = movie_total + catalog_index - min(show_total, movie_total) * 2
            item = show_by_index[source_index]
            content_type = "show"
        else:
            source_index = show_total + catalog_index - min(show_total, movie_total) * 2
            item = movie_by_index[source_index]
            content_type = "movie"

        if isinstance(item.get("created_at"), str):
            item["created_at"] = datetime.fromisoformat(item["created_at"])
        items.append({**item, "contentType": content_type})

    return {
        "items": items,
        "page": page,
        "limit": limit,
        "total": total,
        "total_pages": (total + limit - 1) // limit,
    }

@api_router.get("/shows/{show_id}", response_model=Show)
async def get_show(show_id: str):
    show = await db.shows.find_one({"id": show_id}, {"_id": 0})
    if not show:
        shows = await db.shows.find({}, {"_id": 0}).to_list(100000)
        for s in shows:
            if slugify(s.get('name', '')) == show_id:
                show = s
                break
    if not show:
        raise HTTPException(status_code=404, detail="Show not found")
    if isinstance(show['created_at'], str):
        show['created_at'] = datetime.fromisoformat(show['created_at'])
    return show

@api_router.put("/shows/{show_id}", response_model=Show)
async def update_show(show_id: str, show_update: ShowCreate, current_admin: str = Depends(get_current_admin)):
    result = await db.shows.find_one({"id": show_id}, {"_id": 0})
    if not result:
        raise HTTPException(status_code=404, detail="Show not found")
    
    await db.shows.update_one({"id": show_id}, {"$set": show_update.model_dump()})
    updated_show = await db.shows.find_one({"id": show_id}, {"_id": 0})
    if isinstance(updated_show['created_at'], str):
        updated_show['created_at'] = datetime.fromisoformat(updated_show['created_at'])
    return updated_show

@api_router.delete("/shows/{show_id}")
async def delete_show(show_id: str, current_admin: str = Depends(get_current_admin)):
    result = await db.shows.delete_one({"id": show_id})
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Show not found")
    # Delete associated seasons, episodes, and movies
    await db.seasons.delete_many({"show_id": show_id})
    await db.episodes.delete_many({"show_id": show_id})
    await db.movies.delete_many({"show_id": show_id})
    return {"message": "Show deleted successfully"}

# ============ Season Routes ============

@api_router.post("/seasons", response_model=Season)
async def create_season(season: SeasonCreate, current_admin: str = Depends(get_current_admin)):
    season_obj = Season(**season.model_dump())
    doc = season_obj.model_dump()
    doc['created_at'] = doc['created_at'].isoformat()
    await db.seasons.insert_one(doc)
    return season_obj

@api_router.get(
    "/seasons",
    response_model=Union[List[Season], PaginatedResponse[Season]],
)
async def get_seasons(
    show_id: Optional[str] = None,
    page: Optional[int] = Query(None, ge=1),
    limit: Optional[int] = Query(None, ge=1, le=MAX_PAGE_SIZE),
    search: Optional[str] = Query(None, max_length=100),
    ids: Optional[List[str]] = None,
    season_number: Optional[int] = None,
):
    query = {}
    if show_id:
        query["show_id"] = show_id
    if ids:
        query["id"] = {"$in": ids}
    if season_number is not None:
        query["season_number"] = season_number
    search_filters = []
    if search and search.strip():
        pattern = {"$regex": re.escape(search.strip()), "$options": "i"}
        search_filters.append({"name": pattern})
        show_ids = await matching_show_ids(search)
        if show_ids:
            search_filters.append({"show_id": {"$in": show_ids}})
    seasons = await list_collection(
        db.seasons,
        combine_query_filters(query, search_filters),
        page,
        limit,
    )
    return normalize_created_at(seasons)

@api_router.put("/seasons/{season_id}", response_model=Season)
async def update_season(season_id: str, season_update: SeasonCreate, current_admin: str = Depends(get_current_admin)):
    result = await db.seasons.find_one({"id": season_id}, {"_id": 0})
    if not result:
        raise HTTPException(status_code=404, detail="Season not found")
    
    await db.seasons.update_one({"id": season_id}, {"$set": season_update.model_dump()})
    updated_season = await db.seasons.find_one({"id": season_id}, {"_id": 0})
    if isinstance(updated_season['created_at'], str):
        updated_season['created_at'] = datetime.fromisoformat(updated_season['created_at'])
    return updated_season

@api_router.delete("/seasons/{season_id}")
async def delete_season(season_id: str, current_admin: str = Depends(get_current_admin)):
    result = await db.seasons.delete_one({"id": season_id})
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Season not found")
    # Delete associated episodes
    await db.episodes.delete_many({"season_id": season_id})
    return {"message": "Season deleted successfully"}

# ============ Episode Routes ============

@api_router.post("/episodes", response_model=Episode)
async def create_episode(episode: EpisodeCreate, current_admin: str = Depends(get_current_admin)):
    episode_obj = Episode(**episode.model_dump())
    doc = episode_obj.model_dump()
    doc['created_at'] = doc['created_at'].isoformat()
    await db.episodes.insert_one(doc)
    return episode_obj

@api_router.get(
    "/episodes",
    response_model=Union[List[Episode], PaginatedResponse[Episode]],
)
async def get_episodes(
    season_id: Optional[str] = None,
    show_id: Optional[str] = None,
    page: Optional[int] = Query(None, ge=1),
    limit: Optional[int] = Query(None, ge=1, le=MAX_PAGE_SIZE),
    search: Optional[str] = Query(None, max_length=100),
    ids: Optional[List[str]] = None,
    episode_number: Optional[int] = None,
):
    query = {}
    if season_id:
        query["season_id"] = season_id
    if show_id:
        query["show_id"] = show_id
    if ids:
        query["id"] = {"$in": ids}
    if episode_number is not None:
        query["episode_number"] = episode_number
    search_filters = []
    if search and search.strip():
        pattern = {"$regex": re.escape(search.strip()), "$options": "i"}
        search_filters.append({"title": pattern})
        show_ids = await matching_show_ids(search)
        if show_ids:
            search_filters.append({"show_id": {"$in": show_ids}})
    episodes = await list_collection(
        db.episodes, combine_query_filters(query, search_filters), page, limit
    )
    return normalize_created_at(episodes)

@api_router.get("/episodes/{episode_id}", response_model=Episode)
async def get_episode(episode_id: str):
    episode = await db.episodes.find_one({"id": episode_id}, {"_id": 0})
    if not episode:
        import re
        match = re.match(r'^(.*)-(\d+)x(\d+)$', episode_id)
        if match:
            show_slug = match.group(1)
            season_num = int(match.group(2))
            episode_num = int(match.group(3))
            
            shows = await db.shows.find({}, {"_id": 0}).to_list(100000)
            target_show = None
            for s in shows:
                if slugify(s.get('name', '')) == show_slug:
                    target_show = s
                    break
            
            if target_show:
                seasons = await db.seasons.find({"show_id": target_show["id"]}, {"_id": 0}).to_list(100000)
                target_season = None
                for s in seasons:
                    if s.get("season_number") == season_num:
                        target_season = s
                        break
                
                if target_season:
                    episode = await db.episodes.find_one({
                        "season_id": target_season["id"],
                        "episode_number": episode_num
                    }, {"_id": 0})
                    
    if not episode:
        raise HTTPException(status_code=404, detail="Episode not found")
    if isinstance(episode['created_at'], str):
        episode['created_at'] = datetime.fromisoformat(episode['created_at'])
    return episode

@api_router.put("/episodes/{episode_id}", response_model=Episode)
async def update_episode(episode_id: str, episode_update: EpisodeCreate, current_admin: str = Depends(get_current_admin)):
    result = await db.episodes.find_one({"id": episode_id}, {"_id": 0})
    if not result:
        raise HTTPException(status_code=404, detail="Episode not found")
    
    await db.episodes.update_one({"id": episode_id}, {"$set": episode_update.model_dump()})
    updated_episode = await db.episodes.find_one({"id": episode_id}, {"_id": 0})
    if isinstance(updated_episode['created_at'], str):
        updated_episode['created_at'] = datetime.fromisoformat(updated_episode['created_at'])
    return updated_episode

@api_router.delete("/episodes/{episode_id}")
async def delete_episode(episode_id: str, current_admin: str = Depends(get_current_admin)):
    result = await db.episodes.delete_one({"id": episode_id})
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Episode not found")
    return {"message": "Episode deleted successfully"}

# ============ Movie Routes ============

@api_router.post("/movies", response_model=Movie)
async def create_movie(movie: MovieCreate, current_admin: str = Depends(get_current_admin)):
    movie_obj = Movie(**movie.model_dump())
    doc = movie_obj.model_dump()
    doc['created_at'] = doc['created_at'].isoformat()
    await db.movies.insert_one(doc)
    return movie_obj




# @api_router.get("/movies", response_model=List[Movie])
# async def get_movies(show_id: Optional[str] = None):
#     query = {"show_id": show_id} if show_id else {}
#     movies = await db.movies.find(query, {"_id": 0}).to_list(1000)
#     for movie in movies:
#         if isinstance(movie['created_at'], str):
#             movie['created_at'] = datetime.fromisoformat(movie['created_at'])
#     return movies
@api_router.get(
    "/movies",
    response_model=Union[List[Movie], PaginatedResponse[Movie]],
)
async def get_movies(
    show_id: Optional[str] = None,
    page: Optional[int] = Query(None, ge=1),
    limit: Optional[int] = Query(None, ge=1, le=MAX_PAGE_SIZE),
    search: Optional[str] = Query(None, max_length=100),
    ids: Optional[List[str]] = None,
):
    query = {}
    if show_id:
        query["show_id"] = show_id
    if ids:
        query["id"] = {"$in": ids}
    search_filters = []
    if search and search.strip():
        pattern = {"$regex": re.escape(search.strip()), "$options": "i"}
        search_filters.append({"title": pattern})
        show_ids = await matching_show_ids(search)
        if show_ids:
            search_filters.append({"show_id": {"$in": show_ids}})
    result = await list_collection(
        db.movies, combine_query_filters(query, search_filters), page, limit
    )
    is_paginated = isinstance(result, dict)
    raw_movies = result["items"] if is_paginated else result

    movies = []
    for movie in raw_movies:
        # Safely parse created_at
        if isinstance(movie.get("created_at"), str):
            try:
                movie["created_at"] = datetime.fromisoformat(movie["created_at"])
            except ValueError:
                movie["created_at"] = datetime.utcnow()  # fallback

        try:
            movies.append(Movie(**movie))  # validate against Pydantic model
        except Exception as e:
            print("Movie parse error:", movie, e)
            continue  # skip malformed entries

    if is_paginated:
        result["items"] = movies
        return result
    return movies


@api_router.get("/movies/{movie_id}", response_model=Movie)
async def get_movie(movie_id: str):
    movie = await db.movies.find_one({"id": movie_id}, {"_id": 0})
    if not movie:
        movies = await db.movies.find({}, {"_id": 0}).to_list(100000)
        for m in movies:
            if slugify(m.get('title', '')) == movie_id:
                movie = m
                break
    if not movie:
        raise HTTPException(status_code=404, detail="Movie not found")
    if isinstance(movie['created_at'], str):
        movie['created_at'] = datetime.fromisoformat(movie['created_at'])
    return movie

@api_router.put("/movies/{movie_id}", response_model=Movie)
async def update_movie(movie_id: str, movie_update: MovieCreate, current_admin: str = Depends(get_current_admin)):
    result = await db.movies.find_one({"id": movie_id}, {"_id": 0})
    if not result:
        raise HTTPException(status_code=404, detail="Movie not found")
    
    await db.movies.update_one({"id": movie_id}, {"$set": movie_update.model_dump()})
    updated_movie = await db.movies.find_one({"id": movie_id}, {"_id": 0})
    if isinstance(updated_movie['created_at'], str):
        updated_movie['created_at'] = datetime.fromisoformat(updated_movie['created_at'])
    return updated_movie

@api_router.delete("/movies/{movie_id}")
async def delete_movie(movie_id: str, current_admin: str = Depends(get_current_admin)):
    result = await db.movies.delete_one({"id": movie_id})
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Movie not found")
    return {"message": "Movie deleted successfully"}

# ============ Watch Progress Routes ============

@api_router.post("/watch-progress")
async def update_watch_progress(progress_data: WatchProgressUpdate):
    existing = await db.watch_progress.find_one({
        "user_session": progress_data.user_session,
        "episode_id": progress_data.episode_id
    })
    
    if existing:
        await db.watch_progress.update_one(
            {"user_session": progress_data.user_session, "episode_id": progress_data.episode_id},
            {"$set": {
                "progress": progress_data.progress,
                "last_watched": datetime.now(timezone.utc).isoformat()
            }}
        )
    else:
        progress_obj = WatchProgress(**progress_data.model_dump())
        doc = progress_obj.model_dump()
        doc['last_watched'] = doc['last_watched'].isoformat()
        await db.watch_progress.insert_one(doc)
    
    return {"message": "Progress updated"}

@api_router.get("/watch-progress/{user_session}/{episode_id}")
async def get_watch_progress(user_session: str, episode_id: str):
    progress = await db.watch_progress.find_one(
        {"user_session": user_session, "episode_id": episode_id},
        {"_id": 0}
    )
    if not progress:
        return {"progress": 0}
    return {"progress": progress.get("progress", 0)}

# Include the router in the main app
app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

@app.on_event("shutdown")
async def shutdown_db_client():
    client.close()

# All your routes above....

# --- LAST LINES ---
# from mangum import Mangum
# handler = Mangum(app)
