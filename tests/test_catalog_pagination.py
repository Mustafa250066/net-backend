import asyncio
import os
from types import SimpleNamespace

os.environ["MONGO_URL"] = "mongodb://localhost:27017"
os.environ["DB_NAME"] = "pagination_tests"

from api import index as api


class FakeCursor:
    def __init__(self, documents):
        self.documents = list(documents)

    def sort(self, field, direction=None):
        fields = field if isinstance(field, list) else [(field, direction or 1)]
        for field_name, sort_direction in reversed(fields):
            self.documents.sort(
                key=lambda document: document.get(field_name, ""),
                reverse=sort_direction < 0,
            )
        return self

    def skip(self, count):
        self.documents = self.documents[count:]
        return self

    def limit(self, count):
        self.documents = self.documents[:count]
        return self

    async def to_list(self, length=None):
        return self.documents[:length]


class FakeCollection:
    def __init__(self, documents):
        self.documents = documents

    def _matches(self, document, query):
        for field, expected in query.items():
            if field == "$and":
                if not all(self._matches(document, clause) for clause in expected):
                    return False
                continue
            if field == "$or":
                if not any(self._matches(document, clause) for clause in expected):
                    return False
                continue

            actual = document.get(field)
            if isinstance(expected, dict) and "$lt" in expected:
                if actual is None or actual >= expected["$lt"]:
                    return False
                continue
            if isinstance(expected, dict) and "$gt" in expected:
                if actual is None or actual <= expected["$gt"]:
                    return False
                continue
            if isinstance(expected, dict) and "$ne" in expected:
                if actual == expected["$ne"]:
                    return False
                continue
            if isinstance(expected, dict) and "$regex" in expected:
                import re

                flags = re.IGNORECASE if expected.get("$options") == "i" else 0
                if not re.search(expected["$regex"], actual or "", flags):
                    return False
            elif isinstance(expected, dict) and "$in" in expected:
                if actual not in expected["$in"]:
                    return False
            elif actual != expected:
                return False
        return True

    def _matching(self, query):
        return [
            document.copy()
            for document in self.documents
            if self._matches(document, query)
        ]

    async def count_documents(self, query):
        return len(self._matching(query))

    async def distinct(self, field):
        return list(dict.fromkeys(
            document[field]
            for document in self.documents
            if field in document
        ))

    def find(self, query, projection):
        return FakeCursor(self._matching(query))

    async def find_one(self, query, projection):
        matches = self._matching(query)
        return matches[0] if matches else None


def test_unpaginated_shows_preserve_list_response(monkeypatch):
    collection = FakeCollection(
        [{"id": "show-1", "name": "Alpha", "created_at": "2024-01-01T00:00:00+00:00"}]
    )
    monkeypatch.setattr(api, "db", SimpleNamespace(shows=collection))

    result = asyncio.run(api.get_shows(page=None, limit=None, search=None))

    assert isinstance(result, list)
    assert result[0]["id"] == "show-1"


def test_shows_are_filtered_and_paginated_with_metadata(monkeypatch):
    shows = [
        {"id": f"show-{number}", "name": name, "created_at": "2024-01-01T00:00:00+00:00"}
        for number, name in enumerate(["Alpha", "Beta", "Beta Plus", "Beta Two"])
    ]
    monkeypatch.setattr(api, "db", SimpleNamespace(shows=FakeCollection(shows)))

    result = asyncio.run(api.get_shows(page=2, limit=2, search="beta"))

    assert result["page"] == 2
    assert result["limit"] == 2
    assert result["total"] == 3
    assert result["total_pages"] == 2
    assert [show["name"] for show in result["items"]] == ["Beta Two"]
    typed_response = api.PaginatedResponse[api.Show].model_validate(result)
    assert typed_response.items[0].id == "show-3"

    last_page = asyncio.run(api.get_shows(page=3, limit=2, search="beta"))
    assert last_page["items"] == []
    assert last_page["total"] == 3
    assert last_page["total_pages"] == 2


def test_paginated_shows_are_newest_first(monkeypatch):
    shows = [
        {"id": "show-old", "name": "Older", "created_at": "2024-01-01T00:00:00+00:00"},
        {"id": "show-new", "name": "Newer", "created_at": "2024-02-01T00:00:00+00:00"},
    ]
    monkeypatch.setattr(api, "db", SimpleNamespace(shows=FakeCollection(shows)))

    result = asyncio.run(api.get_shows(page=1, limit=10, search=None))

    assert [show["id"] for show in result["items"]] == ["show-new", "show-old"]


def test_paginated_seasons_are_newest_first(monkeypatch):
    seasons = [
        {"id": "season-old", "show_id": "show-1", "season_number": 1, "created_at": "2024-01-01T00:00:00+00:00"},
        {"id": "season-new", "show_id": "show-1", "season_number": 2, "created_at": "2024-02-01T00:00:00+00:00"},
    ]
    monkeypatch.setattr(api, "db", SimpleNamespace(seasons=FakeCollection(seasons)))

    result = asyncio.run(
        api.get_seasons(
            show_id=None,
            page=1,
            limit=10,
            search=None,
            ids=None,
            season_number=None,
        )
    )

    assert [season["id"] for season in result["items"]] == ["season-new", "season-old"]


def test_paginated_movies_are_newest_first(monkeypatch):
    movies = [
        {"id": "movie-old", "title": "Older", "video_url": "https://example.com/older.mp4", "created_at": "2024-01-01T00:00:00+00:00"},
        {"id": "movie-new", "title": "Newer", "video_url": "https://example.com/newer.mp4", "created_at": "2024-02-01T00:00:00+00:00"},
    ]
    monkeypatch.setattr(api, "db", SimpleNamespace(movies=FakeCollection(movies)))

    result = asyncio.run(
        api.get_movies(
            show_id=None,
            page=1,
            limit=10,
            search=None,
            ids=None,
        )
    )

    assert [movie.id for movie in result["items"]] == ["movie-new", "movie-old"]


def test_empty_collection_returns_empty_page_metadata(monkeypatch):
    monkeypatch.setattr(api, "db", SimpleNamespace(shows=FakeCollection([])))

    result = asyncio.run(api.get_shows(page=1, limit=10, search=None))

    assert result == {
        "items": [],
        "page": 1,
        "limit": 10,
        "total": 0,
        "total_pages": 0,
    }


def test_catalog_paginates_interleaved_eligible_shows_and_movies(monkeypatch):
    shows = [
        {"id": "show-1", "name": "Older Show", "created_at": "2024-01-01T00:00:00+00:00"},
        {"id": "show-2", "name": "No Season", "created_at": "2024-01-04T00:00:00+00:00"},
        {"id": "show-3", "name": "Newer Show", "created_at": "2024-01-03T00:00:00+00:00"},
    ]
    movies = [
        {"id": "movie-1", "title": "Older Movie", "created_at": "2024-01-02T00:00:00+00:00"},
        {"id": "movie-2", "title": "Newer Movie", "created_at": "2024-01-05T00:00:00+00:00"},
    ]
    monkeypatch.setattr(
        api,
        "db",
        SimpleNamespace(
            shows=FakeCollection(shows),
            movies=FakeCollection(movies),
            seasons=FakeCollection(
                [{"show_id": "show-1"}, {"show_id": "show-3"}]
            ),
        ),
    )

    first_page = asyncio.run(api.get_catalog(page=1, limit=3, search=None))
    second_page = asyncio.run(api.get_catalog(page=2, limit=3, search=None))

    assert first_page["total"] == 4
    assert first_page["total_pages"] == 2
    assert [(item["contentType"], item["id"]) for item in first_page["items"]] == [
        ("show", "show-3"),
        ("movie", "movie-2"),
        ("show", "show-1"),
    ]
    catalog_response = api.PaginatedResponse[dict].model_validate(first_page)
    assert catalog_response.items[0]["contentType"] == "show"
    assert [(item["contentType"], item["id"]) for item in second_page["items"]] == [
        ("movie", "movie-1"),
    ]


def test_catalog_search_filters_show_and_movie_titles(monkeypatch):
    monkeypatch.setattr(
        api,
        "db",
        SimpleNamespace(
            shows=FakeCollection([
                {"id": "show-1", "name": "Target Show"},
                {"id": "show-2", "name": "Other Show"},
            ]),
            movies=FakeCollection([
                {"id": "movie-1", "title": "Target Movie"},
                {"id": "movie-2", "title": "Other Movie"},
            ]),
            seasons=FakeCollection([{"show_id": "show-1"}, {"show_id": "show-2"}]),
        ),
    )

    result = asyncio.run(api.get_catalog(page=1, limit=12, search="target"))

    assert result["total"] == 2
    assert {(item["contentType"], item["id"]) for item in result["items"]} == {
        ("show", "show-1"),
        ("movie", "movie-1"),
    }


def test_catalog_interleaving_handles_unequal_collection_sizes():
    assert api.catalog_source_indices(0, 5, show_total=4, movie_total=1) == (
        [0, 1, 2, 3],
        [0],
    )
    assert api.catalog_source_indices(0, 5, show_total=1, movie_total=4) == (
        [0],
        [0, 1, 2, 3],
    )
    assert api.catalog_source_indices(2, 5, show_total=4, movie_total=1) == (
        [1, 2, 3],
        [],
    )


def test_season_filters_are_combined_with_pagination(monkeypatch):
    seasons = [
        {
            "id": f"season-{number}",
            "show_id": show_id,
            "season_number": number,
            "name": name,
            "created_at": "2024-01-01T00:00:00+00:00",
        }
        for number, (show_id, name) in enumerate(
            [("show-a", "Part One"), ("show-a", "Part Two"), ("show-b", "Part Three")],
            start=1,
        )
    ]
    monkeypatch.setattr(
        api,
        "db",
        SimpleNamespace(
            seasons=FakeCollection(seasons),
            shows=FakeCollection([{"id": "show-a", "name": "Alpha"}, {"id": "show-b", "name": "Beta"}]),
        ),
    )

    result = asyncio.run(
        api.get_seasons(
            show_id="show-a", page=1, limit=1, search="part"
        )
    )

    assert result["total"] == 2
    assert result["total_pages"] == 2
    assert [season["show_id"] for season in result["items"]] == ["show-a"]
    duplicate_lookup = asyncio.run(
        api.get_seasons(
            show_id="show-a",
            page=None,
            limit=None,
            search=None,
            ids=None,
            season_number=2,
        )
    )
    assert [season["id"] for season in duplicate_lookup] == ["season-2"]


def test_episode_filters_and_movie_search_are_paginated(monkeypatch):
    episodes = [
        {
            "id": f"episode-{number}",
            "show_id": "show-a",
            "season_id": "season-a",
            "episode_number": number,
            "title": f"Chapter {number}",
            "video_url": "https://example.test/video",
            "created_at": "2024-01-01T00:00:00+00:00",
        }
        for number in range(1, 4)
    ]
    movies = [
        {
            "id": "movie-1",
            "show_id": "show-a",
            "title": "A Beta Story",
            "video_url": "https://example.test/movie",
            "created_at": "2024-01-01T00:00:00+00:00",
        }
    ]
    monkeypatch.setattr(
        api,
        "db",
        SimpleNamespace(
            episodes=FakeCollection(episodes),
            movies=FakeCollection(movies),
            shows=FakeCollection([]),
        ),
    )

    episode_result = asyncio.run(
        api.get_episodes(
            season_id="season-a",
            show_id="show-a",
            page=2,
            limit=2,
            search="chapter",
        )
    )
    movie_result = asyncio.run(
        api.get_movies(
            show_id="show-a",
            page=1,
            limit=5,
            search="beta",
        )
    )
    duplicate_lookup = asyncio.run(
        api.get_episodes(
            season_id="season-a",
            show_id="show-a",
            page=None,
            limit=None,
            search=None,
            ids=None,
            episode_number=2,
        )
    )

    assert episode_result["total"] == 3
    assert [episode["id"] for episode in episode_result["items"]] == ["episode-3"]
    assert [episode["id"] for episode in duplicate_lookup] == ["episode-2"]
    assert movie_result["total"] == 1
    assert [movie.id for movie in movie_result["items"]] == ["movie-1"]

def test_admin_search_matches_related_show_names_and_id_lookups(monkeypatch):
    shows = FakeCollection([{"id": "show-a", "name": "Alpha Series"}])
    seasons = FakeCollection([
        {"id": "season-a", "show_id": "show-a", "season_number": 1, "name": "Season One"}
    ])
    episodes = FakeCollection([
        {
            "id": "episode-a",
            "show_id": "show-a",
            "season_id": "season-a",
            "episode_number": 1,
            "title": "Pilot",
            "video_url": "https://example.test/episode",
        }
    ])
    movies = FakeCollection([
        {
            "id": "movie-a",
            "show_id": "show-a",
            "title": "Feature",
            "video_url": "https://example.test/movie",
        }
    ])
    monkeypatch.setattr(
        api,
        "db",
        SimpleNamespace(shows=shows, seasons=seasons, episodes=episodes, movies=movies),
    )

    season_result = asyncio.run(
        api.get_seasons(show_id=None, page=1, limit=9, search="alpha", ids=None, season_number=None)
    )
    episode_result = asyncio.run(
        api.get_episodes(
            season_id=None, show_id=None, page=1, limit=9, search="alpha",
            ids=None, episode_number=None,
        )
    )
    movie_result = asyncio.run(
        api.get_movies(show_id=None, page=1, limit=9, search="alpha", ids=None)
    )
    id_result = asyncio.run(
        api.get_shows(page=None, limit=None, search=None, ids=["show-a"])
    )

    assert [item["id"] for item in season_result["items"]] == ["season-a"]
    assert [item["id"] for item in episode_result["items"]] == ["episode-a"]
    assert [item.id for item in movie_result["items"]] == ["movie-a"]
    assert [item["id"] for item in id_result] == ["show-a"]

def test_show_details_paginates_selected_season_without_video_urls(monkeypatch):
    shows = FakeCollection([{
        "id": "show-a",
        "name": "Alpha Series",
        "created_at": "2024-01-01T00:00:00+00:00",
    }])
    seasons = FakeCollection([
        {"id": "season-1", "show_id": "show-a", "season_number": 1, "name": "One"},
        {"id": "season-2", "show_id": "show-a", "season_number": 2, "name": "Two"},
    ])
    episodes = FakeCollection([
        {
            "id": "episode-1",
            "show_id": "show-a",
            "season_id": "season-1",
            "episode_number": 1,
            "title": "Pilot",
            "video_url": "https://private.test/pilot",
        },
        {
            "id": "episode-2",
            "show_id": "show-a",
            "season_id": "season-1",
            "episode_number": 2,
            "title": "Second",
            "video_url": "https://private.test/second",
        },
    ])
    monkeypatch.setattr(
        api,
        "db",
        SimpleNamespace(shows=shows, seasons=seasons, episodes=episodes),
    )

    result = asyncio.run(
        api.get_show_details(
            show_id="alpha-series",
            season_id="season-1",
            page=1,
            limit=1,
        )
    )

    assert result["season_count"] == 2
    assert result["active_season"]["id"] == "season-1"
    assert result["episodes"]["total"] == 2
    assert result["episodes"]["items"][0]["title"] == "Pilot"
    assert "video_url" not in result["episodes"]["items"][0]


def test_movie_and_episode_player_resolve_only_required_media(monkeypatch):
    shows = FakeCollection([{"id": "show-a", "name": "Alpha Series"}])
    seasons = FakeCollection([
        {"id": "season-1", "show_id": "show-a", "season_number": 1}
    ])
    episodes = FakeCollection([
        {
            "id": "episode-1",
            "show_id": "show-a",
            "season_id": "season-1",
            "episode_number": 1,
            "title": "Pilot",
            "video_url": "https://private.test/pilot",
        },
        {
            "id": "episode-2",
            "show_id": "show-a",
            "season_id": "season-1",
            "episode_number": 2,
            "title": "Second",
            "video_url": "https://private.test/second",
        },
    ])
    movies = FakeCollection([{
        "id": "movie-a",
        "show_id": "show-a",
        "title": "Alpha Movie",
        "video_url": "https://private.test/movie",
    }])
    watch_progress = FakeCollection([])
    monkeypatch.setattr(
        api,
        "db",
        SimpleNamespace(
            shows=shows,
            seasons=seasons,
            episodes=episodes,
            movies=movies,
            watch_progress=watch_progress,
        ),
    )

    episode_result = asyncio.run(
        api.get_episode_player(
            show_slug="alpha-series",
            season_episode="1x1",
            user_session=None,
        )
    )
    movie_result = asyncio.run(
        api.get_movie_player(
            movie_slug="alpha-movie",
            user_session=None,
        )
    )

    assert episode_result["episode"]["id"] == "episode-1"
    assert episode_result["next_episode"]["id"] == "episode-2"
    assert episode_result["previous_episode"] is None
    assert movie_result["type"] == "movie"
    assert movie_result["episode"]["id"] == "movie-a"


def test_movie_model_accepts_standalone_and_normalizes_empty_show_id():
    standalone_create = api.MovieCreate(
        show_id="",
        title="Standalone",
        video_url="https://example.test/movie",
    )
    standalone = api.Movie(**standalone_create.model_dump())
    associated = api.Movie(
        show_id="show-a",
        title="Associated",
        video_url="https://example.test/associated",
    )

    assert standalone_create.show_id is None
    assert standalone.show_id is None
    assert associated.show_id == "show-a"


def test_movie_list_skips_malformed_records(monkeypatch, caplog):
    import logging

    movies = FakeCollection([
        {
            "id": "movie-valid",
            "show_id": None,
            "title": "Valid Movie",
            "video_url": "https://example.test/valid",
        },
        {
            "id": "movie-malformed",
            "show_id": None,
            "video_url": "https://example.test/missing-title",
        },
    ])
    monkeypatch.setattr(api, "db", SimpleNamespace(movies=movies))

    with caplog.at_level(logging.WARNING):
        result = asyncio.run(
            api.get_movies(
                show_id=None,
                page=1,
                limit=10,
                search=None,
                ids=None,
            )
        )

    assert [movie.id for movie in result["items"]] == ["movie-valid"]
    assert "Skipping malformed movie record" in caplog.text
    assert "https://" not in caplog.text


def test_openapi_documents_page_bounds_and_limit_cap():
    parameters = api.app.openapi()["paths"]["/api/shows"]["get"]["parameters"]
    parameter_schemas = {
        parameter["name"]: parameter["schema"] for parameter in parameters
    }

    page_schema = next(
        schema for schema in parameter_schemas["page"]["anyOf"]
        if schema.get("type") == "integer"
    )
    limit_schema = next(
        schema for schema in parameter_schemas["limit"]["anyOf"]
        if schema.get("type") == "integer"
    )
    search_schema = next(
        schema for schema in parameter_schemas["search"]["anyOf"]
        if schema.get("type") == "string"
    )

    assert page_schema["minimum"] == 1
    assert limit_schema["minimum"] == 1
    assert limit_schema["maximum"] == api.MAX_PAGE_SIZE
    assert search_schema["maxLength"] == 100
