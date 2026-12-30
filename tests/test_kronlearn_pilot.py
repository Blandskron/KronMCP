"""Piloto de KronMCP contra KronLearn learning-paths por OpenAPI en archivo (T2-16).

Tres niveles de verificación (regla 3 de AGENTS.md):
1. Suite de CI (``test_kronlearn_pilot_student_isolation_and_revocation`` y
   ``test_kronlearn_manifest_with_local_openapi_file``): usa una réplica HTTP fiel del servicio
   ``learning-paths`` de KronLearn (OpenAPI 3.1 cargado desde archivo local porque en producción
   ``/openapi.json`` devuelve 404, mismos ``operationId`` generados por FastAPI y mismos contratos
   ``CourseTreeContract`` / ``LearningProgressSummaryContract``). **No es un KronLearn real.**
2. Prueba opt-in contra el servicio real ``KronLearn/backend/learning-paths``
   (``KRONMCP_TEST_KRONLEARN_DIR``): arranca la aplicación FastAPI real con ``APP_ENV=production``
   (``/openapi.json`` devuelve 404), base SQLite aislada, introspección RFC 7662 real en
   ``kronlearn_shared.security`` y el documento ``app.openapi()`` real volcado a un archivo local.
   No modifica ningún archivo del repositorio de KronLearn.
3. Prueba opt-in contra un servicio ``learning-paths`` desplegado real
   (``KRONMCP_TEST_KRONLEARN_URL``, ``KRONMCP_TEST_KRONLEARN_OPENAPI``,
   ``KRONMCP_TEST_KRONLEARN_TOKEN_A`` y ``KRONMCP_TEST_KRONLEARN_TOKEN_B``).
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import socket
import subprocess
import textwrap
import time
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import anyio
import httpx2
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from django.conf import LazySettings as DjangoSettings
from django.db import connection
from django.utils import timezone
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.exceptions import MCPError
from samples import serve
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from audit.services import SERVER
from config import asgi
from config.discovery import discover_for
from core.secret import Secret
from core.settings import OAuthSettings
from manifest.model import parse as parse_manifest
from manifest.model import read_server
from manifest.services import apply as apply_manifest
from registry.models import CredentialScope, OAuthGrantKind, ServerTool
from registry.oauth import grant_tool_oauth
from registry.publishing import publish_tool
from registry.services import accept_tool, check_server, create_server
from registry.upstream_auth import revoke_upstream_oauth, save_upstream_oauth
from tenancy.services import create_organization
from tools.model import Effect
from tools.server import Document, Server

OIDC_AUDIENCE = "https://kronmcp.test/mcp"
KRONLEARN_RESOURCE = "http://localhost:4200"
ANA_STUDENT_TOKEN = "kronlearn-student-token-ana-111"
BRUNO_STUDENT_TOKEN = "kronlearn-student-token-bruno-222"

REAL_KRONLEARN_DIR = os.environ.get("KRONMCP_TEST_KRONLEARN_DIR", "").strip()
REAL_KRONLEARN_PYTHON = os.environ.get("KRONMCP_TEST_KRONLEARN_PYTHON", "").strip()
REAL_KRONLEARN_URL = os.environ.get("KRONMCP_TEST_KRONLEARN_URL", "").strip()
REAL_KRONLEARN_OPENAPI = os.environ.get("KRONMCP_TEST_KRONLEARN_OPENAPI", "").strip()
REAL_KRONLEARN_TOKEN_A = os.environ.get("KRONMCP_TEST_KRONLEARN_TOKEN_A", "").strip()
REAL_KRONLEARN_TOKEN_B = os.environ.get("KRONMCP_TEST_KRONLEARN_TOKEN_B", "").strip()

# Subconjunto exacto del OpenAPI 3.1.0 que genera KronLearn/backend/learning-paths/app/main.py.
KRONLEARN_OPENAPI_SPEC: dict[str, Any] = {
    "openapi": "3.1.0",
    "info": {"title": "KronLearn-Core-Levels-Service", "version": "3.1.0"},
    "paths": {
        "/api/v1/levels/me": {
            "get": {
                "tags": ["levels"],
                "summary": "Get My Courses",
                "operationId": "get_my_courses_api_v1_levels_me_get",
                "responses": {
                    "200": {
                        "description": "Successful Response",
                        "content": {"application/json": {"schema": {"type": "array"}}},
                    }
                },
            }
        },
        "/api/v1/levels/me/summary": {
            "get": {
                "tags": ["levels"],
                "summary": "Get My Progress Summary",
                "operationId": "get_my_progress_summary_api_v1_levels_me_summary_get",
                "responses": {
                    "200": {
                        "description": "Successful Response",
                        "content": {"application/json": {"schema": {"type": "object"}}},
                    }
                },
            }
        },
        "/api/v1/levels/catalog": {
            "get": {
                "tags": ["catalog"],
                "summary": "List Catalog",
                "operationId": "list_catalog_api_v1_levels_catalog_get",
                "responses": {
                    "200": {
                        "description": "Successful Response",
                        "content": {"application/json": {"schema": {"type": "array"}}},
                    }
                },
            }
        },
        "/api/v1/levels/{level_id}/questions": {
            "get": {
                "tags": ["levels"],
                "summary": "Get Level Questions",
                "operationId": "get_level_questions_api_v1_levels__level_id__questions_get",
                "parameters": [
                    {
                        "name": "level_id",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string", "title": "Level Id"},
                    }
                ],
                "responses": {
                    "200": {
                        "description": "Successful Response",
                        "content": {"application/json": {"schema": {"type": "array"}}},
                    }
                },
            }
        },
        "/api/v1/levels/evaluate": {
            "post": {
                "tags": ["levels"],
                "summary": "Evaluate Level",
                "operationId": "evaluate_level_api_v1_levels_evaluate_post",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "level_id": {"type": "string"},
                                    "answers": {
                                        "type": "array",
                                        "items": {
                                            "type": "object",
                                            "properties": {
                                                "question_id": {"type": "string"},
                                                "selected_option": {"type": "string"},
                                            },
                                            "required": ["question_id", "selected_option"],
                                        },
                                    },
                                },
                                "required": ["level_id", "answers"],
                            }
                        }
                    },
                },
                "responses": {"200": {"description": "Successful Response"}},
            }
        },
        "/api/v1/levels/catalog/authoring/{catalog_id}": {
            "delete": {
                "tags": ["catalog"],
                "summary": "Delete Draft",
                "operationId": "delete_draft_api_v1_levels_catalog_authoring__catalog_id__delete",
                "parameters": [
                    {
                        "name": "catalog_id",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string"},
                    }
                ],
                "responses": {"204": {"description": "No Content"}},
            }
        },
    },
}

_COURSES_BY_USER: dict[str, list[dict[str, Any]]] = {
    "student-ana": [
        {
            "schema_version": "1.0.0",
            "course_id": "course-ana-python",
            "topic": "Python seguro",
            "title": "Python para servicios web",
            "description": "Curso exclusivo de Ana",
            "source": "blueprint",
            "question_source": "llm",
            "certifiable": True,
            "certificate_review": None,
            "certificate_review_note": None,
            "completed": True,
            "completed_at": "2026-12-20T12:00:00Z",
            "certificate_code": "CERT-ANA-001",
            "levels": [
                {
                    "id": "lvl-ana-1",
                    "order_index": 1,
                    "title": "Fundamentos",
                    "passing_threshold": 70.0,
                    "state": "passed",
                    "best_score": 92.5,
                },
                {
                    "id": "lvl-ana-2",
                    "order_index": 2,
                    "title": "Tipado y pruebas",
                    "passing_threshold": 75.0,
                    "state": "passed",
                    "best_score": 88.0,
                },
            ],
        },
        {
            "schema_version": "1.0.0",
            "course_id": "course-ana-sql",
            "topic": "SQL",
            "title": "PostgreSQL en producción",
            "description": "Segundo curso de Ana",
            "source": "catalog",
            "question_source": "mixed",
            "certifiable": True,
            "certificate_review": None,
            "certificate_review_note": None,
            "completed": False,
            "completed_at": None,
            "certificate_code": None,
            "levels": [
                {
                    "id": "lvl-ana-3",
                    "order_index": 1,
                    "title": "Índices y planes",
                    "passing_threshold": 70.0,
                    "state": "passed",
                    "best_score": 81.0,
                },
                {
                    "id": "lvl-ana-4",
                    "order_index": 2,
                    "title": "Bloqueos",
                    "passing_threshold": 70.0,
                    "state": "available",
                    "best_score": None,
                },
            ],
        },
    ],
    "student-bruno": [
        {
            "schema_version": "1.0.0",
            "course_id": "course-bruno-rust",
            "topic": "Rust",
            "title": "Sistemas con Rust",
            "description": "Curso exclusivo de Bruno",
            "source": "blueprint",
            "question_source": "llm",
            "certifiable": True,
            "certificate_review": None,
            "certificate_review_note": None,
            "completed": False,
            "completed_at": None,
            "certificate_code": None,
            "levels": [
                {
                    "id": "lvl-bruno-1",
                    "order_index": 1,
                    "title": "Ownership",
                    "passing_threshold": 70.0,
                    "state": "passed",
                    "best_score": 76.0,
                },
                {
                    "id": "lvl-bruno-2",
                    "order_index": 2,
                    "title": "Concurrencia",
                    "passing_threshold": 70.0,
                    "state": "in_progress",
                    "best_score": 60.0,
                },
            ],
        }
    ],
}

_SUMMARY_BY_USER: dict[str, dict[str, Any]] = {
    "student-ana": {
        "schema_version": "1.0.0",
        "user_ref": "student-ana",
        "courses_total": 2,
        "courses_completed": 1,
        "levels_total": 4,
        "levels_passed": 3,
        "certificates": 1,
    },
    "student-bruno": {
        "schema_version": "1.0.0",
        "user_ref": "student-bruno",
        "courses_total": 1,
        "courses_completed": 0,
        "levels_total": 2,
        "levels_passed": 1,
        "certificates": 0,
    },
}

_QUESTIONS_BY_LEVEL: dict[str, tuple[str, list[dict[str, Any]]]] = {
    "lvl-ana-1": (
        "student-ana",
        [
            {
                "id": "q-ana-1",
                "level_id": "lvl-ana-1",
                "prompt": "¿Qué código indica recurso no encontrado?",
                "options": {"A": "404", "B": "200"},
            }
        ],
    ),
    "lvl-bruno-1": (
        "student-bruno",
        [
            {
                "id": "q-bruno-1",
                "level_id": "lvl-bruno-1",
                "prompt": "¿Qué garantiza el borrow checker?",
                "options": {"A": "Propiedad exclusiva al mutar", "B": "GC generacional"},
            }
        ],
    ),
}


def _oidc_and_introspect_server(
    opaque_tokens: dict[str, dict[str, Any]] | None = None,
) -> tuple[Starlette, rsa.RSAPrivateKey, str]:
    """Servidor OIDC RS256/JWKS + introspección RFC 7662 local para el piloto."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    kid = "kronlearn-pilot-k1"
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk.update({"kid": kid, "use": "sig", "alg": "RS256"})
    tokens = opaque_tokens or {}

    async def discovery(request: Request) -> JSONResponse:
        base = str(request.base_url).rstrip("/")
        return JSONResponse(
            {
                "issuer": base,
                "jwks_uri": f"{base}/jwks",
                "introspection_endpoint": f"{base}/introspect",
                "token_endpoint": f"{base}/token",
            }
        )

    async def jwks(request: Request) -> JSONResponse:
        return JSONResponse({"keys": [jwk]})

    async def introspect(request: Request) -> JSONResponse:
        form = await request.form()
        token = str(form.get("token") or "")
        info = tokens.get(token)
        if info is None:
            return JSONResponse({"active": False})
        base = str(request.base_url).rstrip("/")
        return JSONResponse(
            {
                "active": True,
                "iss": base,
                "aud": KRONLEARN_RESOURCE,
                "exp": int(time.time()) + 3600,
                "token_type": "access",
                "subject_type": "user",
                **info,
            }
        )

    app = Starlette(
        routes=[
            Route("/.well-known/openid-configuration", discovery),
            Route("/jwks", jwks),
            Route("/introspect", introspect, methods=["POST"]),
        ]
    )
    return app, private_key, kid


def _issue_jwt(
    private_key: rsa.RSAPrivateKey,
    kid: str,
    issuer: str,
    *,
    sub: str,
    role: str = "student",
    org: str = "campus-1",
) -> str:
    now = int(time.time())
    payload = {
        "iss": issuer,
        "sub": sub,
        "aud": OIDC_AUDIENCE,
        "iat": now,
        "exp": now + 300,
        "organization": org,
        "roles": [role],
    }
    return jwt.encode(payload, private_key, algorithm="RS256", headers={"kid": kid})


def _kronlearn_replica_app() -> tuple[Starlette, list[dict[str, Any]]]:
    """Réplica HTTP fiel de KronLearn learning-paths en producción (sin /openapi.json)."""
    received: list[dict[str, Any]] = []
    token_to_user = {
        ANA_STUDENT_TOKEN: "student-ana",
        BRUNO_STUDENT_TOKEN: "student-bruno",
    }

    def _auth_user(request: Request) -> str | None:
        auth = request.headers.get("authorization", "")
        received.append({"path": request.url.path, "method": request.method, "auth": auth})
        if not auth.startswith("Bearer "):
            return None
        return token_to_user.get(auth.removeprefix("Bearer ").strip())

    async def openapi_disabled(request: Request) -> JSONResponse:
        return JSONResponse({"detail": "Not Found"}, status_code=404)

    async def get_my_courses(request: Request) -> JSONResponse:
        user_ref = _auth_user(request)
        if user_ref is None:
            return JSONResponse({"detail": "Token expirado o inválido"}, status_code=401)
        return JSONResponse(_COURSES_BY_USER.get(user_ref, []))

    async def get_my_progress_summary(request: Request) -> JSONResponse:
        user_ref = _auth_user(request)
        if user_ref is None:
            return JSONResponse({"detail": "Token expirado o inválido"}, status_code=401)
        return JSONResponse(_SUMMARY_BY_USER[user_ref])

    async def list_catalog(request: Request) -> JSONResponse:
        user_ref = _auth_user(request)
        if user_ref is None:
            return JSONResponse({"detail": "Token expirado o inválido"}, status_code=401)
        return JSONResponse(
            [
                {
                    "catalog_id": "cat-1",
                    "title": "PostgreSQL en producción",
                    "enrolled": user_ref == "student-ana",
                }
            ]
        )

    async def get_level_questions(request: Request) -> JSONResponse:
        user_ref = _auth_user(request)
        if user_ref is None:
            return JSONResponse({"detail": "Token expirado o inválido"}, status_code=401)
        level_id = request.path_params["level_id"]
        entry = _QUESTIONS_BY_LEVEL.get(level_id)
        if entry is None or entry[0] != user_ref:
            return JSONResponse({"detail": "Nivel no encontrado"}, status_code=404)
        return JSONResponse(entry[1])

    async def evaluate_level(request: Request) -> JSONResponse:
        user_ref = _auth_user(request)
        if user_ref is None:
            return JSONResponse({"detail": "Token expirado o inválido"}, status_code=401)
        return JSONResponse({"passed": True, "score": 100.0})

    async def delete_draft(request: Request) -> JSONResponse:
        user_ref = _auth_user(request)
        if user_ref is None:
            return JSONResponse({"detail": "Token expirado o inválido"}, status_code=401)
        return JSONResponse({"deleted": True}, status_code=200)

    app = Starlette(
        routes=[
            Route("/openapi.json", openapi_disabled, methods=["GET"]),
            Route("/api/v1/levels/me", get_my_courses, methods=["GET"]),
            Route("/api/v1/levels/me/summary", get_my_progress_summary, methods=["GET"]),
            Route("/api/v1/levels/catalog", list_catalog, methods=["GET"]),
            Route("/api/v1/levels/{level_id}/questions", get_level_questions, methods=["GET"]),
            Route("/api/v1/levels/evaluate", evaluate_level, methods=["POST"]),
            Route(
                "/api/v1/levels/catalog/authoring/{catalog_id}",
                delete_draft,
                methods=["DELETE"],
            ),
        ]
    )
    return app, received


@pytest.mark.django_db(transaction=True)
def test_kronlearn_pilot_student_isolation_and_revocation(settings: DjangoSettings) -> None:
    """Dos estudiantes consultan cursos y progreso por MCP; cada uno ve solo los suyos.

    Usa una réplica fiel de ``learning-paths`` con ``/openapi.json`` en 404 (como en producción)
    y el documento OpenAPI 3.1 cargado desde archivo local.
    """
    oidc_app, priv_key, kid = _oidc_and_introspect_server()
    kl_app, received = _kronlearn_replica_app()
    openapi_text = json.dumps(KRONLEARN_OPENAPI_SPEC)

    with serve(oidc_app) as oidc_addr, serve(kl_app) as kl_addr:
        issuer = f"http://{oidc_addr}"
        kl_url = f"http://{kl_addr}"
        settings.KRONMCP = replace(
            settings.KRONMCP,
            private_servers=frozenset({oidc_addr, kl_addr}),
            oauth=OAuthSettings(issuer=issuer, audience=OIDC_AUDIENCE),
        )

        # Verificamos que en producción /openapi.json no existe en el servidor vivo.
        probe = httpx2.get(f"{kl_url}/openapi.json")
        assert probe.status_code == 404

        org = create_organization("Campus KronLearn", SERVER)
        # Sin credencial estática en el servidor: nadie puede heredar un token compartido.
        server = create_server(org, "kronlearn", kl_url, None, SERVER)

        base_discover = discover_for(org)

        def discover_from_file(target: Server) -> Any:
            return base_discover(replace(target, openapi=Document(text=openapi_text)))

        found = check_server(server, SERVER, discover_from_file)
        assert found.protocol == "openapi"
        assert not found.rejected
        assert {t.name for t in found.tools} == {
            "get_my_courses_api_v1_levels_me_get",
            "get_my_progress_summary_api_v1_levels_me_summary_get",
            "list_catalog_api_v1_levels_catalog_get",
            "get_level_questions_api_v1_levels__level_id__questions_get",
            "evaluate_level_api_v1_levels_evaluate_post",
            "delete_draft_api_v1_levels_catalog_authoring__catalog_id__delete",
        }
        assert received == []

        # Se aceptan y publican únicamente las consultas de solo lectura con alias cortos.
        read_aliases = {
            "get_my_courses_api_v1_levels_me_get": "my_courses",
            "get_my_progress_summary_api_v1_levels_me_summary_get": "my_progress",
            "list_catalog_api_v1_levels_catalog_get": "catalog",
            "get_level_questions_api_v1_levels__level_id__questions_get": "level_questions",
        }
        published: dict[str, str] = {}
        for op_id, alias in read_aliases.items():
            tool = ServerTool.objects.in_organization(org).get(name=op_id)
            accept_tool(tool, tool.fingerprint, [Effect.READ], SERVER)
            published[alias] = publish_tool(tool, SERVER, alias=alias)
            grant_tool_oauth(tool, issuer, "role", "student", SERVER, external_org="campus-1")

        # evaluate_level se acepta como escritura pero NO se concede a estudiantes;
        # delete_draft queda directamente sin aceptar.
        eval_tool = ServerTool.objects.in_organization(org).get(
            name="evaluate_level_api_v1_levels_evaluate_post"
        )
        accept_tool(eval_tool, eval_tool.fingerprint, [Effect.WRITE], SERVER)
        eval_public = publish_tool(eval_tool, SERVER, alias="evaluate")

        cred_ana = save_upstream_oauth(
            server,
            scope=CredentialScope.PERSON,
            grant_type=OAuthGrantKind.REFRESH_TOKEN,
            token_endpoint=f"http://{oidc_addr}/token",
            client_id="kronlearn-mcp",
            by=SERVER,
            principal_subject="student-ana",
            access_token=Secret(ANA_STUDENT_TOKEN),
            expires_at=timezone.now() + timedelta(hours=1),
        )
        save_upstream_oauth(
            server,
            scope=CredentialScope.PERSON,
            grant_type=OAuthGrantKind.REFRESH_TOKEN,
            token_endpoint=f"http://{oidc_addr}/token",
            client_id="kronlearn-mcp",
            by=SERVER,
            principal_subject="student-bruno",
            access_token=Secret(BRUNO_STUDENT_TOKEN),
            expires_at=timezone.now() + timedelta(hours=1),
        )

        jwt_ana = _issue_jwt(priv_key, kid, issuer, sub="student-ana")
        jwt_bruno = _issue_jwt(priv_key, kid, issuer, sub="student-bruno")
        jwt_clara = _issue_jwt(priv_key, kid, issuer, sub="student-clara")

        app = asgi.create(settings.KRONMCP)
        with serve(app) as gw_addr:

            async def run_pilot() -> None:
                for mode in ("2026-07-28", "legacy"):
                    async with (
                        httpx2.AsyncClient(headers={"Authorization": f"Bearer {jwt_ana}"}) as ha,
                        httpx2.AsyncClient(headers={"Authorization": f"Bearer {jwt_bruno}"}) as hb,
                        Client(
                            streamable_http_client(f"http://{gw_addr}/mcp", http_client=ha),
                            mode=mode,
                        ) as ca,
                        Client(
                            streamable_http_client(f"http://{gw_addr}/mcp", http_client=hb),
                            mode=mode,
                        ) as cb,
                    ):
                        # Solo ven sus herramientas de lectura; nunca escritura ni borrado.
                        ana_tools = {t.name for t in (await ca.list_tools()).tools}
                        bruno_tools = {t.name for t in (await cb.list_tools()).tools}
                        assert ana_tools == set(published.values())
                        assert bruno_tools == set(published.values())
                        assert eval_public not in ana_tools

                        # Misma consulta de cursos: cada estudiante ve únicamente los suyos.
                        courses_ana_res = await ca.call_tool(published["my_courses"], {})
                        courses_bruno_res = await cb.call_tool(published["my_courses"], {})
                        assert not courses_ana_res.is_error
                        assert not courses_bruno_res.is_error

                        courses_ana = json.loads(courses_ana_res.content[0].text)  # type: ignore[union-attr]
                        courses_bruno = json.loads(courses_bruno_res.content[0].text)  # type: ignore[union-attr]
                        assert [c["course_id"] for c in courses_ana] == [
                            "course-ana-python",
                            "course-ana-sql",
                        ]
                        assert [c["course_id"] for c in courses_bruno] == ["course-bruno-rust"]
                        assert "course-bruno-rust" not in courses_ana_res.content[0].text  # type: ignore[union-attr]
                        assert "course-ana-python" not in courses_bruno_res.content[0].text  # type: ignore[union-attr]

                        # Misma consulta de resumen de progreso: conteos strictly aislados.
                        prog_ana_res = await ca.call_tool(published["my_progress"], {})
                        prog_bruno_res = await cb.call_tool(published["my_progress"], {})
                        assert not prog_ana_res.is_error
                        assert not prog_bruno_res.is_error

                        prog_ana = json.loads(prog_ana_res.content[0].text)  # type: ignore[union-attr]
                        prog_bruno = json.loads(prog_bruno_res.content[0].text)  # type: ignore[union-attr]
                        assert prog_ana["user_ref"] == "student-ana"
                        assert prog_ana["courses_total"] == 2
                        assert prog_ana["levels_passed"] == 3
                        assert prog_bruno["user_ref"] == "student-bruno"
                        assert prog_bruno["courses_total"] == 1
                        assert prog_bruno["levels_passed"] == 1

                        # Ana puede leer preguntas de su nivel, nunca las de Bruno.
                        q_own = await ca.call_tool(
                            published["level_questions"], {"level_id": "lvl-ana-1"}
                        )
                        assert not q_own.is_error
                        assert json.loads(q_own.content[0].text)[0]["id"] == "q-ana-1"  # type: ignore[union-attr]

                        q_other = await ca.call_tool(
                            published["level_questions"], {"level_id": "lvl-bruno-1"}
                        )
                        assert q_other.is_error
                        assert "q-bruno-1" not in q_other.content[0].text  # type: ignore[union-attr]

                        # Llamar a evaluate sin permiso queda bloqueado (oculta su existencia).
                        with pytest.raises(MCPError):
                            await ca.call_tool(
                                eval_public,
                                {
                                    "body": {
                                        "level_id": "lvl-ana-1",
                                        "answers": [
                                            {"question_id": "q-ana-1", "selected_option": "A"}
                                        ],
                                    }
                                },
                            )

                # Clara sin credencial personal -> KronLearn rechaza (401), cero cursos filtrados.
                async with (
                    httpx2.AsyncClient(headers={"Authorization": f"Bearer {jwt_clara}"}) as hc,
                    Client(streamable_http_client(f"http://{gw_addr}/mcp", http_client=hc)) as cc,
                ):
                    res_clara = await cc.call_tool(published["my_courses"], {})
                    assert res_clara.is_error
                    assert "course-ana" not in res_clara.content[0].text  # type: ignore[union-attr]
                    assert "course-bruno" not in res_clara.content[0].text  # type: ignore[union-attr]

                # Revocar la credencial de Ana corta su acceso sin afectar a Bruno.
                def revoke_ana() -> None:
                    try:
                        revoke_upstream_oauth(cred_ana, SERVER)
                    finally:
                        connection.close()

                await anyio.to_thread.run_sync(revoke_ana)
                async with (
                    httpx2.AsyncClient(headers={"Authorization": f"Bearer {jwt_ana}"}) as ha2,
                    httpx2.AsyncClient(headers={"Authorization": f"Bearer {jwt_bruno}"}) as hb2,
                    Client(streamable_http_client(f"http://{gw_addr}/mcp", http_client=ha2)) as ca2,
                    Client(streamable_http_client(f"http://{gw_addr}/mcp", http_client=hb2)) as cb2,
                ):
                    ana_after = await ca2.call_tool(published["my_courses"], {})
                    bruno_after = await cb2.call_tool(published["my_courses"], {})
                    assert ana_after.is_error
                    assert not bruno_after.is_error
                    assert [
                        c["course_id"]
                        for c in json.loads(bruno_after.content[0].text)  # type: ignore[union-attr]
                    ] == ["course-bruno-rust"]

            anyio.run(run_pilot)

        # A-03: jamás se reenvía el JWT del cliente MCP ni se llega a /evaluate.
        assert received
        for call in received:
            assert jwt_ana not in call["auth"]
            assert jwt_bruno not in call["auth"]
            assert jwt_clara not in call["auth"]
            assert call["path"] != "/api/v1/levels/evaluate"
            assert "/authoring/" not in call["path"]


@pytest.mark.django_db(transaction=True)
def test_kronlearn_manifest_with_local_openapi_file(
    settings: DjangoSettings, tmp_path: Path
) -> None:
    """``kronmcp.toml`` integra KronLearn usando un archivo OpenAPI local aunque /openapi.json
    devuelva 404 en producción, aplicando alias cortos a los ``operationId`` largos de FastAPI.
    """
    kl_app, received = _kronlearn_replica_app()
    spec_file = tmp_path / "learning-paths.openapi.json"
    spec_file.write_text(json.dumps(KRONLEARN_OPENAPI_SPEC), encoding="utf-8")

    with serve(kl_app) as kl_addr:
        settings.KRONMCP = replace(
            settings.KRONMCP,
            private_servers=frozenset({kl_addr}),
        )
        # Primer descubrimiento para obtener las huellas reales del archivo local.
        from connectors.document import read as read_openapi

        discovery = read_openapi(spec_file.read_text(encoding="utf-8"), None)
        fps = {tool.name: tool.fingerprint for tool in discovery.tools}

        toml_text = textwrap.dedent(
            f"""\
            version = 1
            project = "kronlearn-pilot"

            [servers.kronlearn]
            api = "http://{kl_addr}"
            openapi = "learning-paths.openapi.json"

            [servers.kronlearn.tools.get_my_courses_api_v1_levels_me_get]
            alias = "my_courses"
            effects = ["read"]
            fingerprint = "{fps["get_my_courses_api_v1_levels_me_get"]}"

            [servers.kronlearn.tools.get_my_progress_summary_api_v1_levels_me_summary_get]
            alias = "my_progress"
            effects = ["read"]
            fingerprint = "{fps["get_my_progress_summary_api_v1_levels_me_summary_get"]}"

            [clients.estudiante]
            tools = ["kronlearn__my_courses", "kronlearn__my_progress"]
            """
        )
        manifest = parse_manifest(toml_text)
        servers = {s.slug: read_server(s, tmp_path, {}) for s in manifest.servers}
        from config.discovery import ask as ask_server

        report = apply_manifest(
            manifest,
            servers,
            lambda srv: ask_server(srv, frozenset({kl_addr})),
            dry_run=False,
        )
        assert not any(report.rejected.values())
        # Ninguna petición de red fue necesaria para descubrir: vino del archivo local.
        assert received == []
        published_names = set(
            ServerTool.objects.across_organizations()
            .filter(server__slug="kronlearn", public_name__isnull=False)
            .values_list("public_name", flat=True)
        )
        assert published_names == {"kronlearn__my_courses", "kronlearn__my_progress"}


def _find_kronlearn_python() -> list[str] | None:
    if REAL_KRONLEARN_PYTHON:
        return [REAL_KRONLEARN_PYTHON]
    candidates: list[list[str]] = []
    if os.name == "nt" and shutil.which("py"):
        candidates.append(["py", "-3.13"])
    for exe in ("python3.13", "python3", "python"):
        path = shutil.which(exe)
        if path:
            candidates.append([path])
    for cmd in candidates:
        probe = subprocess.run(
            [*cmd, "-c", "import fastapi, sqlalchemy, uvicorn"],
            capture_output=True,
            check=False,
        )
        if probe.returncode == 0:
            return cmd
    return None


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.mark.skipif(
    not REAL_KRONLEARN_DIR,
    reason="Define KRONMCP_TEST_KRONLEARN_DIR con la ruta local al repositorio KronLearn",
)
@pytest.mark.django_db(transaction=True)
def test_real_kronlearn_learning_paths_end_to_end(settings: DjangoSettings, tmp_path: Path) -> None:
    """Piloto opt-in contra el servicio FastAPI real ``KronLearn/backend/learning-paths``.

    Arranca la aplicación real con ``APP_ENV=production`` (``/openapi.json`` devuelve 404),
    base SQLite temporal con filas reales de ``Course``/``CourseLevel``/``UserLevelProgress``
    y validación RFC 7662 real vía ``kronlearn_shared.security``. No toca archivos de KronLearn.
    """
    py_cmd = _find_kronlearn_python()
    if py_cmd is None:
        pytest.skip("No se encontró un intérprete Python con fastapi, sqlalchemy y uvicorn")

    kl_root = Path(REAL_KRONLEARN_DIR).resolve()
    lp_dir = kl_root / "backend" / "learning-paths"
    shared_dir = kl_root / "backend" / "shared"
    if not (lp_dir / "app" / "main.py").is_file() or not shared_dir.is_dir():
        pytest.skip("No se encontró backend/learning-paths o backend/shared en KronLearn")

    opaque_tokens = {
        ANA_STUDENT_TOKEN: {
            "sub": "student-ana",
            "organization": "campus-1",
            "roles": ["student"],
        },
        BRUNO_STUDENT_TOKEN: {
            "sub": "student-bruno",
            "organization": "campus-1",
            "roles": ["student"],
        },
    }
    oidc_app, priv_key, kid = _oidc_and_introspect_server(opaque_tokens)
    db_file = tmp_path / "kronlearn_pilot.db"
    spec_file = tmp_path / "learning-paths-real-openapi.json"
    kl_port = _free_port()

    runner_script = tmp_path / "run_real_kronlearn.py"
    runner_script.write_text(
        textwrap.dedent(
            """\
            import json
            import os
            import sys
            from pathlib import Path
            import uvicorn

            from app.db.session import Base, SessionLocal, engine
            from app.main import app
            from app.models.level import (
                Course,
                CourseLevel,
                UserCourseCompletion,
                UserLevelProgress,
            )

            Base.metadata.create_all(bind=engine)
            with SessionLocal() as db:
                c_ana = Course(
                    id="real-course-ana",
                    user_ref="student-ana",
                    topic="Python",
                    title="Python Real de Ana",
                    description="Curso sembrado en SQLite",
                )
                l_ana = CourseLevel(
                    id="real-lvl-ana-1",
                    course_id=c_ana.id,
                    order_index=1,
                    title="Nivel 1 Ana",
                    passing_threshold=70.0,
                )
                p_ana = UserLevelProgress(
                    user_ref="student-ana",
                    course_id=c_ana.id,
                    level_id=l_ana.id,
                    status="passed",
                    score=95.0,
                    passed=True,
                )
                comp_ana = UserCourseCompletion(
                    user_ref="student-ana",
                    course_id=c_ana.id,
                    certificate_code="REAL-CERT-ANA",
                )
                c_bruno = Course(
                    id="real-course-bruno",
                    user_ref="student-bruno",
                    topic="Rust",
                    title="Rust Real de Bruno",
                    description="Curso sembrado en SQLite",
                )
                l_bruno = CourseLevel(
                    id="real-lvl-bruno-1",
                    course_id=c_bruno.id,
                    order_index=1,
                    title="Nivel 1 Bruno",
                    passing_threshold=70.0,
                )
                db.add_all([c_ana, l_ana, p_ana, comp_ana, c_bruno, l_bruno])
                db.commit()

            Path(os.environ["OPENAPI_OUT"]).write_text(
                json.dumps(app.openapi()), encoding="utf-8"
            )
            uvicorn.run(app, host="127.0.0.1", port=int(os.environ["KL_PORT"]), log_level="warning")
            """
        ),
        encoding="utf-8",
    )

    with serve(oidc_app) as oidc_addr:
        issuer = f"http://{oidc_addr}"
        env = os.environ.copy()
        env.update(
            {
                "PYTHONPATH": os.pathsep.join([str(lp_dir), str(shared_dir)]),
                "APP_ENV": "production",
                "DATABASE_URL": f"sqlite:///{db_file.as_posix()}",
                "KRONIAM_SERVER_URL": issuer,
                "KRONIAM_ISSUER": issuer,
                "KRONIAM_RESOURCE": KRONLEARN_RESOURCE,
                "KRONIAM_API_CLIENT_ID": "levels-api",
                "KRONIAM_API_CLIENT_SECRET": "levels-api-test-secret",
                "KRONIAM_ALLOWED_ORGANIZATIONS": "campus-1",
                "OPENAPI_OUT": str(spec_file),
                "KL_PORT": str(kl_port),
            }
        )
        proc = subprocess.Popen(
            [*py_cmd, str(runner_script)],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            kl_addr = f"127.0.0.1:{kl_port}"
            kl_url = f"http://{kl_addr}"
            deadline = time.monotonic() + 20.0
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    out, err = proc.communicate(timeout=5)
                    pytest.fail(f"learning-paths salió con {proc.returncode}:\n{out}\n{err}")
                with contextlib.suppress(httpx2.HTTPError):
                    if httpx2.get(f"{kl_url}/health", timeout=1.0).status_code == 200:
                        break
                time.sleep(0.2)
            else:
                pytest.fail("learning-paths real no arrancó a tiempo")

            # Confirmamos que en modo producción el servicio real desactiva /openapi.json.
            assert httpx2.get(f"{kl_url}/openapi.json").status_code == 404
            assert spec_file.is_file()

            settings.KRONMCP = replace(
                settings.KRONMCP,
                private_servers=frozenset({oidc_addr, kl_addr}),
                oauth=OAuthSettings(issuer=issuer, audience=OIDC_AUDIENCE),
            )
            org = create_organization("Campus KronLearn Real", SERVER)
            server = create_server(org, "kronlearn", kl_url, None, SERVER)
            base_discover = discover_for(org)
            openapi_text = spec_file.read_text(encoding="utf-8")
            found = check_server(
                server,
                SERVER,
                lambda target: base_discover(replace(target, openapi=Document(text=openapi_text))),
            )
            assert found.protocol == "openapi"
            assert not found.rejected

            t_courses = ServerTool.objects.in_organization(org).get(
                name="get_my_courses_api_v1_levels_me_get"
            )
            t_prog = ServerTool.objects.in_organization(org).get(
                name="get_my_progress_summary_api_v1_levels_me_summary_get"
            )
            accept_tool(t_courses, t_courses.fingerprint, [Effect.READ], SERVER)
            accept_tool(t_prog, t_prog.fingerprint, [Effect.READ], SERVER)
            pub_courses = publish_tool(t_courses, SERVER, alias="my_courses")
            pub_prog = publish_tool(t_prog, SERVER, alias="my_progress")
            grant_tool_oauth(t_courses, issuer, "role", "student", SERVER, external_org="campus-1")
            grant_tool_oauth(t_prog, issuer, "role", "student", SERVER, external_org="campus-1")

            save_upstream_oauth(
                server,
                scope=CredentialScope.PERSON,
                grant_type=OAuthGrantKind.REFRESH_TOKEN,
                token_endpoint=f"http://{oidc_addr}/token",
                client_id="kl-real",
                by=SERVER,
                principal_subject="student-ana",
                access_token=Secret(ANA_STUDENT_TOKEN),
                expires_at=timezone.now() + timedelta(hours=1),
            )
            save_upstream_oauth(
                server,
                scope=CredentialScope.PERSON,
                grant_type=OAuthGrantKind.REFRESH_TOKEN,
                token_endpoint=f"http://{oidc_addr}/token",
                client_id="kl-real",
                by=SERVER,
                principal_subject="student-bruno",
                access_token=Secret(BRUNO_STUDENT_TOKEN),
                expires_at=timezone.now() + timedelta(hours=1),
            )

            jwt_ana = _issue_jwt(priv_key, kid, issuer, sub="student-ana")
            jwt_bruno = _issue_jwt(priv_key, kid, issuer, sub="student-bruno")
            app = asgi.create(settings.KRONMCP)
            with serve(app) as gw_addr:

                async def run_real_kl() -> None:
                    async with (
                        httpx2.AsyncClient(headers={"Authorization": f"Bearer {jwt_ana}"}) as ha,
                        httpx2.AsyncClient(headers={"Authorization": f"Bearer {jwt_bruno}"}) as hb,
                        Client(
                            streamable_http_client(f"http://{gw_addr}/mcp", http_client=ha)
                        ) as ca,
                        Client(
                            streamable_http_client(f"http://{gw_addr}/mcp", http_client=hb)
                        ) as cb,
                    ):
                        ca_res = await ca.call_tool(pub_courses, {})
                        cb_res = await cb.call_tool(pub_courses, {})
                        pa_res = await ca.call_tool(pub_prog, {})
                        pb_res = await cb.call_tool(pub_prog, {})
                        assert not ca_res.is_error
                        assert not cb_res.is_error
                        assert not pa_res.is_error
                        assert not pb_res.is_error

                        assert [
                            c["course_id"]
                            for c in json.loads(ca_res.content[0].text)  # type: ignore[union-attr]
                        ] == ["real-course-ana"]
                        assert [
                            c["course_id"]
                            for c in json.loads(cb_res.content[0].text)  # type: ignore[union-attr]
                        ] == ["real-course-bruno"]

                        pa = json.loads(pa_res.content[0].text)  # type: ignore[union-attr]
                        pb = json.loads(pb_res.content[0].text)  # type: ignore[union-attr]
                        assert pa["user_ref"] == "student-ana"
                        assert pa["courses_completed"] == 1
                        assert pa["levels_passed"] == 1
                        assert pb["user_ref"] == "student-bruno"
                        assert pb["courses_completed"] == 0
                        assert pb["levels_passed"] == 0

                anyio.run(run_real_kl)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            if proc.stdout is not None:
                proc.stdout.close()
            if proc.stderr is not None:
                proc.stderr.close()


@pytest.mark.skipif(
    not (
        REAL_KRONLEARN_URL
        and REAL_KRONLEARN_OPENAPI
        and REAL_KRONLEARN_TOKEN_A
        and REAL_KRONLEARN_TOKEN_B
    ),
    reason=(
        "Define KRONMCP_TEST_KRONLEARN_URL, KRONMCP_TEST_KRONLEARN_OPENAPI, "
        "KRONMCP_TEST_KRONLEARN_TOKEN_A y KRONMCP_TEST_KRONLEARN_TOKEN_B"
    ),
)
@pytest.mark.django_db(transaction=True)
def test_real_kronlearn_deployed_url(settings: DjangoSettings) -> None:
    """Prueba opt-in contra un servicio learning-paths desplegado real."""
    parsed = urlparse(REAL_KRONLEARN_URL)
    host_port = f"{parsed.hostname}:{parsed.port or (443 if parsed.scheme == 'https' else 80)}"
    openapi_text = Path(REAL_KRONLEARN_OPENAPI).read_text(encoding="utf-8")
    oidc_app, priv_key, kid = _oidc_and_introspect_server()
    with serve(oidc_app) as oidc_addr:
        issuer = f"http://{oidc_addr}"
        settings.KRONMCP = replace(
            settings.KRONMCP,
            private_servers=frozenset({oidc_addr, host_port}),
            oauth=OAuthSettings(issuer=issuer, audience=OIDC_AUDIENCE),
        )
        org = create_organization("Campus KronLearn Live", SERVER)
        server = create_server(org, "kronlearn", REAL_KRONLEARN_URL, None, SERVER)
        base_discover = discover_for(org)
        found = check_server(
            server,
            SERVER,
            lambda target: base_discover(replace(target, openapi=Document(text=openapi_text))),
        )
        assert "get_my_courses_api_v1_levels_me_get" in {t.name for t in found.tools}
        t_courses = ServerTool.objects.in_organization(org).get(
            name="get_my_courses_api_v1_levels_me_get"
        )
        t_prog = ServerTool.objects.in_organization(org).get(
            name="get_my_progress_summary_api_v1_levels_me_summary_get"
        )
        accept_tool(t_courses, t_courses.fingerprint, [Effect.READ], SERVER)
        accept_tool(t_prog, t_prog.fingerprint, [Effect.READ], SERVER)
        pub_courses = publish_tool(t_courses, SERVER, alias="my_courses")
        pub_prog = publish_tool(t_prog, SERVER, alias="my_progress")
        grant_tool_oauth(t_courses, issuer, "role", "student", SERVER, external_org="campus-1")
        grant_tool_oauth(t_prog, issuer, "role", "student", SERVER, external_org="campus-1")
        save_upstream_oauth(
            server,
            scope=CredentialScope.PERSON,
            grant_type=OAuthGrantKind.REFRESH_TOKEN,
            token_endpoint=f"http://{oidc_addr}/token",
            client_id="kl-live",
            by=SERVER,
            principal_subject="student-a",
            access_token=Secret(REAL_KRONLEARN_TOKEN_A),
            expires_at=timezone.now() + timedelta(hours=1),
        )
        save_upstream_oauth(
            server,
            scope=CredentialScope.PERSON,
            grant_type=OAuthGrantKind.REFRESH_TOKEN,
            token_endpoint=f"http://{oidc_addr}/token",
            client_id="kl-live",
            by=SERVER,
            principal_subject="student-b",
            access_token=Secret(REAL_KRONLEARN_TOKEN_B),
            expires_at=timezone.now() + timedelta(hours=1),
        )
        jwt_a = _issue_jwt(priv_key, kid, issuer, sub="student-a")
        jwt_b = _issue_jwt(priv_key, kid, issuer, sub="student-b")
        app = asgi.create(settings.KRONMCP)
        with serve(app) as gw_addr:

            async def call_live() -> None:
                async with (
                    httpx2.AsyncClient(headers={"Authorization": f"Bearer {jwt_a}"}) as ha,
                    httpx2.AsyncClient(headers={"Authorization": f"Bearer {jwt_b}"}) as hb,
                    Client(streamable_http_client(f"http://{gw_addr}/mcp", http_client=ha)) as ca,
                    Client(streamable_http_client(f"http://{gw_addr}/mcp", http_client=hb)) as cb,
                ):
                    ra = await ca.call_tool(pub_courses, {})
                    rb = await cb.call_tool(pub_courses, {})
                    pa = await ca.call_tool(pub_prog, {})
                    pb = await cb.call_tool(pub_prog, {})
                    assert not ra.is_error
                    assert not rb.is_error
                    assert not pa.is_error
                    assert not pb.is_error
                    pa_data = json.loads(pa.content[0].text)  # type: ignore[union-attr]
                    pb_data = json.loads(pb.content[0].text)  # type: ignore[union-attr]
                    assert pa_data["user_ref"] != pb_data["user_ref"]

            anyio.run(call_live)
