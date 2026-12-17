#!/usr/bin/env python3
"""Profile-related route handlers."""

from bottle import request, response
from streaming_providers.base.errors import (
    AuthError,
    ItemNotFoundError,
    OperationFailedError,
    UnsupportedOperationError,
)
from streaming_providers.base.utils import logger

_FIELDS = ("name", "profile_type", "birthdate", "avatar_id", "gender")


def setup_profiles_routes(app, manager, service):
    ops = manager.profile_ops

    def run(provider, action):
        try:
            return action()
        except ItemNotFoundError as e:
            status = 404
            message = str(e.args[0]) if e.args else str(e)
        except UnsupportedOperationError as e:
            status, message = 501, str(e)
        except AuthError as e:
            status, message = 401, str(e)
        except ValueError as e:
            status, message = 400, str(e)
        except OperationFailedError as e:
            status, message = 502, str(e)
        except Exception as e:
            status, message = 500, str(e)
        logger.error(f"Profile request for '{provider}' failed ({status}): {message}")
        response.status = status
        return {"error": message, "provider": provider}

    def body():
        data = request.json
        if not isinstance(data, dict):
            raise ValueError("JSON object body required")
        return data

    def profile_fields():
        return {k: v for k, v in body().items() if k in _FIELDS}

    @app.route("/api/providers/<provider>/profiles", method="GET")
    def list_profiles(provider):
        return run(provider, lambda: {"provider": provider, **ops.get_profiles(provider)})

    @app.route("/api/providers/<provider>/profiles/active", method="GET")
    def get_active(provider):
        return run(provider, lambda: {
            "provider": provider,
            "active_profile_id": ops.get_active_profile_id(provider),
        })

    @app.route("/api/providers/<provider>/profiles/active", method="PUT")
    def set_active(provider):
        def action():
            profile_id = body().get("profile_id")
            if not profile_id:
                raise ValueError("profile_id is required")
            ops.select_profile(provider, str(profile_id))
            return {"provider": provider, "active_profile_id": str(profile_id)}
        return run(provider, action)

    @app.route("/api/providers/<provider>/profiles", method="POST")
    def create(provider):
        def action():
            fields = profile_fields()
            if not fields.get("name"):
                raise ValueError("name is required")
            profile = ops.create_profile(provider, **fields)
            response.status = 201
            return {"provider": provider, "profile": profile.to_dict()}
        return run(provider, action)

    @app.route("/api/providers/<provider>/profiles/<profile_id>", method=["PUT", "PATCH"])
    def update(provider, profile_id):
        def action():
            profile = ops.update_profile(provider, profile_id, **profile_fields())
            return {"provider": provider, "profile": profile.to_dict()}
        return run(provider, action)

    @app.route("/api/providers/<provider>/profiles/<profile_id>", method="DELETE")
    def delete(provider, profile_id):
        def action():
            if profile_id == ops.get_active_profile_id(provider):
                response.status = 409
                return {"error": "Switch to another profile before deleting this one",
                        "provider": provider}
            ops.delete_profile(provider, profile_id)
            return {"provider": provider, "deleted": profile_id}
        return run(provider, action)
